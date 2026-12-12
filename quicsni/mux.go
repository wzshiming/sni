package quicsni

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wzshiming/sni"
)

// ConnectionIDLength is the length of the connection IDs that
// Route.NewConnectionID makes.
const ConnectionIDLength = 16

const (
	// quicRouteQueueLength is the number of datagrams that wait for a route
	// to read them. More are dropped, as a socket drops them.
	quicRouteQueueLength = 1024

	// maxQUICMuxPending is the number of connections whose ClientHello
	// a Mux waits for at once. The connection that waited the longest is
	// given up on to make room for another. A client sends its whole
	// ClientHello within a round trip, so a flood of datagrams that start
	// connections that are never completed only pushes out a client if
	// it brings this many in less time.
	maxQUICMuxPending = 4096

	// maxQUICMuxRouted is the number of connections whose route a Mux
	// keeps by the connection ID that the client chose. The oldest is
	// forgotten to make room for another: the client uses the connection
	// ID of the server by then, or sends its ClientHello again.
	maxQUICMuxRouted = 1 << 16

	// quicPendingTimeout is how long a Mux waits for the rest of
	// a ClientHello, and quicSessionTimeout how long it routes the
	// connection ID that the client chose. A client uses the connection
	// ID of the server once it has heard from it.
	quicPendingTimeout = 10 * time.Second
	quicSessionTimeout = 60 * time.Second

	// quicLearnedTimeout is how long a Mux keeps a connection ID that
	// it learned, or the address of a client, without a packet with it.
	quicLearnedTimeout = 5 * time.Minute
	// maxQUICLearned is the number of connection IDs that a Mux
	// learns. It learns no more before it forgets some.
	maxQUICLearned = 1 << 16

	// quicOOBLength is the size of the buffer for the control messages
	// of a datagram, such as its ECN bits and the address it was sent to.
	quicOOBLength = 256
)

var (
	errNoWriteDeadline = errors.New("quicsni: a Route shares its socket and has no write deadline")
	errNoMsg           = errors.New("quicsni: the socket of the Mux is not a *net.UDPConn")
)

// quicVersions are the versions that Host reads, and so the versions
// that a Mux routes, in the order it prefers them.
var quicVersions = []uint32{quicVersion1, quicVersion2}

// Mux shares a UDP socket among QUIC servers in the same process by
// the host name that a client asks for, such as a quic.Transport of
// quic-go for each host. Package github.com/wzshiming/sni/quicsni/quicgo
// puts quic-go behind it, github.com/wzshiming/sni/quicsni/xnetquic
// golang.org/x/net/quic.
//
// A server is given a Route as its net.PacketConn and must take its
// connection IDs from Route.NewConnectionID. The route is encrypted in
// those, so that Mux routes the packets of a connection by its
// connection ID and not by the address of the client: a client that
// changes its address, as QUIC lets it, stays with its server. A server
// can also dial from its route, as the answers come to its connection IDs.
//
// The first datagrams of a client are routed by the host name in its
// ClientHello, so that only QUIC version 1 and version 2 are routed. Mux
// answers a client of another version with a Version Negotiation packet
// that offers those.
//
// A datagram whose first byte does not have the bit 0x40 set is not QUIC,
// as for quic-go, and goes to the route given to SetNonQUICRoute, if any.
//
// A server that makes its own connection IDs, as golang.org/x/net/quic
// does, can be given a route too. Mux learns the IDs of such a route
// from the long headers that it writes, where they are not encrypted.
// Those that the server sends later in NEW_CONNECTION_ID frames are
// encrypted, so a packet with one goes by the address of the client, if
// the client talks to only one such route from there. Such a route does
// not follow a client to another address. golang.org/x/net/quic does not
// either.
//
// If the socket is a *net.UDPConn, the control messages of a datagram,
// such as its ECN bits, are read with it, see Route.ReadMsg.
type Mux struct {
	conn    net.PacketConn
	msgConn udpMsgConn
	block   cipher.Block

	// done is closed once Serve returns or the Mux is closed.
	done     chan struct{}
	doneOnce sync.Once

	mu      sync.RWMutex
	routes  []*Route
	nonQUIC *Route

	// sessions are the connections whose ClientHello was or is being read,
	// by the connection ID that the client chose. Only Serve uses them.
	// pending holds those whose ClientHello is being read and routed
	// those that have their route, each oldest first. A queue may also
	// hold sessions that left it, which are skipped.
	sessions   map[string]*quicSession
	pending    sessionQueue
	routed     sessionQueue
	maxPending int
	maxRouted  int
	lastSweep  time.Time

	// learnMu guards the connection IDs that routes made themselves, and
	// the addresses of the clients that those routes talk to.
	learnMu        sync.Mutex
	learned        map[string]*quicLearned
	learnedLengths map[int]int
	learnedAddrs   map[netip.AddrPort]map[*Route]time.Time
	lastLearnSweep time.Time
}

// quicLearned is a connection ID that a route made itself.
type quicLearned struct {
	route *Route
	used  time.Time
}

// udpMsgConn is a socket that reads and writes control messages, as
// a *net.UDPConn does.
type udpMsgConn interface {
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
	SyscallConn() (syscall.RawConn, error)
}

// quicSession is a connection by the connection ID that the client chose.
type quicSession struct {
	id string
	// since is when the session entered its queue.
	since time.Time
	// sniffer is set while the ClientHello is incomplete. It has read the
	// datagrams that came of it so far, which are held in datagrams.
	sniffer   *quicSniffer
	datagrams []quicPacket
	// route is where the connection goes, or nil to drop it.
	route *Route
}

// quicPacket is a datagram with its control messages.
type quicPacket struct {
	data  []byte
	oob   []byte
	flags int
	addr  net.Addr
}

// NewMux returns a Mux that reads from conn once Serve is called.
func NewMux(conn net.PacketConn) *Mux {
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("sni: no random key for the connection IDs: " + err.Error())
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	m := &Mux{
		conn:       conn,
		block:      block,
		done:       make(chan struct{}),
		sessions:   map[string]*quicSession{},
		maxPending: maxQUICMuxPending,
		maxRouted:  maxQUICMuxRouted,

		learned:        map[string]*quicLearned{},
		learnedLengths: map[int]int{},
		learnedAddrs:   map[netip.AddrPort]map[*Route]time.Time{},
	}
	if _, ok := conn.(*net.UDPConn); ok {
		m.msgConn = conn.(udpMsgConn)
	}
	return m
}

// NewRoute returns a route of m for a server. It panics after 65536 routes.
func (m *Mux) NewRoute() *Route {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.routes) > 0xffff {
		panic("sni: too many routes")
	}
	r := &Route{
		mux:    m,
		index:  uint16(len(m.routes)),
		queue:  make(chan quicPacket, quicRouteQueueLength),
		closed: make(chan struct{}),
	}
	m.routes = append(m.routes, r)
	return r
}

// SetNonQUICRoute sets the route of the datagrams that are not QUIC, such
// as those of STUN, which quic-go gives to Transport.ReadNonQUICPacket.
// They are dropped if r is nil, as they are at first.
func (m *Mux) SetNonQUICRoute(r *Route) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nonQUIC = r
}

// Serve reads datagrams from the socket and hands them to the routes,
// until reading fails, and returns that error. The routes cannot read
// after that, nor after the Mux is closed.
//
// The route of a new connection is the one that route returns for the
// host name in the ClientHello, which is empty if it names none. If route
// returns nil, or the datagram is not one of a QUIC client, the datagrams
// of the connection are dropped. Serve waits for route, so it should not
// take long.
func (m *Mux) Serve(route func(host string) *Route) error {
	defer m.finish()
	buf := make([]byte, maxDatagramLength)
	var oob []byte
	if m.msgConn != nil {
		oob = make([]byte, quicOOBLength)
	}
	for {
		var p quicPacket
		if m.msgConn != nil {
			n, oobn, flags, addr, err := m.msgConn.ReadMsgUDP(buf, oob)
			if err != nil {
				return err
			}
			p = quicPacket{data: buf[:n], oob: oob[:oobn], flags: flags, addr: addr}
		} else {
			n, addr, err := m.conn.ReadFrom(buf)
			if err != nil {
				return err
			}
			p = quicPacket{data: buf[:n], addr: addr}
		}
		m.datagram(p, route)
	}
}

// LocalAddr returns the address of the socket.
func (m *Mux) LocalAddr() net.Addr {
	return m.conn.LocalAddr()
}

// Close closes the socket, which ends Serve, and ends the reads of the
// routes, also if Serve was never called.
func (m *Mux) Close() error {
	err := m.conn.Close()
	m.finish()
	return err
}

// finish ends the reads of the routes.
func (m *Mux) finish() {
	m.doneOnce.Do(func() { close(m.done) })
}

// datagram routes p, whose buffers it does not keep.
func (m *Mux) datagram(p quicPacket, pick func(string) *Route) {
	b := p.data
	if len(b) == 0 {
		return
	}
	if b[0]&0x80 == 0 {
		// A short header carries the connection ID of the server, of
		// which it does not tell the length.
		switch {
		case b[0]&0x40 == 0:
			m.deliver(m.nonQUICRoute(), p)
		default:
			m.deliver(m.shortHeaderRoute(b, p.addr), p)
		}
		return
	}

	// A long header: its version, then the connection IDs, which may be
	// longer than 20 bytes in a version that is not known.
	version, dst, src, ok := parseLongHeader(b)
	if !ok {
		if b[0]&0x40 == 0 {
			m.deliver(m.nonQUICRoute(), p)
		}
		return
	}
	if s := m.sessions[string(dst)]; s != nil {
		switch {
		case s.sniffer != nil:
			m.sniff(s, p, pick)
		case s.route != nil:
			m.deliver(s.route, p)
		}
		return
	}
	if r := m.routeOf(dst); r != nil {
		// Also a Version Negotiation packet that answers a route that
		// dialed.
		m.deliver(r, p)
		return
	}
	if r := m.learnedRoute(dst); r != nil {
		m.deliver(r, p)
		return
	}
	if b[0]&0x40 == 0 {
		m.deliver(m.nonQUICRoute(), p)
		return
	}
	switch {
	case version == 0:
		// A Version Negotiation packet comes from a server.
		return
	case !isQUICMuxVersion(version):
		m.negotiateVersion(p, dst, src)
		return
	case len(dst) > quicMaxConnIDLength:
		return
	}

	now := time.Now()
	m.sweep(now)
	s := &quicSession{id: string(dst), since: now, sniffer: newSniffer()}
	m.sessions[s.id] = s
	m.sniff(s, p, pick)
	if s.sniffer != nil {
		for m.pending.len() >= m.maxPending {
			if old := m.pending.pop(); m.isPending(old) {
				m.forget(old)
			}
		}
		m.pending.push(s)
	}
}

// parseLongHeader returns the version and the connection IDs of a long
// header, as all versions have them, see RFC 8999.
func parseLongHeader(b []byte) (version uint32, dst, src []byte, ok bool) {
	if len(b) < 6 {
		return 0, nil, nil, false
	}
	version = binary.BigEndian.Uint32(b[1:5])
	b = b[5:]
	dstLen := int(b[0])
	if len(b) < 1+dstLen+1 {
		return 0, nil, nil, false
	}
	dst, b = b[1:1+dstLen], b[1+dstLen:]
	srcLen := int(b[0])
	if len(b) < 1+srcLen {
		return 0, nil, nil, false
	}
	return version, dst, b[1 : 1+srcLen], true
}

func isQUICMuxVersion(version uint32) bool {
	for _, v := range quicVersions {
		if v == version {
			return true
		}
	}
	return false
}

// negotiateVersion answers a client that asks for a version that is not
// routed with the versions that are, see RFC 9000 section 6.
func (m *Mux) negotiateVersion(p quicPacket, dst, src []byte) {
	// The datagram has to be one that could start a connection.
	if len(p.data) < quicMinInitialDatagram {
		return
	}
	b := make([]byte, 1, 1+4+1+len(src)+1+len(dst)+4*len(quicVersions))
	if _, err := rand.Read(b); err != nil {
		return
	}
	// The bit 0x40 is set, as RFC 9000 asks of a server that shares its
	// socket with other protocols.
	b[0] |= 0xc0
	b = append(b, 0, 0, 0, 0)
	b = append(b, byte(len(src)))
	b = append(b, src...)
	b = append(b, byte(len(dst)))
	b = append(b, dst...)
	for _, v := range quicVersions {
		b = append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	m.conn.WriteTo(b, p.addr)
}

// sniff gives p, the next datagram of the pending session s, to its
// sniffer, and routes the datagrams of s once the ClientHello is complete.
// Each datagram is read once, as it comes.
func (m *Mux) sniff(s *quicSession, p quicPacket, pick func(string) *Route) {
	s.datagrams = append(s.datagrams, copyPacket(p))
	host, err := s.sniffer.add(p.data)
	if err == errIncomplete {
		return
	}
	s.sniffer.release()
	s.sniffer = nil
	if err == nil || errors.Is(err, sni.ErrNotFound) {
		s.route = pick(host)
	}
	if s.route != nil {
		for _, p := range s.datagrams {
			s.route.deliver(p)
		}
	}
	s.datagrams = nil

	// The session is kept, without its route if it has none, so that
	// the datagrams that follow go the same way.
	for m.routed.len() >= m.maxRouted {
		if old := m.routed.pop(); m.sessions[old.id] == old {
			m.forget(old)
		}
	}
	s.since = time.Now()
	m.routed.push(s)
}

// isPending reports whether s waits for its ClientHello and is not
// forgotten.
func (m *Mux) isPending(s *quicSession) bool {
	return s.sniffer != nil && m.sessions[s.id] == s
}

// forget drops the session s.
func (m *Mux) forget(s *quicSession) {
	if m.sessions[s.id] == s {
		delete(m.sessions, s.id)
	}
	if s.sniffer != nil {
		s.sniffer.release()
		s.sniffer = nil
	}
	s.datagrams = nil
}

// sweep forgets the sessions that are done, once a second.
func (m *Mux) sweep(now time.Time) {
	if now.Sub(m.lastSweep) < time.Second {
		return
	}
	m.lastSweep = now
	for s := m.pending.front(); s != nil; s = m.pending.front() {
		pending := m.isPending(s)
		if pending && now.Sub(s.since) <= quicPendingTimeout {
			break
		}
		m.pending.pop()
		if pending {
			m.forget(s)
		}
	}
	for s := m.routed.front(); s != nil; s = m.routed.front() {
		live := m.sessions[s.id] == s
		if live && now.Sub(s.since) <= quicSessionTimeout {
			break
		}
		m.routed.pop()
		if live {
			m.forget(s)
		}
	}
}

// sessionQueue is a queue of sessions, oldest first.
type sessionQueue struct {
	items []*quicSession
	head  int
}

func (q *sessionQueue) len() int {
	return len(q.items) - q.head
}

func (q *sessionQueue) push(s *quicSession) {
	q.items = append(q.items, s)
}

// front returns the oldest session, or nil if q is empty.
func (q *sessionQueue) front() *quicSession {
	if q.len() == 0 {
		return nil
	}
	return q.items[q.head]
}

// pop removes the oldest session and returns it. q must not be empty.
func (q *sessionQueue) pop() *quicSession {
	s := q.items[q.head]
	q.items[q.head] = nil
	q.head++
	switch {
	case q.head == len(q.items):
		q.items, q.head = q.items[:0], 0
	case q.head >= 1024 && q.head*2 >= len(q.items):
		// Move what is left to the front, so that the slice does not
		// grow for good.
		n := copy(q.items, q.items[q.head:])
		for i := n; i < len(q.items); i++ {
			q.items[i] = nil
		}
		q.items, q.head = q.items[:n], 0
	}
	return s
}

// deliver hands a copy of p to r, if r is not nil.
func (m *Mux) deliver(r *Route, p quicPacket) {
	if r != nil {
		r.deliver(copyPacket(p))
	}
}

func copyPacket(p quicPacket) quicPacket {
	b := make([]byte, len(p.data)+len(p.oob))
	copy(b, p.data)
	copy(b[len(p.data):], p.oob)
	p.data, p.oob = b[:len(p.data):len(p.data)], b[len(p.data):]
	return p
}

func (m *Mux) nonQUICRoute() *Route {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.nonQUIC
}

// connectionID returns a new connection ID of the route with index.
func (m *Mux) connectionID(index uint16) ([]byte, error) {
	var plain [ConnectionIDLength]byte
	binary.BigEndian.PutUint16(plain[:2], index)
	// The last four bytes stay zero, so that an ID that Mux did not
	// make is told apart, but by chance.
	if _, err := rand.Read(plain[2:12]); err != nil {
		return nil, err
	}
	id := make([]byte, ConnectionIDLength)
	m.block.Encrypt(id, plain[:])
	return id, nil
}

// routeOf returns the route whose connection ID id is, or nil.
func (m *Mux) routeOf(id []byte) *Route {
	if len(id) != ConnectionIDLength {
		return nil
	}
	var plain [ConnectionIDLength]byte
	m.block.Decrypt(plain[:], id)
	if binary.BigEndian.Uint32(plain[12:]) != 0 {
		return nil
	}
	index := int(binary.BigEndian.Uint16(plain[:2]))
	m.mu.RLock()
	defer m.mu.RUnlock()
	if index >= len(m.routes) {
		return nil
	}
	return m.routes[index]
}

// shortHeaderRoute returns the route of a packet with a short header from
// addr, or nil.
func (m *Mux) shortHeaderRoute(b []byte, addr net.Addr) *Route {
	if len(b) >= 1+ConnectionIDLength {
		if r := m.routeOf(b[1 : 1+ConnectionIDLength]); r != nil {
			return r
		}
	}
	m.learnMu.Lock()
	defer m.learnMu.Unlock()
	if len(m.learned) == 0 {
		return nil
	}
	now := time.Now()
	for n := range m.learnedLengths {
		if len(b) < 1+n {
			continue
		}
		if l := m.learned[string(b[1:1+n])]; l != nil {
			l.used = now
			return l.route
		}
	}
	// An ID that the server sent encrypted.
	key, ok := addrKey(addr)
	if !ok {
		return nil
	}
	routes := m.learnedAddrs[key]
	if len(routes) != 1 {
		return nil
	}
	for r := range routes {
		routes[r] = now
		return r
	}
	return nil
}

// learnedRoute returns the route that made the connection ID id, or nil.
func (m *Mux) learnedRoute(id []byte) *Route {
	m.learnMu.Lock()
	defer m.learnMu.Unlock()
	if l := m.learned[string(id)]; l != nil {
		l.used = time.Now()
		return l.route
	}
	return nil
}

// observe learns from a datagram that r writes to addr the connection ID
// that r made itself, if it did, and the address of the client.
func (m *Mux) observe(r *Route, b []byte, addr net.Addr) {
	if len(b) == 0 {
		return
	}
	var id []byte
	if b[0]&0x80 != 0 {
		version, _, src, ok := parseLongHeader(b)
		if !ok || version == 0 || len(src) == 0 || len(src) > quicMaxConnIDLength || m.routeOf(src) == r {
			return
		}
		id = src
	} else if atomic.LoadInt32(&r.learns) == 0 {
		return
	}
	key, ok := addrKey(addr)

	m.learnMu.Lock()
	defer m.learnMu.Unlock()
	now := time.Now()
	m.sweepLearned(now)
	if id != nil {
		if l := m.learned[string(id)]; l != nil {
			l.route, l.used = r, now
		} else if len(m.learned) < maxQUICLearned {
			m.learned[string(id)] = &quicLearned{route: r, used: now}
			m.learnedLengths[len(id)]++
		}
		atomic.StoreInt32(&r.learns, 1)
	}
	if ok {
		routes := m.learnedAddrs[key]
		if routes == nil {
			routes = map[*Route]time.Time{}
			m.learnedAddrs[key] = routes
		}
		routes[r] = now
	}
}

// sweepLearned forgets what was not used for a while, once a second.
func (m *Mux) sweepLearned(now time.Time) {
	if now.Sub(m.lastLearnSweep) < time.Second {
		return
	}
	m.lastLearnSweep = now
	for id, l := range m.learned {
		if now.Sub(l.used) > quicLearnedTimeout || l.route.isClosed() {
			delete(m.learned, id)
			if m.learnedLengths[len(id)]--; m.learnedLengths[len(id)] == 0 {
				delete(m.learnedLengths, len(id))
			}
		}
	}
	for key, routes := range m.learnedAddrs {
		for r, used := range routes {
			if now.Sub(used) > quicLearnedTimeout || r.isClosed() {
				delete(routes, r)
			}
		}
		if len(routes) == 0 {
			delete(m.learnedAddrs, key)
		}
	}
}

// addrKey returns addr as a key that does not depend on how the address
// was written.
func addrKey(addr net.Addr) (netip.AddrPort, bool) {
	a, ok := addr.(*net.UDPAddr)
	if !ok {
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	ap := a.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// Route is a net.PacketConn of a Mux for one server. It reads the
// datagrams that the Mux routes to it and writes to the socket.
//
// A server should take its connection IDs from NewConnectionID, see
// Mux for one that does not.
type Route struct {
	mux   *Mux
	index uint16
	queue chan quicPacket

	closeOnce sync.Once
	closed    chan struct{}
	deadline  deadline

	// learns is set once r wrote a connection ID that it made itself.
	learns int32
}

// NewConnectionID returns a new connection ID, of ConnectionIDLength
// bytes, that routes to r. It cannot be told from a random one by those
// who do not have the key of the Mux.
func (r *Route) NewConnectionID() ([]byte, error) {
	return r.mux.connectionID(r.index)
}

// ConnectionIDLen returns ConnectionIDLength.
func (r *Route) ConnectionIDLen() int {
	return ConnectionIDLength
}

func (r *Route) deliver(p quicPacket) {
	select {
	case <-r.closed:
	case r.queue <- p:
	default:
	}
}

// ReadFrom reads the next datagram routed to r. As with UDP, what does not
// fit in b is lost.
func (r *Route) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, _, addr, err := r.ReadMsg(b, nil)
	return n, addr, err
}

// ReadMsg is like ReadFrom, but also reads the control messages of the
// datagram into oob, as ReadMsgUDP of a *net.UDPConn does, if the socket
// of the Mux is one. Which control messages come is set on the socket,
// see RawConn. What does not fit in oob is lost.
func (r *Route) ReadMsg(b, oob []byte) (n, oobn, flags int, addr net.Addr, err error) {
	select {
	case <-r.closed:
		return 0, 0, 0, nil, net.ErrClosed
	case <-r.deadline.wait():
		return 0, 0, 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case p := <-r.queue:
		return copy(b, p.data), copy(oob, p.oob), p.flags, p.addr, nil
	case <-r.closed:
		return 0, 0, 0, nil, net.ErrClosed
	case <-r.mux.done:
		return 0, 0, 0, nil, net.ErrClosed
	case <-r.deadline.wait():
		return 0, 0, 0, nil, os.ErrDeadlineExceeded
	}
}

// WriteTo writes to the socket of the Mux.
func (r *Route) WriteTo(b []byte, addr net.Addr) (int, error) {
	if r.isClosed() {
		return 0, net.ErrClosed
	}
	r.mux.observe(r, b, addr)
	return r.mux.conn.WriteTo(b, addr)
}

// WriteMsg is like WriteTo, but also writes the control messages in oob,
// such as the ECN bits or the size of the segments, as WriteMsgUDP of
// a *net.UDPConn does. It fails with oob if the socket of the Mux is
// not one.
func (r *Route) WriteMsg(b, oob []byte, addr net.Addr) (n, oobn int, err error) {
	if r.isClosed() {
		return 0, 0, net.ErrClosed
	}
	r.mux.observe(r, b, addr)
	udpAddr, ok := addr.(*net.UDPAddr)
	if r.mux.msgConn == nil || !ok {
		if len(oob) > 0 {
			return 0, 0, errNoMsg
		}
		n, err := r.mux.conn.WriteTo(b, addr)
		return n, 0, err
	}
	return r.mux.msgConn.WriteMsgUDP(b, oob, udpAddr)
}

// RawConn returns the raw connection of the socket of the Mux, so that
// its options can be set, such as which control messages ReadMsg reads.
// The socket is shared: what is set is set for all routes, and it must not
// be read from or written to.
func (r *Route) RawConn() (syscall.RawConn, error) {
	if r.mux.msgConn == nil {
		return nil, errNoMsg
	}
	return r.mux.msgConn.SyscallConn()
}

// SetReadBuffer sets the size of the receive buffer of the socket of the
// Mux, which all routes share.
func (r *Route) SetReadBuffer(bytes int) error {
	if c, ok := r.mux.conn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(bytes)
	}
	return errNoMsg
}

// SetWriteBuffer sets the size of the send buffer of the socket of the
// Mux, which all routes share.
func (r *Route) SetWriteBuffer(bytes int) error {
	if c, ok := r.mux.conn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(bytes)
	}
	return errNoMsg
}

func (r *Route) isClosed() bool {
	select {
	case <-r.closed:
		return true
	default:
		return false
	}
}

// Close closes r, and drops what is routed to it. The socket stays open.
func (r *Route) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

// LocalAddr returns the address of the socket.
func (r *Route) LocalAddr() net.Addr {
	return r.mux.conn.LocalAddr()
}

// SetDeadline fails: a route has only a read deadline, see SetReadDeadline.
func (r *Route) SetDeadline(t time.Time) error {
	return errNoWriteDeadline
}

// SetReadDeadline sets the deadline of ReadFrom and ReadMsg.
func (r *Route) SetReadDeadline(t time.Time) error {
	r.deadline.set(t)
	return nil
}

// SetWriteDeadline fails: the socket is shared, so a route cannot set
// a deadline for its writes.
func (r *Route) SetWriteDeadline(t time.Time) error {
	return errNoWriteDeadline
}

// deadline is a channel that is closed once a time has come.
type deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		// The timer fired: wait for it to close cancel.
		<-d.cancel
	}
	d.timer = nil

	if d.cancel == nil || isClosedChan(d.cancel) {
		d.cancel = make(chan struct{})
	}
	if t.IsZero() {
		return
	}
	if dur := time.Until(t); dur > 0 {
		cancel := d.cancel
		d.timer = time.AfterFunc(dur, func() { close(cancel) })
		return
	}
	close(d.cancel)
}

func (d *deadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel == nil {
		d.cancel = make(chan struct{})
	}
	return d.cancel
}

func isClosedChan(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
