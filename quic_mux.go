package sni

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// QUICConnectionIDLength is the length of the connection IDs that
// QUICRoute.NewConnectionID makes.
const QUICConnectionIDLength = 16

const (
	// quicRouteQueueLength is the number of datagrams that wait for a route
	// to read them. More are dropped, as a socket drops them.
	quicRouteQueueLength = 1024

	// maxQUICMuxSessions is the number of new connections that a QUICMux
	// keeps track of before it drops the datagrams of more.
	maxQUICMuxSessions = 4096

	// quicPendingTimeout is how long a QUICMux waits for the rest of
	// a ClientHello, and quicSessionTimeout how long it routes the
	// connection ID that the client chose. A client uses the connection
	// ID of the server once it has heard from it.
	quicPendingTimeout = 10 * time.Second
	quicSessionTimeout = 60 * time.Second
)

// QUICMux shares a UDP socket among QUIC servers in the same process by
// the host name that a client asks for, such as a quic.Transport of
// quic-go for each host.
//
// A server is given a QUICRoute as its net.PacketConn and must take its
// connection IDs from QUICRoute.NewConnectionID. The route is encrypted in
// those, so that QUICMux routes the packets of a connection by its
// connection ID and not by the address of the client: a client that
// changes its address, as QUIC lets it, stays with its server. A first
// datagram of a client is routed by the host name in its ClientHello.
type QUICMux struct {
	conn  net.PacketConn
	block cipher.Block
	done  chan struct{}

	mu     sync.RWMutex
	routes []*QUICRoute

	// sessions are the connections whose ClientHello was or is being read,
	// by the connection ID that the client chose. Only Serve uses them.
	sessions  map[string]*quicSession
	lastSweep time.Time
}

// quicSession is a connection by the connection ID that the client chose.
type quicSession struct {
	created time.Time
	// pending is set while the ClientHello is incomplete, and datagrams
	// holds what came of it so far.
	pending   bool
	datagrams []quicPacket
	// route is where the connection goes, or nil to drop it.
	route *QUICRoute
}

type quicPacket struct {
	data []byte
	addr net.Addr
}

// NewQUICMux returns a QUICMux that reads from conn once Serve is called.
func NewQUICMux(conn net.PacketConn) *QUICMux {
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("sni: no random key for the connection IDs: " + err.Error())
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	return &QUICMux{
		conn:     conn,
		block:    block,
		done:     make(chan struct{}),
		sessions: map[string]*quicSession{},
	}
}

// NewRoute returns a route of m for a server. It panics after 65536 routes.
func (m *QUICMux) NewRoute() *QUICRoute {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.routes) > 0xffff {
		panic("sni: too many routes")
	}
	r := &QUICRoute{
		mux:    m,
		index:  uint16(len(m.routes)),
		queue:  make(chan quicPacket, quicRouteQueueLength),
		closed: make(chan struct{}),
	}
	m.routes = append(m.routes, r)
	return r
}

// Serve reads datagrams from the socket and hands them to the routes,
// until reading fails, and returns that error. The routes cannot read
// after that.
//
// The route of a new connection is the one that route returns for the
// host name in the ClientHello, which is empty if it names none. If route
// returns nil, or the datagram is not one of a QUIC client, the datagrams
// of the connection are dropped. Serve waits for route, so it should not
// take long.
func (m *QUICMux) Serve(route func(host string) *QUICRoute) error {
	defer close(m.done)
	buf := make([]byte, maxDatagramLength)
	for {
		n, addr, err := m.conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		m.datagram(buf[:n], addr, route)
	}
}

// LocalAddr returns the address of the socket.
func (m *QUICMux) LocalAddr() net.Addr {
	return m.conn.LocalAddr()
}

// Close closes the socket, which ends Serve.
func (m *QUICMux) Close() error {
	return m.conn.Close()
}

func (m *QUICMux) datagram(b []byte, addr net.Addr, pick func(string) *QUICRoute) {
	if len(b) == 0 {
		return
	}
	if b[0]&0x80 == 0 {
		// A short header carries the connection ID of the server, of
		// which it does not tell the length.
		if len(b) >= 1+QUICConnectionIDLength {
			if r := m.routeOf(b[1 : 1+QUICConnectionIDLength]); r != nil {
				r.deliver(quicPacket{data: append([]byte{}, b...), addr: addr})
			}
		}
		return
	}

	// A long header: its version, then the destination connection ID.
	if len(b) < 6 {
		return
	}
	idLen := int(b[5])
	if idLen > quicMaxConnIDLength || len(b) < 6+idLen {
		return
	}
	id := b[6 : 6+idLen]
	p := quicPacket{data: append([]byte{}, b...), addr: addr}

	now := time.Now()
	if s := m.sessions[string(id)]; s != nil {
		switch {
		case s.pending:
			s.datagrams = append(s.datagrams, p)
			m.sniff(s, pick)
		case s.route != nil:
			s.route.deliver(p)
		}
		return
	}
	if r := m.routeOf(id); r != nil {
		r.deliver(p)
		return
	}

	if binary.BigEndian.Uint32(b[1:5]) == 0 {
		// A version negotiation packet comes from a server.
		return
	}
	m.sweep(now)
	if len(m.sessions) >= maxQUICMuxSessions {
		return
	}
	s := &quicSession{created: now, pending: true, datagrams: []quicPacket{p}}
	m.sessions[string(id)] = s
	m.sniff(s, pick)
}

// sniff reads the ClientHello from the datagrams of s once it is complete
// and routes them.
func (m *QUICMux) sniff(s *quicSession, pick func(string) *QUICRoute) {
	host, err := QUICHost(&quicPacketReader{packets: s.datagrams})
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return
	}
	s.pending = false
	if err == nil || errors.Is(err, ErrNotFound) {
		s.route = pick(host)
	}
	if s.route != nil {
		for _, p := range s.datagrams {
			s.route.deliver(p)
		}
	}
	s.datagrams = nil
}

// sweep forgets the sessions that are done, once a second.
func (m *QUICMux) sweep(now time.Time) {
	if now.Sub(m.lastSweep) < time.Second {
		return
	}
	m.lastSweep = now
	for id, s := range m.sessions {
		age := now.Sub(s.created)
		if age > quicSessionTimeout || (s.pending && age > quicPendingTimeout) {
			delete(m.sessions, id)
		}
	}
}

// connectionID returns a new connection ID of the route with index.
func (m *QUICMux) connectionID(index uint16) ([]byte, error) {
	var plain [QUICConnectionIDLength]byte
	binary.BigEndian.PutUint16(plain[:2], index)
	// The last four bytes stay zero, so that an ID that QUICMux did not
	// make is told apart, but by chance.
	if _, err := rand.Read(plain[2:12]); err != nil {
		return nil, err
	}
	id := make([]byte, QUICConnectionIDLength)
	m.block.Encrypt(id, plain[:])
	return id, nil
}

// routeOf returns the route whose connection ID id is, or nil.
func (m *QUICMux) routeOf(id []byte) *QUICRoute {
	if len(id) != QUICConnectionIDLength {
		return nil
	}
	var plain [QUICConnectionIDLength]byte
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

// quicPacketReader reads one packet a time, and then io.EOF.
type quicPacketReader struct {
	packets []quicPacket
}

func (r *quicPacketReader) Read(b []byte) (int, error) {
	if len(r.packets) == 0 {
		return 0, io.EOF
	}
	n := copy(b, r.packets[0].data)
	r.packets = r.packets[1:]
	return n, nil
}

// QUICRoute is a net.PacketConn of a QUICMux for one server. It reads the
// datagrams that the QUICMux routes to it and writes to the socket.
//
// The server must take its connection IDs from NewConnectionID.
type QUICRoute struct {
	mux   *QUICMux
	index uint16
	queue chan quicPacket

	closeOnce sync.Once
	closed    chan struct{}
	deadline  deadline
}

// NewConnectionID returns a new connection ID, of QUICConnectionIDLength
// bytes, that routes to r. It cannot be told from a random one by those
// who do not have the key of the QUICMux.
func (r *QUICRoute) NewConnectionID() ([]byte, error) {
	return r.mux.connectionID(r.index)
}

// ConnectionIDLen returns QUICConnectionIDLength.
func (r *QUICRoute) ConnectionIDLen() int {
	return QUICConnectionIDLength
}

func (r *QUICRoute) deliver(p quicPacket) {
	select {
	case <-r.closed:
	case r.queue <- p:
	default:
	}
}

// ReadFrom reads the next datagram routed to r. As with UDP, what does not
// fit in b is lost.
func (r *QUICRoute) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-r.closed:
		return 0, nil, net.ErrClosed
	case <-r.deadline.wait():
		return 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case p := <-r.queue:
		return copy(b, p.data), p.addr, nil
	case <-r.closed:
		return 0, nil, net.ErrClosed
	case <-r.mux.done:
		return 0, nil, net.ErrClosed
	case <-r.deadline.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// WriteTo writes to the socket of the QUICMux.
func (r *QUICRoute) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-r.closed:
		return 0, net.ErrClosed
	default:
	}
	return r.mux.conn.WriteTo(b, addr)
}

// Close closes r, and drops what is routed to it. The socket stays open.
func (r *QUICRoute) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

// LocalAddr returns the address of the socket.
func (r *QUICRoute) LocalAddr() net.Addr {
	return r.mux.conn.LocalAddr()
}

// SetDeadline sets the read deadline of r.
func (r *QUICRoute) SetDeadline(t time.Time) error {
	return r.SetReadDeadline(t)
}

// SetReadDeadline sets the deadline of ReadFrom.
func (r *QUICRoute) SetReadDeadline(t time.Time) error {
	r.deadline.set(t)
	return nil
}

// SetWriteDeadline does nothing: the socket is shared, and a write to it
// does not wait.
func (r *QUICRoute) SetWriteDeadline(t time.Time) error {
	return nil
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

	closed := isClosedChan(d.cancel)
	if d.cancel == nil || closed {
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
	if c == nil {
		return false
	}
	select {
	case <-c:
		return true
	default:
		return false
	}
}
