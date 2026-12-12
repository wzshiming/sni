package quicsni

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func readRoute(t *testing.T, r *Route) ([]byte, net.Addr) {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, maxDatagramLength)
	n, addr, err := r.ReadFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n], addr
}

func TestMux(t *testing.T) {
	datagrams := quicTestdata(t, "chrome.hex")[:2]

	mux := NewMux(listenUDP(t))
	a, b := mux.NewRoute(), mux.NewRoute()
	served := make(chan error, 1)
	go func() {
		served <- mux.Serve(func(host string) *Route {
			switch host {
			case "example.org":
				return a
			case "b.example":
				return b
			}
			return nil
		})
	}()

	client := listenUDP(t)
	send := func(from *net.UDPConn, data []byte) {
		t.Helper()
		if _, err := from.WriteTo(data, mux.conn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}

	// A datagram that is not QUIC goes nowhere yet.
	send(client, []byte{0x00, 0x01, 0x00, 0x00})

	// The ClientHello comes in two datagrams, and goes to the route of
	// its host.
	for _, d := range datagrams {
		send(client, d)
	}
	for i, want := range datagrams {
		got, addr := readRoute(t, a)
		if !bytes.Equal(got, want) {
			t.Fatalf("datagram %d: want %d bytes, got %d", i, len(want), len(got))
		}
		if addr.String() != client.LocalAddr().String() {
			t.Errorf("datagram %d: want it from %v, got %v", i, client.LocalAddr(), addr)
		}
	}

	// A short header with a connection ID of b goes to b, from wherever
	// the client is now.
	id, err := b.NewConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != ConnectionIDLength {
		t.Fatalf("want an ID of %d bytes, got %d", ConnectionIDLength, len(id))
	}
	random := append([]byte{0x40}, bytes.Repeat([]byte{7}, 40)...)
	send(client, random)
	short := append(append([]byte{0x40}, id...), "short"...)
	moved := listenUDP(t)
	send(moved, short)
	got, addr := readRoute(t, b)
	if !bytes.Equal(got, short) {
		t.Errorf("want the short packet, got %q", got)
	}
	if addr.String() != moved.LocalAddr().String() {
		t.Errorf("want it from %v, got %v", moved.LocalAddr(), addr)
	}

	// A long header with a connection ID of a goes to a.
	id, _ = a.NewConnectionID()
	long := append(append([]byte{0xe0, 0, 0, 0, 1, byte(len(id))}, id...), 0)
	send(client, long)
	if got, _ := readRoute(t, a); !bytes.Equal(got, long) {
		t.Errorf("want the long packet, got %q", got)
	}

	// A route writes to the socket.
	if _, err := a.WriteTo([]byte("answer"), client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 100)
	n, _, err := client.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "answer" {
		t.Errorf("want the answer, got %q, %v", buf[:n], err)
	}

	// A deadline that passed ends a read. A route has no write deadline.
	a.SetReadDeadline(time.Now())
	if _, _, err := a.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("want the deadline exceeded, got %v", err)
	}
	if err := a.SetWriteDeadline(time.Now()); err == nil {
		t.Error("want no write deadline")
	}
	if err := a.SetDeadline(time.Now()); err == nil {
		t.Error("want no deadline")
	}

	// Datagrams that are not QUIC go to their route once it is set.
	mux.SetNonQUICRoute(b)
	stun := []byte{0x00, 0x01, 0x00, 0x00, 1, 2, 3, 4}
	send(client, stun)
	if got, _ := readRoute(t, b); !bytes.Equal(got, stun) {
		t.Errorf("want the datagram that is not QUIC, got %q", got)
	}

	mux.Close()
	if err := <-served; err == nil {
		t.Error("Serve returned no error")
	}
	b.SetReadDeadline(time.Time{})
	if _, _, err := b.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Errorf("want closed, got %v", err)
	}
}

func TestMuxConnectionIDs(t *testing.T) {
	mux := NewMux(nil)
	routes := []*Route{mux.NewRoute(), mux.NewRoute(), mux.NewRoute()}
	seen := map[string]bool{}
	for _, r := range routes {
		for i := 0; i < 100; i++ {
			id, err := r.NewConnectionID()
			if err != nil {
				t.Fatal(err)
			}
			if seen[string(id)] {
				t.Fatalf("connection ID %x made twice", id)
			}
			seen[string(id)] = true
			if got := mux.routeOf(id); got != r {
				t.Fatalf("connection ID %x routes to %v, want %v", id, got, r)
			}
		}
	}
	if r := mux.routeOf(bytes.Repeat([]byte{1}, ConnectionIDLength)); r != nil {
		t.Error("a connection ID of another routes")
	}
	other, _ := NewMux(nil).NewRoute().NewConnectionID()
	if r := mux.routeOf(other); r != nil {
		t.Error("a connection ID of another mux routes")
	}
}

func TestMuxVersionNegotiation(t *testing.T) {
	mux := NewMux(listenUDP(t))
	go mux.Serve(func(string) *Route { return nil })
	defer mux.Close()
	client := listenUDP(t)

	dst := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22}
	src := []byte{0xa, 0xb, 0xc}
	packet := append([]byte{0xc0, 0x1a, 0x2a, 0x3a, 0x4a, byte(len(dst))}, dst...)
	packet = append(append(packet, byte(len(src))), src...)

	// A datagram too short to start a connection is not answered.
	if _, err := client.WriteTo(packet, mux.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	padded := append(append([]byte{}, packet...), make([]byte, 1200-len(packet))...)
	if _, err := client.WriteTo(padded, mux.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := buf[:n]
	want := append([]byte{0, 0, 0, 0, byte(len(src))}, src...)
	want = append(append(want, byte(len(dst))), dst...)
	want = append(want, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf)
	if got[0]&0xc0 != 0xc0 || !bytes.Equal(got[1:], want) {
		t.Errorf("want a version negotiation packet %x, got %x", want, got)
	}

	client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, err := client.ReadFrom(buf); err == nil {
		t.Errorf("want one answer, got another %x", buf[:n])
	}
}

// TestMuxLearnedIDs checks the routes of servers that make their own
// connection IDs.
func TestMuxLearnedIDs(t *testing.T) {
	mux := NewMux(listenUDP(t))
	l, m := mux.NewRoute(), mux.NewRoute()
	go mux.Serve(func(string) *Route { return nil })
	defer mux.Close()

	client := listenUDP(t)
	other := listenUDP(t)
	send := func(data []byte) {
		t.Helper()
		if _, err := client.WriteTo(data, mux.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	// expect checks that data goes to want, and to no other route, by
	// sending data and then a marker that goes to want.
	marker, _ := l.NewConnectionID()
	expect := func(want *Route, data []byte) {
		t.Helper()
		send(data)
		if want == nil {
			want = l
			data = append([]byte{0x40}, marker...)
			send(data)
		}
		got, _ := readRoute(t, want)
		if !bytes.Equal(got, data) {
			t.Fatalf("want %x, got %x", data, got)
		}
	}
	answer := func(r *Route, id []byte) {
		t.Helper()
		long := append([]byte{0xc0, 0, 0, 0, 1, 4, 9, 9, 9, 9, byte(len(id))}, id...)
		if _, err := r.WriteTo(long, client.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		if _, err := r.WriteTo(long, other.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}

	x := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	answer(l, x)
	expect(l, append([]byte{0x41}, append(x, "short"...)...))
	expect(l, append([]byte{0xe0, 0, 0, 0, 1, 8}, append(x, 0)...))
	// An ID that l sent encrypted goes by the address.
	unknown := append([]byte{0x41}, bytes.Repeat([]byte{0xee}, 20)...)
	expect(l, unknown)

	// Once m talks to the client too, the address is not enough.
	y := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	answer(m, y)
	expect(m, append([]byte{0x41}, append(y, "short"...)...))
	expect(l, append([]byte{0x41}, append(x, "short"...)...))
	expect(nil, unknown)
}

// TestMuxIncomplete checks that a Mux reads a ClientHello as its datagrams
// come, in any order, and gives up on one that is not complete after as
// many datagrams as Host reads.
func TestMuxIncomplete(t *testing.T) {
	chrome := quicTestdata(t, "chrome.hex")
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	_, dcid, _, _ := parseLongHeader(chrome[0])

	mux := NewMux(nil)
	route := mux.NewRoute()
	picked := 0
	pick := func(host string) *Route {
		picked++
		if host != "example.org" {
			t.Errorf("want example.org, got %q", host)
		}
		return route
	}

	// the parts of the ClientHello in reverse order
	mux.datagram(quicPacket{data: chrome[1], addr: addr}, pick)
	if s := mux.sessions[string(dcid)]; s == nil || s.sniffer == nil || picked != 0 {
		t.Fatal("want the session to wait for the rest of the ClientHello")
	}
	mux.datagram(quicPacket{data: chrome[0], addr: addr}, pick)
	if s := mux.sessions[string(dcid)]; s.sniffer != nil || s.route != route || picked != 1 {
		t.Fatal("want the session routed")
	}
	if len(route.queue) != 2 {
		t.Fatalf("want 2 datagrams routed, got %d", len(route.queue))
	}

	// A ClientHello whose second part never comes.
	mux = NewMux(nil)
	for i := 0; i < maxQUICDatagrams; i++ {
		if s := mux.sessions[string(dcid)]; i > 0 && s.sniffer == nil {
			t.Fatalf("gave up after %d datagrams", i)
		}
		mux.datagram(quicPacket{data: chrome[0], addr: addr}, pick)
	}
	if s := mux.sessions[string(dcid)]; s.sniffer != nil || s.route != nil || s.datagrams != nil {
		t.Fatalf("want the session dropped after %d datagrams", maxQUICDatagrams)
	}

	// A pending session that times out gives its sniffer back.
	mux = NewMux(nil)
	mux.datagram(quicPacket{data: chrome[0], addr: addr}, pick)
	mux.sweep(time.Now().Add(quicPendingTimeout + time.Second))
	if len(mux.sessions) != 0 {
		t.Fatal("want the pending session forgotten")
	}
}

// TestMuxSessionLimits checks that a Mux makes room for new connections
// by giving up on those that waited the longest, rather than dropping the
// new ones.
func TestMuxSessionLimits(t *testing.T) {
	hello := quicClientHello("example.org")
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	dcid := func(i int) []byte {
		return []byte{0xd0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)}
	}
	// the first part of a ClientHello, and the rest of it
	first := func(i int) []byte {
		return quicInitial(quicSpec{dcid: dcid(i), payload: quicCrypto(0, hello[:20])})
	}
	rest := func(i int) []byte {
		return quicInitial(quicSpec{dcid: dcid(i), packetNumber: 1, payload: quicCrypto(20, hello[20:])})
	}
	whole := func(i int) []byte {
		return quicInitial(quicSpec{dcid: dcid(i), payload: quicCrypto(0, hello)})
	}

	mux := NewMux(nil)
	mux.maxPending, mux.maxRouted = 4, 4
	route := mux.NewRoute()
	pick := func(string) *Route { return route }
	send := func(b []byte) {
		mux.datagram(quicPacket{data: b, addr: addr}, pick)
	}
	state := func(i int) string {
		switch s := mux.sessions[string(dcid(i))]; {
		case s == nil:
			return "forgotten"
		case s.sniffer != nil:
			return "pending"
		case s.route == route:
			return "routed"
		}
		return "dropped"
	}

	// More connections wait for their ClientHello than a Mux keeps.
	for i := 0; i < 5; i++ {
		send(first(i))
	}
	if got := state(0); got != "forgotten" {
		t.Fatalf("want the oldest pending session forgotten, it is %s", got)
	}
	for i := 1; i < 5; i++ {
		if got := state(i); got != "pending" {
			t.Fatalf("want session %d pending, it is %s", i, got)
		}
	}

	// A pending session that completes is routed and makes room.
	send(rest(1))
	if got := state(1); got != "routed" {
		t.Fatalf("want session 1 routed, it is %s", got)
	}
	send(first(5))
	for i := 2; i < 6; i++ {
		if got := state(i); got != "pending" {
			t.Fatalf("want session %d pending, it is %s", i, got)
		}
	}

	// More connections are routed than a Mux keeps.
	for i := 10; i < 14; i++ {
		send(whole(i))
	}
	if got := state(1); got != "forgotten" {
		t.Fatalf("want the oldest routed session forgotten, it is %s", got)
	}
	for i := 10; i < 14; i++ {
		if got := state(i); got != "routed" {
			t.Fatalf("want session %d routed, it is %s", i, got)
		}
	}
	// A client of a forgotten session that sends its ClientHello again
	// is routed again.
	send(whole(1))
	if got := state(1); got != "routed" {
		t.Fatalf("want session 1 routed again, it is %s", got)
	}

	// Pending sessions time out before routed ones.
	mux.sweep(time.Now().Add(quicPendingTimeout + time.Second))
	for i := 2; i < 6; i++ {
		if got := state(i); got != "forgotten" {
			t.Fatalf("want pending session %d forgotten, it is %s", i, got)
		}
	}
	if got := state(13); got != "routed" {
		t.Fatalf("want session 13 still routed, it is %s", got)
	}
	mux.sweep(time.Now().Add(quicSessionTimeout + 2*time.Second))
	if len(mux.sessions) != 0 || mux.pending.len() != 0 || mux.routed.len() != 0 {
		t.Fatalf("want all sessions forgotten, %d are left", len(mux.sessions))
	}
}

// TestSessionQueue checks that a queue keeps its order as it is
// compacted.
func TestSessionQueue(t *testing.T) {
	var q sessionQueue
	next, want := 0, 0
	for round := 0; round < 10; round++ {
		for i := 0; i < 1500; i++ {
			q.push(&quicSession{id: string(rune(next))})
			next++
		}
		for i := 0; i < 1000; i++ {
			if s := q.pop(); s.id != string(rune(want)) {
				t.Fatalf("want session %d, got %q", want, s.id)
			}
			want++
		}
	}
	if q.len() != next-want || q.front().id != string(rune(want)) {
		t.Fatal("want the rest of the sessions in order")
	}
	if cap(q.items) > 4*q.len() {
		t.Fatalf("want the queue compacted, it holds %d in %d", q.len(), cap(q.items))
	}
}

// TestMuxCloseWithoutServe checks that the routes stop reading once the
// Mux is closed, also if Serve never ran.
func TestMuxCloseWithoutServe(t *testing.T) {
	mux := NewMux(listenUDP(t))
	route := mux.NewRoute()
	result := make(chan error, 1)
	go func() {
		_, _, err := route.ReadFrom(make([]byte, 1500))
		result <- err
	}()
	time.Sleep(10 * time.Millisecond)
	mux.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("want net.ErrClosed, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom still blocks after Close")
	}
	// Closing again, and serving the closed socket, are fine.
	mux.Close()
	if err := mux.Serve(func(string) *Route { return route }); err == nil {
		t.Fatal("want Serve to fail on a closed socket")
	}
}
