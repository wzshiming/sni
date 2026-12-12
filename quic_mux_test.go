package sni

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

func readRoute(t *testing.T, r *QUICRoute) ([]byte, net.Addr) {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, maxDatagramLength)
	n, addr, err := r.ReadFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n], addr
}

func TestQUICMux(t *testing.T) {
	datagrams := quicTestdata(t, "chrome.hex")[:2]

	mux := NewQUICMux(listenUDP(t))
	a, b := mux.NewRoute(), mux.NewRoute()
	served := make(chan error, 1)
	go func() {
		served <- mux.Serve(func(host string) *QUICRoute {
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

	// A datagram that is not QUIC goes nowhere.
	send(client, bytes.Repeat([]byte{0xc0}, 1200))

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
	if len(id) != QUICConnectionIDLength {
		t.Fatalf("want an ID of %d bytes, got %d", QUICConnectionIDLength, len(id))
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

	// A deadline that passed ends a read.
	a.SetReadDeadline(time.Now())
	if _, _, err := a.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("want the deadline exceeded, got %v", err)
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

func TestQUICMuxConnectionIDs(t *testing.T) {
	mux := NewQUICMux(nil)
	routes := []*QUICRoute{mux.NewRoute(), mux.NewRoute(), mux.NewRoute()}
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
	if r := mux.routeOf(bytes.Repeat([]byte{1}, QUICConnectionIDLength)); r != nil {
		t.Error("a connection ID of another routes")
	}
	other, _ := NewQUICMux(nil).NewRoute().NewConnectionID()
	if r := mux.routeOf(other); r != nil {
		t.Error("a connection ID of another mux routes")
	}
}
