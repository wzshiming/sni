package sni

import (
	"net"
	"sync"
)

// PeekTLSHostConn is like PeekTLSHost, but takes a connection and returns
// it whole again: the returned connection reads first what TLSHost read
// from conn, then the rest of conn. It writes to, closes and sets the
// deadlines of conn.
//
// The connection is returned even with an error, so that it can be handed
// to another parser or another handler.
//
// TLSHost waits for as long as conn does: set a read deadline on conn
// first, and clear it afterwards.
func PeekTLSHostConn(conn net.Conn) (host string, peeked net.Conn, err error) {
	host, data, err := PeekTLSHost(conn)
	return host, newStreamConn(conn, data), err
}

// PeekHTTPHostConn is like PeekHTTPHost, but takes a connection and returns
// it whole again, see PeekTLSHostConn.
func PeekHTTPHostConn(conn net.Conn) (host string, peeked net.Conn, err error) {
	host, data, err := PeekHTTPHost(conn)
	return host, newStreamConn(conn, data), err
}

// PeekQUICHostConn is like PeekQUICHost, but takes a connection and returns
// it whole again: each call of Read on the returned connection returns one
// of the datagrams that QUICHost read from conn, in the order they came,
// and then reads from conn. As with UDP, what of a datagram does not fit in
// the buffer is lost. It writes to, closes and sets the deadlines of conn.
//
// Every call of Read on conn has to return one datagram of the same client,
// as it does on a *net.UDPConn that was dialed, or on a connection of one
// client that a server took apart from its socket. A *net.UDPConn that
// listens, or any other net.PacketConn, gives the datagrams of all clients
// and is not one.
//
// The connection is returned even with an error. QUICHost waits for as long
// as conn does: set a read deadline on conn first, and clear it afterwards.
func PeekQUICHostConn(conn net.Conn) (host string, peeked net.Conn, err error) {
	host, datagrams, err := PeekQUICHost(conn)
	return host, newDatagramConn(conn, datagrams), err
}

// streamConn is a connection that reads the bytes it was given before those
// of its connection.
type streamConn struct {
	net.Conn
	mu   sync.Mutex
	data []byte
}

func newStreamConn(conn net.Conn, data []byte) net.Conn {
	if len(data) == 0 {
		return conn
	}
	return &streamConn{Conn: conn, data: data}
}

func (c *streamConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.data) == 0 || len(p) == 0 {
		c.mu.Unlock()
		return c.Conn.Read(p)
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	if len(c.data) == 0 {
		c.data = nil
	}
	c.mu.Unlock()
	return n, nil
}

// datagramConn is a connection that reads the datagrams it was given before
// those of its connection.
type datagramConn struct {
	net.Conn
	mu        sync.Mutex
	datagrams [][]byte
}

func newDatagramConn(conn net.Conn, datagrams [][]byte) net.Conn {
	if len(datagrams) == 0 {
		return conn
	}
	return &datagramConn{Conn: conn, datagrams: datagrams}
}

func (c *datagramConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.datagrams) == 0 {
		c.mu.Unlock()
		return c.Conn.Read(p)
	}
	n := copy(p, c.datagrams[0])
	c.datagrams[0] = nil
	c.datagrams = c.datagrams[1:]
	c.mu.Unlock()
	return n, nil
}
