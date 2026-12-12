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
