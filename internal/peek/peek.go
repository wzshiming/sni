// Package peek keeps what a parser read from a stream, so that the stream
// can be handed on whole.
package peek

import (
	"io"
	"net"
	"sync"
)

// Recorder keeps a copy of what is read from a stream.
type Recorder struct {
	R    io.Reader
	Data []byte
}

func (rec *Recorder) Read(p []byte) (int, error) {
	n, err := rec.R.Read(p)
	rec.Data = append(rec.Data, p[:n]...)
	return n, err
}

// Conn returns a connection that reads data before what is left in conn.
func Conn(conn net.Conn, data []byte) net.Conn {
	if len(data) == 0 {
		return conn
	}
	return &streamConn{Conn: conn, data: data}
}

// streamConn is a connection that reads the bytes it was given before those
// of its connection.
type streamConn struct {
	net.Conn
	mu   sync.Mutex
	data []byte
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
