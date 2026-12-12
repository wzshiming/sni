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
//
// If conn can close its sides apart, as a *net.TCPConn can, so can the
// connection returned, so that a proxy can pass on the end of a stream.
// Copying from or to it with io.Copy goes to conn once data is read, so
// that the copy of a *net.TCPConn is done by the kernel where it can be.
func Conn(conn net.Conn, data []byte) net.Conn {
	if len(data) == 0 {
		return conn
	}
	c := &streamConn{Conn: conn, data: data}
	if _, ok := conn.(closeWriter); ok {
		if _, ok := conn.(closeReader); ok {
			return &halfCloseConn{c}
		}
		return &closeWriteConn{c}
	}
	return c
}

type closeWriter interface {
	CloseWrite() error
}

type closeReader interface {
	CloseRead() error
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

// WriteTo writes the bytes that were given and then what is read from the
// connection to w, until the connection ends or fails. It lets io.Copy use
// the WriteTo of the connection, or the ReadFrom of w.
func (c *streamConn) WriteTo(w io.Writer) (int64, error) {
	c.mu.Lock()
	data := c.data
	c.data = nil
	c.mu.Unlock()

	var written int64
	if len(data) > 0 {
		n, err := w.Write(data)
		written = int64(n)
		if err != nil {
			// Keep what was not written for the next read.
			c.mu.Lock()
			c.data = append(data[n:len(data):len(data)], c.data...)
			c.mu.Unlock()
			return written, err
		}
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

// ReadFrom writes what is read from r to the connection. It lets io.Copy
// use the ReadFrom of the connection.
func (c *streamConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}

// closeWriteConn is a streamConn whose connection can close its writing
// side.
type closeWriteConn struct {
	*streamConn
}

func (c *closeWriteConn) CloseWrite() error {
	return c.Conn.(closeWriter).CloseWrite()
}

// halfCloseConn is a streamConn whose connection can close either side.
type halfCloseConn struct {
	*streamConn
}

func (c *halfCloseConn) CloseWrite() error {
	return c.Conn.(closeWriter).CloseWrite()
}

func (c *halfCloseConn) CloseRead() error {
	return c.Conn.(closeReader).CloseRead()
}
