package httpsni

import (
	"io"
	"net"

	"github.com/wzshiming/sni/internal/peek"
)

// PeekHost is like Host, but also returns the bytes that it read from r, so
// that the stream can be put together again and handed on whole, to an
// HTTP server or a proxy: the stream is those bytes followed by what is left
// in r, as in
//
//	io.MultiReader(bytes.NewReader(peeked), r)
//
// Host reads ahead of the headers, so the bytes may hold more than those.
//
// The bytes are returned even with an error, so that a stream that is not
// HTTP can be passed to another parser or another handler.
func PeekHost(r io.Reader) (host string, peeked []byte, err error) {
	rec := &peek.Recorder{R: r}
	host, err = Host(rec)
	return host, rec.Data, err
}

// PeekHostConn is like PeekHost, but takes a connection and returns it
// whole again: the returned connection reads first what Host read from
// conn, then the rest of conn. It writes to, closes and sets the deadlines
// of conn.
//
// The connection is returned even with an error, so that it can be handed
// to another parser or another handler.
//
// Host waits for as long as conn does: set a read deadline on conn first,
// and clear it afterwards.
func PeekHostConn(conn net.Conn) (host string, peeked net.Conn, err error) {
	host, data, err := PeekHost(conn)
	return host, peek.Conn(conn, data), err
}
