package sni

import (
	"io"
)

// PeekTLSHost is like TLSHost, but also returns the bytes that it read from
// r, so that the stream can be put together again and handed on whole, to
// a TLS server or a proxy: the stream is those bytes followed by what is
// left in r, as in
//
//	io.MultiReader(bytes.NewReader(peeked), r)
//
// The bytes are returned even with an error, so that a stream that is not
// TLS can be passed to another parser or another handler.
func PeekTLSHost(r io.Reader) (host string, peeked []byte, err error) {
	rec := &streamRecorder{r: r}
	host, err = TLSHost(rec)
	return host, rec.data, err
}

// PeekHTTPHost is like HTTPHost, but also returns the bytes that it read
// from r, see PeekTLSHost. HTTPHost reads ahead of the headers, so the bytes
// may hold more than those.
//
// The bytes are returned even with an error.
func PeekHTTPHost(r io.Reader) (host string, peeked []byte, err error) {
	rec := &streamRecorder{r: r}
	host, err = HTTPHost(rec)
	return host, rec.data, err
}

// PeekQUICHost is like QUICHost, but also returns the datagrams that it
// read from r, in the order they came, so that they can be handed on to
// a QUIC server or a proxy before those that follow in r.
//
// The datagrams are returned even with an error.
func PeekQUICHost(r io.Reader) (host string, datagrams [][]byte, err error) {
	rec := &datagramRecorder{r: r}
	host, err = QUICHost(rec)
	return host, rec.datagrams, err
}

// streamRecorder keeps a copy of what is read from a stream.
type streamRecorder struct {
	r    io.Reader
	data []byte
}

func (rec *streamRecorder) Read(p []byte) (int, error) {
	n, err := rec.r.Read(p)
	rec.data = append(rec.data, p[:n]...)
	return n, err
}

// datagramRecorder keeps a copy of every datagram read from a connection.
type datagramRecorder struct {
	r         io.Reader
	datagrams [][]byte
}

func (rec *datagramRecorder) Read(p []byte) (int, error) {
	n, err := rec.r.Read(p)
	// An empty datagram is a datagram too, but a failed read is none.
	if n > 0 || err == nil {
		rec.datagrams = append(rec.datagrams, append([]byte{}, p[:n]...))
	}
	return n, err
}
