package quicsni

import (
	"io"
)

// PeekHost is like Host, but also returns the datagrams that it read from
// r, in the order they came, so that they can be handed on to a QUIC
// server or a proxy before those that follow in r.
//
// The datagrams are returned even with an error, so that datagrams that
// are not QUIC can be passed to another handler.
func PeekHost(r io.Reader) (host string, datagrams [][]byte, err error) {
	rec := &datagramRecorder{r: r}
	host, err = Host(rec)
	return host, rec.datagrams, err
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
