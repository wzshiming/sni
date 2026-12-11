package sni

import (
	"errors"
)

var (
	// ErrNotFound is returned when the request does not name a host.
	ErrNotFound = errors.New("not found")

	// ErrNotTLS is returned by TLSHost, possibly wrapped, when the stream
	// does not start with a TLS handshake record. Test for it with errors.Is.
	ErrNotTLS = errors.New("not a TLS handshake")

	// ErrNotHTTP is returned by HTTPHost, possibly wrapped, when the stream
	// does not start with an HTTP/1.x request line. Test for it with
	// errors.Is.
	ErrNotHTTP = errors.New("not an HTTP request")

	// ErrNotQUIC is returned by QUICHost, possibly wrapped, when the first
	// datagram does not hold an Initial packet of a QUIC client. Test for
	// it with errors.Is.
	ErrNotQUIC = errors.New("not a QUIC initial packet")
)
