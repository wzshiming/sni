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
)
