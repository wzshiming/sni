// Package sni finds the host that a client asks for at the start of
// a connection, before the connection is handed on, to route it by host.
//
// The protocols are in the packages below:
//
//   - tlssni reads the server_name of a TLS ClientHello.
//   - httpsni reads the Host of an HTTP/1.x request.
//   - quicsni reads the server_name of a QUIC Initial packet, and shares
//     a UDP socket among QUIC servers by host with a Mux; quicsni/quicid
//     keeps the host of the connection IDs of servers, for a client that
//     carries its connection on from another address.
//
// The errors that the packages have in common are here.
package sni

import (
	"errors"
)

// ErrNotFound is returned when the request does not name a host.
var ErrNotFound = errors.New("not found")
