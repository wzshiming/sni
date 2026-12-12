// Package xnetquic puts the endpoints of golang.org/x/net/quic behind
// a quicsni.Mux, so that they share a UDP socket by host name.
//
//	mux := quicsni.NewMux(udpConn)
//	route := mux.NewRoute()
//	ep, err := xnetquic.NewEndpoint(route, &quic.Config{TLSConfig: tlsConf})
//	...
//	go mux.Serve(func(host string) *quicsni.Route { ... })
//
// An endpoint makes its own connection IDs, so the Mux learns them
// from what the endpoint writes, see quicsni.Mux. Retry and dialing work
// as on a socket. An endpoint does not follow a client to another address,
// and does not use the control messages of the socket, as it does not on
// any net.PacketConn but a *net.UDPConn.
//
// The package takes a route as a net.PacketConn, which *quicsni.Route is,
// and does not import quicsni: it works with any version of
// github.com/wzshiming/sni.
package xnetquic

import (
	"net"

	"golang.org/x/net/quic"
)

// NewEndpoint returns an endpoint that reads and writes through route,
// a route of a quicsni.Mux.
func NewEndpoint(route net.PacketConn, config *quic.Config) (*quic.Endpoint, error) {
	return quic.NewEndpoint(route, config)
}
