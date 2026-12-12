// Package xnetquic puts the endpoints of golang.org/x/net/quic behind
// a sni.QUICMux, so that they share a UDP socket by host name.
//
//	mux := sni.NewQUICMux(udpConn)
//	route := mux.NewRoute()
//	ep, err := xnetquic.NewEndpoint(route, &quic.Config{TLSConfig: tlsConf})
//	...
//	go mux.Serve(func(host string) *sni.QUICRoute { ... })
//
// An endpoint makes its own connection IDs, so the QUICMux learns them
// from what the endpoint writes, see sni.QUICMux. Retry and dialing work
// as on a socket. An endpoint does not follow a client to another address,
// and does not use the control messages of the socket, as it does not on
// any net.PacketConn but a *net.UDPConn.
package xnetquic

import (
	"github.com/wzshiming/sni"
	"golang.org/x/net/quic"
)

// NewEndpoint returns an endpoint that reads and writes through route.
func NewEndpoint(route *sni.QUICRoute, config *quic.Config) (*quic.Endpoint, error) {
	return quic.NewEndpoint(route, config)
}
