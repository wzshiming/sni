// Package quicgo puts the servers of github.com/quic-go/quic-go behind
// a sni.QUICMux, so that they share a UDP socket by host name.
//
//	mux := sni.NewQUICMux(udpConn)
//	tr := quicgo.NewTransport(mux.NewRoute())
//	ln, err := tr.Listen(tlsConf, quicConf)
//	...
//	go mux.Serve(func(host string) *sni.QUICRoute { ... })
package quicgo

import (
	"github.com/quic-go/quic-go"
	"github.com/wzshiming/sni"
)

// NewTransport returns a transport that reads and writes through route
// and takes its connection IDs from it.
func NewTransport(route *sni.QUICRoute) *quic.Transport {
	return &quic.Transport{
		Conn:                  route,
		ConnectionIDGenerator: ConnectionIDGenerator(route),
	}
}

// ConnectionIDGenerator returns a generator of the connection IDs of
// route, for a quic.Transport that reads from route.
func ConnectionIDGenerator(route *sni.QUICRoute) quic.ConnectionIDGenerator {
	return generator{route}
}

type generator struct {
	route *sni.QUICRoute
}

func (g generator) GenerateConnectionID() (quic.ConnectionID, error) {
	id, err := g.route.NewConnectionID()
	if err != nil {
		return quic.ConnectionID{}, err
	}
	return quic.ConnectionIDFromBytes(id), nil
}

func (g generator) ConnectionIDLen() int {
	return g.route.ConnectionIDLen()
}
