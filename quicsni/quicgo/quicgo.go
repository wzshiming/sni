// Package quicgo puts the servers of github.com/quic-go/quic-go behind
// a quicsni.Mux, so that they share a UDP socket by host name.
//
//	mux := quicsni.NewMux(udpConn)
//	tr := quicgo.NewTransport(mux.NewRoute())
//	ln, err := tr.Listen(tlsConf, quicConf)
//	...
//	go mux.Serve(func(host string) *quicsni.Route { ... })
//
// What quic-go does on a UDP socket it does on a route, as far as QUIC
// goes: connection migration of the client, Retry, 0-RTT, QUIC version 2,
// dialing, stateless resets and Transport.ReadNonQUICPacket, with
// quicsni.Mux.SetNonQUICRoute. If the socket is a *net.UDPConn, so do ECN,
// path MTU discovery, which needs the Don't Fragment bit, GSO and the
// choice of the local address on a socket that listens on all of them.
//
// Batches of datagrams are not read: the Mux reads one datagram at
// a time.
//
// The functions are generic over the type of the route, which has to
// satisfy Route, as *quicsni.Route does. The package does not import
// quicsni: it works with any version of github.com/wzshiming/sni whose
// Route has the methods.
package quicgo

import (
	"net"
	"syscall"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

// Route is the constraint on the type of a route: what this package needs
// of a route of a quicsni.Mux, which *quicsni.Route has.
type Route interface {
	net.PacketConn

	// NewConnectionID returns a new connection ID that routes to the
	// route, of ConnectionIDLen bytes.
	NewConnectionID() ([]byte, error)
	ConnectionIDLen() int

	// ReadMsg and WriteMsg read and write a datagram with its control
	// messages, as ReadMsgUDP and WriteMsgUDP of a *net.UDPConn do.
	ReadMsg(b, oob []byte) (n, oobn, flags int, addr net.Addr, err error)
	WriteMsg(b, oob []byte, addr net.Addr) (n, oobn int, err error)

	// RawConn returns the raw connection of the socket, or an error if
	// the socket is not a *net.UDPConn.
	RawConn() (syscall.RawConn, error)

	// SetReadBuffer and SetWriteBuffer set the sizes of the buffers of
	// the socket.
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
}

// NewTransport returns a transport that reads and writes through route
// and takes its connection IDs from it. Its other fields, such as
// StatelessResetKey or VerifySourceAddress, may be set before it is used.
func NewTransport[R Route](route R) *quic.Transport {
	return &quic.Transport{
		Conn:                  PacketConn(route),
		ConnectionIDGenerator: ConnectionIDGenerator(route),
	}
}

// PacketConn returns route as the Conn of a quic.Transport. If the socket
// of the Mux is a *net.UDPConn, it is a quic.OOBCapablePacketConn that
// reads and writes the control messages of the datagrams, so that quic-go
// uses them as it does on the socket.
func PacketConn[R Route](route R) net.PacketConn {
	if _, err := route.RawConn(); err != nil {
		return route
	}
	return oobConn{Route: route}
}

// oobConn is a route that quic-go takes for a *net.UDPConn.
type oobConn struct {
	Route
}

var _ quic.OOBCapablePacketConn = oobConn{}

func (c oobConn) SyscallConn() (syscall.RawConn, error) {
	return c.RawConn()
}

func (c oobConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	n, oobn, flags, a, err := c.ReadMsg(b, oob)
	addr, _ = a.(*net.UDPAddr)
	return n, oobn, flags, addr, err
}

func (c oobConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	return c.WriteMsg(b, oob, addr)
}

// ReadBatch reads one datagram into ms, so that quic-go does not read
// from the socket itself.
func (c oobConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 || len(ms[0].Buffers) == 0 {
		return 0, nil
	}
	m := &ms[0]
	n, oobn, msgFlags, addr, err := c.ReadMsg(m.Buffers[0], m.OOB)
	if err != nil {
		return 0, err
	}
	m.N, m.NN, m.Flags, m.Addr = n, oobn, msgFlags, addr
	return 1, nil
}

// ConnectionIDGenerator returns a generator of the connection IDs of
// route, for a quic.Transport that reads from route.
func ConnectionIDGenerator[R Route](route R) quic.ConnectionIDGenerator {
	return generator[R]{route}
}

type generator[R Route] struct {
	route R
}

func (g generator[R]) GenerateConnectionID() (quic.ConnectionID, error) {
	id, err := g.route.NewConnectionID()
	if err != nil {
		return quic.ConnectionID{}, err
	}
	return quic.ConnectionIDFromBytes(id), nil
}

func (g generator[R]) ConnectionIDLen() int {
	return g.route.ConnectionIDLen()
}
