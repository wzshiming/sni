package integration

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/wzshiming/sni/quicsni"
	"github.com/wzshiming/sni/quicsni/quicgo"
)

const alpn = "sni-test"

func certificate(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		DNSNames:              hosts,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

type listener interface {
	Accept(context.Context) (*quic.Conn, error)
}

// serve answers every line on the streams of ln with name, the line and
// what the server knows of the connection.
func serve(ln listener, name string) {
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			for {
				stream, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go func() {
					r := bufio.NewReader(stream)
					for {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						state := conn.ConnectionState()
						fmt.Fprintf(stream, "%s %s %s gso=%t\n", name, line[:len(line)-1], conn.RemoteAddr(), state.GSO)
					}
				}()
			}
		}()
	}
}

// answer is what serve answers.
type answer struct {
	name, line, addr, gso string
}

// ask sends line on a new stream of conn until test is true of the
// answer, which serve gives.
func ask(t *testing.T, conn *quic.Conn, line string, test func(answer) bool) answer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(stream)
	var a answer
	for i := 0; i < 20; i++ {
		if i > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		fmt.Fprintf(stream, "%s\n", line)
		got, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(got)
		if len(f) != 4 {
			t.Fatalf("answer %q", got)
		}
		a = answer{f[0], f[1], f[2], f[3]}
		if test == nil || test(a) {
			return a
		}
	}
	t.Fatalf("answer %+v", a)
	return a
}

type setup struct {
	mux     *quicsni.Mux
	pool    *x509.CertPool
	retries atomic.Int32
	nonQUIC *quic.Transport
	routes  map[string]*quic.Transport
}

// newSetup serves a.test and b.test, and r.test with Retry, behind
// a Mux.
func newSetup(t *testing.T) *setup {
	cert, pool := certificate(t, "a.test", "b.test", "r.test", "direct.test")
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}}
	s := &setup{mux: quicsni.NewMux(listenUDP(t)), pool: pool, routes: map[string]*quic.Transport{}}

	byHost := map[string]*quicsni.Route{}
	for _, name := range []string{"a.test", "b.test", "r.test"} {
		route := s.mux.NewRoute()
		byHost[name] = route
		tr := quicgo.NewTransport(route)
		if name == "r.test" {
			tr.VerifySourceAddress = func(net.Addr) bool {
				s.retries.Add(1)
				return true
			}
		}
		s.routes[name] = tr
		t.Cleanup(func() { tr.Close() })
		ln, err := tr.ListenEarly(serverTLS, &quic.Config{Allow0RTT: true})
		if err != nil {
			t.Fatal(err)
		}
		go serve(ln, name)
	}

	route := s.mux.NewRoute()
	s.mux.SetNonQUICRoute(route)
	s.nonQUIC = quicgo.NewTransport(route)
	t.Cleanup(func() { s.nonQUIC.Close() })

	go s.mux.Serve(func(host string) *quicsni.Route { return byHost[host] })
	t.Cleanup(func() { s.mux.Close() })
	return s
}

func (s *setup) tlsConfig(host string) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: s.pool, NextProtos: []string{alpn}}
}

func dial(t *testing.T, tr *quic.Transport, addr net.Addr, tlsConf *tls.Config, conf *quic.Config) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, addr, tlsConf, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	return conn
}

func clientTransport(t *testing.T) (*quic.Transport, *net.UDPConn) {
	udp := listenUDP(t)
	tr := &quic.Transport{Conn: udp}
	t.Cleanup(func() { tr.Close() })
	return tr, udp
}

func TestQUICMux(t *testing.T) {
	s := newSetup(t)
	client, clientUDP := clientTransport(t)

	for _, host := range []string{"a.test", "b.test"} {
		t.Run(host, func(t *testing.T) {
			conn := dial(t, client, s.mux.LocalAddr(), s.tlsConfig(host), nil)
			a := ask(t, conn, "hello", nil)
			if a.name != host || a.addr != clientUDP.LocalAddr().String() {
				t.Fatalf("answer %+v", a)
			}

			// The client moves to another address and stays with its
			// server, which sees it there once it has checked it.
			moved, movedUDP := clientTransport(t)
			path, err := conn.AddPath(moved)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := path.Probe(ctx); err != nil {
				t.Fatal(err)
			}
			if err := path.Switch(); err != nil {
				t.Fatal(err)
			}
			ask(t, conn, "moved", func(a answer) bool {
				return a.name == host && a.addr == movedUDP.LocalAddr().String()
			})
		})
	}

	t.Run("unknown host", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if conn, err := client.Dial(ctx, s.mux.LocalAddr(), s.tlsConfig("c.test"), nil); err == nil {
			conn.CloseWithError(0, "")
			t.Fatal("want no server for c.test")
		}
	})
}

func TestQUICMuxVersion2(t *testing.T) {
	s := newSetup(t)
	client, _ := clientTransport(t)
	conn := dial(t, client, s.mux.LocalAddr(), s.tlsConfig("b.test"), &quic.Config{Versions: []quic.Version{quic.Version2}})
	if v := conn.ConnectionState().Version; v != quic.Version2 {
		t.Errorf("want version 2, got %v", v)
	}
	if a := ask(t, conn, "v2", nil); a.name != "b.test" {
		t.Errorf("answer %+v", a)
	}
}

func TestQUICMuxRetry(t *testing.T) {
	s := newSetup(t)
	client, _ := clientTransport(t)
	conn := dial(t, client, s.mux.LocalAddr(), s.tlsConfig("r.test"), nil)
	if a := ask(t, conn, "retry", nil); a.name != "r.test" {
		t.Errorf("answer %+v", a)
	}
	if s.retries.Load() == 0 {
		t.Error("want a Retry")
	}
}

func TestQUICMux0RTT(t *testing.T) {
	s := newSetup(t)
	client, _ := clientTransport(t)
	tlsConf := s.tlsConfig("a.test")
	tlsConf.ClientSessionCache = tls.NewLRUClientSessionCache(10)

	// The first connection brings a session ticket.
	conn := dial(t, client, s.mux.LocalAddr(), tlsConf, nil)
	ask(t, conn, "ticket", nil)
	conn.CloseWithError(0, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	early, err := client.DialEarly(ctx, s.mux.LocalAddr(), tlsConf, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer early.CloseWithError(0, "")
	if a := ask(t, early, "early", nil); a.name != "a.test" {
		t.Errorf("answer %+v", a)
	}
	if !early.ConnectionState().Used0RTT {
		t.Error("want 0-RTT")
	}
}

// TestQUICMuxDial checks that a server behind the Mux dials from its
// route, and that it uses GSO there when it does on its own socket.
func TestQUICMuxDial(t *testing.T) {
	s := newSetup(t)
	cert, pool := certificate(t, "direct.test")
	direct := &quic.Transport{Conn: listenUDP(t)}
	t.Cleanup(func() { direct.Close() })
	ln, err := direct.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go serve(ln, "direct.test")

	tlsConf := &tls.Config{ServerName: "direct.test", RootCAs: pool, NextProtos: []string{alpn}}
	conn := dial(t, s.routes["a.test"], ln.Addr(), tlsConf, nil)
	a := ask(t, conn, "dialed", nil)
	if a.name != "direct.test" || a.addr != s.mux.LocalAddr().String() {
		t.Errorf("answer %+v", a)
	}
	t.Logf("GSO: route %t, socket %s", conn.ConnectionState().GSO, a.gso)
	if got, want := conn.ConnectionState().GSO, a.gso == "gso=true"; got != want {
		t.Errorf("GSO is %t on the route and %t on a socket", got, want)
	}
}

func TestQUICMuxNonQUIC(t *testing.T) {
	s := newSetup(t)
	peer := listenUDP(t)
	stun := []byte{0x00, 0x01, 0x00, 0x00, 1, 2, 3, 4}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// quic-go drops the packets that it reads before ReadNonQUICPacket has
	// set itself up, and it starts to read in the call, so the packet is
	// sent until it comes through.
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			if _, err := peer.WriteTo(stun, s.mux.LocalAddr()); err != nil {
				t.Error(err)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	b := make([]byte, 100)
	n, addr, err := s.nonQUIC.ReadNonQUICPacket(ctx, b)
	cancel()
	<-sent
	if err != nil {
		t.Fatal(err)
	}
	if string(b[:n]) != string(stun) || addr.String() != peer.LocalAddr().String() {
		t.Errorf("want %x from %v, got %x from %v", stun, peer.LocalAddr(), b[:n], addr)
	}
	if _, err := s.nonQUIC.WriteTo([]byte("answer"), addr); err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := peer.ReadFrom(b); err != nil || string(b[:n]) != "answer" {
		t.Errorf("want the answer, got %q, %v", b[:n], err)
	}
}

// TestPacketConn checks that a route is taken for a UDP socket by quic-go
// only if the socket of the Mux is one.
func TestPacketConn(t *testing.T) {
	if _, ok := quicgo.PacketConn(quicsni.NewMux(listenUDP(t)).NewRoute()).(quic.OOBCapablePacketConn); !ok {
		t.Error("want an OOBCapablePacketConn on a UDP socket")
	}
	if _, ok := quicgo.PacketConn(quicsni.NewMux(packetConn{}).NewRoute()).(quic.OOBCapablePacketConn); ok {
		t.Error("want no OOBCapablePacketConn on another")
	}
}

type packetConn struct{ net.PacketConn }

// The functions take a *quicsni.Route without a conversion.
var (
	_ = quicgo.NewTransport[*quicsni.Route]
	_ = quicgo.PacketConn[*quicsni.Route]
	_ = quicgo.ConnectionIDGenerator[*quicsni.Route]
)
