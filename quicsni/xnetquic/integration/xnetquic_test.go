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
	"testing"
	"time"

	"github.com/wzshiming/sni/quicsni"
	"github.com/wzshiming/sni/quicsni/xnetquic"
	"golang.org/x/net/quic"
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

func closeEndpoint(t *testing.T, ep *quic.Endpoint) {
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		ep.Close(ctx)
	})
}

// serve answers every line on the streams of ep with name, the line and
// the address of the client.
func serve(ep *quic.Endpoint, name string) {
	for {
		conn, err := ep.Accept(context.Background())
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
						fmt.Fprintf(stream, "%s %s %s\n", name, line[:len(line)-1], conn.RemoteAddr())
						stream.Flush()
					}
				}()
			}
		}()
	}
}

// ask sends line on a new stream of conn and returns the fields of the
// answer that serve gives.
func ask(t *testing.T, conn *quic.Conn, line string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := conn.NewStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetReadContext(ctx)
	stream.SetWriteContext(ctx)
	fmt.Fprintf(stream, "%s\n", line)
	if err := stream.Flush(); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(stream).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(got)
}

type setup struct {
	mux       *quicsni.Mux
	pool      *x509.CertPool
	serverTLS *tls.Config
	endpoints map[string]*quic.Endpoint
}

// newSetup serves a.test and b.test, and r.test with Retry, behind
// a Mux.
func newSetup(t *testing.T) *setup {
	cert, pool := certificate(t, "a.test", "b.test", "r.test", "direct.test")
	s := &setup{
		mux:       quicsni.NewMux(listenUDP(t)),
		pool:      pool,
		serverTLS: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13},
		endpoints: map[string]*quic.Endpoint{},
	}
	byHost := map[string]*quicsni.Route{}
	for _, name := range []string{"a.test", "b.test", "r.test"} {
		route := s.mux.NewRoute()
		byHost[name] = route
		ep, err := xnetquic.NewEndpoint(route, &quic.Config{TLSConfig: s.serverTLS, RequireAddressValidation: name == "r.test"})
		if err != nil {
			t.Fatal(err)
		}
		closeEndpoint(t, ep)
		s.endpoints[name] = ep
		go serve(ep, name)
	}
	go s.mux.Serve(func(host string) *quicsni.Route { return byHost[host] })
	t.Cleanup(func() { s.mux.Close() })
	return s
}

func (s *setup) clientConfig(host string) *quic.Config {
	return &quic.Config{TLSConfig: &tls.Config{ServerName: host, RootCAs: s.pool, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13}}
}

func dial(t *testing.T, ep *quic.Endpoint, addr string, config *quic.Config, timeout time.Duration) (*quic.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := ep.Dial(ctx, "udp", addr, config)
	if err == nil {
		t.Cleanup(func() { conn.Abort(nil) })
	}
	return conn, err
}

func TestQUICMux(t *testing.T) {
	s := newSetup(t)
	// One endpoint of the client talks to all servers, from one address,
	// so that the Mux has to tell them apart by connection ID.
	client, err := quic.Listen("udp", "127.0.0.1:0", nil)
	if err != nil {
		t.Skip(err)
	}
	closeEndpoint(t, client)

	var conns []*quic.Conn
	for _, host := range []string{"a.test", "b.test", "r.test"} {
		conn, err := dial(t, client, s.mux.LocalAddr().String(), s.clientConfig(host), 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		conns = append(conns, conn)
	}
	for i, host := range []string{"a.test", "b.test", "r.test"} {
		for _, line := range []string{"first", "second"} {
			got := ask(t, conns[i], line)
			want := []string{host, line, client.LocalAddr().String()}
			if strings.Join(got, " ") != strings.Join(want, " ") {
				t.Errorf("want %q, got %q", want, got)
			}
		}
	}

	if conn, err := dial(t, client, s.mux.LocalAddr().String(), s.clientConfig("c.test"), 500*time.Millisecond); err == nil {
		conn.Abort(nil)
		t.Error("want no server for c.test")
	}
}

// TestQUICMuxDial checks that an endpoint behind the Mux dials from
// its route.
func TestQUICMuxDial(t *testing.T) {
	s := newSetup(t)
	direct, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{TLSConfig: s.serverTLS})
	if err != nil {
		t.Skip(err)
	}
	closeEndpoint(t, direct)
	go serve(direct, "direct.test")

	conn, err := dial(t, s.endpoints["a.test"], direct.LocalAddr().String(), s.clientConfig("direct.test"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got := ask(t, conn, "dialed")
	want := []string{"direct.test", "dialed", s.mux.LocalAddr().String()}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("want %q, got %q", want, got)
	}
}
