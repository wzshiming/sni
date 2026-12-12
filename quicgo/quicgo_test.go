package quicgo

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
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/wzshiming/sni"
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

// serve answers every line on the streams of ln with name, the line and
// the address of the client.
func serve(t *testing.T, ln *quic.Listener, name string) {
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			stream, err := conn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			r := bufio.NewReader(stream)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				fmt.Fprintf(stream, "%s %s %s\n", name, line[:len(line)-1], conn.RemoteAddr())
			}
		}()
	}
}

func TestQUICMux(t *testing.T) {
	cert, pool := certificate(t, "a.test", "b.test", "c.test")
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}}

	mux := sni.NewQUICMux(listenUDP(t))
	routes := map[string]*sni.QUICRoute{}
	for _, name := range []string{"a.test", "b.test"} {
		route := mux.NewRoute()
		routes[name] = route
		tr := NewTransport(route)
		t.Cleanup(func() { tr.Close() })
		ln, err := tr.Listen(serverTLS, nil)
		if err != nil {
			t.Fatal(err)
		}
		go serve(t, ln, name)
	}
	go mux.Serve(func(host string) *sni.QUICRoute { return routes[host] })
	t.Cleanup(func() { mux.Close() })

	clientUDP := listenUDP(t)
	client := &quic.Transport{Conn: clientUDP}
	t.Cleanup(func() { client.Close() })

	dial := func(host string, timeout time.Duration) (*quic.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return client.Dial(ctx, mux.LocalAddr(), &tls.Config{ServerName: host, RootCAs: pool, NextProtos: []string{alpn}}, nil)
	}

	for _, host := range []string{"a.test", "b.test"} {
		t.Run(host, func(t *testing.T) {
			conn, err := dial(host, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			stream, err := conn.OpenStreamSync(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			stream.SetDeadline(time.Now().Add(5 * time.Second))
			r := bufio.NewReader(stream)
			// ask asks until the server sees the client at from, as it
			// does once it has checked a new address.
			ask := func(line string, from net.Addr) {
				t.Helper()
				want := fmt.Sprintf("%s %s %s\n", host, line, from)
				var got string
				for i := 0; i < 20 && got != want; i++ {
					if i > 0 {
						time.Sleep(50 * time.Millisecond)
					}
					fmt.Fprintf(stream, "%s\n", line)
					var err error
					if got, err = r.ReadString('\n'); err != nil {
						t.Fatal(err)
					}
				}
				if got != want {
					t.Fatalf("want %q, got %q", want, got)
				}
			}
			ask("hello", clientUDP.LocalAddr())

			// The client moves to another address and stays with its
			// server.
			movedUDP := listenUDP(t)
			moved := &quic.Transport{Conn: movedUDP}
			defer moved.Close()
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
			ask("moved", movedUDP.LocalAddr())
		})
	}

	t.Run("unknown host", func(t *testing.T) {
		if conn, err := dial("c.test", 500*time.Millisecond); err == nil {
			conn.CloseWithError(0, "")
			t.Fatal("want no server for c.test")
		}
	})
}
