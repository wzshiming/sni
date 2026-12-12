package tlssni

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/sni/internal/testutil"
)

func BenchmarkHost(b *testing.B) {
	hello := benchClientHello(b, "example.org")

	// crypto/tls sends server_name as the first extension.
	b.Run("server name first", func(b *testing.B) {
		testutil.BenchHost(b, Host, hello, "example.org")
	})
	// Clients that shuffle their extensions, as Chrome does, may send it last.
	b.Run("server name last", func(b *testing.B) {
		testutil.BenchHost(b, Host, benchServerNameLast(b, hello), "example.org")
	})
}

func BenchmarkHostNotTLS(b *testing.B) {
	testutil.BenchHost(b, Host, []byte(testutil.BenchRequest("")), "")
}

func benchClientHello(b testing.TB, serverName string) []byte {
	client, server := net.Pipe()
	defer server.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer client.Close()
		config := &tls.Config{ServerName: serverName, NextProtos: []string{"h2", "http/1.1"}}
		// The handshake fails once the server side is closed.
		tls.Client(client, config).Handshake()
	}()

	server.SetReadDeadline(time.Now().Add(10 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		b.Fatal(err)
	}
	record := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, record); err != nil {
		b.Fatal(err)
	}
	server.Close()
	<-done
	return append(header, record...)
}

func benchServerNameLast(b *testing.B, hello []byte) []byte {
	uint16At := func(i int) int {
		return int(hello[i])<<8 | int(hello[i+1])
	}

	// record header, handshake header, version, random
	i := 5 + 4 + 2 + 32
	i += 1 + int(hello[i]) // session id
	i += 2 + uint16At(i)   // cipher suites
	i += 1 + int(hello[i]) // compression methods
	i += 2                 // length of the extensions

	result := append([]byte{}, hello[:i]...)
	var serverName []byte
	for i < len(hello) {
		end := i + 4 + uint16At(i+2)
		if uint16At(i) == 0 {
			serverName = hello[i:end]
		} else {
			result = append(result, hello[i:end]...)
		}
		i = end
	}
	if serverName == nil || i != len(hello) {
		b.Fatal("unexpected layout of the client hello")
	}
	return append(result, serverName...)
}
