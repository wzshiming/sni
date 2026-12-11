package sni

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// The benchmarks read from memory, so they measure the parsers and nothing
// else. On a connection every call of Read is a system call on top of that,
// which is why the number of calls is reported as reads/op.

func BenchmarkTLSHost(b *testing.B) {
	hello := benchClientHello(b, "example.org")

	// crypto/tls sends server_name as the first extension.
	b.Run("server name first", func(b *testing.B) {
		benchHost(b, TLSHost, hello, "example.org")
	})
	// Clients that shuffle their extensions, as Chrome does, may send it last.
	b.Run("server name last", func(b *testing.B) {
		benchHost(b, TLSHost, benchServerNameLast(b, hello), "example.org")
	})
}

// BenchmarkTLSHostNotTLS is the case of a port shared with other protocols,
// where TLSHost is asked about a connection that is not TLS.
func BenchmarkTLSHostNotTLS(b *testing.B) {
	benchHost(b, TLSHost, []byte(benchRequest("")), "")
}

func BenchmarkHTTPHost(b *testing.B) {
	// Most clients send the Host header first.
	b.Run("host first", func(b *testing.B) {
		request := benchRequest("Host: example.org\r\n")
		benchHost(b, HTTPHost, []byte(request), "example.org")
	})
	b.Run("host last", func(b *testing.B) {
		request := benchRequest("")
		request = strings.TrimSuffix(request, "\r\n") + "Host: example.org\r\n\r\n"
		benchHost(b, HTTPHost, []byte(request), "example.org")
	})
}

func BenchmarkQUICHost(b *testing.B) {
	// the sample packet of RFC 9001
	b.Run("one datagram", func(b *testing.B) {
		benchQUICHost(b, quicTestdata(b, "rfc9001.hex"), "example.com")
	})
	// Chrome, which sends a post-quantum key share and cuts its
	// ClientHello into pieces that it sends in a random order.
	b.Run("two datagrams", func(b *testing.B) {
		benchQUICHost(b, quicTestdata(b, "chrome.hex")[:2], "example.org")
	})
}

// BenchmarkQUICHostNotQUIC is the case of a port shared with other
// protocols, where QUICHost is asked about a datagram that is not QUIC.
func BenchmarkQUICHostNotQUIC(b *testing.B) {
	// most datagrams of other protocols are too small for an Initial packet
	b.Run("small datagram", func(b *testing.B) {
		benchQUICHost(b, [][]byte{make([]byte, 100)}, "")
	})
	b.Run("large datagram", func(b *testing.B) {
		benchQUICHost(b, [][]byte{make([]byte, quicMinInitialDatagram)}, "")
	})
	// a packet of a QUIC connection that is under way
	b.Run("short header", func(b *testing.B) {
		benchQUICHost(b, [][]byte{bytes.Repeat([]byte{0x40}, quicMinInitialDatagram)}, "")
	})
}

// benchQUICHost benchmarks QUICHost on a connection that the datagrams come
// from. An empty want means that it is expected to fail.
func benchQUICHost(b *testing.B, datagrams [][]byte, want string) {
	reader := &datagramReader{t: b, datagrams: datagrams}

	b.ReportAllocs()
	b.ResetTimer()
	reads := 0
	for i := 0; i < b.N; i++ {
		reader.reads = 0
		got, err := QUICHost(reader)
		if got != want || (err == nil) != (want != "") {
			b.Fatalf("want %q, got %q, %v", want, got, err)
		}
		reads += reader.reads
	}
	b.ReportMetric(float64(reads)/float64(b.N), "reads/op")
}

// benchHost benchmarks host on a stream that starts with data.
// An empty want means that host is expected to fail.
func benchHost(b *testing.B, host func(io.Reader) (string, error), data []byte, want string) {
	reader := bytes.NewReader(data)
	counter := &benchReader{r: reader}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader.Reset(data)
		got, err := host(counter)
		if got != want || (err == nil) != (want != "") {
			b.Fatalf("want %q, got %q, %v", want, got, err)
		}
	}
	b.ReportMetric(float64(counter.calls)/float64(b.N), "reads/op")
}

// benchReader counts the calls of Read.
type benchReader struct {
	r     io.Reader
	calls int
}

func (r *benchReader) Read(p []byte) (int, error) {
	r.calls++
	return r.r.Read(p)
}

// benchRequest returns the request of a browser with the given lines
// following the request line.
func benchRequest(first string) string {
	return "GET /index.html?id=123 HTTP/1.1\r\n" +
		first +
		"Connection: keep-alive\r\n" +
		"Cache-Control: max-age=0\r\n" +
		"Upgrade-Insecure-Requests: 1\r\n" +
		"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n" +
		"Referer: http://example.org/\r\n" +
		"Accept-Encoding: gzip, deflate\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Cookie: session=0123456789abcdef0123456789abcdef; theme=dark\r\n" +
		"\r\n"
}

// benchClientHello returns the record with the ClientHello that crypto/tls
// sends for serverName.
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

// benchServerNameLast returns a copy of the ClientHello with the server_name
// extension moved behind all other extensions.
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
