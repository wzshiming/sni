// Package testutil holds what the tests of the protocols share.
package testutil

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
)

// ErrAny is used in test tables to accept any non-nil error.
var ErrAny = errors.New("any error")

func CheckResult(t *testing.T, got string, err error, want string, wantErr error) {
	t.Helper()
	switch {
	case wantErr == nil:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != want {
			t.Fatalf("want %q, got %q", want, got)
		}
	case err == nil:
		t.Fatalf("want error %v, got host %q", wantErr, got)
	case wantErr != ErrAny && !errors.Is(err, wantErr):
		t.Fatalf("want error %v, got %v", wantErr, err)
	case got != "":
		t.Fatalf("want empty host with error, got %q", got)
	}
}

// HelloSpec describes the ClientHello built by ClientHello.
type HelloSpec struct {
	SessionID []byte
	// CipherSuites is the number of cipher suites, 2 if zero.
	CipherSuites int
	Extensions   [][]byte
	// NoExtensions leaves out the extensions block, length included.
	NoExtensions bool
}

// ClientHello returns a TLS record holding a ClientHello.
func ClientHello(spec HelloSpec) []byte {
	if spec.CipherSuites == 0 {
		spec.CipherSuites = 2
	}

	var body []byte
	body = append(body, 0x03, 0x03)          // legacy_version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, byte(len(spec.SessionID)))
	body = append(body, spec.SessionID...)
	body = append(body, Uint16Bytes(spec.CipherSuites*2)...)
	for i := 0; i < spec.CipherSuites; i++ {
		body = append(body, Uint16Bytes(0x1300+i)...)
	}
	body = append(body, 1, 0) // compression methods: null
	if !spec.NoExtensions {
		extensions := bytes.Join(spec.Extensions, nil)
		body = append(body, Uint16Bytes(len(extensions))...)
		body = append(body, extensions...)
	}

	var handshake []byte
	handshake = append(handshake, 0x01) // client_hello
	handshake = append(handshake, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	handshake = append(handshake, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01) // handshake, legacy_record_version
	rec = append(rec, Uint16Bytes(len(handshake))...)
	rec = append(rec, handshake...)
	return rec
}

// Extension returns a TLS extension.
func Extension(typ int, data []byte) []byte {
	var ext []byte
	ext = append(ext, Uint16Bytes(typ)...)
	ext = append(ext, Uint16Bytes(len(data))...)
	ext = append(ext, data...)
	return ext
}

// ServerNameExtension returns a server_name extension holding one host name.
func ServerNameExtension(name string) []byte {
	return ServerNameListExtension(ServerName(0, name))
}

// ServerNameListExtension returns a server_name extension holding the given
// entries, see ServerName.
func ServerNameListExtension(entries ...[]byte) []byte {
	list := bytes.Join(entries, nil)

	var data []byte
	data = append(data, Uint16Bytes(len(list))...)
	data = append(data, list...)
	return Extension(0, data)
}

// ServerName returns an entry of the list in a server_name extension.
// nameType 0 is host_name.
func ServerName(nameType byte, name string) []byte {
	var entry []byte
	entry = append(entry, nameType)
	entry = append(entry, Uint16Bytes(len(name))...)
	entry = append(entry, name...)
	return entry
}

func Uint16Bytes(n int) []byte {
	return []byte{byte(n >> 8), byte(n)}
}

// Record returns a handshake record holding content.
func Record(content []byte) []byte {
	return Join([]byte{0x16, 0x03, 0x03}, Uint16Bytes(len(content)), content)
}

// Join returns the parts one after the other in a new slice.
func Join(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// BlockingReader stands in for a connection whose peer has sent everything
// it is going to send and now waits for an answer: reading past the end of r
// would block forever. Read reports that case as an error and records it.
type BlockingReader struct {
	R       io.Reader
	Blocked bool
}

func (b *BlockingReader) Read(p []byte) (int, error) {
	n, err := b.R.Read(p)
	if err == io.EOF {
		b.Blocked = true
		return n, errors.New("read would block")
	}
	return n, err
}

// Pipe returns the server end of a connection to which data was written
// and then closed.
func Pipe(t *testing.T, data []byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		client.Write(data)
		client.Close()
	}()
	t.Cleanup(func() { server.Close() })
	return server
}

// CheckFuzzHostChars checks that a host holds no white space, control
// characters or other characters that may not appear in a host, which no
// parser may report.
func CheckFuzzHostChars(t *testing.T, host string) {
	for i := 0; i < len(host); i++ {
		if c := host[i]; c <= ' ' || c == 0x7f || strings.IndexByte("\"#/<>?@\\^`{|}", c) >= 0 {
			t.Errorf("host %q contains the character %q", host, c)
			return
		}
	}
}

// FuzzHost runs a parser on data and checks what all parsers have in common.
func FuzzHost(t *testing.T, parse func(io.Reader) (string, error), data []byte) string {
	host, err := parse(bytes.NewReader(data))
	switch {
	case err != nil && host != "":
		t.Errorf("got both host %q and error %v", host, err)
	case err == nil && host == "":
		t.Errorf("got neither a host nor an error")
	case !bytes.Contains(data, []byte(host)):
		t.Errorf("host %q is not part of the input", host)
	}

	// A connection delivers the same bytes in pieces of any size.
	host2, err2 := parse(iotest.OneByteReader(bytes.NewReader(data)))
	if host2 != host || (err2 == nil) != (err == nil) {
		t.Errorf("read at once: %q, %v; read byte by byte: %q, %v", host, err, host2, err2)
	}
	return host
}

// FuzzClientHello is a minimal ClientHello for example.org.
var FuzzClientHello = []byte{
	0x16, 0x03, 0x01, 0x00, 0x43, // record: handshake, version, length
	0x01, 0x00, 0x00, 0x3f, // handshake: client_hello, length
	0x03, 0x03, // version
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, // random
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	0x00,                   // session id
	0x00, 0x02, 0x13, 0x01, // cipher suites
	0x01, 0x00, // compression methods
	0x00, 0x14, // extensions
	0x00, 0x00, 0x00, 0x10, // server_name
	0x00, 0x0e, // list of names
	0x00, 0x00, 0x0b, // host_name
	'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g',
}

// BenchHost benchmarks host on a stream that starts with data.
// An empty want means that host is expected to fail.
func BenchHost(b *testing.B, host func(io.Reader) (string, error), data []byte, want string) {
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

// BenchRequest returns the request of a browser with the given lines
// following the request line.
func BenchRequest(first string) string {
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
