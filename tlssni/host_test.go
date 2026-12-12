package tlssni

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/wzshiming/sni"
	"github.com/wzshiming/sni/internal/testutil"
)

func TestHost(t *testing.T) {
	// extensions that commonly surround server_name
	var (
		supportedVersions    = testutil.Extension(43, []byte{2, 0x03, 0x04})
		alpn                 = testutil.Extension(16, []byte{0, 3, 2, 'h', '2'})
		extendedMasterSecret = testutil.Extension(23, nil)
		padding              = testutil.Extension(21, make([]byte, 300))
	)
	longName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)

	tests := []struct {
		name  string
		hello []byte
		want  string
		// wantErr is matched with errors.Is; errAny matches any error.
		wantErr error
	}{
		{
			name:  "basic",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}}),
			want:  "example.org",
		},
		{
			name: "server name after other extensions",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				supportedVersions, extendedMasterSecret, padding, alpn, testutil.ServerNameExtension("example.org"),
			}}),
			want: "example.org",
		},
		{
			name: "server name before other extensions",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameExtension("example.org"), supportedVersions, extendedMasterSecret, padding, alpn,
			}}),
			want: "example.org",
		},
		{
			name: "with session id",
			hello: testutil.ClientHello(testutil.HelloSpec{
				SessionID:  make([]byte, 32),
				Extensions: [][]byte{supportedVersions, testutil.ServerNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name: "with the longest session id",
			hello: testutil.ClientHello(testutil.HelloSpec{
				SessionID:  make([]byte, 255),
				Extensions: [][]byte{testutil.ServerNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name: "many cipher suites",
			hello: testutil.ClientHello(testutil.HelloSpec{
				CipherSuites: 150,
				Extensions:   [][]byte{testutil.ServerNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name: "as many cipher suites as fit in a record",
			hello: testutil.ClientHello(testutil.HelloSpec{
				CipherSuites: 8000,
				Extensions:   [][]byte{testutil.ServerNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name:  "longest name",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension(longName)}}),
			want:  longName,
		},
		{
			name:    "no server name extension",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{supportedVersions, padding, alpn}}),
			wantErr: sni.ErrNotFound,
		},
		{
			name:    "empty extensions",
			hello:   testutil.ClientHello(testutil.HelloSpec{}),
			wantErr: sni.ErrNotFound,
		},
		{
			name:    "empty server name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("")}}),
			wantErr: sni.ErrNotFound,
		},
		{
			name: "host name after a name of another type",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameListExtension(testutil.ServerName(1, "other"), testutil.ServerName(0, "example.org")),
			}}),
			want: "example.org",
		},
		{
			name: "host name after an empty name of another type",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameListExtension(testutil.ServerName(1, ""), testutil.ServerName(0, "example.org")),
			}}),
			want: "example.org",
		},
		{
			name: "first server name extension wins",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameExtension("example.org"), alpn, testutil.ServerNameExtension("example.com"),
			}}),
			want: "example.org",
		},
		{
			name: "first host name wins",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameListExtension(testutil.ServerName(0, "example.org"), testutil.ServerName(0, "example.com")),
			}}),
			want: "example.org",
		},
		{
			name: "only names of another type",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameListExtension(testutil.ServerName(1, "example.org"), testutil.ServerName(2, "example.com")),
				testutil.Extension(21, []byte{0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: sni.ErrNotFound,
		},
		{
			name: "empty server name list",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameListExtension(),
				testutil.Extension(21, []byte{0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: sni.ErrNotFound,
		},
		{
			name: "empty server name extension",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.Extension(0, nil),
				testutil.Extension(21, []byte{0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: sni.ErrNotFound,
		},
		{
			name: "host name longer than the list",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.Extension(0, []byte{0, 5, 0, 0, 11, 'e', 'x'}),
				testutil.Extension(0x616d, []byte{'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: testutil.ErrAny,
		},
		{
			name: "host name too long",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameExtension(strings.Repeat("a", 256)),
			}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:    "NUL in host name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org\x00.example.com")}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:    "line break in host name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org\r\nX-Injected: 1")}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:    "space in host name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org example.com")}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:    "DEL in host name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org\x7f")}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:    "slash in host name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org/.example.com")}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:    "at sign in host name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.com@example.org")}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:    "backslash in host name",
			hello:   testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org\\.example.com")}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:  "host name with characters of a URI host",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("xn--bcher-kva.example_1-a~")}}),
			want:  "xn--bcher-kva.example_1-a~",
		},
		{
			name: "invalid host name is not skipped",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
				testutil.ServerNameListExtension(testutil.ServerName(0, "bad name"), testutil.ServerName(0, "example.org")),
			}}),
			wantErr: testutil.ErrAny,
		},
		{
			name:  "non-ASCII host name",
			hello: testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("b\xc3\xbccher.example")}}),
			want:  "b\xc3\xbccher.example",
		},
		{
			name:    "http request",
			hello:   []byte("GET / HTTP/1.1\r\nHost: example.org\r\nUser-Agent: test\r\n\r\n"),
			wantErr: ErrNotTLS,
		},
		{
			name:    "empty",
			hello:   nil,
			wantErr: testutil.ErrAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Host(bytes.NewReader(tt.hello))
			testutil.CheckResult(t, got, err, tt.want, tt.wantErr)

			// The result must not depend on how the stream is chunked.
			got, err = Host(iotest.OneByteReader(bytes.NewReader(tt.hello)))
			testutil.CheckResult(t, got, err, tt.want, tt.wantErr)
		})
	}
}

// TestHostNotTLS checks that input that is not TLS is rejected as soon as
// that can be told, without waiting for more data from the peer.
func TestHostNotTLS(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantMessage string
	}{
		{name: "short http request", input: "GET / HTTP/1.0\r\n\r\n", wantMessage: `not a TLS handshake: "GET /"`},
		{name: "long http request", input: "GET / HTTP/1.1\r\nHost: example.org\r\nUser-Agent: test\r\n\r\n"},
		{name: "socks5 greeting", input: "\x05\x01\x00"},
		{name: "single byte", input: "\x00"},
		{name: "tls alert record", input: "\x15\x03\x03\x00\x02\x02\x28"},
		{name: "handshake record of ssl 2", input: "\x16\x02\x00\x00\x10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &testutil.BlockingReader{R: strings.NewReader(tt.input)}
			got, err := Host(r)
			testutil.CheckResult(t, got, err, "", ErrNotTLS)
			if r.Blocked {
				t.Errorf("waited for more data after %q", tt.input)
			}
			if want := tt.wantMessage; want != "" && err.Error() != want {
				t.Errorf("want message %q, got %q", want, err.Error())
			}
		})
	}
}

// TestHostNotClientHello checks that handshake messages other than
// ClientHello are rejected, whatever they contain.
func TestHostNotClientHello(t *testing.T) {
	const handshakeTypeOffset = 5
	for _, typ := range []byte{0, 2, 4, 11, 0xff} {
		hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}})
		hello[handshakeTypeOffset] = typ

		got, err := Host(bytes.NewReader(hello))
		if err == nil {
			t.Errorf("handshake type %d: want error, got host %q", typ, got)
		}
		// It is TLS, only not the message that is expected.
		if errors.Is(err, ErrNotTLS) {
			t.Errorf("handshake type %d: want an error other than ErrNotTLS, got %v", typ, err)
		}
	}
}

// TestHostRecordLength checks that nothing is read past the end of the
// record that holds the ClientHello.
func TestHostRecordLength(t *testing.T) {
	serverName := testutil.ServerNameExtension("example.org")
	withoutExtensions := testutil.ClientHello(testutil.HelloSpec{NoExtensions: true})

	tests := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{
			name:    "no extensions",
			input:   withoutExtensions,
			wantErr: sni.ErrNotFound,
		},
		{
			name:    "extensions after the end of the record",
			input:   append(append(append([]byte{}, withoutExtensions...), testutil.Uint16Bytes(len(serverName))...), serverName...),
			wantErr: sni.ErrNotFound,
		},
		{
			name: "extensions longer than the record",
			input: func() []byte {
				// the extensions claim to include what follows the record
				hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.Extension(21, make([]byte, 16))}})
				extensionsLength := hello[len(hello)-20-2:]
				copy(extensionsLength, testutil.Uint16Bytes(20+len(serverName)))
				return append(hello, serverName...)
			}(),
			wantErr: testutil.ErrAny,
		},
		{
			name: "server name longer than the record",
			input: func() []byte {
				hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example")}})
				nameLength := hello[len(hello)-len("example")-2:]
				copy(nameLength, testutil.Uint16Bytes(len("example.org")))
				return append(hello, ".org"...)
			}(),
			wantErr: testutil.ErrAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Host(bytes.NewReader(tt.input))
			testutil.CheckResult(t, got, err, "", tt.wantErr)

			r := &testutil.BlockingReader{R: bytes.NewReader(tt.input)}
			got, err = Host(r)
			testutil.CheckResult(t, got, err, "", tt.wantErr)
			if r.Blocked {
				t.Error("waited for more data after the end of the input")
			}
		})
	}
}

// TestHostReads checks how the stream is consumed: one read for the
// record header, one for the record, and nothing after the record.
func TestHostReads(t *testing.T) {
	var extensions [][]byte
	for i := 0; i < 15; i++ {
		extensions = append(extensions, testutil.Extension(0x1000+i, make([]byte, 8)))
	}
	extensions = append(extensions, testutil.ServerNameExtension("example.org"), testutil.Extension(21, make([]byte, 100)))
	hello := testutil.ClientHello(testutil.HelloSpec{Extensions: extensions})
	stream := append(append([]byte{}, hello...), "data after the client hello"...)

	r := &readCounter{r: bytes.NewReader(stream)}
	got, err := Host(r)
	testutil.CheckResult(t, got, err, "example.org", nil)
	if r.calls != 2 {
		t.Errorf("want 2 calls of Read, got %d", r.calls)
	}
	if r.bytes != len(hello) {
		t.Errorf("want the %d bytes of the record read, got %d", len(hello), r.bytes)
	}
}

// TestHostRecordTooLong checks that a record longer than TLS allows is
// rejected by its header.
func TestHostRecordTooLong(t *testing.T) {
	header := append([]byte{0x16, 0x03, 0x01}, testutil.Uint16Bytes(maxRecordLength+1)...)
	r := &testutil.BlockingReader{R: bytes.NewReader(header)}
	got, err := Host(r)
	testutil.CheckResult(t, got, err, "", testutil.ErrAny)
	if r.Blocked {
		t.Error("tried to read the record")
	}

	// the longest record is fine
	padded := func(n int) []byte {
		return testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
			testutil.ServerNameExtension("example.org"),
			testutil.Extension(21, make([]byte, n)),
		}})
	}
	hello := padded(recordHeaderLength + maxRecordLength - len(padded(0)))
	if len(hello) != recordHeaderLength+maxRecordLength {
		t.Fatalf("want a record of %d bytes, got %d", maxRecordLength, len(hello)-recordHeaderLength)
	}
	got, err = Host(bytes.NewReader(hello))
	testutil.CheckResult(t, got, err, "example.org", nil)
}

// readCounter counts the calls of Read and the bytes they return.
type readCounter struct {
	r     io.Reader
	calls int
	bytes int
}

func (c *readCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.calls++
	c.bytes += n
	return n, err
}

// TestHostTruncated checks that every incomplete ClientHello is an error.
func TestHostTruncated(t *testing.T) {
	name := "example.org"
	hello := testutil.ClientHello(testutil.HelloSpec{
		SessionID:  make([]byte, 32),
		Extensions: [][]byte{testutil.Extension(23, nil), testutil.ServerNameExtension(name)},
	})
	if !bytes.HasSuffix(hello, []byte(name)) {
		t.Fatal("the server name must be at the end of the hello")
	}
	for n := 0; n < len(hello); n++ {
		got, err := Host(bytes.NewReader(hello[:n]))
		if err == nil {
			t.Fatalf("truncated to %d of %d bytes: want error, got host %q", n, len(hello), got)
		}
	}
}

// TestHostClient checks the ClientHello sent by crypto/tls.
func TestHostClient(t *testing.T) {
	tests := []struct {
		name   string
		config *tls.Config
		want   string
	}{
		{
			name:   "default",
			config: &tls.Config{ServerName: "example.org"},
			want:   "example.org",
		},
		{
			name:   "tls 1.2",
			config: &tls.Config{ServerName: "example.org", MaxVersion: tls.VersionTLS12},
			want:   "example.org",
		},
		{
			name:   "alpn",
			config: &tls.Config{ServerName: "example.org", NextProtos: []string{"h2", "http/1.1"}},
			want:   "example.org",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				defer client.Close()
				// The handshake fails once the server side is closed.
				tls.Client(client, tt.config).Handshake()
			}()

			server.SetReadDeadline(time.Now().Add(10 * time.Second))
			got, err := Host(server)
			server.Close()
			<-done

			testutil.CheckResult(t, got, err, tt.want, nil)
		})
	}
}

// TestHostFragmented checks a ClientHello that is spread over several
// records, split at every byte.
func TestHostFragmented(t *testing.T) {
	hello := testutil.ClientHello(testutil.HelloSpec{
		SessionID:  make([]byte, 32),
		Extensions: [][]byte{testutil.Extension(23, nil), testutil.ServerNameExtension("example.org"), testutil.Extension(21, make([]byte, 8))},
	})
	message := hello[recordHeaderLength:]

	for i := 1; i < len(message); i++ {
		input := testutil.Join(testutil.Record(message[:i]), testutil.Record(message[i:]))
		got, err := Host(bytes.NewReader(input))
		testutil.CheckResult(t, got, err, "example.org", nil)
	}

	// one byte per record
	var records [][]byte
	for i := range message {
		records = append(records, testutil.Record(message[i:i+1]))
	}
	input := testutil.Join(records...)
	r := &testutil.BlockingReader{R: bytes.NewReader(append(input, "data after the client hello"...))}
	got, err := Host(r)
	testutil.CheckResult(t, got, err, "example.org", nil)
	if r.Blocked {
		t.Error("read past the end of the client hello")
	}

	// nothing after the last record is read
	rc := &readCounter{r: bytes.NewReader(append(testutil.Join(testutil.Record(message[:10]), testutil.Record(message[10:])), "more"...))}
	got, err = Host(rc)
	testutil.CheckResult(t, got, err, "example.org", nil)
	if want := 2*recordHeaderLength + len(message); rc.bytes != want {
		t.Errorf("want %d bytes read, got %d", want, rc.bytes)
	}
}

// TestHostFragmentedClient checks the ClientHello of crypto/tls split
// into records of a few sizes.
func TestHostFragmentedClient(t *testing.T) {
	hello := benchClientHello(t, "example.org")
	message := hello[recordHeaderLength:]
	for _, size := range []int{1, 3, 4, 5, 100, 512} {
		var records [][]byte
		for rest := message; len(rest) > 0; {
			n := size
			if n > len(rest) {
				n = len(rest)
			}
			records = append(records, testutil.Record(rest[:n]))
			rest = rest[n:]
		}
		got, err := Host(bytes.NewReader(testutil.Join(records...)))
		if err != nil {
			t.Fatalf("records of %d bytes: %v", size, err)
		}
		if got != "example.org" {
			t.Fatalf("records of %d bytes: want %q, got %q", size, "example.org", got)
		}
	}
}

// TestHostFragmentedInvalid checks records that must not follow the
// first part of a ClientHello.
func TestHostFragmentedInvalid(t *testing.T) {
	hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}})
	message := hello[recordHeaderLength:]
	first := testutil.Record(message[:20])
	rest := message[20:]

	tests := []struct {
		name  string
		input []byte
	}{
		{name: "end of stream", input: first},
		{name: "truncated record header", input: testutil.Join(first, []byte{0x16, 0x03})},
		{name: "truncated record", input: testutil.Join(first, testutil.Record(rest)[:10])},
		{name: "alert record", input: testutil.Join(first, []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})},
		{name: "change cipher spec record", input: testutil.Join(first, []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}, testutil.Record(rest))},
		{name: "not version 3", input: testutil.Join(first, []byte{0x16, 0x02, 0x00}, testutil.Uint16Bytes(len(rest)), rest)},
		{name: "empty record", input: testutil.Join(first, testutil.Record(nil), testutil.Record(rest))},
		{name: "record too long", input: testutil.Join(first, []byte{0x16, 0x03, 0x03}, testutil.Uint16Bytes(maxRecordLength+1))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Host(bytes.NewReader(tt.input))
			testutil.CheckResult(t, got, err, "", testutil.ErrAny)
			if errors.Is(err, ErrNotTLS) {
				t.Errorf("want an error other than ErrNotTLS, got %v", err)
			}
		})
	}
}

// TestHostFragmentedType checks that a first record that does not start
// a ClientHello is rejected without waiting for the rest of the message.
func TestHostFragmentedType(t *testing.T) {
	// a ServerHello that claims to be longer than its record
	input := testutil.Record([]byte{0x02, 0x00, 0x01, 0x00})
	r := &testutil.BlockingReader{R: bytes.NewReader(input)}
	got, err := Host(r)
	testutil.CheckResult(t, got, err, "", testutil.ErrAny)
	if r.Blocked {
		t.Error("waited for the rest of a message that is not a client hello")
	}
}

// TestHostClientHelloTooLong checks the limit on the length of
// a ClientHello that is put together from records.
func TestHostClientHelloTooLong(t *testing.T) {
	// The handshake header claims more than the limit: rejected after the
	// first record.
	header := []byte{0x01, 0x01, 0x00, 0x00}
	r := &testutil.BlockingReader{R: bytes.NewReader(testutil.Record(header))}
	got, err := Host(r)
	testutil.CheckResult(t, got, err, "", testutil.ErrAny)
	if r.Blocked {
		t.Error("waited for a client hello longer than the limit")
	}

	// The records add up to more than the limit: rejected before the
	// record that would exceed it is read.
	header = []byte{0x01, 0x00, 0xff, 0xff}
	full := make([]byte, maxRecordLength)
	input := testutil.Join(testutil.Record(header), testutil.Record(full), testutil.Record(full), testutil.Record(full), []byte{0x16, 0x03, 0x03}, testutil.Uint16Bytes(maxRecordLength))
	r = &testutil.BlockingReader{R: bytes.NewReader(input)}
	got, err = Host(r)
	testutil.CheckResult(t, got, err, "", testutil.ErrAny)
	if r.Blocked {
		t.Error("tried to read the record past the limit")
	}

	// The longest ClientHello is fine.
	padded := func(n int) []byte {
		return testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{
			testutil.ServerNameExtension("example.org"),
			testutil.Extension(21, make([]byte, n)),
		}})[recordHeaderLength:]
	}
	message := padded(maxClientHelloLength - len(padded(0)))
	if len(message) != maxClientHelloLength {
		t.Fatalf("want a client hello of %d bytes, got %d", maxClientHelloLength, len(message))
	}
	var records [][]byte
	for rest := message; len(rest) > 0; {
		n := maxRecordLength
		if n > len(rest) {
			n = len(rest)
		}
		records = append(records, testutil.Record(rest[:n]))
		rest = rest[n:]
	}
	got, err = Host(bytes.NewReader(testutil.Join(records...)))
	testutil.CheckResult(t, got, err, "example.org", nil)
}

// TestHostMessageShorterThanRecord checks that only the ClientHello is
// parsed when its record holds more than the message.
func TestHostMessageShorterThanRecord(t *testing.T) {
	withoutExtensions := testutil.ClientHello(testutil.HelloSpec{NoExtensions: true})[recordHeaderLength:]
	serverName := testutil.ServerNameExtension("example.org")
	// The extensions follow the message in the same record.
	content := testutil.Join(withoutExtensions, testutil.Uint16Bytes(len(serverName)), serverName)
	got, err := Host(bytes.NewReader(testutil.Record(content)))
	testutil.CheckResult(t, got, err, "", sni.ErrNotFound)
}

// TestHostCutAfterRecordHeader checks that a stream that ends after the
// header of a record is cut off, not at its end.
func TestHostCutAfterRecordHeader(t *testing.T) {
	hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}})
	got, err := Host(bytes.NewReader(hello[:recordHeaderLength]))
	testutil.CheckResult(t, got, err, "", io.ErrUnexpectedEOF)
}
