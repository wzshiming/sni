package sni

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
)

func TestTLSHost(t *testing.T) {
	// extensions that commonly surround server_name
	var (
		supportedVersions    = extension(43, []byte{2, 0x03, 0x04})
		alpn                 = extension(16, []byte{0, 3, 2, 'h', '2'})
		extendedMasterSecret = extension(23, nil)
		padding              = extension(21, make([]byte, 300))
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
			hello: clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org")}}),
			want:  "example.org",
		},
		{
			name: "server name after other extensions",
			hello: clientHello(helloSpec{extensions: [][]byte{
				supportedVersions, extendedMasterSecret, padding, alpn, serverNameExtension("example.org"),
			}}),
			want: "example.org",
		},
		{
			name: "server name before other extensions",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameExtension("example.org"), supportedVersions, extendedMasterSecret, padding, alpn,
			}}),
			want: "example.org",
		},
		{
			name: "with session id",
			hello: clientHello(helloSpec{
				sessionID:  make([]byte, 32),
				extensions: [][]byte{supportedVersions, serverNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name: "with the longest session id",
			hello: clientHello(helloSpec{
				sessionID:  make([]byte, 255),
				extensions: [][]byte{serverNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name: "many cipher suites",
			hello: clientHello(helloSpec{
				cipherSuites: 150,
				extensions:   [][]byte{serverNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name: "as many cipher suites as fit in a record",
			hello: clientHello(helloSpec{
				cipherSuites: 8000,
				extensions:   [][]byte{serverNameExtension("example.org")},
			}),
			want: "example.org",
		},
		{
			name:  "longest name",
			hello: clientHello(helloSpec{extensions: [][]byte{serverNameExtension(longName)}}),
			want:  longName,
		},
		{
			name:    "no server name extension",
			hello:   clientHello(helloSpec{extensions: [][]byte{supportedVersions, padding, alpn}}),
			wantErr: ErrNotFound,
		},
		{
			name:    "empty extensions",
			hello:   clientHello(helloSpec{}),
			wantErr: ErrNotFound,
		},
		{
			name:    "empty server name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("")}}),
			wantErr: ErrNotFound,
		},
		{
			name: "host name after a name of another type",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameListExtension(serverName(1, "other"), serverName(0, "example.org")),
			}}),
			want: "example.org",
		},
		{
			name: "host name after an empty name of another type",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameListExtension(serverName(1, ""), serverName(0, "example.org")),
			}}),
			want: "example.org",
		},
		{
			name: "first server name extension wins",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameExtension("example.org"), alpn, serverNameExtension("example.com"),
			}}),
			want: "example.org",
		},
		{
			name: "first host name wins",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameListExtension(serverName(0, "example.org"), serverName(0, "example.com")),
			}}),
			want: "example.org",
		},
		{
			name: "only names of another type",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameListExtension(serverName(1, "example.org"), serverName(2, "example.com")),
				extension(21, []byte{0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: ErrNotFound,
		},
		{
			name: "empty server name list",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameListExtension(),
				extension(21, []byte{0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: ErrNotFound,
		},
		{
			name: "empty server name extension",
			hello: clientHello(helloSpec{extensions: [][]byte{
				extension(0, nil),
				extension(21, []byte{0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: ErrNotFound,
		},
		{
			name: "host name longer than the list",
			hello: clientHello(helloSpec{extensions: [][]byte{
				extension(0, []byte{0, 5, 0, 0, 11, 'e', 'x'}),
				extension(0x616d, []byte{'e', '.', 'o', 'r', 'g'}),
			}}),
			wantErr: errAny,
		},
		{
			name: "host name too long",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameExtension(strings.Repeat("a", 256)),
			}}),
			wantErr: errAny,
		},
		{
			name:    "NUL in host name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org\x00.example.com")}}),
			wantErr: errAny,
		},
		{
			name:    "line break in host name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org\r\nX-Injected: 1")}}),
			wantErr: errAny,
		},
		{
			name:    "space in host name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org example.com")}}),
			wantErr: errAny,
		},
		{
			name:    "DEL in host name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org\x7f")}}),
			wantErr: errAny,
		},
		{
			name:    "slash in host name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org/.example.com")}}),
			wantErr: errAny,
		},
		{
			name:    "at sign in host name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.com@example.org")}}),
			wantErr: errAny,
		},
		{
			name:    "backslash in host name",
			hello:   clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org\\.example.com")}}),
			wantErr: errAny,
		},
		{
			name:  "host name with characters of a URI host",
			hello: clientHello(helloSpec{extensions: [][]byte{serverNameExtension("xn--bcher-kva.example_1-a~")}}),
			want:  "xn--bcher-kva.example_1-a~",
		},
		{
			name: "invalid host name is not skipped",
			hello: clientHello(helloSpec{extensions: [][]byte{
				serverNameListExtension(serverName(0, "bad name"), serverName(0, "example.org")),
			}}),
			wantErr: errAny,
		},
		{
			name:  "non-ASCII host name",
			hello: clientHello(helloSpec{extensions: [][]byte{serverNameExtension("b\xc3\xbccher.example")}}),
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
			wantErr: errAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TLSHost(bytes.NewReader(tt.hello))
			checkResult(t, got, err, tt.want, tt.wantErr)

			// The result must not depend on how the stream is chunked.
			got, err = TLSHost(iotest.OneByteReader(bytes.NewReader(tt.hello)))
			checkResult(t, got, err, tt.want, tt.wantErr)
		})
	}
}

// TestTLSHostNotTLS checks that input that is not TLS is rejected as soon as
// that can be told, without waiting for more data from the peer.
func TestTLSHostNotTLS(t *testing.T) {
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
			r := &blockingReader{r: strings.NewReader(tt.input)}
			got, err := TLSHost(r)
			checkResult(t, got, err, "", ErrNotTLS)
			if r.blocked {
				t.Errorf("waited for more data after %q", tt.input)
			}
			if want := tt.wantMessage; want != "" && err.Error() != want {
				t.Errorf("want message %q, got %q", want, err.Error())
			}
		})
	}
}

// blockingReader stands in for a connection whose peer has sent everything
// it is going to send and now waits for an answer: reading past the end of r
// would block forever. Read reports that case as an error and records it.
type blockingReader struct {
	r       io.Reader
	blocked bool
}

func (b *blockingReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.blocked = true
		return n, errors.New("read would block")
	}
	return n, err
}

// TestTLSHostNotClientHello checks that handshake messages other than
// ClientHello are rejected, whatever they contain.
func TestTLSHostNotClientHello(t *testing.T) {
	const handshakeTypeOffset = 5
	for _, typ := range []byte{0, 2, 4, 11, 0xff} {
		hello := clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org")}})
		hello[handshakeTypeOffset] = typ

		got, err := TLSHost(bytes.NewReader(hello))
		if err == nil {
			t.Errorf("handshake type %d: want error, got host %q", typ, got)
		}
		// It is TLS, only not the message that is expected.
		if errors.Is(err, ErrNotTLS) {
			t.Errorf("handshake type %d: want an error other than ErrNotTLS, got %v", typ, err)
		}
	}
}

// TestTLSHostRecordLength checks that nothing is read past the end of the
// record that holds the ClientHello.
func TestTLSHostRecordLength(t *testing.T) {
	serverName := serverNameExtension("example.org")
	withoutExtensions := clientHello(helloSpec{noExtensions: true})

	tests := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{
			name:    "no extensions",
			input:   withoutExtensions,
			wantErr: ErrNotFound,
		},
		{
			name:    "extensions after the end of the record",
			input:   append(append(append([]byte{}, withoutExtensions...), uint16Bytes(len(serverName))...), serverName...),
			wantErr: ErrNotFound,
		},
		{
			name: "extensions longer than the record",
			input: func() []byte {
				// the extensions claim to include what follows the record
				hello := clientHello(helloSpec{extensions: [][]byte{extension(21, make([]byte, 16))}})
				extensionsLength := hello[len(hello)-20-2:]
				copy(extensionsLength, uint16Bytes(20+len(serverName)))
				return append(hello, serverName...)
			}(),
			wantErr: errAny,
		},
		{
			name: "server name longer than the record",
			input: func() []byte {
				hello := clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example")}})
				nameLength := hello[len(hello)-len("example")-2:]
				copy(nameLength, uint16Bytes(len("example.org")))
				return append(hello, ".org"...)
			}(),
			wantErr: errAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TLSHost(bytes.NewReader(tt.input))
			checkResult(t, got, err, "", tt.wantErr)

			r := &blockingReader{r: bytes.NewReader(tt.input)}
			got, err = TLSHost(r)
			checkResult(t, got, err, "", tt.wantErr)
			if r.blocked {
				t.Error("waited for more data after the end of the input")
			}
		})
	}
}

// TestTLSHostReads checks how the stream is consumed: one read for the
// record header, one for the record, and nothing after the record.
func TestTLSHostReads(t *testing.T) {
	var extensions [][]byte
	for i := 0; i < 15; i++ {
		extensions = append(extensions, extension(0x1000+i, make([]byte, 8)))
	}
	extensions = append(extensions, serverNameExtension("example.org"), extension(21, make([]byte, 100)))
	hello := clientHello(helloSpec{extensions: extensions})
	stream := append(append([]byte{}, hello...), "data after the client hello"...)

	r := &readCounter{r: bytes.NewReader(stream)}
	got, err := TLSHost(r)
	checkResult(t, got, err, "example.org", nil)
	if r.calls != 2 {
		t.Errorf("want 2 calls of Read, got %d", r.calls)
	}
	if r.bytes != len(hello) {
		t.Errorf("want the %d bytes of the record read, got %d", len(hello), r.bytes)
	}
}

// TestTLSHostRecordTooLong checks that a record longer than TLS allows is
// rejected by its header.
func TestTLSHostRecordTooLong(t *testing.T) {
	header := append([]byte{0x16, 0x03, 0x01}, uint16Bytes(maxRecordLength+1)...)
	r := &blockingReader{r: bytes.NewReader(header)}
	got, err := TLSHost(r)
	checkResult(t, got, err, "", errAny)
	if r.blocked {
		t.Error("tried to read the record")
	}

	// the longest record is fine
	padded := func(n int) []byte {
		return clientHello(helloSpec{extensions: [][]byte{
			serverNameExtension("example.org"),
			extension(21, make([]byte, n)),
		}})
	}
	hello := padded(recordHeaderLength + maxRecordLength - len(padded(0)))
	if len(hello) != recordHeaderLength+maxRecordLength {
		t.Fatalf("want a record of %d bytes, got %d", maxRecordLength, len(hello)-recordHeaderLength)
	}
	got, err = TLSHost(bytes.NewReader(hello))
	checkResult(t, got, err, "example.org", nil)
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

// TestTLSHostTruncated checks that every incomplete ClientHello is an error.
func TestTLSHostTruncated(t *testing.T) {
	name := "example.org"
	hello := clientHello(helloSpec{
		sessionID:  make([]byte, 32),
		extensions: [][]byte{extension(23, nil), serverNameExtension(name)},
	})
	if !bytes.HasSuffix(hello, []byte(name)) {
		t.Fatal("the server name must be at the end of the hello")
	}
	for n := 0; n < len(hello); n++ {
		got, err := TLSHost(bytes.NewReader(hello[:n]))
		if err == nil {
			t.Fatalf("truncated to %d of %d bytes: want error, got host %q", n, len(hello), got)
		}
	}
}

// TestTLSHostClient checks the ClientHello sent by crypto/tls.
func TestTLSHostClient(t *testing.T) {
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
			got, err := TLSHost(server)
			server.Close()
			<-done

			checkResult(t, got, err, tt.want, nil)
		})
	}
}

// helloSpec describes the ClientHello built by clientHello.
type helloSpec struct {
	sessionID []byte
	// cipherSuites is the number of cipher suites, 2 if zero.
	cipherSuites int
	extensions   [][]byte
	// noExtensions leaves out the extensions block, length included.
	noExtensions bool
}

// clientHello returns a TLS record holding a ClientHello.
func clientHello(spec helloSpec) []byte {
	if spec.cipherSuites == 0 {
		spec.cipherSuites = 2
	}

	var body []byte
	body = append(body, 0x03, 0x03)          // legacy_version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, byte(len(spec.sessionID)))
	body = append(body, spec.sessionID...)
	body = append(body, uint16Bytes(spec.cipherSuites*2)...)
	for i := 0; i < spec.cipherSuites; i++ {
		body = append(body, uint16Bytes(0x1300+i)...)
	}
	body = append(body, 1, 0) // compression methods: null
	if !spec.noExtensions {
		extensions := bytes.Join(spec.extensions, nil)
		body = append(body, uint16Bytes(len(extensions))...)
		body = append(body, extensions...)
	}

	var handshake []byte
	handshake = append(handshake, 0x01) // client_hello
	handshake = append(handshake, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	handshake = append(handshake, body...)

	var record []byte
	record = append(record, 0x16, 0x03, 0x01) // handshake, legacy_record_version
	record = append(record, uint16Bytes(len(handshake))...)
	record = append(record, handshake...)
	return record
}

// extension returns a TLS extension.
func extension(typ int, data []byte) []byte {
	var ext []byte
	ext = append(ext, uint16Bytes(typ)...)
	ext = append(ext, uint16Bytes(len(data))...)
	ext = append(ext, data...)
	return ext
}

// serverNameExtension returns a server_name extension holding one host name.
func serverNameExtension(name string) []byte {
	return serverNameListExtension(serverName(0, name))
}

// serverNameListExtension returns a server_name extension holding the given
// entries, see serverName.
func serverNameListExtension(entries ...[]byte) []byte {
	list := bytes.Join(entries, nil)

	var data []byte
	data = append(data, uint16Bytes(len(list))...)
	data = append(data, list...)
	return extension(0, data)
}

// serverName returns an entry of the list in a server_name extension.
// nameType 0 is host_name.
func serverName(nameType byte, name string) []byte {
	var entry []byte
	entry = append(entry, nameType)
	entry = append(entry, uint16Bytes(len(name))...)
	entry = append(entry, name...)
	return entry
}

func uint16Bytes(n int) []byte {
	return []byte{byte(n >> 8), byte(n)}
}

// TestTLSHostFragmented checks a ClientHello that is spread over several
// records, split at every byte.
func TestTLSHostFragmented(t *testing.T) {
	hello := clientHello(helloSpec{
		sessionID:  make([]byte, 32),
		extensions: [][]byte{extension(23, nil), serverNameExtension("example.org"), extension(21, make([]byte, 8))},
	})
	message := hello[recordHeaderLength:]

	for i := 1; i < len(message); i++ {
		input := join(record(message[:i]), record(message[i:]))
		got, err := TLSHost(bytes.NewReader(input))
		checkResult(t, got, err, "example.org", nil)
	}

	// one byte per record
	var records [][]byte
	for i := range message {
		records = append(records, record(message[i:i+1]))
	}
	input := join(records...)
	r := &blockingReader{r: bytes.NewReader(append(input, "data after the client hello"...))}
	got, err := TLSHost(r)
	checkResult(t, got, err, "example.org", nil)
	if r.blocked {
		t.Error("read past the end of the client hello")
	}

	// nothing after the last record is read
	rc := &readCounter{r: bytes.NewReader(append(join(record(message[:10]), record(message[10:])), "more"...))}
	got, err = TLSHost(rc)
	checkResult(t, got, err, "example.org", nil)
	if want := 2*recordHeaderLength + len(message); rc.bytes != want {
		t.Errorf("want %d bytes read, got %d", want, rc.bytes)
	}
}

// TestTLSHostFragmentedClient checks the ClientHello of crypto/tls split
// into records of a few sizes.
func TestTLSHostFragmentedClient(t *testing.T) {
	hello := benchClientHello(t, "example.org")
	message := hello[recordHeaderLength:]
	for _, size := range []int{1, 3, 4, 5, 100, 512} {
		var records [][]byte
		for rest := message; len(rest) > 0; {
			n := size
			if n > len(rest) {
				n = len(rest)
			}
			records = append(records, record(rest[:n]))
			rest = rest[n:]
		}
		got, err := TLSHost(bytes.NewReader(join(records...)))
		if err != nil {
			t.Fatalf("records of %d bytes: %v", size, err)
		}
		if got != "example.org" {
			t.Fatalf("records of %d bytes: want %q, got %q", size, "example.org", got)
		}
	}
}

// TestTLSHostFragmentedInvalid checks records that must not follow the
// first part of a ClientHello.
func TestTLSHostFragmentedInvalid(t *testing.T) {
	hello := clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org")}})
	message := hello[recordHeaderLength:]
	first := record(message[:20])
	rest := message[20:]

	tests := []struct {
		name  string
		input []byte
	}{
		{name: "end of stream", input: first},
		{name: "truncated record header", input: join(first, []byte{0x16, 0x03})},
		{name: "truncated record", input: join(first, record(rest)[:10])},
		{name: "alert record", input: join(first, []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})},
		{name: "change cipher spec record", input: join(first, []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}, record(rest))},
		{name: "not version 3", input: join(first, []byte{0x16, 0x02, 0x00}, uint16Bytes(len(rest)), rest)},
		{name: "empty record", input: join(first, record(nil), record(rest))},
		{name: "record too long", input: join(first, []byte{0x16, 0x03, 0x03}, uint16Bytes(maxRecordLength+1))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TLSHost(bytes.NewReader(tt.input))
			checkResult(t, got, err, "", errAny)
			if errors.Is(err, ErrNotTLS) {
				t.Errorf("want an error other than ErrNotTLS, got %v", err)
			}
		})
	}
}

// TestTLSHostFragmentedType checks that a first record that does not start
// a ClientHello is rejected without waiting for the rest of the message.
func TestTLSHostFragmentedType(t *testing.T) {
	// a ServerHello that claims to be longer than its record
	input := record([]byte{0x02, 0x00, 0x01, 0x00})
	r := &blockingReader{r: bytes.NewReader(input)}
	got, err := TLSHost(r)
	checkResult(t, got, err, "", errAny)
	if r.blocked {
		t.Error("waited for the rest of a message that is not a client hello")
	}
}

// TestTLSHostClientHelloTooLong checks the limit on the length of
// a ClientHello that is put together from records.
func TestTLSHostClientHelloTooLong(t *testing.T) {
	// The handshake header claims more than the limit: rejected after the
	// first record.
	header := []byte{0x01, 0x01, 0x00, 0x00}
	r := &blockingReader{r: bytes.NewReader(record(header))}
	got, err := TLSHost(r)
	checkResult(t, got, err, "", errAny)
	if r.blocked {
		t.Error("waited for a client hello longer than the limit")
	}

	// The records add up to more than the limit: rejected before the
	// record that would exceed it is read.
	header = []byte{0x01, 0x00, 0xff, 0xff}
	full := make([]byte, maxRecordLength)
	input := join(record(header), record(full), record(full), record(full), []byte{0x16, 0x03, 0x03}, uint16Bytes(maxRecordLength))
	r = &blockingReader{r: bytes.NewReader(input)}
	got, err = TLSHost(r)
	checkResult(t, got, err, "", errAny)
	if r.blocked {
		t.Error("tried to read the record past the limit")
	}

	// The longest ClientHello is fine.
	padded := func(n int) []byte {
		return clientHello(helloSpec{extensions: [][]byte{
			serverNameExtension("example.org"),
			extension(21, make([]byte, n)),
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
		records = append(records, record(rest[:n]))
		rest = rest[n:]
	}
	got, err = TLSHost(bytes.NewReader(join(records...)))
	checkResult(t, got, err, "example.org", nil)
}

// TestTLSHostMessageShorterThanRecord checks that only the ClientHello is
// parsed when its record holds more than the message.
func TestTLSHostMessageShorterThanRecord(t *testing.T) {
	withoutExtensions := clientHello(helloSpec{noExtensions: true})[recordHeaderLength:]
	serverName := serverNameExtension("example.org")
	// The extensions follow the message in the same record.
	content := join(withoutExtensions, uint16Bytes(len(serverName)), serverName)
	got, err := TLSHost(bytes.NewReader(record(content)))
	checkResult(t, got, err, "", ErrNotFound)
}

// record returns a handshake record holding content.
func record(content []byte) []byte {
	return join([]byte{0x16, 0x03, 0x03}, uint16Bytes(len(content)), content)
}

// TestTLSHostCutAfterRecordHeader checks that a stream that ends after the
// header of a record is cut off, not at its end.
func TestTLSHostCutAfterRecordHeader(t *testing.T) {
	hello := clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org")}})
	got, err := TLSHost(bytes.NewReader(hello[:recordHeaderLength]))
	checkResult(t, got, err, "", io.ErrUnexpectedEOF)
}
