package sni

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
)

func TestPeekStream(t *testing.T) {
	hello := clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org")}})
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	body := []byte("after the hello")

	tests := []struct {
		name    string
		peek    func(io.Reader) (string, []byte, error)
		data    []byte
		want    string
		wantErr error
	}{
		{name: "tls", peek: PeekTLSHost, data: hello, want: "example.org"},
		{name: "tls of http", peek: PeekTLSHost, data: request, wantErr: ErrNotTLS},
		{name: "tls without server name", peek: PeekTLSHost, data: clientHello(helloSpec{}), wantErr: ErrNotFound},
		{name: "http", peek: PeekHTTPHost, data: request, want: "example.com"},
		{name: "http of tls", peek: PeekHTTPHost, data: hello, wantErr: ErrNotHTTP},
		{name: "http without host", peek: PeekHTTPHost, data: []byte("GET / HTTP/1.1\r\n\r\n"), wantErr: ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stream := append(append([]byte{}, tt.data...), body...)
			readers := map[string]func() io.Reader{
				"at once":      func() io.Reader { return bytes.NewReader(stream) },
				"byte by byte": func() io.Reader { return iotest.OneByteReader(bytes.NewReader(stream)) },
			}
			for name, reader := range readers {
				t.Run(name, func(t *testing.T) {
					r := reader()
					got, peeked, err := tt.peek(r)
					checkResult(t, got, err, tt.want, tt.wantErr)
					if len(peeked) == 0 {
						t.Error("no bytes returned")
					}
					rest, err := io.ReadAll(r)
					if err != nil {
						t.Fatal(err)
					}
					if whole := append(peeked, rest...); !bytes.Equal(whole, stream) {
						t.Errorf("want the stream %q, got %q", stream, whole)
					}
				})
			}
		})
	}
}

// TestPeekTLSHostExact checks that the bytes of a ClientHello are all that
// is read and returned.
func TestPeekTLSHostExact(t *testing.T) {
	hello := clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org")}})
	stream := append(append([]byte{}, hello...), "after the hello"...)
	got, peeked, err := PeekTLSHost(bytes.NewReader(stream))
	checkResult(t, got, err, "example.org", nil)
	if !bytes.Equal(peeked, hello) {
		t.Errorf("want the client hello %q, got %q", hello, peeked)
	}
}

// TestPeekChain checks that a stream that one parser rejects can be passed
// on to the next one.
func TestPeekChain(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	r := bytes.NewReader(request)
	_, peeked, err := PeekTLSHost(r)
	checkResult(t, "", err, "", ErrNotTLS)
	got, peeked, err := PeekHTTPHost(io.MultiReader(bytes.NewReader(peeked), r))
	checkResult(t, got, err, "example.com", nil)
	if !bytes.Equal(peeked, request) {
		t.Errorf("want the request %q, got %q", request, peeked)
	}
}

// TestPeekNothingRead checks that a stream that gave nothing gives no bytes.
func TestPeekNothingRead(t *testing.T) {
	got, peeked, err := PeekTLSHost(bytes.NewReader(nil))
	checkResult(t, got, err, "", errAny)
	if len(peeked) != 0 {
		t.Errorf("want no bytes, got %q", peeked)
	}
}

func TestPeekQUICHost(t *testing.T) {
	datagrams := quicTestdata(t, "chrome.hex")[:2]
	later := []byte("a later datagram")
	notQUIC := []byte("not quic")

	tests := []struct {
		name      string
		datagrams [][]byte
		want      string
		wantErr   error
		// read is the number of datagrams that QUICHost reads.
		read int
	}{
		{name: "client hello", datagrams: [][]byte{datagrams[0], datagrams[1], later}, want: "example.org", read: 2},
		{name: "not quic", datagrams: [][]byte{notQUIC, later}, wantErr: ErrNotQUIC, read: 1},
		{name: "empty datagram", datagrams: [][]byte{{}, later}, wantErr: ErrNotQUIC, read: 1},
		{name: "nothing", datagrams: nil, wantErr: errAny, read: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &datagramReader{t: t, datagrams: tt.datagrams}
			got, peeked, err := PeekQUICHost(r)
			checkResult(t, got, err, tt.want, tt.wantErr)
			if len(peeked) != tt.read || r.reads != tt.read {
				t.Fatalf("want %d datagrams, got %d of %d read", tt.read, len(peeked), r.reads)
			}
			for i, datagram := range peeked {
				if want := tt.datagrams[i]; !bytes.Equal(datagram, want) {
					t.Errorf("datagram %d: want %d bytes %.16q, got %d bytes %.16q", i, len(want), want, len(datagram), datagram)
				}
			}

			// What the parser read once can be parsed again.
			got2, err2 := quicHost(t, peeked...)
			if got2 != got || (err2 == nil) != (err == nil) {
				t.Errorf("first: %q, %v; again: %q, %v", got, err, got2, err2)
			}
		})
	}
}
