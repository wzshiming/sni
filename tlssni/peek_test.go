package tlssni

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"

	"github.com/wzshiming/sni"
	"github.com/wzshiming/sni/internal/testutil"
)

func TestPeekStream(t *testing.T) {
	hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}})
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	body := []byte("after the hello")

	tests := []struct {
		name    string
		peek    func(io.Reader) (string, []byte, error)
		data    []byte
		want    string
		wantErr error
	}{
		{name: "tls", peek: PeekHost, data: hello, want: "example.org"},
		{name: "tls of http", peek: PeekHost, data: request, wantErr: ErrNotTLS},
		{name: "tls without server name", peek: PeekHost, data: testutil.ClientHello(testutil.HelloSpec{}), wantErr: sni.ErrNotFound},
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
					testutil.CheckResult(t, got, err, tt.want, tt.wantErr)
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

func TestPeekHostExact(t *testing.T) {
	hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}})
	stream := append(append([]byte{}, hello...), "after the hello"...)
	got, peeked, err := PeekHost(bytes.NewReader(stream))
	testutil.CheckResult(t, got, err, "example.org", nil)
	if !bytes.Equal(peeked, hello) {
		t.Errorf("want the client hello %q, got %q", hello, peeked)
	}
}

func TestPeekNothingRead(t *testing.T) {
	got, peeked, err := PeekHost(bytes.NewReader(nil))
	testutil.CheckResult(t, got, err, "", testutil.ErrAny)
	if len(peeked) != 0 {
		t.Errorf("want no bytes, got %q", peeked)
	}
}

func TestPeekConnStream(t *testing.T) {
	hello := testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}})
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	body := []byte("after the hello")

	tests := []struct {
		name    string
		peek    func(net.Conn) (string, net.Conn, error)
		data    []byte
		want    string
		wantErr error
	}{
		{name: "tls", peek: PeekHostConn, data: hello, want: "example.org"},
		{name: "tls of http", peek: PeekHostConn, data: request, wantErr: ErrNotTLS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stream := append(append([]byte{}, tt.data...), body...)
			got, conn, err := tt.peek(testutil.Pipe(t, stream))
			testutil.CheckResult(t, got, err, tt.want, tt.wantErr)
			whole, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(whole, stream) {
				t.Errorf("want the stream %q, got %q", stream, whole)
			}
		})
	}
}
