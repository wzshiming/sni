package httpsni

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"

	"github.com/wzshiming/sni"
	"github.com/wzshiming/sni/internal/testutil"
	"github.com/wzshiming/sni/tlssni"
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
		{name: "http", peek: PeekHost, data: request, want: "example.com"},
		{name: "http of tls", peek: PeekHost, data: hello, wantErr: ErrNotHTTP},
		{name: "http without host", peek: PeekHost, data: []byte("GET / HTTP/1.1\r\n\r\n"), wantErr: sni.ErrNotFound},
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

func TestPeekChain(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	r := bytes.NewReader(request)
	_, peeked, err := tlssni.PeekHost(r)
	testutil.CheckResult(t, "", err, "", tlssni.ErrNotTLS)
	got, peeked, err := PeekHost(io.MultiReader(bytes.NewReader(peeked), r))
	testutil.CheckResult(t, got, err, "example.com", nil)
	if !bytes.Equal(peeked, request) {
		t.Errorf("want the request %q, got %q", request, peeked)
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
		{name: "http", peek: PeekHostConn, data: request, want: "example.com"},
		{name: "http of tls", peek: PeekHostConn, data: hello, wantErr: ErrNotHTTP},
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

func TestPeekConnChain(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nbody")
	_, conn, err := tlssni.PeekHostConn(testutil.Pipe(t, request))
	testutil.CheckResult(t, "", err, "", tlssni.ErrNotTLS)
	got, conn, err := PeekHostConn(conn)
	testutil.CheckResult(t, got, err, "example.com", nil)
	whole, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(whole, request) {
		t.Errorf("want the request %q, got %q", request, whole)
	}
}

func TestPeekConnSmallReads(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nbody")
	_, conn, err := PeekHostConn(testutil.Pipe(t, request))
	testutil.CheckResult(t, "", err, "", nil)
	var whole []byte
	p := make([]byte, 3)
	for {
		n, err := conn.Read(p)
		whole = append(whole, p[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(whole, request) {
		t.Errorf("want the request %q, got %q", request, whole)
	}
}
