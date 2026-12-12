package sni

import (
	"bytes"
	"io"
	"net"
	"testing"
)

// pipe returns the server end of a connection to which data was written
// and then closed.
func pipe(t *testing.T, data []byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		client.Write(data)
		client.Close()
	}()
	t.Cleanup(func() { server.Close() })
	return server
}

func TestPeekConnStream(t *testing.T) {
	hello := clientHello(helloSpec{extensions: [][]byte{serverNameExtension("example.org")}})
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	body := []byte("after the hello")

	tests := []struct {
		name    string
		peek    func(net.Conn) (string, net.Conn, error)
		data    []byte
		want    string
		wantErr error
	}{
		{name: "tls", peek: PeekTLSHostConn, data: hello, want: "example.org"},
		{name: "tls of http", peek: PeekTLSHostConn, data: request, wantErr: ErrNotTLS},
		{name: "http", peek: PeekHTTPHostConn, data: request, want: "example.com"},
		{name: "http of tls", peek: PeekHTTPHostConn, data: hello, wantErr: ErrNotHTTP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stream := append(append([]byte{}, tt.data...), body...)
			got, conn, err := tt.peek(pipe(t, stream))
			checkResult(t, got, err, tt.want, tt.wantErr)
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

// TestPeekConnChain checks that a connection that one parser rejects can
// be passed on to the next one.
func TestPeekConnChain(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nbody")
	_, conn, err := PeekTLSHostConn(pipe(t, request))
	checkResult(t, "", err, "", ErrNotTLS)
	got, conn, err := PeekHTTPHostConn(conn)
	checkResult(t, got, err, "example.com", nil)
	whole, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(whole, request) {
		t.Errorf("want the request %q, got %q", request, whole)
	}
}

// TestPeekConnSmallReads checks that the peeked bytes can be read in small
// parts.
func TestPeekConnSmallReads(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nbody")
	_, conn, err := PeekHTTPHostConn(pipe(t, request))
	checkResult(t, "", err, "", nil)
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
