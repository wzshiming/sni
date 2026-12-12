package sni

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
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

func TestPeekQUICHostConn(t *testing.T) {
	datagrams := quicTestdata(t, "chrome.hex")[:2]
	later := []byte("a later datagram")

	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer server.Close()
	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// One client sends to the listener, so all it reads is from the client.
	conn := server

	sent := [][]byte{datagrams[0], datagrams[1], later}
	for _, datagram := range sent {
		if _, err := client.Write(datagram); err != nil {
			t.Fatal(err)
		}
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, peeked, err := PeekQUICHostConn(conn)
	checkResult(t, got, err, "example.org", nil)

	p := make([]byte, maxDatagramLength)
	for i, want := range sent {
		n, err := peeked.Read(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p[:n], want) {
			t.Errorf("datagram %d: want %d bytes, got %d", i, len(want), n)
		}
	}
}

// TestPeekQUICHostConnShortBuffer checks that a datagram that does not fit
// in the buffer is cut off, and that the next Read returns the next one.
func TestPeekQUICHostConnShortBuffer(t *testing.T) {
	datagrams := quicTestdata(t, "chrome.hex")[:2]
	client, server := net.Pipe()
	defer client.Close()
	conn := &datagramPipe{Conn: server, r: &datagramReader{t: t, datagrams: datagrams}}

	got, peeked, err := PeekQUICHostConn(conn)
	checkResult(t, got, err, "example.org", nil)

	p := make([]byte, 100)
	for i, want := range datagrams {
		n, err := peeked.Read(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p[:n], want[:100]) {
			t.Errorf("datagram %d: want its first 100 bytes", i)
		}
	}
	if _, err := peeked.Read(p); err != io.EOF {
		t.Errorf("want io.EOF after the datagrams, got %v", err)
	}
}

// datagramPipe is a connection that reads datagrams from r.
type datagramPipe struct {
	net.Conn
	r io.Reader
}

func (c *datagramPipe) Read(p []byte) (int, error) { return c.r.Read(p) }
