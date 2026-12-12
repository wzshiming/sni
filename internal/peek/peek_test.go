package peek

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// tcpPair returns the two ends of a TCP connection.
func tcpPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := <-accepted
	if s == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	deadline := time.Now().Add(5 * time.Second)
	c.SetDeadline(deadline)
	s.SetDeadline(deadline)
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func TestConnEmpty(t *testing.T) {
	a, _ := net.Pipe()
	defer a.Close()
	if Conn(a, nil) != a {
		t.Fatal("want the connection itself without data")
	}
}

func TestConnHalfClose(t *testing.T) {
	client, server := tcpPair(t)
	conn := Conn(server, []byte("hello "))

	if _, ok := conn.(interface{ CloseRead() error }); !ok {
		t.Fatal("want CloseRead of a TCP connection")
	}
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("want CloseWrite of a TCP connection")
	}

	go func() {
		client.Write([]byte("world"))
		client.CloseWrite()
	}()
	// io.Copy goes by WriteTo.
	var got bytes.Buffer
	if _, err := io.Copy(&got, conn); err != nil {
		t.Fatal(err)
	}
	if got.String() != "hello world" {
		t.Fatalf("want %q, got %q", "hello world", got.String())
	}

	// io.Copy goes by ReadFrom.
	if _, err := io.Copy(conn, strings.NewReader("bye")); err != nil {
		t.Fatal(err)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	back, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	if string(back) != "bye" {
		t.Fatalf("want %q, got %q", "bye", back)
	}
}

func TestConnNoHalfClose(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	conn := Conn(a, []byte("x"))
	if _, ok := conn.(interface{ CloseWrite() error }); ok {
		t.Fatal("want no CloseWrite for a connection without it")
	}
	if _, ok := conn.(interface{ CloseRead() error }); ok {
		t.Fatal("want no CloseRead for a connection without it")
	}
}

// shortWriter takes n bytes and then fails.
type shortWriter struct {
	bytes.Buffer
	n int
}

var errShort = errors.New("short write")

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		w.Buffer.Write(p[:w.n])
		n := w.n
		w.n = 0
		return n, errShort
	}
	w.n -= len(p)
	return w.Buffer.Write(p)
}

func TestConnWriteToError(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	conn := Conn(a, []byte("hello"))

	w := &shortWriter{n: 2}
	n, err := conn.(io.WriterTo).WriteTo(w)
	if n != 2 || err != errShort {
		t.Fatalf("want 2 bytes and errShort, got %d and %v", n, err)
	}
	// What was not written is read next.
	p := make([]byte, 16)
	n2, err := conn.Read(p)
	if err != nil || string(p[:n2]) != "llo" {
		t.Fatalf("want %q, got %q, %v", "llo", p[:n2], err)
	}
}
