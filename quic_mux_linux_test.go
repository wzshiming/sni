package sni

import (
	"bytes"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// TestQUICRouteMsg checks that the control messages of a datagram, here
// its ECN bits, come with it, and that they can be written.
func TestQUICRouteMsg(t *testing.T) {
	mux := NewQUICMux(listenUDP(t))
	r := mux.NewRoute()
	mux.SetNonQUICRoute(r)
	go mux.Serve(func(string) *QUICRoute { return nil })
	defer mux.Close()

	raw, err := r.RawConn()
	if err != nil {
		t.Fatal(err)
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1)
	}); err != nil || serr != nil {
		t.Fatal(err, serr)
	}

	client := listenUDP(t)
	// ECT(0) is 0b10.
	tos := cmsg(syscall.IPPROTO_IP, syscall.IP_TOS, []byte{2})
	data := []byte{0x00, 'n', 'o', 't', ' ', 'q', 'u', 'i', 'c'}
	if _, _, err := client.WriteMsgUDP(data, tos, mux.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}

	r.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, oob := make([]byte, 100), make([]byte, 100)
	n, oobn, _, _, err := r.ReadMsg(b, oob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b[:n], data) {
		t.Errorf("want %q, got %q", data, b[:n])
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	var ecn byte = 0xff
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_TOS && len(m.Data) > 0 {
			ecn = m.Data[0] & 3
		}
	}
	if ecn != 2 {
		t.Errorf("want the ECN bits 2, got %d in %x", ecn, oob[:oobn])
	}

	// A route writes control messages too.
	if _, _, err := r.WriteMsg([]byte("answer"), tos, client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := client.ReadFrom(b); err != nil || string(b[:n]) != "answer" {
		t.Errorf("want the answer, got %q, %v", b[:n], err)
	}
}

// cmsg returns a control message.
func cmsg(level, typ int, data []byte) []byte {
	b := make([]byte, syscall.CmsgSpace(len(data)))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = int32(level)
	h.Type = int32(typ)
	h.SetLen(syscall.CmsgLen(len(data)))
	copy(b[syscall.CmsgLen(0):], data)
	return b
}
