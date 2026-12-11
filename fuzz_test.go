package sni

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// The fuzz targets feed arbitrary bytes to the parsers. Whatever the input,
// a parser must not panic, must return either a host or an error, must take
// the host from the input, and must not depend on how the input is chunked.
//
// Without -fuzz only the seeds are run, as part of the normal tests.

func FuzzTLSHost(f *testing.F) {
	f.Add(fuzzClientHello)
	f.Add(fuzzClientHello[:len(fuzzClientHello)-1])
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		host := fuzzHost(t, TLSHost, data)
		checkFuzzHostChars(t, host)
	})
}

func FuzzHTTPHost(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nUser-Agent: fuzz\r\nhost:example.org:8080\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.0\n\n"))
	f.Add([]byte("GET /" + strings.Repeat("a", 4090) + " HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte("GET http://user@example.org:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nX-Pad: " + strings.Repeat("a", 5000) + "\r\nHost: example.org\r\n\r\n"))
	f.Add(fuzzClientHello)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		host := fuzzHost(t, HTTPHost, data)
		checkFuzzHostChars(t, host)
	})
}

// FuzzQUICHost fuzzes both a datagram and the frames in an Initial packet.
// The fuzzer cannot make up the protection of a packet, so it would never
// get past that with the datagram alone.
func FuzzQUICHost(f *testing.F) {
	f.Add(quicTestdata(f, "rfc9001.hex")[0], false)
	f.Add(quicTestdata(f, "rfc9369.hex")[0], false)
	f.Add(quicTestdata(f, "chrome.hex")[0], false)
	f.Add(quicLongHeader(quicV1, 1, quicMinInitialDatagram), false)
	f.Add([]byte{}, false)

	hello := quicClientHello("example.org")
	f.Add(unhex(f, rfcCryptoFrame), true)
	f.Add(quicCrypto(0, hello), true)
	f.Add(join(quicCrypto(60, hello[60:]), []byte{quicFrameTypePing}, quicCrypto(0, hello[:70])), true)
	f.Add(join(quicCrypto(0, hello), quicCrypto(0, quicClientHello("example.com"))), true)
	f.Add(join([]byte{quicFrameTypeAck, 9}, quicVarint(1000), []byte{2, 1, 0, 1, 2, 0}, quicCrypto(0, hello)), true)
	f.Add(join(quicCrypto(0, hello), []byte{quicFrameTypeConnectionClose, 0x0a, 0x06, 3, 'b', 'y', 'e'}), true)
	f.Add([]byte{}, true)

	f.Fuzz(func(t *testing.T, data []byte, frames bool) {
		if !frames {
			fuzzQUICHost(t, data)
			return
		}
		// more does not fit in a datagram
		if len(data) > 60000 {
			data = data[:60000]
		}
		host, err := fuzzQUICHost(t, quicInitial(quicSpec{payload: data}))
		if errors.Is(err, ErrNotQUIC) {
			t.Errorf("the packet was not opened: %v", err)
		}

		// The frames mean the same in every version and behind every header.
		host2, err2 := fuzzQUICHost(t, quicInitial(quicSpec{
			version:      quicV2,
			dcid:         []byte("another connection"),
			scid:         []byte("source"),
			token:        []byte("token"),
			packetNumber: 0x01020304,
			pnLength:     4,
			payload:      data,
		}))
		if host2 != host || (err2 == nil) != (err == nil) {
			t.Errorf("version 1: %q, %v; version 2: %q, %v", host, err, host2, err2)
		}
	})
}

// fuzzQUICHost runs QUICHost on a datagram and checks what holds for all
// of them.
func fuzzQUICHost(t *testing.T, datagram []byte) (string, error) {
	host, err := quicHost(t, datagram)
	switch {
	case err != nil && host != "":
		t.Errorf("got both host %q and error %v", host, err)
	case err == nil && host == "":
		t.Errorf("got neither a host nor an error")
	}
	checkFuzzHostChars(t, host)

	// A datagram that comes twice tells nothing new.
	host2, err2 := quicHost(t, datagram, datagram)
	if host2 != host || (err2 == nil) != (err == nil) {
		t.Errorf("once: %q, %v; twice: %q, %v", host, err, host2, err2)
	}
	return host, err
}

// checkFuzzHostChars checks that a host holds no white space, control
// characters or other characters that may not appear in a host, which no
// parser may report.
func checkFuzzHostChars(t *testing.T, host string) {
	for i := 0; i < len(host); i++ {
		if c := host[i]; c <= ' ' || c == 0x7f || strings.IndexByte("\"#/<>?@\\^`{|}", c) >= 0 {
			t.Errorf("host %q contains the character %q", host, c)
			return
		}
	}
}

// fuzzHost runs a parser on data and checks what all parsers have in common.
func fuzzHost(t *testing.T, parse func(io.Reader) (string, error), data []byte) string {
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

// fuzzClientHello is a minimal ClientHello for example.org.
var fuzzClientHello = []byte{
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
