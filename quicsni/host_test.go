package quicsni

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/sni"
	"github.com/wzshiming/sni/internal/testutil"
)

// TestQUICInitialKeys checks the keys against appendix A.1 of RFC 9001 and
// of RFC 9369.
func TestQUICInitialKeys(t *testing.T) {
	dcid := unhex(t, "8394c8f03e515708")
	tests := []struct {
		name        string
		version     *quicVersion
		key, iv, hp string
	}{
		{
			name:    "version 1",
			version: quicV1,
			key:     "1f369613dd76d5467730efcbe3b1a22d",
			iv:      "fa044b2f42a3fd3b46fb255c",
			hp:      "9f50449e04a0e810283a1e9933adedd2",
		},
		{
			name:    "version 2",
			version: quicV2,
			key:     "8b1a0bc121284290a29e0971b5cd045d",
			iv:      "91f73e2351d8fa91660e909f",
			hp:      "45b95e15235d6f45a6b19cbcb0294ba9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, iv, hp := quicInitialKeys(tt.version, dcid)
			if got := hex.EncodeToString(key[:]); got != tt.key {
				t.Errorf("key: want %s, got %s", tt.key, got)
			}
			if got := hex.EncodeToString(iv[:]); got != tt.iv {
				t.Errorf("iv: want %s, got %s", tt.iv, got)
			}
			if got := hex.EncodeToString(hp[:]); got != tt.hp {
				t.Errorf("hp: want %s, got %s", tt.hp, got)
			}
		})
	}
}

// TestHMACSHA256 checks hmacSHA256 against crypto/hmac for keys and
// messages of all the lengths that it takes.
func TestHMACSHA256(t *testing.T) {
	key := make([]byte, sha256.BlockSize)
	message := make([]byte, hmacMaxMessageLength)
	for i := range key {
		key[i] = byte(3*i + 1)
	}
	for i := range message {
		message[i] = byte(7*i + 2)
	}
	for k := 0; k <= len(key); k++ {
		for m := 0; m <= len(message); m++ {
			mac := hmac.New(sha256.New, key[:k])
			mac.Write(message[:m])
			want := mac.Sum(nil)
			got := hmacSHA256(key[:k], message[:m])
			if !bytes.Equal(got[:], want) {
				t.Fatalf("key of %d bytes, message of %d bytes: want %x, got %x", k, m, want, got)
			}
		}
	}
}

// rfcCryptoFrame is the CRYPTO frame in the sample packets of RFC 9001 and
// RFC 9369. Its ClientHello asks for example.com.
const rfcCryptoFrame = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868" +
	"04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578" +
	"616d706c652e636f6dff01000100000a00080006001d00170018001000070005" +
	"04616c706e000500050100000000003300260024001d00209370b2c9caa47fba" +
	"baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400" +
	"0d0010000e0403050306030203080408050806002d00020101001c0002400100" +
	"3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000" +
	"75300901100f088394c8f03e51570806048000ffff"

// TestHostRFC checks the sample packets of the RFCs. They also show
// that the packets the other tests are run on are built the right way.
func TestHostRFC(t *testing.T) {
	tests := []struct {
		file    string
		version *quicVersion
	}{
		{file: "rfc9001.hex", version: quicV1},
		{file: "rfc9369.hex", version: quicV2},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			packet := quicTestdata(t, tt.file)[0]
			got, err := quicHost(t, packet)
			testutil.CheckResult(t, got, err, "example.com", nil)

			built := quicInitial(quicSpec{
				version:      tt.version,
				dcid:         unhex(t, "8394c8f03e515708"),
				packetNumber: 2,
				pnLength:     4,
				payload:      unhex(t, rfcCryptoFrame),
			})
			if !bytes.Equal(built, packet) {
				t.Errorf("quicInitial does not build the packet of the RFC:\nwant %x\ngot  %x", packet, built)
			}
		})
	}
}

// TestHostClients checks the datagrams that clients sent. They spread
// the ClientHello over two datagrams, and Chrome also cuts it into pieces
// that it sends in a random order.
func TestHostClients(t *testing.T) {
	for _, file := range []string{"chrome.hex", "quic-go-v1.hex", "quic-go-v2.hex"} {
		t.Run(file, func(t *testing.T) {
			datagrams := quicTestdata(t, file)
			for i, datagram := range datagrams {
				got, err := quicHost(t, datagram)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Errorf("datagram %d alone: want io.ErrUnexpectedEOF, got %q, %v", i, got, err)
				}
			}

			// Nothing is read after the datagram that completes the
			// ClientHello, there may be no other to come.
			r := &testutil.BlockingReader{R: &datagramReader{t: t, datagrams: datagrams[:2]}}
			got, err := Host(r)
			testutil.CheckResult(t, got, err, "example.org", nil)
			if r.Blocked {
				t.Error("waited for another datagram after the client hello")
			}

			got, err = quicHost(t, datagrams[1], datagrams[0])
			testutil.CheckResult(t, got, err, "example.org", nil)

			if len(datagrams) < 4 {
				return
			}
			// The same ClientHello was sent again, cut at other places.
			got, err = quicHost(t, datagrams[2], datagrams[3])
			testutil.CheckResult(t, got, err, "example.org", nil)
			got, err = quicHost(t, datagrams[0], datagrams[3])
			testutil.CheckResult(t, got, err, "example.org", nil)
		})
	}
}

func TestHost(t *testing.T) {
	hello := quicClientHello("example.org")
	whole := quicCrypto(0, hello)
	otherHello := quicClientHello("example.com")
	if len(otherHello) != len(hello) {
		t.Fatal("the hellos must have the same length")
	}
	// the sizes of two Initial packets that share a datagram
	const firstSize, secondSize = 500, 700

	tests := []struct {
		name     string
		datagram []byte
		want     string
		// wantErr is matched with errors.Is; errAny matches any error
		// other than ErrNotQUIC and io.ErrUnexpectedEOF, which is what
		// an incomplete ClientHello gives at the end of the datagrams.
		wantErr error
	}{
		{
			name:     "basic",
			datagram: quicInitial(quicSpec{payload: whole}),
			want:     "example.org",
		},
		{
			name:     "version 2",
			datagram: quicInitial(quicSpec{version: quicV2, payload: whole}),
			want:     "example.org",
		},
		{
			name:     "packet number of two bytes",
			datagram: quicInitial(quicSpec{packetNumber: 0xfffe, pnLength: 2, payload: whole}),
			want:     "example.org",
		},
		{
			name:     "packet number of three bytes",
			datagram: quicInitial(quicSpec{packetNumber: 0xfffefd, pnLength: 3, payload: whole}),
			want:     "example.org",
		},
		{
			name:     "packet number of four bytes",
			datagram: quicInitial(quicSpec{packetNumber: 0xfffefdfc, pnLength: 4, payload: whole}),
			want:     "example.org",
		},
		{
			name:     "longest connection ids",
			datagram: quicInitial(quicSpec{dcid: make([]byte, 20), scid: make([]byte, 20), payload: whole}),
			want:     "example.org",
		},
		{
			name:     "empty destination connection id",
			datagram: quicInitial(quicSpec{dcid: []byte{}, payload: whole}),
			want:     "example.org",
		},
		{
			name:     "token",
			datagram: quicInitial(quicSpec{token: bytes.Repeat([]byte{0xa5}, 100), payload: whole}),
			want:     "example.org",
		},
		{
			name:     "large datagram",
			datagram: quicInitial(quicSpec{payload: whole, size: 9000}),
			want:     "example.org",
		},
		{
			name: "other frames around the crypto frame",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				[]byte{quicFrameTypePing, quicFrameTypePadding, quicFrameTypePadding},
				// ACK: largest 9, delay 1000, 2 ranges after the first
				[]byte{quicFrameTypeAck, 9}, quicVarint(1000), []byte{2, 1, 0, 1, 2, 0},
				// ACK with ECN counts
				[]byte{quicFrameTypeAckECN, 3, 0, 0, 0, 1, 2, 3},
				whole,
				[]byte{quicFrameTypePing},
			)}),
			want: "example.org",
		},
		{
			name: "connection close after the crypto frame",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				whole,
				[]byte{quicFrameTypeConnectionClose, 0x0a, 0x06, 3, 'b', 'y', 'e'},
			)}),
			want: "example.org",
		},
		{
			name: "crypto frames in order",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(0, hello[:3]),
				quicCrypto(3, hello[3:60]),
				quicCrypto(60, hello[60:]),
			)}),
			want: "example.org",
		},
		{
			name: "crypto frames out of order",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(60, hello[60:]),
				[]byte{quicFrameTypePing},
				quicCrypto(0, hello[:3]),
				quicCrypto(3, hello[3:60]),
			)}),
			want: "example.org",
		},
		{
			name: "one crypto frame for every byte",
			datagram: quicInitial(quicSpec{payload: func() []byte {
				var payload []byte
				for i := len(hello) - 1; i >= 0; i-- {
					payload = append(payload, quicCrypto(i, hello[i:i+1])...)
				}
				return payload
			}()}),
			want: "example.org",
		},
		{
			name: "crypto frames that overlap",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(0, hello[:50]),
				quicCrypto(40, hello[40:]),
				quicCrypto(10, hello[10:20]),
				quicCrypto(0, hello),
			)}),
			want: "example.org",
		},
		{
			name: "empty crypto frames",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(0, nil),
				quicCrypto(0, hello),
				quicCryptoAt(1<<40, nil),
			)}),
			want: "example.org",
		},
		{
			name: "crypto data after the client hello",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(0, append(append([]byte{}, hello...), "more"...)),
				quicCrypto(len(hello)+4, []byte("and more")),
				quicCryptoAt(1<<40, []byte("far behind")),
			)}),
			want: "example.org",
		},
		{
			name: "initial packet before a 0-rtt packet",
			datagram: testutil.Join(
				quicInitial(quicSpec{payload: whole, size: firstSize}),
				quicLongHeader(quicV1, 1, secondSize),
			),
			want: "example.org",
		},
		{
			name: "initial packet after a 0-rtt and a handshake packet",
			datagram: testutil.Join(
				quicLongHeader(quicV1, 1, 300),
				quicLongHeader(quicV1, 2, 300),
				quicInitial(quicSpec{payload: whole, size: 600}),
			),
			want: "example.org",
		},
		{
			name: "version 2 initial packet before a 0-rtt packet",
			datagram: testutil.Join(
				quicInitial(quicSpec{version: quicV2, payload: whole, size: firstSize}),
				quicLongHeader(quicV2, 2, secondSize),
			),
			want: "example.org",
		},
		{
			name: "two initial packets",
			datagram: testutil.Join(
				quicInitial(quicSpec{payload: quicCrypto(60, hello[60:]), size: firstSize}),
				quicInitial(quicSpec{packetNumber: 1, payload: quicCrypto(0, hello[:60]), size: secondSize}),
			),
			want: "example.org",
		},
		{
			name: "initial packet before something else",
			datagram: testutil.Join(
				quicInitial(quicSpec{payload: whole, size: firstSize}),
				bytes.Repeat([]byte{0x55}, secondSize),
			),
			want: "example.org",
		},
		{
			name: "initial packet before a packet that cannot be opened",
			datagram: testutil.Join(
				quicInitial(quicSpec{payload: whole, size: firstSize}),
				corrupt(quicInitial(quicSpec{packetNumber: 1, payload: quicCrypto(0, otherHello), size: secondSize}), secondSize-1),
			),
			want: "example.org",
		},
		{
			name: "initial packet before one of another connection",
			datagram: testutil.Join(
				quicInitial(quicSpec{payload: quicCrypto(0, hello[:60]), size: firstSize}),
				quicInitial(quicSpec{dcid: []byte("another."), payload: quicCrypto(60, hello[60:]), size: secondSize}),
			),
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:     "no server name",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, quicClientHello(""))}),
			wantErr:  sni.ErrNotFound,
		},
		{
			name:     "no crypto frame",
			datagram: quicInitial(quicSpec{payload: []byte{quicFrameTypePing}}),
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name:     "no frame",
			datagram: quicInitial(quicSpec{}),
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name:     "start of the client hello missing",
			datagram: quicInitial(quicSpec{payload: quicCrypto(1, hello[1:])}),
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name: "middle of the client hello missing",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(0, hello[:60]),
				quicCrypto(61, hello[61:]),
			)}),
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:     "end of the client hello missing",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, hello[:len(hello)-1])}),
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name:     "only a part of the handshake header",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, hello[:3])}),
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name:     "longest client hello announced",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, []byte{0x01, 0x00, 0xff, 0xfc})}),
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name:     "client hello too long",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, []byte{0x01, 0x00, 0xff, 0xfd})}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "server hello",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, []byte{0x02})}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "not a client hello",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, append([]byte{0x02}, hello[1:]...))}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "malformed client hello",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, []byte{0x01, 0x00, 0x00, 0x02, 0x03, 0x03})}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "space in the host name",
			datagram: quicInitial(quicSpec{payload: quicCrypto(0, quicClientHello("example.org evil"))}),
			wantErr:  testutil.ErrAny,
		},
		{
			name: "crypto frames that contradict each other",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(0, hello),
				quicCrypto(0, otherHello),
			)}),
			wantErr: testutil.ErrAny,
		},
		{
			name: "crypto frames that contradict each other in a byte",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				quicCrypto(0, hello[:len(hello)-2]),
				quicCrypto(len(hello)-3, []byte{hello[len(hello)-3] ^ 1, hello[len(hello)-2], hello[len(hello)-1]}),
			)}),
			wantErr: testutil.ErrAny,
		},
		{
			name:     "reserved bits set",
			datagram: quicInitial(quicSpec{reserved: 0x04, payload: whole}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "stream frame",
			datagram: quicInitial(quicSpec{payload: testutil.Join(whole, []byte{0x08, 0x00})}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "new token frame",
			datagram: quicInitial(quicSpec{payload: testutil.Join([]byte{0x07, 0x01, 0x00}, whole)}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "connection close frame of the application",
			datagram: quicInitial(quicSpec{payload: testutil.Join(whole, []byte{0x1d, 0x00, 0x00})}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "frame type in two bytes",
			datagram: quicInitial(quicSpec{payload: testutil.Join([]byte{0x40, quicFrameTypeCrypto}, whole[1:])}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "crypto frame longer than the packet",
			datagram: quicInitial(quicSpec{payload: testutil.Join([]byte{quicFrameTypeCrypto, 0}, quicVarint(1200), hello)}),
			wantErr:  testutil.ErrAny,
		},
		{
			name:     "crypto frame with the largest length",
			datagram: quicInitial(quicSpec{payload: testutil.Join([]byte{quicFrameTypeCrypto, 0}, bytes.Repeat([]byte{0xff}, 8), hello)}),
			wantErr:  testutil.ErrAny,
		},
		{
			name: "ack frame with more ranges than the packet holds",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				whole,
				[]byte{quicFrameTypeAck, 9, 0}, bytes.Repeat([]byte{0xff}, 8), []byte{0},
			)}),
			wantErr: testutil.ErrAny,
		},
		{
			name: "connection close frame with a reason longer than the packet",
			datagram: quicInitial(quicSpec{payload: testutil.Join(
				whole,
				[]byte{quicFrameTypeConnectionClose, 0x0a, 0x06}, quicVarint(1200),
			)}),
			wantErr: testutil.ErrAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if len(tt.datagram) < quicMinInitialDatagram {
				t.Fatalf("datagram of %d bytes", len(tt.datagram))
			}
			got, err := quicHost(t, tt.datagram)
			testutil.CheckResult(t, got, err, tt.want, tt.wantErr)
			if tt.wantErr == testutil.ErrAny && (errors.Is(err, ErrNotQUIC) || errors.Is(err, io.ErrUnexpectedEOF)) {
				t.Errorf("want an error other than ErrNotQUIC and io.ErrUnexpectedEOF, got %v", err)
			}
		})
	}
}

// TestHostTruncatedFrames checks that a payload that ends inside
// a frame is an error.
func TestHostTruncatedFrames(t *testing.T) {
	hello := quicClientHello("example.org")
	frames := map[string][]byte{
		"ack":              testutil.Join([]byte{quicFrameTypeAck}, quicVarint(1000), quicVarint(1000), []byte{2, 1, 0, 1, 2, 0}),
		"ack with ecn":     testutil.Join([]byte{quicFrameTypeAckECN, 3, 0, 0, 0}, quicVarint(1000), quicVarint(1000), quicVarint(1000)),
		"crypto":           testutil.Join([]byte{quicFrameTypeCrypto}, quicVarint(1000), quicVarint(uint64(len(hello))), hello),
		"connection close": testutil.Join([]byte{quicFrameTypeConnectionClose}, quicVarint(1000), quicVarint(1000), quicVarint(3), []byte("bye")),
	}
	for name, frame := range frames {
		t.Run(name, func(t *testing.T) {
			for n := 1; n <= len(frame); n++ {
				// The payload is as long as the frames, so the datagram
				// is filled up by another packet.
				initial := quicInitial(quicSpec{pnLength: 4, payload: frame[:n], size: -1})
				datagram := testutil.Join(initial, quicLongHeader(quicV1, 1, quicMinInitialDatagram-len(initial)))

				got, err := quicHost(t, datagram)
				if n == len(frame) {
					// the whole frame, which holds no client hello
					testutil.CheckResult(t, got, err, "", io.ErrUnexpectedEOF)
					continue
				}
				testutil.CheckResult(t, got, err, "", testutil.ErrAny)
				if errors.Is(err, ErrNotQUIC) || errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("cut to %d of %d bytes: want an error other than ErrNotQUIC and io.ErrUnexpectedEOF, got %v", n, len(frame), err)
				}
			}
		})
	}
}

// TestHostDatagrams checks a ClientHello that is spread over several
// datagrams.
func TestHostDatagrams(t *testing.T) {
	hello := quicClientHello("example.org")
	otherHello := quicClientHello("example.com")
	part := func(packetNumber uint32, from, to int) []byte {
		return quicInitial(quicSpec{packetNumber: packetNumber, payload: quicCrypto(from, hello[from:to])})
	}
	var (
		first  = part(0, 0, 30)
		second = part(1, 30, 70)
		third  = part(2, 70, len(hello))

		dns        = []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01")
		zeroRTT    = quicLongHeader(quicV1, 1, quicMinInitialDatagram)
		notInitial = bytes.Repeat([]byte{0x40}, quicMinInitialDatagram)
		other      = quicInitial(quicSpec{dcid: []byte("another."), payload: quicCrypto(0, otherHello)})
		otherV2    = quicInitial(quicSpec{version: quicV2, payload: quicCrypto(0, otherHello)})
	)

	tests := []struct {
		name      string
		datagrams [][]byte
		want      string
		wantErr   error
	}{
		{name: "no datagram", wantErr: io.EOF},
		{name: "first of three", datagrams: [][]byte{first}, wantErr: io.ErrUnexpectedEOF},
		{name: "two of three", datagrams: [][]byte{first, second}, wantErr: io.ErrUnexpectedEOF},
		{name: "last two of three", datagrams: [][]byte{second, third}, wantErr: io.ErrUnexpectedEOF},
		{name: "first and last of three", datagrams: [][]byte{first, third}, wantErr: io.ErrUnexpectedEOF},
		{name: "three", datagrams: [][]byte{first, second, third}, want: "example.org"},
		{name: "three in reverse order", datagrams: [][]byte{third, second, first}, want: "example.org"},
		{name: "three in another order", datagrams: [][]byte{second, third, first}, want: "example.org"},
		{name: "datagrams sent twice", datagrams: [][]byte{first, first, second, first, third, third}, want: "example.org"},
		{
			name: "sent again in other pieces",
			datagrams: [][]byte{
				first,
				quicInitial(quicSpec{packetNumber: 3, payload: quicCrypto(20, hello[20:])}),
			},
			want: "example.org",
		},
		{
			name:      "other datagrams in between",
			datagrams: [][]byte{first, dns, second, zeroRTT, notInitial, nil, third},
			want:      "example.org",
		},
		{
			name:      "another datagram first",
			datagrams: [][]byte{zeroRTT, first, second, third},
			wantErr:   ErrNotQUIC,
		},
		{
			name:      "datagram that cannot be opened first",
			datagrams: [][]byte{corrupt(first, 100), first, second, third},
			wantErr:   ErrNotQUIC,
		},
		{
			name:      "another connection in between",
			datagrams: [][]byte{first, other, second, third},
			want:      "example.org",
		},
		{
			name:      "another connection instead of the rest",
			datagrams: [][]byte{first, other},
			wantErr:   io.ErrUnexpectedEOF,
		},
		{
			name:      "another version instead of the rest",
			datagrams: [][]byte{first, otherV2},
			wantErr:   io.ErrUnexpectedEOF,
		},
		{
			name: "datagrams that contradict each other",
			datagrams: [][]byte{
				third,
				quicInitial(quicSpec{packetNumber: 1, payload: quicCrypto(0, otherHello)}),
			},
			wantErr: testutil.ErrAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := quicHost(t, tt.datagrams...)
			testutil.CheckResult(t, got, err, tt.want, tt.wantErr)
			if tt.wantErr == testutil.ErrAny && (errors.Is(err, ErrNotQUIC) || errors.Is(err, io.ErrUnexpectedEOF)) {
				t.Errorf("want an error other than ErrNotQUIC and io.ErrUnexpectedEOF, got %v", err)
			}
		})
	}
}

// TestHostNotQUIC checks datagrams that hold no Initial packet of
// a client.
func TestHostNotQUIC(t *testing.T) {
	whole := quicCrypto(0, quicClientHello("example.org"))
	initial := quicInitial(quicSpec{payload: whole})
	withToken := quicInitial(quicSpec{token: make([]byte, 16), payload: whole})
	padded := func(s string) []byte {
		return append([]byte(s), make([]byte, quicMinInitialDatagram-len(s))...)
	}
	// offsets in initial
	var (
		versionOffset = 1
		dcidOffset    = 6
		lengthOffset  = 1 + 4 + 1 + len(quicTestDCID) + 1 + 1
	)

	tests := []struct {
		name        string
		datagram    []byte
		wantMessage string
	}{
		{name: "nil", datagram: nil, wantMessage: "not a QUIC initial packet: datagram too short"},
		{name: "empty", datagram: []byte{}},
		{name: "single byte", datagram: []byte{0xc0}},
		{
			name:     "dns query",
			datagram: []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01"),
		},
		{name: "datagram too small for an initial packet", datagram: quicInitial(quicSpec{payload: whole, size: quicMinInitialDatagram - 1})},
		{name: "zeros", datagram: make([]byte, quicMinInitialDatagram)},
		{
			name:        "short header",
			datagram:    bytes.Repeat([]byte{0x40}, quicMinInitialDatagram),
			wantMessage: "not a QUIC initial packet: not a long header: 4040404040",
		},
		{name: "tls client hello", datagram: padded(string(testutil.ClientHello(testutil.HelloSpec{Extensions: [][]byte{testutil.ServerNameExtension("example.org")}})))},
		{name: "http request", datagram: padded("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")},
		{name: "random bytes", datagram: bytes.Repeat([]byte{0xc3, 0x00, 0x00, 0x00, 0x01, 0xff}, 200)},
		{
			name:        "version negotiation",
			datagram:    replace(initial, versionOffset, 0, 0, 0, 0),
			wantMessage: "not a QUIC initial packet: unsupported version: " + hex.EncodeToString(initial[:1]) + "00000000",
		},
		{name: "draft version", datagram: replace(initial, versionOffset, 0xff, 0x00, 0x00, 0x1d)},
		{name: "reserved version", datagram: replace(initial, versionOffset, 0x1a, 0x2a, 0x3a, 0x4a)},
		{name: "fixed bit not set", datagram: replace(initial, 0, initial[0]&^0x40)},
		{name: "0-rtt packet", datagram: quicLongHeader(quicV1, 1, quicMinInitialDatagram)},
		{name: "handshake packet", datagram: quicLongHeader(quicV1, 2, quicMinInitialDatagram)},
		{name: "retry packet", datagram: quicLongHeader(quicV1, 3, quicMinInitialDatagram)},
		{name: "version 2 retry packet", datagram: quicLongHeader(quicV2, 0, quicMinInitialDatagram)},
		// The type bits of an Initial packet in the other version.
		{name: "version 1 packet with the type of version 2", datagram: replace(initial, 0, initial[0]|0x10)},
		{name: "destination connection id too long", datagram: replace(initial, dcidOffset-1, 21)},
		{name: "destination connection id longer than the datagram", datagram: replace(make([]byte, quicMinInitialDatagram), 0, 0xc0, 0, 0, 0, 1, 255)},
		{name: "source connection id too long", datagram: replace(initial, dcidOffset+len(quicTestDCID), 21)},
		{name: "token longer than the datagram", datagram: replace(initial, lengthOffset-1, 0x7f, 0xff)},
		{name: "packet longer than the datagram", datagram: replace(initial, lengthOffset, 0x7f, 0xff)},
		{name: "packet shorter than the sample", datagram: replace(initial, lengthOffset, 0x40, 19)},
		{name: "empty packet", datagram: replace(initial, lengthOffset, 0x40, 0)},
		{name: "packet cut short", datagram: replace(initial, lengthOffset, 0x44, 0x00)},
		{name: "header ends at the end of the datagram", datagram: quicInitial(quicSpec{token: make([]byte, 1200)})[:quicMinInitialDatagram]},
		{name: "changed destination connection id", datagram: corrupt(initial, dcidOffset)},
		{name: "changed token", datagram: corrupt(withToken, lengthOffset+3)},
		{name: "changed packet number", datagram: corrupt(initial, lengthOffset+2)},
		{name: "changed payload", datagram: corrupt(initial, 600)},
		{
			name:        "changed authentication tag",
			datagram:    corrupt(initial, len(initial)-1),
			wantMessage: "not a QUIC initial packet: authentication failed: " + hex.EncodeToString(initial[:5]),
		},
		{
			name:     "initial packet of the server",
			datagram: quicInitial(quicSpec{secretLabel: "server in", payload: whole}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := quicHost(t, tt.datagram)
			testutil.CheckResult(t, got, err, "", ErrNotQUIC)
			if want := tt.wantMessage; want != "" && err.Error() != want {
				t.Errorf("want message %q, got %q", want, err.Error())
			}

			// A peer that speaks another protocol may wait for an answer
			// to its first datagram, so no other one is waited for.
			r := &testutil.BlockingReader{R: &datagramReader{t: t, datagrams: [][]byte{tt.datagram}}}
			got, err = Host(r)
			testutil.CheckResult(t, got, err, "", ErrNotQUIC)
			if r.Blocked {
				t.Error("waited for another datagram")
			}
		})
	}
}

// TestHostTruncated checks that no datagram that was cut off gives
// a host, whatever it is cut off to.
func TestHostTruncated(t *testing.T) {
	datagram := quicInitial(quicSpec{payload: quicCrypto(0, quicClientHello("example.org")), size: 1500})
	for n := 0; n < len(datagram); n++ {
		got, err := quicHost(t, datagram[:n])
		testutil.CheckResult(t, got, err, "", ErrNotQUIC)
	}
}

// TestHostChanged checks that no datagram that was changed in a bit
// of its Initial packet gives a host: all of the packet is authenticated.
func TestHostChanged(t *testing.T) {
	const size = 600
	datagram := testutil.Join(
		quicInitial(quicSpec{
			token:   []byte("token"),
			payload: quicCrypto(0, quicClientHello("example.org")),
			size:    size,
		}),
		quicLongHeader(quicV1, 1, quicMinInitialDatagram-size),
	)
	got, err := quicHost(t, datagram)
	testutil.CheckResult(t, got, err, "example.org", nil)

	for i := 0; i < size; i++ {
		for bit := 0; bit < 8; bit++ {
			changed := append([]byte{}, datagram...)
			changed[i] ^= 1 << bit
			got, err := quicHost(t, changed)
			if err == nil {
				t.Fatalf("bit %d of byte %d changed: want error, got host %q", bit, i, got)
			}
		}
	}
}

// TestHostManyFragments checks that the time taken stays in proportion
// to the size of the datagrams when they are made to hold as many fragments
// as they can, in the order that is the worst to sort.
func TestHostManyFragments(t *testing.T) {
	const (
		packets   = 8
		perPacket = 3000
	)
	hello := quicClientHello("example.org")
	hello = append(hello, make([]byte, packets*perPacket-len(hello))...)

	var datagrams [][]byte
	for i := packets - 1; i >= 0; i-- {
		var payload []byte
		for j := perPacket - 1; j >= 0; j-- {
			offset := i*perPacket + j
			payload = append(payload, quicCrypto(offset, hello[offset:offset+1])...)
		}
		datagrams = append(datagrams, quicInitial(quicSpec{packetNumber: uint32(i), payload: payload}))
	}

	start := time.Now()
	got, err := quicHost(t, datagrams...)
	testutil.CheckResult(t, got, err, "example.org", nil)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %v for %d fragments", elapsed, packets*perPacket)
	}
}

// TestHostLimit checks that only so many datagrams are read.
func TestHostLimit(t *testing.T) {
	hello := quicClientHello("example.org")
	first := quicInitial(quicSpec{payload: quicCrypto(0, hello[:60])})
	rest := quicInitial(quicSpec{packetNumber: 1, payload: quicCrypto(60, hello[60:])})
	zeroRTT := quicLongHeader(quicV1, 1, quicMinInitialDatagram)

	// the first part, datagrams that tell nothing, the rest in the last
	datagrams := func(n int) [][]byte {
		datagrams := [][]byte{first}
		for len(datagrams) < n-1 {
			datagrams = append(datagrams, zeroRTT, first)
		}
		return append(datagrams[:n-1], rest)
	}

	got, err := quicHost(t, datagrams(maxQUICDatagrams)...)
	testutil.CheckResult(t, got, err, "example.org", nil)

	r := &datagramReader{t: t, datagrams: datagrams(maxQUICDatagrams + 1)}
	got, err = Host(r)
	testutil.CheckResult(t, got, err, "", testutil.ErrAny)
	if errors.Is(err, ErrNotQUIC) {
		t.Errorf("want an error other than ErrNotQUIC, got %v", err)
	}
	if r.reads != maxQUICDatagrams {
		t.Errorf("want %d datagrams read, got %d", maxQUICDatagrams, r.reads)
	}
}

// TestHostReadError checks what a failing reader gives.
func TestHostReadError(t *testing.T) {
	hello := quicClientHello("example.org")
	whole := quicInitial(quicSpec{payload: quicCrypto(0, hello)})
	first := quicInitial(quicSpec{payload: quicCrypto(0, hello[:60])})
	rest := quicInitial(quicSpec{packetNumber: 1, payload: quicCrypto(60, hello[60:])})
	errRead := errors.New("read failed")

	tests := []struct {
		name      string
		datagrams [][]byte
		// errWithLast is returned by the Read that returns the last
		// datagram, errAfter by the Read after that.
		errWithLast, errAfter error
		want                  string
		wantErr               error
	}{
		{name: "error before the first datagram", errAfter: errRead, wantErr: errRead},
		{name: "end before the first datagram", errAfter: io.EOF, wantErr: io.EOF},
		{name: "error after a part", datagrams: [][]byte{first}, errAfter: errRead, wantErr: errRead},
		{name: "end after a part", datagrams: [][]byte{first}, errAfter: io.EOF, wantErr: io.ErrUnexpectedEOF},
		{name: "error with a part", datagrams: [][]byte{first}, errWithLast: errRead, wantErr: errRead},
		{name: "end with a part", datagrams: [][]byte{first}, errWithLast: io.EOF, wantErr: io.ErrUnexpectedEOF},
		{name: "error with the last part", datagrams: [][]byte{first, rest}, errWithLast: errRead, want: "example.org"},
		{name: "end with the last part", datagrams: [][]byte{first, rest}, errWithLast: io.EOF, want: "example.org"},
		{name: "end with the only datagram", datagrams: [][]byte{whole}, errWithLast: io.EOF, want: "example.org"},
		{name: "error with a datagram that is not QUIC", datagrams: [][]byte{[]byte("ping")}, errWithLast: errRead, wantErr: ErrNotQUIC},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &datagramReader{t: t, datagrams: tt.datagrams, errWithLast: tt.errWithLast, errAfter: tt.errAfter}
			got, err := Host(r)
			testutil.CheckResult(t, got, err, tt.want, tt.wantErr)
		})
	}
}

// TestHostLargeDatagram checks that the largest datagram is read
// whole.
func TestHostLargeDatagram(t *testing.T) {
	// the largest payload of a UDP datagram
	const size = 65527
	hello := quicClientHello("example.org")
	// The ClientHello is at the end of the datagram.
	payload := append(make([]byte, size-200), quicCrypto(0, hello)...)
	datagram := quicInitial(quicSpec{payload: payload, size: size})
	if len(datagram) != size {
		t.Fatalf("want a datagram of %d bytes, got %d", size, len(datagram))
	}
	got, err := quicHost(t, datagram)
	testutil.CheckResult(t, got, err, "example.org", nil)
}

// TestHostReuse checks that nothing is left of one call in the next.
func TestHostReuse(t *testing.T) {
	hello := quicClientHello("example.org")
	whole := quicInitial(quicSpec{payload: quicCrypto(0, hello)})
	first := quicInitial(quicSpec{payload: quicCrypto(0, hello[:60])})
	second := quicInitial(quicSpec{packetNumber: 1, payload: quicCrypto(60, hello[60:])})
	// It holds no part of the ClientHello, so that reading goes on.
	large := quicInitial(quicSpec{payload: quicCrypto(5000, hello), size: 9000})

	for i := 0; i < 3; i++ {
		got, err := quicHost(t, whole)
		testutil.CheckResult(t, got, err, "example.org", nil)
		got, err = quicHost(t, second)
		testutil.CheckResult(t, got, err, "", io.ErrUnexpectedEOF)
		// more than is kept from one call to the next
		got, err = quicHost(t, large, large, large, large, large, large, large, large, first, second)
		testutil.CheckResult(t, got, err, "example.org", nil)
		got, err = quicHost(t, first)
		testutil.CheckResult(t, got, err, "", io.ErrUnexpectedEOF)
		got, err = quicHost(t, quicInitial(quicSpec{dcid: []byte("another."), payload: []byte{quicFrameTypePing}}))
		testutil.CheckResult(t, got, err, "", io.ErrUnexpectedEOF)
		got, err = quicHost(t, make([]byte, quicMinInitialDatagram))
		testutil.CheckResult(t, got, err, "", ErrNotQUIC)
	}
}

// TestHostConcurrent checks calls that run at the same time.
func TestHostConcurrent(t *testing.T) {
	datagrams := quicTestdata(t, "chrome.hex")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				got, err := quicHost(t, datagrams...)
				if got != "example.org" || err != nil {
					t.Errorf("want example.org, got %q, %v", got, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// quicHost calls Host on a connection that the datagrams come from.
func quicHost(t testing.TB, datagrams ...[]byte) (string, error) {
	t.Helper()
	return Host(&datagramReader{t: t, datagrams: datagrams})
}

// datagramReader stands in for a UDP connection: every call of Read
// returns one datagram, and what does not fit in the buffer is lost.
type datagramReader struct {
	t         testing.TB
	datagrams [][]byte
	// errWithLast is returned along with the last datagram.
	errWithLast error
	// errAfter is returned after the last datagram, io.EOF if nil.
	errAfter error
	// reads is the number of datagrams that were read.
	reads int
}

func (r *datagramReader) Read(p []byte) (int, error) {
	if r.reads == len(r.datagrams) {
		if r.errAfter != nil {
			return 0, r.errAfter
		}
		return 0, io.EOF
	}
	datagram := r.datagrams[r.reads]
	r.reads++
	if len(p) < len(datagram) {
		r.t.Errorf("datagram of %d bytes read into a buffer of %d bytes", len(datagram), len(p))
	}
	n := copy(p, datagram)
	if r.reads == len(r.datagrams) {
		return n, r.errWithLast
	}
	return n, nil
}

// quicTestDCID is the destination connection ID of the packets built by
// quicInitial unless another one is asked for.
var quicTestDCID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

// quicSpec describes the Initial packet built by quicInitial.
type quicSpec struct {
	// version is quicV1 if nil.
	version *quicVersion
	// dcid is quicTestDCID if nil.
	dcid  []byte
	scid  []byte
	token []byte

	packetNumber uint32
	// pnLength is the number of bytes of the packet number, 1 if zero.
	pnLength int
	// reserved is put in the reserved bits of the first byte.
	reserved byte
	// secretLabel is the label of the secret that the keys are derived
	// from, that of the client if empty.
	secretLabel string

	// payload holds the frames.
	payload []byte
	// size is the size that the packet is brought to with PADDING frames
	// after the payload, 1200 if zero. Nothing is added if it is negative.
	size int
}

// quicInitial returns a protected Initial packet.
func quicInitial(spec quicSpec) []byte {
	if spec.version == nil {
		spec.version = quicV1
	}
	if spec.dcid == nil {
		spec.dcid = quicTestDCID
	}
	if spec.pnLength == 0 {
		spec.pnLength = 1
	}
	if spec.size == 0 {
		spec.size = quicMinInitialDatagram
	}
	const tagLength = 16

	var header []byte
	header = append(header, 0xc0|spec.version.initialType<<4|spec.reserved|byte(spec.pnLength-1))
	header = append(header, quicVersionBytes(spec.version)...)
	header = append(header, byte(len(spec.dcid)))
	header = append(header, spec.dcid...)
	header = append(header, byte(len(spec.scid)))
	header = append(header, spec.scid...)
	header = append(header, quicVarint(uint64(len(spec.token)))...)
	header = append(header, spec.token...)

	payload := append([]byte{}, spec.payload...)
	// The length is written in two bytes if the packet is small enough
	// for that, as clients do.
	lengthSize := 2
	if spec.size >= 1<<14 || len(payload)+spec.pnLength+tagLength >= 1<<14 {
		lengthSize = 4
	}
	if padding := spec.size - len(header) - lengthSize - spec.pnLength - len(payload) - tagLength; padding > 0 {
		payload = append(payload, make([]byte, padding)...)
	}
	length := spec.pnLength + len(payload) + tagLength
	if lengthSize == 2 {
		header = append(header, quicVarint2(length)...)
	} else {
		header = append(header, 0x80|byte(length>>24), byte(length>>16), byte(length>>8), byte(length))
	}
	pnOffset := len(header)
	for i := spec.pnLength - 1; i >= 0; i-- {
		header = append(header, byte(spec.packetNumber>>(8*i)))
	}

	key, iv, hp := quicTestKeys(spec.version, spec.dcid, spec.secretLabel)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := iv
	for i := 0; i < 4; i++ {
		nonce[len(nonce)-1-i] ^= byte(spec.packetNumber >> (8 * i))
	}
	packet := aead.Seal(header, nonce[:], payload, header)

	// header protection
	hpBlock, err := aes.NewCipher(hp[:])
	if err != nil {
		panic(err)
	}
	var mask [aes.BlockSize]byte
	hpBlock.Encrypt(mask[:], packet[pnOffset+4:pnOffset+4+16])
	packet[0] ^= mask[0] & 0x0f
	for i := 0; i < spec.pnLength; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet
}

// quicTestKeys returns the keys of Initial packets. The secret they are
// derived from is that of the client unless another label is given.
func quicTestKeys(version *quicVersion, dcid []byte, secretLabel string) (key [16]byte, iv [12]byte, hp [16]byte) {
	if secretLabel == "" {
		return quicInitialKeys(version, dcid)
	}
	mac := hmac.New(sha256.New, version.salt[:])
	mac.Write(dcid)
	var secret [sha256.Size]byte
	hkdfExpandLabel(secret[:], mac.Sum(nil), secretLabel)
	hkdfExpandLabel(key[:], secret[:], version.key)
	hkdfExpandLabel(iv[:], secret[:], version.iv)
	hkdfExpandLabel(hp[:], secret[:], version.hp)
	return key, iv, hp
}

// quicLongHeader returns a packet with a long header that is not an Initial
// packet. Its content is of no use to anyone.
func quicLongHeader(version *quicVersion, packetType byte, size int) []byte {
	var packet []byte
	packet = append(packet, 0xc0|packetType<<4)
	packet = append(packet, quicVersionBytes(version)...)
	packet = append(packet, byte(len(quicTestDCID)))
	packet = append(packet, quicTestDCID...)
	packet = append(packet, 0) // source connection id
	if packetType != version.retryType {
		packet = append(packet, quicVarint2(size-len(packet)-2)...)
	}
	for len(packet) < size {
		packet = append(packet, 0xa5)
	}
	return packet
}

func quicVersionBytes(version *quicVersion) []byte {
	if version == quicV2 {
		return []byte{0x6b, 0x33, 0x43, 0xcf}
	}
	return []byte{0x00, 0x00, 0x00, 0x01}
}

// quicCrypto returns a CRYPTO frame.
func quicCrypto(offset int, data []byte) []byte {
	return quicCryptoAt(uint64(offset), data)
}

// quicCryptoAt returns a CRYPTO frame at an offset that may be larger than
// an int holds.
func quicCryptoAt(offset uint64, data []byte) []byte {
	return testutil.Join([]byte{quicFrameTypeCrypto}, quicVarint(offset), quicVarint(uint64(len(data))), data)
}

// quicVarint returns n as a variable-length integer in the shortest form.
func quicVarint(n uint64) []byte {
	switch {
	case n < 1<<6:
		return []byte{byte(n)}
	case n < 1<<14:
		return quicVarint2(int(n))
	case n < 1<<30:
		return []byte{0x80 | byte(n>>24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return []byte{0xc0 | byte(n>>56), byte(n >> 48), byte(n >> 40), byte(n >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// quicVarint2 returns n as a variable-length integer of two bytes.
func quicVarint2(n int) []byte {
	if n < 0 || n >= 1<<14 {
		panic("does not fit in two bytes")
	}
	return []byte{0x40 | byte(n>>8), byte(n)}
}

// quicClientHello returns a ClientHello as it is sent in CRYPTO frames,
// which is without a record header. It asks for the host, if that is not
// empty, in the last of several extensions.
func quicClientHello(host string) []byte {
	extensions := [][]byte{
		testutil.Extension(43, []byte{2, 0x03, 0x04}),     // supported_versions
		testutil.Extension(16, []byte{0, 3, 2, 'h', '3'}), // alpn
		testutil.Extension(57, make([]byte, 40)),          // quic_transport_parameters
	}
	if host != "" {
		extensions = append(extensions, testutil.ServerNameExtension(host))
	}
	return testutil.ClientHello(testutil.HelloSpec{Extensions: extensions})[5:] // without the record header
}

// quicTestdata returns the datagrams in a file of testdata, which
// holds one of them in a line, in hex.
func quicTestdata(t testing.TB, name string) [][]byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var datagrams [][]byte
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		datagrams = append(datagrams, unhex(t, line))
	}
	if len(datagrams) == 0 {
		t.Fatalf("no datagram in %s", name)
	}
	return datagrams
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// corrupt returns a copy of b with a bit of the byte at index i changed.
func corrupt(b []byte, i int) []byte {
	b = append([]byte{}, b...)
	b[i] ^= 0x01
	return b
}

// replace returns a copy of b with the bytes at index i replaced.
func replace(b []byte, i int, with ...byte) []byte {
	b = append([]byte{}, b...)
	copy(b[i:], with)
	return b
}
