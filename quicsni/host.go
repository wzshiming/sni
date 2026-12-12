// Package quicsni finds the host name that a QUIC client asks for, and
// shares a UDP socket among QUIC servers by that name with a Mux. Package
// quicid finds it for a client that carries its connection on from another
// address, by the connection IDs of the servers.
package quicsni

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/wzshiming/sni/internal/wire"
)

// ErrNotQUIC is returned by Host, possibly wrapped, when the first datagram
// does not hold an Initial packet of a QUIC client. Test for it with
// errors.Is.
var ErrNotQUIC = errors.New("not a QUIC initial packet")

const (
	quicVersion1 = 0x00000001
	// quicVersion2 is the version of RFC 9369.
	quicVersion2 = 0x6b3343cf

	// quicMinInitialDatagram is the size of the smallest datagram that may
	// carry an Initial packet, see RFC 9000 section 14.1.
	quicMinInitialDatagram = 1200

	// quicMaxConnIDLength is the length of the longest connection ID.
	quicMaxConnIDLength = 20

	// quicMaxPacketNumberLength is the length of the longest encoding of
	// a packet number. Header protection is sampled as if it were used.
	quicMaxPacketNumberLength = 4
	quicSampleLength          = 16

	quicFrameTypePadding         = 0x00
	quicFrameTypePing            = 0x01
	quicFrameTypeAck             = 0x02
	quicFrameTypeAckECN          = 0x03
	quicFrameTypeCrypto          = 0x06
	quicFrameTypeConnectionClose = 0x1c

	// maxDatagramLength is more than the payload of a UDP datagram can be.
	maxDatagramLength = 1 << 16

	// maxQUICDatagrams is the number of datagrams that Host reads
	// before it gives up. A client sends its ClientHello in two or three,
	// may follow up with ten of 0-RTT data, and sends the ClientHello
	// again if a part of it was lost.
	maxQUICDatagrams = 16

	// quicPlainLength is the size of the buffer for what is taken from
	// the packets, enough for the two datagrams of a browser.
	quicPlainLength = 4096

	// maxQUICClientHelloLength is the length of the longest ClientHello,
	// with its header, that Host puts together.
	maxQUICClientHelloLength = 1 << 16
)

// Host returns the host name that a QUIC client asks for in the
// server_name extension of its ClientHello.
//
// Every call of Read on r has to return one UDP datagram of the client, as
// a net.Conn of a UDP connection does. Read is given a buffer that holds
// the largest datagram.
//
// A ClientHello with a post-quantum key share, as browsers send it, does
// not fit in one datagram, so Host reads datagrams until the
// ClientHello is complete and nothing after that. Its parts may come in
// any order. Host gives up after 16 datagrams.
//
// QUIC version 1 and version 2 are understood. ErrNotQUIC is returned,
// without another datagram being waited for, if the first datagram holds
// no Initial packet of a QUIC client. sni.ErrNotFound is returned if the
// ClientHello carries no host name. If it names more than one, the first is
// taken, as tlssni.Host does.
func Host(r io.Reader) (string, error) {
	s := hostPool.Get().(*quicSniffer)
	defer s.release()

	for {
		n, readErr := r.Read(s.buffer)
		if n == 0 && readErr != nil {
			return "", quicReadError(s.count, readErr)
		}
		host, err := s.add(s.buffer[:n])
		if err != errIncomplete {
			return host, err
		}
		if readErr != nil {
			return "", quicReadError(s.count, readErr)
		}
	}
}

// add takes the next datagram of the client and returns the host name once
// the ClientHello is complete. errIncomplete is returned as long as another
// datagram is needed for it.
//
// The datagram is not kept, so its buffer can be reused for the next one.
func (s *quicSniffer) add(datagram []byte) (string, error) {
	s.count++
	err := s.datagram(datagram)
	if err == nil {
		hello, err := s.clientHello()
		if err == nil {
			return wire.ParseClientHello(hello)
		}
		if err != errIncomplete {
			return "", err
		}
	} else if _, ok := err.(*notQUICError); !ok || !s.keys.opened {
		// Nothing so far was QUIC. A peer that speaks another protocol
		// may be waiting for an answer, so reading on would block.
		return "", err
	}
	// Otherwise the datagram is one that a client sends between those of
	// its ClientHello, such as one with a 0-RTT packet.

	if s.count >= maxQUICDatagrams {
		return "", fmt.Errorf("client hello incomplete after %d datagrams", maxQUICDatagrams)
	}
	return "", errIncomplete
}

// errIncomplete is returned by clientHello as long as a part of the
// ClientHello is missing.
var errIncomplete = errors.New("incomplete client hello")

// quicReadError returns the error for a failed read after count datagrams.
func quicReadError(count int, err error) error {
	if count == 0 {
		return fmt.Errorf("datagram: %w", err)
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("client hello incomplete after %d datagrams: %w", count, err)
}

// quicSniffer collects the ClientHello from the Initial packets of
// a connection.
type quicSniffer struct {
	// buffer is what Host reads the datagrams into. A sniffer that is
	// given its datagrams, as a Mux does, has none.
	buffer []byte
	// count is the number of datagrams taken.
	count int
	keys  quicKeys
	// plain holds the headers and the payloads of the last packets
	// without their protection.
	plain []byte
	// fragments are the parts of the ClientHello that were found. Their
	// data is in plain or in what plain was before.
	fragments []quicFragment
	// hello is where a ClientHello that came in more than one fragment is
	// put together.
	hello []byte
}

// quicFragment is the data of a CRYPTO frame.
type quicFragment struct {
	offset int
	data   []byte
}

// quicFragments sorts fragments by offset. It is a pointer for
// sort.Interface to take it without an allocation.
type quicFragments []quicFragment

func (f *quicFragments) Len() int           { return len(*f) }
func (f *quicFragments) Less(i, j int) bool { return (*f)[i].offset < (*f)[j].offset }
func (f *quicFragments) Swap(i, j int)      { (*f)[i], (*f)[j] = (*f)[j], (*f)[i] }

// hostPool is a pool of quicSniffer with a buffer, for Host.
var hostPool = &sync.Pool{
	New: func() interface{} {
		return &quicSniffer{
			buffer: make([]byte, maxDatagramLength),
			plain:  make([]byte, 0, quicPlainLength),
		}
	},
}

// snifferPool is a pool of quicSniffer without a buffer, for those that
// are given their datagrams. They wait for the next datagram of their
// client, so they do not keep a buffer as large as hostPool's.
var snifferPool = &sync.Pool{
	New: func() interface{} {
		return &quicSniffer{
			plain: make([]byte, 0, quicPlainLength),
		}
	},
}

// newSniffer returns a quicSniffer that is given its datagrams with add.
func newSniffer() *quicSniffer {
	return snifferPool.Get().(*quicSniffer)
}

// release returns s to its pool.
func (s *quicSniffer) release() {
	// Buffers that grew beyond what a connection normally takes are not
	// kept, a single large ClientHello would hold them for good.
	const maxKept = 1 << 16
	s.keys = quicKeys{}
	s.count = 0
	s.plain = s.plain[:0]
	if cap(s.plain) > maxKept {
		s.plain = nil
	}
	s.hello = s.hello[:0]
	if cap(s.hello) > maxKept {
		s.hello = nil
	}
	for i := range s.fragments {
		s.fragments[i] = quicFragment{}
	}
	s.fragments = s.fragments[:0]
	if cap(s.fragments) > 1024 {
		s.fragments = nil
	}
	if s.buffer != nil {
		hostPool.Put(s)
	} else {
		snifferPool.Put(s)
	}
}

// datagram collects the ClientHello data of the Initial packets in
// a datagram. A notQUICError is returned if it took none from the datagram.
func (s *quicSniffer) datagram(datagram []byte) error {
	// A server discards an Initial packet in a smaller datagram, so that
	// no host named in it is ever asked for. This also tells most other
	// protocols from QUIC without a look at the datagram.
	if len(datagram) < quicMinInitialDatagram {
		return newNotQUICError("datagram too short", datagram)
	}

	// A datagram may hold several packets, such as an Initial packet
	// followed by a 0-RTT packet.
	opened := false
	var notQUIC error
	for rest := datagram; len(rest) > 0; {
		header, err := parseQUICHeader(rest)
		if err != nil {
			notQUIC = err
			break
		}
		packet := rest[:header.end]
		rest = rest[header.end:]
		if !header.initial {
			continue
		}

		payload, err := s.open(packet, header)
		if err != nil {
			if _, ok := err.(*notQUICError); !ok {
				return err
			}
			notQUIC = err
			break
		}
		opened = true
		err = s.frames(payload)
		if err != nil {
			return err
		}
	}
	if opened {
		// What follows the packets that could be read does not matter.
		return nil
	}
	if notQUIC == nil {
		notQUIC = newNotQUICError("no initial packet", datagram)
	}
	return notQUIC
}

// quicVersion holds what differs between the versions of QUIC.
type quicVersion struct {
	salt [20]byte
	// labels of the key, the IV and the header protection key
	key, iv, hp string
	// values of the type bits of a long header
	initialType, retryType byte
}

var (
	quicV1 = &quicVersion{
		// RFC 9001 section 5.2
		salt: [20]byte{
			0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
			0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
		},
		key:         "quic key",
		iv:          "quic iv",
		hp:          "quic hp",
		initialType: 0,
		retryType:   3,
	}
	quicV2 = &quicVersion{
		// RFC 9369 section 3.3.1
		salt: [20]byte{
			0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
			0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
		},
		key:         "quicv2 key",
		iv:          "quicv2 iv",
		hp:          "quicv2 hp",
		initialType: 1,
		retryType:   0,
	}
)

// quicHeader is what the header of a packet with a long header tells
// without its protection removed.
type quicHeader struct {
	version *quicVersion
	// initial reports whether it is an Initial packet. The fields below
	// that are only set for those.
	initial bool
	dcid    []byte
	// pnOffset is where the packet number starts.
	pnOffset int
	// end is where the packet ends in the datagram.
	end int
}

// parseQUICHeader parses the header of the packet at the start of b,
// see RFC 9000 section 17.2.
func parseQUICHeader(b []byte) (quicHeader, error) {
	var header quicHeader

	// the first byte, the version and the lengths of the connection IDs
	if len(b) < 1+4+1+1 {
		return header, newNotQUICError("packet too short", b)
	}
	if b[0]&0x80 == 0 {
		return header, newNotQUICError("not a long header", b)
	}
	switch uint32(b[1])<<24 | uint32(b[2])<<16 | uint32(b[3])<<8 | uint32(b[4]) {
	case quicVersion1:
		header.version = quicV1
	case quicVersion2:
		header.version = quicV2
	default:
		return header, newNotQUICError("unsupported version", b)
	}
	if b[0]&0x40 == 0 {
		return header, newNotQUICError("fixed bit not set", b)
	}
	packetType := b[0] >> 4 & 0x03

	p := wire.Parser(b[5:])
	dcid, ok := p.Vector8()
	if !ok || len(dcid) > quicMaxConnIDLength {
		return header, newNotQUICError("malformed destination connection id", b)
	}
	scid, ok := p.Vector8()
	if !ok || len(scid) > quicMaxConnIDLength {
		return header, newNotQUICError("malformed source connection id", b)
	}

	if packetType == header.version.retryType {
		// A Retry packet has no length, it takes the rest of the datagram.
		header.end = len(b)
		return header, nil
	}
	if packetType == header.version.initialType {
		header.initial = true
		header.dcid = dcid
		token, ok := p.Varint()
		if !ok || token > uint64(len(p)) {
			return header, newNotQUICError("malformed token", b)
		}
		p = p[token:]
	}
	length, ok := p.Varint()
	if !ok || length > uint64(len(p)) {
		return header, newNotQUICError("malformed packet length", b)
	}
	header.pnOffset = len(b) - len(p)
	header.end = header.pnOffset + int(length)
	return header, nil
}

// quicKeys are the keys that protect the Initial packets of a client.
// Anyone can derive them, they keep nothing secret, see RFC 9001 section 5.
type quicKeys struct {
	version *quicVersion
	dcid    [quicMaxConnIDLength]byte
	dcidLen int
	// opened reports whether a packet was opened with the keys.
	opened bool

	aead cipher.AEAD
	iv   [12]byte
	hp   cipher.Block
}

// matches reports whether the keys are those of the packet with the header.
func (k *quicKeys) matches(header quicHeader) bool {
	return k.version == header.version && bytes.Equal(k.dcid[:k.dcidLen], header.dcid)
}

// derive sets the keys to those of the packet with the header.
func (k *quicKeys) derive(header quicHeader) error {
	key, iv, hp := quicInitialKeys(header.version, header.dcid)

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	hpBlock, err := aes.NewCipher(hp[:])
	if err != nil {
		return err
	}

	*k = quicKeys{version: header.version, aead: aead, iv: iv, hp: hpBlock}
	k.dcidLen = copy(k.dcid[:], header.dcid)
	return nil
}

// quicInitialKeys returns the key, the IV and the header protection key of
// the Initial packets that a client sends to the destination connection ID
// of its first packet, see RFC 9001 section 5.2.
func quicInitialKeys(version *quicVersion, dcid []byte) (key [16]byte, iv [12]byte, hp [16]byte) {
	// HKDF-Extract
	secret := hmacSHA256(version.salt[:], dcid)

	var clientSecret [sha256.Size]byte
	hkdfExpandLabel(clientSecret[:], secret[:], "client in")
	hkdfExpandLabel(key[:], clientSecret[:], version.key)
	hkdfExpandLabel(iv[:], clientSecret[:], version.iv)
	hkdfExpandLabel(hp[:], clientSecret[:], version.hp)
	return key, iv, hp
}

// hkdfExpandLabel fills out, which is no longer than a SHA-256 hash, with
// HKDF-Expand-Label of the secret and the label with an empty context,
// see RFC 8446 section 7.1.
func hkdfExpandLabel(out, secret []byte, label string) {
	const prefix = "tls13 "

	var buf [hmacMaxMessageLength]byte
	info := buf[:0]
	info = append(info, byte(len(out)>>8), byte(len(out)))
	info = append(info, byte(len(prefix)+len(label)))
	info = append(info, prefix...)
	info = append(info, label...)
	info = append(info, 0) // length of the context
	info = append(info, 1) // HKDF-Expand: number of the block

	sum := hmacSHA256(secret, info)
	copy(out, sum[:])
}

// hmacMaxMessageLength is the length of the longest message that
// hmacSHA256 takes.
const hmacMaxMessageLength = 32

// hmacSHA256 returns the HMAC of a message of at most hmacMaxMessageLength
// bytes with a key that is no longer than a block of SHA-256.
//
// It does what crypto/hmac does for these lengths, but on the stack: the
// keys are derived for every connection, and they are no secret.
func hmacSHA256(key, message []byte) [sha256.Size]byte {
	var (
		inner [sha256.BlockSize + hmacMaxMessageLength]byte
		outer [sha256.BlockSize + sha256.Size]byte
	)
	if len(key) > sha256.BlockSize || len(message) > hmacMaxMessageLength {
		panic("sni: hmac input too long")
	}
	for i := 0; i < sha256.BlockSize; i++ {
		inner[i] = 0x36
		outer[i] = 0x5c
	}
	for i, c := range key {
		inner[i] ^= c
		outer[i] ^= c
	}
	n := copy(inner[sha256.BlockSize:], message)
	sum := sha256.Sum256(inner[:sha256.BlockSize+n])
	copy(outer[sha256.BlockSize:], sum[:])
	return sha256.Sum256(outer[:])
}

// open removes the protection of an Initial packet and returns its payload,
// see RFC 9001 sections 5.3 and 5.4.
func (s *quicSniffer) open(packet []byte, header quicHeader) ([]byte, error) {
	keys := &s.keys
	if !keys.matches(header) {
		// A client sends all packets to the same connection ID until it
		// hears from the server, which it does not before its ClientHello
		// was seen here.
		if keys.opened {
			return nil, newNotQUICError("packet of another connection", packet)
		}
		err := keys.derive(header)
		if err != nil {
			return nil, err
		}
	}

	pnOffset := header.pnOffset
	if len(packet)-pnOffset < quicMaxPacketNumberLength+quicSampleLength {
		return nil, newNotQUICError("packet too short", packet)
	}
	var mask [aes.BlockSize]byte
	sample := packet[pnOffset+quicMaxPacketNumberLength:]
	keys.hp.Encrypt(mask[:], sample[:quicSampleLength])

	first := packet[0] ^ mask[0]&0x0f
	pnLength := int(first&0x03) + 1
	headerLength := pnOffset + pnLength

	// What is taken from a packet is shorter than the packet. If there is
	// no room for it, go on in a new buffer: the fragments found so far
	// keep hold of the one they are in.
	if cap(s.plain)-len(s.plain) < len(packet) {
		size := quicPlainLength
		if size < len(packet) {
			size = len(packet)
		}
		s.plain = make([]byte, 0, size)
	}

	// The header is authenticated as it was before it was protected,
	// which is restored in a copy next to the payload.
	start := len(s.plain)
	s.plain = append(s.plain, packet[:headerLength]...)
	plainHeader := s.plain[start:]
	plainHeader[0] = first
	nonce := keys.iv
	for i := 0; i < pnLength; i++ {
		plainHeader[pnOffset+i] ^= mask[1+i]
		// No packet was acknowledged yet, so the packet number is sent
		// in full.
		nonce[len(nonce)-pnLength+i] ^= plainHeader[pnOffset+i]
	}

	plain, err := keys.aead.Open(s.plain, nonce[:], packet[headerLength:], plainHeader)
	if err != nil {
		s.plain = s.plain[:start]
		// Random data that looks like a header ends here.
		return nil, newNotQUICError("authentication failed", packet)
	}
	s.plain = plain
	keys.opened = true

	if first&0x0c != 0 {
		return nil, malformedQUIC("reserved bits set")
	}
	return plain[start+headerLength:], nil
}

// frames collects the data of the CRYPTO frames in the payload of an
// Initial packet. No frames but those listed in RFC 9000 section 12.4 are
// allowed there.
func (s *quicSniffer) frames(payload []byte) error {
	p := wire.Parser(payload)
	for len(p) > 0 {
		frameType := p[0]
		p = p[1:]
		switch frameType {
		case quicFrameTypePadding:
			// Padding fills most of a datagram of a client, so its
			// zeros are skipped eight at a time.
			for len(p) >= 8 && binary.LittleEndian.Uint64(p) == 0 {
				p = p[8:]
			}
			for len(p) > 0 && p[0] == quicFrameTypePadding {
				p = p[1:]
			}

		case quicFrameTypePing:

		case quicFrameTypeAck, quicFrameTypeAckECN:
			// largest acknowledged, delay
			if !p.SkipVarints(2) {
				return malformedQUIC("ack frame")
			}
			ranges, ok := p.Varint()
			if !ok {
				return malformedQUIC("ack frame")
			}
			// first range
			if !p.SkipVarints(1) {
				return malformedQUIC("ack frame")
			}
			for ; ranges > 0; ranges-- {
				// gap, range
				if !p.SkipVarints(2) {
					return malformedQUIC("ack frame")
				}
			}
			// ECN counts
			if frameType == quicFrameTypeAckECN && !p.SkipVarints(3) {
				return malformedQUIC("ack frame")
			}

		case quicFrameTypeCrypto:
			offset, ok := p.Varint()
			if !ok {
				return malformedQUIC("crypto frame")
			}
			length, ok := p.Varint()
			if !ok || length > uint64(len(p)) {
				return malformedQUIC("crypto frame")
			}
			data := p[:length]
			p = p[length:]
			// What starts behind the longest ClientHello is not part of
			// one.
			if len(data) > 0 && offset < maxQUICClientHelloLength {
				s.fragments = append(s.fragments, quicFragment{offset: int(offset), data: data})
			}

		case quicFrameTypeConnectionClose:
			// error code, frame type
			if !p.SkipVarints(2) {
				return malformedQUIC("connection close frame")
			}
			reason, ok := p.Varint()
			if !ok || reason > uint64(len(p)) {
				return malformedQUIC("connection close frame")
			}
			p = p[reason:]

		default:
			return malformedQUIC(fmt.Sprintf("frame type %#x", frameType))
		}
	}
	return nil
}

// clientHello puts the fragments together and returns the ClientHello with
// its handshake header. errIncomplete is returned as long as a part of it
// is missing.
func (s *quicSniffer) clientHello() ([]byte, error) {
	// Clients send the fragments in any order, in one packet as well as
	// across packets.
	sort.Sort((*quicFragments)(&s.fragments))
	fragments := s.fragments

	if len(fragments) == 0 || fragments[0].offset != 0 {
		return nil, errIncomplete
	}
	// A ClientHello in a single fragment is used where it is.
	hello := fragments[0].data
	copied := false
	for _, fragment := range fragments[1:] {
		if fragment.offset > len(hello) {
			// a gap
			break
		}
		// Data that was sent twice has to be the same. If not, the server
		// could take another copy than is taken here and see another host.
		known := hello[fragment.offset:]
		data := fragment.data
		if len(known) >= len(data) {
			known = known[:len(data)]
		}
		if !bytes.Equal(known, data[:len(known)]) {
			return nil, malformedQUIC("conflicting crypto data")
		}
		data = data[len(known):]
		if len(data) == 0 {
			continue
		}
		if !copied {
			s.hello = append(s.hello[:0], hello...)
			copied = true
		}
		s.hello = append(s.hello, data...)
		hello = s.hello
	}

	// Check the type before the rest of the message is waited for.
	// The first fragment is not empty.
	if hello[0] != wire.HandshakeTypeClientHello {
		return nil, fmt.Errorf("not a client hello: handshake type %d", hello[0])
	}
	if len(hello) < wire.HandshakeHeaderLength {
		return nil, errIncomplete
	}
	length := wire.HandshakeHeaderLength + (int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3]))
	if length > maxQUICClientHelloLength {
		return nil, fmt.Errorf("client hello too long: %d", length)
	}
	if len(hello) < length {
		return nil, errIncomplete
	}
	return hello[:length], nil
}

func malformedQUIC(what string) error {
	return fmt.Errorf("malformed QUIC packet: %s", what)
}

// notQUICError is an ErrNotQUIC that tells what is wrong with the datagram
// and shows its start.
//
// Finding out that a datagram is not QUIC is the normal case where several
// protocols share a port, so the message is only formatted on demand.
type notQUICError struct {
	reason string
	// the first byte and the version of a long header
	header [5]byte
	n      int
}

func newNotQUICError(reason string, packet []byte) error {
	e := &notQUICError{reason: reason}
	e.n = copy(e.header[:], packet)
	return e
}

func (e *notQUICError) Error() string {
	if e.n == 0 {
		return fmt.Sprintf("%s: %s", ErrNotQUIC.Error(), e.reason)
	}
	return fmt.Sprintf("%s: %s: %x", ErrNotQUIC.Error(), e.reason, e.header[:e.n])
}

func (e *notQUICError) Unwrap() error {
	return ErrNotQUIC
}
