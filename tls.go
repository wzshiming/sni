package sni

import (
	"fmt"
	"io"
	"sync"
)

const (
	recordHeaderLength = 5
	// maxRecordLength is the longest a record may be, see RFC 8446 section 5.1.
	maxRecordLength = 1 << 14

	recordTypeHandshake      = 0x16
	handshakeTypeClientHello = 0x01
	extensionTypeServerName  = 0
	nameTypeHostName         = 0

	// maxClientHelloLength is the length of the longest ClientHello, with
	// its handshake header, that TLSHost puts together from records.
	maxClientHelloLength = 1 << 16

	// maxHostNameLength is the length of the longest DNS name.
	maxHostNameLength = 255
)

// TLSHost returns the host name that a TLS client asks for in the
// server_name extension of its ClientHello.
//
// It reads the records that hold the ClientHello and nothing after them.
// A ClientHello is usually sent in one record, but a client may spread it
// over several. ErrNotFound is returned if the ClientHello carries no host
// name.
//
// If the ClientHello names more than one host, in more than one server_name
// extension or in one, the first is taken and the rest of the ClientHello is
// not looked at, as HTTPHost takes the first Host header.
func TLSHost(r io.Reader) (string, error) {
	buf := recordPool.Get().(*recordBuffer)
	defer func() {
		// A buffer that grew for a ClientHello in several records is not
		// kept, it would hold on to the memory for good.
		if cap(buf.data) <= maxRecordLength {
			recordPool.Put(buf)
		}
	}()

	hello, err := readClientHello(r, buf)
	if err != nil {
		return "", err
	}
	return parseClientHello(hello)
}

// recordBuffer is what the records of a ClientHello are read into.
// The header is here rather than on the stack, where it would escape to the
// heap once it is passed to Read.
type recordBuffer struct {
	header [recordHeaderLength]byte
	data   []byte
}

// recordPool is a pool of recordBuffer.
var recordPool = &sync.Pool{
	New: func() interface{} {
		// enough for the client hello of the common clients
		return &recordBuffer{data: make([]byte, 2048)}
	},
}

// readClientHello reads the handshake records that hold a ClientHello into
// buf, whose data is replaced by a larger slice if they do not fit, and
// returns the ClientHello with its handshake header.
//
// A handshake message may be split across records, see RFC 8446 section
// 5.1, so records are read until the message is complete.
func readClientHello(r io.Reader, buf *recordBuffer) ([]byte, error) {
	hello := buf.data[:0]
	for first := true; ; first = false {
		length, err := readRecordHeader(r, buf.header[:], first)
		if err != nil {
			return nil, err
		}
		if length == 0 {
			// Not allowed for handshake records, and it would let a peer
			// keep this loop going without sending any of the message.
			return nil, malformed("empty record")
		}
		if len(hello)+length > maxClientHelloLength {
			return nil, fmt.Errorf("client hello too long: more than %d bytes", maxClientHelloLength)
		}
		if cap(hello)-len(hello) < length {
			grown := make([]byte, len(hello), len(hello)+length)
			copy(grown, hello)
			hello = grown
			buf.data = grown
		}
		start := len(hello)
		hello = hello[:start+length]
		n, err := io.ReadFull(r, hello[start:])
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("record: read %d of %d bytes: %w", n, length, err)
		}

		// Check the type before more records are waited for.
		if hello[0] != handshakeTypeClientHello {
			return nil, fmt.Errorf("not a client hello: handshake type %d", hello[0])
		}
		if len(hello) < handshakeHeaderLength {
			continue
		}
		messageLength := handshakeHeaderLength + (int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3]))
		if messageLength > maxClientHelloLength {
			return nil, fmt.Errorf("client hello too long: %d", messageLength)
		}
		if len(hello) >= messageLength {
			return hello[:messageLength], nil
		}
	}
}

// readRecordHeader reads the header of a handshake record into header and
// returns the length of the record's content.
//
// For the first record of the stream, the header is checked before the rest
// of it is asked for: a peer that speaks another protocol may have sent fewer
// bytes than that and be waiting for an answer, so reading more would block.
func readRecordHeader(r io.Reader, header []byte, first bool) (int, error) {
	if !first {
		n, err := io.ReadFull(r, header)
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, fmt.Errorf("record header: %q: %w", header[:n], err)
		}
		// A handshake message must not be interleaved with records of
		// another type.
		if header[0] != recordTypeHandshake || header[1] != 0x03 {
			return 0, fmt.Errorf("unexpected record in client hello: %q", header)
		}
	} else {
		n, err := io.ReadAtLeast(r, header, 1)
		if err != nil {
			return 0, fmt.Errorf("record header: %w", err)
		}
		if header[0] != recordTypeHandshake {
			return 0, newNotTLSError(header[:n])
		}
		if n < recordHeaderLength {
			m, err := io.ReadFull(r, header[n:])
			n += m
			if err != nil {
				return 0, fmt.Errorf("record header: %q: %w", header[:n], err)
			}
		}
		if header[1] != 0x03 {
			return 0, newNotTLSError(header[:n])
		}
	}

	length := int(header[3])<<8 | int(header[4])
	if length > maxRecordLength {
		return 0, fmt.Errorf("record too long: %d", length)
	}
	return length, nil
}

// notTLSError is an ErrNotTLS that shows the start of the stream.
//
// Finding out that a stream is not TLS is the normal case where several
// protocols share a port, so the message is only formatted on demand.
type notTLSError struct {
	header [recordHeaderLength]byte
	n      int
}

func newNotTLSError(header []byte) error {
	e := &notTLSError{}
	e.n = copy(e.header[:], header)
	return e
}

func (e *notTLSError) Error() string {
	return fmt.Sprintf("%s: %q", ErrNotTLS.Error(), e.header[:e.n])
}

func (e *notTLSError) Unwrap() error {
	return ErrNotTLS
}

// parseClientHello returns the host name in a record holding a ClientHello.
func parseClientHello(record []byte) (string, error) {
	p := parser(record)

	handshakeType, ok := p.uint8()
	if !ok {
		return "", malformed("empty record")
	}
	if handshakeType != handshakeTypeClientHello {
		return "", fmt.Errorf("not a client hello: handshake type %d", handshakeType)
	}

	// length of the handshake message, version, random
	if !p.skip(3 + 2 + 32) {
		return "", malformed("too short")
	}
	if _, ok = p.vector8(); !ok {
		return "", malformed("session id")
	}
	if _, ok = p.vector16(); !ok {
		return "", malformed("cipher suites")
	}
	if _, ok = p.vector8(); !ok {
		return "", malformed("compression methods")
	}

	if len(p) == 0 {
		// a client hello without extensions
		return "", ErrNotFound
	}
	extensions, ok := p.vector16()
	if !ok {
		return "", malformed("extensions")
	}
	for len(extensions) > 0 {
		extensionType, ok := extensions.uint16()
		if !ok {
			return "", malformed("extension type")
		}
		data, ok := extensions.vector16()
		if !ok {
			return "", malformed(fmt.Sprintf("extension %d", extensionType))
		}
		if extensionType == extensionTypeServerName {
			return parseServerName(data)
		}
	}
	return "", ErrNotFound
}

// parseServerName returns the first host name in the data of a server_name
// extension, which is a list of names that each have a type.
func parseServerName(data parser) (string, error) {
	if len(data) == 0 {
		return "", ErrNotFound
	}
	names, ok := data.vector16()
	if !ok {
		return "", malformed("server name list")
	}
	for len(names) > 0 {
		nameType, ok := names.uint8()
		if !ok {
			return "", malformed("server name type")
		}
		name, ok := names.vector16()
		if !ok {
			return "", malformed("server name")
		}
		if nameType != nameTypeHostName {
			continue
		}

		if len(name) == 0 {
			return "", ErrNotFound
		}
		if len(name) > maxHostNameLength {
			return "", fmt.Errorf("host name too long: %d", len(name))
		}
		// White space, control characters and characters such as "/" or
		// "@" are not allowed in a host name. A peer that sends them may be
		// trying to inject them into logs or into a request built from the
		// name, so there is no host to report. This is the same rule as
		// HTTPHost applies.
		if err := checkHost([]byte(name)); err != nil {
			return "", fmt.Errorf("%w in host name", err)
		}
		return string(name), nil
	}
	return "", ErrNotFound
}

func malformed(what string) error {
	return fmt.Errorf("malformed client hello: %s", what)
}

// parser consumes the fields of a TLS structure from the front of a slice.
// Its methods report false, and consume nothing, if the slice is too short.
type parser []byte

func (p *parser) skip(n int) bool {
	if len(*p) < n {
		return false
	}
	*p = (*p)[n:]
	return true
}

func (p *parser) uint8() (int, bool) {
	b := *p
	if len(b) < 1 {
		return 0, false
	}
	*p = b[1:]
	return int(b[0]), true
}

func (p *parser) uint16() (int, bool) {
	b := *p
	if len(b) < 2 {
		return 0, false
	}
	*p = b[2:]
	return int(b[0])<<8 | int(b[1]), true
}

// vector8 consumes a field that is preceded by its length in one byte.
func (p *parser) vector8() (parser, bool) {
	rest := *p
	n, ok := rest.uint8()
	if !ok || len(rest) < n {
		return nil, false
	}
	*p = rest[n:]
	return rest[:n], true
}

// vector16 consumes a field that is preceded by its length in two bytes.
func (p *parser) vector16() (parser, bool) {
	rest := *p
	n, ok := rest.uint16()
	if !ok || len(rest) < n {
		return nil, false
	}
	*p = rest[n:]
	return rest[:n], true
}
