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

	// maxHostNameLength is the length of the longest DNS name.
	maxHostNameLength = 255
)

// TLSHost returns the host name that a TLS client asks for in the
// server_name extension of its ClientHello.
//
// The host name has no port, since a ClientHello does not carry one,
// unlike the result of HTTPHost.
//
// It reads the first TLS record from r and nothing after it.
// ErrNotFound is returned if the ClientHello carries no host name.
func TLSHost(r io.Reader) (string, error) {
	buf := recordPool.Get().(*[]byte)
	defer recordPool.Put(buf)

	record, err := readRecord(r, buf)
	if err != nil {
		return "", err
	}
	return parseClientHello(record)
}

// recordPool is a pool of buffers that hold a record.
var recordPool = &sync.Pool{
	New: func() interface{} {
		// enough for the client hello of the common clients
		buf := make([]byte, 2048)
		return &buf
	},
}

// readRecord reads a handshake record from r into buf, which is replaced by
// a larger one if the record does not fit, and returns the record's content.
func readRecord(r io.Reader, buf *[]byte) ([]byte, error) {
	header := (*buf)[:recordHeaderLength]

	// Check the record header before asking for the rest of the record:
	// a peer that speaks another protocol may have sent fewer bytes than that
	// and be waiting for an answer, so reading more would block.
	n, err := io.ReadAtLeast(r, header, 1)
	if err != nil {
		return nil, fmt.Errorf("record header: %w", err)
	}
	if header[0] != recordTypeHandshake {
		return nil, newNotTLSError(header[:n])
	}
	if n < recordHeaderLength {
		m, err := io.ReadFull(r, header[n:])
		n += m
		if err != nil {
			return nil, fmt.Errorf("record header: %q: %w", header[:n], err)
		}
	}
	if header[1] != 0x03 {
		return nil, newNotTLSError(header[:n])
	}

	length := int(header[3])<<8 | int(header[4])
	if length > maxRecordLength {
		return nil, fmt.Errorf("record too long: %d", length)
	}
	if length > len(*buf) {
		*buf = make([]byte, length)
	}
	record := (*buf)[:length]
	n, err = io.ReadFull(r, record)
	if err != nil {
		return nil, fmt.Errorf("record: read %d of %d bytes: %w", n, length, err)
	}
	return record, nil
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
		// White space and control characters are not allowed in a host
		// name. A peer that sends them may be trying to inject them into
		// logs or into a request built from the name, so there is no host
		// to report. This is the same rule as HTTPHost applies.
		for _, c := range name {
			if c <= ' ' || c == 0x7f {
				return "", fmt.Errorf("invalid character %q in host name", c)
			}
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
