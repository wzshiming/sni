// Package tlssni finds the host name that a TLS client asks for.
package tlssni

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/wzshiming/sni/internal/wire"
)

const (
	recordHeaderLength = 5
	// maxRecordLength is the longest a record may be, see RFC 8446 section 5.1.
	maxRecordLength = 1 << 14

	recordTypeHandshake = 0x16

	// maxClientHelloLength is the length of the longest ClientHello, with
	// its handshake header, that Host puts together from records.
	maxClientHelloLength = 1 << 16
)

// ErrNotTLS is returned by Host, possibly wrapped, when the stream does not
// start with a TLS handshake record. Test for it with errors.Is.
var ErrNotTLS = errors.New("not a TLS handshake")

// Host returns the host name that a TLS client asks for in the
// server_name extension of its ClientHello.
//
// It reads the records that hold the ClientHello and nothing after them.
// A ClientHello is usually sent in one record, but a client may spread it
// over several. sni.ErrNotFound is returned if the ClientHello carries no host
// name.
//
// If the ClientHello names more than one host, in more than one server_name
// extension or in one, the first is taken and the rest of the ClientHello is
// not looked at, as httpsni.Host takes the first Host header.
func Host(r io.Reader) (string, error) {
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
	return wire.ParseClientHello(hello)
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
			return nil, wire.Malformed("empty record")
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
		if hello[0] != wire.HandshakeTypeClientHello {
			return nil, fmt.Errorf("not a client hello: handshake type %d", hello[0])
		}
		if len(hello) < wire.HandshakeHeaderLength {
			continue
		}
		messageLength := wire.HandshakeHeaderLength + (int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3]))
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
