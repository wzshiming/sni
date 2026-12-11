package sni

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

const (
	// maxHTTPHeaderBytes is the size of the request line and headers
	// that HTTPHost reads before it gives up.
	maxHTTPHeaderBytes = 64 << 10

	// maxMethodLength is the length of the longest method that HTTPHost
	// accepts. The longest registered method has 17 characters.
	maxMethodLength = 32

	// httpVersionLength is the length of the version at the end of the
	// request line, such as "HTTP/1.1".
	httpVersionLength = len("HTTP/1.1")
)

// ErrHeaderTooLarge is returned by HTTPHost when no Host header is found
// in the first 64 KiB of the request.
var ErrHeaderTooLarge = errors.New("http header too large")

// HTTPHost returns the host from the HTTP header.
func HTTPHost(r io.Reader) (string, error) {
	return getHTTPHeader(r, []byte("host"))
}

// getHTTPHeader returns the value of the first header with the given name.
func getHTTPHeader(r io.Reader, key []byte) (string, error) {
	reader := readerPool.Get().(*bufio.Reader)
	reader.Reset(r)
	defer func() {
		reader.Reset(nil)
		readerPool.Put(reader)
	}()

	// remaining is the number of bytes that may still be consumed.
	remaining := maxHTTPHeaderBytes

	err := readRequestLine(reader, &remaining)
	if err != nil {
		return "", err
	}
	for {
		line, isPrefix, err := readLine(reader)
		if err != nil {
			return "", err
		}
		remaining -= len(line) + len("\r\n")
		if remaining < 0 {
			return "", ErrHeaderTooLarge
		}
		if isPrefix {
			// The line does not fit in the buffer. The rest of it must be
			// consumed here, otherwise it would be parsed as a new header.
			if hasHTTPHeaderKey(line, key) {
				return "", fmt.Errorf("%s header too long", string(key))
			}
			err = discardLine(reader, &remaining)
			if err != nil {
				return "", err
			}
			continue
		}

		// check for the end of the headers
		if len(line) == 0 {
			return "", ErrNotFound
		}

		// check for the key
		if !hasHTTPHeaderKey(line, key) {
			continue
		}

		host := bytes.TrimSpace(line[len(key)+1:])
		if len(host) == 0 {
			return "", ErrNotFound
		}
		// White space and control characters, a bare CR among them, are not
		// allowed in a host. Servers reject such a request or read the host
		// differently, so there is no host to report.
		for _, c := range host {
			if c <= ' ' || c == 0x7f {
				return "", fmt.Errorf("invalid character %q in %s header", c, string(key))
			}
		}
		return string(host), nil
	}
}

// readRequestLine consumes the request line and checks that it has the form
// "method SP request-target SP HTTP-version", see RFC 9112 section 3.
func readRequestLine(reader *bufio.Reader, remaining *int) error {
	methodLength, err := readMethod(reader)
	if err != nil {
		return err
	}

	// The line may not fit in the buffer, so only its end is kept:
	// the version and the space before it, and a CR that a line break
	// split between two reads may have left there.
	var tail [1 + httpVersionLength + 1]byte
	tailLength := 0
	lineLength := 0
	for {
		line, isPrefix, err := readLine(reader)
		if err != nil {
			return err
		}
		*remaining -= len(line) + len("\r\n")
		if *remaining < 0 {
			return ErrHeaderTooLarge
		}
		lineLength += len(line)
		if len(line) >= len(tail) {
			tailLength = copy(tail[:], line[len(line)-len(tail):])
		} else {
			keep := len(tail) - len(line)
			if keep > tailLength {
				keep = tailLength
			}
			copy(tail[:], tail[tailLength-keep:tailLength])
			tailLength = keep + copy(tail[keep:], line)
		}
		if !isPrefix {
			break
		}
	}

	end := tail[:tailLength]
	if len(end) > 0 && end[len(end)-1] == '\r' {
		end = end[:len(end)-1]
		lineLength--
	}
	// The method, a space, a request target of at least one byte,
	// a space and the version.
	if lineLength < methodLength+1+1+1+httpVersionLength ||
		!isHTTPVersion(end[len(end)-1-httpVersionLength:]) {
		return newNotHTTPError(end)
	}
	return nil
}

// readMethod checks that the stream starts with a method followed by
// a space and returns the length of the method. Nothing is consumed.
//
// The method is checked before the rest of the line is asked for: a peer
// that speaks another protocol may have sent less than a line and be
// waiting for an answer, so waiting for the line break would block.
func readMethod(reader *bufio.Reader) (int, error) {
	for n := 1; n <= maxMethodLength+1; n++ {
		b, err := reader.Peek(n)
		if len(b) < n {
			if err == io.EOF && n > 1 {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		c := b[n-1]
		switch {
		case c == ' ' && n > 1:
			return n - 1, nil
		case !isTokenChar(c):
			return 0, newNotHTTPError(b)
		}
	}
	b, _ := reader.Peek(maxMethodLength + 1)
	return 0, newNotHTTPError(b)
}

// isHTTPVersion reports whether b is " HTTP/" followed by a digit,
// a dot and a digit.
func isHTTPVersion(b []byte) bool {
	return len(b) == 1+httpVersionLength &&
		string(b[:6]) == " HTTP/" &&
		isDigit(b[6]) && b[7] == '.' && isDigit(b[8])
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

// isTokenChar reports whether c may appear in a token such as a method,
// see RFC 9110 section 5.6.2.
func isTokenChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', isDigit(c):
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// notHTTPError is an ErrNotHTTP that shows where the stream went wrong.
//
// Finding out that a stream is not HTTP is the normal case where several
// protocols share a port, so the message is only formatted on demand.
type notHTTPError struct {
	data [16]byte
	n    int
}

func newNotHTTPError(data []byte) error {
	e := &notHTTPError{}
	e.n = copy(e.data[:], data)
	return e
}

func (e *notHTTPError) Error() string {
	return fmt.Sprintf("%s: %q", ErrNotHTTP.Error(), e.data[:e.n])
}

func (e *notHTTPError) Unwrap() error {
	return ErrNotHTTP
}

// hasHTTPHeaderKey reports whether the header line has the given name,
// ignoring case.
func hasHTTPHeaderKey(line, key []byte) bool {
	if len(line) <= len(key) {
		return false
	}
	if line[len(key)] != ':' {
		return false
	}
	return bytes.EqualFold(line[:len(key)], key)
}

// readLine reads a line and returns it without its line break, like
// bufio.Reader.ReadLine. Unlike it, the end of the stream does not end a
// line: what is left there without a line break was cut off and is reported
// as io.ErrUnexpectedEOF.
func readLine(reader *bufio.Reader) (line []byte, isPrefix bool, err error) {
	line, err = reader.ReadSlice('\n')
	switch {
	case err == bufio.ErrBufferFull:
		return line, true, nil
	case err == io.EOF && len(line) > 0:
		return nil, false, io.ErrUnexpectedEOF
	case err != nil:
		return nil, false, err
	}

	line = line[:len(line)-1]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line, false, nil
}

// discardLine reads up to and including the next line break, however long
// the line is, as long as it does not consume more than *remaining bytes.
func discardLine(reader *bufio.Reader, remaining *int) error {
	for {
		line, isPrefix, err := readLine(reader)
		if err != nil {
			return err
		}
		*remaining -= len(line) + len("\r\n")
		if *remaining < 0 {
			return ErrHeaderTooLarge
		}
		if !isPrefix {
			return nil
		}
	}
}

// readerPool is a pool of bufio.Reader.
var readerPool = &sync.Pool{
	New: func() interface{} {
		return bufio.NewReader(nil)
	},
}
