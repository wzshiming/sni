package sni

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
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
//
// It reads the request line and the headers up to the first Host header and
// one byte after it, and nothing more: the host is known as soon as that
// header is complete. If the request has more than one Host header, the
// first is taken, as TLSHost and QUICHost take the first server_name. A Host
// header that is continued on the next line, or a header line before it that
// servers reject or read differently, such as one with white space before
// the colon, is an error: a server could take another host from it.
//
// If the request target is in absolute form, as in a request sent to a
// proxy, the host is taken from it and the Host header is ignored, see
// RFC 9112 section 3.2.2.
func HTTPHost(r io.Reader) (string, error) {
	return getHTTPHeader(r, []byte("host"))
}

// getHTTPHeader returns the value of the first header with the given name,
// or the authority of a request target in absolute form, which takes the
// place of the Host header.
func getHTTPHeader(r io.Reader, key []byte) (string, error) {
	reader := readerPool.Get().(*bufio.Reader)
	reader.Reset(r)
	defer func() {
		reader.Reset(nil)
		readerPool.Put(reader)
	}()

	// remaining is the number of bytes that may still be consumed.
	remaining := maxHTTPHeaderBytes

	authority, err := readRequestLine(reader, &remaining)
	if err != nil {
		return "", err
	}
	if authority != "" {
		if err := checkHTTPHost(authority); err != nil {
			return "", fmt.Errorf("%w in request target", err)
		}
		return authority, nil
	}

	for first := true; ; first = false {
		line, isPrefix, err := readLine(reader)
		if err != nil {
			return "", err
		}
		remaining -= len(line) + len("\r\n")
		if remaining < 0 {
			return "", ErrHeaderTooLarge
		}

		// check for the end of the headers
		if len(line) == 0 && !isPrefix {
			return "", ErrNotFound
		}

		isKey := false
		if line[0] == ' ' || line[0] == '\t' {
			// The line continues the one before (obs-fold), see RFC 9112
			// section 5.2. That is never the header looked for, which ends
			// the search.
			if first {
				return "", errors.New("white space before the first header")
			}
		} else {
			nameLength, ok := headerNameLength(line)
			if !ok {
				return "", newInvalidHeaderError(line)
			}
			isKey = nameLength == len(key) && bytes.EqualFold(line[:nameLength], key)
		}

		if isPrefix {
			// The line does not fit in the buffer. The rest of it must be
			// consumed here, otherwise it would be parsed as a new header.
			if isKey {
				return "", fmt.Errorf("%s header too long", string(key))
			}
			err = discardLine(reader, &remaining)
			if err != nil {
				return "", err
			}
			continue
		}
		if !isKey {
			continue
		}

		value := bytes.TrimSpace(line[len(key)+1:])
		if err := checkHTTPHost(value); err != nil {
			return "", fmt.Errorf("%w in %s header", err, string(key))
		}
		// Servers either reject a header that goes on in the next line
		// or join that line to it, so a host that goes on there is not
		// the whole host. A complete request always has another line, so
		// waiting for its first byte does not block.
		next, err := reader.Peek(1)
		if len(next) == 0 {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		if next[0] == ' ' || next[0] == '\t' {
			return "", fmt.Errorf("%s header continued on the next line", string(key))
		}
		if len(value) == 0 {
			return "", ErrNotFound
		}
		return string(value), nil
	}
}

// headerNameLength returns the length of the name at the start of a header
// line. The name must be a token followed directly by a colon, see RFC 9112
// section 5.1: servers reject white space before the colon, or take the line
// for another header than it seems to be.
func headerNameLength(line []byte) (int, bool) {
	i := 0
	for i < len(line) && isTokenChar(line[i]) {
		i++
	}
	if i == 0 || i == len(line) || line[i] != ':' {
		return 0, false
	}
	return i, true
}

// invalidHeaderError is the error for a header line without a valid name.
type invalidHeaderError struct {
	data [16]byte
	n    int
}

func newInvalidHeaderError(line []byte) error {
	e := &invalidHeaderError{}
	e.n = copy(e.data[:], line)
	return e
}

func (e *invalidHeaderError) Error() string {
	return fmt.Sprintf("invalid header line: %q", e.data[:e.n])
}

// maxHTTPHostLength is the length of the longest host that HTTPHost
// reports: the longest DNS name, as in TLSHost, with a port.
const maxHTTPHostLength = maxHostNameLength + len(":65535")

// checkHTTPHost checks the characters and the length of a host in an HTTP
// request, which may carry a port.
func checkHTTPHost[T string | []byte](host T) error {
	if len(host) > maxHTTPHostLength {
		return fmt.Errorf("host too long: %d", len(host))
	}
	return checkHost(host)
}

// checkHost checks the characters of a host.
//
// Only the characters of a host and port in a URI are allowed, see RFC 3986
// section 3.2.2: letters, digits, "-._~", "!$&'()*+,;=", "%" for
// percent-encoding and IPv6 zones, ":" for the port and IPv6 addresses, and
// "[]" around those. Characters beyond ASCII are let through for
// internationalized names that were not converted to Punycode.
//
// That leaves out white space and control characters, a bare CR among them,
// which servers reject or read differently, and characters such as "/?#@\"
// that end the host or separate user information in a URL built from it.
// Either way the host is not the one a server would see, so there is no
// host to report.
func checkHost[T string | []byte](host T) error {
	for i := 0; i < len(host); i++ {
		if c := host[i]; !hostChars[c] {
			return fmt.Errorf("invalid character %q", c)
		}
	}
	return nil
}

// hostChars tells the characters that checkHost allows.
var hostChars = func() (table [256]bool) {
	for c := '0'; c <= '9'; c++ {
		table[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		table[c] = true
		table[c-'a'+'A'] = true
	}
	for _, c := range "-._~!$&'()*+,;=%:[]" {
		table[c] = true
	}
	for c := 0x80; c <= 0xff; c++ {
		table[c] = true
	}
	return table
}()

// readRequestLine consumes the request line and checks that it has the form
// "method SP request-target SP HTTP-version", see RFC 9112 section 3.
// If the request target is in absolute form, it returns its authority.
func readRequestLine(reader *bufio.Reader, remaining *int) (authority string, err error) {
	methodLength, err := readMethod(reader)
	if err != nil {
		return "", err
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
			return "", err
		}
		*remaining -= len(line) + len("\r\n")
		if *remaining < 0 {
			return "", ErrHeaderTooLarge
		}
		if lineLength == 0 {
			// The line starts with the method, which has been checked,
			// and the space after it.
			a, userinfo, ok := absoluteFormAuthority(line[methodLength+1:], isPrefix)
			if !ok {
				return "", errors.New("authority of the request target too long")
			}
			// The user information has to be checked as well: a parser
			// that takes a character in it, such as "\", for the end
			// of the authority sees another host.
			if err := checkHost(userinfo); err != nil {
				return "", fmt.Errorf("%w in user information of the request target", err)
			}
			// The line is overwritten by the next read.
			authority = string(a)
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
		return "", newNotHTTPError(end)
	}
	return authority, nil
}

// absoluteFormAuthority returns the authority of a request target in
// absolute form, as in "http://user@example.org:8080/path", without the user
// information: "example.org:8080", and the user information apart: "user".
// It returns nil for a target in another form or without an authority.
//
// The target is the start of the request line after the method. If it is cut
// off (more is true) before the end of the authority, ok is false.
func absoluteFormAuthority(target []byte, more bool) (authority, userinfo []byte, ok bool) {
	// scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), see RFC 3986
	i := 0
	for ; i < len(target); i++ {
		c := target[i]
		isAlpha := 'a' <= c|0x20 && c|0x20 <= 'z'
		if !isAlpha && (i == 0 || !isDigit(c) && c != '+' && c != '-' && c != '.') {
			break
		}
	}
	rest := target[i:]
	if i == 0 || !bytes.HasPrefix(rest, []byte("://")) {
		if more && len(rest) < len("://") {
			// The buffer is far larger than any scheme.
			return nil, nil, false
		}
		return nil, nil, true
	}
	rest = rest[len("://"):]

	end := bytes.IndexAny(rest, "/?# ")
	if end < 0 {
		if more {
			return nil, nil, false
		}
		// The line ends in the authority, so it has no version and is
		// rejected by the caller.
		end = len(rest)
	}
	authority = rest[:end]
	if at := bytes.LastIndexByte(authority, '@'); at >= 0 {
		userinfo = authority[:at]
		authority = authority[at+1:]
	}
	return authority, userinfo, true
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

// isTokenChar reports whether c may appear in a token such as a method or
// a header name, see RFC 9110 section 5.6.2.
func isTokenChar(c byte) bool {
	return tokenChars[c]
}

// tokenChars tells the characters that may appear in a token.
var tokenChars = func() (table [256]bool) {
	for c := '0'; c <= '9'; c++ {
		table[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		table[c] = true
		table[c-'a'+'A'] = true
	}
	for _, c := range "!#$%&'*+-.^_`|~" {
		table[c] = true
	}
	return table
}()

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
