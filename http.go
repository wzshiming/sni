package sni

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
)

// maxHTTPHeaderBytes is the size of the request line and headers
// that HTTPHost reads before it gives up.
const maxHTTPHeaderBytes = 64 << 10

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

	// skip the request line
	err := discardLine(reader, &remaining)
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
