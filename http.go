package sni

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"sync"
)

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

	// skip the request line
	err := discardLine(reader)
	if err != nil {
		return "", err
	}
	for {
		line, isPrefix, err := reader.ReadLine()
		if err != nil {
			return "", err
		}
		if isPrefix {
			// The line does not fit in the buffer. The rest of it must be
			// consumed here, otherwise it would be parsed as a new header.
			if hasHTTPHeaderKey(line, key) {
				return "", fmt.Errorf("%s header too long", string(key))
			}
			err = discardLine(reader)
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
		return string(host), nil
	}
}

// hasHTTPHeaderKey reports whether the header line has the given lower case name.
func hasHTTPHeaderKey(line, key []byte) bool {
	if len(line) <= len(key) {
		return false
	}
	if line[len(key)] != ':' {
		return false
	}
	return bytes.Equal(bytes.ToLower(line[:len(key)]), key)
}

// discardLine reads up to and including the next line break,
// however long the line is.
func discardLine(reader *bufio.Reader) error {
	for {
		_, isPrefix, err := reader.ReadLine()
		if err != nil {
			return err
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
