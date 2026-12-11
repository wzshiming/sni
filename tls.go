package sni

import (
	"fmt"
	"io"
)

// TLSHost returns the TLS host
func TLSHost(r io.Reader) (string, error) {
	const (
		byteLen = 257
	)

	var data [byteLen]byte
	tmp := data[:]
	recordLength, err := readRecordHeader(r, tmp)
	if err != nil {
		return "", fmt.Errorf("record header: %w", err)
	}

	// The client hello ends where the record ends,
	// what follows on the stream is not part of it.
	record := &io.LimitedReader{R: r, N: int64(recordLength)}
	r = record

	err = skipExtensionBlock(r, tmp)
	if err == nil && record.N == 0 {
		// a client hello without extensions
		err = ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("extension block: %w", err)
	}
	extensionLength, err := findServerNameExtension(r, tmp)
	if err != nil {
		return "", fmt.Errorf("extensions: %w", err)
	}
	name, err := readHostName(r, extensionLength, tmp)
	if err != nil {
		return "", fmt.Errorf("server name: %w", err)
	}
	return name, nil
}

// findServerNameExtension skips the extensions in front of the server_name
// extension and returns the length of its data.
func findServerNameExtension(r io.Reader, tmp []byte) (int, error) {
	const (
		typeServerName = 0
	)

	_, err := io.ReadFull(r, tmp[:2])
	if err != nil {
		return 0, fmt.Errorf("failed to read length: %w", err)
	}
	blockLength := number(tmp[:2])
	for length := 0; length < blockLength; {
		// type and length of the extension
		_, err = io.ReadFull(r, tmp[:4])
		if err != nil {
			return 0, fmt.Errorf("failed to read extension header: %w", err)
		}
		extensionType := number(tmp[:2])
		extensionLength := number(tmp[2:4])

		length += extensionLength + 4
		if length > blockLength {
			return 0, fmt.Errorf("extension %d exceeds the extensions by %d bytes", extensionType, length-blockLength)
		}
		if extensionType == typeServerName {
			return extensionLength, nil
		}

		err = skip(r, extensionLength, tmp)
		if err != nil {
			return 0, fmt.Errorf("failed to skip extension %d: %d: %w", extensionType, extensionLength, err)
		}
	}
	return 0, ErrNotFound
}

// readHostName returns the first host name in a server_name extension
// whose data has the given length:
//
//	uint16 length of the list
//	list of
//	    uint8  name type, 0 for a host name
//	    uint16 length of the name
//	    name
func readHostName(r io.Reader, extensionLength int, tmp []byte) (string, error) {
	const (
		nameTypeHostName = 0
		// a DNS name is at most 255 bytes long
		maxHostNameLength = 255
	)

	if extensionLength == 0 {
		return "", ErrNotFound
	}
	if extensionLength < 2 {
		return "", fmt.Errorf("extension too short: %d", extensionLength)
	}
	_, err := io.ReadFull(r, tmp[:2])
	if err != nil {
		return "", fmt.Errorf("failed to read list length: %w", err)
	}
	remaining := number(tmp[:2])
	if remaining > extensionLength-2 {
		return "", fmt.Errorf("list exceeds the extension by %d bytes", remaining-(extensionLength-2))
	}

	for remaining > 0 {
		if remaining < 3 {
			return "", fmt.Errorf("list entry too short: %d", remaining)
		}
		_, err = io.ReadFull(r, tmp[:3])
		if err != nil {
			return "", fmt.Errorf("failed to read list entry: %w", err)
		}
		nameType := tmp[0]
		nameLength := number(tmp[1:3])

		remaining -= 3
		if nameLength > remaining {
			return "", fmt.Errorf("name exceeds the list by %d bytes", nameLength-remaining)
		}
		remaining -= nameLength

		if nameType != nameTypeHostName {
			err = skip(r, nameLength, tmp)
			if err != nil {
				return "", fmt.Errorf("failed to skip name of type %d: %w", nameType, err)
			}
			continue
		}

		if nameLength == 0 {
			return "", ErrNotFound
		}
		if nameLength > maxHostNameLength {
			return "", fmt.Errorf("host name too long: %d", nameLength)
		}
		_, err = io.ReadFull(r, tmp[:nameLength])
		if err != nil {
			return "", fmt.Errorf("failed to read host name: %w", err)
		}
		return string(tmp[:nameLength]), nil
	}
	return "", ErrNotFound
}

// readRecordHeader reads the header of a handshake record
// and returns the length of the record.
func readRecordHeader(r io.Reader, tmp []byte) (int, error) {
	const (
		recordHeaderLength = 5
	)

	// Check the record header before asking for the rest of the client hello:
	// a peer that speaks another protocol may have sent fewer bytes than that
	// and be waiting for an answer, so reading more would block.
	n, err := io.ReadAtLeast(r, tmp[:recordHeaderLength], 1)
	if err != nil {
		return 0, err
	}
	if tmp[0] != 0x16 {
		return 0, fmt.Errorf("not a TLS handshake: %q", tmp[:n])
	}
	if n < recordHeaderLength {
		m, err := io.ReadFull(r, tmp[n:recordHeaderLength])
		n += m
		if err != nil {
			return 0, fmt.Errorf("%q: %w", tmp[:n], err)
		}
	}
	if tmp[1] != 0x03 {
		return 0, fmt.Errorf("not a TLS handshake: %q", tmp[:n])
	}
	return number(tmp[3:]), nil
}

// skipExtensionBlock skips the extension block
func skipExtensionBlock(r io.Reader, tmp []byte) error {
	const (
		sessionIDOffset = 38
	)

	n, err := io.ReadFull(r, tmp[:sessionIDOffset+1])
	if err != nil {
		return fmt.Errorf("client hello: %q: %w", tmp[:n], err)
	}
	if tmp[0] != 0x01 {
		return fmt.Errorf("not a client hello: handshake type %d", tmp[0])
	}

	sessionIDLength := int(tmp[sessionIDOffset])
	_, err = io.ReadFull(r, tmp[:sessionIDLength+2])
	if err != nil {
		return fmt.Errorf("session id: %w", err)
	}

	cipherListLength := number(tmp[sessionIDLength:])
	err = skip(r, cipherListLength, tmp)
	if err != nil {
		return fmt.Errorf("cipher list: %d: %w", cipherListLength, err)
	}

	_, err = io.ReadFull(r, tmp[:1])
	if err != nil {
		return fmt.Errorf("compression length: %w", err)
	}
	compressionLength := int(tmp[0])
	err = skip(r, compressionLength, tmp)
	if err != nil {
		return fmt.Errorf("compression methods: %w", err)
	}

	return nil
}

func skip(r io.Reader, n int, buf []byte) error {
	for n > 0 {
		chunkSize := n
		if chunkSize > len(buf) {
			chunkSize = len(buf)
		}
		m, err := io.ReadFull(r, buf[:chunkSize])
		if err != nil {
			return err
		}
		n -= m
	}
	return nil
}

func number(data []byte) int {
	b1 := int(data[0])
	b2 := int(data[1])
	return (b1 << 8) + b2
}
