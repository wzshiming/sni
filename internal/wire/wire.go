// Package wire holds what the parsers of the protocols share: the
// ClientHello of TLS, which QUIC carries as well, and the rules for a host.
package wire

import (
	"fmt"

	"github.com/wzshiming/sni"
)

const (
	// HandshakeTypeClientHello is the type of a ClientHello message.
	HandshakeTypeClientHello = 0x01
	// HandshakeHeaderLength is the length of the type and the length that
	// precede a handshake message.
	HandshakeHeaderLength = 4

	extensionTypeServerName = 0
	nameTypeHostName        = 0

	// MaxHostNameLength is the length of the longest DNS name.
	MaxHostNameLength = 255
)

// ParseClientHello returns the host name in a ClientHello, which starts
// with its handshake header.
func ParseClientHello(record []byte) (string, error) {
	p := Parser(record)

	handshakeType, ok := p.Uint8()
	if !ok {
		return "", Malformed("empty record")
	}
	if handshakeType != HandshakeTypeClientHello {
		return "", fmt.Errorf("not a client hello: handshake type %d", handshakeType)
	}

	// length of the handshake message, version, random
	if !p.Skip(3 + 2 + 32) {
		return "", Malformed("too short")
	}
	if _, ok = p.Vector8(); !ok {
		return "", Malformed("session id")
	}
	if _, ok = p.Vector16(); !ok {
		return "", Malformed("cipher suites")
	}
	if _, ok = p.Vector8(); !ok {
		return "", Malformed("compression methods")
	}

	if len(p) == 0 {
		// a client hello without extensions
		return "", sni.ErrNotFound
	}
	extensions, ok := p.Vector16()
	if !ok {
		return "", Malformed("extensions")
	}
	for len(extensions) > 0 {
		extensionType, ok := extensions.Uint16()
		if !ok {
			return "", Malformed("extension type")
		}
		data, ok := extensions.Vector16()
		if !ok {
			return "", Malformed(fmt.Sprintf("extension %d", extensionType))
		}
		if extensionType == extensionTypeServerName {
			return parseServerName(data)
		}
	}
	return "", sni.ErrNotFound
}

// parseServerName returns the first host name in the data of a server_name
// extension, which is a list of names that each have a type.
func parseServerName(data Parser) (string, error) {
	if len(data) == 0 {
		return "", sni.ErrNotFound
	}
	names, ok := data.Vector16()
	if !ok {
		return "", Malformed("server name list")
	}
	for len(names) > 0 {
		nameType, ok := names.Uint8()
		if !ok {
			return "", Malformed("server name type")
		}
		name, ok := names.Vector16()
		if !ok {
			return "", Malformed("server name")
		}
		if nameType != nameTypeHostName {
			continue
		}

		if len(name) == 0 {
			return "", sni.ErrNotFound
		}
		if len(name) > MaxHostNameLength {
			return "", fmt.Errorf("host name too long: %d", len(name))
		}
		// White space, control characters and characters such as "/" or
		// "@" are not allowed in a host name. A peer that sends them may be
		// trying to inject them into logs or into a request built from the
		// name, so there is no host to report. This is the same rule as
		// httpsni.Host applies.
		if err := CheckHost([]byte(name)); err != nil {
			return "", fmt.Errorf("%w in host name", err)
		}
		return string(name), nil
	}
	return "", sni.ErrNotFound
}

// Malformed returns the error for a ClientHello that is cut short or
// otherwise broken in what.
func Malformed(what string) error {
	return fmt.Errorf("malformed client hello: %s", what)
}

// Parser consumes the fields of a TLS or QUIC structure from the front of
// a slice.
// Its methods report false, and consume nothing, if the slice is too short.
type Parser []byte

func (p *Parser) Skip(n int) bool {
	if len(*p) < n {
		return false
	}
	*p = (*p)[n:]
	return true
}

func (p *Parser) Uint8() (int, bool) {
	b := *p
	if len(b) < 1 {
		return 0, false
	}
	*p = b[1:]
	return int(b[0]), true
}

func (p *Parser) Uint16() (int, bool) {
	b := *p
	if len(b) < 2 {
		return 0, false
	}
	*p = b[2:]
	return int(b[0])<<8 | int(b[1]), true
}

// Vector8 consumes a field that is preceded by its length in one byte.
func (p *Parser) Vector8() (Parser, bool) {
	rest := *p
	n, ok := rest.Uint8()
	if !ok || len(rest) < n {
		return nil, false
	}
	*p = rest[n:]
	return rest[:n], true
}

// Vector16 consumes a field that is preceded by its length in two bytes.
func (p *Parser) Vector16() (Parser, bool) {
	rest := *p
	n, ok := rest.Uint16()
	if !ok || len(rest) < n {
		return nil, false
	}
	*p = rest[n:]
	return rest[:n], true
}

// CheckHost checks the characters of a host.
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
func CheckHost[T string | []byte](host T) error {
	for i := 0; i < len(host); i++ {
		if c := host[i]; !hostChars[c] {
			return fmt.Errorf("invalid character %q", c)
		}
	}
	return nil
}

// hostChars tells the characters that CheckHost allows.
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

// Varint consumes a variable-length integer of QUIC, whose first two bits
// tell its length, see RFC 9000 section 16.
func (p *Parser) Varint() (uint64, bool) {
	b := *p
	if len(b) < 1 {
		return 0, false
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, false
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	*p = b[n:]
	return v, true
}

// SkipVarints consumes n variable-length integers.
func (p *Parser) SkipVarints(n int) bool {
	for ; n > 0; n-- {
		if _, ok := p.Varint(); !ok {
			return false
		}
	}
	return true
}
