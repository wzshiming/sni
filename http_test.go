package sni

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestHTTPHost(t *testing.T) {
	tests := []struct {
		name    string
		request string
		want    string
		// wantErr is matched with errors.Is; errAny matches any error.
		wantErr error
	}{
		{
			name:    "basic",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "after other headers",
			request: "GET / HTTP/1.1\r\nUser-Agent: test\r\nAccept: */*\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "header name is case insensitive",
			request: "GET / HTTP/1.1\r\nhOsT: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "with port",
			request: "GET / HTTP/1.1\r\nHost: example.org:8080\r\n\r\n",
			want:    "example.org:8080",
		},
		{
			name:    "surrounding whitespace",
			request: "GET / HTTP/1.1\r\nHost:\t example.org \r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "no whitespace",
			request: "GET / HTTP/1.1\r\nHost:example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "bare LF line endings",
			request: "GET / HTTP/1.1\nHost: example.org\n\n",
			want:    "example.org",
		},
		{
			name:    "more than one host header takes the first",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\nHost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "more than one host header apart",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\nAccept: */*\r\nhost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "headers after the host header are not checked",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\nAccept : */*\r\n\x00\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "empty host header and another",
			request: "GET / HTTP/1.1\r\nHost:\r\nHost: example.org\r\n\r\n",
			wantErr: ErrNotFound,
		},
		{
			name:    "space before the colon",
			request: "GET / HTTP/1.1\r\nHost : example.com\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "tab before the colon",
			request: "GET / HTTP/1.1\r\nHost\t: example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "space before the colon of another header",
			request: "GET / HTTP/1.1\r\nAccept : */*\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "header line without a colon",
			request: "GET / HTTP/1.1\r\nHost example.com\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "header line with an empty name",
			request: "GET / HTTP/1.1\r\n: example.com\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "header name with a character that is not allowed",
			request: "GET / HTTP/1.1\r\nHost/1: example.com\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "folded host header",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\n .example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "folded host header with a tab",
			request: "GET / HTTP/1.1\r\nHost:\r\n\texample.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "folded other header",
			request: "GET / HTTP/1.1\r\nX-Long: a\r\n b\r\n\tc\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "folded other header that looks like host",
			request: "GET / HTTP/1.1\r\nX-Long: a\r\n Host: example.com\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "white space before the first header",
			request: "GET / HTTP/1.1\r\n Host: example.com\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "host header in absolute form is ignored",
			request: "GET http://example.org/ HTTP/1.1\r\nHost: example.com\r\nHost: example.net\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "header with the same length",
			request: "GET / HTTP/1.1\r\nDate: today\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "header with host prefix",
			request: "GET / HTTP/1.1\r\nHostname: example.com\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "body is not searched",
			request: "POST / HTTP/1.1\r\nContent-Length: 19\r\n\r\nHost: example.org\r\n",
			wantErr: ErrNotFound,
		},
		{
			name:    "no host header",
			request: "GET / HTTP/1.0\r\nUser-Agent: test\r\n\r\n",
			wantErr: ErrNotFound,
		},
		{
			name:    "empty host header",
			request: "GET / HTTP/1.1\r\nHost: \r\n\r\n",
			wantErr: ErrNotFound,
		},
		{
			name:    "bare CR in host",
			request: "GET / HTTP/1.1\r\nHost: example.org\rexample.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "NUL in host",
			request: "GET / HTTP/1.1\r\nHost: example.org\x00.example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "DEL in host",
			request: "GET / HTTP/1.1\r\nHost: example.org\x7f\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "space in host",
			request: "GET / HTTP/1.1\r\nHost: example.org example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "tab in host",
			request: "GET / HTTP/1.1\r\nHost: example.org\texample.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "slash in host",
			request: "GET / HTTP/1.1\r\nHost: example.org/example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "question mark in host",
			request: "GET / HTTP/1.1\r\nHost: example.org?example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "hash in host",
			request: "GET / HTTP/1.1\r\nHost: example.org#example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "at sign in host",
			request: "GET / HTTP/1.1\r\nHost: example.org@example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "backslash in host",
			request: "GET / HTTP/1.1\r\nHost: example.org\\example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "double quote in host",
			request: "GET / HTTP/1.1\r\nHost: example.org\"example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "angle bracket in host",
			request: "GET / HTTP/1.1\r\nHost: example.org<example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "curly brace in host",
			request: "GET / HTTP/1.1\r\nHost: example.org{example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "pipe in host",
			request: "GET / HTTP/1.1\r\nHost: example.org|example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "caret in host",
			request: "GET / HTTP/1.1\r\nHost: example.org^example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "backtick in host",
			request: "GET / HTTP/1.1\r\nHost: example.org`example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "characters of a URI host",
			request: "GET / HTTP/1.1\r\nHost: xn--bcher-kva.ex_ample~1!$&'()*+,;=%41\r\n\r\n",
			want:    "xn--bcher-kva.ex_ample~1!$&'()*+,;=%41",
		},
		{
			name:    "ipv6 host with a zone",
			request: "GET / HTTP/1.1\r\nHost: [fe80::1%25eth0]:8080\r\n\r\n",
			want:    "[fe80::1%25eth0]:8080",
		},
		{
			name:    "invalid host is not skipped",
			request: "GET / HTTP/1.1\r\nHost: example.org example.com\r\nHost: example.net\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "longest host",
			request: "GET / HTTP/1.1\r\nHost: " + strings.Repeat("a", maxHostNameLength) + ":65535\r\n\r\n",
			want:    strings.Repeat("a", maxHostNameLength) + ":65535",
		},
		{
			name:    "host too long",
			request: "GET / HTTP/1.1\r\nHost: " + strings.Repeat("a", maxHostNameLength+1) + ":65535\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "absolute form with a host too long",
			request: "GET http://" + strings.Repeat("a", maxHTTPHostLength+1) + "/ HTTP/1.1\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "ipv6 host",
			request: "GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n",
			want:    "[2001:db8::1]:8080",
		},
		{
			name:    "non-ASCII host",
			request: "GET / HTTP/1.1\r\nHost: b\xc3\xbccher.example\r\n\r\n",
			want:    "b\xc3\xbccher.example",
		},
		{
			name:    "http2 preface",
			request: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
			wantErr: ErrNotFound,
		},
		{
			name:    "unknown method",
			request: "BREW /pot HTTP/1.1\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "HTTP/1.0",
			request: "GET / HTTP/1.0\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "ssh banner",
			request: "SSH-2.0-OpenSSH_9.6 Ubuntu-3\r\nhost: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "tls record",
			request: "\x16\x03\x01\x00\x43\x01",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "lower case version",
			request: "GET / http/1.1\r\nHost: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "no version",
			request: "GET /\r\nHost: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "no request target",
			request: "GET HTTP/1.1\r\nHost: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "empty method",
			request: " / HTTP/1.1\r\nHost: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "method too long",
			request: strings.Repeat("A", 40) + " / HTTP/1.1\r\nHost: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "header before the request line",
			request: "Host: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "empty line before the request line",
			request: "\r\nGET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "absolute form",
			request: "GET http://example.org/index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "absolute form without host header",
			request: "GET http://example.org/ HTTP/1.1\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "absolute form with port, user and query",
			request: "GET HTTP://user:pass@example.org:8080?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.org:8080",
		},
		{
			name:    "absolute form without a path",
			request: "OPTIONS http://example.org HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "absolute form with ipv6 host",
			request: "GET http://[2001:db8::1]:8080/ HTTP/1.1\r\n\r\n",
			want:    "[2001:db8::1]:8080",
		},
		{
			name:    "absolute form with another scheme",
			request: "GET ftp://example.org/file HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "absolute form without an authority",
			request: "GET file:///etc/hosts HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.com",
		},
		{
			name:    "absolute form with an empty host",
			request: "GET http://user@/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.com",
		},
		{
			name:    "absolute form with a control character",
			request: "GET http://example.org\x00.example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "absolute form with a backslash",
			request: "GET http://example.com\\@example.org/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "absolute form with a space in the user information",
			request: "GET http://a\tb@example.org/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "absolute form with two at signs",
			request: "GET http://example.com@user@example.org/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "absolute form with user information of URI characters",
			request: "GET http://us%41er:p;a=s,s!@example.org/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "absolute form without a version",
			request: "GET http://example.org\r\nHost: example.com\r\n\r\n",
			wantErr: ErrNotHTTP,
		},
		{
			name:    "authority form is not absolute form",
			request: "CONNECT example.org:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			want:    "example.com:443",
		},
		{
			name:    "url in the query of an origin form",
			request: "GET /?next=http://example.org/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.com",
		},
		{
			name:    "empty",
			request: "",
			wantErr: errAny,
		},
		{
			name:    "truncated in method",
			request: "GE",
			wantErr: errAny,
		},
		{
			name:    "truncated in request line",
			request: "GET / HT",
			wantErr: errAny,
		},
		{
			name:    "truncated before host header",
			request: "GET / HTTP/1.1\r\nUser-Agent: test\r\n",
			wantErr: errAny,
		},
		{
			name:    "truncated after host header",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\n",
			wantErr: errAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := HTTPHost(strings.NewReader(tt.request))
			checkResult(t, got, err, tt.want, tt.wantErr)

			// The result must not depend on how the stream is chunked.
			got, err = HTTPHost(iotest.OneByteReader(strings.NewReader(tt.request)))
			checkResult(t, got, err, tt.want, tt.wantErr)
		})
	}
}

// TestHTTPHostTruncated checks that a request that ends before its Host
// header and the first byte of the line after it is an error, however much
// of it is there: that line could continue the Host header. Nothing after
// that is waited for.
func TestHTTPHostTruncated(t *testing.T) {
	request := "GET / HTTP/1.1\r\nUser-Agent: test\r\nHost: example.org\r\nAccept: */*\r\n\r\n"
	enough := strings.Index(request, "Accept")
	for n := 0; n <= enough; n++ {
		got, err := HTTPHost(strings.NewReader(request[:n]))
		if err == nil {
			t.Fatalf("truncated to %q: want error, got host %q", request[:n], got)
		}
	}
	for n := enough + 1; n <= len(request); n++ {
		got, err := HTTPHost(strings.NewReader(request[:n]))
		checkResult(t, got, err, "example.org", nil)
	}

	// Nothing after the first byte of the next line is waited for.
	r := &blockingReader{r: strings.NewReader(request[:enough+1])}
	got, err := HTTPHost(r)
	checkResult(t, got, err, "example.org", nil)
	if r.blocked {
		t.Error("waited for more data after the host header")
	}
}

// TestHTTPHostLongLines checks lines that do not fit in the read buffer.
// The part of such a line that follows the first buffer must not be parsed
// as a header of its own.
func TestHTTPHostLongLines(t *testing.T) {
	const bufSize = 4096 // default size of bufio.Reader
	pad := func(prefix string) string {
		return prefix + strings.Repeat("a", bufSize-len(prefix))
	}
	tests := []struct {
		name    string
		request string
		want    string
		wantErr error
	}{
		{
			name:    "host in the tail of a long header",
			request: "GET / HTTP/1.1\r\n" + pad("X-Pad: ") + "host: evil.example\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "host in the tail of a long request line",
			request: pad("GET /") + "host:evil.example HTTP/1.1\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "host in the tail of a very long header",
			request: "GET / HTTP/1.1\r\n" + pad("X-Pad: ") + pad("") + pad("") + "host: evil.example\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "long header without host",
			request: "GET / HTTP/1.1\r\n" + pad("X-Pad: ") + "host: evil.example\r\n\r\n",
			wantErr: ErrNotFound,
		},
		{
			name:    "long header ending at the buffer boundary",
			request: "GET / HTTP/1.1\r\n" + pad("X-Pad: ") + "\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "long header ending one byte before the buffer boundary",
			request: "GET / HTTP/1.1\r\n" + pad("X-Pad: ")[1:] + "\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "long cookie before host",
			request: "GET / HTTP/1.1\r\nCookie: " + strings.Repeat("k=v; ", 4000) + "\r\nHost: example.org\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "absolute form with a long path",
			request: pad("GET http://example.org/") + " HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "authority beyond the buffer",
			request: pad("GET http://") + "example.org/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "authority up to the end of the buffer",
			request: pad("GET http://"+strings.Repeat("a", 10)) + "/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "host header itself too long",
			request: "GET / HTTP/1.1\r\n" + pad("Host: ") + "a.example.org\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "second host header after a long header",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\n" + pad("X-Pad: ") + "\r\nHost: example.com\r\n\r\n",
			want:    "example.org",
		},
		{
			name:    "long folded line after host",
			request: "GET / HTTP/1.1\r\nHost: example.org\r\n" + pad(" ") + "\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "long header name",
			request: "GET / HTTP/1.1\r\n" + pad("X-") + ": a\r\nHost: example.org\r\n\r\n",
			wantErr: errAny,
		},
		{
			name:    "truncated long header",
			request: "GET / HTTP/1.1\r\n" + pad("X-Pad: ") + "aaaa",
			wantErr: errAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := HTTPHost(strings.NewReader(tt.request))
			checkResult(t, got, err, tt.want, tt.wantErr)

			got, err = HTTPHost(iotest.OneByteReader(strings.NewReader(tt.request)))
			checkResult(t, got, err, tt.want, tt.wantErr)
		})
	}
}

// TestHTTPHostNotHTTP checks that a stream that does not start with a method
// is rejected as soon as that can be told, without waiting for more data from
// the peer.
func TestHTTPHostNotHTTP(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"tls record", "\x16\x03\x01"},
		{"binary", "\x00"},
		{"method too long", strings.Repeat("A", maxMethodLength+1)},
		{"space first", " "},
		{"line break first", "\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go client.Write([]byte(tt.input))

			server.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, err := HTTPHost(server)
			checkResult(t, got, err, "", ErrNotHTTP)
		})
	}
}

// TestHTTPHostRequestLineSplit checks the version of a request line that does
// not fit in the read buffer, wherever the buffer boundary falls in it.
func TestHTTPHostRequestLineSplit(t *testing.T) {
	const bufSize = 4096 // default size of bufio.Reader
	for _, end := range []string{" HTTP/1.1\r\n", " HTTP/1.1\n", " HTTP/1.x\r\n"} {
		for i := 0; i <= len(end); i++ {
			line := "GET /" + strings.Repeat("a", bufSize-len("GET /")-i) + end
			request := line + "Host: example.org\r\n\r\n"
			got, err := HTTPHost(strings.NewReader(request))
			if end == " HTTP/1.x\r\n" {
				checkResult(t, got, err, "", ErrNotHTTP)
			} else {
				checkResult(t, got, err, "example.org", nil)
			}
		}
	}
}

// TestHTTPHostHeaderLimit checks that HTTPHost gives up on oversized headers
// instead of reading for as long as the peer keeps sending.
func TestHTTPHostHeaderLimit(t *testing.T) {
	header := "X-Pad: " + strings.Repeat("a", 91) + "\r\n" // 100 bytes
	lines := func(n int) string {
		return strings.Repeat(header, n)
	}
	requestLine := "GET / HTTP/1.1\r\n"

	t.Run("host within the limit", func(t *testing.T) {
		request := requestLine + lines(maxHTTPHeaderBytes/len(header)-2) + "Host: example.org\r\n\r\n"
		got, err := HTTPHost(strings.NewReader(request))
		checkResult(t, got, err, "example.org", nil)
	})

	t.Run("host beyond the limit", func(t *testing.T) {
		request := requestLine + lines(maxHTTPHeaderBytes/len(header)+1) + "Host: example.org\r\n\r\n"
		got, err := HTTPHost(strings.NewReader(request))
		checkResult(t, got, err, "", ErrHeaderTooLarge)
	})

	t.Run("single long line", func(t *testing.T) {
		request := requestLine + "X-Pad: " + strings.Repeat("a", 2*maxHTTPHeaderBytes) + "\r\nHost: example.org\r\n\r\n"
		got, err := HTTPHost(strings.NewReader(request))
		checkResult(t, got, err, "", ErrHeaderTooLarge)
	})

	t.Run("long request line", func(t *testing.T) {
		request := "GET /" + strings.Repeat("a", 2*maxHTTPHeaderBytes) + " HTTP/1.1\r\nHost: example.org\r\n\r\n"
		got, err := HTTPHost(strings.NewReader(request))
		checkResult(t, got, err, "", ErrHeaderTooLarge)
	})

	t.Run("endless stream", func(t *testing.T) {
		r := &countingReader{r: io.MultiReader(strings.NewReader(requestLine), endlessReader(header))}
		got, err := HTTPHost(r)
		checkResult(t, got, err, "", ErrHeaderTooLarge)
		// The buffered reader may read ahead by up to its buffer size.
		if max := maxHTTPHeaderBytes + 4096; r.n > max {
			t.Errorf("read %d bytes, want at most %d", r.n, max)
		}
	})
}

// endlessReader repeats s forever.
type endlessReader string

func (e endlessReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		n += copy(p[n:], e)
	}
	return n, nil
}

// countingReader counts the bytes read from r.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestHTTPHostClient checks the request sent by a real HTTP client.
func TestHTTPHostClient(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	type result struct {
		name string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			ch <- result{err: err}
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		name, err := HTTPHost(conn)
		ch <- result{name: name, err: err}
	}()

	cli := http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, listener.Addr().String())
			},
		},
	}
	// The server closes the connection without answering, so an error is expected here.
	resp, err := cli.Get("http://example.org")
	if err == nil {
		resp.Body.Close()
	}

	want := "example.org"
	got := <-ch
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got.name != want {
		t.Errorf("want %q, got %q", want, got.name)
	}
}
