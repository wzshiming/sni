package httpsni

import (
	"strings"
	"testing"

	"github.com/wzshiming/sni/internal/testutil"
)

func FuzzHost(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nUser-Agent: fuzz\r\nhost:example.org:8080\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.0\n\n"))
	f.Add([]byte("GET /" + strings.Repeat("a", 4090) + " HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte("GET http://user@example.org:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nX-Pad: " + strings.Repeat("a", 5000) + "\r\nHost: example.org\r\n\r\n"))
	f.Add(testutil.FuzzClientHello)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		host := testutil.FuzzHost(t, Host, data)
		testutil.CheckFuzzHostChars(t, host)
	})
}
