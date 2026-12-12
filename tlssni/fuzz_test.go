package tlssni

import (
	"testing"

	"github.com/wzshiming/sni/internal/testutil"
)

func FuzzHost(f *testing.F) {
	f.Add(testutil.FuzzClientHello)
	f.Add(testutil.FuzzClientHello[:len(testutil.FuzzClientHello)-1])
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		host := testutil.FuzzHost(t, Host, data)
		testutil.CheckFuzzHostChars(t, host)
	})
}
