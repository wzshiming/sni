package httpsni

import (
	"strings"
	"testing"

	"github.com/wzshiming/sni/internal/testutil"
)

// The benchmarks read from memory, so they measure the parser and nothing
// else. On a connection every call of Read is a system call on top of that,
// which is why the number of calls is reported as reads/op.

func BenchmarkHost(b *testing.B) {
	// Most clients send the Host header first.
	b.Run("host first", func(b *testing.B) {
		request := testutil.BenchRequest("Host: example.org\r\n")
		testutil.BenchHost(b, Host, []byte(request), "example.org")
	})
	b.Run("host last", func(b *testing.B) {
		request := testutil.BenchRequest("")
		request = strings.TrimSuffix(request, "\r\n") + "Host: example.org\r\n\r\n"
		testutil.BenchHost(b, Host, []byte(request), "example.org")
	})
}
