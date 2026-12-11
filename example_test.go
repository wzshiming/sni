package sni_test

import (
	"fmt"
	"net"
	"strings"

	"github.com/wzshiming/sni"
)

// The host of an HTTP request keeps its port. To compare it with the result
// of TLSHost, which has none, split the port off where there is one.
func ExampleHTTPHost() {
	for _, request := range []string{
		"GET / HTTP/1.1\r\nHost: example.org:8080\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
	} {
		host, err := sni.HTTPHost(strings.NewReader(request))
		if err != nil {
			fmt.Println(err)
			continue
		}
		name := host
		if h, _, err := net.SplitHostPort(host); err == nil {
			name = h
		}
		fmt.Printf("%s -> %s\n", host, name)
	}
	// Output:
	// example.org:8080 -> example.org
	// [2001:db8::1]:8080 -> 2001:db8::1
	// example.org -> example.org
}
