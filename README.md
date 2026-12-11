# sni

[![Go Report Card](https://goreportcard.com/badge/github.com/wzshiming/sni)](https://goreportcard.com/report/github.com/wzshiming/sni)
[![GoDoc](https://godoc.org/github.com/wzshiming/sni?status.svg)](https://godoc.org/github.com/wzshiming/sni)
[![GitHub license](https://img.shields.io/github/license/wzshiming/sni.svg)](https://github.com/wzshiming/sni/blob/master/LICENSE)

Read the host name a client asks for from the first bytes of its connection, without terminating TLS or parsing the whole request.

- `TLSHost` returns the `server_name` extension (SNI) of a TLS ClientHello.
- `HTTPHost` returns the `Host` header of an HTTP/1.x request.

This is what a proxy needs to route connections by host name.

## Install

```bash
go get github.com/wzshiming/sni
```

## Usage

Both functions take an `io.Reader` and consume what they parse. To hand the connection on afterwards, record what is read and replay it in front of the rest of the stream:

```go
package main

import (
	"bytes"
	"io"
	"log"
	"net"
	"time"

	"github.com/wzshiming/sni"
)

// backends maps the host names that are served to the address behind them.
var backends = map[string]string{
	"example.org": "10.0.0.1:443",
	"example.com": "10.0.0.2:443",
}

func main() {
	listener, err := net.Listen("tcp", ":443")
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go handle(conn)
	}
}

func handle(conn net.Conn) {
	defer conn.Close()

	// Record what TLSHost reads. A deadline keeps a silent client from
	// holding the connection forever.
	var head bytes.Buffer
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	host, err := sni.TLSHost(io.TeeReader(conn, &head))
	if err != nil {
		log.Printf("%s: %v", conn.RemoteAddr(), err)
		return
	}
	conn.SetReadDeadline(time.Time{})

	// Only connect to known backends, never to whatever the client names.
	address, ok := backends[host]
	if !ok {
		log.Printf("%s: unknown host %q", conn.RemoteAddr(), host)
		return
	}
	backend, err := net.Dial("tcp", address)
	if err != nil {
		log.Printf("%s: %v", conn.RemoteAddr(), err)
		return
	}
	defer backend.Close()

	// Replay the recorded bytes, then pass on the rest.
	go io.Copy(conn, backend)
	io.Copy(backend, io.MultiReader(&head, conn))
}
```

`HTTPHost` is used in the same way.

## Things to know

- **Nothing is put back.** The bytes that were parsed are gone from the reader, and `HTTPHost` reads through a buffer, so it may take more than the headers. Always replay everything that was recorded, as above.
- **The call blocks** until enough of the request has arrived. Set a read deadline on the connection first.
- **`ErrNotFound`** is returned when the request is fine but names no host: a ClientHello without `server_name` (for example when the client connects to an IP address), or a request without a `Host` header. It may be wrapped, so test for it with `errors.Is`.
- **`HTTPHost` returns the header as sent**, which may include a port (`example.org:8080`). Use `net.SplitHostPort` if you need the name alone. `TLSHost` never returns a port.
- **The host is whatever the client claims.** With TLS, the `Host` header sent inside the encrypted connection can name another host than the ClientHello did, so do not rely on the result alone for access control.

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/sni/blob/master/LICENSE) for the full license text.
