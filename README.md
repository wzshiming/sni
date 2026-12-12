# sni

[![GoDoc](https://godoc.org/github.com/wzshiming/sni?status.svg)](https://godoc.org/github.com/wzshiming/sni)
[![GitHub license](https://img.shields.io/github/license/wzshiming/sni.svg)](https://github.com/wzshiming/sni/blob/master/LICENSE)

Find the host that a client asks for at the start of a connection, to route
it by host before it is handed on.

| Package | Protocol |
| --- | --- |
| [tlssni](https://pkg.go.dev/github.com/wzshiming/sni/tlssni) | the server_name of a TLS ClientHello |
| [httpsni](https://pkg.go.dev/github.com/wzshiming/sni/httpsni) | the Host of an HTTP/1.x request |
| [quicsni](https://pkg.go.dev/github.com/wzshiming/sni/quicsni) | the server_name of a QUIC Initial packet, and a Mux that shares a UDP socket among QUIC servers by host |

```go
host, conn, err := tlssni.PeekHostConn(conn)
if errors.Is(err, tlssni.ErrNotTLS) {
	host, conn, err = httpsni.PeekHostConn(conn)
}
```

[quicgo](https://pkg.go.dev/github.com/wzshiming/sni/quicsni/quicgo) and
[xnetquic](https://pkg.go.dev/github.com/wzshiming/sni/quicsni/xnetquic) put the QUIC
servers of quic-go and golang.org/x/net/quic behind a quicsni.Mux.

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/sni/blob/master/LICENSE) for the full license text.
