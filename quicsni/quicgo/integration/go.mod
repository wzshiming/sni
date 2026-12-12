module github.com/wzshiming/sni/quicsni/quicgo/integration

go 1.26.0

require (
	github.com/quic-go/quic-go v0.66.0
	github.com/wzshiming/sni v0.0.0
	github.com/wzshiming/sni/quicsni/quicgo v0.0.0
)

require (
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

replace (
	github.com/wzshiming/sni => ../../../
	github.com/wzshiming/sni/quicsni/quicgo => ../
)
