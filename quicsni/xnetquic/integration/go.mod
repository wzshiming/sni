module github.com/wzshiming/sni/quicsni/xnetquic/integration

go 1.26.0

require (
	github.com/wzshiming/sni v0.0.0
	github.com/wzshiming/sni/quicsni/xnetquic v0.0.0
	golang.org/x/net v0.65.0
)

require (
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace (
	github.com/wzshiming/sni => ../../../
	github.com/wzshiming/sni/quicsni/xnetquic => ../
)
