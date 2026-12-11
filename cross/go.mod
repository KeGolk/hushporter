module hushporter-cross

go 1.26.0

toolchain go1.27.5

require standin-go v0.0.0

require (
	golang.org/x/crypto v0.59.0
	golang.org/x/sys v0.50.0 // indirect
)

replace standin-go => ../protocol/impl-go
