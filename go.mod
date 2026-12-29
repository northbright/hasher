module github.com/northbright/hasher

go 1.26.0

require (
	github.com/northbright/iocopy v1.16.2
	golang.org/x/crypto v0.62.0
)

require golang.org/x/sys v0.51.0 // indirect

// Not good enough, need to hide it on pkg.go.dev
retract v1.0.0
