//go:build !cgo

package main

import "errors"

// Without cgo the OpenPGP bridge is unavailable; keep the sentinel so the
// rest of the package (directory, access, git API) still compiles.
var invalid = errors.New("invalid Aegis OpenPGP object")

// The cgo bridge normally provides the (empty) main for this library-style
// command; mirror it here so CGO_ENABLED=0 cross builds still link.
func main() {}
