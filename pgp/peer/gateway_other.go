//go:build !windows && !linux && !android

package peer

func platformGateway() string { return "" }
