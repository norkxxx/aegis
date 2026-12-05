package peer

import (
	"net"
	"strconv"
)

// Every Aegis installation listens on the well-known chat port; a secondary
// port keeps a second profile reachable when the first is already bound. The
// discovery service uses its own UDP port. All application traffic on these
// sockets runs inside TLS 1.3 with the pinned activation certificate, so the
// port number carries no trust: an unauthenticated listener can never be
// attached to a conversation regardless of which port answers.
const (
	ChatPort       = 43119
	ChatPortAlt    = 43121
	DiscoverPort   = 43120
	MailboxLocal   = "127.0.0.1:43122"
	InboundBacklog = 8 // listeners kept open for port-change resilience
)

// DialablePorts returns every TCP port this installation may answer on.
// An empty or unparsable listen address falls back to the well-known port.
func DialablePorts(listenAddr string) []string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" || port == "0" {
		port = strconv.Itoa(ChatPort)
	}
	return []string{port, strconv.Itoa(ChatPort), strconv.Itoa(ChatPortAlt)}
}
