package peer

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Regression for the WAN fallback in Locate: a peer learned only from an
// inbound connection remembers just the host IP (no port). The endpoint cache
// is empty, so delivery must fall back to dialing the saved route on the
// standard listen port through the encrypted TLS 1.3 pinned-cert handshake.
// Without the fix the message stays queued forever ("unreachable").
func TestWANDeliveryViaSavedRoute(t *testing.T) {
	pub, root, _ := ed25519.GenerateKey(rand.Reader)
	as, ac := profileKeys(t, root, "Анна", "WANAAAAAaaaa")
	bs, bc := profileKeys(t, root, "Виктор", "WANBBBBBbbbb")

	// Simulate what an inbound WAN contact leaves behind: B remembers only
	// A's host IP (no port), learned from the source address of a connection
	// A made to B. No live link, no endpoint entry. Node A is pinned onto the
	// well-known chat port so the saved-route fallback dials exactly the
	// production WAN target (host + ChatPort).
	a, e := NewProfile(as, ac, pub, net.JoinHostPort("127.0.0.1", strconv.Itoa(ChatPort)), nil, filepath.Join(t.TempDir(), "a"))
	if e != nil {
		t.Skipf("cannot bind the well-known chat port in this environment: %v", e)
	}
	defer a.Close()
	b, e := NewProfile(bs, bc, pub, "127.0.0.1:0", nil, filepath.Join(t.TempDir(), "b"))
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()

	if !hasPort(a, ChatPort) {
		t.Fatalf("node A does not listen on the well-known chat port %d", ChatPort)
	}
	b.remember(a.Device(), hostOnly(a.Addr()))
	b.mu.Lock()
	route := b.routes[a.Device()]
	b.mu.Unlock()
	if route == "" {
		t.Fatal("route was not remembered")
	}

	// Delivery must fall back to dialing the saved route across the fixed
	// candidate port set (connectHost) — this is the WAN path under test.
	text := "Через сохранённый WAN-маршрут"
	if e := b.SendTo(a.Device(), text); e != nil {
		t.Fatalf("SendTo over saved route failed: %v", e)
	}

	// Verify it arrived at A over the encrypted channel. The first Timeline
	// call triggers a journal replay; poll until the message surfaces.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, e := a.Timeline()
		if e == nil && contains(row, text) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("message did not reach the peer timeline")
}

// hasPort reports whether the node accepts inbound connections on port.
func hasPort(n *Node, port int) bool {
	want := strconv.Itoa(port)
	for _, p := range n.ListenPorts() {
		if p == want {
			return true
		}
	}
	return false
}

// hostOnly strips any :port suffix from a host:port string.
func hostOnly(addr string) string {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[:i]
		}
	}
	return addr
}

func contains(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
