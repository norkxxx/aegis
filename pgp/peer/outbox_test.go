package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Both endpoints restart after the recipient commits message one and its
// connection drops before the acknowledgement reaches the sender.
func TestOfflineQueueLostAckAndRestart(t *testing.T) {
	pub, root, _ := ed25519.GenerateKey(rand.Reader)
	as, ac := profileKeys(t, root, "Алиса", "AAAAAAAAAAAA")
	bs, bc := profileKeys(t, root, "Борис", "BBBBBBBBBBBB")
	dir := t.TempDir()
	start := func(seed, cert []byte, name string) *Node {
		t.Helper()
		n, e := NewProfile(seed, cert, pub, "127.0.0.1:0", nil, filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(n.Close)
		return n
	}
	a := start(as, ac, "a")
	bob := Identity{"Борис", "BBBBBBBBBBBB"}
	if _, e := a.ContactResult(bob, false); e != nil {
		t.Fatal(e)
	}
	messages := []string{"Первое сообщение без сети", "Второе сообщение без сети"}
	for _, body := range messages {
		if e := a.Enqueue(bob.Device, body); e != nil {
			t.Fatal(e)
		}
	}
	a.Timeline() // persisted contact
	for _, body := range messages {
		row, e := a.Timeline()
		if e != nil || !strings.HasPrefix(row, "waiting:") || !strings.HasSuffix(row, "\n"+body) {
			t.Fatalf("expected waiting message: %q, %v", row, e)
		}
	}
	a.Close()
	a = start(as, ac, "a")
	b := start(bs, bc, "b")
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	committed := make(chan error, 1)
	go func() {
		socket, err := listener.Accept()
		if err != nil {
			committed <- err
			return
		}
		defer socket.Close()
		socket.SetDeadline(time.Now().Add(20 * time.Second))
		conn := tls.Server(socket, b.conf.Clone())
		if err = conn.Handshake(); err != nil {
			committed <- err
			return
		}
		state := conn.ConnectionState()
		if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != sealedChat {
			committed <- fmt.Errorf("wrong transport")
			return
		}
		who, err := b.remote(state, a.Device())
		if err != nil {
			committed <- err
			return
		}
		if _, err = conn.Write([]byte{3}); err != nil {
			committed <- err
			return
		}
		frame, err := Field(conn, 8193+idBytes+80)
		if err != nil || len(frame) < 97 || frame[0] != 6 {
			committed <- fmt.Errorf("bad frame: %v", err)
			return
		}
		plain, err := unseal(frame[25:57], frame[57:], []byte(hex.EncodeToString(frame[1:17])))
		if err != nil || string(plain) != messages[0] || bytes.Contains(frame[57:], plain) {
			committed <- fmt.Errorf("wrong order")
			return
		}
		committed <- b.receiveSealed(who, frame[1:17], binary.BigEndian.Uint64(frame[17:25]), frame[25:57], frame[57:])
		// Drop the socket without the ACK.
	}()
	if _, e = a.connect(listener.Addr().String(), bob.Device); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-committed:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(22 * time.Second):
		t.Fatal("no retry")
	}
	listener.Close()
	a.Close()
	b.Close()
	if got := len(a.history.pending); got != 2 {
		t.Fatalf("lost acknowledgement discarded pending messages: %d", got)
	}
	a = start(as, ac, "a")
	b = start(bs, bc, "b")
	if _, e = b.connect(a.Addr(), a.Device()); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(20 * time.Second)
	for len(a.nextItems()) > 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if got := len(a.nextItems()); got != 0 {
		t.Fatal("delivery did not complete", got)
	}
	a.Close()
	b.Close()
	a = start(as, ac, "a")
	b = start(bs, bc, "b")
	for _, n := range []*Node{a, b} {
		found := 0
		for {
			row, err := n.Timeline()
			if err != nil {
				t.Fatal(err)
			}
			if row == "" {
				break
			}
			parts := strings.SplitN(row, "\n", 5)
			if parts[4] == "" {
				continue
			}
			if found >= len(messages) || parts[4] != messages[found] {
				t.Fatalf("missing, reordered or duplicate text: %q", row)
			}
			if n == a && !strings.HasPrefix(parts[0], "delivered:") {
				t.Fatalf("lost delivery receipt: %q", row)
			}
			found++
		}
		if found != 2 {
			t.Fatal("wrong message count", found)
		}
	}
	for _, name := range []string{"a", "b"} {
		raw, err := os.ReadFile(filepath.Join(dir, name+".history"))
		if err != nil {
			t.Fatal(err)
		}
		for _, body := range messages {
			if bytes.Contains(raw, []byte(body)) {
				t.Fatal("cleartext journal")
			}
		}
	}
}
