package peer

import (
	"aegis.local/pgp/mailbox"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"golang.org/x/crypto/nacl/box"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mailFixture struct {
	who              Identity
	seed, cert, root []byte
	priv             [32]byte
	vault, dir       string
}

func makeMailFixture(t *testing.T, root ed25519.PrivateKey, name, id string) mailFixture {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	xp, xs, e := box.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	var cert []byte
	for _, p := range [][]byte{[]byte("AEGIS-ACTIVATION-V1"), []byte("account"), []byte(name), []byte(id), pub, xp[:], root.Public().(ed25519.PublicKey), make([]byte, 16)} {
		cert = append(cert, Frame(p)...)
	}
	cert = append(cert, make([]byte, 12)...)
	binary.BigEndian.PutUint32(cert[len(cert)-4:], 1)
	cert = append(cert, Frame(ed25519.Sign(root, cert))...)
	return mailFixture{Identity{name, id}, key.Seed(), cert, root.Public().(ed25519.PublicKey), *xs, filepath.Join(t.TempDir(), "vault"), t.TempDir()}
}
func (f mailFixture) open(t *testing.T) *Node {
	n, e := NewMailboxProfile(f.seed, f.cert, f.root, "127.0.0.1:0", nil, f.vault, f.dir, f.priv[:], "43119")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(n.Close)
	return n
}
func TestColdMailboxWithoutVault(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	alice := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bob := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := alice.open(t), bob.open(t)
	if _, e := a.connect(b.Addr(), b.Device()); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, e := mailbox.Peer(bob.dir, a.Device()); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing peer")
		}
		time.Sleep(time.Millisecond)
	}
	a.ContactResult(bob.who, true)
	const secret = "Секретное содержимое 728542"
	if e := a.Enqueue(b.Device(), secret); e != nil {
		t.Fatal(e)
	}
	if e := a.Ring(b.Device()); e != nil {
		t.Fatal(e)
	}
	a.Close()
	b.Close()
	// Hide the entire recipient profile. The fresh mailbox instances have only
	// their own directories and cannot access the renamed vault/journal.
	old := filepath.Dir(bob.vault)
	hidden := old + "-unmounted"
	if e := os.Rename(old, hidden); e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(hidden)
	notices := make(chan string, 8)
	wb, e := mailbox.Start(bob.dir, "127.0.0.1:0", "", func(s string) { notices <- s }, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer wb.Close()
	wa, e := mailbox.Start(alice.dir, "127.0.0.1:0", "", nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer wa.Close()
	c, _ := mailbox.Peer(alice.dir, bob.who.Device)
	c.Address = wb.Addr()
	if e = wa.Sync(c); e != nil {
		t.Fatal(e)
	}
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case s := <-notices:
			got[s] = true
		case <-time.After(time.Second):
			t.Fatal("missing notice")
		}
	}
	if !got["Сообщение от Алиса"] || !got["Звонок от Алиса"] {
		t.Fatal(got)
	}
	files := mailbox.Packets(bob.dir, "in")
	if len(files) != 2 {
		t.Fatal(files)
	}
	if _, e = os.Stat(old); !os.IsNotExist(e) {
		t.Fatal("worker touched profile")
	}
	var duplicate mailbox.Envelope
	for _, p := range files {
		var event mailbox.Envelope
		mailbox.Read(p, &event)
		if event.Kind == "message" {
			duplicate = event
		}
		if bytes.Contains(event.Body, []byte(secret)) {
			t.Fatal("plaintext payload")
		}
		local, _ := mailbox.LoadLocal(bob.dir)
		var wrong [32]byte
		copy(wrong[:], local.Seed)
		if _, ok := box.OpenAnonymous(nil, event.Body, &b.mail.pub, &wrong); ok {
			t.Fatal("notification credential decrypts content")
		}
	}
	if e = mailbox.Submit(alice.dir, duplicate); e != nil {
		t.Fatal(e)
	}
	if e = wa.Sync(c); e != nil {
		t.Fatal(e)
	}
	select {
	case s := <-notices:
		t.Fatal("duplicate", s)
	default:
	}
	if e = os.Rename(hidden, old); e != nil {
		t.Fatal(e)
	}
	b = bob.open(t)
	if body := readBodies(t, b); len(body) != 1 || body[0] != secret {
		t.Fatal(body)
	}
	a = alice.open(t)
	if len(a.nextItems()) != 0 {
		t.Fatal("receipt lost after restart")
	}
	// A sender name is never supplied by the packet and a modified type fails its signature.
	duplicate.Kind = "call"
	duplicate.ID = hex.EncodeToString(make([]byte, 16))
	mailbox.Submit(alice.dir, duplicate)
	if e = wa.Sync(c); e != nil {
		t.Fatal(e)
	}
	if len(mailbox.Packets(bob.dir, "in")) != 0 {
		t.Fatal("forged call admitted")
	}
	bad, _ := mailbox.Peer(alice.dir, bob.who.Device)
	bad.Exchange = bytes.Repeat([]byte{7}, 32)
	if _, e = a.certifiedMailPeer(bad); e == nil {
		t.Fatal("worker may substitute recipient key")
	}
	pin, alert := mailbox.NextNotice(bob.dir)
	if pin == "" || !got[alert] {
		t.Fatal("missing durable alert")
	}
	if s := mailbox.Notice("message", "Ал\nи\u202eса"); strings.ContainsAny(s, "\n\u202e") {
		t.Fatal(s)
	}
}

func TestMailboxProxyReversePullAndLockedRevocation(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	af := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bf := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := af.open(t), bf.open(t)
	wa, e := mailbox.Start(af.dir, "127.0.0.1:0", a.Addr(), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer wa.Close()
	wb, e := mailbox.Start(bf.dir, "127.0.0.1:0", b.Addr(), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer wb.Close()
	// Only B has a route to A. Establish the initial authenticated session through the mux.
	if _, e = b.connect(wa.Addr(), a.Device()); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(2 * time.Second)
	for {
		if _, e = mailbox.Peer(af.dir, b.Device()); e == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal(e)
		}
		time.Sleep(time.Millisecond)
	}
	a.ContactResult(bf.who, true)
	a.Enqueue(b.Device(), "Будет отозвано")
	b.Close()
	route, _ := mailbox.Peer(bf.dir, af.who.Device)
	if e = wb.Sync(route); e != nil {
		t.Fatal(e)
	}
	if len(mailbox.Packets(bf.dir, "in")) != 1 {
		t.Fatal("reverse pull lost message")
	}
	if e = a.RevokeChat(bf.who.Device, false); e != nil {
		t.Fatal(e)
	}
	if e = wb.Sync(route); e != nil {
		t.Fatal(e)
	}
	if s := a.DialogStatus(bf.who.Device); s != "revoke-pending" {
		t.Fatal("receipt before PIN", s)
	}
	a.Close()
	b = bf.open(t)
	if rows := readBodies(t, b); len(rows) != 0 {
		t.Fatal("stale epoch imported after revocation", rows)
	}
	if e = wb.Sync(route); e != nil {
		t.Fatal(e)
	}
	b.Close()
	a = af.open(t)
	if got := a.DialogStatus(bf.who.Device); got == "revoke-pending" {
		t.Fatal("durable application receipt missing")
	}
}
