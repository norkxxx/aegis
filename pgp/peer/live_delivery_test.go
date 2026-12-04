package peer

import (
	"aegis.local/pgp/mailbox"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"
)

// A mobile peer can originate a chat even when it has no incoming route.
// No mailbox listener or LAN discovery is available for this return message.
func TestIncomingOnlySessionDeliversQueuedText(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	af := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bf := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := af.open(t), bf.open(t)
	if _, err := b.connect(a.Addr(), a.Device()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for a.live(b.Device()) == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if p, err := mailbox.Peer(af.dir, b.Device()); err != nil || p.Address != "" {
		t.Fatalf("expected incoming-only contact: %v", err)
	}
	if _, err := a.ContactResult(bf.who, true); err != nil {
		t.Fatal(err)
	}
	if err := a.Enqueue(b.Device(), "через открытый канал"); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if len(a.nextItems()) == 0 && len(mailbox.Packets(af.dir, "out")) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(a.nextItems()) != 0 {
		t.Fatal("message stuck waiting on a working one-way connection")
	}
	if len(mailbox.Packets(af.dir, "out")) != 0 {
		t.Fatal("acknowledged ciphertext still queued")
	}
	// Replay the original message through the cold transport after a lost final ACK.
	// The durable recipient marker must suppress both a second row and a stale alert.
	a.mu.Lock()
	var original historyLine
	for i, off := range a.history.offsets {
		m, _, err := a.history.read(off, i)
		if err != nil {
			a.mu.Unlock()
			t.Fatal(err)
		}
		if m.Delivery == "queued" {
			original = m
			break
		}
	}
	err := a.stageMessage(original)
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	b.Close()
	wb, err := mailbox.Start(bf.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wb.Close()
	wa, err := mailbox.Start(af.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wa.Close()
	target, err := mailbox.Peer(af.dir, bf.who.Device)
	if err != nil {
		t.Fatal(err)
	}
	target.Address = wb.Addr()
	if err = wa.Sync(target); err != nil {
		t.Fatal(err)
	}
	if len(mailbox.Packets(bf.dir, "in")) != 0 || len(mailbox.Packets(bf.dir, "notices")) != 0 {
		t.Fatal("duplicate on cold replay")
	}
	if got := readBodies(t, bf.open(t)); len(got) != 1 || got[0] != "через открытый канал" {
		t.Fatalf("received history: %q", got)
	}
	if n := af.open(t); len(n.nextItems()) != 0 {
		t.Fatal("confirmed message restored as pending")
	}
}

// A reconnect from disk and a new invitation can overlap when a NAT mapping changes.
func TestNewEndpointWhileOldRouteFails(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	a := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA").open(t)
	b := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB").open(t)
	stale, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Close()
	obsolete := make(chan error, 1)
	go func() { _, e := a.connect(stale.Addr().String(), b.Device()); obsolete <- e }()
	conn, err := stale.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	replacement := make(chan error, 1)
	go func() { _, e := a.connect(b.Addr(), b.Device()); replacement <- e }()
	// Keep the stale handshake in flight while the invitation joins the pending dial.
	time.Sleep(40 * time.Millisecond)
	conn.Close()
	if err := <-obsolete; err == nil {
		t.Fatal("obsolete route unexpectedly worked")
	}
	select {
	case err := <-replacement:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("new route stalled")
	}
	if a.live(b.Device()) == nil {
		t.Fatal("missing connection")
	}
}

func TestScopedGlobalIPv6Invitation(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	a := provision(t, root, "Алиса", "AAAAAAAAAAAA")
	b := provision(t, root, "Борис", "BBBBBBBBBBBB")
	invite, err := a.Invite("2606:4700:4700::1111%wlan0")
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.unpack(invite)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range got.Endpoints {
		if strings.HasPrefix(addr, "[2606:4700:4700::1111]:") {
			return
		}
	}
	t.Fatalf("global interface address not included: %q", got.Endpoints)
}
