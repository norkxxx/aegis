package peer

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"aegis.local/pgp/mailbox"
)

func queueOfflineHistory(t *testing.T, count int) (mailFixture, mailFixture, []string) {
	t.Helper()
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	af := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bf := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := af.open(t), bf.open(t)
	if _, err := b.connect(a.Addr(), a.Device()); err != nil {
		t.Fatal(err)
	}
	a.ContactResult(bf.who, true)
	deadline := time.Now().Add(time.Second * 2)
	for {
		if _, err := mailbox.Peer(af.dir, b.Device()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pairing timed out")
		}
		time.Sleep(time.Millisecond)
	}
	b.Close()
	var want []string
	for i := 1; i <= count; i++ {
		msg := fmt.Sprintf("Пока ты был без сети · %02d", i)
		if err := a.Enqueue(b.Device(), msg); err != nil {
			t.Fatal(err)
		}
		want = append(want, msg)
	}
	a.Close()
	if got := len(mailbox.Packets(af.dir, "out")); got != len(want) {
		t.Fatalf("queued %d messages", got)
	}
	return af, bf, want
}

// Only the returning recipient has a usable route. Its own outbox stays empty.
func TestReturningRecipientDrainsOfflineHistory(t *testing.T) {
	af, bf, want := queueOfflineHistory(t, 27)
	sender, err := mailbox.Start(af.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	c, err := mailbox.Peer(bf.dir, af.who.Device)
	if err != nil {
		t.Fatal(err)
	}
	c.Address = sender.Addr()
	if err = mailbox.SavePeer(bf.dir, c); err != nil {
		t.Fatal(err)
	}
	receiver, err := mailbox.Start(bf.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	started := time.Now()
	for {
		count := len(mailbox.Packets(bf.dir, "in"))
		if count == len(want) && len(mailbox.Packets(af.dir, "out")) == 0 {
			break
		}
		if time.Since(started) > 15*time.Second {
			t.Fatalf("only %d/%d messages delivered in 15s", count, len(want))
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("%d offline messages received and acknowledged in %v", len(want), time.Since(started))
	if got := len(mailbox.Packets(bf.dir, "notices")); got != len(want) {
		t.Fatalf("got %d notifications", got)
	}
	if got := readBodies(t, bf.open(t)); !reflect.DeepEqual(got, want) {
		t.Fatalf("wrong history after unlock: %v", got)
	}
	if pending := af.open(t).nextItems(); len(pending) != 0 {
		t.Fatal("confirmations lost on restart")
	}
}

// A TCP break immediately after the ninth durable receive loses its batch's
// acknowledgment. Both sides retry using the same persisted envelope IDs.
func TestBurstRecoversDroppedAcknowledgment(t *testing.T) {
	af, bf, want := queueOfflineHistory(t, 27)
	forwarded := make(chan net.Conn, 1)
	count := 0
	receiver, err := mailbox.Start(bf.dir, "127.0.0.1:0", "", func(string) {
		count++
		if count == 9 {
			(<-forwarded).Close()
		}
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := mailbox.Start(af.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		client, err := proxy.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		server, err := net.Dial("tcp", receiver.Addr())
		if err != nil {
			return
		}
		defer server.Close()
		forwarded <- client
		copied := make(chan struct{})
		go func() { io.Copy(server, client); server.(*net.TCPConn).CloseWrite(); close(copied) }()
		io.Copy(client, server)
		client.Close()
		<-copied
	}()
	c, err := mailbox.Peer(af.dir, bf.who.Device)
	if err != nil {
		t.Fatal(err)
	}
	c.Address = proxy.Addr().String()
	if err = sender.Sync(c); err == nil {
		t.Fatal("missing disconnect")
	}
	<-done
	if queued := len(mailbox.Packets(af.dir, "out")); queued != 19 {
		t.Fatalf("expected 19 pending, got %d", queued)
	}
	c.Address = receiver.Addr()
	if err = sender.Sync(c); err != nil {
		t.Fatal(err)
	}
	if got := len(mailbox.Packets(bf.dir, "notices")); got != 27 {
		t.Fatal("lost or duplicate notice", got)
	}
	if got := readBodies(t, bf.open(t)); !reflect.DeepEqual(got, want) {
		t.Fatal("lost, reordered or duplicate text", got)
	}
	if pending := af.open(t).nextItems(); len(pending) != 0 {
		t.Fatal("unconfirmed after retry")
	}
}

func TestReturningRecipientContinuesPastSessionLimit(t *testing.T) {
	af, bf, want := queueOfflineHistory(t, 71)
	sender, err := mailbox.Start(af.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	c, err := mailbox.Peer(bf.dir, af.who.Device)
	if err != nil {
		t.Fatal(err)
	}
	c.Address = sender.Addr()
	if err = mailbox.SavePeer(bf.dir, c); err != nil {
		t.Fatal(err)
	}
	receiver, err := mailbox.Start(bf.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	until := time.Now().Add(18 * time.Second)
	reachedLimit := false
	for len(mailbox.Packets(af.dir, "out")) > 0 {
		if len(mailbox.Packets(bf.dir, "in")) == 64 {
			reachedLimit = true
		}
		if time.Now().After(until) {
			t.Fatal("second session waited for idle polling interval")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !reachedLimit {
		t.Fatal("no pause at the 64-envelope connection limit")
	}
	if got := readBodies(t, bf.open(t)); !reflect.DeepEqual(got, want) {
		t.Fatal("queue mismatch across sessions")
	}
}
