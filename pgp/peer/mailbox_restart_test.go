package peer

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis.local/pgp/mailbox"
)

// A fresh OS process receives only the transport directory, without a profile
// path or PIN. The parent kills it at a durable partial-write boundary.
func TestReceiverChild(t *testing.T) {
	dir := os.Getenv("AEGIS_TEST_RECEIVER_DIRECTORY")
	if dir == "" {
		t.Skip("child process only")
	}
	w, err := mailbox.Start(dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	fmt.Println(w.Addr())
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func spawnReceiver(t *testing.T, dir string) (string, func()) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestReceiverChild$")
	cmd.Env = append(os.Environ(), "AEGIS_TEST_RECEIVER_DIRECTORY="+dir)
	cmd.Stderr = os.Stderr
	lifetime, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	kill := func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = lifetime.Close()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(kill)
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- strings.TrimSpace(line)
	}()
	select {
	case address := <-ready:
		if !strings.HasPrefix(address, "127.0.0.1:") {
			t.Fatalf("receiver failed to start: %q", address)
		}
		return address, kill
	case <-time.After(10 * time.Second):
		t.Fatal("receiver startup timed out")
	}
	return "", nil
}

func TestReceiverProcessRestartDuringDelivery(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	alice := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bob := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := alice.open(t), bob.open(t)
	if _, err := a.connect(b.Addr(), b.Device()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := mailbox.Peer(bob.dir, a.Device()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pairing timed out")
		}
		time.Sleep(time.Millisecond)
	}
	a.ContactResult(bob.who, true)
	const message = "Сообщение при закрытом профиле"
	if err := a.Enqueue(b.Device(), message); err != nil {
		t.Fatal(err)
	}
	if err := a.Ring(b.Device()); err != nil {
		t.Fatal(err)
	}
	a.Close()
	b.Close()
	c, err := mailbox.Peer(alice.dir, bob.who.Device)
	if err != nil {
		t.Fatal(err)
	}
	c.Address = "" // Explicit Sync below controls when the sender can reconnect.
	if err = mailbox.SavePeer(alice.dir, c); err != nil {
		t.Fatal(err)
	}
	sender, err := mailbox.Start(alice.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	notices := filepath.Join(bob.dir, "notices")
	if err = os.WriteFile(notices, nil, 0600); err != nil {
		t.Fatal(err)
	}
	address, kill := spawnReceiver(t, bob.dir)
	c.Address = address
	if err = sender.Sync(c); err != nil {
		t.Fatal(err)
	}
	if len(mailbox.Packets(bob.dir, "receiving")) != 2 || len(mailbox.Packets(bob.dir, "in")) != 0 || len(mailbox.Out(alice.dir, c.ID)) != 2 {
		t.Fatal("partially saved packet published or acknowledged")
	}
	kill()
	if err = os.Remove(notices); err != nil {
		t.Fatal(err)
	}
	// The other interruption point is after writing the notice but before
	// publishing its payload. The UI must skip this intermediate notice.
	var staged mailbox.Envelope
	path := mailbox.Packets(bob.dir, "receiving")[0]
	if err = mailbox.Read(path, &staged); err != nil {
		t.Fatal(err)
	}
	if err = mailbox.Save(filepath.Join(notices, mailbox.Name(staged)), map[string]any{
		"Peer": staged.From, "Kind": staged.Kind, "At": staged.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if _, text := mailbox.NextNotice(bob.dir); text != "" {
		t.Fatal("uncommitted alert visible")
	}
	address, kill = spawnReceiver(t, bob.dir)
	c.Address = address
	if len(mailbox.Packets(bob.dir, "receiving")) != 0 || len(mailbox.Packets(bob.dir, "in")) != 2 {
		t.Fatal("receiver did not finish interrupted transaction at startup")
	}
	for i := 0; i < 2; i++ {
		if err = sender.Sync(c); err != nil {
			t.Fatal(err)
		}
	}
	if len(mailbox.Out(alice.dir, c.ID)) != 0 {
		t.Fatal("sender retained committed events")
	}
	got := map[string]int{}
	for _, p := range mailbox.Packets(bob.dir, "notices") {
		key, text := mailbox.NextNotice(bob.dir)
		if key != p {
			t.Fatal("notice missing")
		}
		got[text]++
		if err = os.Remove(key); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 2 || got["Сообщение от Алиса"] != 1 || got["Звонок от Алиса"] != 1 {
		t.Fatalf("unexpected notices: %v", got)
	}
	kill()
	b = bob.open(t)
	if rows := readBodies(t, b); len(rows) != 1 || rows[0] != message {
		t.Fatal(rows)
	}
}
