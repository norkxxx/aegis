package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func waitForReceipts(t *testing.T, n *Node) {
	t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	for len(n.nextItems()) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := n.nextItems(); len(got) != 0 {
		t.Fatal("unacknowledged items", got)
	}
}
func readBodies(t *testing.T, n *Node) []string {
	t.Helper()
	n.mu.Lock()
	n.history.cursor = 0
	n.mu.Unlock()
	var out []string
	for {
		row, e := n.Timeline()
		if e != nil {
			t.Fatal(e)
		}
		if row == "" {
			return out
		}
		parts := strings.SplitN(row, "\n", 5)
		if parts[4] != "" {
			out = append(out, parts[4])
		}
	}
}
func TestAuthorKeyRevokeOfflineRotateAndBlock(t *testing.T) {
	pub, root, _ := ed25519.GenerateKey(rand.Reader)
	as, ac := profileKeys(t, root, "Алиса", "AAAAAAAAAAAA")
	bs, bc := profileKeys(t, root, "Борис", "BBBBBBBBBBBB")
	dir := t.TempDir()
	start := func(seed, cert []byte, file string) *Node {
		n, err := NewProfile(seed, cert, pub, "127.0.0.1:0", nil, filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Close)
		return n
	}
	a, b := start(as, ac, "a"), start(bs, bc, "b")
	aid, bid := a.Device(), b.Device()
	if _, err := a.ContactResult(b.local, false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.connect(b.Addr(), bid); err != nil {
		t.Fatal(err)
	}
	if err := a.Enqueue(bid, "Старое сообщение Алисы"); err != nil {
		t.Fatal(err)
	}
	waitForReceipts(t, a)
	if err := b.Enqueue(aid, "Ответ Бориса"); err != nil {
		t.Fatal(err)
	}
	waitForReceipts(t, b)
	b.mu.Lock()
	keys := b.history.keys[aid]
	firstKey := bytes.Clone(keys.Rx.Key)
	b.mu.Unlock()
	if len(firstKey) != 32 {
		t.Fatal("missing author key")
	}
	b.Close()
	if err := a.RevokeChat(bid, false); err != nil {
		t.Fatal(err)
	}
	if got := a.DialogStatus(bid); got != "revoke-pending" {
		t.Fatal(got)
	}
	a.Close()
	a, b = start(as, ac, "a"), start(bs, bc, "b")
	if _, err := b.connect(a.Addr(), aid); err != nil {
		t.Fatal(err)
	}
	waitForReceipts(t, a)
	if err := a.Enqueue(bid, "Новое сообщение Алисы"); err != nil {
		t.Fatal(err)
	}
	waitForReceipts(t, a)
	for _, n := range []*Node{a, b} {
		got := readBodies(t, n)
		if len(got) != 3 || got[0] != unavailable || got[1] != "Ответ Бориса" || got[2] != "Новое сообщение Алисы" {
			t.Fatal(got)
		}
	}
	b.mu.Lock()
	fresh := b.history.keys[aid].Rx
	b.mu.Unlock()
	if len(fresh.Key) != 32 || bytes.Equal(fresh.Key, firstKey) || fresh.Epoch <= keys.Rx.Epoch {
		t.Fatal("key not rotated")
	}
	id := make([]byte, 16)
	tag := hex.EncodeToString(id)
	replay, _ := seal(firstKey, []byte("late replay"), []byte(tag))
	if err := b.receiveSealed(a.local, id, keys.Rx.Epoch, firstKey, replay); err == nil {
		t.Fatal("revoked key reinstalled")
	}
	if err := a.RevokeChat(bid, true); err != nil {
		t.Fatal(err)
	}
	waitForReceipts(t, a)
	a.Close()
	b.Close()
	a, b = start(as, ac, "a"), start(bs, bc, "b")
	for _, pair := range [][2]*Node{{a, b}, {b, a}} {
		n, other := pair[0], pair[1]
		who := other.local
		if n.DialogStatus(who.Device) != "blocked" {
			t.Fatal("block lost")
		}
		n.ContactResult(who, true)
		if err := n.Enqueue(who.Device, "write again"); err == nil {
			t.Fatal("blocked send")
		}
		if err := n.record(who, "legacy write", false); err == nil {
			t.Fatal("legacy block bypass")
		}
		if err := n.receiveSealed(who, id, fresh.Epoch+1, firstKey, replay); err == nil {
			t.Fatal("blocked receive")
		}
		for _, s := range readBodies(t, n) {
			if s != unavailable {
				t.Fatal("readable after block", s)
			}
		}
	}
}
func TestLegacyTranscriptReencryptedBeforeRevocation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "old.history")
	seed := make([]byte, 32)
	rand.Read(seed)
	j, err := openJournal(path, seed)
	if err != nil {
		t.Fatal(err)
	}
	who := Identity{"Борис", "BBBBBBBBBBBB"}
	// Reproduce the pre-0.3.4 on-disk format: one encrypted envelope, text inside.
	plain, _ := json.Marshal(historyLine{Contact: who, Text: "Старый текст", At: 123})
	raw, err := seal(j.key, plain, j.aad(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = j.file.WriteAt(Frame(raw), j.end); err != nil {
		t.Fatal(err)
	}
	j.close()
	j, err = openJournal(path, seed)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.file.Sync(); err != nil {
		t.Fatal(err)
	}
	m, _, err := j.read(j.offsets[0], 0)
	if err != nil || m.Text != "" || len(m.Box) == 0 {
		t.Fatal("no migration", err)
	}
	if got, _, _ := j.body(m); got != "Старый текст" {
		t.Fatal(got)
	}
	n := &Node{history: j}
	if err = n.applyControl(who, 2, false); err != nil {
		t.Fatal(err)
	}
	j.close()
	j, err = openJournal(path, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	if got, redacted, err := j.body(m); got != unavailable || !redacted || err != nil {
		t.Fatal(got, err)
	}
	keys, err := os.ReadFile(path + ".keys")
	if err != nil || bytes.Contains(keys, []byte("Борис")) {
		t.Fatal("unencrypted key store")
	}
}
