package peer

import (
	"aegis.local/pgp/mailbox"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"
	"time"
)

// A call begins on an open chat connection. The recipient locks the profile
// before answering, and its standalone receiver is restarted with only the inbox.
func TestRingingCallAcrossReceiverRestart(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	af := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bf := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := af.open(t), bf.open(t)
	caller, err := mailbox.Start(af.dir, "127.0.0.1:0", a.Addr(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer caller.Close()
	if _, err = b.connect(caller.Addr(), a.Device()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for a.live(b.Device()) == nil {
		if time.Now().After(deadline) {
			t.Fatal("no direct connection")
		}
		time.Sleep(time.Millisecond)
	}
	if err = a.DialVoice(b.Device()); err != nil {
		t.Fatal(err)
	}
	token := awaitVoice(t, b, "incoming")[1]
	a.mu.Lock()
	offerTime := a.voice.until.Add(-90 * time.Second).UnixMilli()
	a.mu.Unlock()
	disconnected := a.live(b.Device()).done
	b.Close()
	select {
	case <-disconnected:
	case <-time.After(3 * time.Second):
		t.Fatal("link stayed open")
	}
	if state := a.VoiceStatus(); state == "" {
		t.Fatal("caller lost ringing call when recipient locked profile")
	}
	queued := mailbox.Out(af.dir, bf.who.Device)
	if len(queued) != 1 || queued[0].ID != token || queued[0].Time != offerTime {
		t.Fatal("fallback changed the call ID or extended its lifetime")
	}
	a.ContactResult(bf.who, true)
	const message = "Сообщение во время перезапуска"
	if err = a.Enqueue(b.Device(), message); err != nil {
		t.Fatal(err)
	}
	_, kill := spawnReceiver(t, bf.dir)
	deadline = time.Now().Add(5 * time.Second)
	for len(mailbox.Packets(bf.dir, "in")) != 2 {
		if time.Now().After(deadline) {
			t.Fatal("locked receiver did not collect both envelopes")
		}
		time.Sleep(10 * time.Millisecond)
	}
	kill()
	_, stop := spawnReceiver(t, bf.dir)
	defer stop()
	notices := map[string]bool{}
	for i := 0; i < 2; i++ {
		p, text := mailbox.NextNotice(bf.dir)
		if p == "" {
			t.Fatal("missing durable alert")
		}
		notices[text] = true
		if err = os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, text := mailbox.NextNotice(bf.dir); text != "" {
		t.Fatal("duplicate alert", text)
	}
	if len(notices) != 2 || !notices["Сообщение от Алиса"] || !notices["Звонок от Алиса"] {
		t.Fatal(notices)
	}
	b = bf.open(t)
	if in := awaitVoice(t, b, "incoming"); in[1] != token {
		t.Fatal("different call")
	}
	b.Close()
	b = bf.open(t)
	if in := awaitVoice(t, b, "incoming"); in[1] != token {
		t.Fatal("call disappeared on second unlock")
	}
	if got := readBodies(t, b); len(got) != 1 || got[0] != message {
		t.Fatal(got)
	}
	if err = b.VoiceAction(token, true); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, a, "active")
	awaitVoice(t, b, "active")
	left, right := voiceTone(1, 370), voiceTone(1, 730)
	heardLeft, heardRight := false, false
	for i := 0; i < 20 && !(heardLeft && heardRight); i++ {
		back, e := a.VoicePCM(append([]byte(token), left...))
		if e != nil {
			t.Fatal(e)
		}
		forward, e := b.VoicePCM(append([]byte(token), right...))
		if e != nil {
			t.Fatal(e)
		}
		heardLeft = heardLeft || bytes.Equal(back, right)
		heardRight = heardRight || bytes.Equal(forward, left)
		time.Sleep(20 * time.Millisecond)
	}
	if !heardLeft || !heardRight {
		t.Fatal("missing audio")
	}
	if err = b.VoiceAction(token, false); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, a, "")
	b.Close()
	b = bf.open(t)
	if b.VoiceStatus() != "" {
		t.Fatal("answered call replayed")
	}
}
