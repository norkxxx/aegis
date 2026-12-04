package peer

import (
	"aegis.local/pgp/mailbox"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"time"
)

func awaitVoice(t *testing.T, n *Node, phase string) []string {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		state := n.VoiceStatus()
		parts := strings.SplitN(state, "\n", 4)
		if phase == "" && state == "" || len(parts) == 4 && parts[0] == phase {
			return parts
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %q, got %q", phase, state)
		}
		time.Sleep(time.Millisecond)
	}
}
func voiceTone(frame int, hz float64) []byte {
	pcm := make([]byte, pcmSize)
	for i := 0; i < pcmSize/2; i++ {
		sample := float64(frame*pcmSize/2+i) / 16000
		binary.LittleEndian.PutUint16(pcm[2*i:], uint16(int16(12000*math.Sin(2*math.Pi*hz*sample))))
	}
	return pcm
}
func TestDirectVoiceDuplexConsentAndEnd(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	alice := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bob := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := alice.open(t), bob.open(t)
	if _, err := a.connect(b.Addr(), b.Device()); err != nil {
		t.Fatal(err)
	}
	if a.live(b.Device()).conn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("transport")
	}
	if err := a.DialVoice(b.Device()); err != nil {
		t.Fatal(err)
	}
	offer := awaitVoice(t, b, "incoming")
	if offer[2] != a.Device() || offer[3] != "Алиса" {
		t.Fatal(offer)
	}
	token := offer[1]
	frameA := append([]byte(token), bytes.Repeat([]byte{0x17, 0x77}, pcmSize/2)...)
	frameB := append([]byte(token), bytes.Repeat([]byte{0xf0, 0x08}, pcmSize/2)...)
	if _, err := a.VoicePCM(frameA); err == nil {
		t.Fatal("capture before acceptance")
	}
	if err := b.VoiceAction(token, true); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, a, "active")
	awaitVoice(t, b, "active")
	heardA, heardB := 0, 0
	for i := 0; i < 60; i++ {
		copy(frameA[32:], voiceTone(i, 437))
		copy(frameB[32:], voiceTone(i, 853))
		left, err := a.VoicePCM(frameA)
		if err != nil {
			t.Fatal(err)
		}
		right, err := b.VoicePCM(frameB)
		if err != nil {
			t.Fatal(err)
		}
		if len(left) > 0 {
			if !bytes.Equal(left, voiceTone(heardA, 853)) {
				t.Fatal("wrong return audio")
			}
			heardA++
		}
		if len(right) > 0 {
			if !bytes.Equal(right, voiceTone(heardB, 437)) {
				t.Fatal("wrong forward audio")
			}
			heardB++
		}
		time.Sleep(20 * time.Millisecond)
	}
	if heardA < 58 || heardB < 58 {
		t.Fatalf("missing frames %d/%d", heardA, heardB)
	}
	if err := a.VoiceAction(token, false); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, b, "")
	if _, err := b.VoicePCM(frameB); err == nil {
		t.Fatal("audio after hangup")
	}
	if err := b.DialVoice(a.Device()); err != nil {
		t.Fatal(err)
	}
	next := awaitVoice(t, a, "incoming")
	if err := a.VoiceAction(token, true); err == nil {
		t.Fatal("stale acceptance")
	}
	if err := a.VoiceAction(next[1], false); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, b, "")
	a.ContactResult(bob.who, true)
	if err := a.DialVoice(b.Device()); err != nil {
		t.Fatal(err)
	}
	in := awaitVoice(t, b, "incoming")
	if err := b.VoiceAction(in[1], true); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, a, "active")
	if err := a.RevokeChat(b.Device(), true); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, b, "")
	if err := a.DialVoice(b.Device()); err == nil {
		t.Fatal("blocked call")
	}
}
func TestVoiceFromLockedInbox(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	alice := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bob := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := alice.open(t), bob.open(t)
	// Bob has the only saved route: his outbound connection to Alice's public inbox.
	sender, err := mailbox.Start(alice.dir, "127.0.0.1:0", a.Addr(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err := b.connect(sender.Addr(), a.Device()); err != nil {
		t.Fatal(err)
	}
	var remote *link
	until := time.Now().Add(3 * time.Second)
	for remote = a.live(b.Device()); remote == nil; remote = a.live(b.Device()) {
		if time.Now().After(until) {
			t.Fatal("receiver failed to attach authenticated connection")
		}
		time.Sleep(time.Millisecond)
	}
	disconnected := remote.done
	b.Close()
	select {
	case <-time.After(2 * time.Second):
		t.Fatal("link did not close")
	case <-disconnected:
	}
	if err := a.DialVoice(b.Device()); err != nil {
		t.Fatal(err)
	}
	receiver, err := mailbox.Start(bob.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	// The locked receiver pulls the offer using the route saved during pairing.
	c, err := mailbox.Peer(bob.dir, alice.who.Device)
	if err != nil {
		t.Fatal(err)
	}
	if err = receiver.Sync(c); err != nil {
		t.Fatal(err)
	}
	if _, s := mailbox.NextNotice(bob.dir); s != "Звонок от Алиса" {
		t.Fatal(s)
	}
	b = bob.open(t)
	in := awaitVoice(t, b, "incoming")
	if err = b.VoiceAction(in[1], true); err != nil {
		t.Fatal(err)
	}
	awaitVoice(t, a, "active")
	awaitVoice(t, b, "active")
	b.Close()
	awaitVoice(t, a, "")
}
