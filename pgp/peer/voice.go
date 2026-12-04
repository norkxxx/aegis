package peer

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"

	"aegis.local/pgp/mailbox"
)

// Voice v1 carries 20 ms frames of signed 16-bit little-endian mono PCM at 16 kHz.
const pcmSize = 640
const (
	offerVoice byte = 8 + iota
	acceptVoice
	readyVoice
	endVoice
	pcmVoice
)

var voiceOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 37, 3}
var voiceExtension = pkix.Extension{Id: voiceOID, Value: []byte{1}}

type voiceSession struct {
	token, phase string
	peer         Identity
	until        time.Time
	link         *link
	audio        [][]byte
	dialing      bool
	nextDial     time.Time
}

func (n *Node) voiceLocked() *voiceSession {
	v := n.voice
	if v != nil && (n.closed || !time.Now().Before(v.until) || n.history.keys[v.peer.Device].Blocked) {
		n.voice = nil
	}
	return n.voice
}
func (n *Node) VoiceStatus() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if v := n.voiceLocked(); v != nil {
		return v.phase + "\n" + v.token + "\n" + v.peer.Device + "\n" + v.peer.Alias
	}
	return ""
}
func (n *Node) DialVoice(id string) error {
	raw, err := randomBytes(idBytes)
	if err != nil {
		return err
	}
	token := hex.EncodeToString(raw)
	n.mu.Lock()
	if n.closed || n.mail == nil || n.history.keys[id].Blocked || n.voiceLocked() != nil {
		n.mu.Unlock()
		return errors.New("Вызов сейчас недоступен")
	}
	c, err := mailbox.Peer(n.mail.dir, id)
	if err != nil {
		n.mu.Unlock()
		return errors.New("Сначала установите прямую связь с контактом")
	}
	l := n.links[id]
	now := time.Now()
	v := &voiceSession{token: token, phase: "outgoing", peer: Identity{c.Name, id}, until: now.Add(90 * time.Second), link: l}
	n.voice = v
	if l == nil || !l.voiceCapable {
		if l != nil {
			v.phase = "signal"
		}
		err = n.publishMail(c, token, "call", now.UnixMilli(), innerPacket{Voice: true})
		if err != nil {
			n.voice = nil
		}
	}
	n.mu.Unlock()
	if err == nil && l != nil && l.voiceCapable {
		err = l.write(offerVoice, raw)
		if err != nil {
			l.conn.NetConn().Close()
			n.mu.Lock()
			if n.voice == v {
				err = n.voiceDisconnectedLocked(l)
			}
			n.mu.Unlock()
		}
	}
	return err
}

// A disappearing foreground connection can mean the recipient just locked
// the profile. Reuse the same invitation and deadline for background delivery.
func (n *Node) voiceDisconnectedLocked(l *link) error {
	v := n.voiceLocked()
	if v == nil || v.link != l {
		return nil
	}
	if v.phase == "outgoing" {
		c, err := mailbox.Peer(n.mail.dir, v.peer.Device)
		if err == nil {
			at := v.until.Add(-90 * time.Second).UnixMilli()
			err = n.publishMail(c, v.token, "call", at, innerPacket{Voice: true})
		}
		if err != nil {
			n.voice = nil
			return err
		}
		v.link = nil
		return nil
	}
	n.voice = nil
	return nil
}
func (n *Node) dropVoice(v *voiceSession) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.voice == v {
		n.voice = nil
	}
}

// Keep a verified sealed offer until the user acts or its original deadline
// expires. Unlocking the profile alone does not acknowledge the incoming call.
func (n *Node) importVoice(who Identity, token, path string, until time.Time) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return invalid
	}
	_, err := os.Stat(filepath.Join(n.mail.dir, "seen", filepath.Base(path)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	v := n.voiceLocked()
	if errors.Is(err, os.ErrNotExist) && !n.history.keys[who.Device].Blocked && time.Now().Before(until) {
		if v == nil {
			n.voice = &voiceSession{token: token, peer: who, phase: "incoming", until: until}
			return nil
		}
		if v.token == token && v.peer.Device == who.Device && v.phase == "incoming" {
			return nil
		}
	}
	return mailbox.FinishCall(n.mail.dir, who.Device, token)
}
func (n *Node) VoiceAction(token string, answer bool) error {
	n.mu.Lock()
	v := n.voiceLocked()
	if v == nil || token != v.token {
		n.mu.Unlock()
		return errors.New("Вызов завершён")
	}
	l := n.links[v.peer.Device]
	if v.phase == "incoming" {
		if err := mailbox.FinishCall(n.mail.dir, v.peer.Device, token); err != nil {
			n.mu.Unlock()
			return err
		}
	}
	if answer {
		if v.phase != "incoming" {
			n.mu.Unlock()
			return invalid
		}
		v.phase = "answering"
		n.mu.Unlock()
		n.voiceTick()
		return nil
	}
	n.voice = nil
	if v.phase == "outgoing" || v.phase == "signal" {
		_ = os.Remove(filepath.Join(n.mail.dir, "out", v.peer.Device+"-"+token))
	}
	n.mu.Unlock()
	if l != nil && l.voiceCapable {
		raw, _ := hex.DecodeString(token)
		return l.write(endVoice, raw)
	}
	return nil
}

// Both unlocked ends can initiate the connection. This keeps one-way NAT routes usable.
func (n *Node) voiceTick() {
	n.mu.Lock()
	v := n.voiceLocked()
	if v == nil || v.phase == "active" || v.phase == "connecting" || v.phase == "signal" {
		n.mu.Unlock()
		return
	}
	id := v.peer.Device
	l := n.links[id]
	if l == nil && !v.dialing && time.Now().After(v.nextDial) {
		v.dialing = true
		v.nextDial = time.Now().Add(5 * time.Second)
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			who, addr, err := n.Locate(id)
			if err == nil && who.Device == id && n.live(id) == nil {
				_, _ = n.connect(addr, id)
			}
			n.mu.Lock()
			v.dialing = false
			ready := n.voice == v && v.phase == "answering" && n.links[id] != nil
			n.mu.Unlock()
			if ready {
				n.voiceTick()
			}
		}()
	}
	if l != nil && !l.voiceCapable && v.phase == "outgoing" {
		v.phase = "signal"
	}
	if l == nil || v.phase != "answering" {
		n.mu.Unlock()
		return
	}
	if !l.voiceCapable {
		n.voice = nil
		n.mu.Unlock()
		return
	}
	v.phase = "connecting"
	v.link = l
	raw, _ := hex.DecodeString(v.token)
	n.mu.Unlock()
	if err := l.write(acceptVoice, raw); err != nil {
		n.dropVoice(v)
	}
}
func (l *link) voiceFrame(kind byte, payload []byte) bool {
	if !l.voiceCapable || len(payload) < idBytes || (kind == pcmVoice && len(payload) != idBytes+pcmSize) || (kind != pcmVoice && len(payload) != idBytes) {
		return false
	}
	if kind != pcmVoice {
		if !l.allowed() {
			return false
		}
		l.voiceChecked = time.Now()
	} else if time.Since(l.voiceChecked) > 30*time.Second && l.voiceChecking.CompareAndSwap(false, true) {
		l.voiceChecked = time.Now()
		l.node.wg.Add(1)
		go func() {
			defer l.node.wg.Done()
			defer l.voiceChecking.Store(false)
			if !l.allowed() {
				l.conn.NetConn().Close()
			}
		}()
	}
	n := l.node
	token := hex.EncodeToString(payload[:idBytes])
	n.mu.Lock()
	if n.closed || n.links[l.who.Device] != l || n.history.keys[l.who.Device].Blocked {
		n.mu.Unlock()
		return false
	}
	v := n.voiceLocked()
	if kind == offerVoice && v == nil {
		n.voice = &voiceSession{peer: l.who, token: token, phase: "incoming", link: l, until: time.Now().Add(90 * time.Second)}
		n.mu.Unlock()
		return true
	}
	if v == nil || v.peer.Device != l.who.Device || v.token != token {
		n.mu.Unlock()
		if kind == acceptVoice || kind == offerVoice {
			return l.write(endVoice, payload[:idBytes]) == nil
		}
		return true
	}
	var reply byte
	switch kind {
	case acceptVoice:
		if v.phase == "outgoing" {
			v.link = l
			v.phase = "active"
			v.until = time.Now().Add(15 * time.Second)
			reply = readyVoice
		}
	case readyVoice:
		if v.link == l && v.phase == "connecting" {
			v.phase = "active"
			v.until = time.Now().Add(15 * time.Second)
		}
	case endVoice:
		if v.phase == "incoming" {
			_ = mailbox.FinishCall(n.mail.dir, l.who.Device, token)
		}
		n.voice = nil
	case pcmVoice:
		if v.link == l && v.phase == "active" {
			v.until = time.Now().Add(15 * time.Second)
			if len(v.audio) >= 8 {
				v.audio = v.audio[1:]
			}
			v.audio = append(v.audio, bytes.Clone(payload[idBytes:]))
		}
	}
	n.mu.Unlock()
	return reply == 0 || l.write(reply, payload[:idBytes]) == nil
}

// The platform must supply the active call token on every capture/playback tick.
func (n *Node) VoicePCM(input []byte) ([]byte, error) {
	if len(input) != 32+pcmSize {
		return nil, invalid
	}
	n.mu.Lock()
	v := n.voiceLocked()
	if v == nil || v.phase != "active" || v.link == nil || string(input[:32]) != v.token {
		n.mu.Unlock()
		return nil, invalid
	}
	l := v.link
	var received []byte
	if len(v.audio) > 0 {
		received = v.audio[0]
		v.audio = v.audio[1:]
	}
	n.mu.Unlock()
	raw, _ := hex.DecodeString(v.token)
	if err := l.write(pcmVoice, append(raw, input[32:]...)); err != nil {
		n.dropVoice(v)
		return nil, err
	}
	return received, nil
}

// A locally committed revocation ends any audio on the same connection.
func (n *Node) revokeVoiceLocked(id string) {
	if v := n.voice; v != nil && v.peer.Device == id {
		n.voice = nil
		if l := n.links[id]; l != nil {
			l.conn.NetConn().Close()
		}
	}
}
