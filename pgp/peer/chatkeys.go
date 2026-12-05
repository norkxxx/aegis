package peer

import (
	"aegis.local/pgp/mailbox"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

const sealedChat = "aegis-direct/4"
const unavailable = "Сообщение недоступно · ключ удалён"

type authorKey struct {
	Epoch uint64
	Key   []byte
}
type dialogKeys struct {
	Tx, Rx              authorKey
	LegacyOut, LegacyIn []byte
	Blocked             bool
	Control             string // Message ID of the latest local revocation awaiting durable acknowledgement.
	Invite              string // Durable hex invite frame awaiting a sealed link (auto-invite on first contact).
}

func randomBytes(size int) ([]byte, error) {
	b := make([]byte, size)
	_, err := rand.Read(b)
	return b, err
}
func seal(key, plain, aad []byte) ([]byte, error) {
	box, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(box.NonceSize())
	if err != nil {
		return nil, err
	}
	return box.Seal(nonce, nonce, plain, aad), nil
}
func unseal(key, wire, aad []byte) ([]byte, error) {
	box, err := chacha20poly1305.NewX(key)
	if err != nil || len(wire) < chacha20poly1305.NonceSizeX+16 {
		return nil, invalid
	}
	return box.Open(nil, wire[:24], wire[24:], aad)
}

var keysAAD = []byte("Aegis dialog key store v1")

func (j *journal) loadKeys() error {
	j.keys = map[string]dialogKeys{}
	wire, err := os.ReadFile(j.file.Name() + ".keys")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	plain, err := unseal(j.key, wire, keysAAD)
	if err != nil {
		return err
	}
	defer clear(plain)
	return json.Unmarshal(plain, &j.keys)
}

// Key removal, the anti-replay epoch, local block and the pending command
// become durable in the same replacement. An old ACK cannot clear a newer command.
func (j *journal) setKeys(id string, keys dialogKeys) error {
	old, had := j.keys[id]
	j.keys[id] = keys
	err := j.saveKeys()
	if err != nil {
		if had {
			j.keys[id] = old
		} else {
			delete(j.keys, id)
		}
	}
	if err == nil && had {
		for _, pair := range [][2][]byte{{old.Tx.Key, keys.Tx.Key}, {old.Rx.Key, keys.Rx.Key}, {old.LegacyOut, keys.LegacyOut}, {old.LegacyIn, keys.LegacyIn}} {
			if len(pair[0]) > 0 && !bytes.Equal(pair[0], pair[1]) {
				clear(pair[0])
			}
		}
	}
	return err
}
func (j *journal) saveKeys() error {
	plain, err := json.Marshal(j.keys)
	if err != nil {
		return err
	}
	defer clear(plain)
	wire, err := seal(j.key, plain, keysAAD)
	if err != nil {
		return err
	}
	return replaceFile(j.file.Name()+".keys", func(f *os.File) error { _, err := f.Write(wire); return err })
}
func replaceFile(path string, write func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".aegis-chat-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = write(f); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return commitChatFile(f.Name(), path)
}
func (j *journal) outgoing(who string) (authorKey, error) {
	k := j.keys[who]
	if k.Blocked {
		return authorKey{}, errors.New("Контакт заблокирован")
	}
	if len(k.Tx.Key) == 0 {
		if k.Tx.Epoch == 0 {
			k.Tx.Epoch = 1
		}
		var err error
		k.Tx.Key, err = randomBytes(32)
		if err != nil {
			return authorKey{}, err
		}
		if err = j.setKeys(who, k); err != nil {
			return authorKey{}, err
		}
	}
	return k.Tx, nil
}
func (j *journal) legacySeal(m historyLine) (historyLine, error) {
	k := j.keys[m.Contact.Device]
	key := k.LegacyIn
	if m.Mine {
		key = k.LegacyOut
	}
	if len(key) == 0 {
		var err error
		key, err = randomBytes(32)
		if err != nil {
			return m, err
		}
		if m.Mine {
			k.LegacyOut = key
		} else {
			k.LegacyIn = key
		}
		if err = j.setKeys(m.Contact.Device, k); err != nil {
			return m, err
		}
	}
	var err error
	m.Box, err = seal(key, []byte(m.Text), []byte(m.ID))
	m.Text = ""
	return m, err
}
func (j *journal) body(m historyLine) (string, bool, error) {
	if len(m.Box) == 0 {
		return m.Text, false, nil
	}
	k := j.keys[m.Contact.Device]
	key := k.LegacyIn
	if m.Mine {
		key = k.LegacyOut
	}
	if m.Epoch != 0 {
		slot := k.Rx
		if m.Mine {
			slot = k.Tx
		}
		if slot.Epoch == m.Epoch {
			key = slot.Key
		} else {
			key = nil
		}
	}
	if len(key) == 0 || k.Blocked {
		return unavailable, true, nil
	}
	p, err := unseal(key, m.Box, []byte(m.ID))
	if err != nil {
		return "", false, err
	}
	defer clear(p)
	return string(p), false, nil
}

// Migrate pre-key records before accepting revocations. The old file is
// replaced only after the new encrypted journal and its key store are durable.
func (j *journal) migrateLegacy() error {
	path := j.file.Name()
	header := make([]byte, len(journalMagic)+16)
	if _, err := j.file.ReadAt(header, 0); err != nil {
		return err
	}
	oldFile := j.file
	err := replaceFile(path, func(f *os.File) error {
		if _, err := f.Write(header); err != nil {
			return err
		}
		for index, pos := range j.offsets {
			m, _, err := j.read(pos, index)
			if err != nil {
				return err
			}
			if m.Text != "" {
				if m.Delivery == "queued" {
					k, err := j.outgoing(m.Contact.Device)
					if err != nil {
						return err
					}
					m.Box, err = seal(k.Key, []byte(m.Text), []byte(m.ID))
					if err != nil {
						return err
					}
					m.Text = ""
					m.Epoch = k.Epoch
				} else {
					m, err = j.legacySeal(m)
					if err != nil {
						return err
					}
				}
			}
			plain, err := json.Marshal(m)
			if err != nil {
				return err
			}
			wire, err := seal(j.key, plain, j.aad(index))
			clear(plain)
			if err != nil {
				return err
			}
			if _, err = f.Write(Frame(wire)); err != nil {
				return err
			}
		}
		// Windows cannot replace an open journal.
		return oldFile.Close()
	})
	return err
}
func (n *Node) RevokeChat(id string, block bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	if n.closed || j == nil || j.names[id] == "" {
		return invalid
	}
	k := j.keys[id]
	if k.Blocked {
		return errors.New("Контакт заблокирован")
	}
	nonce, err := randomBytes(idBytes)
	if err != nil {
		return err
	}
	if k.Tx.Epoch == 0 {
		k.Tx.Epoch = 1
	}
	k.Tx = authorKey{Epoch: k.Tx.Epoch + 1}
	k.LegacyOut = nil
	k.Control = hex.EncodeToString(nonce)
	if block {
		k.Blocked = true
		k.LegacyIn = nil
		k.Rx.Key = nil
	}
	if err = j.setKeys(id, k); err != nil {
		return err
	}
	n.revokeVoiceLocked(id)
	j.refresh = true
	if err = n.stageControl(id, k); err != nil {
		return err
	}
	n.notifyOutbox()
	return nil
}
func (n *Node) applyControl(who Identity, epoch uint64, block bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	if n.closed || j == nil || epoch < 2 {
		return invalid
	}
	k := j.keys[who.Device]
	changed := false
	if epoch > k.Rx.Epoch {
		k.Rx = authorKey{Epoch: epoch}
		k.LegacyIn = nil
		changed = true
	}
	if block && !k.Blocked {
		k.Blocked = true
		k.Tx.Key = nil
		k.Rx.Key = nil
		k.LegacyIn = nil
		k.LegacyOut = nil
		changed = true
	}
	if !changed {
		return nil
	}
	if err := j.setKeys(who.Device, k); err != nil {
		return err
	}
	n.revokeVoiceLocked(who.Device)
	if block {
		n.markMailBlock(who.Device)
	}
	j.refresh = true
	return nil
}
func (n *Node) receiveSealed(who Identity, id []byte, epoch uint64, key, box []byte) error {
	if len(id) != idBytes || len(key) != 32 || epoch == 0 || len(box) < 41 || len(box) > 8192+40 {
		return invalid
	}
	tag := hex.EncodeToString(id)
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	if n.closed || j == nil {
		return invalid
	}
	k := j.keys[who.Device]
	if k.Blocked {
		return errBlocked
	}
	if epoch < k.Rx.Epoch {
		return invalid
	}
	if j.received[who.Device+"/"+tag] {
		return nil
	}
	p, err := unseal(key, box, []byte(tag))
	if err != nil {
		return err
	}
	ok := validText(p)
	clear(p)
	if !ok {
		return invalid
	}
	if epoch != k.Rx.Epoch || len(k.Rx.Key) == 0 {
		if k.Rx.Epoch != 0 && epoch > k.Rx.Epoch {
			k.LegacyIn = nil
			j.refresh = true
		}
		k.Rx = authorKey{epoch, bytes.Clone(key)}
		if err = j.setKeys(who.Device, k); err != nil {
			return err
		}
	} else if subtle.ConstantTimeCompare(k.Rx.Key, key) != 1 {
		return invalid
	}
	return j.append(historyLine{Contact: who, At: time.Now().UnixMilli(), ID: tag, Delivery: "received", Box: box, Epoch: epoch})
}

var errBlocked = errors.New("Контакт заблокирован")

func (n *Node) DialogStatus(id string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.history == nil {
		return ""
	}
	k := n.history.keys[id]
	if k.Blocked && k.Control != "" {
		return "block-pending"
	}
	if k.Blocked {
		return "blocked"
	}
	if k.Control != "" {
		return "revoke-pending"
	}
	n.prepareMailboxLocked(id)
	if link := n.links[id]; link != nil {
		if link.conn.ConnectionState().NegotiatedProtocol != sealedChat {
			return "upgrade"
		}
		return "tls13"
	}
	if n.mail != nil && n.history.names[id] != "" && n.endpoints[id] == "" && n.routes[id] == "" {
		if _, err := mailbox.Peer(n.mail.dir, id); errors.Is(err, os.ErrNotExist) {
			return "needs-invite"
		}
	}
	return ""
}
func (l *link) sendSealed(id []byte, k authorKey, box []byte) error {
	wire := binary.BigEndian.AppendUint64(bytes.Clone(id), k.Epoch)
	wire = append(wire, k.Key...)
	wire = append(wire, box...)
	defer clear(wire)
	return l.exchange(6, wire, id)
}
func (l *link) sendControl(id []byte, epoch uint64, blocked bool) error {
	wire := binary.BigEndian.AppendUint64(bytes.Clone(id), epoch)
	if blocked {
		wire = append(wire, 1)
	} else {
		wire = append(wire, 0)
	}
	return l.exchange(7, wire, id)
}

// QueueInvite durably stores a signed invitation for a peer so the outbox
// worker can deliver it over the first sealed TLS link (auto-invite when the
// user finds somebody by name). The payload is exactly what unpack() consumes:
// the InvitePrefix string. Re-queueing replaces the previous pending invite.
func (n *Node) QueueInvite(id, raw string) error {
	if len(id) != 12 || !strings.HasPrefix(raw, InvitePrefix) || len(raw) > 6000 {
		return invalid
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	if n.closed || j == nil {
		return invalid
	}
	k := j.keys[id]
	if k.Blocked || k.Invite == raw {
		return nil
	}
	k.Invite = raw
	if e := j.setKeys(id, k); e != nil {
		return e
	}
	n.notifyOutbox()
	return nil
}

// applyInviteFrame handles an inbound kind-13 frame: the base64 invitation
// body (signature + JSON, as produced by newInvitePayload). Trust is derived
// only from the pinned certificate of the sealed connection — the sender must
// be the very device we are talking to — and from unpack()'s full validation
// (Ed25519 signature, expiry window, public endpoints). Applying the invite
// just records the route; no user data crosses the frame.
func (n *Node) applyInviteFrame(who Identity, body []byte) error {
	raw := string(append([]byte(InvitePrefix), body...))
	v, e := n.unpack(raw)
	if e != nil || v.Device != who.Device {
		return invalid
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return invalid
	}
	for _, s := range v.Endpoints {
		host, _, e := net.SplitHostPort(s)
		if e != nil {
			continue
		}
		n.remember(who.Device, host)
	}
	if n.endpoints[who.Device] == "" && len(v.Endpoints) > 0 {
		n.endpoints[who.Device] = v.Endpoints[0]
	}
	return nil
}

// Frame kinds are wire constants shared by both directions of the sealed
// chat protocol. Voice frames historically occupy 8..12 (see voice.go), so
// invitations use 13. Numbers must never be reused or renumbered: peers on
// older builds silently ignore unknown kinds, which keeps the durable invite
// queued for retry instead of corrupting an existing stream.
const (
	sealMessage byte = 6
	sealControl byte = 7
	inviteFrame byte = 13
)

// sendInvite delivers a signed invitation over the sealed channel (kind 13).
// The payload is the exact bytes that Invite() base64-encodes: 64-byte
// Ed25519 signature followed by the JSON invitation. A fresh random token
// rides in the frame so the receiver ACKs it on kind 5 and exchange()
// confirms delivery; the receiver applies its own replay checks. Peers on
// older builds never answer with the matching ACK, so the durable invite
// stays queued and is retried on the next sealed link.
func (n *Node) newInvitePayload(id string) ([]byte, error) {
	raw, e := n.Invite("")
	if e != nil {
		return nil, e
	}
	b, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, InvitePrefix))
	if e != nil || len(b) <= 64 {
		return nil, invalid
	}
	return b, nil
}
func (l *link) sendInvite(payload []byte) error {
	var token [idBytes]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	return l.exchange(inviteFrame, payload, token[:])
}

func validText(p []byte) bool {
	return len(p) > 0 && len(p) <= 8192 && utf8.Valid(p) && bytes.IndexByte(p, 0) < 0
}

func (n *Node) legacyForbidden(id string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return true
	}
	if n.history == nil {
		return false
	}
	k := n.history.keys[id]
	return k.Blocked || k.Rx.Epoch >= 2 || k.Tx.Epoch >= 2
}
