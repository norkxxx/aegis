package peer

import (
	"aegis.local/pgp/mailbox"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var inboxOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 37, 2}

type inboxProfile struct {
	probes          map[string]time.Time
	probing         int
	dir, publicPort string
	priv, pub       [32]byte
	transport       []byte
}

func activationKeys(cert []byte) ([]byte, []byte, error) {
	r := bytes.NewReader(cert)
	var f [6][]byte
	var e error
	for i := range f {
		f[i], e = Field(r, 128)
		if e != nil {
			return nil, nil, e
		}
	}
	if len(f[4]) != 32 || len(f[5]) != 32 {
		return nil, nil, invalid
	}
	return f[4], f[5], nil
}
func NewMailboxProfile(seed, cert, root []byte, addr string, check Authorize, path, dir string, priv []byte, publicPort string) (*Node, error) {
	who, e := Certified(seed, cert, root)
	if e != nil || len(priv) != 32 {
		return nil, invalid
	}
	_, pub, e := activationKeys(cert)
	if e != nil {
		return nil, e
	}
	derived, e := curve25519.X25519(priv, curve25519.Basepoint)
	if e != nil || !bytes.Equal(derived, pub) {
		return nil, invalid
	}
	local, e := mailbox.Provision(dir, who.Device, who.Alias)
	if e != nil {
		return nil, e
	}
	m := &inboxProfile{dir: dir, publicPort: publicPort, transport: mailbox.Public(local)}
	clear(local.Seed)
	copy(m.priv[:], priv)
	copy(m.pub[:], pub)
	n, e := newProfile(seed, cert, root, addr, check, path, m)
	if e != nil {
		clear(m.priv[:])
	}
	return n, e
}
func (n *Node) learnMailbox(c *tls.Conn, who Identity, addr string) error {
	if n.mail == nil {
		return nil
	}
	var cert, bg []byte
	for _, ex := range c.ConnectionState().PeerCertificates[0].Extensions {
		if ex.Id.Equal(oid) {
			cert = ex.Value
		}
		if ex.Id.Equal(inboxOID) {
			bg = ex.Value
		}
	}
	if len(bg) != 32 {
		return nil
	}
	signing, pub, e := activationKeys(cert)
	if e != nil {
		return e
	}
	old, _ := mailbox.Peer(n.mail.dir, who.Device)
	if addr == "" {
		addr = old.Address
	}
	target := mailbox.Contact{ID: who.Device, Name: who.Alias, Address: addr, Signing: signing, Exchange: pub, Transport: bg, Activation: cert, Await: n.history.keys[who.Device].Control, Blocked: n.history.keys[who.Device].Blocked}
	return mailbox.SavePeer(n.mail.dir, target)
}
func (m *inboxProfile) extension() pkix.Extension {
	return pkix.Extension{Id: inboxOID, Value: m.transport}
}

type innerPacket struct {
	Voice    bool `json:",omitempty"`
	Epoch    uint64
	Key, Box []byte
	Block    bool
}

// Treat the worker's directory as untrusted when choosing payload keys.
func (n *Node) certifiedMailPeer(c mailbox.Contact) (mailbox.Contact, error) {
	sign, exchange, err := activationKeys(c.Activation)
	if err != nil {
		return c, err
	}
	who, err := verify(c.Activation, n.root, sign)
	if err != nil || who.Device != c.ID || !bytes.Equal(sign, c.Signing) || !bytes.Equal(exchange, c.Exchange) {
		return c, invalid
	}
	c.Name = who.Alias
	return c, nil
}
func (n *Node) publishMail(c mailbox.Contact, id, kind string, at int64, p innerPacket) error {
	c, err := n.certifiedMailPeer(c)
	if err != nil {
		return err
	}
	plain, e := json.Marshal(p)
	if e != nil {
		return e
	}
	defer clear(plain)
	var dest [32]byte
	copy(dest[:], c.Exchange)
	cipher, e := box.SealAnonymous(nil, plain, &dest, rand.Reader)
	if e != nil {
		return e
	}
	event := mailbox.Envelope{From: n.Device(), To: c.ID, ID: id, Time: at, Kind: kind, Body: cipher}
	event.Signature = ed25519.Sign(n.conf.Certificates[0].PrivateKey.(ed25519.PrivateKey), event.SignedBytes())
	return mailbox.Submit(n.mail.dir, event)
}

// Caller holds n.mu. The durable journal is authoritative if publishing fails.
func (n *Node) stageMessage(m historyLine) error {
	c, e := mailbox.Peer(n.mail.dir, m.Contact.Device)
	if e != nil {
		return e
	}
	k := n.history.keys[c.ID]
	if k.Blocked || k.Tx.Epoch != m.Epoch {
		return invalid
	}
	return n.publishMail(c, m.ID, "message", m.At, innerPacket{Epoch: m.Epoch, Key: k.Tx.Key, Box: m.Box})
}
func (n *Node) stageControl(id string, k dialogKeys) error {
	if n.mail == nil {
		return nil
	}
	c, e := mailbox.Peer(n.mail.dir, id)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	c.Await = k.Control
	c.Blocked = k.Blocked
	if e = mailbox.SavePeer(n.mail.dir, c); e != nil {
		return e
	}
	if e = mailbox.Cancel(n.mail.dir, id); e != nil {
		return e
	}
	return n.publishMail(c, k.Control, "control", time.Now().UnixMilli(), innerPacket{Epoch: k.Tx.Epoch, Block: k.Blocked})
}
func (n *Node) Ring(id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.mail == nil || n.history.keys[id].Blocked {
		return invalid
	}
	c, e := mailbox.Peer(n.mail.dir, id)
	if e != nil {
		return errors.New("Сначала установите прямую связь с обновлённым контактом")
	}
	raw, e := randomBytes(16)
	if e != nil {
		return e
	}
	return n.publishMail(c, hex.EncodeToString(raw), "call", time.Now().UnixMilli(), innerPacket{})
}
func (n *Node) importMail(path string) error {
	var event mailbox.Envelope
	if e := mailbox.Read(path, &event); e != nil {
		return e
	}
	c, e := mailbox.Peer(n.mail.dir, event.From)
	if e != nil {
		return e
	}
	c, e = n.certifiedMailPeer(c)
	if e != nil {
		return e
	}
	if !event.Valid(c, n.Device()) || filepath.Base(path) != mailbox.Name(event) {
		return invalid
	}
	if n.authorize != nil && !n.authorize(c.ID, c.Signing) {
		return errors.New("contact authorization unavailable")
	}
	if c.Blocked && event.Kind != "control" && event.Kind != "applied" {
		return mailbox.Consume(n.mail.dir, path)
	}
	p, ok := box.OpenAnonymous(nil, event.Body, &n.mail.pub, &n.mail.priv)
	if !ok {
		return invalid
	}
	defer clear(p)
	var inner innerPacket
	if json.Unmarshal(p, &inner) != nil {
		return invalid
	}
	defer clear(inner.Key)
	who := Identity{c.Name, c.ID}
	switch event.Kind {
	case "control":
		e = n.applyControl(who, inner.Epoch, inner.Block)
		if e == nil {
			e = n.publishMail(c, event.ID, "applied", time.Now().UnixMilli(), innerPacket{Epoch: inner.Epoch})
		}
	case "applied":
		n.mu.Lock()
		k := n.history.keys[c.ID]
		if k.Control == event.ID && k.Tx.Epoch == inner.Epoch {
			k.Control = ""
			e = n.history.setKeys(c.ID, k)
			if e == nil {
				c.Await = ""
				e = mailbox.SavePeer(n.mail.dir, c)
			}
		}
		n.mu.Unlock()
	case "message":
		tag, _ := hex.DecodeString(event.ID)
		e = n.receiveSealed(who, tag, inner.Epoch, inner.Key, inner.Box)
		n.mu.Lock()
		k := n.history.keys[c.ID]
		n.mu.Unlock()
		if k.Blocked || inner.Epoch < k.Rx.Epoch {
			e = nil
		}
	case "call":
		if inner.Voice {
			return n.importVoice(who, event.ID, path, time.UnixMilli(event.Time).Add(90*time.Second))
		}
	}
	if e != nil {
		return e
	}
	return mailbox.Consume(n.mail.dir, path)
}
func (n *Node) drainMail() {
	paths := mailbox.Packets(n.mail.dir, "in")
	// Apply revocations before exposing any newly imported message.
	type queued struct {
		path    string
		control bool
		at      int64
	}
	entries := make([]queued, 0, len(paths))
	for _, path := range paths {
		var e mailbox.Envelope
		if mailbox.Read(path, &e) == nil {
			entries = append(entries, queued{path, e.Kind == "control", e.Time})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.control != b.control {
			return a.control
		}
		return a.at < b.at
	})
	for _, entry := range entries {
		select {
		case <-n.shutdown:
			return
		default:
		}
		_ = n.importMail(entry.path)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return
	}
	j := n.history
	for _, p := range mailbox.Packets(n.mail.dir, "ack") {
		peer, id, ok := strings.Cut(filepath.Base(p), "-")
		if !ok {
			continue
		}
		if index, yes := j.pending[id]; yes && j.destinations[id] == peer {
			m, _, e := j.read(j.offsets[index], index)
			if e != nil {
				continue
			}
			if e = j.append(historyLine{Contact: m.Contact, ID: id, Mine: true, Delivery: "confirmed", At: time.Now().UnixMilli()}); e != nil {
				continue
			}
		}
		os.Remove(p)
	}
}
func (n *Node) startMail() {
	n.drainMail()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-n.shutdown:
				return
			case <-t.C:
				n.voiceTick()
				n.drainMail()
			}
		}
	}()
}
func (n *Node) tryStaged(item queuedItem) bool {
	if n.mail == nil || item.index < 0 {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return true
	}
	if _, e := mailbox.Peer(n.mail.dir, item.peer); e != nil {
		return false
	}
	if _, ok := n.history.pending[item.id]; !ok {
		return true
	}
	name := mailbox.ReceiptName(item.peer, item.id)
	if _, err := os.Stat(filepath.Join(n.mail.dir, "ack", name)); err == nil {
		return true // The importer will commit this receipt to the journal.
	}
	if _, err := os.Stat(filepath.Join(n.mail.dir, "out", name)); errors.Is(err, os.ErrNotExist) {
		m, _, err := n.history.read(n.history.offsets[item.index], item.index)
		if err == nil {
			_ = n.stageMessage(m)
		}
	}
	// A mobile peer can originate this TLS session without a dialable return address.
	// Keep the worker's ciphertext until either path receives a durable acknowledgment.
	l := n.links[item.peer]
	return l == nil || l.conn.ConnectionState().NegotiatedProtocol != sealedChat
}
func (n *Node) markMailBlock(id string) {
	if n.mail != nil {
		c, e := mailbox.Peer(n.mail.dir, id)
		if e == nil {
			c.Blocked = true
			mailbox.SavePeer(n.mail.dir, c)
			mailbox.Cancel(n.mail.dir, id)
		}
	}
}
func publicPort(n *Node) string {
	if n.mail != nil {
		return n.mail.publicPort
	}
	_, port, _ := net.SplitHostPort(n.Addr())
	return port
}

// Prime a restored conversation once both upgraded peers open Aegis. This also
// covers older LAN histories that never persisted a dialable address.
func (n *Node) prepareMailboxLocked(id string) {
	m := n.mail
	if m == nil || m.probing >= 2 || n.history.names[id] == "" || n.links[id] != nil {
		return
	}
	if _, err := mailbox.Peer(m.dir, id); err == nil {
		return
	}
	if m.probes == nil {
		m.probes = map[string]time.Time{}
	}
	if time.Since(m.probes[id]) < time.Minute {
		return
	}
	m.probes[id] = time.Now()
	m.probing++
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer func() { n.mu.Lock(); m.probing--; n.mu.Unlock() }()
		if _, addr, e := n.Locate(id); e == nil && n.live(id) == nil {
			_, _ = n.connect(addr, id)
		}
	}()
}
