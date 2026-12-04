package peer

import (
	"aegis.local/pgp/mailbox"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const reliable = "aegis-direct/3"
const idBytes = 16

// pending points to the encrypted record on disk, so plaintext does not have
// to stay in memory while the recipient is offline.
func (j *journal) indexDelivery(m historyLine, index int) {
	switch m.Delivery {
	case "queued":
		if m.At > j.lastOutgoing {
			j.lastOutgoing = m.At
		}
		j.epochs[m.ID] = m.Epoch
		j.pending[m.ID] = index
		j.destinations[m.ID] = m.Contact.Device
	case "confirmed":
		delete(j.epochs, m.ID)
		delete(j.pending, m.ID)
		delete(j.destinations, m.ID)
	case "received":
		j.received[m.Contact.Device+"/"+m.ID] = true
	}
}
func (n *Node) notifyOutbox() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}
func (n *Node) Enqueue(id, body string) error {
	if id == n.Device() || len(id) != 12 || len(body) == 0 || len(body) > 8192 || !utf8.ValidString(body) || strings.ContainsRune(body, 0) {
		return invalid
	}
	var token [idBytes]byte
	if _, e := rand.Read(token[:]); e != nil {
		return e
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	if n.closed || j == nil {
		return invalid
	}
	name := j.names[id]
	if name == "" {
		return errors.New("Сначала откройте контакт в поиске")
	}
	key, err := j.outgoing(id)
	if err != nil {
		return err
	}
	tag := hex.EncodeToString(token[:])
	cipher, err := seal(key.Key, []byte(body), []byte(tag))
	if err != nil {
		return err
	}
	at := time.Now().UnixMilli()
	if at <= j.lastOutgoing {
		at = j.lastOutgoing + 1
	}
	m := historyLine{Contact: Identity{name, id}, Mine: true, At: at, Box: cipher, Epoch: key.Epoch, ID: tag, Delivery: "queued"}
	e := j.append(m)
	if e == nil && n.mail != nil {
		_ = n.stageMessage(m)
	}
	if e == nil {
		n.notifyOutbox()
	}
	return e
}
func (n *Node) acceptReliable(who Identity, token []byte, body string) error {
	if len(token) != idBytes || len(body) == 0 || len(body) > 8192 || !utf8.ValidString(body) || strings.ContainsRune(body, 0) {
		return invalid
	}
	id := hex.EncodeToString(token)
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	if n.closed || j == nil {
		return invalid
	}
	k := j.keys[who.Device]
	if k.Blocked || k.Rx.Epoch >= 2 {
		return errBlocked
	}
	if j.received[who.Device+"/"+id] {
		return nil
	}
	return j.append(historyLine{Contact: who, At: time.Now().UnixMilli(), Text: body, ID: id, Delivery: "received"})
}

type queuedItem struct {
	index    int
	id, peer string
}

const (
	inviteItem = -2 // synthetic index: durable auto-invite awaiting a sealed link
	controlItem = -1 // synthetic index: durable block/unblock command
)

func (n *Node) nextItems() []queuedItem {
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	first := map[string]queuedItem{}
	for id, index := range j.pending {
		who := j.destinations[id]
		k := j.keys[who]
		if k.Blocked || k.Tx.Epoch != j.epochs[id] {
			continue
		}
		old, ok := first[who]
		if !ok || index < old.index {
			first[who] = queuedItem{index, id, who}
		}
	}
	for who, k := range j.keys {
		if k.Control != "" {
			first[who] = queuedItem{controlItem, k.Control, who}
			continue
		}
		if k.Invite != "" {
			first[who] = queuedItem{inviteItem, k.Invite, who}
		}
	}
	out := make([]queuedItem, 0, len(first))
	for _, m := range first {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].index < out[j].index })
	return out
}
func (n *Node) attempt(item queuedItem) error {
	if n.tryStaged(item) {
		return errors.New("awaiting sealed receipt")
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return invalid
	}
	j := n.history
	var e error
	host := n.routes[item.peer]
	n.mu.Unlock()
	l := n.live(item.peer)
	if l == nil {
		if host != "" {
			_, _, _ = n.connectHost(host, item.peer)
		}
		if l = n.live(item.peer); l == nil {
			_, addr, err := n.Locate(item.peer)
			if err != nil {
				return err
			}
			if l = n.live(item.peer); l == nil {
				if _, e = n.connect(addr, item.peer); e != nil {
					return e
				}
				l = n.live(item.peer)
			}
		}
	}
	if l == nil || l.conn.ConnectionState().NegotiatedProtocol != sealedChat {
		return errors.New("recipient needs Aegis 0.3.4")
	}
	if item.index == inviteItem {
		return n.attemptInvite(item.peer, l)
	}
	token, e := hex.DecodeString(item.id)
	if e != nil {
		return e
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return invalid
	}
	k := j.keys[item.peer]
	if item.index < 0 {
		n.mu.Unlock()
		if k.Control != item.id {
			return nil
		}
		if e = l.sendControl(token, k.Tx.Epoch, k.Blocked); e != nil {
			return e
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.closed {
			return invalid
		}
		k = j.keys[item.peer]
		if k.Control != item.id {
			return nil
		}
		k.Control = ""
		return j.setKeys(item.peer, k)
	}
	m, _, e := j.read(j.offsets[item.index], item.index)
	k.Tx.Key = bytes.Clone(k.Tx.Key)
	defer clear(k.Tx.Key)
	n.mu.Unlock()
	if e != nil {
		return e
	}
	if k.Blocked || k.Tx.Epoch != m.Epoch {
		return nil
	}
	if e = l.sendSealed(token, k.Tx, m.Box); e != nil {
		return e
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return invalid
	}
	if n.mail != nil {
		// Persist the proof of delivery before retiring the worker copy. The importer
		// also handles this receipt if the profile closes before the next journal write.
		if err := mailbox.ConfirmMessage(n.mail.dir, item.peer, item.id); err != nil {
			return err
		}
	}
	if _, pending := j.pending[item.id]; !pending {
		return nil
	}
	return j.append(historyLine{Contact: m.Contact, ID: item.id, Delivery: "confirmed", Mine: true, At: time.Now().UnixMilli()})
}

// attemptInvite sends the durably queued signed invitation over an established
// sealed link. The payload is freshly generated so a long queue never ships a
// stale route; exchange() confirms delivery through the frame's random token
// ACK on kind 5 before the queue entry is retired. Peers that predate frame
// kind 13 close the link or stay silent, so the invite simply remains queued
// for the next connection.
func (n *Node) attemptInvite(id string, l *link) error {
	payload, e := n.newInvitePayload(id)
	if e != nil {
		return e
	}
	if e = l.sendInvite(payload); e != nil {
		return e
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return invalid
	}
	k := n.history.keys[id]
	if k.Invite == "" {
		return nil
	}
	k.Invite = ""
	return n.history.setKeys(id, k)
}
func (n *Node) dispatch() {
	defer n.wg.Done()
	type result struct {
		id  string
		err error
	}
	done := make(chan result, 3)
	busy := map[string]bool{}
	backoff := map[string]time.Duration{}
	later := map[string]time.Time{}
	attemptedLink := map[string]*link{}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		var next time.Time
		for _, item := range n.nextItems() {
			if len(busy) >= 3 {
				break
			}
			if busy[item.peer] {
				continue
			}
			current := n.live(item.peer)
			if t := later[item.peer]; time.Now().Before(t) && (current == nil || current == attemptedLink[item.peer]) {
				if next.IsZero() || t.Before(next) {
					next = t
				}
				continue
			}
			busy[item.peer] = true
			attemptedLink[item.peer] = current
			n.wg.Add(1)
			go func(m queuedItem) { defer n.wg.Done(); err := n.attempt(m); done <- result{m.peer, err} }(item)
		}
		var alarm <-chan time.Time
		if !next.IsZero() {
			timer.Reset(time.Until(next))
			alarm = timer.C
		}
		select {
		case <-n.shutdown:
			return
		case <-n.wake:
		case <-alarm:
		case r := <-done:
			delete(busy, r.id)
			if r.err == nil {
				delete(backoff, r.id)
				delete(later, r.id)
				delete(attemptedLink, r.id)
			} else {
				d := backoff[r.id] * 2
				if d < 5*time.Second {
					d = 5 * time.Second
				}
				if d > 60*time.Second {
					d = 60 * time.Second
				}
				backoff[r.id] = d
				later[r.id] = time.Now().Add(d)
			}
		}
	}
}
