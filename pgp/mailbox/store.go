// Package mailbox moves signed opaque envelopes. None of its APIs accept a
// profile private key, conversation key, PIN, or plaintext message.
package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"

	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

var validID = regexp.MustCompile("^[A-Za-z0-9]{12}$")
var token = regexp.MustCompile("^[a-f0-9]{32}$")
var ErrPacket = errors.New("invalid mailbox packet")

type Contact struct {
	Await                                    string
	ID, Name, Address                        string
	Signing, Exchange, Transport, Activation []byte
	Blocked                                  bool
}
type Local struct {
	ID, Name string
	Seed     []byte
}
type Envelope struct {
	From, To, ID, Kind string
	Time               int64
	Body, Signature    []byte
}

func (e Envelope) signed() []byte {
	e.Signature = nil
	b, _ := json.Marshal(e)
	return append([]byte("Aegis inbox envelope 1\x00"), b...)
}
func (e Envelope) SignedBytes() []byte { return e.signed() }
func (e Envelope) Valid(c Contact, to string) bool {
	return validID.MatchString(c.ID) && e.From == c.ID && e.To == to && token.MatchString(e.ID) && (e.Kind == "message" || e.Kind == "call" || e.Kind == "control" || e.Kind == "applied") && len(e.Body) >= 48 && len(e.Body) <= 12288 && len(c.Signing) == 32 && ed25519.Verify(c.Signing, e.signed(), e.Signature)
}
func Notice(kind, name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, name))
	if name == "" || len([]rune(name)) > 64 {
		return ""
	}
	switch kind {
	case "call":
		return "Звонок от " + name
	case "message":
		return "Сообщение от " + name
	}
	return ""
}
func Read(path string, v any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func Save(path string, v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	dir := filepath.Dir(path)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".stage-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return commit(f.Name(), path)
}
func LoadLocal(dir string) (Local, error) {
	var l Local
	e := Read(filepath.Join(dir, "local"), &l)
	if e == nil && (!validID.MatchString(l.ID) || len(l.Seed) != 32) {
		e = ErrPacket
	}
	return l, e
}
func Provision(dir, id, name string) (Local, error) {
	l, e := LoadLocal(dir)
	if e == nil {
		if l.ID != id {
			return l, ErrPacket
		}
		return l, nil
	}
	if !errors.Is(e, os.ErrNotExist) || !validID.MatchString(id) {
		return l, ErrPacket
	}
	seed := make([]byte, 32)
	if _, e = rand.Read(seed); e != nil {
		return l, e
	}
	l = Local{id, name, seed}
	return l, Save(filepath.Join(dir, "local"), l)
}
func Peer(dir, id string) (Contact, error) {
	var c Contact
	if !validID.MatchString(id) {
		return c, ErrPacket
	}
	e := Read(filepath.Join(dir, "peers", id), &c)
	if e == nil && (c.ID != id || len(c.Transport) != 32 || len(c.Exchange) != 32 || len(c.Signing) != 32) {
		e = ErrPacket
	}
	return c, e
}
func SavePeer(dir string, c Contact) error {
	if !validID.MatchString(c.ID) {
		return ErrPacket
	}
	return Save(filepath.Join(dir, "peers", c.ID), c)
}
func Name(e Envelope) string { return e.From + "-" + e.ID }
func packetFiles(dir string) []string {
	fs, _ := os.ReadDir(dir)
	var paths []string
	for _, f := range fs {
		if f.Type().IsRegular() && !strings.HasPrefix(f.Name(), ".") {
			paths = append(paths, filepath.Join(dir, f.Name()))
		}
	}
	return paths
}
func Packets(dir, sub string) []string { return packetFiles(filepath.Join(dir, sub)) }
func Submit(dir string, e Envelope) error {
	if !token.MatchString(e.ID) || !validID.MatchString(e.To) {
		return ErrPacket
	}
	return Save(filepath.Join(dir, "out", e.To+"-"+e.ID), e)
}
func Cancel(dir, id string) error {
	for _, p := range Packets(dir, "out") {
		if strings.HasPrefix(filepath.Base(p), id+"-") {
			if e := os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
	}
	return nil
}

// Queue scheduling needs only filenames. Read ciphertext only when a peer
// actually exchanges a batch, regardless of how many contacts are known.
func queuedRecipients(dir string) map[string]bool {
	recipients := make(map[string]bool)
	for _, path := range Packets(dir, "out") {
		if id, _, ok := strings.Cut(filepath.Base(path), "-"); ok {
			recipients[id] = true
		}
	}
	return recipients
}

func deliveryPriority(kind string) int {
	switch kind {
	case "control", "applied":
		return 0
	case "call":
		return 1
	default:
		return 2
	}
}

func precedes(a, b Envelope) bool {
	left, right := deliveryPriority(a.Kind), deliveryPriority(b.Kind)
	if left != right {
		return left < right
	}
	if a.Time != b.Time {
		return a.Time < b.Time
	}
	return a.ID < b.ID
}

func Out(dir, id string) []Envelope {
	var result []Envelope
	for _, p := range Packets(dir, "out") {
		if !strings.HasPrefix(filepath.Base(p), id+"-") {
			continue
		}
		var e Envelope
		if Read(p, &e) != nil {
			continue
		}
		if expiredCall(e) {
			os.Remove(p)
			continue
		}
		// A locked receiver only needs one batch of ciphertext in memory.
		pos := sort.Search(len(result), func(i int) bool { return precedes(e, result[i]) })
		if pos == batchSize {
			continue
		}
		if len(result) < batchSize {
			result = append(result, Envelope{})
		}
		copy(result[pos+1:], result[pos:])
		result[pos] = e
	}
	return result
}

var fileLock sync.Mutex

// A stage owns both the sealed payload and its notification until the final
// rename publishes the payload to the PIN-protected importer.
func finishReceive(dir, own, stage string, e Envelope, c Contact) error {
	name := filepath.Base(stage)
	if name != Name(e) || !e.Valid(c, own) {
		return ErrPacket
	}
	in := filepath.Join(dir, "in", name)
	seen := filepath.Join(dir, "seen", name)
	notice := filepath.Join(dir, "notices", name)
	// The importer records seen before unlinking in. Check them in this order.
	for _, path := range []string{in, seen} {
		if _, err := os.Stat(path); err == nil {
			return os.Remove(stage)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if c.Blocked && e.Kind != "control" && e.Kind != "applied" || expiredCall(e) {
		if err := os.Remove(notice); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.Remove(stage)
	}
	if err := os.MkdirAll(filepath.Dir(in), 0700); err != nil {
		return err
	}
	if Notice(e.Kind, c.Name) != "" {
		if err := Save(notice, alert{c.ID, e.Kind, e.Time}); err != nil {
			return err
		}
	}
	return commit(stage, in)
}

func expiredCall(e Envelope) bool {
	age := time.Since(time.UnixMilli(e.Time))
	return e.Kind == "call" && (age > 90*time.Second || age < -30*time.Second)
}

func recoverReceives(dir, own string) {
	fileLock.Lock()
	defer fileLock.Unlock()
	for _, path := range Packets(dir, "receiving") {
		var e Envelope
		if Read(path, &e) == nil {
			if c, err := Peer(dir, e.From); err == nil {
				_ = finishReceive(dir, own, path, e, c)
			}
		}
	}
}

func receive(dir, own string, c Contact, batch []Envelope, notify func(string)) []string {
	fileLock.Lock()
	defer fileLock.Unlock()
	if len(batch) == 0 || len(batch) > batchSize {
		return nil
	}
	fresh, err := Peer(dir, c.ID)
	if err != nil || !bytes.Equal(c.Transport, fresh.Transport) {
		return nil
	}
	count := len(Packets(dir, "in")) + len(Packets(dir, "receiving"))
	var ids []string
	for _, e := range batch {
		if !e.Valid(fresh, own) || fresh.Blocked && e.Kind != "control" && e.Kind != "applied" {
			continue
		}
		name := Name(e)
		if _, err := os.Stat(filepath.Join(dir, "in", name)); err == nil {
			ids = append(ids, e.ID)
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "seen", name)); err == nil || expiredCall(e) {
			ids = append(ids, e.ID)
			continue
		}
		stage := filepath.Join(dir, "receiving", name)
		if _, err := os.Stat(stage); errors.Is(err, os.ErrNotExist) {
			if count >= 2048 || Save(stage, e) != nil {
				continue
			}
			count++
		} else if err != nil || Read(stage, &e) != nil {
			continue
		}
		if finishReceive(dir, own, stage, e, fresh) != nil {
			continue
		}
		ids = append(ids, e.ID)
		if text := Notice(e.Kind, fresh.Name); text != "" && notify != nil && !expiredCall(e) {
			notify(text)
		}
	}
	return ids
}

// A live session and a background exchange can acknowledge the same ciphertext.
func ConfirmMessage(dir, peer, id string) error {
	if !validID.MatchString(peer) || !token.MatchString(id) {
		return ErrPacket
	}
	return commitReceipt(dir, peer, id, "message")
}
func commitReceipt(dir, peer, id, kind string) error {
	name := ReceiptName(peer, id)
	if err := Save(filepath.Join(dir, "ack", name), kind); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(dir, "out", name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
func acknowledge(dir string, batch []Envelope, ids []string) int {
	committed := 0
	for _, e := range batch {
		for _, id := range ids {
			if e.ID != id {
				continue
			}
			if commitReceipt(dir, e.To, id, e.Kind) == nil {
				committed++
			}
			break
		}
	}
	return committed
}

// A worker retry after a foreground ACK was lost must not post another notification.
func MarkLiveMessage(dir, peer, id string) error {
	if !validID.MatchString(peer) || !token.MatchString(id) {
		return ErrPacket
	}
	return Save(filepath.Join(dir, "seen", ReceiptName(peer, id)), time.Now().Unix())
}
func Consume(dir, path string) error {
	if err := Save(filepath.Join(dir, "seen", filepath.Base(path)), time.Now().Unix()); err != nil {
		return err
	}
	return os.Remove(path)
}

// The same call can reach the open chat first and the sealed inbox later.
func FinishCall(dir, peer, id string) error {
	if !validID.MatchString(peer) || !token.MatchString(id) {
		return ErrPacket
	}
	name := peer + "-" + id
	if err := Save(filepath.Join(dir, "seen", name), time.Now().Unix()); err != nil {
		return err
	}
	for _, sub := range []string{"in", "notices"} {
		if err := os.Remove(filepath.Join(dir, sub, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
func Public(l Local) []byte { return ed25519.NewKeyFromSeed(l.Seed).Public().(ed25519.PublicKey) }
func directoryContacts(dir string) []Contact {
	var r []Contact
	for _, p := range Packets(dir, "peers") {
		c, e := Peer(dir, filepath.Base(p))
		if e == nil {
			r = append(r, c)
		}
	}
	return r
}
func ReceiptName(peer, id string) string { return fmt.Sprintf("%s-%s", peer, id) }

type alert struct {
	Peer, Kind string
	At         int64
}

// The OS notification consumer can run in another login session after boot.
func NextNotice(dir string) (string, string) {
	for _, p := range Packets(dir, "notices") {
		if _, err := os.Stat(filepath.Join(dir, "receiving", filepath.Base(p))); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		var a alert
		if Read(p, &a) != nil {
			continue
		}
		c, e := Peer(dir, a.Peer)
		if e != nil || c.Blocked || a.Kind == "call" && time.Since(time.UnixMilli(a.At)) > 90*time.Second {
			os.Remove(p)
			continue
		}
		if text := Notice(a.Kind, c.Name); text != "" {
			return p, text
		}
	}
	return "", ""
}
