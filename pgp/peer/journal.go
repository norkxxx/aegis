package peer

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Each record is independently encrypted. The file identity and record index
// are authenticated so ciphertext cannot be exchanged between profiles or slots.
const journalMagic = "AEGIS-HISTORY-1\n"

type historyLine struct {
	ID, Delivery string
	Epoch        uint64
	Box          []byte
	ContactOnly  bool
	Contact      Identity
	Text         string
	Mine         bool
	At           int64
	Address      string
}
type journal struct {
	lastOutgoing int64
	keys         map[string]dialogKeys
	refresh      bool
	epochs       map[string]uint64
	pending      map[string]int
	destinations map[string]string
	received     map[string]bool
	names        map[string]string
	replayEnd    int
	file         *os.File
	key          []byte
	salt         []byte
	offsets      []int64
	cursor       int
	routes       map[string]string
	end          int64
	broken       bool
}

func openJournal(path string, seed []byte) (*journal, error) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	j := &journal{epochs: map[string]uint64{}, pending: map[string]int{}, destinations: map[string]string{}, received: map[string]bool{}, file: f, routes: map[string]string{}, names: map[string]string{}, salt: make([]byte, 16)}
	fail := func(e error) (*journal, error) { j.close(); return nil, e }
	st, e := f.Stat()
	if e != nil {
		return fail(e)
	}
	hdr := make([]byte, len(journalMagic)+16)
	if st.Size() == 0 {
		copy(hdr, journalMagic)
		if _, e = rand.Read(hdr[len(journalMagic):]); e != nil {
			return fail(e)
		}
		if _, e = f.Write(hdr); e != nil {
			return fail(e)
		}
		if e = f.Sync(); e != nil {
			return fail(e)
		}
	} else if _, e = f.ReadAt(hdr, 0); e != nil || !bytes.HasPrefix(hdr, []byte(journalMagic)) {
		return fail(errors.New("invalid chat history header"))
	}
	copy(j.salt, hdr[len(journalMagic):])
	m := hmac.New(sha256.New, seed)
	m.Write([]byte(journalMagic))
	m.Write(j.salt)
	j.key = m.Sum(nil)
	if err := j.loadKeys(); err != nil {
		return fail(err)
	}
	legacy := false
	j.end = int64(len(hdr))
	for j.end < st.Size() {
		msg, next, err := j.read(j.end, len(j.offsets))
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			if err = f.Truncate(j.end); err != nil {
				return fail(err)
			}
			break
		}
		if err != nil {
			return fail(err)
		}
		if msg.Text != "" {
			legacy = true
		}
		j.indexDelivery(msg, len(j.offsets))
		j.offsets = append(j.offsets, j.end)
		j.end = next
		if msg.ContactOnly || len(msg.Box) > 0 || msg.Text != "" {
			j.names[msg.Contact.Device] = msg.Contact.Alias
		}
		if msg.Address != "" {
			j.routes[msg.Contact.Device] = msg.Address
		}
	}
	if legacy {
		if err := j.migrateLegacy(); err != nil {
			return fail(err)
		}
		j.close()
		return openJournal(path, seed)
	}
	j.replayEnd = len(j.offsets)
	return j, nil
}
func (j *journal) close() {
	for _, k := range j.keys {
		clear(k.Tx.Key)
		clear(k.Rx.Key)
		clear(k.LegacyOut)
		clear(k.LegacyIn)
	}
	clear(j.key)
	j.file.Close()
}
func (j *journal) aad(idx int) []byte {
	return binary.BigEndian.AppendUint64(bytes.Clone(j.salt), uint64(idx))
}
func (j *journal) read(pos int64, idx int) (historyLine, int64, error) {
	var m historyLine
	var header [4]byte
	if _, e := j.file.ReadAt(header[:], pos); e != nil {
		return m, pos, e
	}
	size := binary.BigEndian.Uint32(header[:])
	if size < 40 || size > 65536 {
		return m, pos, invalid
	}
	b := make([]byte, size)
	if _, e := j.file.ReadAt(b, pos+4); e != nil {
		return m, pos, e
	}
	box, _ := chacha20poly1305.NewX(j.key)
	plain, e := box.Open(nil, b[:24], b[24:], j.aad(idx))
	if e != nil {
		return m, pos, e
	}
	defer clear(plain)
	e = json.Unmarshal(plain, &m)
	return m, pos + 4 + int64(size), e
}
func (j *journal) append(m historyLine) error {
	if j.broken {
		return errors.New("chat history write failed")
	}
	if m.Text != "" {
		var err error
		m, err = j.legacySeal(m)
		if err != nil {
			return err
		}
	}
	plain, e := json.Marshal(m)
	if e != nil {
		return e
	}
	defer clear(plain)
	nonce := make([]byte, 24)
	if _, e = rand.Read(nonce); e != nil {
		return e
	}
	box, _ := chacha20poly1305.NewX(j.key)
	wire := Frame(box.Seal(nonce, nonce, plain, j.aad(len(j.offsets))))
	if _, e = j.file.WriteAt(wire, j.end); e == nil {
		e = j.file.Sync()
	}
	if e != nil {
		j.broken = true
		return e
	}
	j.indexDelivery(m, len(j.offsets))
	j.offsets = append(j.offsets, j.end)
	j.end += int64(len(wire))
	if m.ContactOnly || len(m.Box) > 0 || m.Text != "" {
		j.names[m.Contact.Device] = m.Contact.Alias
	}
	if m.Address != "" {
		j.routes[m.Contact.Device] = m.Address
	}
	return nil
}
func (n *Node) record(who Identity, body string, mine bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return invalid
	}
	if n.history != nil {
		k := n.history.keys[who.Device]
		if k.Blocked || k.Rx.Epoch >= 2 || k.Tx.Epoch >= 2 {
			return errBlocked
		}
		return n.history.append(historyLine{Contact: who, Text: body, Mine: mine, At: time.Now().UnixMilli()})
	}
	if !mine {
		if len(n.inbox) >= 128 {
			return invalid
		}
		n.inbox = append(n.inbox, fmt.Sprintf("%s [%s]\n%s", who.Alias, who.Device, body))
	}
	return nil
}
func (n *Node) Timeline() (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	j := n.history
	if n.closed || j == nil {
		return "", invalid
	}
	if j.refresh {
		j.refresh = false
		j.cursor = 0
		j.replayEnd = len(j.offsets)
		return "reload\n0\n\n\n", nil
	}
	for j.cursor < len(j.offsets) {
		m, _, e := j.read(j.offsets[j.cursor], j.cursor)
		if e != nil {
			return "", e
		}
		j.cursor++
		body, redacted, err := j.body(m)
		if err != nil {
			return "", err
		}
		m.Text = body
		if redacted {
			side := "redacted"
			if m.Mine {
				side = "mine-redacted"
			}
			return fmt.Sprintf("%s\n%d\n%s\n%s\n%s", side, m.At, m.Contact.Device, m.Contact.Alias, body), nil
		}
		if m.Delivery == "queued" || m.Delivery == "confirmed" {
			state := "delivered"
			if _, waiting := j.pending[m.ID]; waiting {
				state = "waiting"
			}
			if m.Delivery == "confirmed" {
				state = "receipt"
			}
			return fmt.Sprintf("%s:%s\n%d\n%s\n%s\n%s", state, m.ID, m.At, m.Contact.Device, m.Contact.Alias, m.Text), nil
		}
		if m.ContactOnly {
			return "contact\n0\n" + m.Contact.Device + "\n" + m.Contact.Alias + "\n", nil
		}
		if m.Text == "" {
			continue
		}
		indicator := "false"
		if m.Mine {
			indicator = "true"
		} else if j.cursor <= j.replayEnd {
			indicator = "past"
		}
		return fmt.Sprintf("%s\n%d\n%s\n%s\n%s", indicator, m.At, m.Contact.Device, m.Contact.Alias, m.Text), nil
	}
	return "", nil
}

func (n *Node) ContactResult(who Identity, online bool) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, invalid
	}
	if j := n.history; j != nil {
		previous := j.names[who.Device]
		if who.Alias == who.Device && previous != "" {
			who.Alias = previous
		}
		if previous != who.Alias {
			if e := j.append(historyLine{Contact: who, ContactOnly: true}); e != nil {
				return nil, e
			}
		}
	}
	status := "0"
	if online {
		status = "1"
	}
	return []byte(who.Device + "\n" + who.Alias + "\n" + status), nil
}
