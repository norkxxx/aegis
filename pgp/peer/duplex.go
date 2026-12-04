package peer

import (
	"aegis.local/pgp/mailbox"
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const duplex = "aegis-direct/2"

type link struct {
	voiceChecking atomic.Bool
	voiceCapable  bool
	voiceChecked  time.Time
	node          *Node
	conn          *tls.Conn
	who           Identity
	tx, writing   sync.Mutex
	ack           chan string
	done          chan struct{}
}

func (n *Node) saveRouteLocked(c *tls.Conn, who Identity, address string) error {
	if err := n.learnMailbox(c, who, address); err != nil {
		return err
	}
	if address != "" && n.endpoints[who.Device] != address {
		if n.history != nil {
			if e := n.history.append(historyLine{Contact: who, Address: address}); e != nil {
				return e
			}
		}
		n.endpoints[who.Device] = address
	}
	return nil
}
func (n *Node) attach(c *tls.Conn, who Identity, address string) *link {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || len(n.links) >= 32 {
		return nil
	}
	if n.saveRouteLocked(c, who, address) != nil {
		return nil
	}
	l := &link{node: n, conn: c, who: who, ack: make(chan string), done: make(chan struct{})}
	if n.mail != nil && c.ConnectionState().NegotiatedProtocol == sealedChat {
		for _, ex := range c.ConnectionState().PeerCertificates[0].Extensions {
			if ex.Id.Equal(voiceOID) && bytes.Equal(ex.Value, voiceExtension.Value) {
				l.voiceCapable = true
			}
		}
	}
	if old := n.links[who.Device]; old != nil {
		// Simultaneous opens converge on the connection initiated by the lower ID.
		if (address != "") != (n.Device() < who.Device) {
			return nil
		}
		old.conn.NetConn().Close()
	}
	n.links[who.Device] = l
	c.SetDeadline(time.Time{})
	n.notifyOutbox()
	return l
}
func (l *link) write(kind byte, data []byte) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	l.conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	_, e := l.conn.Write(Frame(append([]byte{kind}, data...)))
	return e
}
func (l *link) allowed() bool {
	n := l.node
	return n.authorize == nil || n.authorize(l.who.Device, l.conn.ConnectionState().PeerCertificates[0].PublicKey.(ed25519.PublicKey))
}
func (l *link) run() {
	defer func() {
		l.conn.NetConn().Close()
		l.node.mu.Lock()
		l.node.voiceDisconnectedLocked(l)
		if l.node.links[l.who.Device] == l {
			delete(l.node.links, l.who.Device)
		}
		l.node.mu.Unlock()
		close(l.done)
	}()
	for {
		p, e := Field(l.conn, 8193+idBytes+8+32+40)
		if e != nil || len(p) == 0 {
			return
		}
		switch p[0] {
		case 1:
			if len(p) < 2 || !utf8.Valid(p[1:]) || bytes.IndexByte(p[1:], 0) >= 0 || !l.allowed() {
				return
			}
			if e = l.node.record(l.who, string(p[1:]), false); e != nil {
				return
			}
			if l.write(2, nil) != nil {
				return
			}
		case 2:
			if len(p) != 1 {
				return
			}
			select {
			case l.ack <- "":
			case <-time.After(2 * time.Second):
				return
			}
		case offerVoice, acceptVoice, readyVoice, endVoice, pcmVoice:
			if !l.voiceFrame(p[0], p[1:]) {
				return
			}
		case 6, 7:
			if l.conn.ConnectionState().NegotiatedProtocol != sealedChat || len(p) < 25 || !l.allowed() {
				return
			}
			token := p[1:17]
			epoch := binary.BigEndian.Uint64(p[17:25])
			if p[0] == 6 {
				if len(p) < 57 {
					return
				}
				e = l.node.receiveSealed(l.who, token, epoch, p[25:57], p[57:])
				clear(p[25:57])
				if e == nil && l.node.mail != nil {
					e = mailbox.MarkLiveMessage(l.node.mail.dir, l.who.Device, hex.EncodeToString(token))
				}
				if errors.Is(e, errBlocked) {
					continue
				}
			} else {
				if len(p) != 26 || p[25] > 1 {
					return
				}
				e = l.node.applyControl(l.who, epoch, p[25] == 1)
			}
			if e != nil || l.write(5, token) != nil {
				return
			}
		case inviteFrame:
			// Signed invitation delivered over the sealed channel (auto-invite).
			// Older peers never send this frame; unknown frames from them would
			// have closed the link already, so answering here is safe.
			if l.conn.ConnectionState().NegotiatedProtocol != sealedChat || len(p) < 1+64 || len(p) > 6000 || !l.allowed() {
				return
			}
			token := p[1:17]
			if e = l.node.applyInviteFrame(l.who, p[17:]); e != nil {
				continue
			}
			if l.write(5, token) != nil {
				return
			}
		case 4:
			if l.conn.ConnectionState().NegotiatedProtocol != reliable || len(p) <= 1+idBytes || !l.allowed() {
				return
			}
			if e = l.node.acceptReliable(l.who, p[1:1+idBytes], string(p[1+idBytes:])); e != nil {
				return
			}
			if l.write(5, p[1:1+idBytes]) != nil {
				return
			}
		case 5:
			if (l.conn.ConnectionState().NegotiatedProtocol != reliable && l.conn.ConnectionState().NegotiatedProtocol != sealedChat) || len(p) != 1+idBytes {
				return
			}
			select {
			case l.ack <- hex.EncodeToString(p[1:]):
			case <-time.After(2 * time.Second):
				return
			}
		default:
			return
		}
	}
}
func (l *link) send(msg string) error {
	if len(msg) == 0 || len(msg) > 8192 || !utf8.ValidString(msg) || bytes.IndexByte([]byte(msg), 0) >= 0 {
		return invalid
	}
	l.tx.Lock()
	defer l.tx.Unlock()
	if l.node.legacyForbidden(l.who.Device) || !l.allowed() {
		return invalid
	}
	if e := l.write(1, []byte(msg)); e != nil {
		return e
	}
	select {
	case id := <-l.ack:
		if id != "" {
			return invalid
		}
		return l.node.record(l.who, msg, true)
	case <-l.done:
		return io.ErrUnexpectedEOF
	case <-time.After(25 * time.Second):
		l.conn.NetConn().Close()
		return errors.New("delivery not confirmed")
	}
}
func (n *Node) live(id string) *link { n.mu.Lock(); defer n.mu.Unlock(); return n.links[id] }

type dialAttempt struct {
	address string
	done    chan struct{}
	who     Identity
	err     error
}

// Background reconnect and an explicit answer may request the same peer at once.
func (n *Node) connect(addr, id string) (Identity, error) {
	for {
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return Identity{}, invalid
		}
		if l := n.links[id]; l != nil {
			n.mu.Unlock()
			return l.who, nil
		}
		a := n.dialing[id]
		if a == nil {
			break
		}
		n.mu.Unlock()
		select {
		case <-a.done:
			// A failed dial to a saved address says nothing about a new invitation.
			if a.err == nil || a.address == addr {
				return a.who, a.err
			}
		case <-n.shutdown:
			return Identity{}, invalid
		}
	}
	if n.dialing == nil {
		n.dialing = make(map[string]*dialAttempt)
	}
	a := &dialAttempt{address: addr, done: make(chan struct{})}
	n.dialing[id] = a
	n.wg.Add(1)
	n.mu.Unlock()
	defer n.wg.Done()
	a.who, a.err = n.dialPeer(addr, id)
	n.mu.Lock()
	delete(n.dialing, id)
	close(a.done)
	n.mu.Unlock()
	return a.who, a.err
}
// connectHost tries every port this installation is known to answer on. The
// well-known ports carry no trust: the pinned TLS certificate verified inside
// dialPeer is what binds an answer to a peer identity, so scanning our own
// fixed candidate set can never attach a conversation to a wrong listener.
func (n *Node) connectHost(host, id string) (Identity, string, error) {
	var last error = Unreachable
	tried := make(map[string]bool)
	for _, port := range append(n.ListenPorts(), DialablePorts("")...) {
		if port == "" || tried[port] {
			continue
		}
		tried[port] = true
		target := net.JoinHostPort(host, port)
		who, err := n.connect(target, id)
		if err == nil {
			return who, target, nil
		}
		last = err
	}
	return Identity{}, "", last
}

func (n *Node) dialPeer(addr, id string) (Identity, error) {
	cfg := n.conf.Clone()
	cfg.NextProtos = []string{duplex}
	if n.history != nil {
		cfg.NextProtos = []string{sealedChat, reliable, duplex}
	}
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(s tls.ConnectionState) error { _, e := n.remote(s, id); return e }
	c, e := net.DialTimeout("tcp", addr, 4*time.Second)
	if e != nil {
		return Identity{}, e
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	t := tls.Client(c, cfg)
	if e = t.Handshake(); e != nil {
		c.Close()
		return Identity{}, e
	}
	who, e := n.remote(t.ConnectionState(), id)
	if e != nil || n.authorize != nil && !n.authorize(id, t.ConnectionState().PeerCertificates[0].PublicKey.(ed25519.PublicKey)) {
		c.Close()
		return Identity{}, invalid
	}
	var accepted [1]byte
	if _, e = io.ReadFull(t, accepted[:]); e != nil || accepted[0] != 3 {
		c.Close()
		return Identity{}, invalid
	}
	l := n.attach(t, who, addr)
	if l == nil {
		c.Close()
		if old := n.live(id); old != nil {
			return old.who, nil
		}
		return Identity{}, invalid
	}
	n.wg.Add(1)
	go func() { defer n.wg.Done(); l.run() }()
	return who, nil
}

// A peer behind NAT can reopen its outbound path when it unlocks, allowing the
// reachable peer to reply on that connection without an incoming port mapping.
func (n *Node) reconnect() {
	defer n.wg.Done()
	ticker := time.NewTicker(90 * time.Second)
	defer ticker.Stop()
	for {
		n.mu.Lock()
		pending := map[string]string{}
		for id, addr := range n.endpoints {
			if n.links[id] == nil {
				pending[id] = addr
			}
		}
		n.mu.Unlock()
		for id, addr := range pending {
			select {
			case <-n.shutdown:
				return
			default:
			}
			if n.live(id) == nil {
				_, _ = n.connect(addr, id)
			}
		}
		select {
		case <-ticker.C:
		case <-n.shutdown:
			return
		}
	}
}
func (l *link) exchange(kind byte, data, id []byte) error {
	l.tx.Lock()
	defer l.tx.Unlock()
	if !l.allowed() {
		return invalid
	}
	if err := l.write(kind, data); err != nil {
		l.conn.NetConn().Close()
		return err
	}
	select {
	case got := <-l.ack:
		if got == hex.EncodeToString(id) {
			return nil
		}
	case <-l.done:
		return io.ErrUnexpectedEOF
	case <-time.After(25 * time.Second):
	case <-l.node.shutdown:
	}
	l.conn.NetConn().Close()
	return errors.New("delivery not confirmed")
}
