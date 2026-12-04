package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"

	"sync"
	"time"
)

const protocol = "aegis-inbox/1"

type Worker struct {
	dir, forward string
	local        Local
	listener     net.Listener
	cfg          *tls.Config
	notify       func(string)
	allowed      func(Contact) bool
	done         chan struct{}
	wg           sync.WaitGroup
	sockets      sync.Map
}

func Start(dir, listen, forward string, notify func(string), allowed func(Contact) bool) (*Worker, error) {
	l, err := LoadLocal(dir)
	if err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(l.Seed)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: l.ID}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	w := &Worker{dir: dir, forward: forward, local: l, listener: ln, notify: notify, allowed: allowed, done: make(chan struct{})}
	w.cfg = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13, NextProtos: []string{protocol}, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true}
	w.cfg.VerifyConnection = func(s tls.ConnectionState) error { _, e := w.peer(s, ""); return e }
	recoverReceives(dir, l.ID)
	w.wg.Add(2)
	go w.serve()
	go w.retry()
	return w, nil
}
func (w *Worker) peer(s tls.ConnectionState, want string) (Contact, error) {
	if s.NegotiatedProtocol != protocol || len(s.PeerCertificates) != 1 {
		return Contact{}, ErrPacket
	}
	cert := s.PeerCertificates[0]
	id := cert.Subject.CommonName
	c, e := Peer(w.dir, id)
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if e != nil || !ok || !bytes.Equal(pub, c.Transport) || want != "" && id != want || w.allowed != nil && !w.allowed(c) {
		return Contact{}, ErrPacket
	}
	return c, nil
}
func (w *Worker) Addr() string { return w.listener.Addr().String() }
func (w *Worker) Close() {
	close(w.done)
	w.listener.Close()
	w.sockets.Range(func(k, v any) bool { k.(net.Conn).Close(); return true })
	w.wg.Wait()
}

func (w *Worker) serve() {
	defer w.wg.Done()
	slots := make(chan struct{}, 32)
	for {
		c, e := w.listener.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		w.sockets.Store(c, true)
		select {
		case <-w.done:
			c.Close()
			w.sockets.Delete(c)
			return
		default:
		}
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			defer w.sockets.Delete(c)
			defer func() { <-slots }()
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			var b [1]byte
			if _, e := io.ReadFull(c, b[:]); e != nil {
				return
			}
			if b[0] == 0x16 && w.forward != "" {
				dst, e := net.DialTimeout("tcp", w.forward, time.Second)
				if e != nil {
					return
				}
				defer dst.Close()
				w.sockets.Store(dst, true)
				defer w.sockets.Delete(dst)
				select {
				case <-w.done:
					return
				default:
				}
				c.SetDeadline(time.Time{})
				if _, e = dst.Write(b[:]); e != nil {
					return
				}
				end := make(chan struct{})
				go func() { io.Copy(dst, c); dst.(*net.TCPConn).CloseWrite(); close(end) }()
				io.Copy(c, dst)
				c.Close()
				<-end
				return
			}
			if b[0] != 0xa5 {
				return
			}
			s := tls.Server(c, w.cfg)
			if s.Handshake() != nil {
				return
			}
			w.serveExchange(s)
		}()
	}
}

// Keep each encrypted exchange bounded. Older receivers ignore Burst and
// finish after the first batch and its final acknowledgment.
const batchSize = 8
const maxRounds = 8

func (w *Worker) serveExchange(s *tls.Conn) {
	for round := 0; round < maxRounds; round++ {
		peer, err := w.peer(s.ConnectionState(), "")
		if err != nil {
			return
		}
		s.SetDeadline(time.Now().Add(10 * time.Second))
		var in exchange
		if readFrame(s, &in) != nil {
			return
		}
		out := Out(w.dir, peer.ID)
		acks := receive(w.dir, w.local.ID, peer, in.Events, w.notify)
		canContinue := in.Burst && round+1 < maxRounds && (len(acks) == batchSize || len(out) == batchSize)
		if writeFrame(s, exchange{Events: out, Acks: acks, Burst: canContinue}) != nil {
			return
		}
		var final exchange
		if readFrame(s, &final) != nil {
			return
		}
		acknowledged := acknowledge(w.dir, out, final.Acks)
		if !canContinue || !final.Burst || (len(acks) != batchSize && acknowledged != batchSize) {
			return
		}
	}
}

type exchange struct {
	Events []Envelope
	Acks   []string
	Burst  bool `json:",omitempty"`
}

func readFrame(c io.Reader, v *exchange) error {
	var n uint32
	if binary.Read(c, binary.BigEndian, &n) != nil || n > 180000 {
		return ErrPacket
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(c, b); e != nil {
		return e
	}
	if json.Unmarshal(b, v) != nil || len(v.Events) > batchSize || len(v.Acks) > batchSize {
		return ErrPacket
	}
	return nil
}
func writeFrame(c io.Writer, v exchange) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if e = binary.Write(c, binary.BigEndian, uint32(len(b))); e != nil {
		return e
	}
	_, e = c.Write(b)
	return e
}
func (w *Worker) Sync(c Contact) error {
	_, err := w.syncQueue(c)
	return err
}
func (w *Worker) syncQueue(c Contact) (bool, error) {
	if c.Address == "" {
		return false, errors.New("unknown endpoint")
	}
	sock, e := net.DialTimeout("tcp", c.Address, 3*time.Second)
	if e != nil {
		return false, e
	}
	defer sock.Close()
	w.sockets.Store(sock, true)
	defer w.sockets.Delete(sock)
	select {
	case <-w.done:
		return false, net.ErrClosed
	default:
	}
	sock.SetDeadline(time.Now().Add(10 * time.Second))
	if _, e = sock.Write([]byte{0xa5}); e != nil {
		return false, e
	}
	cfg := w.cfg.Clone()
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(s tls.ConnectionState) error { _, e := w.peer(s, c.ID); return e }
	s := tls.Client(sock, cfg)
	if e = s.Handshake(); e != nil {
		return false, e
	}
	for round := 0; ; round++ {
		if _, err := w.peer(s.ConnectionState(), c.ID); err != nil {
			return false, err
		}
		s.SetDeadline(time.Now().Add(10 * time.Second))
		out := Out(w.dir, c.ID)
		if err := writeFrame(s, exchange{Events: out, Burst: true}); err != nil {
			return false, err
		}
		var answer exchange
		if err := readFrame(s, &answer); err != nil {
			return false, err
		}
		sent := acknowledge(w.dir, out, answer.Acks)
		received := receive(w.dir, w.local.ID, c, answer.Events, w.notify)
		full := sent == batchSize || len(received) == batchSize
		again := full && answer.Burst && round+1 < maxRounds
		if err := writeFrame(s, exchange{Acks: received, Burst: again}); err != nil {
			return false, err
		}
		if !again {
			return full, nil
		}
	}
}

func (w *Worker) retry() {
	defer w.wg.Done()
	type result struct {
		id        string
		ok, batch bool
	}
	results := make(chan result, 4)
	busy := map[string]bool{}
	next := map[string]time.Time{}
	delay := map[string]time.Duration{}
	earliest := map[string]time.Time{}
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	for {
		now := time.Now()
		queuedPeers := queuedRecipients(w.dir)
		for _, c := range directoryContacts(w.dir) {
			if len(busy) >= 4 {
				break
			}
			if busy[c.ID] || c.Address == "" {
				continue
			}
			queued := queuedPeers[c.ID]
			if now.Before(earliest[c.ID]) || c.Blocked && !queued && c.Await == "" || now.Before(next[c.ID]) && (!queued || delay[c.ID] > 0) {
				continue
			}
			busy[c.ID] = true
			w.wg.Add(1)
			go func(c Contact, queued bool) {
				defer w.wg.Done()
				more, err := w.syncQueue(c)
				results <- result{c.ID, err == nil, queued || more}
			}(c, queued)
		}
		select {
		case <-w.done:
			return
		case <-tick.C:
		case r := <-results:
			delete(busy, r.id)
			earliest[r.id] = time.Now().Add(4 * time.Second)
			if r.ok {
				delay[r.id] = 0
				wait := 45 * time.Second
				if r.batch {
					wait = 4 * time.Second
				}
				next[r.id] = time.Now().Add(wait)
			} else {
				wait := 2 * delay[r.id]
				if wait < 8*time.Second {
					wait = 8 * time.Second
				}
				if wait > 2*time.Minute {
					wait = 2 * time.Minute
				}
				delay[r.id] = wait
				next[r.id] = time.Now().Add(wait)
			}
		}
	}
}
