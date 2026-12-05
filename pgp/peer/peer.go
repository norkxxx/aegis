// Package peer authenticates both TLS endpoints with the existing Aegis activation certificate.
package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"

	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var oid = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 37, 1}
var invalid = errors.New("invalid or untrusted Aegis peer")

func Field(r io.Reader, limit uint32) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil || n > limit {
		return nil, invalid
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func Frame(b []byte) []byte {
	p := make([]byte, 4, len(b)+4)
	binary.BigEndian.PutUint32(p, uint32(len(b)))
	return append(p, b...)
}

type Authorize func(id string, public []byte) bool
type Identity struct{ Alias, Device string }

func verify(wire []byte, root ed25519.PublicKey, pub ed25519.PublicKey) (Identity, error) {
	var id Identity
	r := bytes.NewReader(wire)
	fields := make([][]byte, 8)
	for i := range fields {
		v, e := Field(r, 128)
		if e != nil {
			return id, e
		}
		fields[i] = v
	}
	if r.Len() != 12+68 || string(fields[0]) != "AEGIS-ACTIVATION-V1" || len(fields[2]) == 0 || len(fields[2]) > 64 || !utf8.Valid(fields[2]) || len(fields[3]) != 12 || !bytes.Equal(fields[4], pub) || !bytes.Equal(fields[6], root) || len(fields[5]) != 32 || len(fields[7]) != 16 {
		return id, invalid
	}
	signed := len(wire) - 68
	if binary.BigEndian.Uint32(wire[signed-4:]) != 1 || binary.BigEndian.Uint32(wire[signed:]) != 64 || !ed25519.Verify(root, wire[:signed], wire[signed+4:]) {
		return id, invalid
	}
	return Identity{string(fields[2]), string(fields[3])}, nil
}

type Node struct {
	dialing    map[string]*dialAttempt
	voice      *voiceSession
	mail       *inboxProfile
	wake       chan struct{}
	shutdown   chan struct{}
	history    *journal
	links      map[string]*link
	endpoints  map[string]string
	discovery  *net.UDPConn
	activation []byte
	routes     map[string]string
	authorize  Authorize
	listener   net.Listener
	extra      []net.Listener // well-known chat ports held when they were free
	conf       *tls.Config
	root       ed25519.PublicKey
	local      Identity
	mu         sync.Mutex
	closed     bool
	inviteTTL  time.Duration // invitation lifetime, set via SetInviteTTL
	inbox      []string
	wg         sync.WaitGroup
}

func Certified(seed, cert, root []byte) (Identity, error) {
	if len(seed) != 32 || len(root) != 32 {
		return Identity{}, invalid
	}
	k := ed25519.NewKeyFromSeed(seed)
	defer clear(k)
	return verify(cert, root, k.Public().(ed25519.PublicKey))
}
func New(seed, cert, root []byte, addr string) (*Node, error) {
	return NewAuthorized(seed, cert, root, addr, nil)
}
func NewAuthorized(seed, cert, root []byte, addr string, check Authorize) (*Node, error) {
	return NewProfile(seed, cert, root, addr, check, "")
}
func NewProfile(seed, cert, root []byte, addr string, check Authorize, path string) (*Node, error) {
	return newProfile(seed, cert, root, addr, check, path, nil)
}
func newProfile(seed, cert, root []byte, addr string, check Authorize, path string, m *inboxProfile) (*Node, error) {
	if len(seed) != 32 || len(root) != 32 {
		return nil, invalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	id, e := verify(cert, root, key.Public().(ed25519.PublicKey))
	if e != nil {
		return nil, e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if e != nil {
		return nil, e
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id.Device}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{{Id: oid, Value: cert}}}
	if m != nil {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, m.extension(), voiceExtension)
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if e != nil {
		return nil, e
	}
	l, e := net.Listen("tcp", addr)
	if e != nil {
		return nil, e
	}
	n := &Node{mail: m, wake: make(chan struct{}, 1), shutdown: make(chan struct{}), links: map[string]*link{}, endpoints: map[string]string{}, routes: make(map[string]string), activation: bytes.Clone(cert), authorize: check, listener: l, root: append([]byte(nil), root...), local: id, inviteTTL: DefaultInviteTTL}
	if path != "" {
		n.history, e = openJournal(path+".history", seed)
		if e != nil {
			l.Close()
			clear(key)
			return nil, errors.New("history unavailable")
		}
		n.endpoints = n.history.routes
	}
	// Keep the well-known chat ports as additional inbound listeners when they
	// are free. A peer whose NAT reassigns its external port, or a second
	// profile on the same host, still gets dialled successfully; every accepted
	// connection is authenticated by the pinned certificate before it reaches
	// any handler, so an extra listener can never weaken the encrypted tunnel.
	bindExtra := func(port int) {
		host, _, _ := net.SplitHostPort(addr)
		if h, _, err := net.SplitHostPort(n.listener.Addr().String()); err == nil {
			host = h // resolve a wildcard ":port" bind to the concrete family
		}
		if p := publicPort(n); p != "" && strconv.Itoa(port) == p {
			return // the mailbox worker already owns this port
		}
		extra, e := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if e != nil {
			return
		}
		n.extra = append(n.extra, extra)
		n.wg.Add(1)
		go func() { defer n.wg.Done(); n.serveLoop(extra) }()
	}
	bindExtra(ChatPort)
	bindExtra(ChatPortAlt)
	n.conf = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{duplex, "aegis-chat/1"}, SessionTicketsDisabled: true}
	if path != "" {
		n.conf.NextProtos = append([]string{sealedChat, reliable}, n.conf.NextProtos...)
	}
	n.conf.VerifyConnection = func(s tls.ConnectionState) error { _, e := n.remote(s, ""); return e }
	if m != nil {
		n.startMail()
	}
	n.wg.Add(1)
	go n.serve(n.listener)
	if path != "" {
		n.wg.Add(1)
		go n.reconnect()
		n.wg.Add(1)
		go n.dispatch()
	}
	return n, nil
}
func (n *Node) Device() string { return n.local.Device }
func (n *Node) Addr() string   { return n.listener.Addr().String() }

// ListenPorts reports every TCP port this node currently accepts inbound
// chat connections on (the primary listener plus any free well-known ports).
func (n *Node) ListenPorts() []string {
	out := make([]string, 0, len(n.extra)+1)
	port := func(a net.Addr) string {
		_, p, err := net.SplitHostPort(a.String())
		if err == nil && p != "0" {
			return p
		}
		return ""
	}
	if p := port(n.listener.Addr()); p != "" {
		out = append(out, p)
	}
	for _, l := range n.extra {
		if p := port(l.Addr()); p != "" {
			out = append(out, p)
		}
	}
	return out
}
func (n *Node) remote(s tls.ConnectionState, expected string) (Identity, error) {
	if (s.NegotiatedProtocol != "aegis-chat/1" && s.NegotiatedProtocol != duplex && s.NegotiatedProtocol != reliable && s.NegotiatedProtocol != sealedChat) || len(s.PeerCertificates) != 1 {
		return Identity{}, invalid
	}
	c := s.PeerCertificates[0]
	pub, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok {
		return Identity{}, invalid
	}
	for _, ex := range c.Extensions {
		if ex.Id.Equal(oid) {
			id, e := verify(ex.Value, n.root, pub)
			if e == nil && id.Device != n.local.Device && (expected == "" || id.Device == expected) {
				return id, nil
			}
		}
	}
	return Identity{}, invalid
}
// serveLoop accepts on an extra well-known-port listener. The per-connection
// WaitGroup accounting lives inside accept, so a failed bind in bindExtra can
// never corrupt the counter.
func (n *Node) serveLoop(l net.Listener) {
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		n.wg.Add(1)
		go n.accept(c)
	}
}

// serve is the primary listener's accept loop; identical handling, plus the
// wg.Done for the goroutine that owns this loop itself.
func (n *Node) serve(l net.Listener) {
	defer n.wg.Done()
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		n.wg.Add(1)
		go n.accept(c)
	}
}

// accept performs the pinned TLS 1.3 handshake and dispatches one connection.
// Every inbound socket — primary or extra well-known port — passes through
// here, so the certificate check is identical regardless of which port answered.
func (n *Node) accept(c net.Conn) {
	defer n.wg.Done()
	defer c.Close()
	c.SetDeadline(time.Now().Add(24 * time.Second))
	s := tls.Server(c, n.conf)
	if s.Handshake() != nil {
		return
	}
	id, e := n.remote(s.ConnectionState(), "")
	if e != nil {
		return
	}
	if n.authorize != nil && !n.authorize(id.Device, s.ConnectionState().PeerCertificates[0].PublicKey.(ed25519.PublicKey)) {
		return
	}
	if s.ConnectionState().NegotiatedProtocol == duplex || s.ConnectionState().NegotiatedProtocol == reliable || s.ConnectionState().NegotiatedProtocol == sealedChat {
		if _, err := s.Write([]byte{3}); err != nil {
			return
		}
		stream := n.attach(s, id, "")
		if stream != nil {
			stream.run()
		}
		return
	}
	b, e := Field(s, 8192)
	if e != nil || len(b) == 0 || !utf8.Valid(b) || bytes.ContainsRune(b, 0) {
		return
	}
	if n.record(id, string(b), false) != nil {
		return
	}
	if host, _, err := net.SplitHostPort(c.RemoteAddr().String()); err == nil {
		n.remember(id.Device, host)
	}
	_, _ = s.Write([]byte{1})
}
func (n *Node) Send(addr, id, msg string) error {
	if n.legacyForbidden(id) {
		return errBlocked
	}
	if len(id) != 12 || len(msg) == 0 || len(msg) > 8192 || !utf8.ValidString(msg) || strings.IndexByte(msg, 0) >= 0 {
		return invalid
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return invalid
	}
	n.wg.Add(1)
	n.mu.Unlock()
	defer n.wg.Done()
	cfg := n.conf.Clone()
	cfg.NextProtos = []string{"aegis-chat/1"}
	// DNS PKI is replaced by the pinned Aegis issuer and the intended device ID.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(s tls.ConnectionState) error { _, e := n.remote(s, id); return e }
	c, e := net.DialTimeout("tcp", addr, 4*time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(24 * time.Second))
	s := tls.Client(c, cfg)
	if e = s.Handshake(); e != nil {
		return e
	}
	if n.authorize != nil && !n.authorize(id, s.ConnectionState().PeerCertificates[0].PublicKey.(ed25519.PublicKey)) {
		return invalid
	}
	if _, e = s.Write(Frame([]byte(msg))); e != nil {
		return e
	}
	var ack [1]byte
	_, e = io.ReadFull(s, ack[:])
	if e != nil || ack[0] != 1 {
		return errors.New("delivery not confirmed")
	}
	who, e := n.remote(s.ConnectionState(), id)
	if e != nil {
		return e
	}
	return n.record(who, msg, true)
}
func (n *Node) Pop() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.inbox) == 0 {
		return ""
	}
	msg := n.inbox[0]
	n.inbox[0] = ""
	n.inbox = n.inbox[1:]
	return msg
}
func (n *Node) Close() {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.closed = true
	close(n.shutdown)
	for _, link := range n.links {
		link.conn.NetConn().Close()
	}
	if n.discovery != nil {
		n.discovery.Close()
	}
	n.inbox = nil
	n.mu.Unlock()
	// Every accept loop must see a closed socket before wg.Wait, otherwise the
	// extra well-known-port listeners keep blocking in Accept and Close hangs.
	for _, extra := range n.extra {
		extra.Close()
	}
	n.listener.Close()
	n.wg.Wait()
	if n.history != nil {
		n.history.close()
	}
	if n.mail != nil {
		clear(n.mail.priv[:])
	}
	clear(n.conf.Certificates[0].PrivateKey.(ed25519.PrivateKey))
}
