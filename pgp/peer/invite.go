package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const InvitePrefix = "aegis:p2p:"

// Invite lifetime. The default matches the historical 15-minute window; users
// may extend it in Settings -> Network. A generated invite never lives longer
// than maxInviteTTL, and unpack() additionally rejects invites whose stated
// expiry exceeds now+maxInviteTTL+slack, so a peer cannot talk us into trusting
// a route for an unbounded time.
const (
	DefaultInviteTTL = 15 * time.Minute
	MaxInviteTTL     = 72 * time.Hour
	minInviteTTL     = time.Minute
	inviteTTLSlack   = 5 * time.Minute
)

var noAddress = errors.New("Нет доступного публичного адреса. Попросите приглашение у собеседника.")

// SetInviteTTL configures how long newly generated invitations stay valid.
// Values outside [minInviteTTL, MaxInviteTTL] are clamped. Safe for concurrent
// use with Invite().
func (n *Node) SetInviteTTL(ttl time.Duration) {
	if ttl < minInviteTTL {
		ttl = minInviteTTL
	}
	if ttl > MaxInviteTTL {
		ttl = MaxInviteTTL
	}
	n.mu.Lock()
	n.inviteTTL = ttl
	n.mu.Unlock()
}

// InviteTTL reports the currently configured invitation lifetime.
func (n *Node) InviteTTL() time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.inviteTTL
}

type invitation struct {
	Device    string
	Until     int64
	Endpoints []string
	Cert      []byte
}

func publicIP(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return false
		}
	}
	return ip.Is4() || netip.MustParsePrefix("2000::/3").Contains(ip)
}
func (n *Node) Invite(extra string) (string, error) {
	port := publicPort(n)
	var candidates []string
	add := func(addr string) {
		for _, v := range candidates {
			if v == addr {
				return
			}
		}
		if len(candidates) < 6 {
			candidates = append(candidates, addr)
		}
	}
	var mapped portGrant
	gw := router(extra)
	if gw != "" {
		portNum, err := strconv.ParseUint(port, 10, 16)
		if err == nil {
			internal := uint16(portNum)
			preferred := internal
			if n.mail != nil {
				preferred = preferredMappingPort(n.mail.dir, gw, internal)
			}
			if grant := requestMapping(gw, internal, preferred); grant.Endpoint.IsValid() {
				mapped = grant
				add(grant.Endpoint.String())
			}
		}
	}
	local, _ := net.InterfaceAddrs()
	for _, raw := range local {
		ip, _, e := net.ParseCIDR(raw.String())
		if e == nil {
			extra += "\n" + ip.String()
		}
	}
	for _, s := range strings.Fields(extra) {
		ip, e := netip.ParseAddr(s)
		if e == nil && publicIP(ip) {
			add(net.JoinHostPort(ip.WithZone("").Unmap().String(), port))
		}
	}
	if len(candidates) == 0 {
		return "", noAddress
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return "", invalid
	}
	if n.mail != nil && mapped.Endpoint.IsValid() {
		if err := rememberMapping(n.mail.dir, gw, mapped); err != nil {
			return "", err
		}
	}
	// Read the TTL through the lock we already hold: Invite() takes n.mu a few
	// lines above, so calling the locking accessor here would self-deadlock.
	ttl := n.inviteTTL
	payload, _ := json.Marshal(invitation{n.Device(), time.Now().Add(ttl).Unix(), candidates, n.activation})
	sig := ed25519.Sign(n.conf.Certificates[0].PrivateKey.(ed25519.PrivateKey), append([]byte(InvitePrefix), payload...))
	return InvitePrefix + base64.RawURLEncoding.EncodeToString(append(sig, payload...)), nil
}

// InviteQR renders the invitation as a compact QR-friendly payload. The invite
// string is already URL-safe base64; this only guards against oversized
// payloads (QR capacity) so the UI can pick an error-correction level.
func (n *Node) InviteQR(extra string) (text string, err error) {
	text, err = n.Invite(extra)
	if err != nil {
		return "", err
	}
	if len(text) > 2953 { // QR v40-L byte-mode ceiling
		return "", errors.New("Приглашение слишком длинное для QR-кода")
	}
	return text, nil
}
func (n *Node) unpack(raw string) (invitation, error) {
	var v invitation
	if !strings.HasPrefix(raw, InvitePrefix) || len(raw) > 6000 {
		return v, invalid
	}
	b, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, InvitePrefix))
	if e != nil || len(b) <= 64 || json.Unmarshal(b[64:], &v) != nil {
		return v, invalid
	}
	now := time.Now().Unix()
	future := now + int64((MaxInviteTTL + inviteTTLSlack) / time.Second)
	if v.Until < now || v.Until > future || len(v.Endpoints) == 0 || len(v.Endpoints) > 6 {
		return v, errors.New("Приглашение недействительно или истекло")
	}
	for _, s := range v.Endpoints {
		a, e := netip.ParseAddrPort(s)
		if e != nil || a.Port() == 0 || a.Addr().Zone() != "" || !publicIP(a.Addr()) {
			return v, invalid
		}
	}
	r := bytes.NewReader(v.Cert)
	var pub []byte
	for i := 0; i < 5; i++ {
		pub, e = Field(r, 128)
		if e != nil {
			return v, e
		}
	}
	if len(pub) != 32 {
		return v, invalid
	}
	who, e := verify(v.Cert, n.root, pub)
	if e != nil || who.Device != v.Device || who.Device == n.Device() || !ed25519.Verify(pub, append([]byte(InvitePrefix), b[64:]...), b[:64]) {
		return v, invalid
	}
	if n.authorize != nil && !n.authorize(who.Device, pub) {
		return v, invalid
	}
	return v, nil
}
func (n *Node) Join(raw string) (Identity, error) {
	v, e := n.unpack(raw)
	if e != nil {
		return Identity{}, e
	}
	if l := n.live(v.Device); l != nil {
		return n.refreshInvite(v, l.who)
	}
	for _, s := range v.Endpoints {
		if who, e := n.connect(s, v.Device); e == nil {
			return who, nil
		}
	}
	return Identity{}, errors.New("Входящее соединение недоступно. Проверьте разрешение сети или отправьте своё приглашение.")
}

// Verify a replacement route without interrupting an established conversation.
// The probe authenticates the remote device and sends no application data.
func (n *Node) refreshInvite(v invitation, who Identity) (Identity, error) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return Identity{}, invalid
	}
	n.wg.Add(1)
	current := n.endpoints[v.Device]
	n.mu.Unlock()
	defer n.wg.Done()
	cfg := n.conf.Clone()
	cfg.NextProtos = []string{"aegis-chat/1"}
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(state tls.ConnectionState) error { _, err := n.remote(state, v.Device); return err }
	for _, addr := range v.Endpoints {
		if addr == current {
			return who, nil
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			continue
		}
		conn.Close()
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return Identity{}, invalid
		}
		err = n.saveRouteLocked(conn, who, addr)
		n.mu.Unlock()
		if err != nil {
			return Identity{}, err
		}
		return who, nil
	}
	return Identity{}, errors.New("Новый адрес недоступен. Прежний маршрут сохранён.")
}
