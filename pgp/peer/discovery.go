package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

// A query contains a random challenge and the intended installation ID.
// A reply binds that challenge to an admin-certified signing key.
var Unreachable = errors.New("Собеседник недоступен. Для первого подключения через интернет вставьте его приглашение в поиск.")

const discoverPort = DiscoverPort

// Bound response size to the request size on this UDP broadcast service.
const querySize = 1024

var prefix = []byte("AEGIS-LAN-1\x00")

func (n *Node) EnableDiscovery() error {
	c, e := net.ListenUDP("udp4", &net.UDPAddr{Port: discoverPort})
	if e != nil {
		return e
	}
	n.mu.Lock()
	if n.closed || n.discovery != nil {
		n.mu.Unlock()
		c.Close()
		return invalid
	}
	n.discovery = c
	n.wg.Add(1)
	n.mu.Unlock()
	go func() {
		defer n.wg.Done()
		buf := make([]byte, querySize+1)
		for {
			count, addr, e := c.ReadFromUDP(buf)
			if e != nil {
				return
			}
			if count != querySize || !bytes.HasPrefix(buf[:count], prefix) || string(buf[len(prefix)+16:len(prefix)+28]) != n.Device() {
				continue
			}
			query := buf[:len(prefix)+28]
			proof := ed25519.Sign(n.conf.Certificates[0].PrivateKey.(ed25519.PrivateKey), query)
			reply := append(append(bytes.Clone(query), proof...), n.activation...)
			if len(reply) <= count {
				c.WriteToUDP(reply, addr)
			}
		}
	}()
	return nil
}
func broadcastTargets() []net.IP {
	targets := []net.IP{net.IPv4bcast, net.IPv4(127, 0, 0, 1)}
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		v, ok := addr.(*net.IPNet)
		if !ok || v.IP.IsLoopback() {
			continue
		}
		ip := v.IP.To4()
		if ip == nil || len(v.Mask) != 4 {
			continue
		}
		o, b := v.Mask.Size()
		if o < 1 || o >= 31 || b != 32 {
			continue
		}
		out := make(net.IP, 4)
		for i := range out {
			out[i] = ip[i] | ^v.Mask[i]
		}
		targets = append(targets, out)
	}
	return targets
}
func (n *Node) Locate(id string) (Identity, string, error) {
	if len(id) != 12 {
		return Identity{}, "", invalid
	}
	if id == n.Device() {
		return Identity{}, "", errors.New("Это ваш профиль")
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return Identity{}, "", invalid
	}
	n.wg.Add(1)
	n.mu.Unlock()
	defer n.wg.Done()
	if l := n.live(id); l != nil {
		return l.who, l.conn.RemoteAddr().String(), nil
	}
	n.mu.Lock()
	remote := n.endpoints[id]
	saved := n.routes[id]
	n.mu.Unlock()
	if remote != "" {
		if who, err := n.connect(remote, id); err == nil {
			return who, remote, nil
		}
	}
	// A saved WAN host from an earlier session is a valid direct target even when
	// no signed invitation recorded it as a full endpoint. LAN peers are covered by
	// the broadcast below; this closes the internet-only gap where the route
	// survived in the journal but the invite-derived endpoint did not.
	if saved != "" && saved != remote {
		if who, target, err := n.connectHost(saved, id); err == nil {
			return who, target, nil
		}
	}
	nonce := make([]byte, 16)
	if _, e := rand.Read(nonce); e != nil {
		return Identity{}, "", e
	}
	q := append(append(bytes.Clone(prefix), nonce...), id...)
	packet := make([]byte, querySize)
	copy(packet, q)
	sock, e := net.ListenUDP("udp4", &net.UDPAddr{})
	if e != nil {
		return Identity{}, "", e
	}
	defer sock.Close()
	targets := broadcastTargets()
	n.mu.Lock()
	known := n.routes[id]
	n.mu.Unlock()
	if known != "" {
		if ip := net.ParseIP(known); ip != nil {
			targets = append(targets, ip)
		}
	}
	buf := make([]byte, 4096)
	for i := 0; i < 2; i++ {
		for _, ip := range targets {
			sock.WriteToUDP(packet, &net.UDPAddr{IP: ip, Port: discoverPort})
		}
		sock.SetReadDeadline(time.Now().Add(850 * time.Millisecond))
		for {
			count, src, e := sock.ReadFromUDP(buf)
			if e != nil {
				break
			}
			if count <= len(q)+64 || !bytes.HasPrefix(buf[:count], q) {
				continue
			}
			cert := buf[len(q)+64 : count]
			r := bytes.NewReader(cert)
			var pub []byte
			for j := 0; j < 5; j++ {
				pub, e = Field(r, 128)
				if e != nil {
					break
				}
			}
			if e != nil || len(pub) != 32 {
				continue
			}
			who, e := verify(cert, n.root, pub)
			if e != nil || who.Device != id || !ed25519.Verify(pub, q, buf[len(q):len(q)+64]) {
				continue
			}
			if n.authorize != nil && !n.authorize(id, pub) {
				return Identity{}, "", invalid
			}
			host := src.IP.String()
			n.remember(id, host)
			return who, net.JoinHostPort(host, strconv.Itoa(ChatPort)), nil
		}
	}
	return Identity{}, "", Unreachable
}
func (n *Node) remember(id, ip string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.closed && len(n.routes) < 2048 {
		n.routes[id] = strings.TrimSpace(ip)
	}
}
func (n *Node) SendTo(id, msg string) error {
	if l := n.live(id); l != nil {
		return l.send(msg)
	}
	n.mu.Lock()
	host := n.routes[id]
	remote := n.endpoints[id]
	n.mu.Unlock()
	if remote != "" {
		if _, e := n.connect(remote, id); e == nil {
			if l := n.live(id); l != nil {
				return l.send(msg)
			}
		}
	}
	if host == "" {
		_, addr, e := n.Locate(id)
		if e != nil {
			return e
		}
		if l := n.live(id); l != nil {
			return l.send(msg)
		}
		return n.Send(addr, id, msg)
	}
	if _, target, e := n.connectHost(host, id); e == nil {
if l := n.live(id); l != nil {
return l.send(msg)
}
return n.Send(target, id, msg)
}
return n.Send(net.JoinHostPort(host, strconv.Itoa(ChatPort)), id, msg)
}
