package peer

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"time"
)

// The gateway comes from the local OS routing table. Only the messenger's
// listening TCP port is requested; the gateway decides the lifetime of the requested 30-minute lease.
func router(extra string) string {
	for _, f := range strings.Fields(extra) {
		if s, ok := strings.CutPrefix(f, "gateway="); ok {
			ip, e := netip.ParseAddr(s)
			if e == nil && ip.Is4() && ip.IsPrivate() {
				return s
			}
		}
	}
	return platformGateway()
}

type portGrant struct {
	Endpoint netip.AddrPort
	Lifetime time.Duration
}

func requestMapping(gateway string, internal, preferred uint16) portGrant {
	return exchangeMapping(net.JoinHostPort(gateway, "5351"), internal, preferred)
}
func exchangeMapping(routerAddr string, internal, preferred uint16) portGrant {
	if internal == 0 || preferred == 0 {
		return portGrant{}
	}
	c, e := net.DialTimeout("udp4", routerAddr, time.Second)
	if e != nil {
		return portGrant{}
	}
	defer c.Close()
	request := func(q []byte, want int) []byte {
		c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		if _, e := c.Write(q); e != nil {
			return nil
		}
		b := make([]byte, 32)
		n, e := c.Read(b)
		if e != nil || n != want || b[0] != 0 || b[1] != 128+q[1] || binary.BigEndian.Uint16(b[2:4]) != 0 {
			return nil
		}
		return b[:n]
	}
	ans := request([]byte{0, 0}, 12)
	if ans == nil {
		return portGrant{}
	}
	ip := netip.AddrFrom4([4]byte(ans[8:12]))
	if !publicIP(ip) {
		return portGrant{}
	}
	q := make([]byte, 12)
	q[1] = 2
	binary.BigEndian.PutUint16(q[4:], internal)
	binary.BigEndian.PutUint16(q[6:], preferred)
	binary.BigEndian.PutUint32(q[8:], 1800)
	ans = request(q, 16)
	if ans == nil || binary.BigEndian.Uint16(ans[8:]) != internal || binary.BigEndian.Uint32(ans[12:]) == 0 {
		return portGrant{}
	}
	external := binary.BigEndian.Uint16(ans[10:])
	if external == 0 {
		return portGrant{}
	}
	return portGrant{netip.AddrPortFrom(ip, external), time.Duration(binary.BigEndian.Uint32(ans[12:])) * time.Second}
}
