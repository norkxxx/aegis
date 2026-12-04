package peer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aegis.local/pgp/mailbox"
)

// The simulated gateway returns short leases and records the external port
// suggested in each actual NAT-PMP datagram. All sockets are loopback-only.
func localMappingRouter(t *testing.T, port uint16) (string, <-chan uint16) {
	t.Helper()
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan uint16, 16)
	done := make(chan struct{})
	t.Cleanup(func() { sock.Close(); <-done })
	go func() {
		defer close(done)
		var q [32]byte
		for {
			n, remote, err := sock.ReadFrom(q[:])
			if err != nil {
				return
			}
			var reply []byte
			switch {
			case n == 2 && q[0] == 0 && q[1] == 0:
				reply = make([]byte, 12)
				reply[1] = 128
				copy(reply[8:], []byte{8, 8, 8, 8})
			case n == 12 && q[0] == 0 && q[1] == 2 && binary.BigEndian.Uint16(q[4:]) == inboxPort && binary.BigEndian.Uint32(q[8:]) == 1800:
				requests <- binary.BigEndian.Uint16(q[6:])
				reply = make([]byte, 16)
				reply[1] = 130
				copy(reply[8:10], q[4:6])
				binary.BigEndian.PutUint16(reply[10:], port)
				binary.BigEndian.PutUint32(reply[12:], 6)
			default:
				continue
			}
			sock.WriteTo(reply, remote)
		}
	}()
	return sock.LocalAddr().String(), requests
}

func TestMappingLeaseAcrossNetworkAndRestart(t *testing.T) {
	dir := t.TempDir()
	k := mappingKeeper{dir: dir}
	start := time.Now()
	k.step(start, func() string { t.Fatal("looked up a router before a mapped invitation"); return "" }, nil)
	home := "192.168.3.1"
	gateway := home
	live := func() string { return gateway }
	preferred := netip.MustParseAddrPort("8.8.8.8:45000")
	if err := rememberMapping(dir, home, portGrant{preferred, 6 * time.Second}); err != nil {
		t.Fatal(err)
	}
	routerAddr, requests := localMappingRouter(t, 45001)
	request := func(gw string, internal, external uint16) portGrant {
		if gw != home {
			t.Fatal("attempt to map on a different gateway", gw)
		}
		return exchangeMapping(routerAddr, internal, external)
	}
	node := &Node{mail: &inboxProfile{dir: dir}}
	step := func(offset time.Duration) time.Duration { return k.step(start.Add(offset), live, request) }
	if delay := step(0); delay != 3*time.Second || <-requests != 45000 {
		t.Fatal("first renewal", delay)
	}
	if !strings.Contains(node.MappingStatus(), "новое приглашение") {
		t.Fatal(node.MappingStatus())
	}
	if delay := step(time.Second); delay != 2*time.Second || len(requests) != 0 {
		t.Fatal("early renewal")
	}
	if delay := step(3 * time.Second); delay != 3*time.Second || <-requests != 45001 {
		t.Fatal("did not reuse assigned port")
	}
	k = mappingKeeper{dir: dir}
	step(4 * time.Second)
	if <-requests != 45001 {
		t.Fatal("restart lost port")
	}
	gateway = "192.168.5.1"
	step(5 * time.Second)
	step(15 * time.Second)
	if len(requests) != 0 || !strings.Contains(node.MappingStatus(), "Сеть изменилась") {
		t.Fatal("wrong network")
	}
	gateway = home
	step(16 * time.Second)
	if <-requests != 45001 {
		t.Fatal("original gateway did not resume")
	}
	if err := rememberMapping(dir, home, portGrant{preferred, 6 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if preferredMappingPort(dir, home, 43119) != 45000 {
		t.Fatal("stale revision accepted")
	}
	fail := func(string, uint16, uint16) portGrant { return portGrant{} }
	if wait := k.step(start.Add(time.Minute), live, fail); wait != 2*time.Second {
		t.Fatal(wait)
	}
	if wait := k.step(start.Add(time.Minute+2*time.Second), live, fail); wait != 4*time.Second {
		t.Fatal(wait)
	}
}

func TestActiveChatRefreshesAuthenticatedRoute(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	af := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	a := af.open(t)
	bf := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	b := bf.open(t)
	other := makeMailFixture(t, root, "Вика", "CCCCCCCCCCCC").open(t)
	proxy, e := mailbox.Start(bf.dir, "127.0.0.1:0", b.Addr(), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer proxy.Close()
	if _, e = a.connect(proxy.Addr(), b.Device()); e != nil {
		t.Fatal(e)
	}
	old := a.live(b.Device())
	if old == nil {
		t.Fatal("missing initial link")
	}
	refresh := func(addr string) error {
		_, e := a.refreshInvite(invitation{Device: b.Device(), Endpoints: []string{addr}}, bf.who)
		return e
	}
	if e = refresh(other.Addr()); e == nil {
		t.Fatal("accepted a different certified peer")
	}
	c, e := mailbox.Peer(af.dir, b.Device())
	if e != nil || c.Address != proxy.Addr() {
		t.Fatal("old route lost")
	}
	if e = refresh(b.Addr()); e != nil {
		t.Fatal(e)
	}
	c, e = mailbox.Peer(af.dir, b.Device())
	if e != nil || c.Address != b.Addr() || a.live(b.Device()) != old {
		t.Fatal("active link or cold route lost")
	}
	a.Close()
	reopened := af.open(t)
	reopened.mu.Lock()
	addr := reopened.endpoints[b.Device()]
	reopened.mu.Unlock()
	if addr != b.Addr() {
		t.Fatal("journal did not restore new address")
	}
}

func TestLockedMessageAfterOriginalPortLeaseExpires(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	af := makeMailFixture(t, root, "Алиса", "AAAAAAAAAAAA")
	bf := makeMailFixture(t, root, "Борис", "BBBBBBBBBBBB")
	a, b := af.open(t), bf.open(t)
	if _, err := a.connect(b.Addr(), b.Device()); err != nil {
		t.Fatal(err)
	}
	a.ContactResult(bf.who, true)
	const body = "Пакет после продления порта"
	if err := a.Enqueue(b.Device(), body); err != nil {
		t.Fatal(err)
	}
	a.Close()
	b.Close()
	notices := make(chan string, 1)
	wb, err := mailbox.Start(bf.dir, "127.0.0.1:0", "", func(s string) { notices <- s }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wb.Close()
	wa, err := mailbox.Start(af.dir, "127.0.0.1:0", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wa.Close()
	forward, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer forward.Close()
	var clock, expires atomic.Int64
	expires.Store(6)
	go func() {
		for {
			conn, e := forward.Accept()
			if e != nil {
				return
			}
			if clock.Load() >= expires.Load() {
				conn.Close()
				continue
			}
			backend, e := net.Dial("tcp", wb.Addr())
			if e != nil {
				conn.Close()
				continue
			}
			go func() { defer backend.Close(); io.Copy(backend, conn) }()
			go func() { defer conn.Close(); io.Copy(conn, backend) }()
		}
	}()
	c, err := mailbox.Peer(af.dir, bf.who.Device)
	if err != nil {
		t.Fatal(err)
	}
	c.Address = forward.Addr().String()
	gw := "192.168.3.1"
	port := uint16(forward.Addr().(*net.TCPAddr).Port)
	ep := netip.AddrPortFrom(netip.MustParseAddr("8.8.8.8"), port)
	if err = rememberMapping(bf.dir, gw, portGrant{ep, 6 * time.Second}); err != nil {
		t.Fatal(err)
	}
	clock.Store(7)
	if e := wa.Sync(c); e == nil || len(mailbox.Packets(bf.dir, "in")) != 0 {
		t.Fatal("expired forwarding still worked")
	}
	routerAddr, requests := localMappingRouter(t, port)
	k := mappingKeeper{dir: bf.dir}
	k.step(time.Now(), func() string { return gw }, func(_ string, in, out uint16) portGrant {
		grant := exchangeMapping(routerAddr, in, out)
		expires.Store(clock.Load() + int64(grant.Lifetime/time.Second))
		return grant
	})
	if <-requests != port {
		t.Fatal("lost original public port")
	}
	if err = wa.Sync(c); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-notices:
		if msg != "Сообщение от Алиса" {
			t.Fatal(msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no locked notification")
	}
	if got := readBodies(t, bf.open(t)); len(got) != 1 || got[0] != body {
		t.Fatal(got)
	}
}
