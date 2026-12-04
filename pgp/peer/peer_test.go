package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func provision(t *testing.T, root ed25519.PrivateKey, name, id string) *Node {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	var cert []byte
	for _, v := range [][]byte{[]byte("AEGIS-ACTIVATION-V1"), []byte("account"), []byte(name), []byte(id), p, make([]byte, 32), root.Public().(ed25519.PublicKey), make([]byte, 16)} {
		cert = append(cert, Frame(v)...)
	}
	cert = append(cert, make([]byte, 12)...)
	binary.BigEndian.PutUint32(cert[len(cert)-4:], 1)
	cert = append(cert, Frame(ed25519.Sign(root, cert))...)
	n, e := New(k.Seed(), cert, root.Public().(ed25519.PublicKey), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(n.Close)
	return n
}
func TestDirectEncryptedChat(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	a := provision(t, root, "Алиса", "AAAAAAAAAAAA")
	b := provision(t, root, "Борис", "BBBBBBBBBBBB")
	// Capture both directions as an independent TCP forwarder.
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	capture := make(chan []byte, 1)
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		remote, e := net.Dial("tcp", b.Addr())
		if e != nil {
			return
		}
		var up, down bytes.Buffer
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); io.Copy(io.MultiWriter(remote, &up), c); remote.(*net.TCPConn).CloseWrite() }()
		go func() { defer wg.Done(); io.Copy(io.MultiWriter(c, &down), remote); c.(*net.TCPConn).CloseWrite() }()
		wg.Wait()
		remote.Close()
		c.Close()
		capture <- append(up.Bytes(), down.Bytes()...)
	}()
	text := "Секрет Алисы — 6d119c07"
	if e = a.Send(l.Addr().String(), b.local.Device, text); e != nil {
		t.Fatal(e)
	}
	if s := b.Pop(); !strings.Contains(s, text) || !strings.Contains(s, a.local.Alias) {
		t.Fatal(s)
	}
	select {
	case raw := <-capture:
		if len(raw) < 200 || bytes.Contains(raw, []byte(text)) {
			t.Fatal("cleartext on wire")
		}
		t.Logf("%d bytes captured, plaintext absent", len(raw))
	case <-time.After(5 * time.Second):
		t.Fatal("proxy timeout")
	}
	if e = b.Send(a.Addr(), a.local.Device, "Принято"); e != nil || !strings.Contains(a.Pop(), "Принято") {
		t.Fatal("reply", e)
	}
	if e = a.Send(b.Addr(), a.local.Device, "wrong target"); e == nil {
		t.Fatal("wrong receiver accepted")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	rogue := provision(t, other, "Other", "CCCCCCCCCCCC")
	if e = rogue.Send(b.Addr(), b.local.Device, "wrong issuer"); e == nil || b.Pop() != "" {
		t.Fatal("untrusted issuer")
	}
}

type damagedRecord struct {
	net.Conn
	flip bool
}

func (c *damagedRecord) Write(p []byte) (int, error) {
	if c.flip && len(p) > 5 {
		p = bytes.Clone(p)
		p[len(p)-1] ^= 1
		c.flip = false
	}
	return c.Conn.Write(p)
}
func TestModifiedCiphertextRejected(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	a := provision(t, root, "Алиса", "AAAAAAAAAAAA")
	seed, cert := profileKeys(t, root, "Борис", "BBBBBBBBBBBB")
	b, e := NewProfile(seed, cert, root.Public().(ed25519.PublicKey), "127.0.0.1:0", nil, t.TempDir()+"/b")
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	for _, proto := range []string{"aegis-chat/1", duplex, reliable, sealedChat} {
		t.Run(proto, func(t *testing.T) {
			conn, e := net.Dial("tcp", b.Addr())
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			wire := &damagedRecord{Conn: conn}
			cfg := a.conf.Clone()
			cfg.NextProtos = []string{proto}
			cfg.InsecureSkipVerify = true
			cfg.VerifyConnection = func(s tls.ConnectionState) error { _, e := a.remote(s, b.Device()); return e }
			client := tls.Client(wire, cfg)
			if e = client.Handshake(); e != nil {
				t.Fatal(e)
			}
			payload := []byte("reject this record")
			if proto != "aegis-chat/1" {
				var ready [1]byte
				if _, e := io.ReadFull(client, ready[:]); e != nil || ready[0] != 3 {
					t.Fatal("ready", e)
				}
				if proto == reliable {
					payload = append(append([]byte{4}, make([]byte, idBytes)...), payload...)
				} else {
					payload = append([]byte{1}, payload...)
				}
			}
			wire.flip = true
			if _, e = client.Write(Frame(payload)); e != nil {
				t.Fatal(e)
			}
			var ack [1]byte
			_, e = io.ReadFull(client, ack[:])
			row, historyErr := b.Timeline()
			if e == nil || historyErr != nil || row != "" {
				t.Fatal("modified TLS record accepted")
			}
		})
	}
}
