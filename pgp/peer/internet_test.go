package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func profileKeys(t *testing.T, root ed25519.PrivateKey, alias, id string) ([]byte, []byte) {
	template := provision(t, root, alias, id)
	return bytes.Clone(template.conf.Certificates[0].PrivateKey.(ed25519.PrivateKey).Seed()), bytes.Clone(template.activation)
}

// Counting accepted sockets proves the return message uses the original
// connection. Neither discovery broadcasts nor a reverse TCP dial participate.
func TestDirectDuplexWithPersistedConversation(t *testing.T) {
	pub, root, _ := ed25519.GenerateKey(rand.Reader)
	as, ac := profileKeys(t, root, "Алиса", "AAAAAAAAAAAA")
	bs, bc := profileKeys(t, root, "Борис", "BBBBBBBBBBBB")
	first := filepath.Join(t.TempDir(), "a")
	second := filepath.Join(t.TempDir(), "b")
	a, e := NewProfile(as, ac, pub, "127.0.0.1:0", nil, first)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := NewProfile(bs, bc, pub, "127.0.0.1:0", nil, second)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	proxy, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer proxy.Close()
	var accepted atomic.Int32
	var capture bytes.Buffer
	captured := make(chan struct{})
	go func() {
		defer close(captured)
		c, e := proxy.Accept()
		if e != nil {
			return
		}
		accepted.Add(1)
		defer c.Close()
		d, e := net.Dial("tcp", b.Addr())
		if e != nil {
			return
		}
		defer d.Close()
		// Observe client-to-server ciphertext only. Return traffic stays unmodified.
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 4096)
			for {
				n, err := c.Read(buf)
				if n > 0 {
					capture.Write(buf[:n])
					if _, e := d.Write(buf[:n]); e != nil {
						break
					}
				}
				if err != nil {
					break
				}
			}
			d.(*net.TCPConn).CloseWrite()
		}()
		buf := make([]byte, 4096)
		for {
			n, err := d.Read(buf)
			if n > 0 {
				if _, e := c.Write(buf[:n]); e != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		c.Close()
		<-done
	}()
	if _, e = a.connect(proxy.Addr().String(), b.Device()); e != nil {
		t.Fatal(e)
	}
	// B has no learned callback address or prior contact with A.
	aText, bText := "Привет через прямое соединение", "Ответ по тому же соединению"
	if e = a.SendTo(b.Device(), aText); e != nil {
		t.Fatal(e)
	}
	if e = b.SendTo(a.Device(), bText); e != nil {
		t.Fatal(e)
	}
	a.Close()
	b.Close()
	proxy.Close()
	select {
	case <-captured:
	case <-time.After(5 * time.Second):
		t.Fatal("socket did not close")
	}
	if accepted.Load() != 1 || bytes.Contains(capture.Bytes(), []byte(aText)) {
		t.Fatal("unexpected transport")
	}
	for _, x := range []struct {
		path      string
		seed      []byte
		cert      []byte
		mineFirst bool
	}{{first, as, ac, true}, {second, bs, bc, false}} {
		raw, e := os.ReadFile(x.path + ".history")
		if e != nil || bytes.Contains(raw, []byte(aText)) || bytes.Contains(raw, []byte(bText)) || bytes.Contains(raw, []byte("Алиса")) {
			t.Fatal("plaintext stored or history missing")
		}
		n, e := NewProfile(x.seed, x.cert, pub, "127.0.0.1:0", nil, x.path)
		if e != nil {
			t.Fatal(e)
		}
		for i, body := range []string{aText, bText} {
			row, e := n.Timeline()
			parts := strings.SplitN(row, "\n", 5)
			if e != nil || len(parts) != 5 || parts[4] != body || (parts[0] == "true") != (x.mineFirst == (i == 0)) {
				t.Fatal("restore", row, e)
			}
		}
		if row, e := n.Timeline(); e != nil || row != "" {
			t.Fatal("duplicate on restore")
		}
		n.Close()
	}
}
func TestInviteIntegrityAndExpiry(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	a := provision(t, root, "Алиса", "AAAAAAAAAAAA")
	b := provision(t, root, "Борис", "BBBBBBBBBBBB")
	text, e := a.Invite("2606:4700:4700::1111")
	if e != nil {
		t.Fatal(e)
	}
	v, e := b.unpack(text)
	if e != nil || v.Device != a.Device() {
		t.Fatal(e)
	}
	sign := func(v invitation) string {
		body, _ := json.Marshal(v)
		sig := ed25519.Sign(a.conf.Certificates[0].PrivateKey.(ed25519.PrivateKey), append([]byte(InvitePrefix), body...))
		return InvitePrefix + base64.RawURLEncoding.EncodeToString(append(sig, body...))
	}
	v.Endpoints = []string{"127.0.0.1:43119"}
	if _, e = b.unpack(sign(v)); e == nil {
		t.Fatal("private destination")
	}
	v.Endpoints = []string{"8.8.8.8:43119"}
	v.Until = time.Now().Add(-time.Minute).Unix()
	if _, e = b.unpack(sign(v)); e == nil {
		t.Fatal("expired")
	}
	wire, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, InvitePrefix))
	wire[0] ^= 1
	if _, e = b.unpack(InvitePrefix + base64.RawURLEncoding.EncodeToString(wire)); e == nil {
		t.Fatal("tamper")
	}
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	c := provision(t, foreign, "Other", "CCCCCCCCCCCC")
	if _, e = c.unpack(text); e == nil {
		t.Fatal("foreign issuer")
	}
}
func TestHistoryRejectsWrongKeyAndCorruption(t *testing.T) {
	file := filepath.Join(t.TempDir(), "profile.history")
	key := make([]byte, 32)
	rand.Read(key)
	j, e := openJournal(file, key)
	if e != nil {
		t.Fatal(e)
	}
	for _, body := range []string{"А", "Б"} {
		if e = j.append(historyLine{Text: body, Contact: Identity{"peer", "AAAAAAAAAAAA"}}); e != nil {
			t.Fatal(e)
		}
	}
	j.close()
	if x, e := openJournal(file, []byte("wrong seed")); e == nil {
		x.close()
		t.Fatal("wrong key")
	}
	raw, _ := os.ReadFile(file)
	raw[len(raw)-1] ^= 1
	os.WriteFile(file, raw, 0600)
	if x, e := openJournal(file, key); e == nil {
		x.close()
		t.Fatal("modified ciphertext")
	}
}

func TestLocalRouterMapping(t *testing.T) {
	s, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	done := make(chan error, 1)
	go func() {
		s.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 32)
		n, addr, err := s.ReadFrom(buf)
		if err != nil || n != 2 || buf[1] != 0 {
			done <- invalid
			return
		}
		ans := make([]byte, 12)
		ans[1] = 128
		copy(ans[8:], []byte{8, 8, 8, 8})
		s.WriteTo(ans, addr)
		n, addr, err = s.ReadFrom(buf)
		if err != nil || n != 12 || buf[1] != 2 || binary.BigEndian.Uint16(buf[4:6]) != 43119 {
			done <- invalid
			return
		}
		ans = make([]byte, 16)
		ans[1] = 130
		copy(ans[8:10], buf[4:6])
		binary.BigEndian.PutUint16(ans[10:], 45000)
		binary.BigEndian.PutUint32(ans[12:], 1800)
		_, err = s.WriteTo(ans, addr)
		done <- err
	}()
	if addr := exchangeMapping(s.LocalAddr().String(), 43119, 43119).Endpoint.String(); addr != "8.8.8.8:45000" {
		t.Fatalf("unexpected endpoint %q", addr)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
