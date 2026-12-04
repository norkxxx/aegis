package main

import (
	"aegis.local/pgp/peer"
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatusLease(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	id := "AAAAAAAAAAAA"
	data := []byte("signed envelope")
	digest := sha256.Sum256(data)
	p, e := policy(id, pub, key.Seed(), append(digest[:], filepath.Join(t.TempDir(), "vault")...))
	if e != nil {
		t.Fatal(e)
	}
	record := data
	status := 200
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		ioJSON(w, map[string]any{"content": b64.EncodeToString(record), "size": len(record)})
	}))
	defer s.Close()
	old, tok := ghHost, clientSecrets
	defer func() { ghHost = old; clientSecrets = tok }()
	ghHost = s.URL
	clientSecrets = tokens{"test", "test"}
	now := time.Unix(1600000000, 0)
	if e = p.check(now); e != nil {
		t.Fatal(e)
	}
	status = 503
	if p.check(now.Add(86399*time.Second)) != nil || p.check(now.Add(86400*time.Second)) != expiredError || p.check(now.Add(-time.Hour)) != expiredError {
		t.Fatal("offline boundary")
	}
	status = 200
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	record, _ = revocation(id, other.Seed())
	if e = p.check(now); e == nil || e == revokedError {
		t.Fatal("false revocation")
	}
	record, _ = revocation(id, key.Seed())
	if p.check(now) != revokedError {
		t.Fatal("valid revocation ignored")
	}
	status = 404
	if p.check(now) != revokedError {
		t.Fatal("cached revocation ignored")
	}
}
func TestNativeProfiles(t *testing.T) {
	fixture := os.Getenv("AEGIS_PROFILE_FIXTURE")
	if fixture == "" {
		t.Skip("requires CMake aegis-chat-fixture")
	}
	pub, admin, _ := ed25519.GenerateKey(rand.Reader)
	setup := func(name string) (string, [][]byte) {
		file := filepath.Join(t.TempDir(), "profile.aegis")
		cmd := exec.Command(fixture, "create", file, name)
		cmd.Stdin = strings.NewReader(b64.EncodeToString(pub) + "\n" + b64.EncodeToString(admin.Seed()) + "\n")
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("profile creation: %s", b)
		}
		fields := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
		if len(fields) != 4 {
			t.Fatal("invalid fixture")
		}
		for i := 1; i < 4; i++ {
			fields[i], e = b64.DecodeString(string(fields[i]))
			if e != nil {
				t.Fatal(e)
			}
		}
		return file, fields
	}
	first, a := setup("Алиса")
	second, b := setup("Борис")
	oldHost, oldTokens := ghHost, clientSecrets
	defer func() { ghHost = oldHost; clientSecrets = oldTokens }()
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ioJSON(w, map[string]any{"content": b64.EncodeToString(a[3]), "size": len(a[3])})
	}))
	defer svc.Close()
	ghHost = svc.URL
	clientSecrets = tokens{"test", "test"}
	n, e := peer.NewAuthorized(b[1], b[2], pub, "127.0.0.1:0", contactCheck(pub))
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	cmd := exec.Command(fixture, "serve", first, "-")
	r, _ := cmd.StdoutPipe()
	w, _ := cmd.StdinPipe()
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer cmd.Process.Kill()
	lines := bufio.NewScanner(r)
	if !lines.Scan() || lines.Text() != "ready" {
		t.Fatal("native listener failed")
	}
	who, _, e := n.Locate(string(a[0]))
	if e != nil || who.Alias != "Алиса" {
		t.Fatal("signed discovery", who, e)
	}
	if e = n.SendTo(string(a[0]), "Привет от Бориса"); e != nil {
		t.Fatal(e)
	}
	fmt.Fprintf(w, "%s\n%s\n%s\n", n.Addr(), b[0], "Ответ от Алисы")
	w.Close()
	if !lines.Scan() {
		t.Fatal("native inbox")
	}
	plain, e := b64.DecodeString(lines.Text())
	if e != nil || !strings.Contains(string(plain), "Привет от Бориса") || !strings.Contains(string(plain), "Борис") {
		t.Fatal("native receipt")
	}
	if !strings.Contains(n.Pop(), "Ответ от Алисы") {
		t.Fatal("reply missing")
	}
	if e = cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	history, err := exec.Command(fixture, "history", first, "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	linesFromDisk := strings.Fields(string(history))
	if len(linesFromDisk) != 2 {
		t.Fatalf("want two restored messages, got %d", len(linesFromDisk))
	}
	for i, body := range []string{"Привет от Бориса", "Ответ от Алисы"} {
		v, err := b64.DecodeString(linesFromDisk[i])
		if err != nil || !strings.HasSuffix(string(v), "\n"+body) {
			t.Fatal("lost history after PIN unlock")
		}
	}
	for i := 1; i <= 5; i++ {
		out, e := exec.Command(fixture, "wrong", first, "-").CombinedOutput()
		label := "retained"
		if i == 5 {
			label = "cleared"
		}
		if e != nil || string(out) != label {
			t.Fatalf("attempt %d: %s", i, out)
		}
	}
	if _, e = os.Stat(first + ".history"); !os.IsNotExist(e) {
		t.Fatal("local history survived profile wipe", e)
	}
	if _, e = os.Stat(second); e != nil {
		t.Fatal("second profile affected")
	}
}
