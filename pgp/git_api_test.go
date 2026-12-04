package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEncryptedGitIntake(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	a, _, _ := root(key.Seed())
	doc, _ := json.Marshal(a)
	req := []byte("signed request with private alias")
	branch := branchOf(req)
	var blob []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.Contains(path, "/a2cert/") && r.Header.Get("Authorization") != "Bearer readonly" {
			t.Error("wrong credential")
		}
		switch {
		case strings.HasSuffix(path, rootPath):
			json.NewEncoder(w).Encode(map[string]any{"content": b64.EncodeToString(doc), "size": len(doc)})
		case strings.HasSuffix(path, "/git/ref/heads/main"):
			ioJSON(w, map[string]any{"object": map[string]string{"sha": strings.Repeat("3", 64)}})
		case strings.Contains(path, "/git/commits/"):
			ioJSON(w, map[string]any{"tree": map[string]string{"sha": strings.Repeat("4", 64)}})
		case strings.HasSuffix(path, "/git/trees"):
			var tree struct{ Tree []struct{ Content string } }
			json.NewDecoder(r.Body).Decode(&tree)
			blob = []byte(tree.Tree[0].Content)
			ioJSON(w, map[string]string{"sha": strings.Repeat("5", 64)})
		case strings.HasSuffix(path, "/git/commits"):
			ioJSON(w, map[string]string{"sha": strings.Repeat("6", 64)})
		case strings.HasSuffix(path, "/git/refs"):
			var ref struct{ Ref string }
			json.NewDecoder(r.Body).Decode(&ref)
			if ref.Ref != "refs/heads/"+branch {
				t.Error("incorrect ref")
			}
			w.WriteHeader(201)
		case strings.HasSuffix(path, filename(branch)):
			ioJSON(w, map[string]any{"content": b64.EncodeToString(blob), "size": len(blob)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	oldhost, oldtokens := ghHost, clientSecrets
	defer func() { ghHost = oldhost; clientSecrets = oldtokens }()
	ghHost = server.URL
	clientSecrets = tokens{"writer", "readonly"}
	if _, e := publishRequest(req); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(blob, req) {
		t.Fatal("request exposed")
	}
	out, e := openRequest(clientSecrets, branch, key.Seed())
	if e != nil || !bytes.Equal(out, req) {
		t.Fatal("decrypt", e)
	}
	history, err := archiveForIssue(clientSecrets, branch, key.Seed())
	if err != nil || bytes.Contains(history, req) {
		t.Fatal("encrypted enrollment history", err)
	}
	_, reader, _ := root(key.Seed())
	saved, err := openArchive(history, reader)
	if err != nil || !bytes.Equal(saved, req) {
		t.Fatal("archived request", err)
	}
	swapped := bytes.Replace(history, []byte(branch), []byte(branchOf([]byte("other"))), 1)
	if _, err = openArchive(swapped, reader); err == nil {
		t.Fatal("accepted swapped archival record")
	}
	if _, err = openArchive(history, make([]byte, 32)); err == nil {
		t.Fatal("accepted wrong archive key")
	}
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	if _, e = openRequest(clientSecrets, branch, foreign.Seed()); e == nil {
		t.Fatal("foreign key")
	}
}
func ioJSON(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }

func TestUnconfiguredRegistration(t *testing.T) {
	calls := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/a2cert/contents/authority.json") {
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(404)
	}))
	defer s.Close()
	oldHost, oldTokens := ghHost, clientSecrets
	defer func() { ghHost = oldHost; clientSecrets = oldTokens }()
	ghHost = s.URL
	clientSecrets = tokens{"test", "test"}
	_, err := publishRequest([]byte("registration"))
	if err == nil || !strings.Contains(err.Error(), "a2cert/main/authority.json · HTTP 404") || !strings.Contains(err.Error(), "Настроить выдачу") || calls != 1 {
		t.Fatalf("calls=%d, error=%v", calls, err)
	}
	for _, c := range []struct {
		err  error
		want string
	}{{statusError(409), "Настроить выдачу"}, {statusError(403), "права"}, {statusError(401), "токена"}, {errGitConnection, "Нет соединения"}} {
		if got := submissionError("ae1reg/main", c.err).Error(); !strings.Contains(got, c.want) {
			t.Errorf("unexpected diagnostic: %s", got)
		}
	}
}
