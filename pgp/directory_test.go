package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Both operators first read exactly the same head. Git then accepts only its
// fast-forward successor, forcing the loser to re-read the winning name claim.
func TestConcurrentNameIssuance(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	authority, _, _ := root(key.Seed())
	authorityJSON, _ := json.Marshal(authority)
	trees := map[string]map[string]string{"tree0": {rootPath: string(authorityJSON)}}
	type commit struct{ parent, tree string }
	commits := map[string]commit{"base": {"", "tree0"}}
	var mu sync.Mutex
	head := "base"
	heads := 0
	barrier := make(chan struct{})
	token := tokens{"intake", "cert"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/repos/"+issued)
		if path == "/git/ref/heads/main" {
			mu.Lock()
			snap := head
			heads++
			n := heads
			if n == 2 {
				close(barrier)
			}
			mu.Unlock()
			if n <= 2 {
				select {
				case <-barrier:
				case <-time.After(4 * time.Second):
					t.Error("operators did not overlap")
				}
			}
			ioJSON(w, map[string]any{"object": map[string]string{"sha": snap}})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasPrefix(path, "/contents/"):
			ref := r.URL.Query().Get("ref")
			if ref == "main" {
				ref = head
			}
			content, ok := trees[commits[ref].tree][strings.TrimPrefix(path, "/contents/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			ioJSON(w, map[string]any{"content": b64.EncodeToString([]byte(content)), "size": len(content)})
		case strings.HasPrefix(path, "/git/commits/"):
			ioJSON(w, map[string]any{"tree": map[string]string{"sha": commits[strings.TrimPrefix(path, "/git/commits/")].tree}})
		case strings.HasPrefix(path, "/git/trees/"):
			rows := []gitEntry{}
			for k, v := range trees[strings.TrimPrefix(path, "/git/trees/")] {
				rows = append(rows, gitEntry{k, "blob", len(v)})
			}
			ioJSON(w, map[string]any{"tree": rows})
		case path == "/git/trees":
			var body struct {
				Base string `json:"base_tree"`
				Tree []struct{ Path, Content string }
			}
			json.NewDecoder(r.Body).Decode(&body)
			next := maps.Clone(trees[body.Base])
			for _, e := range body.Tree {
				next[e.Path] = e.Content
			}
			id := fmt.Sprint("tree", len(trees))
			trees[id] = next
			ioJSON(w, map[string]string{"sha": id})
		case path == "/git/commits":
			var body struct {
				Tree    string
				Parents []string
			}
			json.NewDecoder(r.Body).Decode(&body)
			id := fmt.Sprint("commit", len(commits))
			commits[id] = commit{body.Parents[0], body.Tree}
			ioJSON(w, map[string]string{"sha": id})
		case path == "/git/refs/heads/main" && r.Method == "PATCH":
			var body struct {
				SHA   string
				Force bool
			}
			json.NewDecoder(r.Body).Decode(&body)
			if body.Force {
				t.Error("forced update")
			}
			if commits[body.SHA].parent != head {
				w.WriteHeader(422)
				return
			}
			head = body.SHA
			ioJSON(w, map[string]string{})
		default:
			t.Errorf("unexpected %s %s", r.Method, path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := ghHost
	ghHost = server.URL
	defer func() { ghHost = old }()
	results := make(chan error, 2)
	for i, alias := range []string{" АЛИСА ", "Алиса"} {
		go func() {
			id := []string{"AAAAAAAAAAAA", "BBBBBBBBBBBB"}[i]
			results <- issueNamed(token, id, alias, []byte(id), key.Seed())
		}()
	}
	first, second := <-results, <-results
	if !((first == nil && errors.Is(second, nameTaken)) || (second == nil && errors.Is(first, nameTaken))) {
		t.Fatalf("expected one winner, got %v / %v", first, second)
	}
	who, err := lookupName(token.Certificates, "аЛиСа", pub)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	snapshot := maps.Clone(trees[commits[head].tree])
	mu.Unlock()
	if len(snapshot) != 4 || snapshot["devices/"+who+".asc"] != who {
		t.Fatal("certificate and indices not committed together")
	}
	if err = issueNamed(token, who, "алиса", []byte(who), key.Seed()); err != nil {
		t.Fatal("retry:", err)
	}
	record := []byte("encrypted intake fixture")
	if err = issueNamed(token, who, "алиса", []byte(who), key.Seed(), record); err != nil {
		t.Fatal("archive legacy record", err)
	}
	if err = issueNamed(token, who, "алиса", []byte(who), key.Seed(), []byte("retry")); err != nil {
		t.Fatal("retry archived record", err)
	}
	mu.Lock()
	entry := trees[commits[head].tree]["enrollments/"+who+".json"]
	mu.Unlock()
	if entry != string(record) {
		t.Fatal("first archived request was not retained")
	}
	foreign, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err = lookupName(token.Certificates, "Алиса", foreign); err == nil {
		t.Fatal("foreign issuer accepted")
	}
	a, _ := nameHash(" Е\u0308ва  С ")
	b, _ := nameHash("ёва с")
	if a != b {
		t.Fatal("canonical spellings differ")
	}
}
