package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminIndex(t *testing.T) {
	branch := branchOf([]byte("Заявка"))
	id := "AAAAAAAAAAAA"
	ref := strings.Repeat("a", 64)
	blob := strings.Repeat("b", 40)
	truncated := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.Method != "GET" {
			t.Error("unexpected write")
		}
		if strings.HasPrefix(path, "/repos/"+intake+"/") {
			if r.Header.Get("Authorization") != "Bearer requests" || !strings.HasSuffix(path, "/branches") {
				t.Error("unexpected intake access")
			}
			if r.URL.Query().Get("page") == "1" {
				ioJSON(w, make([]map[string]any, 100))
				return
			}
			ioJSON(w, []map[string]any{{"name": branch, "commit": map[string]string{"sha": ref}}})
			return
		}
		if r.Header.Get("Authorization") != "Bearer certificates" {
			t.Error("unexpected certificate access")
		}
		switch {
		case strings.HasSuffix(path, "/git/ref/heads/main"):
			ioJSON(w, map[string]any{"object": map[string]string{"sha": ref}})
		case strings.HasSuffix(path, "/git/commits/"+ref):
			ioJSON(w, map[string]any{"tree": map[string]string{"sha": blob}})
		case strings.HasSuffix(path, "/git/trees/"+blob):
			ioJSON(w, map[string]any{"truncated": truncated, "tree": []map[string]string{
				{"path": "devices/" + id + ".asc", "type": "blob", "sha": blob}, {"path": "owners/" + id + ".txt", "type": "blob", "sha": ref},
				{"path": "enrollments/" + id + ".json", "type": "blob", "sha": blob}, {"path": "devices/invalid.asc", "type": "blob", "sha": "ignored"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	prev := ghHost
	ghHost = server.URL
	defer func() { ghHost = prev }()
	got, err := adminIndex(tokens{"requests", "certificates"})
	if err != nil || string(got) != "device/"+id+" "+ref+" "+blob+" "+ref+" "+blob+"\n"+branch+" "+ref {
		t.Fatalf("index %q err %v", got, err)
	}
	truncated = true
	if _, err = adminIndex(tokens{"requests", "certificates"}); err == nil {
		t.Fatal("truncated registry accepted")
	}
}
