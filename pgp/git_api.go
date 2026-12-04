package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/hkdf"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const intake = "norkxxx/ae1reg"
const issued = "norkxxx/a2cert"
const rootPath = "authority.json"

var errGitConnection = errors.New("GitHub connection failed")
var ghHost = "https://api.github.com"
var ghHTTP = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
var b64 = base64.StdEncoding

type tokens struct {
	Requests     string `json:"requests"`
	Certificates string `json:"certificates"`
}

var clientSecrets tokens

func adminTokens() (tokens, error) {
	exe, e := os.Executable()
	if e != nil {
		return tokens{}, e
	}
	var v tokens
	b, e := os.ReadFile(filepath.Join(filepath.Dir(exe), "config.json"))
	if e != nil {
		return v, errors.New("config.json missing")
	}
	e = json.Unmarshal(b, &v)
	if e != nil || v.Requests == "" || v.Certificates == "" {
		return v, errors.New("config.json needs requests and certificates tokens")
	}
	return v, nil
}

type statusError int

func (s statusError) Error() string { return fmt.Sprintf("GitHub HTTP %d", int(s)) }
func api(tok, repo, method, path string, body, output any) error {
	var in io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return e
		}
		in = bytes.NewReader(b)
	}
	req, e := http.NewRequest(method, ghHost+"/repos/"+repo+path, in)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("User-Agent", "Aegis-Messenger/0.3")
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, e := ghHTTP.Do(req)
	if e != nil {
		return errGitConnection
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return statusError(res.StatusCode)
	}
	if output == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(output)
}
func readFile(tok, repo, path, branch string) ([]byte, error) {
	var o struct {
		Content string
		Size    int
	}
	e := api(tok, repo, "GET", "/contents/"+path+"?ref="+url.QueryEscape(branch), nil, &o)
	if e != nil {
		return nil, e
	}
	if o.Size > 65536 {
		return nil, invalid
	}
	return b64.DecodeString(o.Content)
}
func create(tok, repo, path, branch string, b []byte) error {
	fields := map[string]string{"message": "Aegis " + path, "branch": branch, "content": b64.EncodeToString(b)}
	e := api(tok, repo, "PUT", "/contents/"+path, fields, nil)
	if e == statusError(404) || e == statusError(409) || e == statusError(422) {
		var repoInfo struct {
			Default string `json:"default_branch"`
		}
		var ref struct{ Object struct{ SHA string } }
		if api(tok, repo, "GET", "", nil, &repoInfo) == nil && repoInfo.Default == branch {
			absent := api(tok, repo, "GET", "/git/ref/heads/"+branch, nil, &ref)
			if absent == statusError(404) || absent == statusError(409) {
				delete(fields, "branch")
				e = api(tok, repo, "PUT", "/contents/"+path, fields, nil)
				if e == nil {
					return nil
				}
			}
		}
		old, err := readFile(tok, repo, path, branch)
		if err == nil && bytes.Equal(old, b) {
			return nil
		}
	}
	return e
}

type authority struct{ Root, Exchange, Signature []byte }

func root(seed []byte) (authority, []byte, error) {
	if len(seed) != 32 {
		return authority{}, nil, invalid
	}
	ed := ed25519.NewKeyFromSeed(seed)
	defer clear(ed)
	h := sha512.Sum512(seed)
	defer clear(h[:])
	sk, e := ecdh.X25519().NewPrivateKey(h[:32])
	if e != nil {
		return authority{}, nil, e
	}
	x := sk.PublicKey().Bytes()
	return authority{ed.Public().(ed25519.PublicKey), x, ed25519.Sign(ed, append([]byte("Aegis intake v1"), x...))}, sk.Bytes(), nil
}
func authorityAt(tok string) (authority, error) {
	var a authority
	b, e := readFile(tok, issued, rootPath, "main")
	if e != nil {
		return a, e
	}
	if json.Unmarshal(b, &a) != nil || len(a.Root) != 32 || len(a.Exchange) != 32 || !ed25519.Verify(a.Root, append([]byte("Aegis intake v1"), a.Exchange...), a.Signature) {
		return a, invalid
	}
	return a, nil
}
func intakeCipher(sk *ecdh.PrivateKey, pub []byte) (cipher.AEAD, error) {
	pk, e := ecdh.X25519().NewPublicKey(pub)
	if e != nil {
		return nil, e
	}
	ss, e := sk.ECDH(pk)
	if e != nil {
		return nil, e
	}
	defer clear(ss)
	key := make([]byte, 32)
	defer clear(key)
	_, e = io.ReadFull(hkdf.New(sha256.New, ss, nil, []byte("Aegis registration v1")), key)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}

type envelope struct{ Public, Nonce, Data []byte }

var validBranch = regexp.MustCompile("^incoming/([0-9]{7})-([0-9a-f]{24})$")
var validID = regexp.MustCompile("^[0-9A-HJKMNP-TV-Z]{12}$")

func filename(branch string) string {
	return "AEGIS-REG-ID" + validBranch.FindStringSubmatch(branch)[1]
}
func branchOf(req []byte) string {
	h := sha256.Sum256(req)
	return fmt.Sprintf("incoming/%07d-%x", binary.BigEndian.Uint32(h[:4])%10000000, h[4:16])
}
func submissionError(stage string, err error) error {
	var status statusError
	if errors.As(err, &status) {
		help := "Повторите проверку позже."
		switch status {
		case 401:
			help = "Проверьте срок действия клиентского токена."
		case 403:
			help = "Проверьте права токена и лимит запросов GitHub."
		case 404, 409:
			if stage == "a2cert/main/authority.json" || stage == "ae1reg/main" {
				help = "Администратору нужно проверить доступ к репозиторию и нажать «Настроить выдачу»."
			}
		}
		return fmt.Errorf("GitHub · %s · HTTP %d. %s", stage, int(status), help)
	}
	if errors.Is(err, errGitConnection) {
		return errors.New("GitHub · Нет соединения с api.github.com. Aegis повторит попытку.")
	}
	return fmt.Errorf("GitHub · %s. Не удалось обработать данные регистрации.", stage)
}

func publishRequest(req []byte) (a authority, e error) {
	stage := "a2cert/main/authority.json"
	defer func() {
		if e != nil {
			e = submissionError(stage, e)
		}
	}()
	t := clientSecrets
	a, e = authorityAt(t.Certificates)
	if e != nil {
		return a, e
	}
	branch := branchOf(req)
	file := filename(branch)
	// Publish a complete commit before the ref becomes visible to the admin.
	stage = "ae1reg/main"
	var base struct{ Object struct{ SHA string } }
	if e = api(t.Requests, intake, "GET", "/git/ref/heads/main", nil, &base); e != nil {
		return a, e
	}
	stage = "ae1reg/incoming"
	ephemeral, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return a, e
	}
	ae, e := intakeCipher(ephemeral, a.Exchange)
	if e != nil {
		return a, e
	}
	nonce := make([]byte, ae.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return a, e
	}
	env, _ := json.Marshal(envelope{ephemeral.PublicKey().Bytes(), nonce, ae.Seal(nil, nonce, req, []byte(branch))})
	var tree, commit struct{ SHA string }
	var parent struct{ Tree struct{ SHA string } }
	if e = api(t.Requests, intake, "GET", "/git/commits/"+base.Object.SHA, nil, &parent); e != nil {
		return a, e
	}
	if e = api(t.Requests, intake, "POST", "/git/trees", map[string]any{"base_tree": parent.Tree.SHA, "tree": []any{map[string]string{"path": file, "mode": "100644", "type": "blob", "content": string(env)}}}, &tree); e != nil {
		return a, e
	}
	if e = api(t.Requests, intake, "POST", "/git/commits", map[string]any{"message": file, "tree": tree.SHA, "parents": []string{base.Object.SHA}}, &commit); e != nil {
		return a, e
	}
	e = api(t.Requests, intake, "POST", "/git/refs", map[string]string{"ref": "refs/heads/" + branch, "sha": commit.SHA}, nil)
	if e == statusError(422) {
		_, e = readFile(t.Requests, intake, file, branch)
	}
	return a, e
}
func openRequest(t tokens, branch string, seed []byte) ([]byte, error) {
	_, raw, e := root(seed)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	return openRequestAt(t, branch, branch, raw)
}
func openRequestAt(t tokens, branch, ref string, raw []byte) ([]byte, error) {
	if !validBranch.MatchString(branch) {
		return nil, invalid
	}
	data, e := readFile(t.Requests, intake, filename(branch), ref)
	if e != nil {
		return nil, e
	}
	return decodeRequest(branch, data, raw)
}
func decodeRequest(branch string, data, raw []byte) ([]byte, error) {
	if !validBranch.MatchString(branch) {
		return nil, invalid
	}
	var v envelope
	if json.Unmarshal(data, &v) != nil {
		return nil, invalid
	}
	sk, e := ecdh.X25519().NewPrivateKey(raw)
	if e != nil {
		return nil, e
	}
	ae, e := intakeCipher(sk, v.Public)
	if e != nil || len(v.Nonce) != ae.NonceSize() {
		return nil, invalid
	}
	req, e := ae.Open(nil, v.Nonce, v.Data, []byte(branch))
	if e != nil || branchOf(req) != branch {
		return nil, invalid
	}
	return req, nil
}
func listRequests(t tokens) (string, error) {
	var items []string
	for p := 1; ; p++ {
		var refs []struct{ Name string }
		if e := api(t.Requests, intake, "GET", fmt.Sprintf("/branches?per_page=100&page=%d", p), nil, &refs); e != nil {
			return "", e
		}
		for _, r := range refs {
			if validBranch.MatchString(r.Name) {
				items = append(items, r.Name)
			}
		}
		if len(refs) < 100 {
			break
		}
		if len(items) > 1200 {
			return "", errors.New("too many pending requests")
		}
	}
	var devices []struct{ Name string }
	e := api(t.Certificates, issued, "GET", "/contents/devices?ref=main", nil, &devices)
	if e != nil && e != statusError(404) {
		return "", e
	}
	for _, d := range devices {
		if id, ok := strings.CutSuffix(d.Name, ".asc"); ok && validID.MatchString(id) {
			items = append(items, "device/"+id)
		}
	}
	return strings.Join(items, "\n"), nil
}
