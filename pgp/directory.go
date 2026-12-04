package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var nameTaken = errors.New("Имя уже занято. Выберите другое имя.")
var unknownContact = errors.New("Пользователь не найден.")

func reservedID(s string) bool {
	return validID.MatchString(strings.ToUpper(strings.TrimSpace(norm.NFKC.String(s))))
}
func nameHash(alias string) (string, error) {
	if !utf8.ValidString(alias) || len(alias) > 64 {
		return "", invalid
	}
	for _, r := range alias {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return "", errors.New("Недопустимый символ в имени")
		}
	}
	normal := cases.Fold().String(norm.NFKC.String(alias))
	normal = strings.Join(strings.Fields(normal), " ")
	if normal == "" {
		return "", errors.New("Введите имя пользователя")
	}
	h := sha256.Sum256([]byte("Aegis username v1\n" + normal))
	return hex.EncodeToString(h[:]), nil
}
func namePath(h string) string      { return "names/" + h + ".txt" }
func nameProof(h, id string) []byte { return []byte("AEGIS-NAME-1\n" + h + "\n" + id + "\n") }
func owner(data []byte, h string, root []byte) (string, error) {
	f := strings.Fields(string(data))
	if len(f) != 2 || !validID.MatchString(f[0]) || len(root) != 32 {
		return "", invalid
	}
	sig, e := b64.DecodeString(f[1])
	if e != nil || !ed25519.Verify(root, nameProof(h, f[0]), sig) {
		return "", invalid
	}
	return f[0], nil
}
func optionalFile(tok, path, ref string) ([]byte, error) {
	data, e := readFile(tok, issued, path, ref)
	if e == statusError(404) {
		return nil, nil
	}
	return data, e
}
func lookupName(tok, alias string, root []byte) (string, error) {
	h, e := nameHash(alias)
	if e != nil {
		return "", e
	}
	b, e := optionalFile(tok, namePath(h), "main")
	if e != nil {
		return "", e
	}
	if b == nil {
		return "", unknownContact
	}
	return owner(b, h, root)
}

type gitEntry struct {
	Path, Type string
	Size       int
}

func issueNamed(t tokens, id, alias string, envelope, seed []byte, archive ...[]byte) error {
	if !validID.MatchString(id) || len(seed) != 32 {
		return invalid
	}
	h, e := nameHash(alias)
	if e != nil {
		return e
	}
	if reservedID(alias) && alias != id {
		return errors.New("Имя совпадает с форматом ID. Выберите другое имя.")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	authority, e := authorityAt(t.Certificates)
	if e != nil {
		return e
	}
	if !bytes.Equal(authority.Root, key.Public().(ed25519.PublicKey)) {
		return invalid
	}
	claim := []byte(id + " " + b64.EncodeToString(ed25519.Sign(key, nameProof(h, id))))
	for attempt := 0; attempt < 5; attempt++ {
		e = issueSnapshot(t.Certificates, id, h, envelope, claim, authority.Root, archive...)
		if e != statusError(409) && e != statusError(422) {
			return e
		}
	}
	return errors.New("Реестр изменился. Обновите список и повторите выдачу.")
}
func issueSnapshot(tok, id, h string, envelope, claim, root []byte, archive ...[]byte) error {
	var head struct{ Object struct{ SHA string } }
	if e := api(tok, issued, "GET", "/git/ref/heads/main", nil, &head); e != nil {
		return e
	}
	var commit struct{ Tree struct{ SHA string } }
	if e := api(tok, issued, "GET", "/git/commits/"+head.Object.SHA, nil, &commit); e != nil {
		return e
	}
	var tree struct {
		Tree      []gitEntry
		Truncated bool
	}
	if e := api(tok, issued, "GET", "/git/trees/"+commit.Tree.SHA+"?recursive=1", nil, &tree); e != nil {
		return e
	}
	if tree.Truncated {
		return errors.New("Неполный список устройств")
	}
	paths := map[string]gitEntry{}
	for _, p := range tree.Tree {
		paths[p.Path] = p
	}
	certPath := "devices/" + id + ".asc"
	ownerPath := "owners/" + id + ".txt"
	if _, ok := paths[namePath(h)]; ok {
		data, e := readFile(tok, issued, namePath(h), head.Object.SHA)
		if e != nil {
			return e
		}
		who, e := owner(data, h, root)
		if e != nil {
			return e
		}
		if who != id {
			return nameTaken
		}
	}
	if _, ok := paths[ownerPath]; ok {
		data, e := readFile(tok, issued, ownerPath, head.Object.SHA)
		if e != nil {
			return e
		}
		if string(data) != h {
			return errors.New("На устройство уже выдано другое имя")
		}
	}
	existing := false
	if _, ok := paths[certPath]; ok {
		existing = true
		old, e := readFile(tok, issued, certPath, head.Object.SHA)
		if e != nil {
			return e
		}
		if isRevoked(id, root, old) {
			return revokedError
		}
		if !bytes.Equal(old, envelope) {
			return errors.New("Сертификат изменился. Откройте заявку повторно.")
		}
	} else {
		for _, p := range tree.Tree {
			if p.Type != "blob" || !strings.HasPrefix(p.Path, "devices/") {
				continue
			}
			other := strings.TrimSuffix(strings.TrimPrefix(p.Path, "devices/"), ".asc")
			if !validID.MatchString(other) {
				continue
			}
			if _, indexed := paths["owners/"+other+".txt"]; !indexed {
				if p.Size < 200 {
					raw, err := readFile(tok, issued, p.Path, head.Object.SHA)
					if err != nil {
						return err
					}
					if isRevoked(other, root, raw) {
						continue
					}
				}
				return fmt.Errorf("Сначала откройте прежнюю заявку устройства %s и закрепите имя", other)
			}
		}
	}
	historyPath := "enrollments/" + id + ".json"
	_, hasHistory := paths[historyPath]
	saveHistory := len(archive) > 0 && !hasHistory
	if _, o := paths[ownerPath]; o && existing && !saveHistory {
		if _, ok := paths[namePath(h)]; ok {
			return nil
		}
	}
	entries := []map[string]string{}
	add := func(path, content string) {
		entries = append(entries, map[string]string{"path": path, "mode": "100644", "type": "blob", "content": content})
	}
	add(namePath(h), string(claim))
	add(ownerPath, h)
	if saveHistory {
		add(historyPath, string(archive[0]))
	}
	if !existing {
		add(certPath, string(envelope))
	}
	var nextTree, nextCommit struct{ SHA string }
	if e := api(tok, issued, "POST", "/git/trees", map[string]any{"base_tree": commit.Tree.SHA, "tree": entries}, &nextTree); e != nil {
		return e
	}
	if e := api(tok, issued, "POST", "/git/commits", map[string]any{"parents": []string{head.Object.SHA}, "message": "Enroll " + id, "tree": nextTree.SHA}, &nextCommit); e != nil {
		return e
	}
	return api(tok, issued, "PATCH", "/git/refs/heads/"+url.PathEscape("main"), map[string]any{"sha": nextCommit.SHA, "force": false}, nil)
}
