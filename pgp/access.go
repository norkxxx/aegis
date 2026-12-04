package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"time"
)

var revokedError = errors.New("access revoked")
var expiredError = errors.New("access check required")

func revocation(id string, seed []byte) ([]byte, error) {
	if !validID.MatchString(id) || len(seed) != 32 {
		return nil, invalid
	}
	k := ed25519.NewKeyFromSeed(seed)
	defer clear(k)
	payload := []byte("AEGIS-REVOKED-V1\n" + id + "\n")
	return append(payload, ed25519.Sign(k, payload)...), nil
}
func isRevoked(id string, root, record []byte) bool {
	prefix := []byte("AEGIS-REVOKED-V1\n" + id + "\n")
	return len(root) == 32 && len(record) == len(prefix)+64 && bytes.HasPrefix(record, prefix) && ed25519.Verify(root, prefix, record[len(prefix):])
}
func replaceRecord(t tokens, id string, seed []byte) error {
	authority, e := authorityAt(t.Certificates)
	if e != nil {
		return e
	}
	if len(seed) != 32 || !bytes.Equal(authority.Root, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) {
		return invalid
	}
	data, e := revocation(id, seed)
	if e != nil {
		return e
	}
	path := "/contents/devices/" + id + ".asc"
	var current struct{ SHA, Content string }
	if e = api(t.Certificates, issued, "GET", path+"?ref=main", nil, &current); e != nil {
		return e
	}
	old, e := b64.DecodeString(current.Content)
	if e != nil {
		return e
	}
	if bytes.Equal(old, data) {
		return nil
	}
	return api(t.Certificates, issued, "PUT", path, map[string]string{"branch": "main", "sha": current.SHA, "message": "Revoke " + id, "content": b64.EncodeToString(data)}, nil)
}

type accessPolicy struct {
	id, path          string
	root, digest, key []byte
}

func policy(id string, root, seed, packed []byte) (*accessPolicy, error) {
	if len(packed) <= 32 || !validID.MatchString(id) || len(root) != 32 || len(seed) != 32 {
		return nil, invalid
	}
	m := hmac.New(sha256.New, seed)
	m.Write([]byte("Aegis status cache v1"))
	m.Write(root)
	m.Write(packed[:32])
	return &accessPolicy{id, string(packed[32:]) + ".access", bytes.Clone(root), bytes.Clone(packed[:32]), m.Sum(nil)}, nil
}
func (p *accessPolicy) save(data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(p.path), ".aegis-status-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), p.path)
}
func (p *accessPolicy) stamp(t int64) []byte {
	data := make([]byte, 8)
	binary.BigEndian.PutUint64(data, uint64(t))
	m := hmac.New(sha256.New, p.key)
	m.Write(data)
	return append(data, m.Sum(nil)...)
}
func (p *accessPolicy) check(now time.Time) error {
	cached, _ := os.ReadFile(p.path)
	if isRevoked(p.id, p.root, cached) {
		return revokedError
	}
	current, err := readFile(clientSecrets.Certificates, issued, "devices/"+p.id+".asc", "main")
	if err == nil {
		if isRevoked(p.id, p.root, current) {
			if e := p.save(current); e != nil {
				return e
			}
			return revokedError
		}
		sum := sha256.Sum256(current)
		if !bytes.Equal(sum[:], p.digest) {
			return errors.New("certificate changed")
		}
		return p.save(p.stamp(now.Unix()))
	}
	if len(cached) == 40 {
		last := int64(binary.BigEndian.Uint64(cached[:8]))
		age := now.Unix() - last
		if last > 0 && age >= 0 && age < 86400 && hmac.Equal(cached, p.stamp(last)) {
			return nil
		}
	}
	return expiredError
}
