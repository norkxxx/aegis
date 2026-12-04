package main

import (
	"aegis.local/pgp/peer"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

func approvesContact(data []byte, id, tag string, root []byte) bool {
	const header = "-----BEGIN PGP MESSAGE-----\n"
	line, rest, ok := strings.Cut(strings.TrimPrefix(string(data), header), "\n")
	fields := strings.Fields(line)
	if !ok || !bytes.HasPrefix(data, []byte(header)) || len(fields) != 5 || fields[0] != "Comment:" || fields[1] != "Aegis-V1" || fields[2] != tag || fields[3] != id {
		return false
	}
	sig, err := b64.DecodeString(fields[4])
	return err == nil && ed25519.Verify(root, []byte("AEGIS-MAIL-ENVELOPE-1\n"+tag+"\n"+id+"\n"+header+rest), sig)
}

type contactEntry struct {
	seen    time.Time
	revoked bool
}

func contactCheck(root []byte) peer.Authorize {
	issuer := bytes.Clone(root)
	var mu sync.Mutex
	entries := map[string]contactEntry{}
	return func(id string, pub []byte) bool {
		sum := sha256.Sum256(pub)
		tag := hex.EncodeToString(sum[:20])
		key := id + "/" + tag
		mu.Lock()
		entry, ok := entries[key]
		mu.Unlock()
		age := time.Since(entry.seen)
		if entry.revoked {
			return false
		}
		if ok && age >= 0 && age < 30*time.Second {
			return true
		}
		b, e := readFile(clientSecrets.Certificates, issued, "devices/"+id+".asc", "main")
		if e != nil {
			return ok && age >= 0 && age < 24*time.Hour
		}
		revoked := isRevoked(id, issuer, b)
		if !revoked && !approvesContact(b, id, tag, issuer) {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if entries[key].revoked {
			return false
		}
		if !ok && len(entries) >= 1024 {
			for k, v := range entries {
				if !v.revoked {
					delete(entries, k)
					break
				}
			}
			if len(entries) >= 1024 {
				return false
			}
		}
		entries[key] = contactEntry{time.Now(), revoked}
		return !revoked
	}
}
