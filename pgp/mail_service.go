package main

import (
	"aegis.local/pgp/mailbox"
	"aegis.local/pgp/peer"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sync/atomic"

	"os"
	"path/filepath"
	"sync"
	"time"
)

type mailAccess struct {
	ID           string
	Root, Digest []byte
	Last         int64
	Revoked      bool
}

func writeMailAccess(dir string, p *accessPolicy, id string) error {
	m := mailAccess{ID: id}
	if p != nil {
		cached, e := os.ReadFile(p.path)
		if e != nil || len(cached) != 40 {
			return expiredError
		}
		m.Root = p.root
		m.Digest = p.digest
		m.Last = int64(binary.BigEndian.Uint64(cached[:8]))
	}
	return mailbox.Save(filepath.Join(dir, "access"), m)
}

// The locked worker needs only public certificate metadata to enforce the existing lease.
func workerAccess(dir string) func(mailbox.Contact) bool {
	var mu sync.Mutex
	var last time.Time
	var ownOK bool
	var check peerCheck
	return func(c mailbox.Contact) bool {
		mu.Lock()
		defer mu.Unlock()
		var m mailAccess
		if mailbox.Read(filepath.Join(dir, "access"), &m) != nil || m.Revoked {
			return false
		}
		if len(m.Digest) == 0 {
			return true
		}
		now := time.Now()
		if now.Sub(last) > 30*time.Second {
			last = now
			ownOK = false
			data, e := readFile(clientSecrets.Certificates, issued, "devices/"+m.ID+".asc", "main")
			if e == nil {
				digest := sha256.Sum256(data)
				if isRevoked(m.ID, m.Root, data) || !bytes.Equal(digest[:], m.Digest) {
					m.Revoked = true
					mailbox.Save(filepath.Join(dir, "access"), m)
					return false
				}
				m.Last = now.Unix()
				if mailbox.Save(filepath.Join(dir, "access"), m) != nil {
					return false
				}
			}
			ownOK = m.Last > 0 && now.Unix() >= m.Last && now.Unix()-m.Last < 86400
		}
		if !ownOK {
			return false
		}
		if check == nil {
			check = peerCheck(contactCheck(m.Root))
		}
		return check(c.ID, c.Signing)
	}
}

type peerCheck func(string, []byte) bool

var mailGuard sync.Mutex
var service *mailbox.Worker
var noticeFile string

var mappingNetwork atomic.Value
var cancelMapping context.CancelFunc
var mappingStopped chan struct{}

func startMailService(dir, network string) error {
	mailGuard.Lock()
	defer mailGuard.Unlock()
	mappingNetwork.Store(network)
	if service != nil {
		return nil
	}
	w, e := mailbox.Start(dir, ":43119", "127.0.0.1:43122", nil, workerAccess(dir))
	if e != nil {
		return e
	}
	service = w
	ctx, cancel := context.WithCancel(context.Background())
	cancelMapping = cancel
	stopped := make(chan struct{})
	mappingStopped = stopped
	go func() {
		defer close(stopped)
		peer.MaintainInboxMapping(ctx, dir, func() string { return mappingNetwork.Load().(string) })
	}()
	return nil
}
func stopMailService() {
	mailGuard.Lock()
	defer mailGuard.Unlock()
	if service != nil {
		cancelMapping()
		<-mappingStopped
		service.Close()
		service = nil
	}
}
func nextMailAlert(dir string, includeID bool) string {
	mailGuard.Lock()
	defer mailGuard.Unlock()
	var text string
	noticeFile, text = mailbox.NextNotice(dir)
	if includeID && noticeFile != "" {
		return filepath.Base(noticeFile) + "\n" + text
	}
	return text
}
func ackMailAlert() {
	mailGuard.Lock()
	defer mailGuard.Unlock()
	if noticeFile != "" {
		os.Remove(noticeFile)
		noticeFile = ""
	}
}
