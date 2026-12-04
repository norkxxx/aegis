package main

import "C"
import (
	"aegis.local/pgp/peer"
	"bytes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"
)

//go:embed client-credentials.json
var secrets []byte

func init() {
	if json.Unmarshal(secrets, &clientSecrets) != nil {
		panic("client credentials format")
	}
}

var guard sync.Mutex
var node *peer.Node
var sessionRoot []byte
var watchStop chan struct{}
var stoppedReason error

func stopLocked() {
	if watchStop != nil {
		close(watchStop)
		watchStop = nil
	}
	if node != nil {
		node.Close()
		sessionRoot = nil
		node = nil
	}
}
func monitor(p *accessPolicy, n *peer.Node, done chan struct{}) {
	defer clear(p.key)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if err := p.check(time.Now()); err != nil {
				guard.Lock()
				if node == n {
					stopLocked()
					stoppedReason = err
				}
				guard.Unlock()
				return
			}
		}
	}
}

func localAddresses() string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, v := range addrs {
		ip, _, e := net.ParseCIDR(v.String())
		if e == nil && ip.To4() != nil && !ip.IsLoopback() {
			out = append(out, ip.String()+":43119")
		}
	}
	sort.Strings(out)
	if len(out) > 0 {
		return out[0]
	}
	return ""
}
func operate(op string, a [][]byte) ([]byte, error) {
	switch op {
	case "inbox-start":
		if len(a) < 1 || len(a) > 2 {
			return nil, invalid
		}
		var network string
		if len(a) == 2 {
			network = string(a[1])
		}
		return nil, startMailService(string(a[0]), network)
	case "inbox-stop":
		stopMailService()
		return nil, nil
	case "inbox-alert", "inbox-alert-event":
		if len(a) != 1 {
			return nil, invalid
		}
		return []byte(nextMailAlert(string(a[0]), op == "inbox-alert-event")), nil
	case "inbox-notified":
		ackMailAlert()
		return nil, nil
	case "start", "start-local":
		guard.Lock()
		defer guard.Unlock()
		stopLocked()
		stoppedReason = nil
		var access *accessPolicy
		var path string
		if op == "start-local" {
			path = string(a[3])
		}
		if op == "start" && len(a) >= 4 {
			who, e := peer.Certified(a[0], a[1], a[2])
			if e != nil {
				return nil, e
			}
			if len(a[3]) <= 32 {
				return nil, invalid
			}
			path = string(a[3][32:])
			access, e = policy(who.Device, a[2], a[0], a[3])
			if e != nil {
				return nil, e
			}
			if e = access.check(time.Now()); e != nil {
				clear(access.key)
				return nil, e
			}
		}
		var authorized peer.Authorize
		if access != nil {
			authorized = contactCheck(a[2])
		}
		var n *peer.Node
		var e error
		if len(a) == 6 {
			dir := string(a[5])
			who, err := peer.Certified(a[0], a[1], a[2])
			if err != nil {
				return nil, err
			}
			if err = writeMailAccess(dir, access, who.Device); err != nil {
				return nil, err
			}
			n, e = peer.NewMailboxProfile(a[0], a[1], a[2], "127.0.0.1:43122", authorized, path, dir, a[4], "43119")
		} else {
			n, e = peer.NewProfile(a[0], a[1], a[2], ":43119", authorized, path)
		}
		if e == nil {
			if err := n.EnableDiscovery(); err != nil {
				if access != nil {
					clear(access.key)
				}
				n.Close()
				return nil, err
			}
			sessionRoot = bytes.Clone(a[2])
			node = n
			if access != nil {
				watchStop = make(chan struct{})
				go monitor(access, n, watchStop)
			}
		} else if access != nil {
			clear(access.key)
		}
		return []byte(localAddresses()), e
	case "stop":
		guard.Lock()
		defer guard.Unlock()
		stopLocked()
		return nil, nil
	case "session":
		guard.Lock()
		defer guard.Unlock()
		if stoppedReason != nil {
			return nil, stoppedReason
		}
		if node != nil {
			return []byte("running"), nil
		}
		return nil, nil
	case "find", "deliver", "send", "pop", "timeline", "invite", "channel", "route-status", "voice-dial", "voice-state", "voice-answer", "voice-end", "voice-pcm", "ring", "forget-chat", "block-chat":
		guard.Lock()
		n := node
		issuer := bytes.Clone(sessionRoot)
		guard.Unlock()
		if n == nil {
			return nil, errors.New("chat locked")
		}
		switch op {
		case "route-status":
			return []byte(n.MappingStatus()), nil
		case "voice-state":
			return []byte(n.VoiceStatus()), nil
		case "voice-dial", "voice-answer", "voice-end", "voice-pcm":
			if len(a) != 1 {
				return nil, invalid
			}
			switch op {
			case "voice-dial":
				return nil, n.DialVoice(string(a[0]))
			case "voice-pcm":
				return n.VoicePCM(a[0])
			default:
				return nil, n.VoiceAction(string(a[0]), op == "voice-answer")
			}
		}
		if op == "ring" {
			if len(a) != 1 {
				return nil, invalid
			}
			return nil, n.Ring(string(a[0]))
		}
		if op == "channel" {
			if len(a) != 1 {
				return nil, invalid
			}
			return []byte(n.DialogStatus(string(a[0]))), nil
		}
		if op == "forget-chat" || op == "block-chat" {
			if len(a) != 1 {
				return nil, invalid
			}
			return nil, n.RevokeChat(string(a[0]), op == "block-chat")
		}
		if op == "timeline" {
			v, e := n.Timeline()
			return []byte(v), e
		}
		if op == "invite" {
			v, e := n.Invite(string(a[0]))
			return []byte(v), e
		}
		if op == "find" {
			query := strings.TrimSpace(string(a[0]))
			if strings.HasPrefix(query, peer.InvitePrefix) {
				who, e := n.Join(query)
				if e != nil {
					return nil, e
				}
				return n.ContactResult(who, true)
			}
			id := strings.ToUpper(query)
			if !validID.MatchString(id) {
				var err error
				id, err = lookupName(clientSecrets.Certificates, query, issuer)
				if err != nil {
					return nil, err
				}
			}
			if id == n.Device() {
				return nil, errors.New("Это ваш профиль")
			}
			who, _, err := n.Locate(id)
			if err == nil {
				return n.ContactResult(who, true)
			}
			if !errors.Is(err, peer.Unreachable) {
				return nil, err
			}
			raw, e := optionalFile(clientSecrets.Certificates, "devices/"+id+".asc", "main")
			if e != nil {
				return nil, e
			}
			if raw == nil || isRevoked(id, issuer, raw) {
				return nil, unknownContact
			}
			// Auto-invite: the user found this contact by name/ID, so queue our
			// signed invitation for delivery over the first sealed link. The
			// invite rides the same durable encrypted key-store as messages and
			// is verified end-to-end (Ed25519 + pinned certificate) on receipt.
			if inv, e := n.Invite(""); e == nil {
				_ = n.QueueInvite(id, inv)
			}
			return n.ContactResult(peer.Identity{Device: id, Alias: query}, false)
		}
		if op == "deliver" {
			return nil, n.Enqueue(string(a[0]), string(a[1]))
		}
		if op == "pop" {
			return []byte(n.Pop()), nil
		}
		return nil, n.Send(string(a[0]), string(a[1]), string(a[2]))
	case "namekey":
		h, e := nameHash(string(a[0]))
		if len(a) == 2 && reservedID(string(a[0])) {
			return nil, errors.New("Имя совпадает с форматом ID. Выберите другое имя.")
		}
		return []byte(h), e
	case "name-conflict":
		h := string(a[0])
		if len(h) != 64 || !validID.Match(a[1]) {
			return nil, invalid
		}
		if _, e := hex.DecodeString(h); e != nil {
			return nil, invalid
		}
		record, e := optionalFile(clientSecrets.Certificates, namePath(h), "main")
		if e != nil || record == nil {
			return nil, e
		}
		id, e := owner(record, h, a[2])
		if e != nil {
			return nil, e
		}
		if id != string(a[1]) {
			return []byte("taken"), nil
		}
		return nil, nil
	case "submit":
		auth, e := publishRequest(a[0])
		return []byte("GIT1 " + b64.EncodeToString(auth.Root)), e
	case "pickup":
		if !validID.Match(a[0]) {
			return nil, invalid
		}
		b, e := readFile(clientSecrets.Certificates, issued, "devices/"+string(a[0])+".asc", "main")
		if e == statusError(404) {
			return []byte("pending\n"), nil
		}
		return b, e
	}
	t, e := adminTokens()
	if e != nil {
		return nil, e
	}
	switch op {
	case "setup":
		auth, priv, e := root(a[0])
		defer clear(priv)
		if e != nil {
			return nil, e
		}
		data, e := json.Marshal(auth)
		if e != nil {
			return nil, e
		}
		if e = create(t.Certificates, issued, rootPath, "main", data); e != nil {
			return nil, e
		}
		var ref struct{ Object struct{ SHA string } }
		if e = api(t.Requests, intake, "GET", "/git/ref/heads/main", nil, &ref); e == nil {
			return nil, nil
		} else if e != statusError(404) && e != statusError(409) {
			return nil, e
		}
		return nil, create(t.Requests, intake, "README.md", "main", []byte("# Aegis registration\n"))
	case "admin-pickup":
		if len(a) != 1 || !validID.Match(a[0]) {
			return nil, invalid
		}
		b, err := optionalFile(t.Certificates, "devices/"+string(a[0])+".asc", "main")
		if err == nil && b == nil {
			return []byte("pending\n"), nil
		}
		return b, err
	case "admin-index":
		return adminIndex(t)
	case "view-key":
		if len(a) != 1 {
			return nil, invalid
		}
		_, key, err := root(a[0])
		return key, err
	case "view-request":
		if len(a) != 3 || !gitObject.Match(a[1]) {
			return nil, invalid
		}
		return openRequestAt(t, string(a[0]), string(a[1]), a[2])
	case "admin-record":
		if len(a) != 3 || !validID.Match(a[0]) || !gitObject.Match(a[1]) || len(a[2]) != 32 {
			return nil, invalid
		}
		body, err := readFile(t.Certificates, issued, "devices/"+string(a[0])+".asc", string(a[1]))
		if err == nil && isRevoked(string(a[0]), a[2], body) {
			return []byte("revoked"), nil
		}
		return body, err
	case "admin-history":
		if len(a) != 3 || !validID.Match(a[0]) || !gitObject.Match(a[1]) {
			return nil, invalid
		}
		b, err := readFile(t.Certificates, issued, "enrollments/"+string(a[0])+".json", string(a[1]))
		if err != nil {
			return nil, err
		}
		return openArchive(b, a[2])
	case "admin-owner":
		if len(a) != 2 || !validID.Match(a[0]) || !gitObject.Match(a[1]) {
			return nil, invalid
		}
		return readFile(t.Certificates, issued, "owners/"+string(a[0])+".txt", string(a[1]))
	case "list":
		s, e := listRequests(t)
		return []byte(s), e
	case "read":
		return openRequest(t, string(a[0]), a[1])
	case "revoke":
		return nil, replaceRecord(t, string(a[0]), a[1])
	case "issue":
		if !validID.Match(a[0]) {
			return nil, invalid
		}
		if len(a) == 5 {
			record, err := archiveForIssue(t, string(a[4]), a[3])
			if err != nil {
				return nil, err
			}
			return nil, issueNamed(t, string(a[0]), string(a[2]), a[1], a[3], record)
		}
		return nil, issueNamed(t, string(a[0]), string(a[2]), a[1], a[3])
	}
	return nil, invalid
}

//export aegis_op
func aegis_op(input *C.uchar, size C.int, out *C.uchar, limit C.int) (rc C.int) {
	defer func() {
		if recover() != nil {
			rc = -1
		}
	}()
	if size <= 0 || size > 131072 || limit <= 0 {
		return -1
	}
	r := bytes.NewReader(unsafe.Slice((*byte)(unsafe.Pointer(input)), int(size)))
	name, e := peer.Field(r, 24)
	if e != nil {
		return -1
	}
	var a [][]byte
	for r.Len() != 0 {
		b, e := peer.Field(r, 65536)
		if e != nil || len(a) >= 6 {
			return -1
		}
		a = append(a, b)
		defer clear(b)
	}
	val, e := operate(string(name), a)
	if e != nil {
		val = []byte(e.Error())
	}
	if len(val) >= int(limit) {
		return -1
	}
	dest := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(limit))
	copy(dest, val)
	if e != nil {
		return -C.int(len(val)) - 2
	}
	return C.int(len(val))
}
