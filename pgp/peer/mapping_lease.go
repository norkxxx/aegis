package peer

import (
	"context"
	"encoding/hex"
	"net/netip"
	"path/filepath"
	"time"

	"aegis.local/pgp/mailbox"
)

const mappingConfig = "mapping-request"
const mappingResult = "mapping-status"
const inboxPort uint16 = ChatPort

// The foreground writes the user's most recent invitation. Only the receiver
// owning the listening socket writes the renewal result. Revisions prevent a
// late reply to an old request from replacing a newly advertised endpoint.
type mappingIntent struct {
	Revision, Gateway string
	Endpoint          netip.AddrPort
	Expires           time.Time
}
type mappingStatus struct {
	Revision string
	Endpoint netip.AddrPort
	Expires  time.Time
	Away     bool
}

func rememberMapping(dir, gateway string, grant portGrant) error {
	nonce, err := randomBytes(16)
	if err != nil {
		return err
	}
	return mailbox.Save(filepath.Join(dir, mappingConfig), mappingIntent{
		Revision: hex.EncodeToString(nonce), Gateway: gateway, Endpoint: grant.Endpoint,
		Expires: time.Now().Add(grant.Lifetime),
	})
}
func readMapping(dir string) (mappingIntent, bool) {
	var req mappingIntent
	err := mailbox.Read(filepath.Join(dir, mappingConfig), &req)
	ip, e := netip.ParseAddr(req.Gateway)
	return req, err == nil && e == nil && ip.Is4() && ip.IsPrivate() && len(req.Revision) == 32 &&
		req.Endpoint.IsValid() && req.Endpoint.Port() != 0 && publicIP(req.Endpoint.Addr())
}
func currentGrant(dir string, req mappingIntent) mappingStatus {
	var s mappingStatus
	if mailbox.Read(filepath.Join(dir, mappingResult), &s) == nil && s.Revision == req.Revision &&
		s.Endpoint.IsValid() && s.Endpoint.Port() != 0 && publicIP(s.Endpoint.Addr()) {
		return s
	}
	return mappingStatus{Revision: req.Revision, Endpoint: req.Endpoint, Expires: req.Expires}
}
func preferredMappingPort(dir, gw string, fallback uint16) uint16 {
	if req, ok := readMapping(dir); ok && gw == req.Gateway {
		return currentGrant(dir, req).Endpoint.Port()
	}
	return fallback
}
func (n *Node) MappingStatus() string {
	if n.mail == nil {
		return ""
	}
	req, ok := readMapping(n.mail.dir)
	if !ok {
		return ""
	}
	s := currentGrant(n.mail.dir, req)
	switch {
	case s.Away:
		return "Сеть изменилась. Для подключения в этой сети создайте приглашение."
	case !time.Now().Before(s.Expires):
		return "Роутер пока не подтвердил продление порта"
	case s.Endpoint != req.Endpoint:
		return "Роутер изменил адрес. Отправьте собеседнику новое приглашение."
	default:
		return "Роутер подтвердил входящий порт"
	}
}

type mappingKeeper struct {
	dir               string
	revision, gateway string
	next              time.Time
	retry             time.Duration
	status            mappingStatus
	dirty             bool
}
type mapRequest func(string, uint16, uint16) portGrant

// Called by the separate receiver. Look up the live default gateway before
// sending any packet. Loading an invitation alone never selects a destination.
func (k *mappingKeeper) persist() {
	if k.dirty && mailbox.Save(filepath.Join(k.dir, mappingResult), k.status) == nil {
		k.dirty = false
	}
}

func (k *mappingKeeper) step(now time.Time, gateway func() string, request mapRequest) time.Duration {
	const poll = 10 * time.Second
	req, ok := readMapping(k.dir)
	if !ok {
		k.revision = ""
		return poll
	}
	gw := gateway()
	if k.revision != req.Revision {
		k.status = currentGrant(k.dir, req)
		k.dirty = false
	}
	k.persist()
	changed := k.revision != req.Revision || gw != k.gateway
	if changed {
		k.next = time.Time{}
		k.retry = 0
		k.revision = req.Revision
		k.gateway = gw
	}
	if !changed && now.Before(k.next) {
		return min(poll, k.next.Sub(now))
	}
	s := &k.status
	if req.Gateway != gw {
		if !s.Away {
			s.Away = true
			k.dirty = true
			k.persist()
		}
		return poll
	}
	grant := request(gw, inboxPort, s.Endpoint.Port())
	var wait time.Duration
	if grant.Endpoint.IsValid() {
		s.Endpoint = grant.Endpoint
		s.Expires = now.Add(grant.Lifetime)
		s.Away = false
		k.dirty = true
		k.persist()
		k.retry = 0
		wait = grant.Lifetime / 2
	} else {
		k.retry = min(time.Minute, max(2*time.Second, 2*k.retry))
		wait = k.retry
		if remaining := s.Expires.Sub(now); remaining > 0 {
			wait = min(wait, max(time.Second, remaining/2))
		}
		if s.Away {
			s.Away = false
			s.Expires = now
			k.dirty = true
			k.persist()
		}
	}
	k.next = now.Add(wait)
	return min(poll, wait)
}
func MaintainInboxMapping(ctx context.Context, dir string, network func() string) {
	k := mappingKeeper{dir: dir}
	for ctx.Err() == nil {
		started := time.Now()
		delay := k.step(started, func() string { return router(network()) }, requestMapping)
		timer := time.NewTimer(time.Until(started.Add(delay)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
