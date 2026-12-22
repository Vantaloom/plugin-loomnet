package lan

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

func (q *QuicNode) upsertTrustedPeerLocked(p TrustedPeer) (TrustedPeer, error) {
	spki := strings.ToLower(strings.TrimSpace(p.SPKI))
	id := strings.TrimSpace(p.ID)
	if id == "" || len(spki) != 64 {
		return TrustedPeer{}, errors.New("lan: invalid peer id or SPKI")
	}
	if q.selfID != "" && id == q.selfID {
		return TrustedPeer{}, errors.New("lan: cannot pair self")
	}
	if existingID, ok := q.trustedBySPKI[spki]; ok {
		prev := q.trustedByID[existingID]
		if strings.TrimSpace(p.Name) != "" {
			prev.Name = strings.TrimSpace(p.Name)
		}
		if strings.TrimSpace(p.Role) != "" {
			prev.Role = strings.TrimSpace(p.Role)
		}
		if strings.TrimSpace(p.OS) != "" {
			prev.OS = strings.TrimSpace(p.OS)
		}
		for _, ep := range p.Endpoints {
			if ep != "" && !slices.Contains(prev.Endpoints, ep) {
				prev.Endpoints = append([]string{ep}, prev.Endpoints...)
			}
		}
		prev.Isolated = p.Isolated
		if p.AllowOutbound != nil {
			prev.AllowOutbound = BoolPtr(*p.AllowOutbound)
		}
		if p.AllowInbound != nil {
			prev.AllowInbound = BoolPtr(*p.AllowInbound)
		}
		if p.AllowTransit != nil {
			prev.AllowTransit = BoolPtr(*p.AllowTransit)
		}
		if len(p.AllowedScopes) > 0 {
			prev.AllowedScopes = slices.Clone(p.AllowedScopes)
		} else if len(prev.AllowedScopes) == 0 {
			prev.AllowedScopes = []string{"*"}
		}
		q.trustedByID[existingID] = prev
		return prev, nil
	}
	if prev, hasID := q.trustedByID[id]; hasID && !strings.EqualFold(prev.SPKI, spki) {
		return TrustedPeer{}, fmt.Errorf("lan: node_id %s conflicts with existing SPKI", id)
	}
	p.ID = id
	p.SPKI = spki
	if len(p.AllowedScopes) == 0 {
		p.AllowedScopes = []string{"*"}
	}
	q.trustedByID[id] = p
	q.trustedBySPKI[spki] = id
	return p, nil
}

func (q *QuicNode) SyncTrustedPeers(peers []TrustedPeer, selfName, selfRole string) {
	q.mu.Lock()
	if selfName != "" {
		q.selfName = selfName
	}
	if selfRole != "" {
		q.selfRole = selfRole
	}
	nextByID := make(map[string]TrustedPeer, len(peers))
	nextBySPKI := make(map[string]string, len(peers))
	var toDrop []string
	for _, p := range peers {
		spki := strings.ToLower(strings.TrimSpace(p.SPKI))
		if p.ID == "" || len(spki) != 64 {
			continue
		}
		p.SPKI = spki
		if len(p.AllowedScopes) == 0 {
			p.AllowedScopes = []string{"*"}
		}
		nextByID[p.ID] = p
		nextBySPKI[spki] = p.ID
		if p.Isolated {
			toDrop = append(toDrop, p.ID)
		}
	}
	for oldID := range q.trustedByID {
		if _, stillThere := nextByID[oldID]; !stillThere {
			toDrop = append(toDrop, oldID)
		}
	}
	q.trustedByID = nextByID
	q.trustedBySPKI = nextBySPKI
	q.mu.Unlock()

	for _, id := range toDrop {
		q.DisconnectPeer(id)
	}
}

func (q *QuicNode) TrustedPeerBySPKI(spki string) (TrustedPeer, bool) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	id, ok := q.trustedBySPKI[strings.ToLower(strings.TrimSpace(spki))]
	if !ok {
		return TrustedPeer{}, false
	}
	p, exists := q.trustedByID[id]
	return p, exists
}

// IssuePairingCredentials generates a 6-digit PIN bound to `coordToken` with 3-attempt anti-bruteforce protection.
func (q *QuicNode) IssuePairingCredentials(coordToken string, expiresUnixMs int64) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	pin := fmt.Sprintf("%06d", binary.BigEndian.Uint32(b[:])%1_000_000)
	q.mu.Lock()
	q.activePin = &pinRecord{
		pin:           pin,
		token:         coordToken,
		expiresUnixMs: expiresUnixMs,
	}
	q.mu.Unlock()
	return pin
}

func (q *QuicNode) resolveIncomingPairToken(req pairWireReq) (string, error) {
	if tok := strings.TrimSpace(req.Token); tok != "" {
		return tok, nil
	}
	pin := strings.TrimSpace(req.PinCode)
	if pin == "" {
		return "", errors.New("missing pairing token or 6-digit PIN")
	}
	nowMs := time.Now().UnixMilli()
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.activePin == nil || q.activePin.expiresUnixMs < nowMs {
		q.activePin = nil
		return "", errors.New("LAN pairing PIN expired")
	}
	if q.activePin.pin != pin {
		q.activePin.failedCount++
		if q.activePin.failedCount >= 3 {
			q.activePin = nil
			return "", errors.New("LAN pairing PIN invalidated after 3 failed attempts")
		}
		return "", errors.New("invalid LAN pairing PIN")
	}
	tok := q.activePin.token
	q.activePin = nil
	return tok, nil
}
