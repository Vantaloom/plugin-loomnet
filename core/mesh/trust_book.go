package mesh

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
)

var ErrPeerSPKIConflict = errors.New("loomnet: peer node_id collides with a different Ed25519 SPKI fingerprint")

type PeerTrust struct {
	// Only the Hub route selection may set or clear a pin. Pairing and discovery merge other fields.
	UpdatePublicPin bool     `json:"-"`
	PublicPin       string   `json:"publicPin,omitempty"`
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Role            string   `json:"role"`
	OS              string   `json:"os"`
	SPKIFingerprint string   `json:"spkiFingerprint"`
	Endpoints       []string `json:"endpoints"`
	// nil means no Hub snapshot has arrived. An explicit empty list withdraws the previous one.
	HubEndpoints      []string `json:"hubEndpoints"`
	UpdateFromHub     string   `json:"-"`
	Isolated          bool     `json:"isolated"`
	AllowedScopes     []string `json:"allowedScopes,omitempty"`
	AllowOutbound     *bool    `json:"allowOutbound,omitempty"`
	AllowInbound      *bool    `json:"allowInbound,omitempty"`
	AllowTransit      *bool    `json:"allowTransit,omitempty"`
	OutboundAuthState string   `json:"outboundAuthState,omitempty"` // "" | "pending" | "granted" | "denied"
	ViaHopNodeID      string   `json:"viaHopNodeId,omitempty"`
	ViaHopNodeName    string   `json:"viaHopNodeName,omitempty"`
}

func BoolPtr(v bool) *bool { return &v }

func (p PeerTrust) Clone() PeerTrust {
	cp := p
	cp.Endpoints = slices.Clone(p.Endpoints)
	cp.HubEndpoints = slices.Clone(p.HubEndpoints)
	cp.AllowedScopes = slices.Clone(p.AllowedScopes)
	if p.AllowOutbound != nil {
		cp.AllowOutbound = BoolPtr(*p.AllowOutbound)
	}
	if p.AllowInbound != nil {
		cp.AllowInbound = BoolPtr(*p.AllowInbound)
	}
	if p.AllowTransit != nil {
		cp.AllowTransit = BoolPtr(*p.AllowTransit)
	}
	return cp
}

func (p PeerTrust) OutboundAllowed() bool {
	if p.Isolated {
		return false
	}
	if p.AllowOutbound == nil {
		return true
	}
	return *p.AllowOutbound
}

func (p PeerTrust) InboundAllowed() bool {
	if p.Isolated {
		return false
	}
	if p.AllowInbound == nil {
		return true
	}
	return *p.AllowInbound
}

func (p PeerTrust) TransitAllowed() bool {
	if p.Isolated {
		return false
	}
	if p.AllowTransit == nil {
		return true
	}
	return *p.AllowTransit
}

func (p PeerTrust) IsDirectionalEdge() bool {
	return p.AllowOutbound != nil || p.AllowInbound != nil
}

func (p PeerTrust) DialEndpoints() []string {
	return mergeEndpoints(p.HubEndpoints, p.Endpoints)
}

// Hub snapshots replace one another. Pairing and direct discovery have independent lifetimes.
func (p *PeerTrust) MergeEndpoints(update PeerTrust) {
	if update.UpdateFromHub != "" {
		// Older versions stored Hub-created peers under the machine ID, with a single
		// combined list. Locally paired peers have a separate node ID.
		if p.HubEndpoints == nil && p.ID == update.UpdateFromHub {
			p.Endpoints = nil
		}
		p.HubEndpoints = slices.Clone(update.HubEndpoints)
		return
	}
	p.Endpoints = mergeEndpoints(update.Endpoints, p.Endpoints)
}

func mergeEndpoints(primary []string, extra []string) []string {
	out := make([]string, 0, len(primary)+len(extra))
	for _, list := range [][]string{primary, extra} {
		for _, raw := range list {
			ep := strings.TrimSpace(raw)
			if ep != "" && !slices.Contains(out, ep) {
				out = append(out, ep)
			}
		}
	}
	return out
}

// UpsertTrustedPeerStrict enforces 1:1 cryptographic binding between Ed25519 SPKI and NodeID:
//   - Same SPKI -> always merges into the existing machine (changing IP/NAT/transport never creates a duplicate machine);
//   - Existing NodeID with a DIFFERENT SPKI -> rejected with `ErrPeerSPKIConflict`.
func (m *MeshNode) UpsertTrustedPeerStrict(p PeerTrust) (PeerTrust, error) {
	spkiLower := strings.ToLower(strings.TrimSpace(p.SPKIFingerprint))
	idTrim := strings.TrimSpace(p.ID)
	if idTrim == "" || len(spkiLower) != 64 {
		return PeerTrust{}, errors.New("loomnet: peer id and 64-hex spki_fingerprint are required")
	}
	if strings.EqualFold(spkiLower, m.identity.SPKIFingerprint) || idTrim == m.selfID {
		return PeerTrust{}, errors.New("loomnet: cannot register self as remote peer")
	}

	m.mu.Lock()
	if existingID, hasSPKI := m.trustedBySPKI[spkiLower]; hasSPKI {
		prev := m.trustedByID[existingID]
		prev.MergeEndpoints(p)
		if strings.TrimSpace(p.Name) != "" {
			prev.Name = strings.TrimSpace(p.Name)
		}
		if strings.TrimSpace(p.Role) != "" {
			prev.Role = strings.TrimSpace(p.Role)
		}
		if strings.TrimSpace(p.OS) != "" {
			prev.OS = strings.TrimSpace(p.OS)
		}
		if p.UpdatePublicPin {
			prev.PublicPin = p.PublicPin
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
		if p.OutboundAuthState != "" || (p.AllowOutbound != nil && !*p.AllowOutbound) {
			prev.OutboundAuthState = p.OutboundAuthState
		}
		if p.ViaHopNodeID != "" {
			prev.ViaHopNodeID = p.ViaHopNodeID
			prev.ViaHopNodeName = p.ViaHopNodeName
		}
		if len(p.AllowedScopes) > 0 {
			prev.AllowedScopes = slices.Clone(p.AllowedScopes)
		} else if len(prev.AllowedScopes) == 0 {
			prev.AllowedScopes = []string{"*"}
		}
		m.trustedByID[existingID] = prev
		m.mu.Unlock()
		m.routeBook.PinTrustedPeer(existingID, spkiLower)
		if prev.Isolated {
			m.routeBook.PurgeNeighborState(existingID)
			m.dropConnectionsForPeer(existingID)
		}
		return prev, nil
	}

	if existingPeer, hasID := m.trustedByID[idTrim]; hasID && !strings.EqualFold(existingPeer.SPKIFingerprint, spkiLower) {
		m.mu.Unlock()
		return PeerTrust{}, fmt.Errorf("%w: node_id=%s already pinned to %s, got %s", ErrPeerSPKIConflict, idTrim, existingPeer.SPKIFingerprint, spkiLower)
	}

	canonical := PeerTrust{
		PublicPin:         p.PublicPin,
		ID:                idTrim,
		Name:              strings.TrimSpace(p.Name),
		Role:              strings.TrimSpace(p.Role),
		OS:                strings.TrimSpace(p.OS),
		SPKIFingerprint:   spkiLower,
		Endpoints:         mergeEndpoints(p.Endpoints, nil),
		HubEndpoints:      slices.Clone(p.HubEndpoints),
		Isolated:          p.Isolated,
		AllowedScopes:     slices.Clone(p.AllowedScopes),
		AllowOutbound:     p.AllowOutbound,
		AllowInbound:      p.AllowInbound,
		AllowTransit:      p.AllowTransit,
		OutboundAuthState: p.OutboundAuthState,
		ViaHopNodeID:      strings.TrimSpace(p.ViaHopNodeID),
		ViaHopNodeName:    strings.TrimSpace(p.ViaHopNodeName),
	}
	if canonical.Name == "" {
		canonical.Name = canonical.ID
	}
	if canonical.OS == "" {
		canonical.OS = runtime.GOOS + "/" + runtime.GOARCH
	}
	if len(canonical.AllowedScopes) == 0 {
		canonical.AllowedScopes = []string{"*"}
	}
	m.trustedByID[canonical.ID] = canonical
	m.trustedBySPKI[spkiLower] = canonical.ID
	m.mu.Unlock()
	m.routeBook.PinTrustedPeer(canonical.ID, spkiLower)

	if canonical.Isolated {
		m.routeBook.PurgeNeighborState(canonical.ID)
		m.dropConnectionsForPeer(canonical.ID)
	}
	return canonical, nil
}

func (m *MeshNode) UpsertTrustedPeer(p PeerTrust) {
	_, _ = m.UpsertTrustedPeerStrict(p)
}

func (m *MeshNode) dropConnectionsForPeer(peerID string) {
	m.connMu.Lock()
	if c, ok := m.peerConns[peerID]; ok {
		_ = c.CloseWithError(0, "peer disconnected")
		delete(m.peerConns, peerID)
	}
	if uc, ok := m.peerUrgentConns[peerID]; ok {
		_ = uc.CloseWithError(0, "peer disconnected")
		delete(m.peerUrgentConns, peerID)
	}
	m.connMu.Unlock()

	m.tunnelMu.Lock()
	for k, sess := range m.tunnelSessions {
		if k.targetID == peerID || k.firstHopID == peerID {
			_ = sess.Close()
			delete(m.tunnelSessions, k)
		}
	}
	delete(m.tunnelHandshakeUnixMs, peerID)
	if inSet, ok := m.inboundTunnels[peerID]; ok {
		for sess := range inSet {
			_ = sess.Close()
		}
		delete(m.inboundTunnels, peerID)
	}
	m.tunnelMu.Unlock()
}

func (m *MeshNode) PruneTunnelSessionsForTarget(targetID string) {
	m.tunnelMu.Lock()
	for k, sess := range m.tunnelSessions {
		if k.targetID == targetID || sess.IsClosed() {
			_ = sess.Close()
			delete(m.tunnelSessions, k)
		}
	}
	m.tunnelMu.Unlock()
}

func (m *MeshNode) CloseInboundTunnelsFromPeer(peerID string) {
	m.tunnelMu.Lock()
	if inSet, ok := m.inboundTunnels[peerID]; ok {
		for sess := range inSet {
			_ = sess.Close()
		}
		delete(m.inboundTunnels, peerID)
	}
	m.tunnelMu.Unlock()
}

func (m *MeshNode) RemoveTrustedPeer(peerID string) {
	m.mu.Lock()
	if p, ok := m.trustedByID[peerID]; ok {
		delete(m.trustedBySPKI, strings.ToLower(p.SPKIFingerprint))
		delete(m.trustedByID, peerID)
	}
	m.mu.Unlock()

	m.routeBook.UnpinTrustedPeer(peerID)
	m.dropConnectionsForPeer(peerID)
	m.connMu.Lock()
	delete(m.peerRTTMs, peerID)
	delete(m.peerHandshakeUnixMs, peerID)
	m.connMu.Unlock()
}
