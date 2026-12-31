package service

import (
	"slices"
	"strings"

	"vantaloom.dev/plugins/loomnet/core/mesh"
)

func (h *Handler) dropExpiredHubAccess(cur persistedLoomState, states, incoming, outgoing map[string]string) (bool, error) {
	stalePrompt := func(p persistedInboundPrompt) bool {
		fp := strings.ToLower(p.FromSPKI)
		return strings.HasPrefix(p.RequestID, "hub-") && (states[fp] != "pending" ||
			(cur.InboundEdgeIDs[fp] != "" && cur.InboundEdgeIDs[fp] != incoming[fp]))
	}
	changed := slices.ContainsFunc(cur.PendingPrompts, stalePrompt)
	if changed {
		if _, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			s.PendingPrompts = slices.DeleteFunc(s.PendingPrompts, stalePrompt)
			return s, nil
		}); err != nil {
			return false, err
		}
	}
	for _, p := range cur.Peers {
		fp := strings.ToLower(p.SPKIFingerprint)
		_, hadIn := cur.InboundEdgeIDs[fp]
		_, hadOut := cur.OutboundEdgeIDs[fp]
		_, hasOut := outgoing[fp]
		dropIn := hadIn && p.InboundAllowed() && states[fp] != "granted"
		dropOut := hadOut && !hasOut
		if !dropIn && !dropOut {
			continue
		}
		if dropIn {
			p.AllowInbound = mesh.BoolPtr(false)
			p.AllowTransit = mesh.BoolPtr(false)
			p.AllowedScopes = []string{"none"}
			h.meshNode.CloseInboundTunnelsFromPeer(p.ID)
			h.meshNode.CloseActiveTransitsInvolvingPeer(p.ID)
		}
		if dropOut {
			p.AllowOutbound = mesh.BoolPtr(false)
			p.UpdatePublicPin = true
			p.PublicPin, p.OutboundAuthState = "", ""
			h.meshNode.PruneTunnelSessionsForTarget(p.ID)
		}
		if !p.OutboundAllowed() && !p.InboundAllowed() {
			if err := h.removePeerInternal(p.ID); err != nil {
				return changed, err
			}
		} else if _, err := h.persistVerifiedPeer(p); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// A Hub approval can arrive from the account console before the local prompt is opened.
func (h *Handler) acceptHubGrant(src hubPeerInfoDTO, local string) bool {
	cur, _ := h.store.Get()
	if slices.Contains(cur.RevokedInbound, strings.ToLower(src.SPKIFingerprint)) {
		return false
	}
	p := mesh.PeerTrust{ID: firstNonEmptyLoomStr(local, src.ID), Name: src.Name, SPKIFingerprint: src.SPKIFingerprint, AllowOutbound: mesh.BoolPtr(false), AllowTransit: mesh.BoolPtr(false)}
	alreadyGranted := false
	for _, old := range cur.Peers {
		if strings.EqualFold(old.SPKIFingerprint, src.SPKIFingerprint) {
			if old.Isolated {
				return false
			}
			p = old
			alreadyGranted = old.InboundAllowed()
			break
		}
	}
	refreshed := src.refreshEndpoints(&p)
	if alreadyGranted {
		if !refreshed {
			return false
		}
		_, err := h.persistVerifiedPeer(p)
		return err == nil
	}
	p.AllowInbound = mesh.BoolPtr(true)
	if len(p.AllowedScopes) == 0 || slices.Equal(p.AllowedScopes, []string{"none"}) {
		p.AllowedScopes = []string{"*"}
	}
	if _, err := h.persistVerifiedPeer(p); err != nil {
		return false
	}
	_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		s.PendingPrompts = slices.DeleteFunc(s.PendingPrompts, func(prompt persistedInboundPrompt) bool {
			return strings.EqualFold(prompt.FromSPKI, src.SPKIFingerprint)
		})
		return s, nil
	})
	return true
}

// Keep the fingerprint even when revoking the last direction removes the peer.
// A failed or delayed Hub DELETE must not revive access on the next sync or restart.
func (h *Handler) revokeLocalInbound(p mesh.PeerTrust, both bool) error {
	fp := strings.ToLower(p.SPKIFingerprint)
	remove := both || !p.OutboundAllowed()
	p.AllowInbound = mesh.BoolPtr(false)
	p.AllowTransit = mesh.BoolPtr(false)
	p.AllowedScopes = []string{"none"}
	_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		if !slices.Contains(s.RevokedInbound, fp) {
			s.RevokedInbound = append(s.RevokedInbound, fp)
		}
		for i := range s.Peers {
			if s.Peers[i].ID != p.ID {
				continue
			}
			if remove {
				s.Peers = slices.Delete(s.Peers, i, i+1)
				delete(s.RoutePrefs, p.ID)
			} else {
				s.Peers[i].AllowInbound = p.AllowInbound
				s.Peers[i].AllowTransit = p.AllowTransit
				s.Peers[i].AllowedScopes = p.AllowedScopes
			}
			break
		}
		return s, nil
	})
	if err != nil {
		return err
	}
	if remove {
		h.meshNode.RemoveTrustedPeer(p.ID)
	} else if _, err := h.meshNode.UpsertTrustedPeerStrict(p); err != nil {
		return err
	}
	h.meshNode.CloseInboundTunnelsFromPeer(p.ID)
	h.meshNode.CloseActiveTransitsInvolvingPeer(p.ID)
	return nil
}
