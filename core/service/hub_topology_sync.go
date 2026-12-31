package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

func (h *Handler) SyncHubFleet(ctx context.Context, _ *connect.Request[loomnetv1.SyncHubFleetRequest]) (*connect.Response[loomnetv1.SyncHubFleetResponse], error) {
	signedIn, _, err := h.hubSignedIn(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, err)
	}
	if !signedIn {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("not signed in to Vantaloom Hub"))
	}
	if err := h.reconcileHubTopologyOnce(ctx); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(&loomnetv1.SyncHubFleetResponse{Snapshot: h.buildSnapshot()}), nil
}

func (h *Handler) syncHub(ctx context.Context) {
	err := h.reconcileHubTopologyOnce(ctx)
	h.hubMu.Lock()
	h.hubSyncError = err
	h.hubMu.Unlock()
}

func (h *Handler) reconcileHubTopologyOnce(ctx context.Context) error {
	h.hubReconcileMu.Lock()
	defer h.hubReconcileMu.Unlock()
	return h.reconcileHubTopologyLocked(ctx)
}

func (h *Handler) reconcileHubTopologyLocked(ctx context.Context) error {
	rCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	signedIn, hubURL, err := h.hubSignedIn(rCtx)
	if err != nil {
		return err
	}
	if !signedIn || hubURL == "" {
		h.hubState(false, hubURL, errSignedOut)
		return nil
	}
	cur, _ := h.store.Get()
	selfHubID, err := h.ensureHubMachineRegistered(rCtx, cur)
	if err != nil {
		return err
	}
	eps, localIP := h.collectLocalOverlayEndpoints(cur)
	spki := h.identity.SPKIFingerprint

	h.hubMu.RLock()
	transitNeighbors := make([]map[string]any, 0)
	for _, nb := range h.meshNode.AllDirectNeighbors() {
		if mid := h.hubNodeToMachineID[strings.ToLower(nb.SPKI)]; mid != "" && mid != selfHubID {
			transitNeighbors = append(transitNeighbors, map[string]any{
				"machineId": mid,
				"transport": "mesh",
				"rttMs":     int(nb.RTTMs),
			})
		}
	}
	h.hubMu.RUnlock()

	hbCode, _, hbErr := h.callHubViaAccountProxy(rCtx, http.MethodPost, "/api/machines/heartbeat", map[string]any{
		"machineId":          selfHubID,
		"localIp":            localIP,
		"overlayFingerprint": spki,
		"overlayEndpoints":   eps,
		"transitNeighbors":   transitNeighbors,
	})
	if hbErr == nil && hbCode == http.StatusNotFound {
		_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			s.HubMachineID = ""
			return s, nil
		})
		cur.HubMachineID = ""
		if selfHubID, err = h.ensureHubMachineRegistered(rCtx, cur); err != nil {
			return err
		}
		_, _, _ = h.callHubViaAccountProxy(rCtx, http.MethodPost, "/api/machines/heartbeat", map[string]any{
			"machineId":          selfHubID,
			"localIp":            localIP,
			"overlayFingerprint": spki,
			"overlayEndpoints":   eps,
		})
	}

	peerEndpointsByHubID := map[string][]string{}
	peerSPKIByHubID := map[string]string{}
	if pCode, pRaw, pErr := h.callHubViaAccountProxy(rCtx, http.MethodGet, "/api/machines/peers?includeControllers=1&machineId="+url.QueryEscape(selfHubID), nil); pErr == nil && pCode == http.StatusOK {
		var peersList []struct {
			ID                 string          `json:"id"`
			OverlayFingerprint string          `json:"overlayFingerprint"`
			OverlayEndpoints   json.RawMessage `json:"overlayEndpoints"`
		}
		if json.Unmarshal(pRaw, &peersList) == nil {
			for _, pm := range peersList {
				if fp := strings.ToLower(strings.TrimSpace(pm.OverlayFingerprint)); len(fp) == 64 {
					peerSPKIByHubID[pm.ID] = fp
				}
				var pEps []string
				if json.Unmarshal(pm.OverlayEndpoints, &pEps) == nil && pEps != nil {
					peerEndpointsByHubID[pm.ID] = pEps
				}
			}
		}
	}

	tCode, tRaw, tErr := h.callHubViaAccountProxy(rCtx, http.MethodGet, "/api/machines/topology", nil)
	if tErr != nil {
		return reason.Wrap(reason.HubUnreachable, tErr)
	}
	if tCode != http.StatusOK {
		return hubHTTPProblem(tCode, tRaw)
	}
	var topo hubTopologyResponseDTO
	if err := json.Unmarshal(tRaw, &topo); err != nil {
		return err
	}

	byHubID := make(map[string]hubPeerInfoDTO, len(topo.Machines))
	nextMap := map[string]string{
		cur.NodeID:            selfHubID,
		strings.ToLower(spki): selfHubID,
	}
	cur, _ = h.store.Get()
	localNodeIDByHubID := map[string]string{selfHubID: cur.NodeID}
	for _, m := range topo.Machines {
		fp := strings.ToLower(strings.TrimSpace(firstNonEmptyLoomStr(m.SPKIFingerprint, m.OverlayFingerprint, peerSPKIByHubID[m.ID])))
		m.SPKIFingerprint = fp
		if m.OverlayEndpoints == nil && peerSPKIByHubID[m.ID] == fp {
			m.OverlayEndpoints = peerEndpointsByHubID[m.ID]
		}
		byHubID[m.ID] = m
		if len(fp) == 64 {
			nextMap[fp] = m.ID
			for _, lp := range cur.Peers {
				if strings.EqualFold(lp.SPKIFingerprint, fp) {
					nextMap[lp.ID] = m.ID
					localNodeIDByHubID[m.ID] = lp.ID
				}
			}
		}
		nextMap[m.ID] = m.ID
	}

	h.hubMu.Lock()
	h.hubLoggedIn = true
	h.hubEndpoint = hubURL
	h.lastCheckedMs = time.Now().UnixMilli()
	h.hubNodeToMachineID = nextMap
	h.hubPresence, h.hubGrants, h.hubReported = topologyFacts(topo, byHubID)
	prevEdges := maps.Clone(h.hubSyncedEdges)
	currentEdges := make(map[string]string)
	h.hubMu.Unlock()

	// Hub keeps an edge ID through updates and generates a new one on recreation.
	// The delete and a new approval can both happen between two snapshots.
	inboundIDs := make(map[string]string)
	outboundIDs := make(map[string]string)
	inboundState := make(map[string]string)
	for _, edge := range topo.Edges {
		if edge.ToMachineID == selfHubID {
			currentEdges[edge.FromMachineID+"->"+selfHubID] = edge.AuthState
			if fp := byHubID[edge.FromMachineID].SPKIFingerprint; len(fp) == 64 {
				inboundState[fp] = edge.AuthState
				inboundIDs[fp] = firstNonEmptyLoomStr(edge.ID, cur.InboundEdgeIDs[fp])
			}
		} else if edge.FromMachineID == selfHubID {
			if fp := byHubID[edge.ToMachineID].SPKIFingerprint; len(fp) == 64 {
				outboundIDs[fp] = edge.ID
			}
		}
	}
	// A peer may disappear along with its edge, or while the client is offline.
	// Reconcile by the persisted fingerprint before replacing the edge index.
	changed, err := h.dropExpiredHubAccess(cur, inboundState, inboundIDs, outboundIDs)
	if err != nil {
		return err
	}
	if changed {
		cur, _ = h.store.Get()
	}
	ended := func(fp string) bool {
		id := nextMap[fp]
		if id == "" {
			return false
		}
		old, next := cur.InboundEdgeIDs[fp], inboundIDs[fp]
		return currentEdges[id+"->"+selfHubID] != "granted" || (old != "" && next != "" && old != next)
	}
	for _, fp := range cur.RevokedInbound {
		if old := cur.InboundEdgeIDs[fp]; old != "" && inboundIDs[fp] == "" && !ended(fp) {
			inboundIDs[fp] = old
		}
	}
	if !maps.Equal(cur.InboundEdgeIDs, inboundIDs) || !maps.Equal(cur.OutboundEdgeIDs, outboundIDs) || slices.ContainsFunc(cur.RevokedInbound, ended) {
		if _, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			s.RevokedInbound = slices.DeleteFunc(s.RevokedInbound, ended)
			s.InboundEdgeIDs = inboundIDs
			s.OutboundEdgeIDs = outboundIDs
			return s, nil
		}); err != nil {
			return err
		}
	}

	for _, edge := range topo.Edges {
		edgeKey := edge.FromMachineID + "->" + edge.ToMachineID
		if edge.ToMachineID == selfHubID {
			src := byHubID[edge.FromMachineID]
			if len(src.SPKIFingerprint) == 64 && edge.AuthState == "granted" {
				changed = h.acceptHubGrant(src, localNodeIDByHubID[src.ID]) || changed
			} else if edge.AuthState == "denied" && prevEdges[edgeKey] != "denied" {
				h.applyHubEdgeRevocation(selfHubID, src.ID, selfHubID)
				changed = true
			} else if len(src.SPKIFingerprint) == 64 && edge.AuthState == "pending" {
				if h.ensureInboundPromptFromHub(cur, src, localNodeIDByHubID[src.ID], edge) {
					changed = true
				}
			}
		} else if edge.FromMachineID == selfHubID {
			currentEdges[edgeKey] = edge.AuthState
			dst := byHubID[edge.ToMachineID]
			if len(dst.SPKIFingerprint) == 64 {
				if h.reconcileOutboundEdgeFromHub(rCtx, selfHubID, dst, localNodeIDByHubID[dst.ID], edge) {
					changed = true
				}
			}
		}
	}

	for oldKey := range prevEdges {
		if _, stillPresent := currentEdges[oldKey]; !stillPresent {
			parts := strings.SplitN(oldKey, "->", 2)
			if len(parts) == 2 {
				h.applyHubEdgeRevocation(selfHubID, parts[0], parts[1])
				changed = true
			}
		}
	}
	h.hubMu.Lock()
	h.hubSyncedEdges = currentEdges
	h.hubMu.Unlock()

	if changed {
		h.syncTrustedPeersToTransportsAsync()
		h.publishFleetTopic()
	}
	h.recoverHubLinks()
	return nil
}

func (h *Handler) ensureInboundPromptFromHub(cur persistedLoomState, src hubPeerInfoDTO, localPeerID string, edge hubTopologyEdgeDTO) bool {
	for _, p := range cur.Peers {
		if strings.EqualFold(p.SPKIFingerprint, src.SPKIFingerprint) && p.InboundAllowed() {
			return false
		}
	}
	for _, pr := range cur.PendingPrompts {
		if strings.EqualFold(pr.FromSPKI, src.SPKIFingerprint) {
			if !strings.HasPrefix(pr.RequestID, "hub-") || src.OverlayEndpoints == nil ||
				(pr.FromHubID == src.ID && slices.Equal(pr.FromEndpoints, src.OverlayEndpoints)) {
				return false
			}
			_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
				for i := range s.PendingPrompts {
					if s.PendingPrompts[i].RequestID == pr.RequestID {
						s.PendingPrompts[i].FromHubID = src.ID
						s.PendingPrompts[i].FromEndpoints = slices.Clone(src.OverlayEndpoints)
					}
				}
				return s, nil
			})
			return err == nil
		}
	}
	nodeID := firstNonEmptyLoomStr(localPeerID, src.ID)
	osLabel := strings.Trim(src.Platform+"/"+src.Arch, "/")
	var viaName string
	if len(edge.ViaMachineNames) > 0 {
		viaName = strings.Join(edge.ViaMachineNames, " -> ")
	}
	prompt := persistedInboundPrompt{
		RequestID:         "hub-" + randomShortHex(6),
		FromNodeID:        nodeID,
		FromHubID:         src.ID,
		FromNodeName:      firstNonEmptyLoomStr(src.Name, edge.FromMachineName, nodeID),
		FromOS:            osLabel,
		FromSPKI:          src.SPKIFingerprint,
		FromEndpoints:     slices.Clone(src.OverlayEndpoints),
		ViaNodeName:       viaName,
		RequestedAtUnixMs: time.Now().UnixMilli(),
	}
	_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		if !slices.ContainsFunc(s.PendingPrompts, func(x persistedInboundPrompt) bool {
			return strings.EqualFold(x.FromSPKI, src.SPKIFingerprint)
		}) {
			s.PendingPrompts = append(s.PendingPrompts, prompt)
		}
		return s, nil
	})
	return true
}

func (m hubPeerInfoDTO) refreshEndpoints(p *mesh.PeerTrust) bool {
	if m.OverlayEndpoints == nil || m.ID == "" || (p.HubEndpoints != nil && slices.Equal(p.HubEndpoints, m.OverlayEndpoints)) {
		return false
	}
	p.UpdateFromHub = m.ID
	p.HubEndpoints = slices.Clone(m.OverlayEndpoints)
	return true
}

func (h *Handler) reconcileOutboundEdgeFromHub(ctx context.Context, selfHubID string, dst hubPeerInfoDTO, localPeerID string, edge hubTopologyEdgeDTO) bool {
	cur, _ := h.store.Get()
	nodeID := firstNonEmptyLoomStr(localPeerID, dst.ID)
	var existing *mesh.PeerTrust
	for i := range cur.Peers {
		if strings.EqualFold(cur.Peers[i].SPKIFingerprint, dst.SPKIFingerprint) {
			existing = &cur.Peers[i]
			nodeID = existing.ID
			break
		}
	}
	inboundKeep := false
	scopesKeep := []string{"none"}
	if existing != nil && existing.InboundAllowed() {
		inboundKeep = true
		scopesKeep = existing.AllowedScopes
	}
	allowOut := edge.AuthState != "denied"
	var addresses mesh.PeerTrust
	if existing != nil {
		addresses.HubEndpoints = existing.HubEndpoints
	}
	refreshed := dst.refreshEndpoints(&addresses)
	needUpsert := existing == nil || existing.PublicPin != edge.PinnedVia || existing.OutboundAuthState != edge.AuthState || existing.OutboundAllowed() != allowOut || refreshed
	if needUpsert {
		peerRec := mesh.PeerTrust{
			ID:                nodeID,
			Name:              firstNonEmptyLoomStr(dst.Name, edge.ToMachineName, nodeID),
			OS:                strings.Trim(dst.Platform+"/"+dst.Arch, "/"),
			SPKIFingerprint:   dst.SPKIFingerprint,
			HubEndpoints:      addresses.HubEndpoints,
			UpdateFromHub:     addresses.UpdateFromHub,
			AllowedScopes:     scopesKeep,
			AllowOutbound:     mesh.BoolPtr(allowOut),
			AllowInbound:      mesh.BoolPtr(inboundKeep),
			AllowTransit:      mesh.BoolPtr(existing != nil && existing.TransitAllowed()),
			UpdatePublicPin:   true,
			PublicPin:         edge.PinnedVia,
			Isolated:          existing != nil && existing.Isolated,
			OutboundAuthState: edge.AuthState,
		}
		if canonical, err := h.persistVerifiedPeer(peerRec); err == nil {
			nodeID = canonical.ID
			if edge.AuthState == "granted" {
				h.triggerAsyncProbe(canonical)
			}
		}
	}
	if edge.AuthState == "granted" {
		snap := h.buildSnapshot()
		for _, oe := range snap.GetOutboundEdges() {
			if oe.GetToNodeId() == nodeID {
				trWire, _ := transportLabel(oe.GetTransport())
				viaHubIDs := make([]string, 0, len(oe.GetViaHopNodeIds()))
				for _, hopID := range oe.GetViaHopNodeIds() {
					if trWire == "public" {
						viaHubIDs = append(viaHubIDs, hopID)
					} else if _, hopHubID, hopOK := h.resolveHubIDForPeer(hopID); hopOK {
						viaHubIDs = append(viaHubIDs, hopHubID)
					}
				}
				_, _, _ = h.callHubViaAccountProxy(ctx, http.MethodPut, "/api/machines/topology/edges", map[string]any{
					"fromMachineId":       selfHubID,
					"toMachineId":         dst.ID,
					"connected":           oe.GetConnected(),
					"transport":           trWire,
					"viaMachineIds":       viaHubIDs,
					"rttMs":               int(oe.GetRttMs()),
					"txBytes":             int64(oe.GetTraffic().GetTxBytes()),
					"rxBytes":             int64(oe.GetTraffic().GetRxBytes()),
					"txBytesPerSec":       int64(oe.GetTraffic().GetTxBytesPerSec()),
					"rxBytesPerSec":       int64(oe.GetTraffic().GetRxBytesPerSec()),
					"lastHandshakeUnixMs": oe.GetLastHandshakeUnixMs(),
					"lastError":           sharedReason(oe.GetLastError()),
				})
				break
			}
		}
	}
	return needUpsert
}

func (h *Handler) applyHubEdgeRevocation(selfHubID, fromHubID, toHubID string) {
	cur, _ := h.store.Get()
	findLocalPeer := func(hubID string) *mesh.PeerTrust {
		h.hubMu.RLock()
		defer h.hubMu.RUnlock()
		for i := range cur.Peers {
			p := &cur.Peers[i]
			if p.ID == hubID || h.hubNodeToMachineID[p.ID] == hubID || h.hubNodeToMachineID[strings.ToLower(p.SPKIFingerprint)] == hubID {
				cp := *p
				return &cp
			}
		}
		return nil
	}
	if fromHubID == selfHubID {
		if p := findLocalPeer(toHubID); p != nil {
			h.meshNode.PruneTunnelSessionsForTarget(p.ID)
			if !p.InboundAllowed() {
				h.removePeerInternal(p.ID)
			} else {
				p.AllowOutbound = mesh.BoolPtr(false)
				p.UpdatePublicPin = true
				p.PublicPin = ""
				p.OutboundAuthState = ""
				_, _ = h.persistVerifiedPeer(*p)
			}
			h.syncTrustedPeersToTransportsAsync()
			h.publishFleetTopic()
		}
	} else if toHubID == selfHubID {
		if p := findLocalPeer(fromHubID); p != nil {
			h.meshNode.CloseInboundTunnelsFromPeer(p.ID)
			if !p.OutboundAllowed() {
				h.removePeerInternal(p.ID)
			} else {
				p.AllowInbound = mesh.BoolPtr(false)
				p.AllowedScopes = []string{"none"}
				_, _ = h.persistVerifiedPeer(*p)
			}
			h.syncTrustedPeersToTransportsAsync()
			h.publishFleetTopic()
		}
	}
}

func (h *Handler) resolveHubIDForPeerWithSPKI(peerNodeID, peerSPKI string) (selfHubID, peerHubID string, ok bool) {
	cur, _ := h.store.Get()
	selfHubID = strings.TrimSpace(cur.HubMachineID)
	if selfHubID == "" {
		return "", "", false
	}
	spkiLower := strings.ToLower(strings.TrimSpace(peerSPKI))
	h.hubMu.RLock()
	if peerNodeID != "" {
		peerHubID = h.hubNodeToMachineID[peerNodeID]
	}
	if peerHubID == "" && spkiLower != "" {
		peerHubID = h.hubNodeToMachineID[spkiLower]
	}
	if peerHubID == "" && peerNodeID != "" {
		for _, p := range cur.Peers {
			if p.ID == peerNodeID {
				peerHubID = h.hubNodeToMachineID[strings.ToLower(p.SPKIFingerprint)]
				break
			}
		}
	}
	h.hubMu.RUnlock()
	return selfHubID, peerHubID, peerHubID != ""
}

func (h *Handler) resolveHubIDForPeer(peerNodeID string) (selfHubID, peerHubID string, ok bool) {
	return h.resolveHubIDForPeerWithSPKI(peerNodeID, "")
}

func (h *Handler) pushOutboundEdgeToHub(targetNodeID, viaHopNodeID string) {
	ctx, cancel := context.WithTimeout(h.rootCtx, 4*time.Second)
	defer cancel()
	selfHub, peerHub, ok := h.resolveHubIDForPeer(targetNodeID)
	if !ok {
		return
	}
	var viaHubIDs []string
	if _, vHub, vOK := h.resolveHubIDForPeer(viaHopNodeID); vOK {
		viaHubIDs = []string{vHub}
	}
	_, _, _ = h.callHubViaAccountProxy(ctx, http.MethodPost, "/api/machines/topology/edges", map[string]any{
		"fromMachineId": selfHub,
		"toMachineId":   peerHub,
		"viaMachineIds": viaHubIDs,
	})
}

func (h *Handler) pushInboundDecisionToHub(parentCtx context.Context, fromNodeID, fromSPKI, decisionStr string, connected bool) {
	if parentCtx == nil {
		parentCtx = h.rootCtx
	}
	ctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
	defer cancel()
	selfHub, fromHub, ok := h.resolveHubIDForPeerWithSPKI(fromNodeID, fromSPKI)
	if !ok {
		if signedIn, _, _ := h.hubSignedIn(ctx); signedIn {
			_ = h.reconcileHubTopologyLocked(ctx)
			selfHub, fromHub, ok = h.resolveHubIDForPeerWithSPKI(fromNodeID, fromSPKI)
		}
	}
	if !ok && !strings.HasPrefix(fromNodeID, "node-") && (strings.HasPrefix(fromNodeID, "m_") || len(fromNodeID) >= 16) {
		cur, _ := h.store.Get()
		selfHub = strings.TrimSpace(cur.HubMachineID)
		fromHub = fromNodeID
		ok = selfHub != ""
	}
	if !ok {
		return
	}
	pCode, _, pErr := h.callHubViaAccountProxy(ctx, http.MethodPut, "/api/machines/topology/edges", map[string]any{
		"fromMachineId": fromHub,
		"toMachineId":   selfHub,
		"authState":     decisionStr,
		"connected":     connected,
	})
	if pErr == nil && pCode == http.StatusOK {
		h.hubMu.Lock()
		if h.hubSyncedEdges == nil {
			h.hubSyncedEdges = make(map[string]string)
		}
		h.hubSyncedEdges[fromHub+"->"+selfHub] = decisionStr
		h.hubMu.Unlock()
	}
}

func (h *Handler) pushRevokeEdgeToHub(peerNodeID, direction string) {
	ctx, cancel := context.WithTimeout(h.rootCtx, 4*time.Second)
	defer cancel()
	selfHub, peerHub, ok := h.resolveHubIDForPeer(peerNodeID)
	if !ok {
		return
	}
	if direction == "outbound" || direction == "both" {
		_, _, _ = h.callHubViaAccountProxy(ctx, http.MethodDelete, fmt.Sprintf("/api/machines/topology/edges?from=%s&to=%s", url.QueryEscape(selfHub), url.QueryEscape(peerHub)), nil)
	}
	if direction == "inbound" || direction == "both" {
		_, _, _ = h.callHubViaAccountProxy(ctx, http.MethodDelete, fmt.Sprintf("/api/machines/topology/edges?from=%s&to=%s", url.QueryEscape(peerHub), url.QueryEscape(selfHub)), nil)
	}
}
