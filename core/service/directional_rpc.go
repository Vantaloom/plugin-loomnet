package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

func newPeerPermissionDeniedResponse(req *http.Request, msg string) *http.Response {
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/json; charset=utf-8")
	body, _ := json.Marshal(map[string]string{
		"code":    "permission_denied",
		"message": msg,
	})
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Status:        "403 Forbidden",
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func authStateToProto(raw string) loomnetv1.LoomEdgeAuthState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pending":
		return loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_PENDING
	case "denied":
		return loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_DENIED
	default:
		return loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED
	}
}

func (h *Handler) handleInboundAccessKnock(env mesh.AccessKnockEnvelope) mesh.AccessKnockReply {
	spki := strings.ToLower(strings.TrimSpace(env.FromSPKI))
	cur, _ := h.store.Get()

	if env.Kind == "decision" {
		decision := strings.ToLower(strings.TrimSpace(env.Decision))
		if decision != "granted" && decision != "denied" {
			return mesh.AccessKnockReply{Status: "ack"}
		}
		var updatedPeer *mesh.PeerTrust
		_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			for i := range s.Peers {
				if strings.EqualFold(s.Peers[i].SPKIFingerprint, spki) {
					s.Peers[i].OutboundAuthState = decision
					cp := s.Peers[i]
					updatedPeer = &cp
					break
				}
			}
			return s, nil
		})
		if updatedPeer != nil {
			h.meshNode.UpsertTrustedPeer(*updatedPeer)
			if decision == "granted" {
				h.triggerAsyncProbe(*updatedPeer)
			}
			go h.publishFleetTopic()
		}
		return mesh.AccessKnockReply{Status: "ack"}
	}

	// Kind == "request": check if this peer already has InboundAllowed == true
	for _, p := range cur.Peers {
		if strings.EqualFold(p.SPKIFingerprint, spki) && p.InboundAllowed() {
			return mesh.AccessKnockReply{Status: "granted"}
		}
	}

	reqID := strings.TrimSpace(env.RequestID)
	if reqID == "" {
		reqID = "req-" + randomShortHex(8)
	}
	nowMs := time.Now().UnixMilli()
	prompt := persistedInboundPrompt{
		RequestID:         reqID,
		FromNodeID:        strings.TrimSpace(env.FromNodeID),
		FromNodeName:      strings.TrimSpace(env.FromName),
		FromRole:          strings.TrimSpace(env.FromRole),
		FromOS:            strings.TrimSpace(env.FromOS),
		FromSPKI:          spki,
		FromEndpoints:     slices.Clone(env.FromEndpoints),
		ViaNodeName:       strings.TrimSpace(env.ViaNodeName),
		RequestedAtUnixMs: nowMs,
	}
	if prompt.FromNodeName == "" {
		prompt.FromNodeName = prompt.FromNodeID
	}

	_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		idx := slices.IndexFunc(s.PendingPrompts, func(x persistedInboundPrompt) bool {
			return strings.EqualFold(x.FromSPKI, spki)
		})
		if idx >= 0 {
			prompt.RequestID = s.PendingPrompts[idx].RequestID
			s.PendingPrompts[idx] = prompt
		} else {
			s.PendingPrompts = append(s.PendingPrompts, prompt)
		}
		return s, nil
	})
	go h.publishFleetTopic()
	return mesh.AccessKnockReply{Status: "pending"}
}

func (h *Handler) pollPendingOutboundDecision(p mesh.PeerTrust) {
	endpoints := p.DialEndpoints()
	if len(endpoints) == 0 || h.rootCtx.Err() != nil {
		return
	}
	rep, rtt, err := h.meshNode.SendDirectionalAccessKnock(h.rootCtx, p.ID, endpoints[0], p.SPKIFingerprint, mesh.AccessKnockEnvelope{
		Kind:              "request",
		ViaNodeName:       p.ViaHopNodeName,
		RequestedAtUnixMs: time.Now().UnixMilli(),
	})
	if err != nil || rep == nil || rep.Status == "pending" || rep.Status == p.OutboundAuthState {
		return
	}
	var updated *mesh.PeerTrust
	_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		for i := range s.Peers {
			if s.Peers[i].ID == p.ID {
				s.Peers[i].OutboundAuthState = rep.Status
				cp := s.Peers[i]
				updated = &cp
				break
			}
		}
		return s, nil
	})
	if updated != nil {
		h.meshNode.UpsertTrustedPeer(*updated)
		if rep.Status == "granted" {
			h.routeBook.RecordSample(updated.ID, "direct", true, rtt, 0, 0, time.Now().UnixMilli())
		}
		h.publishFleetTopic()
	}
}

func (h *Handler) RequestDirectionalAccess(
	ctx context.Context,
	req *connect.Request[loomnetv1.RequestDirectionalAccessRequest],
) (*connect.Response[loomnetv1.RequestDirectionalAccessResponse], error) {
	targetID := strings.TrimSpace(req.Msg.GetTargetNodeId())
	targetEP := strings.TrimSpace(req.Msg.GetTargetEndpoint())
	targetSPKI := strings.ToLower(strings.TrimSpace(req.Msg.GetTargetSpki()))
	viaHopID := strings.TrimSpace(req.Msg.GetViaHopNodeId())

	cur, _ := h.store.Get()
	var existing *mesh.PeerTrust
	for i := range cur.Peers {
		if (targetID != "" && cur.Peers[i].ID == targetID) || (targetSPKI != "" && strings.EqualFold(cur.Peers[i].SPKIFingerprint, targetSPKI)) {
			existing = &cur.Peers[i]
			break
		}
	}
	if existing != nil {
		if targetID == "" {
			targetID = existing.ID
		}
		if targetSPKI == "" {
			targetSPKI = existing.SPKIFingerprint
		}
		if endpoints := existing.DialEndpoints(); targetEP == "" && len(endpoints) > 0 {
			targetEP = endpoints[0]
		}
	}
	if targetEP == "" && targetID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_endpoint or target_node_id is required"))
	}

	var viaHopName string
	if viaHopID != "" {
		for _, p := range cur.Peers {
			if p.ID == viaHopID {
				viaHopName = p.Name
				break
			}
		}
	}

	rep, rtt, err := h.meshNode.SendDirectionalAccessKnock(ctx, targetID, targetEP, targetSPKI, mesh.AccessKnockEnvelope{
		Kind:              "request",
		RequestID:         "req-" + randomShortHex(8),
		ViaNodeName:       viaHopName,
		RequestedAtUnixMs: time.Now().UnixMilli(),
	})
	if err != nil {
		return connect.NewResponse(&loomnetv1.RequestDirectionalAccessResponse{
			Ok:           false,
			ErrorMessage: err.Error(),
			Snapshot:     h.buildSnapshot(),
		}), nil
	}

	resolvedID := firstNonEmptyLoomStr(rep.NodeID, targetID)
	resolvedName := firstNonEmptyLoomStr(strings.TrimSpace(req.Msg.GetTargetName()), rep.Name, resolvedID)
	resolvedSPKI := strings.ToLower(firstNonEmptyLoomStr(rep.SPKI, targetSPKI))

	inboundKeep := false
	scopesKeep := []string{"none"}
	if existing != nil && existing.InboundAllowed() {
		inboundKeep = true
		scopesKeep = existing.AllowedScopes
	}
	var eps []string
	if targetEP != "" {
		eps = []string{targetEP}
	}

	peerRec := mesh.PeerTrust{
		ID:                resolvedID,
		Name:              resolvedName,
		Role:              rep.Role,
		OS:                rep.OS,
		SPKIFingerprint:   resolvedSPKI,
		Endpoints:         eps,
		Isolated:          false,
		AllowedScopes:     scopesKeep,
		AllowOutbound:     mesh.BoolPtr(true),
		AllowInbound:      mesh.BoolPtr(inboundKeep),
		AllowTransit:      mesh.BoolPtr(true),
		OutboundAuthState: rep.Status,
		ViaHopNodeID:      viaHopID,
		ViaHopNodeName:    viaHopName,
	}
	canonical, pErr := h.persistVerifiedPeer(peerRec)
	if pErr != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, pErr)
	}
	if rep.Status == "granted" {
		h.routeBook.RecordSample(canonical.ID, "direct", true, rtt, 0, 0, time.Now().UnixMilli())
	}
	h.syncTrustedPeersToTransportsAsync()
	go h.pushOutboundEdgeToHub(canonical.ID, viaHopID)
	h.publishFleetTopic()

	snap := h.buildSnapshot()
	var matchedEdge *loomnetv1.LoomDirectionalEdge
	for _, e := range snap.GetOutboundEdges() {
		if e.GetToNodeId() == canonical.ID {
			matchedEdge = e
			break
		}
	}
	return connect.NewResponse(&loomnetv1.RequestDirectionalAccessResponse{
		Ok:       true,
		Edge:     matchedEdge,
		Snapshot: snap,
	}), nil
}

func (h *Handler) DecideInboundAccess(
	ctx context.Context,
	req *connect.Request[loomnetv1.DecideInboundAccessRequest],
) (*connect.Response[loomnetv1.DecideInboundAccessResponse], error) {
	reqID := strings.TrimSpace(req.Msg.GetRequestId())
	fromID := strings.TrimSpace(req.Msg.GetFromNodeId())
	allow := req.Msg.GetAllow()
	allowTransit := req.Msg.GetAllowTransit()
	if reqID == "" && fromID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request_id or from_node_id is required"))
	}

	h.hubReconcileMu.Lock()
	defer h.hubReconcileMu.Unlock()
	var matched *persistedInboundPrompt
	_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		idx := slices.IndexFunc(s.PendingPrompts, func(p persistedInboundPrompt) bool {
			return (reqID == "" || p.RequestID == reqID) && (fromID == "" || p.FromNodeID == fromID)
		})
		if idx < 0 {
			return s, errors.New("pending inbound access prompt not found")
		}
		cp := s.PendingPrompts[idx]
		matched = &cp
		s.PendingPrompts = slices.Delete(s.PendingPrompts, idx, idx+1)
		return s, nil
	})
	if err != nil || matched == nil {
		return connect.NewResponse(&loomnetv1.DecideInboundAccessResponse{
			Ok:           false,
			ErrorMessage: "pending inbound access request not found",
			Snapshot:     h.buildSnapshot(),
		}), nil
	}

	cur, _ := h.store.Get()
	var existing *mesh.PeerTrust
	for i := range cur.Peers {
		if strings.EqualFold(cur.Peers[i].SPKIFingerprint, matched.FromSPKI) || cur.Peers[i].ID == matched.FromNodeID {
			existing = &cur.Peers[i]
			break
		}
	}

	decisionStr := "denied"
	if allow {
		decisionStr = "granted"
		outboundKeep := false
		outboundState := ""
		if existing != nil && existing.OutboundAllowed() {
			outboundKeep = true
			outboundState = existing.OutboundAuthState
		}
		peerRec := mesh.PeerTrust{
			ID:                matched.FromNodeID,
			Name:              matched.FromNodeName,
			Role:              matched.FromRole,
			OS:                matched.FromOS,
			SPKIFingerprint:   matched.FromSPKI,
			Endpoints:         matched.FromEndpoints,
			Isolated:          false,
			AllowedScopes:     []string{"*"},
			AllowOutbound:     mesh.BoolPtr(outboundKeep),
			AllowInbound:      mesh.BoolPtr(true),
			AllowTransit:      mesh.BoolPtr(allowTransit),
			OutboundAuthState: outboundState,
		}
		if matched.FromHubID != "" && matched.FromEndpoints != nil {
			peerRec.HubEndpoints, peerRec.Endpoints = peerRec.Endpoints, nil
			peerRec.UpdateFromHub = matched.FromHubID
		}
		if _, pErr := h.persistVerifiedPeer(peerRec); pErr != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, pErr)
		}
	} else if existing != nil {
		h.meshNode.CloseInboundTunnelsFromPeer(existing.ID)
		if !existing.OutboundAllowed() {
			h.removePeerInternal(existing.ID)
		} else {
			cp := *existing
			cp.AllowInbound = mesh.BoolPtr(false)
			cp.AllowedScopes = []string{"none"}
			_, _ = h.persistVerifiedPeer(cp)
		}
	}

	if len(matched.FromEndpoints) > 0 {
		ep := matched.FromEndpoints[0]
		spki := matched.FromSPKI
		id := matched.FromNodeID
		go func() {
			pCtx, cancel := context.WithTimeout(h.rootCtx, 3*time.Second)
			defer cancel()
			_, _, _ = h.meshNode.SendDirectionalAccessKnock(pCtx, id, ep, spki, mesh.AccessKnockEnvelope{
				Kind:      "decision",
				RequestID: matched.RequestID,
				Decision:  decisionStr,
			})
		}()
	}

	h.syncTrustedPeersToTransportsAsync()
	h.pushInboundDecisionToHub(ctx, matched.FromNodeID, matched.FromSPKI, decisionStr, allow)
	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.DecideInboundAccessResponse{
		Ok:       true,
		Snapshot: h.buildSnapshot(),
	}), nil
}

func (h *Handler) removePeerInternal(peerID string) error {
	_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		idx := slices.IndexFunc(s.Peers, func(p mesh.PeerTrust) bool { return p.ID == peerID })
		if idx >= 0 {
			s.Peers = slices.Delete(s.Peers, idx, idx+1)
		}
		if s.RoutePrefs != nil {
			delete(s.RoutePrefs, peerID)
		}
		return s, nil
	})
	h.meshNode.RemoveTrustedPeer(peerID)
	return err
}

func (h *Handler) RevokeDirectionalAccess(
	_ context.Context,
	req *connect.Request[loomnetv1.RevokeDirectionalAccessRequest],
) (*connect.Response[loomnetv1.RevokeDirectionalAccessResponse], error) {
	peerID := strings.TrimSpace(req.Msg.GetPeerNodeId())
	direction := strings.ToLower(strings.TrimSpace(req.Msg.GetDirection()))
	transitID := strings.TrimSpace(req.Msg.GetTransitId())

	if direction == "transit" && transitID != "" {
		h.meshNode.SetBridgeTransitBlocked(transitID, true)
		blockedIDs := h.meshNode.BlockedTransitIDs()
		_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			s.BlockedTransitIDs = blockedIDs
			return s, nil
		})
		if peerID != "" {
			h.meshNode.PruneTunnelSessionsForTarget(peerID)
		}
		h.publishFleetTopic()
		return connect.NewResponse(&loomnetv1.RevokeDirectionalAccessResponse{Snapshot: h.buildSnapshot()}), nil
	}
	if peerID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("peer_node_id is required"))
	}

	h.hubReconcileMu.Lock()
	defer h.hubReconcileMu.Unlock()
	cur, _ := h.store.Get()
	idx := slices.IndexFunc(cur.Peers, func(p mesh.PeerTrust) bool { return p.ID == peerID })
	if idx < 0 {
		return connect.NewResponse(&loomnetv1.RevokeDirectionalAccessResponse{Snapshot: h.buildSnapshot()}), nil
	}
	p := cur.Peers[idx]

	switch direction {
	case "outbound":
		if !p.InboundAllowed() {
			h.removePeerInternal(peerID)
		} else {
			p.AllowOutbound = mesh.BoolPtr(false)
			p.OutboundAuthState = ""
			_, _ = h.persistVerifiedPeer(p)
			h.meshNode.PruneTunnelSessionsForTarget(peerID)
		}
		go h.pushRevokeEdgeToHub(peerID, "outbound")
	case "inbound":
		if err := h.revokeLocalInbound(p, false); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		go h.pushRevokeEdgeToHub(peerID, "inbound")
	case "transit":
		p.AllowTransit = mesh.BoolPtr(false)
		_, _ = h.persistVerifiedPeer(p)
		h.meshNode.CloseActiveTransitsInvolvingPeer(peerID)
		h.meshNode.PruneTunnelSessionsForTarget(peerID)
	default:
		if err := h.revokeLocalInbound(p, true); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		h.meshNode.CloseActiveTransitsInvolvingPeer(peerID)
		go h.pushRevokeEdgeToHub(peerID, "both")
	}

	h.syncTrustedPeersToTransportsAsync()
	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.RevokeDirectionalAccessResponse{Snapshot: h.buildSnapshot()}), nil
}
