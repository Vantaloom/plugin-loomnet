package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/transport"
)

func isAllowedTransportCaller(callerPlugin string) bool {
	switch strings.TrimSpace(callerPlugin) {
	case "builtin.loomnet-lan", "builtin.loomnet-p2p":
		return true
	default:
		return false
	}
}

func requireTransportCaller[T any](req *connect.Request[T]) (string, error) {
	caller := strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader))
	if !isAllowedTransportCaller(caller) && !(caller == "builtin.loomnet-public" && req.Spec().Procedure == loomnetv1connect.LoomNetCoordinatorServiceGetLocalTransportIdentityProcedure) {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("loomnet coordinator restricted to local transport plugins, got %q", caller))
	}
	return caller, nil
}

func peerTrustToProto(p mesh.PeerTrust) *loomnetv1.TrustedPeerRecord {
	return &loomnetv1.TrustedPeerRecord{
		Id:              p.ID,
		Name:            p.Name,
		Role:            p.Role,
		Os:              p.OS,
		SpkiFingerprint: p.SPKIFingerprint,
		Endpoints:       p.DialEndpoints(),
		Isolated:        p.Isolated,
		AllowedScopes:   slices.Clone(p.AllowedScopes),
		AllowOutbound:   outboundGranted(p),
		AllowInbound:    p.InboundAllowed(),
		AllowTransit:    p.TransitAllowed(),
	}
}

func protoToPeerTrust(r *loomnetv1.TrustedPeerRecord) mesh.PeerTrust {
	if r == nil {
		return mesh.PeerTrust{}
	}
	return mesh.PeerTrust{
		ID:              strings.TrimSpace(r.GetId()),
		Name:            strings.TrimSpace(r.GetName()),
		Role:            strings.TrimSpace(r.GetRole()),
		OS:              strings.TrimSpace(r.GetOs()),
		SPKIFingerprint: strings.ToLower(strings.TrimSpace(r.GetSpkiFingerprint())),
		Endpoints:       slices.Clone(r.GetEndpoints()),
		Isolated:        r.GetIsolated(),
		AllowedScopes:   slices.Clone(r.GetAllowedScopes()),
		AllowOutbound:   mesh.BoolPtr(r.GetAllowOutbound()),
		AllowInbound:    mesh.BoolPtr(r.GetAllowInbound()),
		AllowTransit:    mesh.BoolPtr(r.GetAllowTransit()),
	}
}

func (h *Handler) GetLocalTransportIdentity(
	_ context.Context,
	req *connect.Request[loomnetv1.GetLocalTransportIdentityRequest],
) (*connect.Response[loomnetv1.GetLocalTransportIdentityResponse], error) {
	if _, err := requireTransportCaller(req); err != nil {
		return nil, err
	}
	cur, _ := h.store.Get()
	peers := make([]*loomnetv1.TrustedPeerRecord, 0, len(cur.Peers))
	for _, p := range cur.Peers {
		peers = append(peers, peerTrustToProto(p))
	}
	return connect.NewResponse(&loomnetv1.GetLocalTransportIdentityResponse{
		NodeId:          cur.NodeID,
		SelfName:        cur.SelfName,
		SelfRole:        cur.SelfRole,
		Os:              runtime.GOOS + "/" + runtime.GOARCH,
		SpkiFingerprint: h.identity.SPKIFingerprint,
		CertDer:         append([]byte(nil), h.identity.CertDER...),
		Ed25519Seed:     append([]byte(nil), h.identity.Seed...),
		TrustedPeers:    peers,
	}), nil
}

func (h *Handler) IssueTransportPairToken(
	_ context.Context,
	req *connect.Request[loomnetv1.IssueTransportPairTokenRequest],
) (*connect.Response[loomnetv1.IssueTransportPairTokenResponse], error) {
	if _, err := requireTransportCaller(req); err != nil {
		return nil, err
	}
	ttl := defaultPairingTicketTTL
	if req.Msg.GetTtlMs() > 0 {
		ttl = time.Duration(req.Msg.GetTtlMs()) * time.Millisecond
	}
	tok, expMs := h.meshNode.IssuePairSecret(ttl)
	return connect.NewResponse(&loomnetv1.IssueTransportPairTokenResponse{
		Token:           tok,
		ExpiresAtUnixMs: expMs,
	}), nil
}

func (h *Handler) RedeemTransportPairToken(
	_ context.Context,
	req *connect.Request[loomnetv1.RedeemTransportPairTokenRequest],
) (*connect.Response[loomnetv1.RedeemTransportPairTokenResponse], error) {
	if _, err := requireTransportCaller(req); err != nil {
		return nil, err
	}
	if !h.meshNode.ConsumePairSecret(req.Msg.GetToken()) {
		return connect.NewResponse(&loomnetv1.RedeemTransportPairTokenResponse{
			Ok:           false,
			ErrorMessage: "invalid or expired pairing ticket",
		}), nil
	}
	canonical, err := h.persistVerifiedPeer(protoToPeerTrust(req.Msg.GetPeer()))
	if err != nil {
		return connect.NewResponse(&loomnetv1.RedeemTransportPairTokenResponse{
			Ok:           false,
			ErrorMessage: err.Error(),
		}), nil
	}
	return connect.NewResponse(&loomnetv1.RedeemTransportPairTokenResponse{
		Ok:            true,
		CanonicalPeer: peerTrustToProto(canonical),
	}), nil
}

func (h *Handler) UpsertVerifiedTransportPeer(
	ctx context.Context,
	req *connect.Request[loomnetv1.UpsertVerifiedTransportPeerRequest],
) (*connect.Response[loomnetv1.UpsertVerifiedTransportPeerResponse], error) {
	if _, err := requireTransportCaller(req); err != nil {
		return nil, err
	}
	provID := strings.TrimSpace(req.Msg.GetProviderId())
	inPeer := protoToPeerTrust(req.Msg.GetPeer())
	// Transport auto-reconnect (`OnPeerConnected`) updates endpoint reachability only and must never escalate directional auth.
	if cur, _ := h.store.Get(); len(cur.Peers) > 0 {
		for _, ex := range cur.Peers {
			if strings.EqualFold(ex.SPKIFingerprint, inPeer.SPKIFingerprint) || (inPeer.ID != "" && ex.ID == inPeer.ID) {
				inPeer.AllowOutbound = ex.AllowOutbound
				inPeer.AllowInbound = ex.AllowInbound
				inPeer.AllowTransit = ex.AllowTransit
				inPeer.AllowedScopes = slices.Clone(ex.AllowedScopes)
				inPeer.OutboundAuthState = ex.OutboundAuthState
				inPeer.Isolated = ex.Isolated
				// Provider records echo the last synced list. Only the active link is fresh.
				inPeer.Endpoints = nil
				break
			}
		}
	}
	if provID == "p2p" {
		// P2P punched endpoints are bound to `builtin.loomnet-p2p`'s specific NAT UDP socket; never pollute static `direct` endpoints.
		inPeer.Endpoints = nil
	} else if ep := strings.TrimSpace(req.Msg.GetActiveEndpoint()); ep != "" && !slices.Contains(inPeer.Endpoints, ep) {
		inPeer.Endpoints = append([]string{ep}, inPeer.Endpoints...)
	}
	canonical, err := h.persistVerifiedPeer(inPeer)
	if err != nil {
		if errors.Is(err, mesh.ErrPeerSPKIConflict) {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if provID != "" {
		h.routeBook.RecordSample(canonical.ID, provID, true, max(1, req.Msg.GetRttMs()), 0, 0, time.Now().UnixMilli())
	}
	go func() {
		h.refreshTransportProviders(h.rootCtx)
		h.syncTrustedPeersToTransportsAsync()
		h.meshNode.BroadcastTopologyGossip(h.rootCtx, h.meshNode.AllDirectNeighbors())
		h.publishFleetTopic()
	}()
	_ = ctx
	return connect.NewResponse(&loomnetv1.UpsertVerifiedTransportPeerResponse{
		CanonicalPeer: peerTrustToProto(canonical),
	}), nil
}

func (h *Handler) ReportTransportLinkSample(
	_ context.Context,
	req *connect.Request[loomnetv1.ReportTransportLinkSampleRequest],
) (*connect.Response[loomnetv1.ReportTransportLinkSampleResponse], error) {
	if _, err := requireTransportCaller(req); err != nil {
		return nil, err
	}
	provID := strings.TrimSpace(req.Msg.GetProviderId())
	peerID := strings.TrimSpace(req.Msg.GetPeerId())
	if provID != "" && peerID != "" {
		h.routeBook.RecordSample(
			peerID,
			provID,
			req.Msg.GetSuccess(),
			req.Msg.GetRttMs(),
			req.Msg.GetBytesTransferred(),
			req.Msg.GetDurationMs(),
			time.Now().UnixMilli(),
		)
	}
	return connect.NewResponse(&loomnetv1.ReportTransportLinkSampleResponse{}), nil
}

// RelayP2pSignalingOverMesh allows `builtin.loomnet-p2p` to exchange Ed25519-signed P2P STUN capsules across an existing
// `A - B - C` mesh path so `A` and `C` automatically hole-punch a direct 1-hop UDP P2P tunnel without needing Hub!
func (h *Handler) RelayP2PSignalingOverMesh(
	ctx context.Context,
	req *connect.Request[loomnetv1.RelayP2PSignalingOverMeshRequest],
) (*connect.Response[loomnetv1.RelayP2PSignalingOverMeshResponse], error) {
	targetID := strings.TrimSpace(req.Msg.GetTargetNodeId())
	cur, _ := h.store.Get()

	// 别的电脑送来的邀请只交给本机的打洞插件，不再往外转。它按 Hub 的设备 ID 称呼本机，
	// 和本机自己的节点 ID 不是一回事，所以不比对 ID：是不是给本机的，打洞插件按邀请里的公钥核对。
	originNode := strings.TrimSpace(req.Header().Get(node.HeaderOriginNode))
	if originNode != "" || targetID == "" || node.IsLocal(targetID, cur.NodeID) {
		callerPlugin := strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader))
		if originNode == "" && !isAllowedTransportCaller(callerPlugin) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("p2p mesh signaling requires authenticated peer or local p2p transport"))
		}
		if originNode != "" {
			originSPKI, ok := h.meshNode.VerifiedSPKIForNode(originNode)
			if !ok || !strings.EqualFold(strings.TrimSpace(req.Msg.GetSenderSpki()), originSPKI) {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("p2p signaling sender_spki mismatch with verified peer identity"))
			}
		}
		p2pCli := h.transportRPCClient("p2p")
		delivRes, err := p2pCli.DeliverMeshP2PSignaling(ctx, connect.NewRequest(&loomnetv1.DeliverMeshP2PSignalingRequest{
			Envelope: req.Msg,
		}))
		if err != nil {
			return nil, err
		}
		if delivRes.Msg.GetReply() == nil {
			return connect.NewResponse(&loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: "empty p2p signaling reply"}), nil
		}
		return connect.NewResponse(delivRes.Msg.GetReply()), nil
	}

	if _, err := requireTransportCaller(req); err != nil {
		return nil, err
	}
	if h.kernelURL == "" {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("kernel URL unset"))
	}
	refuse := func(err error) (*connect.Response[loomnetv1.RelayP2PSignalingOverMeshResponse], error) {
		return connect.NewResponse(&loomnetv1.RelayP2PSignalingOverMeshResponse{ErrorMessage: err.Error()}), nil
	}
	i := slices.IndexFunc(cur.Peers, func(p mesh.PeerTrust) bool { return p.ID == targetID })
	switch {
	case i < 0 || cur.Peers[i].Isolated:
		return refuse(reason.New(reason.AuthDenied, ""))
	case !outboundGranted(cur.Peers[i]):
		return refuse(reason.New(reason.AuthPending, ""))
	case !h.peerOnline(targetID):
		answer, err := h.exchangeOverHub(ctx, cur.Peers[i], req.Msg)
		if err != nil {
			return refuse(err)
		}
		return connect.NewResponse(&loomnetv1.RelayP2PSignalingOverMeshResponse{
			Accepted: true, AnswerCapsule: answer, ResponderUnixMs: time.Now().UnixMilli(),
		}), nil
	}
	// 已经有别的线路（中转或多跳）能到，就从那条线路交换，不麻烦 Hub。
	kHC := transport.CapabilityHTTPClient(h.internalHTTP, "", h.internalToken, "builtin.loomnet")
	remoteCoord := loomnetv1connect.NewLoomNetCoordinatorServiceClient(kHC, h.kernelURL, transport.DefaultConnectOptions()...)
	outReq := connect.NewRequest(req.Msg)
	outReq.Header().Set(node.HeaderTargetNode, targetID)
	return remoteCoord.RelayP2PSignalingOverMesh(node.WithTargetNode(ctx, targetID), outReq)
}

func (h *Handler) peerOnline(id string) bool {
	return slices.ContainsFunc(h.buildSnapshot().GetMachines(), func(m *loomnetv1.LoomMachineNode) bool {
		return m.GetId() == id && !m.GetIsSelf() && m.GetOnline()
	})
}

func (h *Handler) SetPeerRoutePreference(
	_ context.Context,
	req *connect.Request[loomnetv1.SetPeerRoutePreferenceRequest],
) (*connect.Response[loomnetv1.SetPeerRoutePreferenceResponse], error) {
	id := strings.TrimSpace(req.Msg.GetMachineId())
	cur, _ := h.store.Get()
	if id == "" || node.IsLocal(id, cur.NodeID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid remote machine_id is required"))
	}
	norm := h.routeBook.SetPreference(id, req.Msg.GetPreference())
	h.meshNode.PruneTunnelSessionsForTarget(id)
	_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		nextPrefs := maps.Clone(s.RoutePrefs)
		if nextPrefs == nil {
			nextPrefs = make(map[string]string)
		}
		if norm == loomwire.RoutePrefAuto {
			delete(nextPrefs, id)
		} else {
			nextPrefs[id] = norm
		}
		s.RoutePrefs = nextPrefs
		return s, nil
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.SetPeerRoutePreferenceResponse{Snapshot: h.buildSnapshot()}), nil
}

func (h *Handler) ProbePeerRoutes(
	ctx context.Context,
	req *connect.Request[loomnetv1.ProbePeerRoutesRequest],
) (*connect.Response[loomnetv1.ProbePeerRoutesResponse], error) {
	id := strings.TrimSpace(req.Msg.GetMachineId())
	if req.Msg.GetReconnect() && id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("请选择要重连的设备"))
	}
	h.refreshTransportProviders(ctx)
	cur, _ := h.store.Get()
	if req.Msg.GetReconnect() {
		if err := h.requestReconnect(cur, id); err != nil {
			return nil, err
		}
	} else {
		for _, p := range cur.Peers {
			if id == "" || p.ID == id {
				h.triggerAsyncProbe(p)
			}
		}
	}
	h.meshNode.BroadcastTopologyGossip(ctx, h.meshNode.AllDirectNeighbors())
	snap := h.buildSnapshot()
	var target *loomnetv1.LoomMachineNode
	for _, m := range snap.GetMachines() {
		if m.GetId() == id {
			target = m
			break
		}
	}
	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.ProbePeerRoutesResponse{
		ReconnectRequested: req.Msg.GetReconnect(),
		Peer:               target,
		Snapshot:           snap,
	}), nil
}
