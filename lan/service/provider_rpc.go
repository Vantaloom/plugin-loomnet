package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/lan/lan"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/transport"
)

func protoPeersToLan(in []*loomnetv1.TrustedPeerRecord) []lan.TrustedPeer {
	out := make([]lan.TrustedPeer, 0, len(in))
	for _, r := range in {
		if r == nil {
			continue
		}
		out = append(out, lan.TrustedPeer{
			ID:            strings.TrimSpace(r.GetId()),
			Name:          strings.TrimSpace(r.GetName()),
			Role:          strings.TrimSpace(r.GetRole()),
			OS:            strings.TrimSpace(r.GetOs()),
			SPKI:          strings.ToLower(strings.TrimSpace(r.GetSpkiFingerprint())),
			Endpoints:     slices.Clone(r.GetEndpoints()),
			Isolated:      r.GetIsolated(),
			AllowedScopes: slices.Clone(r.GetAllowedScopes()),
			AllowOutbound: lan.BoolPtr(r.GetAllowOutbound()),
			AllowInbound:  lan.BoolPtr(r.GetAllowInbound()),
			AllowTransit:  lan.BoolPtr(r.GetAllowTransit()),
		})
	}
	return out
}

func lanPeerToProto(p lan.TrustedPeer) *loomnetv1.TrustedPeerRecord {
	return &loomnetv1.TrustedPeerRecord{
		Id:              p.ID,
		Name:            p.Name,
		Role:            p.Role,
		Os:              p.OS,
		SpkiFingerprint: p.SPKI,
		Endpoints:       slices.Clone(p.Endpoints),
		Isolated:        p.Isolated,
		AllowedScopes:   slices.Clone(p.AllowedScopes),
		AllowOutbound:   p.OutboundAllowed(),
		AllowInbound:    p.InboundAllowed(),
		AllowTransit:    p.TransitAllowed(),
	}
}

func (h *Handler) redeemTokenViaCoordinator(ctx context.Context, token string, peer lan.TrustedPeer) (lan.TrustedPeer, error) {
	cli := h.coordinatorClient()
	if cli == nil {
		return peer, nil
	}
	rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	res, err := cli.RedeemTransportPairToken(rCtx, connect.NewRequest(&loomnetv1.RedeemTransportPairTokenRequest{
		Token: token,
		Peer:  lanPeerToProto(peer),
	}))
	if err != nil {
		return lan.TrustedPeer{}, err
	}
	if !res.Msg.GetOk() {
		return lan.TrustedPeer{}, errors.New(res.Msg.GetErrorMessage())
	}
	if cp := res.Msg.GetCanonicalPeer(); cp != nil {
		converted := protoPeersToLan([]*loomnetv1.TrustedPeerRecord{cp})
		if len(converted) == 1 {
			return converted[0], nil
		}
	}
	return peer, nil
}

func (h *Handler) reportConnectedPeerToCoordinator(peer lan.TrustedPeer, activeEndpoint string, rttMs uint32) {
	cli := h.coordinatorClient()
	if cli == nil {
		return
	}
	go func() {
		uCtx, cancel := context.WithTimeout(h.rootCtx, 4*time.Second)
		defer cancel()
		_, _ = cli.UpsertVerifiedTransportPeer(uCtx, connect.NewRequest(&loomnetv1.UpsertVerifiedTransportPeerRequest{
			ProviderId:     "lan",
			Peer:           lanPeerToProto(peer),
			ActiveEndpoint: activeEndpoint,
			RttMs:          rttMs,
		}))
	}()
}

func (h *Handler) forwardInboundMeshStreamToCoordinator(st loomwire.StreamReadWriteCloser, peerSPKILower string, kind byte) {
	defer st.Close()
	if h.kernelURL == "" {
		st.CancelReadSide()
		return
	}
	hc := transport.CapabilityHTTPClient(h.internalHTTP, "loomnet", h.internalToken, "builtin.loomnet-lan")
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(h.rootCtx, http.MethodPost, h.kernelURL+"/internal/loomnet/v1/inbound-stream", pr)
	if err != nil {
		st.CancelReadSide()
		return
	}
	req.Header.Set("Content-Type", "application/vnd.vantaloom.rawstream")
	req.Header.Set(loomwire.HeaderTransportPeerSPKI, peerSPKILower)
	req.Header.Set(loomwire.HeaderTransportKind, strconv.Itoa(int(kind)))

	go func() {
		_, cErr := io.Copy(pw, st)
		_ = pw.CloseWithError(cErr)
	}()
	resp, err := hc.Do(req)
	if err != nil {
		_ = pr.Close()
		st.CancelReadSide()
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		st.CancelReadSide()
		return
	}
	_, _ = io.Copy(st, resp.Body)
}

func (h *Handler) requireCoordinatorCaller(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get(transport.CallerPluginHeader)) == "builtin.loomnet"
}

func (h *Handler) DescribeTransport(_ context.Context, req *connect.Request[loomnetv1.DescribeTransportRequest]) (*connect.Response[loomnetv1.DescribeTransportResponse], error) {
	if h.kernelURL != "" && strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader)) != "builtin.loomnet" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("restricted to builtin.loomnet"))
	}
	cur, _ := h.store.Get()
	port := h.quicNode.ListenPort()
	var eps []string
	if cur.Enabled {
		eps = h.advertisedEndpoints(cur, port)
	}
	pm := h.portMapper.State()

	detail := "局域网双栈 QUIC 就绪"
	if !cur.Enabled {
		detail = "已停用"
	}
	pubEP := strings.TrimSpace(cur.PublicAdvertiseHostPort)
	if pm.Active {
		pubEP = pm.ExternalIP + ":" + strconv.FormatUint(uint64(pm.ExternalPort), 10)
		detail = pm.Protocol + " 映射 " + pubEP
	}
	listenAddr := ""
	if len(eps) > 0 {
		listenAddr = eps[0]
	}
	var links []*loomnetv1.TransportPeerLink
	if cur.Enabled {
		activeLinks := h.quicNode.ActiveLinks()
		links = make([]*loomnetv1.TransportPeerLink, 0, len(activeLinks))
		for _, al := range activeLinks {
			tf := h.quicNode.PeerTraffic(al.PeerID)
			estBps := uint64(100_000_000)
			if liveBits := (tf.GetTxBytesPerSec() + tf.GetRxBytesPerSec()) * 8; liveBits > estBps {
				estBps = liveBits
			}
			links = append(links, &loomnetv1.TransportPeerLink{
				PeerId:          al.PeerID,
				SpkiFingerprint: al.SPKI,
				Transport:       loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_LAN,
				RemoteEndpoint:  al.Endpoint,
				Connected:       true,
				RttMs:           al.RTTMs,
				EstBandwidthBps: estBps,
				Traffic:         tf,
			})
		}
	}
	var hubCandidates []*loomnetv1.HubReportCandidate
	for _, ep := range eps {
		hubCandidates = append(hubCandidates, &loomnetv1.HubReportCandidate{
			Protocol: "quic",
			Address:  ep,
			Scope:    "lan",
			Priority: 200,
		})
	}
	return connect.NewResponse(&loomnetv1.DescribeTransportResponse{
		Summary: &loomnetv1.LoomTransportProviderSummary{
			ProviderId:           "lan",
			PluginId:             "builtin.loomnet-lan",
			DisplayName:          "局域网与内外网直连",
			Enabled:              cur.Enabled,
			Healthy:              cur.Enabled && port > 0,
			Transport:            loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_LAN,
			ListenAddr:           listenAddr,
			PublicEndpoint:       pubEP,
			LocalCandidates:      eps,
			StatusDetail:         detail,
			HubReportingReserved: true,
		},
		Links:         links,
		HubCandidates: hubCandidates,
	}), nil
}

func (h *Handler) SyncTrustedPeers(_ context.Context, req *connect.Request[loomnetv1.SyncTrustedPeersRequest]) (*connect.Response[loomnetv1.SyncTrustedPeersResponse], error) {
	if strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader)) != "builtin.loomnet" && h.kernelURL != "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("restricted to builtin.loomnet"))
	}
	h.quicNode.SyncTrustedPeers(protoPeersToLan(req.Msg.GetTrustedPeers()), req.Msg.GetSelfName(), req.Msg.GetSelfRole())
	return connect.NewResponse(&loomnetv1.SyncTrustedPeersResponse{}), nil
}

func (h *Handler) ProbeTransportPeer(ctx context.Context, req *connect.Request[loomnetv1.ProbeTransportPeerRequest]) (*connect.Response[loomnetv1.ProbeTransportPeerResponse], error) {
	if strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader)) != "builtin.loomnet" && h.kernelURL != "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("restricted to builtin.loomnet"))
	}
	var lastErr error
	for _, ep := range req.Msg.GetEndpoints() {
		_, _, _, rtt, err := h.quicNode.Probe(ctx, ep)
		if err == nil {
			return connect.NewResponse(&loomnetv1.ProbeTransportPeerResponse{
				Reachable:      true,
				RttMs:          rtt,
				ActiveEndpoint: ep,
			}), nil
		}
		lastErr = err
	}
	errMsg := "no reachable LAN endpoint"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	return connect.NewResponse(&loomnetv1.ProbeTransportPeerResponse{
		Reachable:    false,
		ErrorMessage: errMsg,
	}), nil
}

func (h *Handler) WrapMux(connectMux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case loomwire.InternalTransportRoundTripPath:
			if !h.requireCoordinatorCaller(r) {
				http.Error(w, "forbidden transport caller", http.StatusForbidden)
				return
			}
			loomwire.ServeInternalTransportRoundTrip(w, r, func(ctx context.Context, peerID string, qos commonv1.QosTier, req *http.Request) (*http.Response, error) {
				return h.quicNode.RoundTripPeer(ctx, peerID, qos, req)
			})
			return
		case loomwire.InternalTransportStreamPath:
			if !h.requireCoordinatorCaller(r) {
				http.Error(w, "forbidden transport caller", http.StatusForbidden)
				return
			}
			loomwire.ServeInternalTransportStream(w, r, func(ctx context.Context, peerID, _ string, kind byte) (loomwire.StreamReadWriteCloser, error) {
				return h.quicNode.OpenRawStream(ctx, peerID, kind)
			})
			return
		default:
			connectMux.ServeHTTP(w, r)
		}
	})
}
