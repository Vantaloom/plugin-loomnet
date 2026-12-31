package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/delivery"
	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/transport"
)

func protoPeersToP2p(in []*loomnetv1.TrustedPeerRecord) []p2p.TrustedPeer {
	out := make([]p2p.TrustedPeer, 0, len(in))
	for _, r := range in {
		if r == nil {
			continue
		}
		out = append(out, p2p.TrustedPeer{
			ID:            strings.TrimSpace(r.GetId()),
			Name:          strings.TrimSpace(r.GetName()),
			Role:          strings.TrimSpace(r.GetRole()),
			OS:            strings.TrimSpace(r.GetOs()),
			SPKI:          strings.ToLower(strings.TrimSpace(r.GetSpkiFingerprint())),
			Endpoints:     slices.Clone(r.GetEndpoints()),
			Isolated:      r.GetIsolated(),
			AllowedScopes: slices.Clone(r.GetAllowedScopes()),
			AllowOutbound: p2p.BoolPtr(r.GetAllowOutbound()),
			AllowInbound:  p2p.BoolPtr(r.GetAllowInbound()),
			AllowTransit:  p2p.BoolPtr(r.GetAllowTransit()),
		})
	}
	return out
}

func p2pPeerToProto(p p2p.TrustedPeer) *loomnetv1.TrustedPeerRecord {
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

func (h *Handler) reportConnectedPeerToCoordinator(peer p2p.TrustedPeer, activeEndpoint, _ string, rttMs uint32) {
	cli := h.coordinatorClient()
	if cli == nil {
		return
	}
	go func() {
		uCtx, cancel := context.WithTimeout(h.rootCtx, 4*time.Second)
		defer cancel()
		_, _ = cli.UpsertVerifiedTransportPeer(uCtx, connect.NewRequest(&loomnetv1.UpsertVerifiedTransportPeerRequest{
			ProviderId:     "p2p",
			Peer:           p2pPeerToProto(peer),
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
	hc := transport.CapabilityHTTPClient(h.internalHTTP, "loomnet", h.internalToken, "builtin.loomnet-p2p")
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
	port := h.engine.ListenPort()
	prof := h.engine.CachedNAT()

	pubEP := ""
	natLabel := ""
	var localCands []string
	var hubCands []*loomnetv1.HubReportCandidate
	if cur.Enabled && prof != nil {
		natLabel = prof.GetBehaviorLabel()
		localCands = slices.Clone(prof.GetLocalCandidates())
		if prof.GetMappedIpv4() != "" && prof.GetMappedPort() > 0 {
			pubEP = fmt.Sprintf("%s:%d", prof.GetMappedIpv4(), prof.GetMappedPort())
			hubCands = append(hubCands, &loomnetv1.HubReportCandidate{
				Protocol: "quic-p2p",
				Address:  pubEP,
				Scope:    "public-stun",
				Priority: 150,
			})
		}
		for _, lc := range localCands {
			scope := "lan"
			prio := uint32(100)
			if strings.HasPrefix(lc, "[") {
				scope = "ipv6-gua"
				prio = 180
			}
			hubCands = append(hubCands, &loomnetv1.HubReportCandidate{
				Protocol: "quic-p2p",
				Address:  lc,
				Scope:    scope,
				Priority: prio,
			})
		}
	}
	listenAddr := ""
	if port > 0 {
		listenAddr = fmt.Sprintf("0.0.0.0:%d", port)
	}
	detail := "UDP 单栈复用打洞就绪"
	if !cur.Enabled {
		detail = "已停用"
	} else if natLabel != "" {
		detail = natLabel
	}

	var links []*loomnetv1.TransportPeerLink
	if cur.Enabled {
		for _, s := range h.engine.SessionsSnapshot() {
			if !s.GetConnected() {
				continue
			}
			tf := h.engine.PeerTraffic(s.GetPeerId())
			estBps := uint64(50_000_000)
			if liveBits := (tf.GetTxBytesPerSec() + tf.GetRxBytesPerSec()) * 8; liveBits > estBps {
				estBps = liveBits
			}
			links = append(links, &loomnetv1.TransportPeerLink{
				PeerId:          s.GetPeerId(),
				SpkiFingerprint: s.GetSpkiFingerprint(),
				Transport:       loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_P2P,
				RemoteEndpoint:  s.GetRemoteAddr(),
				Connected:       true,
				RttMs:           max(1, s.GetRttMs()),
				EstBandwidthBps: estBps,
				Detail:          s.GetStrategyUsed(),
				Traffic:         tf,
			})
		}
		h.mu.RLock()
		for id, state := range h.punches {
			if conn, _ := h.engine.ActiveConn(id); conn == nil && state.problem != nil {
				links = append(links, &loomnetv1.TransportPeerLink{
					PeerId: id, Transport: loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_P2P, Detail: state.problem.Error(),
				})
			}
		}
		h.mu.RUnlock()
	}

	return connect.NewResponse(&loomnetv1.DescribeTransportResponse{
		Summary: &loomnetv1.LoomTransportProviderSummary{
			ProviderId:           "p2p",
			PluginId:             "builtin.loomnet-p2p",
			DisplayName:          "P2P 智能打洞直连",
			Enabled:              cur.Enabled,
			Healthy:              cur.Enabled && port > 0,
			Transport:            loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_P2P,
			ListenAddr:           listenAddr,
			PublicEndpoint:       pubEP,
			NatType:              natLabel,
			LocalCandidates:      localCands,
			HubReportingReserved: true,
			StatusDetail:         detail,
		},
		Links:         links,
		HubCandidates: hubCands,
	}), nil
}

func (h *Handler) SyncTrustedPeers(_ context.Context, req *connect.Request[loomnetv1.SyncTrustedPeersRequest]) (*connect.Response[loomnetv1.SyncTrustedPeersResponse], error) {
	if strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader)) != "builtin.loomnet" && h.kernelURL != "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("restricted to builtin.loomnet"))
	}
	h.engine.SyncTrustedPeers(protoPeersToP2p(req.Msg.GetTrustedPeers()), req.Msg.GetSelfName(), req.Msg.GetSelfRole())
	h.wakeAutoConnect()
	return connect.NewResponse(&loomnetv1.SyncTrustedPeersResponse{}), nil
}

func (h *Handler) wakeAutoConnect() {
	select {
	case h.punchWake <- struct{}{}:
	default:
	}
}

func (h *Handler) ProbeTransportPeer(_ context.Context, req *connect.Request[loomnetv1.ProbeTransportPeerRequest]) (*connect.Response[loomnetv1.ProbeTransportPeerResponse], error) {
	if strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader)) != "builtin.loomnet" && h.kernelURL != "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("restricted to builtin.loomnet"))
	}
	id := strings.TrimSpace(req.Msg.GetPeerId())
	conn, sess := h.engine.ActiveConn(id)
	if conn != nil && sess != nil {
		return connect.NewResponse(&loomnetv1.ProbeTransportPeerResponse{
			Reachable:      true,
			RttMs:          max(1, sess.RTTMs),
			ActiveEndpoint: sess.RemoteAddr,
		}), nil
	}
	if req.Msg.GetReconnect() {
		cur, _ := h.store.Get()
		peer, ok := h.engine.TrustedPeerByID(id)
		if !ok || !peer.OutboundAllowed() || !strings.EqualFold(peer.SPKI, req.Msg.GetSpkiFingerprint()) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("没有这台设备的出站授权"))
		}
		if cur.Enabled && (cur.AutoMeshDirectUpgrade || req.Msg.GetManual()) && h.beginPunch(id, mappingKey(h.engine.CachedNAT()), true) {
			go h.connectPeer(h.rootCtx, id, req.Msg.GetManual())
		}
		return connect.NewResponse(&loomnetv1.ProbeTransportPeerResponse{}), nil
	}
	return connect.NewResponse(&loomnetv1.ProbeTransportPeerResponse{ErrorMessage: "no active P2P session"}), nil
}

func (h *Handler) WrapMux(connectMux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case loomwire.InternalTransportRoundTripPath:
			if !h.requireCoordinatorCaller(r) {
				http.Error(w, "forbidden transport caller", http.StatusForbidden)
				return
			}
			loomwire.ServeInternalTransportRoundTrip(w, r, delivery.Report(w, h.engine.RoundTripPeer))
			return
		case loomwire.InternalTransportStreamPath:
			if !h.requireCoordinatorCaller(r) {
				http.Error(w, "forbidden transport caller", http.StatusForbidden)
				return
			}
			loomwire.ServeInternalTransportStream(w, r, func(ctx context.Context, peerID, _ string, kind byte) (loomwire.StreamReadWriteCloser, error) {
				return h.engine.OpenRawStream(ctx, peerID, kind)
			})
			return
		default:
			connectMux.ServeHTTP(w, r)
		}
	})
}
