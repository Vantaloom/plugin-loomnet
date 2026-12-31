package service

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/delivery"
	"vantaloom.dev/plugins/loomnet/reason"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	kernelv1 "vantaloom.dev/proto/gen/vantaloom/kernel/v1"
	"vantaloom.dev/proto/gen/vantaloom/kernel/v1/kernelv1connect"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/transport"
)

const InternalCoordinatorInboundStreamPath = "/internal/loomnet/v1/inbound-stream"

type cachedTransportProvider struct {
	providerID string
	pluginID   string
	summary    *loomnetv1.LoomTransportProviderSummary
	links      map[string]*loomnetv1.TransportPeerLink // peerID -> link
}

func (h *Handler) transportCapHTTPClient(providerID string) *http.Client {
	capName := loomwire.TransportCapabilityPrefix + providerID
	return transport.CapabilityHTTPClient(h.internalHTTP, capName, h.internalToken, "builtin.loomnet")
}

func (h *Handler) transportRPCClient(providerID string) loomnetv1connect.LoomTransportProviderServiceClient {
	return loomnetv1connect.NewLoomTransportProviderServiceClient(
		h.transportCapHTTPClient(providerID),
		h.kernelURL,
		transport.DefaultConnectOptions()...,
	)
}

// refreshTransportProviders queries Kernel `ListPlugins` for all enabled `loomnet.transport.*` providers,
// fetches each provider's live `DescribeTransport` state, and feeds RTT samples into `RouteBook`.
func (h *Handler) refreshTransportProviders(ctx context.Context) {
	if h.kernelURL == "" || h.internalToken == "" {
		return
	}
	rCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	kHC := transport.CapabilityHTTPClient(h.internalHTTP, "", h.internalToken, "builtin.loomnet")
	kernCli := kernelv1connect.NewKernelTransportServiceClient(kHC, h.kernelURL, transport.DefaultConnectOptions()...)
	listRes, err := kernCli.ListPlugins(rCtx, connect.NewRequest(&kernelv1.ListPluginsRequest{}))
	if err != nil {
		return
	}

	nextProviders := make(map[string]cachedTransportProvider)
	nowMs := time.Now().UnixMilli()

	for _, p := range listRes.Msg.GetPlugins() {
		if p == nil || p.GetSupersededBy() != "" {
			continue
		}
		for _, prov := range p.GetProvides() {
			if !strings.HasPrefix(prov, loomwire.TransportCapabilityPrefix) {
				continue
			}
			provID := strings.TrimPrefix(prov, loomwire.TransportCapabilityPrefix)
			if provID == "" {
				continue
			}
			plugID := p.GetPluginId()
			if !p.GetEnabled() || p.GetRuntimeState() == kernelv1.PluginRuntimeState_PLUGIN_RUNTIME_STATE_CIRCUIT_OPEN {
				nextProviders[provID] = cachedTransportProvider{
					providerID: provID,
					pluginID:   plugID,
					summary: &loomnetv1.LoomTransportProviderSummary{
						ProviderId:           provID,
						PluginId:             plugID,
						DisplayName:          provID,
						Enabled:              p.GetEnabled(),
						Healthy:              false,
						HubReportingReserved: true,
					},
					links: make(map[string]*loomnetv1.TransportPeerLink),
				}
				continue
			}

			cli := h.transportRPCClient(provID)
			dCtx, dCancel := context.WithTimeout(rCtx, 2*time.Second)
			descRes, dErr := cli.DescribeTransport(dCtx, connect.NewRequest(&loomnetv1.DescribeTransportRequest{}))
			dCancel()
			if dErr != nil {
				nextProviders[provID] = cachedTransportProvider{
					providerID: provID,
					pluginID:   plugID,
					summary: &loomnetv1.LoomTransportProviderSummary{
						ProviderId:           provID,
						PluginId:             plugID,
						DisplayName:          provID,
						Enabled:              true,
						Healthy:              false,
						HubReportingReserved: true,
						StatusDetail:         dErr.Error(),
					},
					links: make(map[string]*loomnetv1.TransportPeerLink),
				}
				continue
			}

			sum := descRes.Msg.GetSummary()
			provEnabled := true
			if sum != nil {
				provEnabled = descRes.Msg.GetSummary().GetEnabled()
			} else {
				sum = &loomnetv1.LoomTransportProviderSummary{}
			}
			sum.ProviderId = provID
			sum.PluginId = plugID
			if sum.DisplayName == "" {
				sum.DisplayName = provID
			}
			sum.Enabled = provEnabled
			sum.HubReportingReserved = true

			linkMap := make(map[string]*loomnetv1.TransportPeerLink, len(descRes.Msg.GetLinks()))
			if provEnabled {
				for _, lnk := range descRes.Msg.GetLinks() {
					if lnk == nil || lnk.GetPeerId() == "" {
						continue
					}
					linkMap[lnk.GetPeerId()] = lnk
					if lnk.GetConnected() {
						var liveBytes uint64
						if tf := lnk.GetTraffic(); tf != nil {
							liveBytes = tf.GetTxBytesPerSec() + tf.GetRxBytesPerSec()
						}
						if liveBytes >= 64*1024 {
							h.routeBook.RecordSample(lnk.GetPeerId(), provID, true, max(1, lnk.GetRttMs()), liveBytes, 1000, nowMs)
						} else {
							h.routeBook.RecordSample(lnk.GetPeerId(), provID, true, max(1, lnk.GetRttMs()), 0, 0, nowMs)
						}
					}
				}
			}
			nextProviders[provID] = cachedTransportProvider{
				providerID: provID,
				pluginID:   plugID,
				summary:    sum,
				links:      linkMap,
			}
		}
	}

	h.tpMu.Lock()
	h.transportProviders = nextProviders
	h.tpMu.Unlock()
}

func (h *Handler) syncTrustedPeersToTransportsAsync() {
	if h.kernelURL == "" || h.internalToken == "" {
		return
	}
	cur, _ := h.store.Get()
	records := make([]*loomnetv1.TrustedPeerRecord, 0, len(cur.Peers))
	for _, p := range cur.Peers {
		records = append(records, peerTrustToProto(p))
	}

	for _, pid := range h.enabledProviders() {
		go func(providerID string) {
			sCtx, cancel := context.WithTimeout(h.rootCtx, 2*time.Second)
			defer cancel()
			_, _ = h.transportRPCClient(providerID).SyncTrustedPeers(sCtx, connect.NewRequest(&loomnetv1.SyncTrustedPeersRequest{
				TrustedPeers: records,
				SelfName:     cur.SelfName,
				SelfRole:     cur.SelfRole,
			}))
		}(pid)
	}
}

func (h *Handler) enabledProviders() []string {
	h.tpMu.RLock()
	defer h.tpMu.RUnlock()
	ids := make([]string, 0, len(h.transportProviders))
	for id, tp := range h.transportProviders {
		if tp.summary.GetEnabled() {
			ids = append(ids, id)
		}
	}
	return ids
}

func (h *Handler) externalDirectNeighbors() []loomwire.TopologyNeighbor {
	h.tpMu.RLock()
	defer h.tpMu.RUnlock()
	var out []loomwire.TopologyNeighbor
	for provID, tp := range h.transportProviders {
		if provID == "public" || !tp.summary.GetEnabled() {
			continue
		}
		for peerID, lnk := range tp.links {
			if lnk.GetConnected() && lnk.GetSpkiFingerprint() != "" {
				out = append(out, loomwire.TopologyNeighbor{
					NodeID:    peerID,
					SPKI:      strings.ToLower(lnk.GetSpkiFingerprint()),
					Transport: provID,
					RTTMs:     max(1, lnk.GetRttMs()),
				})
			}
		}
	}
	return out
}

func (h *Handler) buildRoutesForPeer(selfID, selfName string, peerID, peerName, peerSPKI string, peerEndpoints []string, isolated bool, multiHopPaths []loomwire.MultiHopPath, nowMs int64, pin string) ([]*loomnetv1.LoomCandidateRoute, string) {
	if isolated {
		return nil, ""
	}
	var inputs []loomwire.RouteInput

	// 1. Modular transport providers (`lan`, `p2p`, etc.)
	h.tpMu.RLock()
	for provID, tp := range h.transportProviders {
		if !tp.summary.GetEnabled() {
			continue
		}
		// 没连上、只带着原因的那种不是一条线路。
		if lnk, ok := tp.links[peerID]; ok && (lnk.GetConnected() || reason.Parse(lnk.GetDetail()) == nil) {
			trKind := lnk.GetTransport()
			if trKind == loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_UNSPECIFIED {
				if provID == "lan" {
					trKind = loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_LAN
				} else if provID == "p2p" {
					trKind = loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_P2P
				} else {
					trKind = loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_DIRECT
				}
			}
			ids, names := []string{selfID, peerID}, []string{selfName, peerName}
			if provID == "public" && lnk.Detail != "" {
				ids = []string{selfID, lnk.Detail, peerID}
				names = []string{selfName, lnk.ViaMachineName, peerName}
			}
			inputs = append(inputs, loomwire.RouteInput{
				RouteID:          provID,
				ProviderPluginID: tp.pluginID,
				Transport:        trKind,
				HopNodeIDs:       ids,
				HopNodeNames:     names,
				Endpoint:         lnk.GetRemoteEndpoint(),
				Reachable:        lnk.GetConnected(),
				InstantRTTMs:     lnk.GetRttMs(),
				InstantBps:       lnk.GetEstBandwidthBps(),
				Traffic:          lnk.GetTraffic(),
			})
		}
	}
	h.tpMu.RUnlock()

	// 2. Built-in direct QUIC link (backwards-compatible direct/ticket endpoint)
	qOnline, qRTT := h.meshNode.PeerLiveState(peerID)
	if !qOnline {
		qOnline, qRTT = h.cachedProbeState(peerID)
	}
	if qOnline || len(peerEndpoints) > 0 {
		ep := ""
		trKind := loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_DIRECT
		if len(peerEndpoints) > 0 {
			ep = peerEndpoints[0]
			if mesh.IsRFC1918OrLoopback(ep) {
				trKind = loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_LAN
			}
		}
		inputs = append(inputs, loomwire.RouteInput{
			RouteID:          "direct",
			ProviderPluginID: "builtin.loomnet",
			Transport:        trKind,
			HopNodeIDs:       []string{selfID, peerID},
			HopNodeNames:     []string{selfName, peerName},
			Endpoint:         ep,
			Reachable:        qOnline,
			InstantRTTMs:     qRTT,
			Traffic:          h.meshNode.DirectPeerTraffic(peerID),
		})
	}

	// 3. Multi-hop transitive mesh paths (`A -> B -> C`)
	for _, mp := range multiHopPaths {
		if !strings.EqualFold(mp.TargetCard.SPKI, peerSPKI) && peerSPKI != "" {
			continue
		}
		inputs = append(inputs, loomwire.RouteInput{
			RouteID:          loomwire.RoutePrefViaPfx + mp.FirstHopID,
			ProviderPluginID: "builtin.loomnet",
			Transport:        loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH,
			HopNodeIDs:       mp.HopNodeIDs,
			HopNodeNames:     mp.HopNodeNames,
			Endpoint:         "mesh://" + strings.Join(mp.HopNodeIDs, "/"),
			Reachable:        true,
			InstantRTTMs:     mp.TotalRTTMs,
			Traffic:          h.meshNode.MeshPeerTraffic(peerID),
		})
	}

	if pin != "" {
		inputs = slices.DeleteFunc(inputs, func(r loomwire.RouteInput) bool {
			return r.RouteID != "public" || len(r.HopNodeIDs) != 3 || r.HopNodeIDs[1] != pin
		})
	}
	return h.routeBook.RankRoutes(peerID, inputs, nowMs)
}

// dispatchRoundTrip executes an outbound cross-machine RPC over the top-ranked learned/preferred route,
// recording live telemetry and failing over automatically to backup routes if a retryable link error occurs.
func (h *Handler) dispatchRoundTrip(ctx context.Context, targetID string, qos commonv1.QosTier, req *http.Request) (*http.Response, error) {
	cur, _ := h.store.Get()
	nowMs := time.Now().UnixMilli()

	var peer *mesh.PeerTrust
	for i := range cur.Peers {
		if cur.Peers[i].ID == targetID {
			peer = &cur.Peers[i]
			break
		}
	}
	if peer != nil && peer.Isolated {
		return nil, fmt.Errorf("%w: peer %q is isolated", node.ErrNodeOffline, targetID)
	}
	if peer != nil && !peer.OutboundAllowed() {
		return newPeerPermissionDeniedResponse(req, fmt.Sprintf("outbound directional access to %q is not authorized", targetID)), nil
	}
	if peer != nil && (peer.OutboundAuthState == "pending" || peer.OutboundAuthState == "denied") {
		return newPeerPermissionDeniedResponse(req, fmt.Sprintf("directional access to %q is %s on target machine", targetID, peer.OutboundAuthState)), nil
	}

	var targetName, targetSPKI, pin string
	var targetEndpoints []string
	if peer != nil {
		pin = peer.PublicPin
		targetName = peer.Name
		targetSPKI = peer.SPKIFingerprint
		targetEndpoints = peer.DialEndpoints()
	} else if card, ok := h.routeBook.VerifiedCardFor(targetID); ok {
		targetName = card.Name
		targetSPKI = card.SPKI
	}

	allMulti := h.computeCurrentMultiHopMap(cur)
	ranked, _ := h.buildRoutesForPeer(cur.NodeID, cur.SelfName, targetID, targetName, targetSPKI, targetEndpoints, false, allMulti[targetID], nowMs, pin)

	if pin != "" && (len(ranked) == 0 || !ranked[0].Reachable) {
		return nil, reason.New(reason.RelayUnavailable, pin)
	}

	var body *delivery.Body
	if req.Body != nil && req.Body != http.NoBody {
		body = delivery.NewBody(req.Body)
		defer body.Done()
	}
	attempt := func(routeID string) (*http.Response, error) {
		sent := req
		if body != nil {
			sent = req.Clone(ctx)
			sent.Body = body.Open()
		}
		t0 := time.Now()
		resp, err := h.roundTripVia(ctx, routeID, targetID, targetSPKI, qos, sent)
		durMs := max(uint64(1), uint64(time.Since(t0).Milliseconds()))
		if err == nil {
			h.routeBook.RecordSample(targetID, routeID, true, uint32(durMs), 0, durMs, time.Now().UnixMilli())
		} else if ctx.Err() == nil {
			h.routeBook.RecordSample(targetID, routeID, false, 0, 0, durMs, time.Now().UnixMilli())
		}
		return resp, err
	}

	var lastErr error
	for idx, r := range ranked {
		if !r.GetReachable() && idx > 0 {
			continue
		}
		resp, err := attempt(r.GetRouteId())
		if err == nil {
			return resp, nil
		}
		lastErr = err
		// 送出去过的写操作可能已经执行，换线重放会执行两次。
		safe := delivery.IsNotSent(err) || req.Method == http.MethodGet || req.Method == http.MethodHead
		if !safe || ctx.Err() != nil || body != nil && !body.Replayable() {
			return nil, err
		}
	}

	// Final direct dial attempt if peer has static endpoints that weren't marked live yet.
	if lastErr == nil && peer != nil && len(targetEndpoints) > 0 {
		return attempt("direct")
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, node.ErrNodeOffline
}

func (h *Handler) roundTripVia(ctx context.Context, routeID, targetID, targetSPKI string, qos commonv1.QosTier, req *http.Request) (*http.Response, error) {
	if hopID, viaHop := strings.CutPrefix(routeID, loomwire.RoutePrefViaPfx); viaHop {
		if targetSPKI == "" {
			return nil, delivery.NotSent(fmt.Errorf("missing verified SPKI for multi-hop peer %s", targetID))
		}
		return h.meshNode.RoundTripViaTunnel(ctx, targetID, targetSPKI, hopID, qos, req)
	}
	if routeID == "direct" {
		return h.meshNode.RoundTripPeer(ctx, targetID, qos, req)
	}
	if h.kernelURL == "" {
		return nil, delivery.NotSent(node.ErrNodeOffline)
	}
	resp, err := loomwire.ForwardRoundTripViaTransportPlugin(ctx, h.transportCapHTTPClient(routeID), h.kernelURL, targetID, qos, req)
	if err != nil {
		return nil, err
	}
	return delivery.FromPlugin(resp)
}
