package service

import (
	"context"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

func (s persistedLoomState) Clone() persistedLoomState {
	cp := s
	if s.Peers != nil {
		cp.Peers = make([]mesh.PeerTrust, len(s.Peers))
		for i := range s.Peers {
			cp.Peers[i] = s.Peers[i].Clone()
		}
	}
	if s.RoutePrefs != nil {
		cp.RoutePrefs = make(map[string]string, len(s.RoutePrefs))
		for k, v := range s.RoutePrefs {
			cp.RoutePrefs[k] = v
		}
	}
	if s.PendingPrompts != nil {
		cp.PendingPrompts = make([]persistedInboundPrompt, len(s.PendingPrompts))
		for i := range s.PendingPrompts {
			pr := s.PendingPrompts[i]
			pr.FromEndpoints = slices.Clone(pr.FromEndpoints)
			cp.PendingPrompts[i] = pr
		}
	}
	cp.BlockedTransitIDs = slices.Clone(s.BlockedTransitIDs)
	cp.RevokedInbound = slices.Clone(s.RevokedInbound)
	cp.InboundEdgeIDs = maps.Clone(s.InboundEdgeIDs)
	cp.OutboundEdgeIDs = maps.Clone(s.OutboundEdgeIDs)
	return cp
}

func transportLabel(kind loomnetv1.LoomTransportKind) (string, string) {
	switch kind {
	case loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_LOCAL:
		return "local", "本机"
	case loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_LAN:
		return "lan", "局域网 QUIC"
	case loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_DIRECT:
		return "direct", "内外网直连"
	case loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_PUBLIC:
		return "public", "公网 TCP"
	case loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_P2P:
		return "p2p", "P2P 打洞直连"
	case loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH:
		return "mesh", "网格跨跳"
	case loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_RELAY:
		return "relay", "Hub 中继"
	default:
		return "offline", "离线"
	}
}

// transportKind 认出 transportLabel 写给 Hub 的那个词。
func transportKind(wire string) loomnetv1.LoomTransportKind {
	for kind := range loomnetv1.LoomTransportKind_name {
		if known, _ := transportLabel(loomnetv1.LoomTransportKind(kind)); known == wire {
			return loomnetv1.LoomTransportKind(kind)
		}
	}
	return loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_OFFLINE
}

func (h *Handler) computeCurrentMultiHopMap(cur persistedLoomState) map[string][]loomwire.MultiHopPath {
	directMap := make(map[string]uint32)
	for _, nb := range h.meshNode.AllDirectNeighbors() {
		directMap[nb.NodeID] = nb.RTTMs
	}
	for _, p := range cur.Peers {
		if p.Isolated {
			continue
		}
		if _, exists := directMap[p.ID]; !exists {
			if ok, rtt := h.cachedProbeState(p.ID); ok {
				directMap[p.ID] = max(1, rtt)
			}
		}
	}
	isolated := make(map[string]bool)
	for _, p := range cur.Peers {
		if p.Isolated {
			isolated[p.ID] = true
		}
	}
	paths := h.routeBook.ComputeMultiHopPaths(cur.NodeID, cur.SelfName, directMap, isolated, mesh.TopologyMaxAgeMs, time.Now().UnixMilli())
	for target, routes := range paths {
		paths[target] = slices.DeleteFunc(routes, func(route loomwire.MultiHopPath) bool {
			return h.meshNode.OutboundTransitBlocked(route.FirstHopID, target)
		})
	}
	return paths
}

func (h *Handler) buildSnapshot() *loomnetv1.LoomNetSnapshot {
	cur, rev := h.store.Get()
	nowMs := time.Now().UnixMilli()
	listenAddr := h.meshNode.ListenAddr()
	selfEndpoints := []string{listenAddr}
	if cur.Direct.Enabled && cur.Direct.PublicHostPort != "" {
		selfEndpoints = append([]string{cur.Direct.PublicHostPort}, selfEndpoints...)
	}
	h.hubMu.RLock()
	hubLoggedIn, hubConnected, hubEndpoint, lastCheckedMs := h.hubLoggedIn, h.hubConnected, h.hubEndpoint, h.lastCheckedMs
	// Bind only paired peers, by the fingerprint used for Hub topology sync.
	// A route ID or a display name alone is not evidence of registration.
	peerHubIDs := make(map[string]string)
	if hubLoggedIn {
		for _, p := range cur.Peers {
			if fp := strings.ToLower(p.SPKIFingerprint); len(fp) == 64 {
				peerHubIDs[p.ID] = h.hubNodeToMachineID[fp]
			}
		}
	}
	h.hubMu.RUnlock()

	h.tpMu.RLock()
	providerSummaries := make([]*loomnetv1.LoomTransportProviderSummary, 0, len(h.transportProviders))
	var selfNatSummary string
	for _, tp := range h.transportProviders {
		if tp.summary != nil {
			providerSummaries = append(providerSummaries, tp.summary)
			if tp.providerID == "p2p" && tp.summary.GetNatType() != "" {
				selfNatSummary = tp.summary.GetNatType()
			}
		}
	}
	h.tpMu.RUnlock()
	slices.SortFunc(providerSummaries, func(a, b *loomnetv1.LoomTransportProviderSummary) int {
		return strings.Compare(a.GetProviderId(), b.GetProviderId())
	})

	multiHopMap := h.computeCurrentMultiHopMap(cur)
	seenPeerIDs := make(map[string]bool, len(cur.Peers)+len(multiHopMap))

	machines := make([]*loomnetv1.LoomMachineNode, 0, 1+len(cur.Peers)+len(multiHopMap))
	machines = append(machines, &loomnetv1.LoomMachineNode{
		Id: "local", CanonicalId: cur.NodeID, Name: cur.SelfName, Role: cur.SelfRole, Os: runtime.GOOS + "/" + runtime.GOARCH,
		IsSelf: true, Online: true, Transport: loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_LOCAL,
		StatusText: "本机", SpkiFingerprint: h.identity.SPKIFingerprint, Endpoints: selfEndpoints, LocalIp: mesh.PrimaryLANIP(),
		NatSummary: selfNatSummary,
	})

	var allPeerTraffic []*loomnetv1.LoomTrafficStats
	appendPeerNode := func(id, name, role, osStr, spki string, endpoints, scopes []string, isolated bool, pin string) {
		seenPeerIDs[id] = true
		routes, activeID := h.buildRoutesForPeer(cur.NodeID, cur.SelfName, id, name, spki, endpoints, isolated, multiHopMap[id], nowMs, pin)
		var routeTraffics []*loomnetv1.LoomTrafficStats
		for _, r := range routes {
			if r.GetTraffic() != nil {
				routeTraffics = append(routeTraffics, r.GetTraffic())
			}
		}
		peerTraffic := loomwire.SumTrafficStats(routeTraffics...)
		allPeerTraffic = append(allPeerTraffic, peerTraffic)
		online := activeID != "" && len(routes) > 0 && routes[0].GetReachable()
		if !online && !isolated && len(endpoints) > 0 {
			for _, p := range cur.Peers {
				if p.ID == id {
					h.triggerAsyncProbe(p)
					break
				}
			}
		}
		trKind := loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_OFFLINE
		var rtt uint32
		var hopCount uint32
		var pathNames []string
		if online {
			win := routes[0]
			trKind = win.GetTransport()
			rtt = win.GetEwmaRttMs()
			hopCount = uint32(max(1, len(win.GetHopNodeIds())-1))
			pathNames = slices.Clone(win.GetHopNodeNames())
		}
		_, stText := transportLabel(trKind)
		if trKind == loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH && len(pathNames) >= 3 {
			stText = fmt.Sprintf("经 %s 跨跳", pathNames[1])
		}
		machines = append(machines, &loomnetv1.LoomMachineNode{
			Id: id, Name: name, Role: role, Os: osStr, Online: online, Isolated: isolated,
			HubMachineId: peerHubIDs[id],
			Transport:    trKind, StatusText: stText, LatencyMs: rtt, SpkiFingerprint: spki,
			Endpoints: slices.Clone(endpoints), AllowedScopes: slices.Clone(scopes),
			RoutePreference: h.routeBook.Preference(id), ActiveRouteId: activeID,
			HopCount: hopCount, ActivePathNames: pathNames, CandidateRoutes: routes,
			Traffic: peerTraffic,
		})
	}

	for _, p := range cur.Peers {
		appendPeerNode(p.ID, p.Name, p.Role, p.OS, p.SPKIFingerprint, p.DialEndpoints(), p.AllowedScopes, p.Isolated, p.PublicPin)
	}
	// Include transitive mesh nodes (`C` in `A - B - C`) discovered via Ed25519-verified link-state gossip!
	var transitiveIDs []string
	for targetID := range multiHopMap {
		if !seenPeerIDs[targetID] && targetID != cur.NodeID {
			transitiveIDs = append(transitiveIDs, targetID)
		}
	}
	slices.Sort(transitiveIDs)
	for _, targetID := range transitiveIDs {
		paths := multiHopMap[targetID]
		if len(paths) == 0 {
			continue
		}
		card := paths[0].TargetCard
		appendPeerNode(card.NodeID, card.Name, card.Role, card.OS, card.SPKI, nil, []string{"*"}, false, "")
	}

	fleetTraffic := loomwire.SumTrafficStats(allPeerTraffic...)
	if len(machines) > 0 && machines[0].GetIsSelf() {
		machines[0].Traffic = fleetTraffic
	}

	hubMachineID := cur.NodeID
	if hubLoggedIn && cur.HubMachineID != "" {
		hubMachineID = cur.HubMachineID
	}
	resNodeID := strings.TrimSpace(cur.NodeID)
	if resNodeID == "" {
		resNodeID = h.env.EffectiveNodeID()
	}
	outboundEdges, inboundEdges, transitHops, pendingPrompts, jumpID, jumpName := h.buildDirectionalTopologyView(cur, machines, multiHopMap, hubConnected, nowMs)
	return &loomnetv1.LoomNetSnapshot{
		Resource: &commonv1.ResourceMeta{Revision: rev, UpdatedAtUnixMs: nowMs, NodeId: resNodeID},
		Hub: &loomnetv1.LoomHubStatus{
			LoggedIn: hubLoggedIn, Connected: hubConnected, OverlayActive: listenAddr != "",
			HubEndpoint: hubEndpoint, MachineId: hubMachineID, SpkiFingerprint: h.identity.SPKIFingerprint,
			QuicListenAddr: listenAddr, LastCheckedUnixMs: lastCheckedMs, LastError: h.hubProblem(),
		},
		DirectConfig: &loomnetv1.DirectIngressConfig{
			Enabled: cur.Direct.Enabled, PublicHostPort: cur.Direct.PublicHostPort, ListenPort: cur.Direct.ListenPort,
			AllowLanDiscovery: cur.Direct.AllowLANDiscovery, AllowHubRelay: cur.Direct.AllowHubRelay,
		},
		Machines:              machines,
		TransportProviders:    providerSummaries,
		FleetTraffic:          fleetTraffic,
		OutboundEdges:         outboundEdges,
		InboundEdges:          inboundEdges,
		TransitHops:           transitHops,
		PendingInboundPrompts: pendingPrompts,
		HubJumpHostNodeId:     jumpID,
		HubJumpHostNodeName:   jumpName,
	}
}

func (h *Handler) GetFleetSnapshot(_ context.Context, _ *connect.Request[loomnetv1.GetFleetSnapshotRequest]) (*connect.Response[loomnetv1.GetFleetSnapshotResponse], error) {
	return connect.NewResponse(&loomnetv1.GetFleetSnapshotResponse{Snapshot: h.buildSnapshot()}), nil
}
