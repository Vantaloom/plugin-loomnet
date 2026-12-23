package service

import (
	"strings"

	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

func (h *Handler) buildDirectionalTopologyView(
	cur persistedLoomState,
	machines []*loomnetv1.LoomMachineNode,
	multiHopMap map[string][]loomwire.MultiHopPath,
	hubConnected bool,
	nowMs int64,
) (
	outbound []*loomnetv1.LoomDirectionalEdge,
	inbound []*loomnetv1.LoomDirectionalEdge,
	transits []*loomnetv1.LoomTransitHopRecord,
	prompts []*loomnetv1.LoomInboundAccessPrompt,
	hubJumpID string,
	hubJumpName string,
) {
	byID := make(map[string]*loomnetv1.LoomMachineNode, len(machines))
	for _, m := range machines {
		if m.GetIsSelf() {
			byID[cur.NodeID] = m
		} else {
			byID[m.GetId()] = m
		}
	}
	nodeName := func(id, fallback string) string {
		if m, ok := byID[id]; ok && m.GetName() != "" {
			return m.GetName()
		}
		if fallback != "" {
			return fallback
		}
		return id
	}

	for _, p := range cur.Peers {
		mNode := byID[p.ID]
		online := mNode != nil && mNode.GetOnline()
		tr := loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_OFFLINE
		var rtt uint32
		var viaIDs, viaNames []string
		var traffic *loomnetv1.LoomTrafficStats
		if mNode != nil {
			tr = mNode.GetTransport()
			rtt = mNode.GetLatencyMs()
			traffic = mNode.GetTraffic()
			if len(mNode.GetActivePathNames()) >= 3 {
				viaNames = mNode.GetActivePathNames()[1 : len(mNode.GetActivePathNames())-1]
			}
			if len(mNode.GetCandidateRoutes()) > 0 && len(mNode.GetCandidateRoutes()[0].GetHopNodeIds()) >= 3 {
				hops := mNode.GetCandidateRoutes()[0].GetHopNodeIds()
				viaIDs = hops[1 : len(hops)-1]
			}
		}
		public := tr == loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_PUBLIC
		if !public && len(viaIDs) == 0 && p.ViaHopNodeID != "" {
			viaIDs = []string{p.ViaHopNodeID}
			viaNames = []string{nodeName(p.ViaHopNodeID, p.ViaHopNodeName)}
		}
		if paths := multiHopMap[p.ID]; !public && len(paths) > 0 {
			best := paths[0]
			for _, candidate := range paths[1:] {
				if candidate.TotalRTTMs < best.TotalRTTMs {
					best = candidate
				}
			}
			if len(best.HopNodeIDs) >= 3 {
				viaIDs = append([]string(nil), best.HopNodeIDs[1:len(best.HopNodeIDs)-1]...)
				viaNames = make([]string, 0, len(viaIDs))
				for i, hopID := range viaIDs {
					fallback := ""
					if i+1 < len(best.HopNodeNames) {
						fallback = best.HopNodeNames[i+1]
					}
					viaNames = append(viaNames, nodeName(hopID, fallback))
				}
			}
		}
		firstHopID, tunnelActive := h.meshNode.ActiveTunnelFirstHop(p.ID)
		if tunnelActive && !public {
			online = true
			tr = loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH
			if len(viaIDs) == 0 {
				viaIDs = []string{firstHopID}
				viaNames = []string{nodeName(firstHopID, "")}
			}
			traffic = h.meshNode.MeshPeerTraffic(p.ID)
			if rtt == 0 {
				if firstHopOnline, firstHopRTT := h.meshNode.PeerLiveState(firstHopID); firstHopOnline {
					rtt = firstHopRTT
				}
			}
		}
		lastHandshakeMs := h.meshNode.PeerLastHandshakeUnixMs(p.ID)
		if public {
			h.tpMu.RLock()
			lastHandshakeMs = h.transportProviders["public"].links[p.ID].GetLastHandshakeUnixMs()
			h.tpMu.RUnlock()
		} else if lastHandshakeMs == 0 && len(viaIDs) > 0 {
			lastHandshakeMs = h.meshNode.PeerLastHandshakeUnixMs(viaIDs[0])
		}

		if p.OutboundAllowed() || p.OutboundAuthState == "denied" { // 被拒绝的也列出来，好说明为什么连不上
			if p.PublicPin != "" && !public {
				online = false
				tr = loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_OFFLINE
				viaIDs = []string{p.PublicPin}
				viaNames = []string{nodeName(p.PublicPin, "")}
				lastHandshakeMs = 0
			}
			aState := authStateToProto(p.OutboundAuthState)
			connOK := online && aState == loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED
			var lastErr string
			if !connOK {
				lastErr = h.outboundProblem(p)
			}
			outbound = append(outbound, &loomnetv1.LoomDirectionalEdge{
				EdgeId:              cur.NodeID + "->" + p.ID,
				FromNodeId:          cur.NodeID,
				FromNodeName:        cur.SelfName,
				ToNodeId:            p.ID,
				ToNodeName:          p.Name,
				AuthState:           aState,
				Connected:           connOK,
				Transport:           tr,
				ViaHopNodeIds:       viaIDs,
				ViaHopNodeNames:     viaNames,
				RttMs:               rtt,
				Traffic:             traffic,
				LastHandshakeUnixMs: lastHandshakeMs,
				LastError:           lastErr,
				UpdatedAtUnixMs:     nowMs,
			})
			if !hubConnected && connOK && hubJumpID == "" && p.TransitAllowed() {
				hubJumpID = p.ID
				hubJumpName = p.Name
			}
		}

		if p.InboundAllowed() {
			var lastErr string
			if !online {
				if report := h.reportedBy(p, cur.HubMachineID); report.connected {
					online, tr, rtt = true, report.transport, report.rtt
				} else {
					lastErr = h.inboundProblem(p, cur.HubMachineID)
				}
			}
			inbound = append(inbound, &loomnetv1.LoomDirectionalEdge{
				EdgeId:              p.ID + "->" + cur.NodeID,
				FromNodeId:          p.ID,
				FromNodeName:        p.Name,
				ToNodeId:            cur.NodeID,
				ToNodeName:          cur.SelfName,
				AuthState:           loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED,
				Connected:           online,
				Transport:           tr,
				ViaHopNodeIds:       viaIDs,
				ViaHopNodeNames:     viaNames,
				RttMs:               rtt,
				Traffic:             traffic,
				LastHandshakeUnixMs: lastHandshakeMs,
				LastError:           lastErr,
				UpdatedAtUnixMs:     nowMs,
			})
		}
	}

	for _, bt := range h.meshNode.SnapshotBridgeTransits() {
		if bt.Blocked.Load() {
			continue
		}
		transits = append(transits, &loomnetv1.LoomTransitHopRecord{
			TransitId:      bt.TransitID,
			SourceNodeId:   bt.SourceNodeID,
			SourceNodeName: nodeName(bt.SourceNodeID, ""),
			TargetNodeId:   bt.TargetNodeID,
			TargetNodeName: nodeName(bt.TargetNodeID, ""),
			BridgeNodeId:   cur.NodeID,
			BridgeNodeName: cur.SelfName,
			IsSelfBridge:   true,
			Active:         bt.ActiveStreams.Load() > 0 || (nowMs-bt.LastSeenUnixMs.Load() < 60_000),
			Traffic: &loomnetv1.LoomTrafficStats{
				ActiveStreams: uint32(max(0, int(bt.ActiveStreams.Load()))),
				TotalStreams:  bt.TotalStreams.Load(),
			},
		})
	}

	seenTransits := make(map[string]bool, len(transits)+4)
	for _, tr := range transits {
		seenTransits[tr.GetTransitId()] = true
	}

	for targetID, paths := range multiHopMap {
		if len(paths) == 0 || len(paths[0].HopNodeIDs) < 3 {
			continue
		}
		bridgeID := paths[0].FirstHopID
		tid := cur.NodeID + "->" + bridgeID + "->" + targetID
		transits = append(transits, &loomnetv1.LoomTransitHopRecord{
			TransitId:      tid,
			SourceNodeId:   cur.NodeID,
			SourceNodeName: cur.SelfName,
			TargetNodeId:   targetID,
			TargetNodeName: nodeName(targetID, paths[0].TargetCard.Name),
			BridgeNodeId:   bridgeID,
			BridgeNodeName: nodeName(bridgeID, ""),
			IsSelfBridge:   false,
			Active:         true,
			RttMs:          paths[0].TotalRTTMs,
			Traffic:        h.meshNode.MeshPeerTraffic(targetID),
		})
		seenTransits[tid] = true
	}

	// 即使链路状态 gossip 尚未收敛，本地已建立端到端隧道也必须如实出现在三向跳板视图中。
	for targetID, firstHopID := range h.meshNode.SnapshotActiveTunnels() {
		tid := cur.NodeID + "->" + firstHopID + "->" + targetID
		if seenTransits[tid] {
			continue
		}
		var rtt uint32
		if ok, firstHopRTT := h.meshNode.PeerLiveState(firstHopID); ok {
			rtt = firstHopRTT
		}
		transits = append(transits, &loomnetv1.LoomTransitHopRecord{
			TransitId:      tid,
			SourceNodeId:   cur.NodeID,
			SourceNodeName: cur.SelfName,
			TargetNodeId:   targetID,
			TargetNodeName: nodeName(targetID, ""),
			BridgeNodeId:   firstHopID,
			BridgeNodeName: nodeName(firstHopID, ""),
			IsSelfBridge:   false,
			Active:         true,
			RttMs:          rtt,
			Traffic:        h.meshNode.MeshPeerTraffic(targetID),
		})
	}

	for _, pr := range cur.PendingPrompts {
		prompts = append(prompts, &loomnetv1.LoomInboundAccessPrompt{
			RequestId:         pr.RequestID,
			FromNodeId:        pr.FromNodeID,
			FromNodeName:      pr.FromNodeName,
			FromSpki:          pr.FromSPKI,
			FromOs:            pr.FromOS,
			ViaNodeName:       pr.ViaNodeName,
			RequestedAtUnixMs: pr.RequestedAtUnixMs,
		})
	}
	return outbound, inbound, transits, prompts, hubJumpID, hubJumpName
}

func firstNonEmptyLoomStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
