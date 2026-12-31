package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

// 只有入站授权时，也能请 Hub 提醒对方。访问方向仍由本机和对方各自的授权决定。
func (h *Handler) requestReconnect(cur persistedLoomState, id string) error {
	for _, peer := range cur.Peers {
		if peer.ID != id {
			continue
		}
		if !peer.InboundAllowed() && !outboundGranted(peer) {
			return connect.NewError(connect.CodePermissionDenied, reason.New(reason.AuthDenied, ""))
		}
		_, target, known := h.resolveHubIDForPeerWithSPKI(id, peer.SPKIFingerprint)
		if known {
			if err := h.sendHubSignal(hubSignalFrame{Type: "loom-reconnect", To: target}); err != nil && !outboundGranted(peer) {
				return connect.NewError(connect.CodeUnavailable, reason.Wrap(reason.HubUnreachable, err))
			}
		} else if !outboundGranted(peer) {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("请在具有出站授权的设备上重试"))
		}
		h.retryRoutes(peer, peer.PublicPin, true)
		return nil
	}
	return connect.NewError(connect.CodeNotFound, errors.New("未知设备"))
}

// 提前唤起各传输插件。公网入口允许接收方刷新目录，其他探测只能由出站端发起。
func (h *Handler) retryRoutes(peer mesh.PeerTrust, via string, manual bool) {
	dial := outboundGranted(peer) && peer.PublicPin == ""
	if dial {
		h.probeEndpoints(peer, true)
	}
	for _, provider := range h.enabledProviders() {
		if provider != "public" && !dial {
			continue
		}
		go h.retryProvider(provider, &loomnetv1.ProbeTransportPeerRequest{
			PeerId: peer.ID, SpkiFingerprint: peer.SPKIFingerprint, Endpoints: peer.DialEndpoints(),
			Reconnect: true, ViaMachineId: via, Manual: manual,
		})
	}
}

func (h *Handler) retryProvider(provider string, req *loomnetv1.ProbeTransportPeerRequest) {
	ctx, cancel := context.WithTimeout(h.rootCtx, 3*time.Second)
	defer cancel()
	_, err := h.transportRPCClient(provider).ProbeTransportPeer(ctx, connect.NewRequest(req))
	if err != nil && ctx.Err() == nil {
		h.routeBook.RecordSample(req.PeerId, provider, false, 0, 0, 0, time.Now().UnixMilli())
	}
}

// 两端独立观察本机线路。尤其是入站端，对方上一次报给 Hub 的在线状态可能尚未更新。
type linkState struct {
	local, connected, present bool
}

func (s linkState) needsRetry(prev linkState, known bool) bool {
	if known && (prev.local && !s.local || prev.connected && !s.connected) {
		return true
	}
	return !s.connected && (!known || s.present && !prev.present)
}

// 在同步授权后合并同一设备的通知。只报告状态变化，Hub 的唤起本身不产生新请求。
func (h *Handler) recoverHubLinks() {
	h.hubMu.Lock()
	if !h.hubConnected {
		h.hubMu.Unlock()
		return
	}
	pending, previous := h.hubRetries, h.lastLinks
	h.hubRetries = nil
	machines, presence, grants := h.hubNodeToMachineID, h.hubPresence, h.hubGrants
	h.hubMu.Unlock()

	cur, _ := h.store.Get()
	allowed := map[string]bool{}
	for _, grant := range grants {
		if grant.from == cur.HubMachineID {
			allowed[grant.to] = true
		} else if grant.to == cur.HubMachineID {
			allowed[grant.from] = true
		}
	}
	if len(allowed) == 0 && len(previous) == 0 {
		return
	}
	snap := h.buildSnapshot()
	local, connected := map[string]bool{}, map[string]bool{}
	for _, m := range snap.Machines {
		local[m.Id] = m.Online
	}
	for _, edge := range snap.InboundEdges {
		connected[edge.FromNodeId] = edge.Connected
	}
	for _, edge := range snap.OutboundEdges {
		if edge.AuthState == loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED {
			connected[edge.ToNodeId] = edge.Connected
		}
	}
	next := make(map[string]linkState)
	for _, peer := range cur.Peers {
		fp := strings.ToLower(peer.SPKIFingerprint)
		id := machines[fp]
		if !allowed[id] || !peer.InboundAllowed() && !outboundGranted(peer) {
			continue
		}
		state := linkState{local[peer.ID], connected[peer.ID], presence[fp].connected}
		prev, known := previous[id]
		next[id] = state
		if via, ok := pending[id]; ok {
			h.retryRoutes(peer, via, false)
		} else if state.needsRetry(prev, known) {
			if err := h.sendHubSignal(hubSignalFrame{Type: "loom-reconnect", To: id}); err != nil {
				delete(next, id)
			}
		}
	}
	h.hubMu.Lock()
	h.lastLinks = next
	h.hubMu.Unlock()
}
