package service

import (
	"slices"
	"strings"

	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

// hubGrant 是 Hub 上批准过的一条连线，两端都是 Hub 的设备 ID。
type hubGrant struct{ from, to string }

func (g hubGrant) key() string { return g.from + "->" + g.to }

// hubPresence 是一台设备在不在：自己连着 Hub，或者经别的电脑转达。
type hubPresence struct{ connected, via bool }

// hubReport 是发起连接的一端报给 Hub 的连线情况。经公网入口连进来的只能由它来说：
// 那条线本机不能反过来用，不算本机的线路。
type hubReport struct {
	connected bool
	transport loomnetv1.LoomTransportKind
	rtt       uint32
	problem   string
}

func topologyFacts(topo hubTopologyResponseDTO, byHubID map[string]hubPeerInfoDTO) (presence map[string]hubPresence, grants []hubGrant, reported map[string]hubReport) {
	presence, reported = map[string]hubPresence{}, map[string]hubReport{}
	for _, m := range byHubID {
		if m.SPKIFingerprint != "" {
			presence[m.SPKIFingerprint] = hubPresence{m.HubConnected, m.HubViaMachineID != ""}
		}
	}
	for _, e := range topo.Edges {
		g := hubGrant{e.FromMachineID, e.ToMachineID}
		if e.AuthState == "granted" {
			grants = append(grants, g)
		}
		reported[g.key()] = hubReport{e.Connected, transportKind(e.Transport), uint32(max(0, e.RTTMs)), e.LastError}
	}
	return presence, grants, reported
}

// approvedDevices 是可以连本机公网入口的设备：和本机有批准过的连线。relay 时加上彼此批准过的，
// 本机只替它们转发看不懂的密文，不给它们访问本机的权限。本机隔离或撤销过的除外。
func (h *Handler) approvedDevices(self string, relay bool) []string {
	cur, _ := h.store.Get()
	h.hubMu.RLock()
	defer h.hubMu.RUnlock()
	isolated, revoked := map[string]bool{}, map[string]bool{}
	for _, p := range cur.Peers {
		if p.Isolated {
			isolated[h.hubNodeToMachineID[strings.ToLower(p.SPKIFingerprint)]] = true
		}
	}
	for _, fp := range cur.RevokedInbound {
		revoked[h.hubNodeToMachineID[fp]] = true
	}
	allowed := []string{}
	allow := func(id string) {
		if !isolated[id] && !slices.Contains(allowed, id) {
			allowed = append(allowed, id)
		}
	}
	for _, g := range h.hubGrants {
		switch {
		case g.from == self:
			allow(g.to)
		case g.to == self:
			if !revoked[g.from] {
				allow(g.from)
			}
		case relay:
			allow(g.from)
			allow(g.to)
		}
	}
	slices.Sort(allowed)
	return allowed
}
