package service

import (
	"slices"
	"strings"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/reason"
)

// outboundProblem 是连不上 p 的原因，写在 LastError 里给界面和 Hub。返回空表示还在试，没有结论。
func (h *Handler) outboundProblem(p mesh.PeerTrust) string {
	switch {
	case p.Isolated:
		return reason.New(reason.AuthDenied, "本机隔离了这台设备").Error()
	case p.OutboundAuthState == "pending":
		return reason.New(reason.AuthPending, "").Error()
	case p.OutboundAuthState == "denied":
		return reason.New(reason.AuthDenied, "").Error()
	}
	if problem := h.hubProblem(); problem != "" {
		return problem
	}
	h.hubMu.RLock()
	presence, known := h.hubPresence[strings.ToLower(p.SPKIFingerprint)]
	h.hubMu.RUnlock()
	if known && !presence.connected && !presence.via {
		return reason.New(reason.TargetOffline, "").Error()
	}

	h.tpMu.RLock()
	defer h.tpMu.RUnlock()
	trying := false
	// 对方开了公网入口时，先把入口的问题说清楚：修好它就能连，比打洞可靠。
	order := []string{"public", "p2p"}
	if p.PublicPin != "" {
		order = []string{"public"}
	}
	var others []string
	for id := range h.transportProviders {
		if p.PublicPin == "" && !slices.Contains(order, id) {
			others = append(others, id)
		}
	}
	slices.Sort(others)
	for _, id := range append(order, others...) {
		tp, ok := h.transportProviders[id]
		if !ok || !tp.summary.GetEnabled() {
			continue
		}
		trying = trying || id != "lan"
		if why := reason.Parse(tp.links[p.ID].GetDetail()); why != nil && !tp.links[p.ID].GetConnected() {
			return why.Error()
		}
	}
	switch {
	case p.PublicPin != "":
		return reason.New(reason.RelayUnavailable, "").Error()
	case trying:
		return ""
	}
	return reason.New(reason.DirectFailed, "没有启用跨网络的连接方式").Error()
}

// inboundProblem 是 p 连不过来的原因，由发起的一端报给 Hub。
func (h *Handler) inboundProblem(p mesh.PeerTrust, self string) string {
	if problem := h.hubProblem(); problem != "" {
		return problem
	}
	h.hubMu.RLock()
	defer h.hubMu.RUnlock()
	fp := strings.ToLower(p.SPKIFingerprint)
	if presence, known := h.hubPresence[fp]; known && !presence.connected && !presence.via {
		return reason.New(reason.SourceOffline, "").Error()
	}
	if why := reason.Parse(h.hubReported[hubGrant{h.hubNodeToMachineID[fp], self}.key()]); why != nil {
		return why.Error()
	}
	return ""
}

// sharedReason 只留编号和说明。技术细节里有本机的代理和内网地址，不交给 Hub 和另一台电脑。
func sharedReason(problem string) string {
	why := reason.Parse(problem)
	if why == nil {
		return ""
	}
	return reason.New(why.Code, "").Error()
}
