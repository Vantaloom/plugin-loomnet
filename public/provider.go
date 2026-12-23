package public

import (
	"cmp"
	"connectrpc.com/connect"
	"context"
	"errors"
	"net/http"
	"slices"
	"vantaloom.dev/plugins/loomnet/delivery"
	v1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/transport"
)

const publicKind = v1.LoomTransportKind_LOOM_TRANSPORT_KIND_PUBLIC

func coordinator(header http.Header) bool {
	return header.Get(transport.CallerPluginHeader) == "builtin.loomnet"
}
func denied() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("仅限 LoomNet 协调器"))
}

func (h *handler) roundTrip(w http.ResponseWriter, r *http.Request) {
	if !coordinator(r.Header) {
		http.Error(w, "forbidden", 403)
		return
	}
	loomwire.ServeInternalTransportRoundTrip(w, r, delivery.Report(w, h.send))
}

func (h *handler) setTrust(peers []*v1.TrustedPeerRecord) {
	h.trusted = map[string]*v1.TrustedPeerRecord{}
	for _, peer := range peers {
		if peer != nil {
			h.trusted[peer.SpkiFingerprint] = peer
		}
	}
	for _, f := range h.streams {
		g := f.grant
		a, c := h.trusted[h.dir.Peers[g.From].FP], h.trusted[h.dir.Peers[g.To].FP]
		if a.GetIsolated() || c.GetIsolated() || g.From == h.dir.Self && !c.GetAllowOutbound() || g.To == h.dir.Self && !a.GetAllowInbound() {
			f.stop()
		}
	}
}

func (h *handler) SyncTrustedPeers(_ context.Context, r *connect.Request[v1.SyncTrustedPeersRequest]) (*connect.Response[v1.SyncTrustedPeersResponse], error) {
	if !coordinator(r.Header()) {
		return nil, denied()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.setTrust(r.Msg.TrustedPeers)
	return connect.NewResponse(&v1.SyncTrustedPeersResponse{}), nil
}

func (h *handler) choices(peer string) []pathGrant {
	if !h.ready() {
		return nil
	}
	var result []pathGrant
	for _, g := range h.dir.Routes {
		p := h.trusted[h.dir.Peers[g.To].FP]
		if g.From != h.dir.Self || p == nil || p.Id != peer || p.Isolated || !p.AllowOutbound {
			continue
		}
		if pin := h.dir.Pins[g.To]; pin != "" && pin != g.Via {
			continue
		}
		first := g.To
		if g.Via != "" {
			first = g.Via
		}
		l := h.links[first]
		if l == nil || l.session.IsClosed() {
			continue
		}
		g.Cost += l.rtt.Load()
		result = append(result, g)
	}
	slices.SortFunc(result, func(a, b pathGrant) int { return cmp.Or(cmp.Compare(a.Cost, b.Cost), cmp.Compare(a.Via, b.Via)) })
	return result
}

func (h *handler) DescribeTransport(_ context.Context, r *connect.Request[v1.DescribeTransportRequest]) (*connect.Response[v1.DescribeTransportResponse], error) {
	if !coordinator(r.Header()) {
		return nil, denied()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := &v1.DescribeTransportResponse{Summary: &v1.LoomTransportProviderSummary{ProviderId: "public", PluginId: pluginID, DisplayName: "公网直连", Enabled: true, Healthy: h.ready(), Transport: publicKind, StatusDetail: h.issue}}
	for _, p := range h.trusted {
		choices := h.choices(p.Id)
		if len(choices) == 0 {
			continue
		}
		g := choices[0]
		first := g.To
		if g.Via != "" {
			first = g.Via
		}
		out.Links = append(out.Links, &v1.TransportPeerLink{PeerId: p.Id, SpkiFingerprint: p.SpkiFingerprint, Connected: true, Transport: publicKind, RemoteEndpoint: "tcp+tls://" + first, Detail: g.Via, ViaMachineName: h.dir.Peers[g.Via].Name, LastHandshakeUnixMs: h.handshakes[g.Ticket], RttMs: uint32(max(1, h.links[first].rtt.Load())), Traffic: h.traffic.PeerProto(p.Id)})
	}
	return connect.NewResponse(out), nil
}

func (h *handler) ProbeTransportPeer(_ context.Context, r *connect.Request[v1.ProbeTransportPeerRequest]) (*connect.Response[v1.ProbeTransportPeerResponse], error) {
	if !coordinator(r.Header()) {
		return nil, denied()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return connect.NewResponse(&v1.ProbeTransportPeerResponse{Reachable: len(h.choices(r.Msg.PeerId)) > 0}), nil
}
