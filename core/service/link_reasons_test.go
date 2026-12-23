package service

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/hubtest"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/transport"
)

func fingerprint(c string) string { return strings.Repeat(c, 64) }

func TestOutboundProblemNamesTheRealCause(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	peer := mesh.PeerTrust{ID: "peer", SPKIFingerprint: fingerprint("a"), OutboundAuthState: "granted"}
	link := func(provider string, code reason.Code) {
		h.tpMu.Lock()
		defer h.tpMu.Unlock()
		tp := h.transportProviders[provider]
		tp.summary = &loomnetv1.LoomTransportProviderSummary{ProviderId: provider, Enabled: true}
		tp.links = map[string]*loomnetv1.TransportPeerLink{}
		if code != "" {
			tp.links["peer"] = &loomnetv1.TransportPeerLink{PeerId: "peer", Detail: reason.New(code, "").Error()}
		}
		h.transportProviders[provider] = tp
	}
	want := func(step string, code reason.Code) {
		t.Helper()
		got := h.outboundProblem(peer)
		if why := reason.Parse(got); code == "" && got != "" || code != "" && (why == nil || why.Code != code) {
			t.Fatalf("%s：应该是 %q，得到 %q", step, code, got)
		}
	}

	h.hubState(false, "", errSignedOut)
	want("没有登录", reason.SignedOut)
	h.hubState(true, "", reason.New(reason.ProxyAuth, ""))
	want("去 Hub 的代理要登录", reason.ProxyAuth)
	h.hubState(true, "", nil)
	link("lan", "")
	want("没有可以跨网络的连接方式", reason.DirectFailed)
	link("p2p", "")
	want("还在试", "")
	link("p2p", reason.UDPBlocked)
	want("只有打洞的结论", reason.UDPBlocked)
	link("public", reason.PublicPortClosed)
	want("对方开了入口但不通", reason.PublicPortClosed)

	h.hubMu.Lock()
	h.hubPresence = map[string]hubPresence{peer.SPKIFingerprint: {}}
	h.hubMu.Unlock()
	want("对方不在线", reason.TargetOffline)
	h.hubMu.Lock()
	h.hubPresence[peer.SPKIFingerprint] = hubPresence{connected: true}
	h.hubMu.Unlock()

	peer.PublicPin = "relay"
	want("指定的中转握手失败", reason.PublicPortClosed)
	link("public", "")
	want("指定的中转不在", reason.RelayUnavailable)
	peer.PublicPin = ""
	peer.OutboundAuthState = "pending"
	want("等对方批准", reason.AuthPending)
	peer.OutboundAuthState = "denied"
	want("对方拒绝了", reason.AuthDenied)

	// 只带着原因的那条不能当成线路去用。
	h.tpMu.Lock()
	h.transportProviders["public"].links["peer"] = &loomnetv1.TransportPeerLink{PeerId: "peer", Detail: reason.New(reason.EntryBlocked, "").Error()}
	h.tpMu.Unlock()
	peer.OutboundAuthState = "granted"
	if routes, _ := h.buildRoutesForPeer("self", "", peer.ID, "", peer.SPKIFingerprint, nil, false, nil, 0, ""); len(routes) != 0 {
		t.Fatalf("没连上的线路被当成可用：%+v", routes)
	}
}

// 对方拒绝时 Hub 同步会把连出去的权限一并收回，那条线还得留着说明原因。
func TestARefusedLinkIsStillListed(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{InitialPeers: []mesh.PeerTrust{{
		ID: "peer", Name: "工作室电脑", SPKIFingerprint: fingerprint("b"), AllowOutbound: mesh.BoolPtr(false), AllowInbound: mesh.BoolPtr(false), OutboundAuthState: "denied",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.hubState(true, "", nil)
	edges := h.buildSnapshot().GetOutboundEdges()
	if len(edges) != 1 || edges[0].GetConnected() || codeOf(edges[0].GetLastError()) != reason.AuthDenied {
		t.Fatalf("%v", edges)
	}
}

func TestInboundProblemComesFromTheOtherSide(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.hubState(true, "", nil)
	peer := mesh.PeerTrust{ID: "peer", SPKIFingerprint: fingerprint("b")}
	h.hubNodeToMachineID[peer.SPKIFingerprint] = "m2"
	h.hubPresence = map[string]hubPresence{peer.SPKIFingerprint: {via: true}}
	h.hubReported = map[string]hubReport{"m2->m1": {problem: reason.New(reason.UDPBlocked, "").With("side", "this").Error()}}
	if why := reason.Parse(h.inboundProblem(peer, "m1")); why == nil || why.Code != reason.UDPBlocked || why.Params.Get("side") != "other" {
		t.Fatal(why)
	}
	h.hubReported = map[string]hubReport{"m2->m1": {problem: reason.New(reason.TargetOffline, "").Error()}}
	if got := h.inboundProblem(peer, "m1"); got != "" {
		t.Fatalf("this computer is on the Hub and still counts as offline: %s", got)
	}
	h.hubPresence[peer.SPKIFingerprint] = hubPresence{}
	if why := reason.Parse(h.inboundProblem(peer, "m1")); why == nil || why.Code != reason.SourceOffline {
		t.Fatal(why)
	}
}

// 经公网入口连进来的那条线本机不能反过来用，但界面要说已经连上。
func TestInboundLinkShowsWhatTheOtherSideReports(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{InitialPeers: []mesh.PeerTrust{{
		ID: "peer", Name: "公司电脑", SPKIFingerprint: fingerprint("b"), AllowInbound: mesh.BoolPtr(true), AllowOutbound: mesh.BoolPtr(false),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.hubState(true, "", nil)
	if _, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) { s.HubMachineID = "m1"; return s, nil }); err != nil {
		t.Fatal(err)
	}
	h.hubMu.Lock()
	h.hubNodeToMachineID[fingerprint("b")] = "m2"
	_, _, h.hubReported = topologyFacts(hubTopologyResponseDTO{Edges: []hubTopologyEdgeDTO{
		{FromMachineID: "m2", ToMachineID: "m1", AuthState: "granted", Connected: true, Transport: "public", RTTMs: 24},
	}}, nil)
	h.hubMu.Unlock()
	edges := h.buildSnapshot().GetInboundEdges()
	if len(edges) != 1 || !edges[0].GetConnected() || edges[0].GetTransport() != loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_PUBLIC || edges[0].GetRttMs() != 24 {
		t.Fatalf("%v", edges)
	}
	for _, m := range h.buildSnapshot().GetMachines() {
		if m.GetId() == "peer" && m.GetOnline() {
			t.Fatal("an inbound link was offered as a route")
		}
	}
	h.hubState(true, "", reason.New(reason.HubUnreachable, ""))
	if h.buildSnapshot().GetInboundEdges()[0].GetConnected() {
		t.Fatal("an old report still counts while the Hub is unreachable")
	}
}

func TestPublicDirectoryAllowsApprovedDevicesOnly(t *testing.T) {
	hub := hubtest.Start(t)
	kernel, _ := hub.Kernel(t, hub.URL, nil)
	h, err := NewHandler(t.Context(), t.TempDir(), Options{KernelURL: kernel, InternalToken: "tok", InitialPeers: []mesh.PeerTrust{
		{ID: "n-isolated", Name: "隔离的", SPKIFingerprint: fingerprint("c"), Isolated: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	call := func(action string, relay bool) (int, http.Header, map[string]json.RawMessage) {
		body, _ := json.Marshal(map[string]any{"Action": action, "Relay": relay, "Allowed": []string{"m-插件自己写的"}})
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		r.Header.Set(transport.CallerPluginHeader, "builtin.loomnet-public")
		w := httptest.NewRecorder()
		h.servePublicDirectory(w, r)
		hub.Lock()
		defer hub.Unlock()
		if len(hub.Public) == 0 {
			return w.Code, w.Header(), nil
		}
		return w.Code, w.Header(), hub.Public[len(hub.Public)-1]
	}
	eventually(t, "没有登记到 Hub", func() bool { s, _ := h.store.Get(); return s.HubMachineID != "" })
	cur, _ := h.store.Get()
	self := cur.HubMachineID
	h.hubReconcileMu.Lock()
	defer h.hubReconcileMu.Unlock()
	h.hubMu.Lock()
	h.hubNodeToMachineID[fingerprint("c")] = "m-isolated"
	h.hubGrants = []hubGrant{{self, "m-out"}, {"m-in", self}, {"m-x", "m-y"}, {self, "m-isolated"}, {"m-isolated", "m-x"}}
	h.hubMu.Unlock()
	for _, c := range []struct {
		relay bool
		want  string
	}{{false, `["m-in","m-out"]`}, {true, `["m-in","m-out","m-x","m-y"]`}} {
		code, head, got := call("sync", c.relay)
		if code != http.StatusOK || string(got["Allowed"]) != c.want {
			t.Fatalf("relay=%v：%d %s", c.relay, code, got["Allowed"])
		}
		if n := head.Get(approvedHeader); n != map[bool]string{false: "2", true: "4"}[c.relay] {
			t.Fatalf("批准的设备数不对：%q", n)
		}
	}
	if _, _, got := call("withdraw", false); got["Allowed"] != nil {
		t.Fatal("撤下入口时不该带设备列表")
	}
}

func TestPublicDirectoryWithoutLogin(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"Action":"status"}`))
	r.Header.Set(transport.CallerPluginHeader, "builtin.loomnet-public")
	w := httptest.NewRecorder()
	h.servePublicDirectory(w, r)
	var body struct{ Code reason.Code }
	if json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Code != http.StatusUnauthorized || body.Code != reason.SignedOut {
		t.Fatal(w.Code, w.Body.String())
	}
}
