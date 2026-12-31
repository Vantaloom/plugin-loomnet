package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	core "vantaloom.dev/plugins/loomnet/core/service"
	"vantaloom.dev/plugins/loomnet/hubtest"
	p2p "vantaloom.dev/plugins/loomnet/p2p/service"
	"vantaloom.dev/plugins/loomnet/reason"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	kernelv1 "vantaloom.dev/proto/gen/vantaloom/kernel/v1"
	"vantaloom.dev/proto/gen/vantaloom/kernel/v1/kernelv1connect"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/transport"
)

// computer 是一台装了多机互联和打洞两个插件的电脑，内核是假的，插件是真的。
type computer struct {
	kernelv1connect.UnimplementedKernelTransportServiceHandler
	core    *core.Handler
	p2p     *p2p.Handler
	hubID   string
	account *hubtest.Account
}

func (c *computer) ListPlugins(context.Context, *connect.Request[kernelv1.ListPluginsRequest]) (*connect.Response[kernelv1.ListPluginsResponse], error) {
	return connect.NewResponse(&kernelv1.ListPluginsResponse{Plugins: []*kernelv1.PluginStateSummary{{
		PluginId: "builtin.loomnet-p2p", Provides: []string{"loomnet.transport.p2p"}, Enabled: true,
	}}}), nil
}

func newComputer(t *testing.T, hub *hubtest.Hub, name string, pass func(*net.UDPAddr) bool) *computer {
	t.Helper()
	c := &computer{}
	plugins := http.NewServeMux()
	kernel, account := hub.Kernel(t, hub.URL, func(mux *http.ServeMux) {
		mux.Handle(kernelv1connect.NewKernelTransportServiceHandler(c))
		mux.HandleFunc("GET /hello", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "这里是 "+name) })
		mux.Handle("/vantaloom.plugins.loomnet.v1.", plugins)
		mux.Handle("/vantaloom.plugins.loomnet.v1.LoomNetService/", plugins)
		mux.Handle("/vantaloom.plugins.loomnet.v1.LoomNetCoordinatorService/", plugins)
		mux.Handle("/vantaloom.plugins.loomnet.v1.LoomTransportProviderService/", plugins)
	})
	c.account = account
	var err error
	if c.core, err = core.NewHandler(t.Context(), t.TempDir(), core.Options{KernelURL: kernel, InternalToken: "tok"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.core.Close)
	plugins.Handle(loomnetv1connect.NewLoomNetServiceHandler(c.core, transport.DefaultHandlerOptions()...))
	plugins.Handle(loomnetv1connect.NewLoomNetCoordinatorServiceHandler(c.core, transport.DefaultHandlerOptions()...))
	// 没有应答的 STUN 服务器：本机地址照样能用来打洞，UDP 是否放行由 pass 决定。
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	if c.p2p, err = p2p.NewHandler(t.Context(), t.TempDir(), p2p.Options{
		KernelURL: kernel, InternalToken: "tok", DefaultStunServers: []string{silent.LocalAddr().String()}, PassUDP: pass,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.p2p.Close)
	plugins.Handle(loomnetv1connect.NewLoomTransportProviderServiceHandler(c.p2p, transport.DefaultHandlerOptions()...))
	until(t, name+" 没有登记到 Hub", 10*time.Second, func() bool {
		if _, err := c.core.SyncHubFleet(t.Context(), connect.NewRequest(&loomnetv1.SyncHubFleetRequest{})); err != nil {
			return false
		}
		spki := c.spki()
		if !c.snapshot().GetHub().GetConnected() {
			return false
		}
		hub.Lock()
		defer hub.Unlock()
		for id, m := range hub.Machines {
			if m.SPKIFingerprint == spki {
				c.hubID = id
			}
		}
		return c.hubID != ""
	})
	return c
}

func (c *computer) spki() string {
	for _, m := range c.snapshot().GetMachines() {
		if m.GetIsSelf() {
			return m.GetSpkiFingerprint()
		}
	}
	return ""
}

func (c *computer) snapshot() *loomnetv1.LoomNetSnapshot {
	res, err := c.core.GetFleetSnapshot(context.Background(), connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	if err != nil {
		return nil
	}
	return res.Msg.GetSnapshot()
}

func (c *computer) link() (connected bool, code reason.Code, params string) {
	for _, e := range c.snapshot().GetOutboundEdges() {
		if why := reason.Parse(e.GetLastError()); why != nil {
			return e.GetConnected(), why.Code, why.Params.Encode()
		}
		return e.GetConnected(), "", ""
	}
	return false, "", ""
}

func until(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(40 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

func approve(t *testing.T, hub *hubtest.Hub, from, to *computer) {
	hub.Link(from.hubID, to.hubID, "granted")
	hub.Push(from.hubID, hubtest.Frame{Type: "directional-edge-updated"})
	hub.Push(to.hubID, hubtest.Frame{Type: "directional-edge-updated"})
}

func (c *computer) attempts(t *testing.T, peerID string) []*loomnetp2pv1.P2PAttempt {
	t.Helper()
	res, err := c.p2p.GetP2PSnapshot(t.Context(), connect.NewRequest(&loomnetp2pv1.GetP2PSnapshotRequest{DiagnosticsPeerId: peerID}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.GetDiagnostics().GetAttempts()
}

func TestApprovedComputersConnectByThemselves(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t)
	hub.Apart = true
	a, b := newComputer(t, hub, "甲", nil), newComputer(t, hub, "乙", nil)
	approve(t, hub, a, b)
	until(t, "批准之后没有自动直连", 40*time.Second, func() bool { ok, _, _ := a.link(); return ok })

	edge := a.snapshot().GetOutboundEdges()[0]
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://peer/hello", nil)
	resp, err := a.p2p.Engine().RoundTripPeer(t.Context(), edge.GetToNodeId(), commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "这里是 乙" {
		t.Fatalf("得到 %q", body)
	}
	if !slices.ContainsFunc(a.p2p.Engine().SessionEvidence(edge.GetToNodeId()), func(s *loomnetp2pv1.P2PSessionEvidence) bool {
		return s.FirstRequestMs > 0 && s.FirstRequestResult == "response"
	}) {
		t.Fatal("首个远端响应没有留在连接记录里")
	}
	until(t, "双方的连接记录未匹配", 5*time.Second, func() bool {
		for _, out := range a.attempts(t, edge.GetToNodeId()) {
			if out.Outcome != "success" || out.Inbound || out.OfferUnixMs == 0 {
				continue
			}
			for _, in := range b.attempts(t, b.snapshot().GetInboundEdges()[0].GetFromNodeId()) {
				if in.Inbound && in.OfferUnixMs == out.OfferUnixMs && in.Outcome == "success" && in.ConnectedPath != "" {
					return true
				}
			}
		}
		return false
	})

	// 只批准了甲连乙。乙借着同一条连接回来用甲，要被拒绝。
	spkiA := ""
	for _, m := range b.snapshot().GetMachines() {
		if !m.GetIsSelf() {
			spkiA = m.GetId()
		}
	}
	back, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://peer/hello", nil)
	if resp, err := b.p2p.Engine().RoundTripPeer(t.Context(), spkiA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, back); err == nil && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("没有批准的方向也能用：%d", resp.StatusCode)
	}
	hub.Lock()
	defer hub.Unlock()
	for _, want := range []string{"loom-offer", "loom-answer"} {
		if !slices.ContainsFunc(hub.Relayed, func(f hubtest.Frame) bool { return f.Type == want }) {
			t.Fatalf("没有经 Hub 交换 %s", want)
		}
	}
}

func TestBothEndsReportLostConnection(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t)
	hub.Apart = true
	var offline atomic.Bool
	pass := func(*net.UDPAddr) bool { return !offline.Load() }
	a, b := newComputer(t, hub, "甲", pass), newComputer(t, hub, "乙", pass)
	approve(t, hub, a, b)
	until(t, "两端未建立连接", 35*time.Second, func() bool {
		for _, c := range []*computer{a, b} {
			res, err := c.core.ProbePeerRoutes(t.Context(), connect.NewRequest(&loomnetv1.ProbePeerRoutesRequest{}))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(res.Msg.Snapshot.Machines, func(m *loomnetv1.LoomMachineNode) bool {
				return !m.IsSelf && m.Online && m.Transport == loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_P2P
			}) {
				return false
			}
		}
		return true
	})
	for _, c := range []*computer{a, b} {
		if _, err := c.core.SyncHubFleet(t.Context(), connect.NewRequest(&loomnetv1.SyncHubFleetRequest{})); err != nil {
			t.Fatal(err)
		}
	}
	hub.Lock()
	hub.Refuse = "target-offline"
	hub.Relayed = nil
	hub.Unlock()
	// 同时打洞的另一条连接可能还在握手。模拟持续断网，避免它在下一次同步前接手。
	offline.Store(true)
	peerID := a.snapshot().OutboundEdges[0].ToNodeId
	a.p2p.Engine().DisconnectPeer(peerID)
	b.p2p.Engine().DisconnectPeer(b.snapshot().InboundEdges[0].FromNodeId)
	until(t, "断开后丢失了线路记录", 5*time.Second, func() bool {
		return slices.ContainsFunc(a.p2p.Engine().SessionEvidence(peerID), func(s *loomnetp2pv1.P2PSessionEvidence) bool {
			return s.ClosedMs > 0 && s.CloseReason != ""
		})
	})
	until(t, "连接断开后没有收到双方的恢复请求", 20*time.Second, func() bool {
		hub.Lock()
		defer hub.Unlock()
		reported := map[string]string{}
		for _, frame := range hub.Relayed {
			if frame.Type == "loom-reconnect" {
				reported[frame.From] = frame.To
			}
		}
		return reported[a.hubID] == b.hubID && reported[b.hubID] == a.hubID
	})
}

func TestReceiverCanRequestReconnectDuringBackoff(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t)
	hub.Apart = true
	hub.Refuse = "target-offline"
	a, b := newComputer(t, hub, "甲", nil), newComputer(t, hub, "乙", nil)
	approve(t, hub, a, b)
	until(t, "第一次邀请未被拒绝", 35*time.Second, func() bool {
		if _, code, _ := a.link(); code != reason.TargetOffline {
			return false
		}
		hub.Lock()
		defer hub.Unlock()
		return slices.ContainsFunc(hub.Relayed, func(f hubtest.Frame) bool { return f.Type == "loom-offer" })
	})
	until(t, "接收方没有入站授权", 5*time.Second, func() bool {
		return len(b.snapshot().GetInboundEdges()) == 1
	})
	hub.Lock()
	hub.Refuse = ""
	hub.Relayed = nil
	hub.Unlock()
	edge := b.snapshot().GetInboundEdges()[0]
	res, err := b.core.ProbePeerRoutes(t.Context(), connect.NewRequest(&loomnetv1.ProbePeerRoutesRequest{
		MachineId: edge.FromNodeId, Reconnect: true,
	}))
	if err != nil || !res.Msg.ReconnectRequested {
		t.Fatalf("重试未受理：%v", err)
	}
	until(t, "接收方未通知 Hub", time.Second, func() bool {
		hub.Lock()
		defer hub.Unlock()
		return slices.ContainsFunc(hub.Relayed, func(f hubtest.Frame) bool {
			return f.Type == "loom-reconnect" && f.From == b.hubID && f.To == a.hubID
		})
	})
	for _, pair := range [][2]string{{a.hubID, b.hubID}, {b.hubID, a.hubID}} {
		hub.Push(pair[0], hubtest.Frame{Type: "loom-retry", From: pair[1], To: pair[0], Payload: []byte("{}")})
	}
	until(t, "Hub 唤起后仍在等待自动重试", 9*time.Second, func() bool {
		return len(a.p2p.Engine().SessionsSnapshot()) == 1 && len(b.p2p.Engine().SessionsSnapshot()) == 1
	})
	if len(b.snapshot().GetOutboundEdges()) != 0 {
		t.Fatal("重试改变了访问方向")
	}
	until(t, "恢复后应同时保留上轮拒绝与本轮成功", 5*time.Second, func() bool {
		records := a.attempts(t, a.snapshot().GetOutboundEdges()[0].GetToNodeId())
		return slices.ContainsFunc(records, func(r *loomnetp2pv1.P2PAttempt) bool { return r.Outcome == "target-offline" }) &&
			slices.ContainsFunc(records, func(r *loomnetp2pv1.P2PAttempt) bool { return r.Outcome == "success" })
	})
	hub.Lock()
	defer hub.Unlock()
	for _, f := range hub.Relayed {
		if f.Type == "loom-offer" && f.From != a.hubID {
			t.Fatal("只有入站授权的接收方发起了打洞")
		}
	}
}

func TestUnapprovedComputerGetsNoAnswer(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t)
	hub.Apart = true
	a, b := newComputer(t, hub, "甲", nil), newComputer(t, hub, "乙", nil)
	hub.Link(a.hubID, b.hubID, "pending")
	hub.Push(a.hubID, hubtest.Frame{Type: "directional-edge-updated"})
	until(t, "应该是等待批准", 10*time.Second, func() bool { ok, code, _ := a.link(); return !ok && code == reason.AuthPending })
	_, retryErr := a.core.ProbePeerRoutes(t.Context(), connect.NewRequest(&loomnetv1.ProbePeerRoutesRequest{
		MachineId: a.snapshot().GetOutboundEdges()[0].ToNodeId, Reconnect: true,
	}))
	if connect.CodeOf(retryErr) != connect.CodePermissionDenied {
		t.Fatalf("未授权的重试应被拒绝：%v", retryErr)
	}

	// 只让甲看到过期的批准，乙始终未授权。关闭自动打洞，以便检查这一次手动邀请的答复。
	snap, err := a.p2p.GetP2PSnapshot(t.Context(), connect.NewRequest(&loomnetp2pv1.GetP2PSnapshotRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	config := snap.Msg.Snapshot.Config
	config.AutoMeshDirectUpgrade = false
	if _, err := a.p2p.UpdateP2PConfig(t.Context(), connect.NewRequest(&loomnetp2pv1.UpdateP2PConfigRequest{Config: config})); err != nil {
		t.Fatal(err)
	}
	a.account.KeepGrant(a.hubID, b.hubID)
	hub.Push(a.hubID, hubtest.Frame{Type: "directional-edge-updated"})
	until(t, "甲没有同步到批准", 10*time.Second, func() bool {
		es := a.snapshot().GetOutboundEdges()
		return len(es) == 1 && es[0].GetAuthState() == loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED
	})
	res, err := a.p2p.PunchTrustedPeer(t.Context(), connect.NewRequest(&loomnetp2pv1.PunchTrustedPeerRequest{PeerNodeId: a.snapshot().GetOutboundEdges()[0].GetToNodeId()}))
	if err != nil {
		t.Fatal(err)
	}
	if why := reason.Parse(res.Msg.GetErrorMessage()); res.Msg.GetConnected() || why == nil || why.Code != reason.AuthPending {
		t.Fatalf("没有批准却得到 %+v", res.Msg)
	}
	if n := len(b.p2p.Engine().SessionsSnapshot()); n != 0 {
		t.Fatalf("乙这边不该有连接，却有 %d 条", n)
	}
}

func TestPunchFailuresNameTheCause(t *testing.T) {
	t.Parallel()
	nothing := func(*net.UDPAddr) bool { return false }
	for _, c := range []struct {
		name   string
		pass   func(*net.UDPAddr) bool
		refuse string
		want   reason.Code
		params string
	}{
		{"UDP 全丢", nothing, "", reason.UDPBlocked, "side=this"},
		{"Hub 说对方不在线", nil, "target-offline", reason.TargetOffline, ""},
		{"Hub 说中转不可用", nil, "relay-unavailable", reason.RelayUnavailable, ""},
		{"Hub 给了不认识的编号", nil, "以后才有", reason.DirectFailed, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			hub := hubtest.Start(t)
			hub.Apart = true
			hub.Refuse = c.refuse
			a, b := newComputer(t, hub, "甲", c.pass), newComputer(t, hub, "乙", c.pass)
			approve(t, hub, a, b)
			until(t, "原因不对", 60*time.Second, func() bool {
				ok, code, params := a.link()
				return !ok && code == c.want && params == c.params
			})
			until(t, "诊断未保留失败阶段", 5*time.Second, func() bool {
				for _, r := range a.attempts(t, a.snapshot().GetOutboundEdges()[0].GetToNodeId()) {
					if r.Outcome != string(c.want) {
						continue
					}
					if c.refuse != "" {
						return r.Stage == "signal" && len(r.Paths) == 0
					}
					return r.Stage == "probe" && r.ProbeWindow != nil && r.ProbeWindow.SocketPackets == 0 &&
						!r.ProbeWindow.MappedDial && slices.ContainsFunc(r.Paths, func(p *loomnetp2pv1.P2PProbeStats) bool {
						return p.Sent+p.SendErrors > 0 && p.Received+p.Acknowledgements == 0
					})
				}
				return false
			})
		})
	}
}

func TestOfflineComputerIsNamedAsSuch(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t)
	hub.Apart = true
	a, b := newComputer(t, hub, "甲", nil), newComputer(t, hub, "乙", nil)
	b.p2p.Close()
	b.core.Close()
	approve(t, hub, a, b)
	until(t, "应该说对方不在线", 20*time.Second, func() bool { ok, code, _ := a.link(); return !ok && code == reason.TargetOffline })
}
