package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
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
	core  *core.Handler
	p2p   *p2p.Handler
	hubID string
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
	kernel, _ := hub.Kernel(t, hub.URL, func(mux *http.ServeMux) {
		mux.Handle(kernelv1connect.NewKernelTransportServiceHandler(c))
		mux.HandleFunc("GET /hello", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "这里是 "+name) })
		mux.Handle("/vantaloom.plugins.loomnet.v1.", plugins)
		mux.Handle("/vantaloom.plugins.loomnet.v1.LoomNetService/", plugins)
		mux.Handle("/vantaloom.plugins.loomnet.v1.LoomNetCoordinatorService/", plugins)
		mux.Handle("/vantaloom.plugins.loomnet.v1.LoomTransportProviderService/", plugins)
	})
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

func TestUnapprovedComputerGetsNoAnswer(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t)
	hub.Apart = true
	a, b := newComputer(t, hub, "甲", nil), newComputer(t, hub, "乙", nil)
	hub.Link(a.hubID, b.hubID, "pending")
	hub.Push(a.hubID, hubtest.Frame{Type: "directional-edge-updated"})
	until(t, "应该是等待批准", 10*time.Second, func() bool { ok, code, _ := a.link(); return !ok && code == reason.AuthPending })

	// 甲自己以为已经批准（或者被改过），直接把邀请送过去，乙也不能答应。
	hub.Link(a.hubID, b.hubID, "granted")
	hub.Push(a.hubID, hubtest.Frame{Type: "directional-edge-updated"})
	until(t, "甲没有同步到批准", 10*time.Second, func() bool {
		es := a.snapshot().GetOutboundEdges()
		return len(es) == 1 && es[0].GetAuthState() == loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED
	})
	hub.Link(a.hubID, b.hubID, "pending")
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
