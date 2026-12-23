package public

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/portmap"
	"vantaloom.dev/plugins/loomnet/reason"
	v1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	api "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_public/v1"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

// fakeHub 扮演协调器和它背后的 Hub，只管一台电脑。
type fakeHub struct {
	loomnetv1connect.UnimplementedLoomNetCoordinatorServiceHandler
	id        *loomwire.Identity
	signedOut bool
	reachable bool // 从外面连得到入口
	approved  int
	published bool
	verified  int64
	actions   []string
}

func (f *fakeHub) GetLocalTransportIdentity(context.Context, *connect.Request[v1.GetLocalTransportIdentityRequest]) (*connect.Response[v1.GetLocalTransportIdentityResponse], error) {
	return connect.NewResponse(&v1.GetLocalTransportIdentityResponse{NodeId: "self", Ed25519Seed: f.id.Seed, CertDer: f.id.CertDER}), nil
}

func (f *fakeHub) directory(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	if f.signedOut {
		fail(401, "未登录 Hub")
		return
	}
	var cmd publicCommand
	_ = json.NewDecoder(r.Body).Decode(&cmd)
	f.actions = append(f.actions, cmd.Action)
	switch cmd.Action {
	case "test":
		if !f.reachable {
			f.published, f.verified = false, 0
			fail(400, "公网 TCP 回连或设备 TLS 身份校验失败")
			return
		}
		f.verified = time.Now().UnixMilli()
	case "publish":
		f.published = f.verified != 0
	case "withdraw":
		f.published, f.verified = false, 0
	}
	w.Header().Set(approvedHeader, strconv.Itoa(f.approved))
	_ = json.NewEncoder(w).Encode(directory{Self: "m1", Account: "u", Published: f.published, Verified: f.verified, Endpoint: "198.51.100.7:443",
		Deadline: time.Now().Add(15 * time.Second).UnixMilli(), Peers: map[string]device{"m1": {ID: "m1", FP: f.id.SPKIFingerprint}}})
}

// entryUnderTest 只有一块回环网卡，不碰本机真正的网络和路由器。
func entryUnderTest(t *testing.T, hub *fakeHub) *handler {
	t.Helper()
	hub.id = newIdentity(t, "self")
	mux := http.NewServeMux()
	mux.Handle(loomnetv1connect.NewLoomNetCoordinatorServiceHandler(hub, transport.DefaultHandlerOptions()...))
	mux.HandleFunc("/internal/loomnet/v1/public", hub.directory)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	h := newHandler(t.Context(), plugin.RuntimeEnv{KernelURL: srv.URL})
	h.coordinator = srv.Client()
	h.interfaces = func() []*api.PublicInterface {
		return []*api.PublicInterface{{Name: "test0", Address: "127.0.0.1", Online: true}}
	}
	h.mapper = portmap.New(portmap.Options{Protocol: portmap.TCP, OverrideGatewayAddr: "没有路由器"})
	store, err := config.LoadStore(filepath.Join(t.TempDir(), "public.json"), settings{Config: defaults()})
	if err != nil {
		t.Fatal(err)
	}
	h.store = store
	t.Cleanup(h.shutdown)
	h.refresh("sync")
	h.cfg.Adapter, h.cfg.Bind = "test0", "127.0.0.1"
	return h
}

func freePort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint32(ln.Addr().(*net.TCPAddr).Port)
}

func control(t *testing.T, h *handler, action string, port uint32) *api.PublicControlResponse {
	t.Helper()
	res, err := h.PublicControl(t.Context(), connect.NewRequest(&api.PublicControlRequest{Action: action, Config: &api.PublicConfig{Port: port}}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

// tick 是后台循环跑一次，不等重试间隔。
func (h *handler) tick() {
	h.mu.Lock()
	h.tested, h.testWait = time.Time{}, 0
	h.mapped = time.Now()
	h.mu.Unlock()
	h.refresh("sync")
}

func codeOf(issue string) reason.Code {
	if e := reason.Parse(issue); e != nil {
		return e.Code
	}
	return ""
}

func TestTheDefaultPortIsHTTPS(t *testing.T) {
	if c := defaults(); c.Port != 443 || c.PublicPort != 443 {
		t.Fatal(c)
	}
}

func TestOneButtonOpensTheEntryAndKeepsItOpen(t *testing.T) {
	hub := &fakeHub{reachable: true, approved: 1}
	h := entryUnderTest(t, hub)
	res := control(t, h, "open", freePort(t))
	if !res.Published || !res.Listening || res.Issue != "" {
		t.Fatalf("%+v", res)
	}

	hub.published = false // Hub 那边的租约断了
	h.tick()
	if res = control(t, h, "status", 0); !res.Published {
		t.Fatalf("the entry did not come back: %+v", res)
	}

	if res = control(t, h, "close", 0); res.Published || res.Listening || hub.published {
		t.Fatalf("still open: %+v", res)
	}
	h.tick()
	if hub.published {
		t.Fatal("opened again by itself")
	}
}

func TestTheEntryWaitsForAnApprovedDevice(t *testing.T) {
	hub := &fakeHub{reachable: true}
	h := entryUnderTest(t, hub)
	if res := control(t, h, "open", freePort(t)); res.Published || res.Verified == 0 || res.Issue != "" {
		t.Fatalf("%+v", res)
	}
	hub.approved = 1
	h.refresh("sync")
	if !control(t, h, "status", 0).Published {
		t.Fatal("not published right after the approval")
	}
	if got := strings.Count(strings.Join(hub.actions, " "), "test"); got != 1 {
		t.Fatalf("the open entry was tested %d times", got)
	}
}

func TestAClosedPortIsNamedAndTriedAgain(t *testing.T) {
	hub := &fakeHub{approved: 1}
	h := entryUnderTest(t, hub)
	res := control(t, h, "open", freePort(t))
	if codeOf(res.Issue) != reason.PublicPortClosed || !strings.Contains(res.Issue, "外面的电脑连不到这台电脑的入口：路由器") {
		t.Fatalf("%q", res.Issue)
	}
	before := len(hub.actions)
	h.refresh("sync")
	if got := hub.actions[before:]; len(got) != 1 || got[0] != "sync" || codeOf(control(t, h, "status", 0).Issue) != reason.PublicPortClosed {
		t.Fatalf("the reason must stay until the next try, asked the Hub for %v", got)
	}
	hub.reachable = true
	h.tick()
	if res = control(t, h, "status", 0); !res.Published || res.Issue != "" {
		t.Fatalf("%+v", res)
	}
}

func TestATakenPortNamesItsOwnerAndASpare(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	h := entryUnderTest(t, &fakeHub{reachable: true, approved: 1})
	res := control(t, h, "open", uint32(taken.Addr().(*net.TCPAddr).Port))
	e := reason.Parse(res.Issue)
	if e == nil || e.Code != reason.PortInUse || e.Params.Get("owner") == "" || e.Params.Get("suggest") == "" || res.Listening {
		t.Fatalf("%q", res.Issue)
	}
	h.tick()
	if again := control(t, h, "status", 0).Issue; again != res.Issue {
		t.Fatalf("the reason did not stay: %q", again)
	}
	taken.Close()
	h.tick()
	if gone := control(t, h, "status", 0); gone.Issue != "" || gone.Listening {
		t.Fatalf("the port is free again: %q", gone.Issue)
	}
	spare, _ := strconv.Atoi(e.Params.Get("suggest"))
	if res = control(t, h, "open", uint32(spare)); !res.Published || res.Config.Port != uint32(spare) {
		t.Fatalf("%+v", res)
	}
}

func TestTheEntryFollowsTheAdapter(t *testing.T) {
	hub := &fakeHub{reachable: true, approved: 1}
	h := entryUnderTest(t, hub)
	control(t, h, "open", freePort(t))
	h.interfaces = func() []*api.PublicInterface {
		return []*api.PublicInterface{{Name: "test0", Address: "127.0.0.2", Online: true}}
	}
	h.tick()
	if h.listener == nil || !strings.HasPrefix(h.listener.Addr().String(), "127.0.0.2:") {
		t.Skip("这台机器不能监听 127.0.0.2")
	}
	h.interfaces = func() []*api.PublicInterface { return nil }
	h.tick()
	if res := control(t, h, "status", 0); codeOf(res.Issue) != reason.NICOffline || res.Listening {
		t.Fatalf("%+v", res)
	}
}

func TestSignedOutIsSaidPlainly(t *testing.T) {
	hub := &fakeHub{signedOut: true}
	h := entryUnderTest(t, hub)
	if issue := control(t, h, "status", 0).Issue; codeOf(issue) != reason.SignedOut {
		t.Fatalf("%q", issue)
	}
	if issue := control(t, h, "open", 0).Issue; codeOf(issue) != reason.SignedOut {
		t.Fatalf("%q", issue)
	}
}

// 3.1 发布过的入口升级后不用再点一次。
func TestAnEntryPublishedByAnOlderVersionStaysOpen(t *testing.T) {
	hub := &fakeHub{reachable: true, approved: 1}
	h := entryUnderTest(t, hub)
	port := freePort(t)
	if _, _, err := h.store.Update(0, func(settings) (settings, error) {
		return settings{Account: "u/m1", Endpoint: "198.51.100.7:48443", Config: &api.PublicConfig{Listen: true, Adapter: "test0", Bind: "127.0.0.1", Port: port, PublicPort: port, Limit: 16, Mbps: 50, Allowed: []string{"m2"}}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.reset()
	h.mu.Unlock()
	h.tick()
	if !hub.published {
		t.Fatalf("not published: %v %s", hub.actions, control(t, h, "status", 0).Issue)
	}
}
