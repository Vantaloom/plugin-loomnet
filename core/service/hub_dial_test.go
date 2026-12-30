package service

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"vantaloom.dev/plugins/loomnet/egress/egresstest"
	"vantaloom.dev/plugins/loomnet/hubtest"
	"vantaloom.dev/plugins/loomnet/reason"
)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

func (h *Handler) hubReason() (bool, reason.Code) {
	hub := h.buildSnapshot().GetHub()
	why := reason.Parse(hub.GetLastError())
	if why == nil {
		return hub.GetConnected(), ""
	}
	return hub.GetConnected(), why.Code
}

func TestHubSignalGoesThroughTheProxy(t *testing.T) {
	// 宿主机的代理变量不能串进来：它指向一个没人听的端口。
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	hub := hubtest.Start(t)
	const name = "hub.vtl.test:80"
	proxy := egresstest.Start(t, map[string]string{name: hub.Host()})
	kernel, account := hub.Kernel(t, "http://hub.vtl.test", nil)
	h, err := NewHandler(t.Context(), t.TempDir(), Options{KernelURL: kernel, InternalToken: "tok", Proxy: proxy.Via()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	is := func(connected bool, code reason.Code) func() bool {
		return func() bool { c, r := h.hubReason(); return c == connected && r == code }
	}
	eventually(t, "信令没有经代理连上", is(true, ""))
	if proxy.Tunnels.Load() == 0 {
		t.Fatal("连上了却没有经过代理")
	}

	proxy.Set(http.StatusForbidden, "")
	hub.Drop("")
	eventually(t, "代理拒绝时的原因不对", is(false, reason.ProxyRefused))
	proxy.Set(http.StatusProxyAuthRequired, "")
	eventually(t, "代理要登录时的原因不对", is(false, reason.ProxyAuth))
	proxy.Set(0, "")
	eventually(t, "代理恢复后没有重连", is(true, ""))

	hub.Lock()
	hub.Expired = true
	hub.Unlock()
	hub.Drop("")
	h.wakeHubReconcile()
	eventually(t, "登录过期时的原因不对", is(false, reason.SignedOut))
	hub.Lock()
	hub.Expired = false
	hub.Unlock()
	eventually(t, "重新登录后没有重连", is(true, ""))

	account.SetSignedOut(true)
	hub.Drop("")
	eventually(t, "退出登录时的原因不对", is(false, reason.SignedOut))
}

func TestHubSignalWithoutProxyIsDirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	hub := hubtest.Start(t)
	kernel, _ := hub.Kernel(t, hub.URL, nil)
	h, err := NewHandler(t.Context(), t.TempDir(), Options{KernelURL: kernel, InternalToken: "tok", Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	eventually(t, "没有代理时应该直连", func() bool { c, _ := h.hubReason(); return c })
	hub.Close()
	hub.Drop("")
	eventually(t, "Hub 停了要说连不上 Hub", func() bool { _, r := h.hubReason(); return r == reason.HubUnreachable })
}

func TestSharedReasonHasNoDetail(t *testing.T) {
	got := sharedReason(reason.New(reason.ProxyUnavailable, "dial tcp 10.0.0.8:7890").Error())
	if strings.Contains(got, "10.0.0.8") || reason.Parse(got).Code != reason.ProxyUnavailable {
		t.Fatal(got)
	}
	for _, stage := range []string{"probe", "handshake"} {
		failure := reason.New(reason.DirectFailed, "private").With("stage", stage).With("side", "this")
		got := sharedReason(failure.Error())
		received := reason.Parse(got).FromOther()
		if received.Params.Get("stage") != stage || received.Params.Get("side") != "other" || strings.Contains(got, "private") {
			t.Fatal(got)
		}
	}
	if got := sharedReason("[direct-failed?stage=private&side=private] private"); strings.Contains(got, "private") {
		t.Fatal(got)
	}
}

// 发过一帧之后隔一会儿再写也要写得出去：Hub 每 30 秒问一次在不在，答不上就会断开。
func TestEveryHubWriteGetsItsOwnTimeLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := raw.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := (&watchedConn{Conn: raw}).Write([]byte("pong")); err != nil {
		t.Fatalf("the limit of an earlier write is still in force: %v", err)
	}
}
