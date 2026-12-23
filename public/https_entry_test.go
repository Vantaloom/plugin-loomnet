package public

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"vantaloom.dev/plugins/loomnet/egress"
	"vantaloom.dev/plugins/loomnet/egress/egresstest"
	"vantaloom.dev/plugins/loomnet/reason"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/plugin"
)

func newIdentity(t *testing.T, name string) *loomwire.Identity {
	t.Helper()
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	id, err := loomwire.IdentityFromSeed(seed, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// entryNode 是开放了入口、只批准 guest 一台设备的电脑。
func entryNode(t *testing.T, guest *loomwire.Identity) (*handler, device) {
	t.Helper()
	h := newHandler(t.Context(), plugin.RuntimeEnv{})
	h.identity = newIdentity(t, "entry")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.listener = ln
	h.offline = false
	h.dir = directory{Self: "entry", Published: true, Accept: []string{"guest"}, Deadline: time.Now().Add(time.Minute).UnixMilli(),
		Peers: map[string]device{"entry": {ID: "entry", FP: h.identity.SPKIFingerprint}, "guest": {ID: "guest", FP: guest.SPKIFingerprint}}}
	go h.accept(ln)
	t.Cleanup(h.shutdown)
	return h, device{ID: "entry", FP: h.identity.SPKIFingerprint, Address: ln.Addr().String()}
}

func guestNode(t *testing.T, id *loomwire.Identity, proxy egress.Proxy, entry device) *handler {
	t.Helper()
	h := newHandler(t.Context(), plugin.RuntimeEnv{})
	h.identity, h.proxy = id, proxy
	t.Cleanup(h.shutdown)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.apply(directory{Self: "guest", Deadline: time.Now().Add(time.Minute).UnixMilli(), Peers: map[string]device{"entry": entry, "guest": {ID: "guest", FP: id.SPKIFingerprint}}})
	return h
}

func (h *handler) linked(peer string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.links[peer] != nil
}

func (h *handler) failure(peer string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.failures[peer].err
}

// 封闭网络里的一端只能经公司的 HTTP 代理打开 HTTPS 网页。
func TestReachesTheEntryThroughAnHTTPProxy(t *testing.T) {
	id := newIdentity(t, "guest")
	server, entry := entryNode(t, id)
	proxy := egresstest.Start(t, map[string]string{"entry.vtl.test:443": entry.Address})
	entry.Address = "entry.vtl.test:443"
	guest := guestNode(t, id, proxy.Via(), entry)
	eventually(t, func() bool { return guest.linked("entry") && server.linked("guest") })
	if proxy.Tunnels.Load() != 1 {
		t.Fatalf("%d tunnels", proxy.Tunnels.Load())
	}
	guest.mu.Lock()
	session := guest.links["entry"].session
	guest.mu.Unlock()
	for range 20 { // 网页那一层分帧之后，里面的多路复用照常工作
		if _, err := session.Ping(); err != nil {
			t.Fatal(err)
		}
	}

	proxy.Cut()
	eventually(t, func() bool { return !guest.linked("entry") && !server.linked("guest") })
}

func TestOtherDevicesAreTurnedAway(t *testing.T) {
	server, entry := entryNode(t, newIdentity(t, "guest"))
	stranger := guestNode(t, newIdentity(t, "stranger"), nil, entry)
	eventually(t, func() bool { return stranger.failure("entry") != nil })
	if err := stranger.failure("entry"); reason.Of(err) != reason.EntryBlocked || server.linked("guest") {
		t.Fatal(err)
	}
}

// 3.1 的设备不会走网页那一层，新旧两个方向都要能连。
func TestOldVersionsStillConnect(t *testing.T) {
	id := newIdentity(t, "guest")
	server, entry := entryNode(t, id)
	raw, err := net.Dial("tcp", entry.Address)
	if err != nil {
		t.Fatal(err)
	}
	old, err := secureTo(t.Context(), raw, entry, id)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return server.linked("guest") })
	old.Close()

	oldServer := newIdentity(t, "entry")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", oldServer.ServerTLSConfig(linkProtocol))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if c.(*tls.Conn).Handshake() == nil {
				got <- c.(*tls.Conn).ConnectionState().NegotiatedProtocol
			}
		}
	}()
	h := newHandler(t.Context(), plugin.RuntimeEnv{})
	conn, err := h.connect(t.Context(), device{FP: oldServer.SPKIFingerprint, Address: ln.Addr().String()}, id)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if protocol := <-got; protocol != linkProtocol {
		t.Fatal(protocol)
	}
}

func TestTheEntryLooksLikeAWebsite(t *testing.T) {
	_, entry := entryNode(t, newIdentity(t, "guest"))
	browser := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}, DisableKeepAlives: true}}
	resp, err := browser.Get("https://" + entry.Address + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatal(resp.Status)
	}
}

func TestDialFailuresKeepTheirReason(t *testing.T) {
	id := newIdentity(t, "guest")
	_, entry := entryNode(t, id)
	proxy := egresstest.Start(t, map[string]string{"open.vtl.test:443": entry.Address, "closed.vtl.test:443": "127.0.0.1:1"})
	refusing := func(status int) egress.Proxy {
		p := egresstest.Start(t, nil)
		p.Set(status, "")
		return p.Via()
	}
	// 只放 TCP 握手过去，一开始加密就掐断的防火墙。
	cutter, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cutter.Close()
	go func() {
		for {
			c, err := cutter.Accept()
			if err != nil {
				return
			}
			_, _ = io.ReadFull(c, make([]byte, 5))
			_ = c.Close()
		}
	}()

	for name, c := range map[string]struct {
		proxy egress.Proxy
		peer  device
		want  reason.Code
	}{
		"入口端口不通":    {nil, device{FP: entry.FP, Address: "127.0.0.1:1"}, reason.PublicPortClosed},
		"代理也连不到入口":  {proxy.Via(), device{FP: entry.FP, Address: "closed.vtl.test:443"}, reason.PublicPortClosed},
		"代理要认证":     {refusing(407), entry, reason.ProxyAuth},
		"代理不放行":     {refusing(403), entry, reason.ProxyRefused},
		"加密一开始就被掐断": {nil, device{FP: entry.FP, Address: cutter.Addr().String()}, reason.EntryBlocked},
		"地址上是另一台设备": {nil, device{FP: strings.Repeat("0", 64), Address: entry.Address}, reason.KeyMismatch},
		"经代理也要核对身份": {proxy.Via(), device{FP: strings.Repeat("0", 64), Address: "open.vtl.test:443"}, reason.KeyMismatch},
	} {
		h := newHandler(t.Context(), plugin.RuntimeEnv{})
		h.proxy = c.proxy
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		conn, err := h.connect(ctx, c.peer, id)
		cancel()
		if reason.Of(err) != c.want {
			t.Errorf("%s: %v %v, want %s", name, conn, err, c.want)
		}
	}
}
