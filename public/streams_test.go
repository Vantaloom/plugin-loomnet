package public

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

func eventually(t *testing.T, check func() bool) {
	t.Helper()
	for range 250 {
		if check() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("session timeout")
}

func TestRemovedDevicePreservesOtherStreams(t *testing.T) {
	route := pathGrant{From: "a", To: "b", Via: "self", Ticket: "live"}
	dir := directory{Self: "self", Account: "u", Published: true, Endpoint: "host:1234",
		Peers:  map[string]device{"a": {ID: "a"}, "b": {ID: "b"}},
		Routes: []pathGrant{route}, Deadline: time.Now().Add(time.Minute).UnixMilli()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cmd publicCommand
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			t.Error(err)
			return
		}
		if cmd.Action == "sync" {
			http.Error(w, `{"error":"只允许同账号的其他设备"}`, 403)
			return
		}
		if cmd.Action != "status" || len(cmd.Links) != 0 {
			t.Errorf("unexpected status request: %+v", cmd)
		}
		w.Header().Set(approvedHeader, "2")
		json.NewEncoder(w).Encode(dir)
	}))
	defer srv.Close()
	h := newHandler(t.Context(), plugin.RuntimeEnv{KernelURL: srv.URL})
	h.dir = dir
	h.coordinator = srv.Client()
	live := h.track(route, true)
	defer live.stop()
	next, err := h.fetch(t.Context(), "sync")
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.apply(next)
	if h.withdrawPending || !h.dir.Published || live.ctx.Err() != nil {
		t.Fatal("device removal disrupted remaining devices")
	}
}

func TestRetryOnlyWakesSelectedRelay(t *testing.T) {
	h := newHandler(t.Context(), plugin.RuntimeEnv{})
	defer h.shutdown()
	h.retry = make(chan struct{}, 1)
	h.dir.Peers = map[string]device{"a": {ID: "a"}, "b": {ID: "b"}}
	for _, peer := range h.dir.Peers {
		h.failed(peer, io.EOF)
	}
	req := connect.NewRequest(&v1.ProbeTransportPeerRequest{Reconnect: true, ViaMachineId: "a"})
	req.Header().Set(transport.CallerPluginHeader, "builtin.loomnet")
	for range 2 {
		if _, err := h.ProbeTransportPeer(t.Context(), req); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.retry) != 1 || h.resting(h.dir.Peers["a"]) || !h.resting(h.dir.Peers["b"]) {
		t.Fatal("重试应只跳过指定入口的退避，并合并刷新请求")
	}
}

func TestPublicOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	kernel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/watch" {
			w.Write([]byte("live"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Write(raw)
	}))
	defer kernel.Close()
	devices := map[string]device{}
	nodes := map[string]*handler{}
	for _, name := range []string{"a", "b", "c", "d"} {
		seed := make([]byte, 32)
		rand.Read(seed)
		id, err := loomwire.IdentityFromSeed(seed, name, nil)
		if err != nil {
			t.Fatal(err)
		}
		h := newHandler(ctx, plugin.RuntimeEnv{KernelURL: kernel.URL})
		h.identity = id
		h.local = kernel.Client()
		devices[name] = device{ID: name, FP: id.SPKIFingerprint}
		nodes[name] = h
		defer h.shutdown()
	}
	a, b, c, d := nodes["a"], nodes["b"], nodes["c"], nodes["d"]
	grants := []pathGrant{{From: "a", To: "c", Via: "b", Ticket: strings.Repeat("b", 64)}, {From: "a", To: "c", Via: "d", Ticket: strings.Repeat("d", 64), Cost: 1000}}
	snapshot := func(self string) directory {
		return directory{Self: self, Peers: devices, Routes: grants, Deadline: time.Now().Add(time.Minute).UnixMilli()}
	}
	for _, name := range []string{"b", "d"} {
		h := nodes[name]
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		h.listener = ln
		h.cfg.Relay = true
		h.cfg.Mbps = 2
		h.cfg.Limit = 1
		item := devices[name]
		item.Address = ln.Addr().String()
		devices[name] = item
		dir := snapshot(name)
		dir.Published = true
		dir.Accept = []string{"a", "c"}
		h.offline = false
		h.dir = dir
	}
	go b.accept(b.listener)
	go d.accept(d.listener)
	a.setTrust([]*v1.TrustedPeerRecord{{Id: "c", SpkiFingerprint: devices["c"].FP, AllowOutbound: true}})
	c.setTrust([]*v1.TrustedPeerRecord{{Id: "a", SpkiFingerprint: devices["a"].FP, AllowInbound: true}})
	for _, name := range []string{"a", "c"} {
		h := nodes[name]
		h.mu.Lock()
		h.apply(snapshot(name))
		h.mu.Unlock()
	}
	for _, h := range nodes {
		eventually(t, func() bool { h.mu.Lock(); defer h.mu.Unlock(); return len(h.links) == 2 })
	}
	send := func(h *handler, target, path string, body []byte) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://local/"+path, bytes.NewReader(body))
		return h.send(ctx, target, 0, req)
	}
	if _, err := send(c, "a", "reverse", nil); err == nil {
		t.Fatal("reverse accepted")
	}
	payload := make([]byte, 128*1024)
	rand.Read(payload)
	start := time.Now()
	resp, err := send(a, "c", "file", payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatalf("file mismatch (%d bytes) %v", len(got), err)
	}
	if b.total.Load() < int64(len(payload)*2) || time.Since(start) < time.Second {
		t.Fatal("traffic cap not applied")
	}
	t.Log("verified SHA-256 and aggregate 2 Mbps pacing", time.Since(start))
	eventually(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.streams) == 0 })
	idle, err := send(a, "c", "watch", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(idle.Body, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	idle.Body.Close()
	for _, h := range []*handler{a, b, c} {
		eventually(t, func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return len(h.streams) == 0 && len(h.slots) == 0
		})
	}
	watch, err := send(a, "c", "watch", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Body.Close()
	if _, err = io.ReadFull(watch.Body, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if _, err = a.open(ctx, grants[0]); err == nil {
		t.Fatal("concurrency limit ignored")
	}
	b.mu.Lock()
	revoked := b.dir
	revoked.Routes = nil
	b.apply(revoked)
	b.mu.Unlock()
	if _, err = watch.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream survived revocation")
	}
	b.shutdown()
	eventually(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.links["b"] == nil })
	a.mu.Lock()
	a.dir.Pins = map[string]string{"c": "b"}
	a.mu.Unlock()
	if _, err = send(a, "c", "pinned", nil); err == nil {
		t.Fatal("pinned path rerouted")
	}
	a.mu.Lock()
	a.dir.Pins = nil
	a.mu.Unlock()
	resp, err = send(a, "c", "backup", []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(got) != "ok" || d.total.Load() == 0 {
		t.Fatal("backup unavailable")
	}
}
