package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/delivery"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/transport"
)

const failoverPeer = "node-peer"

// 两条线路都能到对方，lan 更快所以排在前面。每条线路由 routes 里的函数扮演。
func failoverHandler(t *testing.T, routes map[string]delivery.RoundTrip) *Handler {
	t.Helper()
	kernel := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.Header.Get(transport.CapabilityHeader), loomwire.TransportCapabilityPrefix)
		if r.URL.Path != loomwire.InternalTransportRoundTripPath || routes[id] == nil {
			w.WriteHeader(http.StatusServiceUnavailable) // 内核对停用的插件也是这样回的
			_, _ = io.WriteString(w, `{"code":"unavailable","message":"capability provider unavailable"}`)
			return
		}
		loomwire.ServeInternalTransportRoundTrip(w, r, delivery.Report(w, routes[id]))
	}), &http2.Server{}))
	t.Cleanup(kernel.Close)

	h, err := NewHandler(t.Context(), t.TempDir(), Options{KernelURL: kernel.URL, InternalToken: "t"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	if _, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		s.Peers = []mesh.PeerTrust{{ID: failoverPeer, Name: "对方", SPKIFingerprint: strings.Repeat("a", 64), OutboundAuthState: "granted"}}
		return s, nil
	}); err != nil {
		t.Fatal(err)
	}
	h.tpMu.Lock()
	h.transportProviders = map[string]cachedTransportProvider{}
	for id, rtt := range map[string]uint32{"lan": 1, "p2p": 80} {
		h.transportProviders[id] = cachedTransportProvider{
			providerID: id,
			summary:    &loomnetv1.LoomTransportProviderSummary{Enabled: true},
			links:      map[string]*loomnetv1.TransportPeerLink{failoverPeer: {PeerId: failoverPeer, Connected: true, RttMs: rtt}},
		}
	}
	h.tpMu.Unlock()
	return h
}

func TestFailoverKeepsWritesFromRunningTwice(t *testing.T) {
	ok := func(_ context.Context, _ string, _ commonv1.QosTier, r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("got:" + string(body)))}, nil
	}
	lost := func(ctx context.Context, peer string, qos commonv1.QosTier, r *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, r.Body)
		return nil, errors.New("线路中断")
	}
	unsent := func(context.Context, string, commonv1.QosTier, *http.Request) (*http.Response, error) {
		return nil, delivery.NotSent(errors.New("没有连接"))
	}

	for name, c := range map[string]struct {
		method string
		first  delivery.RoundTrip
		moved  bool
	}{
		"写操作没有送出，换线":       {http.MethodPost, unsent, true},
		"写操作送出后中断，不重放":     {http.MethodPost, lost, false},
		"读操作送出后中断，换线":      {http.MethodGet, lost, true},
		"首选线路的插件已停用，写操作换线": {http.MethodPost, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			second := 0
			routes := map[string]delivery.RoundTrip{"p2p": func(ctx context.Context, p string, q commonv1.QosTier, r *http.Request) (*http.Response, error) {
				second++
				return ok(ctx, p, q, r)
			}}
			if c.first != nil {
				routes["lan"] = c.first
			}
			h := failoverHandler(t, routes)
			resp, err := h.dispatchRoundTrip(t.Context(), failoverPeer, 0, httptest.NewRequest(c.method, "http://127.0.0.1/x", strings.NewReader("内容")))
			if !c.moved {
				if err == nil || second != 0 {
					t.Fatalf("a write that may have run was sent again: %v %v", resp, err)
				}
				return
			}
			if err != nil || second != 1 {
				t.Fatalf("no failover: %v, second route used %d times", err, second)
			}
			if got, _ := io.ReadAll(resp.Body); string(got) != "got:内容" {
				t.Fatalf("the second route got %q", got)
			}
		})
	}
}

func TestThePeersOwn503IsItsAnswer(t *testing.T) {
	busy := func(context.Context, string, commonv1.QosTier, *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("busy"))}, nil
	}
	h := failoverHandler(t, map[string]delivery.RoundTrip{"lan": busy, "p2p": func(context.Context, string, commonv1.QosTier, *http.Request) (*http.Response, error) {
		t.Error("asked again over another route")
		return nil, errors.New("x")
	}})
	resp, err := h.dispatchRoundTrip(t.Context(), failoverPeer, 0, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/x", nil))
	if err != nil || resp.StatusCode != 503 {
		t.Fatalf("%v %v", resp, err)
	}
}
