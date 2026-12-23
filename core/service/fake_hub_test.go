package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"golang.org/x/net/websocket"

	accountv1 "vantaloom.dev/proto/gen/vantaloom/plugins/account/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/account/v1/accountv1connect"
)

// fakeHub 只有测试用得到的那几个接口，行为照着真 Hub：发件人由它填，对方不在线就丢掉。
type fakeHub struct {
	*httptest.Server
	mu       sync.Mutex
	machines map[string]hubPeerInfoDTO
	edges    map[string]hubTopologyEdgeDTO
	clients  map[string]*websocket.Conn
	expired  bool // 登录过期：接口和信令都拒绝
	relayed  []hubSignalFrame
	public   []map[string]json.RawMessage // 收到的公网目录请求
}

func startFakeHub(t *testing.T) *fakeHub {
	f := &fakeHub{machines: map[string]hubPeerInfoDTO{}, edges: map[string]hubTopologyEdgeDTO{}, clients: map[string]*websocket.Conn{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/ws/signal", func(w http.ResponseWriter, r *http.Request) {
		if f.isExpired() {
			http.Error(w, `{"error":"invalid or expired token"}`, http.StatusUnauthorized)
			return
		}
		websocket.Handler(f.signal).ServeHTTP(w, r)
	})
	mux.HandleFunc("POST /api/machines/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"deviceToken": "dt-1"})
	})
	mux.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ HardwareID, Name, Platform, Arch string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		mid := "m_" + body.HardwareID
		f.mu.Lock()
		m := f.machines[mid]
		m.ID, m.Name, m.Platform, m.Arch = mid, body.Name, body.Platform, body.Arch
		f.machines[mid] = m
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"machine": map[string]string{"id": mid}})
	})
	mux.HandleFunc("POST /api/machines/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MachineID          string
			OverlayFingerprint string
			OverlayEndpoints   []string
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		m := f.machines[body.MachineID]
		m.ID = body.MachineID
		m.SPKIFingerprint, m.OverlayFingerprint, m.OverlayEndpoints = body.OverlayFingerprint, body.OverlayFingerprint, body.OverlayEndpoints
		f.machines[body.MachineID] = m
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/machines/peers", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		list := make([]map[string]any, 0, len(f.machines))
		for _, m := range f.machines {
			list = append(list, map[string]any{"id": m.ID, "overlayFingerprint": m.SPKIFingerprint, "overlayEndpoints": m.OverlayEndpoints})
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(list)
	})
	mux.HandleFunc("GET /api/machines/topology", func(w http.ResponseWriter, _ *http.Request) {
		if f.isExpired() {
			http.Error(w, `{"error":"invalid or expired token"}`, http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		var out hubTopologyResponseDTO
		for _, m := range f.machines {
			m.HubConnected = f.clients[m.ID] != nil
			out.Machines = append(out.Machines, m)
		}
		for _, e := range f.edges {
			out.Edges = append(out.Edges, e)
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("PUT /api/machines/topology/edges", func(w http.ResponseWriter, r *http.Request) {
		var body hubTopologyEdgeDTO
		_ = json.NewDecoder(r.Body).Decode(&body)
		key := body.FromMachineID + "->" + body.ToMachineID
		f.mu.Lock()
		cur := f.edges[key]
		cur.FromMachineID, cur.ToMachineID = body.FromMachineID, body.ToMachineID
		if body.AuthState != "" {
			cur.AuthState = body.AuthState
		}
		cur.Connected, cur.LastError = body.Connected, body.LastError
		f.edges[key] = cur
		f.mu.Unlock()
		go f.push(body.FromMachineID, hubSignalFrame{Type: "directional-edge-updated", From: body.FromMachineID, To: body.ToMachineID})
		_ = json.NewEncoder(w).Encode(map[string]any{"edge": cur})
	})
	mux.HandleFunc("POST /api/machines/public", func(w http.ResponseWriter, r *http.Request) {
		var signed struct{ Payload []byte }
		_ = json.NewDecoder(r.Body).Decode(&signed)
		var cmd map[string]json.RawMessage
		_ = json.Unmarshal(signed.Payload, &cmd)
		f.mu.Lock()
		f.public = append(f.public, cmd)
		f.mu.Unlock()
		_, _ = io.WriteString(w, "{}")
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeHub) isExpired() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.expired
}

func (f *fakeHub) signal(ws *websocket.Conn) {
	mid := ws.Request().URL.Query().Get("machineId")
	f.mu.Lock()
	f.clients[mid] = ws
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		if f.clients[mid] == ws {
			delete(f.clients, mid)
		}
		f.mu.Unlock()
	}()
	for {
		var frame hubSignalFrame
		if websocket.JSON.Receive(ws, &frame) != nil {
			return
		}
		frame.From = mid
		f.mu.Lock()
		f.relayed = append(f.relayed, frame)
		f.mu.Unlock()
		f.push(frame.To, frame)
	}
}

func (f *fakeHub) push(mid string, frame hubSignalFrame) {
	f.mu.Lock()
	ws := f.clients[mid]
	f.mu.Unlock()
	if ws != nil {
		_ = websocket.JSON.Send(ws, frame)
	}
}

// drop 断开一台机器的信令，或者（mid 为空时）断开所有机器的。
func (f *fakeHub) drop(mid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, ws := range f.clients {
		if mid == "" || mid == id {
			_ = ws.Close()
		}
	}
}

func (f *fakeHub) setEdge(e hubTopologyEdgeDTO) {
	f.mu.Lock()
	f.edges[e.FromMachineID+"->"+e.ToMachineID] = e
	f.mu.Unlock()
}

type fakeAccount struct {
	accountv1connect.UnimplementedAccountServiceHandler
	mu        sync.Mutex
	endpoint  string
	signedOut bool
}

func (a *fakeAccount) ResolveInternalHubToken(context.Context, *connect.Request[accountv1.ResolveInternalHubTokenRequest]) (*connect.Response[accountv1.ResolveInternalHubTokenResponse], error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := &accountv1.ResolveInternalHubTokenResponse{SignedIn: !a.signedOut, HubEndpoint: a.endpoint}
	if res.SignedIn {
		res.BearerToken, res.UserId = "test-jwt", "u-1"
	}
	return connect.NewResponse(res), nil
}

func (a *fakeAccount) signOut(out bool) {
	a.mu.Lock()
	a.signedOut = out
	a.mu.Unlock()
}

// kernel 是一台电脑上的内核：账号插件替它转发 Hub 的接口。endpoint 是信令用的地址，extra 是别的插件。
func (f *fakeHub) kernel(t *testing.T, endpoint string, extra func(*http.ServeMux)) (string, *fakeAccount) {
	account := &fakeAccount{endpoint: endpoint}
	mux := http.NewServeMux()
	mux.Handle(accountv1connect.NewAccountServiceHandler(account))
	mux.HandleFunc("POST /internal/account/hub-forward", func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Method, Path string
			Body         json.RawMessage
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		req, _ := http.NewRequestWithContext(r.Context(), env.Method, f.URL+env.Path, strings.NewReader(string(env.Body)))
		resp, err := f.Client().Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	mux.HandleFunc("/internal/kernel/publish-topic", ok)
	mux.HandleFunc("/internal/kernel/lease", ok)
	mux.HandleFunc("POST /rpc-ping", ok)
	if extra != nil {
		extra(mux)
	}
	srv := httptest.NewUnstartedServer(mux)
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = &protos
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL, account
}

func hostOf(raw string) string {
	u, _ := url.Parse(raw)
	return u.Host
}
