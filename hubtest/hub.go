// Package hubtest 是测试用的假 Hub 和假内核，只在本机监听。
package hubtest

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

type Machine struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Platform           string   `json:"platform"`
	Arch               string   `json:"arch"`
	OverlayFingerprint string   `json:"overlayFingerprint"`
	SPKIFingerprint    string   `json:"spkiFingerprint"`
	OverlayEndpoints   []string `json:"overlayEndpoints"`
	HubConnected       bool     `json:"hubConnected"`
}

type Edge struct {
	ID              string `json:"id"`
	PinnedVia       string `json:"pinnedVia"`
	FromMachineID   string `json:"fromMachineId"`
	ToMachineID     string `json:"toMachineId"`
	FromMachineName string `json:"fromMachineName"`
	ToMachineName   string `json:"toMachineName"`
	AuthState       string `json:"authState"`
	Connected       bool   `json:"connected"`
	Transport       string `json:"transport"`
	LastError       string `json:"lastError"`
}

type Frame struct {
	Type    string          `json:"type"`
	From    string          `json:"from,omitempty"`
	To      string          `json:"to,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Hub 只有测试用得到的那几个接口，行为照着真 Hub：发件人由它填，对方不在线就丢掉。
type Hub struct {
	*httptest.Server
	sync.Mutex // 读写下面这些时要先锁上
	Machines   map[string]Machine
	Edges      map[string]Edge
	Expired    bool                         // 登录过期：接口和信令都拒绝
	Apart      bool                         // 不给出设备的地址，像不在同一个网络里那样
	Refuse     string                       // 不为空时不转发打洞邀请，用这个编号回绝
	Relayed    []Frame                      // 转发过的
	Public     []map[string]json.RawMessage // 收到的公网目录请求
	clients    map[string]*websocket.Conn
}

func Start(t *testing.T) *Hub {
	f := &Hub{Machines: map[string]Machine{}, Edges: map[string]Edge{}, clients: map[string]*websocket.Conn{}}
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
		f.Lock()
		m := f.Machines[mid]
		m.ID, m.Name, m.Platform, m.Arch = mid, body.Name, body.Platform, body.Arch
		f.Machines[mid] = m
		f.Unlock()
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
		f.Lock()
		m := f.Machines[body.MachineID]
		m.ID = body.MachineID
		m.SPKIFingerprint, m.OverlayFingerprint, m.OverlayEndpoints = body.OverlayFingerprint, body.OverlayFingerprint, body.OverlayEndpoints
		if f.Apart {
			m.OverlayEndpoints = nil
		}
		f.Machines[body.MachineID] = m
		f.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/machines/peers", func(w http.ResponseWriter, _ *http.Request) {
		f.Lock()
		list := make([]map[string]any, 0, len(f.Machines))
		for _, m := range f.Machines {
			list = append(list, map[string]any{"id": m.ID, "overlayFingerprint": m.SPKIFingerprint, "overlayEndpoints": m.OverlayEndpoints})
		}
		f.Unlock()
		_ = json.NewEncoder(w).Encode(list)
	})
	mux.HandleFunc("GET /api/machines/topology", func(w http.ResponseWriter, r *http.Request) {
		if f.isExpired() {
			http.Error(w, `{"error":"invalid or expired token"}`, http.StatusUnauthorized)
			return
		}
		f.Lock()
		var out struct {
			Machines []Machine `json:"machines"`
			Edges    []Edge    `json:"edges"`
		}
		for _, m := range f.Machines {
			m.HubConnected = f.clients[m.ID] != nil
			out.Machines = append(out.Machines, m)
		}
		for _, e := range f.Edges {
			if e.ID != "" && e.ID == r.Header.Get("X-Test-Stale-Grant") {
				e.AuthState = "granted"
			}
			out.Edges = append(out.Edges, e)
		}
		f.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("PUT /api/machines/topology/edges", func(w http.ResponseWriter, r *http.Request) {
		var body Edge
		_ = json.NewDecoder(r.Body).Decode(&body)
		key := body.FromMachineID + "->" + body.ToMachineID
		f.Lock()
		cur, exists := f.Edges[key]
		// Match the Hub's update-only API. Late telemetry cannot recreate a deleted edge.
		if !exists {
			f.Unlock()
			http.Error(w, "missing edge", http.StatusBadRequest)
			return
		}
		cur.FromMachineID, cur.ToMachineID = body.FromMachineID, body.ToMachineID
		if body.AuthState != "" {
			cur.AuthState = body.AuthState
		}
		cur.Connected, cur.LastError = body.Connected, body.LastError
		f.Edges[key] = cur
		f.Unlock()
		if body.AuthState != "" {
			go f.Push(body.FromMachineID, Frame{Type: "directional-edge-updated", From: body.FromMachineID, To: body.ToMachineID})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"edge": cur})
	})
	mux.HandleFunc("POST /api/machines/public", func(w http.ResponseWriter, r *http.Request) {
		var signed struct{ Payload []byte }
		_ = json.NewDecoder(r.Body).Decode(&signed)
		var cmd map[string]json.RawMessage
		_ = json.Unmarshal(signed.Payload, &cmd)
		f.Lock()
		f.Public = append(f.Public, cmd)
		f.Unlock()
		_, _ = io.WriteString(w, "{}")
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *Hub) isExpired() bool {
	f.Lock()
	defer f.Unlock()
	return f.Expired
}

func (f *Hub) signal(ws *websocket.Conn) {
	mid := ws.Request().URL.Query().Get("machineId")
	f.Lock()
	f.clients[mid] = ws
	f.Unlock()
	defer func() {
		f.Lock()
		if f.clients[mid] == ws {
			delete(f.clients, mid)
		}
		f.Unlock()
	}()
	for {
		var frame Frame
		if websocket.JSON.Receive(ws, &frame) != nil {
			return
		}
		frame.From = mid
		f.Lock()
		f.Relayed = append(f.Relayed, frame)
		refuse := f.Refuse
		f.Unlock()
		if refuse != "" && frame.Type == "loom-offer" {
			var offer struct{ ID string }
			_ = json.Unmarshal(frame.Payload, &offer)
			payload, _ := json.Marshal(map[string]any{"v": 1, "id": offer.ID, "code": refuse})
			f.Push(mid, Frame{Type: "loom-nack", To: mid, Payload: payload})
			continue
		}
		f.Push(frame.To, frame)
	}
}

// Push 以 Hub 的名义给一台机器发一帧。
func (f *Hub) Push(mid string, frame Frame) {
	f.Lock()
	ws := f.clients[mid]
	f.Unlock()
	if ws != nil {
		_ = websocket.JSON.Send(ws, frame)
	}
}

// Drop 断开一台机器的信令，或者（mid 为空时）断开所有机器的。
func (f *Hub) Drop(mid string) {
	f.Lock()
	defer f.Unlock()
	for id, ws := range f.clients {
		if mid == "" || mid == id {
			_ = ws.Close()
		}
	}
}

// Link 建一条连线，state 是 pending、granted 或 denied。
func (f *Hub) Link(from, to, state string) {
	f.Lock()
	key := from + "->" + to
	f.Edges[key] = Edge{ID: key, FromMachineID: from, ToMachineID: to, AuthState: state}
	f.Unlock()
}

// Account 是账号插件：告诉多机互联登录了没有、Hub 在哪。
type Account struct {
	accountv1connect.UnimplementedAccountServiceHandler
	mu         sync.Mutex
	endpoint   string
	signedOut  bool
	staleGrant string
}

// KeepGrant 在这一台电脑上保留旧授权，其他电脑仍读到 Hub 当前的状态。
func (a *Account) KeepGrant(from, to string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.staleGrant = from + "->" + to
}

func (a *Account) ResolveInternalHubToken(context.Context, *connect.Request[accountv1.ResolveInternalHubTokenRequest]) (*connect.Response[accountv1.ResolveInternalHubTokenResponse], error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := &accountv1.ResolveInternalHubTokenResponse{SignedIn: !a.signedOut, HubEndpoint: a.endpoint}
	if res.SignedIn {
		res.BearerToken, res.UserId = "test-jwt", "u-1"
	}
	return connect.NewResponse(res), nil
}

func (a *Account) SetSignedOut(out bool) {
	a.mu.Lock()
	a.signedOut = out
	a.mu.Unlock()
}

// Kernel 是一台电脑上的内核：账号插件替它转发 Hub 的接口。endpoint 是信令用的地址，extra 是别的插件。
func (f *Hub) Kernel(t *testing.T, endpoint string, extra func(*http.ServeMux)) (string, *Account) {
	account := &Account{endpoint: endpoint}
	mux := http.NewServeMux()
	mux.Handle(accountv1connect.NewAccountServiceHandler(account))
	mux.HandleFunc("POST /internal/account/hub-forward", func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Method, Path string
			Body         json.RawMessage
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		req, _ := http.NewRequestWithContext(r.Context(), env.Method, f.URL+env.Path, strings.NewReader(string(env.Body)))
		account.mu.Lock()
		if account.staleGrant != "" {
			req.Header.Set("X-Test-Stale-Grant", account.staleGrant)
		}
		account.mu.Unlock()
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

// Host 是 Hub 的 IP:端口。
func (f *Hub) Host() string {
	u, _ := url.Parse(f.URL)
	return u.Host
}
