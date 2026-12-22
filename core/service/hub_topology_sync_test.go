package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/websocket"

	accountv1 "vantaloom.dev/proto/gen/vantaloom/plugins/account/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/account/v1/accountv1connect"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

type mockAccountHubServer struct {
	accountv1connect.UnimplementedAccountServiceHandler
	hubURL string
}

func (m *mockAccountHubServer) ResolveInternalHubToken(_ context.Context, _ *connect.Request[accountv1.ResolveInternalHubTokenRequest]) (*connect.Response[accountv1.ResolveInternalHubTokenResponse], error) {
	return connect.NewResponse(&accountv1.ResolveInternalHubTokenResponse{
		SignedIn:    true,
		HubEndpoint: m.hubURL,
		BearerToken: "test-jwt",
		UserId:      "u-1",
	}), nil
}

// TestHubTopologyBidirectionalSync (`C-04`) verifies end-to-end Hub <-> LoomNet topology sync:
// Hub `A -> B` pending edge raises prompt on `B`, approving on `B` marks Hub edge `granted` & enables `A -> B`, and deleting on Hub revokes `B`.
func TestHubTopologyBidirectionalSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var hubMu sync.Mutex
	machines := map[string]hubPeerInfoDTO{}
	edges := map[string]hubTopologyEdgeDTO{}
	wsClients := map[string]*websocket.Conn{}

	pushSig := func(mid string, frame hubSignalFrame) {
		hubMu.Lock()
		ws := wsClients[mid]
		hubMu.Unlock()
		if ws != nil {
			b, _ := json.Marshal(frame)
			_ = websocket.Message.Send(ws, string(b))
		}
	}

	hubMux := http.NewServeMux()
	hubMux.Handle("/api/ws/signal", websocket.Handler(func(ws *websocket.Conn) {
		mid := ws.Request().URL.Query().Get("machineId")
		hubMu.Lock()
		wsClients[mid] = ws
		hubMu.Unlock()
		var discard string
		for websocket.Message.Receive(ws, &discard) == nil {
		}
	}))
	hubMux.HandleFunc("POST /api/machines/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"deviceToken": "dt-1"})
	})
	hubMux.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			HardwareID string `json:"hardwareId"`
			Name       string `json:"name"`
			Platform   string `json:"platform"`
			Arch       string `json:"arch"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mid := "m_" + body.HardwareID
		hubMu.Lock()
		m := machines[mid]
		m.ID, m.Name, m.Platform, m.Arch = mid, body.Name, body.Platform, body.Arch
		machines[mid] = m
		hubMu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"machine": map[string]string{"id": mid}})
	})
	hubMux.HandleFunc("POST /api/machines/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MachineID          string   `json:"machineId"`
			OverlayFingerprint string   `json:"overlayFingerprint"`
			OverlayEndpoints   []string `json:"overlayEndpoints"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		hubMu.Lock()
		m := machines[body.MachineID]
		m.ID = body.MachineID
		m.SPKIFingerprint = body.OverlayFingerprint
		m.OverlayFingerprint = body.OverlayFingerprint
		m.OverlayEndpoints = body.OverlayEndpoints
		machines[body.MachineID] = m
		hubMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	hubMux.HandleFunc("GET /api/machines/peers", func(w http.ResponseWriter, _ *http.Request) {
		hubMu.Lock()
		list := make([]map[string]any, 0, len(machines))
		for _, m := range machines {
			list = append(list, map[string]any{
				"id":                 m.ID,
				"overlayFingerprint": m.SPKIFingerprint,
				"overlayEndpoints":   m.OverlayEndpoints,
			})
		}
		hubMu.Unlock()
		_ = json.NewEncoder(w).Encode(list)
	})
	hubMux.HandleFunc("GET /api/machines/topology", func(w http.ResponseWriter, _ *http.Request) {
		hubMu.Lock()
		mList := make([]hubPeerInfoDTO, 0, len(machines))
		for _, m := range machines {
			mList = append(mList, m)
		}
		eList := make([]hubTopologyEdgeDTO, 0, len(edges))
		for _, e := range edges {
			eList = append(eList, e)
		}
		hubMu.Unlock()
		_ = json.NewEncoder(w).Encode(hubTopologyResponseDTO{Machines: mList, Edges: eList})
	})
	hubMux.HandleFunc("PUT /api/machines/topology/edges", func(w http.ResponseWriter, r *http.Request) {
		var body hubTopologyEdgeDTO
		_ = json.NewDecoder(r.Body).Decode(&body)
		key := body.FromMachineID + "->" + body.ToMachineID
		hubMu.Lock()
		cur := edges[key]
		cur.FromMachineID, cur.ToMachineID = body.FromMachineID, body.ToMachineID
		if body.AuthState != "" {
			cur.AuthState = body.AuthState
		}
		cur.Connected = body.Connected
		edges[key] = cur
		hubMu.Unlock()
		go pushSig(body.FromMachineID, hubSignalFrame{Type: "directional-edge-updated", From: body.FromMachineID, To: body.ToMachineID})
		_ = json.NewEncoder(w).Encode(map[string]any{"edge": cur})
	})
	hubSrv := httptest.NewServer(hubMux)
	defer hubSrv.Close()

	makeNodeKernel := func() *httptest.Server {
		mux := http.NewServeMux()
		accPath, accH := accountv1connect.NewAccountServiceHandler(&mockAccountHubServer{hubURL: hubSrv.URL})
		mux.Handle(accPath, accH)
		mux.HandleFunc("POST /internal/account/hub-forward", func(w http.ResponseWriter, r *http.Request) {
			var env struct {
				Method string          `json:"method"`
				Path   string          `json:"path"`
				Body   json.RawMessage `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&env)
			upReq, _ := http.NewRequestWithContext(r.Context(), env.Method, hubSrv.URL+env.Path, strings.NewReader(string(env.Body)))
			resp, err := http.DefaultClient.Do(upReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			w.WriteHeader(resp.StatusCode)
			var buf [4096]byte
			for {
				n, rErr := resp.Body.Read(buf[:])
				if n > 0 {
					_, _ = w.Write(buf[:n])
				}
				if rErr != nil {
					break
				}
			}
		})
		mux.HandleFunc("/internal/kernel/publish-topic", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		mux.HandleFunc("/internal/kernel/lease", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		mux.HandleFunc("POST /rpc-ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		srv := httptest.NewUnstartedServer(mux)
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &protos
		srv.Start()
		return srv
	}
	kA, kB := makeNodeKernel(), makeNodeKernel()
	defer kA.Close()
	defer kB.Close()

	hA, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kA.URL, InternalToken: "tok-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()
	hB, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kB.URL, InternalToken: "tok-b"})
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()

	_, _ = hA.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))
	_, _ = hB.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))

	stA, _ := hA.store.Get()
	stB, _ := hB.store.Get()
	if stA.HubMachineID == "" || stB.HubMachineID == "" {
		t.Fatalf("expected both A and B to auto-register HubMachineID, got A=%q B=%q", stA.HubMachineID, stB.HubMachineID)
	}

	hubMu.Lock()
	edges[stA.HubMachineID+"->"+stB.HubMachineID] = hubTopologyEdgeDTO{
		ID:            "first",
		FromMachineID: stA.HubMachineID, ToMachineID: stB.HubMachineID,
		FromMachineName: "NodeA", ToMachineName: "NodeB", AuthState: "pending",
	}
	hubMu.Unlock()
	pushSig(stB.HubMachineID, hubSignalFrame{Type: "directional-access-request", From: stA.HubMachineID, To: stB.HubMachineID})
	_, _ = hB.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))
	_, _ = hA.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))

	snapB, _ := hB.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	if len(snapB.Msg.GetSnapshot().GetPendingInboundPrompts()) != 1 {
		t.Fatalf("C-04: expected Hub drag A->B to raise 1 pending inbound prompt on B, got %d", len(snapB.Msg.GetSnapshot().GetPendingInboundPrompts()))
	}
	pr := snapB.Msg.GetSnapshot().GetPendingInboundPrompts()[0]

	_, err = hB.DecideInboundAccess(ctx, connect.NewRequest(&loomnetv1.DecideInboundAccessRequest{
		RequestId: pr.GetRequestId(), Allow: true, AllowTransit: true,
	}))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		hubMu.Lock()
		st := edges[stA.HubMachineID+"->"+stB.HubMachineID].AuthState
		hubMu.Unlock()
		if st == "granted" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	_, _ = hA.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))

	hubMu.Lock()
	gotState := edges[stA.HubMachineID+"->"+stB.HubMachineID].AuthState
	hubMu.Unlock()
	if gotState != "granted" {
		t.Fatalf("expected Hub edge authState=granted after B approved, got %q", gotState)
	}

	// Pinning an already paired device must suppress even a healthy direct route.
	key := stA.HubMachineID + "->" + stB.HubMachineID
	for _, pin := range []string{"relay-a", "relay-b", ""} {
		hubMu.Lock()
		edge := edges[key]
		edge.PinnedVia = pin
		edges[key] = edge
		hubMu.Unlock()
		if err := hA.reconcileHubTopologyOnce(ctx); err != nil {
			t.Fatal(err)
		}
		current, _ := hA.store.Get()
		if len(current.Peers) != 1 || current.Peers[0].PublicPin != pin {
			t.Fatalf("expected saved relay %q", pin)
		}
		if pin != "" {
			for _, edge := range hA.buildSnapshot().OutboundEdges {
				if edge.Connected {
					t.Fatal("unreachable fixed relay bypassed")
				}
			}
		}
	}

	paired, _ := hB.store.Get()
	if len(paired.Peers) != 1 {
		t.Fatalf("expected one peer: %+v", paired.Peers)
	}
	_, err = hB.RevokeDirectionalAccess(ctx, connect.NewRequest(&loomnetv1.RevokeDirectionalAccessRequest{
		PeerNodeId: paired.Peers[0].ID, Direction: "inbound",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "replacement"} {
		hubMu.Lock()
		edge := edges[key]
		edge.ID = id
		edges[key] = edge
		hubMu.Unlock()
		if err := hB.reconcileHubTopologyOnce(ctx); err != nil {
			t.Fatal(err)
		}
		state, _ := hB.store.Get()
		allowed := len(state.Peers) == 1 && state.Peers[0].InboundAllowed()
		if allowed != (id == "replacement") {
			t.Fatalf("unexpected inbound permission for %s: %v", id, allowed)
		}
	}
	hubMu.Lock()
	delete(edges, stA.HubMachineID+"->"+stB.HubMachineID)
	hubMu.Unlock()
	_, _ = hB.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))
	_, _ = hA.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))

	stBAfter, _ := hB.store.Get()
	for _, p := range stBAfter.Peers {
		if p.InboundAllowed() {
			t.Fatalf("expected B to revoke inbound access when Hub deleted edge A->B, peer=%+v", p)
		}
	}
}
