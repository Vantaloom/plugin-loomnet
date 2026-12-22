package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/node"
)

func TestUnidirectionalAccessEnforcementPendingSolidDualAndRevoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	makeKernel := func(label string) *httptest.Server {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok-from-" + label + "-seen-" + r.Header.Get(node.HeaderOriginNode)))
		}))
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &protos
		srv.Start()
		return srv
	}
	kA := makeKernel("A")
	defer kA.Close()
	kB := makeKernel("B")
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

	_, _ = hA.UpdateLocalNodeProfile(ctx, connect.NewRequest(&loomnetv1.UpdateLocalNodeProfileRequest{Name: "Alpha"}))
	_, _ = hB.UpdateLocalNodeProfile(ctx, connect.NewRequest(&loomnetv1.UpdateLocalNodeProfileRequest{Name: "Bravo"}))

	snapA0, _ := hA.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	snapB0, _ := hB.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	idA := snapA0.Msg.GetSnapshot().GetHub().GetMachineId()
	idB := snapB0.Msg.GetSnapshot().GetHub().GetMachineId()

	// 1. A requests unidirectional access A -> B: starts PENDING ("不能" gray dashed arrow)
	reqRes, err := hA.RequestDirectionalAccess(ctx, connect.NewRequest(&loomnetv1.RequestDirectionalAccessRequest{
		TargetNodeId:   idB,
		TargetName:     "Bravo",
		TargetSpki:     hB.Mesh().SPKIFingerprint(),
		TargetEndpoint: hB.Mesh().LocalLoopbackAddr(),
	}))
	if err != nil || !reqRes.Msg.GetOk() {
		t.Fatalf("RequestDirectionalAccess A->B failed: err=%v msg=%+v", err, reqRes)
	}
	if reqRes.Msg.GetEdge().GetAuthState() != loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_PENDING {
		t.Fatalf("expected PENDING edge state before approval, got %v", reqRes.Msg.GetEdge().GetAuthState())
	}

	// While PENDING, A -> B RPC must be 403 Forbidden
	httpReqAB := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/vantaloom.plugins.projects.v1.ProjectsService/ListProjects", nil)
	respAB0, err := hA.dispatchRoundTrip(ctx, idB, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httpReqAB)
	if err != nil || respAB0.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 while A->B is PENDING, got err=%v status=%v", err, respAB0)
	}

	// Verify B received the real-time inbound prompt
	snapB1, _ := hB.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	if len(snapB1.Msg.GetSnapshot().GetPendingInboundPrompts()) != 1 {
		t.Fatalf("expected 1 pending prompt on B, got %d", len(snapB1.Msg.GetSnapshot().GetPendingInboundPrompts()))
	}
	prompt := snapB1.Msg.GetSnapshot().GetPendingInboundPrompts()[0]

	// 2. B approves A -> B unidirectional access
	decRes, err := hB.DecideInboundAccess(ctx, connect.NewRequest(&loomnetv1.DecideInboundAccessRequest{
		RequestId:    prompt.GetRequestId(),
		FromNodeId:   idA,
		Allow:        true,
		AllowTransit: true,
	}))
	if err != nil || !decRes.Msg.GetOk() {
		t.Fatalf("DecideInboundAccess failed: err=%v msg=%+v", err, decRes)
	}

	// Wait briefly for push decision knock B -> A (or poll)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s, _ := hA.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
		edges := s.Msg.GetSnapshot().GetOutboundEdges()
		if len(edges) == 1 && edges[0].GetAuthState() == loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED {
			break
		}
		hA.refreshAllPeersAsync()
		time.Sleep(40 * time.Millisecond)
	}

	// Now A -> B MUST succeed (200 OK)!
	respAB1, err := hA.dispatchRoundTrip(ctx, idB, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if err != nil || respAB1.StatusCode != http.StatusOK {
		t.Fatalf("expected A->B 200 OK after approval, got err=%v resp=%+v", err, respAB1)
	}

	// STRICT UNIDIRECTIONALITY: B -> A MUST STILL FAIL WITH 403 FORBIDDEN (both at B's outbound guard AND A's inbound QUIC gate)!
	respBA1, err := hB.dispatchRoundTrip(ctx, idA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if err != nil || respBA1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected B->A 403 Forbidden (unidirectional!), got err=%v resp=%+v", err, respBA1)
	}
	// Even if B bypassed its own local outbound check and dialed A's QUIC socket directly, A's inbound mTLS gate must reject B with 403!
	rawDirectBA, rawErr := hB.Mesh().RoundTripPeer(ctx, idA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if rawErr == nil && rawDirectBA.StatusCode != http.StatusForbidden {
		t.Fatalf("expected A's inbound QUIC mTLS gate to reject unapproved B->A with 403, got %d", rawDirectBA.StatusCode)
	}

	// 3. B also requests B -> A and A approves -> Full Bidirectional Dual-Arrow!
	_, err = hB.RequestDirectionalAccess(ctx, connect.NewRequest(&loomnetv1.RequestDirectionalAccessRequest{
		TargetNodeId:   idA,
		TargetName:     "Alpha",
		TargetSpki:     hA.Mesh().SPKIFingerprint(),
		TargetEndpoint: hA.Mesh().LocalLoopbackAddr(),
	}))
	if err != nil {
		t.Fatalf("RequestDirectionalAccess B->A: %v", err)
	}
	_, err = hA.DecideInboundAccess(ctx, connect.NewRequest(&loomnetv1.DecideInboundAccessRequest{
		FromNodeId:   idB,
		Allow:        true,
		AllowTransit: true,
	}))
	if err != nil {
		t.Fatalf("DecideInboundAccess on A: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s, _ := hB.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
		edges := s.Msg.GetSnapshot().GetOutboundEdges()
		if len(edges) == 1 && edges[0].GetAuthState() == loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED {
			break
		}
		hB.refreshAllPeersAsync()
		time.Sleep(40 * time.Millisecond)
	}

	respBA2, err := hB.dispatchRoundTrip(ctx, idA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if err != nil || respBA2.StatusCode != http.StatusOK {
		t.Fatalf("expected B->A 200 OK once both directions approved, got err=%v resp=%+v", err, respBA2)
	}

	// 4. B revokes ONLY inbound access (`A -> B`), keeping `B -> A` alive!
	_, err = hB.RevokeDirectionalAccess(ctx, connect.NewRequest(&loomnetv1.RevokeDirectionalAccessRequest{
		PeerNodeId: idA,
		Direction:  "inbound",
	}))
	if err != nil {
		t.Fatalf("RevokeDirectionalAccess inbound on B: %v", err)
	}
	if hB.acceptHubGrant(hubPeerInfoDTO{ID: idA, SPKIFingerprint: hA.Mesh().SPKIFingerprint()}, idA) {
		t.Fatal("stale Hub approval restored locally revoked access")
	}
	respABAfterRevoke, err := hA.dispatchRoundTrip(ctx, idB, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if err == nil && respABAfterRevoke.StatusCode != http.StatusForbidden {
		t.Fatalf("expected A->B 403 after B revoked inbound access, got %d", respABAfterRevoke.StatusCode)
	}
	respBAStillAlive, err := hB.dispatchRoundTrip(ctx, idA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if err != nil || respBAStillAlive.StatusCode != http.StatusOK {
		t.Fatalf("expected B->A still 200 OK after revoking only A->B, got err=%v resp=%+v", err, respBAStillAlive)
	}
}

// TestTransitiveMultiHopCannotBypassUnidirectionalApproval (`C-03`) proves that when `C <-> A` and `A -> B` are approved,
// `C` CANNOT execute RPCs on `B` (`C -> A -> B` or direct `C -> B`) unless `B` explicitly approved `C -> B`.
// Also verifies `H-06`: once `B` approves `C -> B`, revoking transit on `A` kills the active tunnel and persists across restart!
func TestTransitiveMultiHopCannotBypassUnidirectionalApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	makeKernel := func(label string) *httptest.Server {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok-" + label))
		}))
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &protos
		srv.Start()
		return srv
	}
	kA, kB, kC := makeKernel("A"), makeKernel("B"), makeKernel("C")
	defer kA.Close()
	defer kB.Close()
	defer kC.Close()

	dirA := t.TempDir()
	hA, err := NewHandler(ctx, dirA, Options{KernelURL: kA.URL, InternalToken: "tok-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()
	hB, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kB.URL, InternalToken: "tok-b"})
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()
	hC, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kC.URL, InternalToken: "tok-c"})
	if err != nil {
		t.Fatal(err)
	}
	defer hC.Close()

	sA, _ := hA.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	sB, _ := hB.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	sC, _ := hC.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	idA, idB, idC := sA.Msg.GetSnapshot().GetHub().GetMachineId(), sB.Msg.GetSnapshot().GetHub().GetMachineId(), sC.Msg.GetSnapshot().GetHub().GetMachineId()

	// Mutual C <-> A
	tktA, _ := hA.GeneratePairingTicket(ctx, connect.NewRequest(&loomnetv1.GeneratePairingTicketRequest{}))
	_, err = hC.ConnectPeerTicket(ctx, connect.NewRequest(&loomnetv1.ConnectPeerTicketRequest{Ticket: tktA.Msg.GetTicket()}))
	if err != nil {
		t.Fatalf("pair C<->A: %v", err)
	}

	// Unidirectional A -> B ONLY (B never approved C!)
	_, _ = hA.RequestDirectionalAccess(ctx, connect.NewRequest(&loomnetv1.RequestDirectionalAccessRequest{
		TargetNodeId:   idB,
		TargetName:     "Bravo",
		TargetSpki:     hB.Mesh().SPKIFingerprint(),
		TargetEndpoint: hB.Mesh().LocalLoopbackAddr(),
	}))
	_, err = hB.DecideInboundAccess(ctx, connect.NewRequest(&loomnetv1.DecideInboundAccessRequest{
		FromNodeId:   idA,
		Allow:        true,
		AllowTransit: true,
	}))
	if err != nil {
		t.Fatalf("approve A->B: %v", err)
	}

	// Propagate gossip so C learns about B through jump-host A
	for range 3 {
		hA.Mesh().BroadcastTopologyGossip(ctx, hA.Mesh().AllDirectNeighbors())
		hB.Mesh().BroadcastTopologyGossip(ctx, hB.Mesh().AllDirectNeighbors())
		hC.Mesh().BroadcastTopologyGossip(ctx, hC.Mesh().AllDirectNeighbors())
		time.Sleep(40 * time.Millisecond)
	}

	// C tries to tunnel C -> A -> B WITHOUT B having approved C -> B: MUST fail!
	_, tunErr := hC.Mesh().RoundTripViaTunnel(ctx, idB, hB.Mesh().SPKIFingerprint(), idA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if tunErr == nil {
		t.Fatalf("C-03 security regression: C -> A -> B tunnel succeeded without B ever approving C!")
	}

	// Now explicitly authorize C -> B on B and C
	_, _ = hB.persistVerifiedPeer(mesh.PeerTrust{
		ID: idC, Name: "Charlie", SPKIFingerprint: hC.Mesh().SPKIFingerprint(),
		AllowInbound: mesh.BoolPtr(true), AllowOutbound: mesh.BoolPtr(false), AllowTransit: mesh.BoolPtr(true),
		AllowedScopes: []string{"*"},
	})
	_, _ = hC.persistVerifiedPeer(mesh.PeerTrust{
		ID: idB, Name: "Bravo", SPKIFingerprint: hB.Mesh().SPKIFingerprint(),
		AllowInbound: mesh.BoolPtr(false), AllowOutbound: mesh.BoolPtr(true), AllowTransit: mesh.BoolPtr(true),
		OutboundAuthState: "granted",
	})

	// Now C -> A -> B succeeds (200 OK)
	tunResp, tunErr := hC.Mesh().RoundTripViaTunnel(ctx, idB, hB.Mesh().SPKIFingerprint(), idA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil))
	if tunErr != nil || tunResp.StatusCode != http.StatusOK {
		t.Fatalf("expected authorized C -> A -> B tunnel 200 OK, got err=%v resp=%+v", tunErr, tunResp)
	}
	_ = tunResp.Body.Close()

	// L101: 端内三向视图必须暴露完整 C -> A -> B 跳板路径、真实流量与最近握手。
	snapC, err := hC.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var edgeCB *loomnetv1.LoomDirectionalEdge
	for _, e := range snapC.Msg.GetSnapshot().GetOutboundEdges() {
		if e.GetToNodeId() == idB {
			edgeCB = e
		}
	}
	if edgeCB == nil || len(edgeCB.GetViaHopNodeIds()) == 0 || edgeCB.GetViaHopNodeIds()[0] != idA {
		t.Fatalf("expected C->B outbound edge via jump-host A, got %+v", edgeCB)
	}
	if edgeCB.GetLastHandshakeUnixMs() == 0 || edgeCB.GetTraffic().GetTxBytes() == 0 {
		t.Fatalf("expected multihop edge handshake+traffic telemetry, got %+v", edgeCB)
	}
	foundTransit := false
	for _, tr := range snapC.Msg.GetSnapshot().GetTransitHops() {
		if tr.GetSourceNodeId() == idC && tr.GetBridgeNodeId() == idA && tr.GetTargetNodeId() == idB {
			foundTransit = true
		}
	}
	if !foundTransit {
		t.Fatalf("expected C->A->B three-way transit record, got %+v", snapC.Msg.GetSnapshot().GetTransitHops())
	}

	// H-06: Revoking jump-host transit `C -> A -> B` on A must IMMEDIATELY sever the active Yamux splice and persist across restart!
	transitID := idC + "->" + idA + "->" + idB
	_, err = hA.RevokeDirectionalAccess(ctx, connect.NewRequest(&loomnetv1.RevokeDirectionalAccessRequest{
		Direction: "transit",
		TransitId: transitID,
	}))
	if err != nil {
		t.Fatalf("RevokeDirectionalAccess transit: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, afterBlockErr := hC.Mesh().RoundTripViaTunnel(ctx, idB, hB.Mesh().SPKIFingerprint(), idA, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/test", nil)); afterBlockErr == nil {
		t.Fatalf("H-06 regression: active spliced tunnel C -> A -> B survived jump-host transit revocation!")
	}

	// Restart A from dirA and verify BlockedTransitIDs persisted in config/loomnet.json
	hA.Close()
	hA2, err := NewHandler(ctx, dirA, Options{KernelURL: kA.URL, InternalToken: "tok-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer hA2.Close()
	if !slices.Contains(hA2.Mesh().BlockedTransitIDs(), transitID) {
		t.Fatalf("H-06 regression: BlockedTransitIDs not persisted across Handler restart: %v", hA2.Mesh().BlockedTransitIDs())
	}
	_, err = hC.RevokeDirectionalAccess(ctx, connect.NewRequest(&loomnetv1.RevokeDirectionalAccessRequest{
		Direction:  "transit",
		PeerNodeId: idB,
		TransitId:  transitID,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !hC.Mesh().OutboundTransitBlocked(idA, idB) || hC.Mesh().OutboundTransitBlocked(idB, idA) {
		t.Fatal("source must block only the selected route")
	}
	for _, tr := range hC.buildSnapshot().GetTransitHops() {
		if tr.GetTransitId() == transitID {
			t.Fatal("blocked transit still visible")
		}
	}
}
