package service

import (
	"context"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/hubtest"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

// TestHubTopologyBidirectionalSync (`C-04`) verifies end-to-end Hub <-> LoomNet topology sync:
// Hub `A -> B` pending edge raises prompt on `B`, approving on `B` marks Hub edge `granted` & enables `A -> B`, and deleting on Hub revokes `B`.
func TestHubTopologyBidirectionalSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hub := hubtest.Start(t)
	edges := hub.Edges
	kA, _ := hub.Kernel(t, hub.URL, nil)
	kB, _ := hub.Kernel(t, hub.URL, nil)

	hA, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kA, InternalToken: "tok-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()
	hB, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kB, InternalToken: "tok-b"})
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()

	syncFleet := func(h *Handler) {
		t.Helper()
		if _, err := h.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{})); err != nil {
			t.Fatal(err)
		}
	}
	syncFleet(hA)
	syncFleet(hB)

	stA, _ := hA.store.Get()
	stB, _ := hB.store.Get()
	if stA.HubMachineID == "" || stB.HubMachineID == "" {
		t.Fatalf("expected both A and B to auto-register HubMachineID, got A=%q B=%q", stA.HubMachineID, stB.HubMachineID)
	}

	hub.Lock()
	edges[stA.HubMachineID+"->"+stB.HubMachineID] = hubtest.Edge{
		ID:            "first",
		FromMachineID: stA.HubMachineID, ToMachineID: stB.HubMachineID,
		FromMachineName: "NodeA", ToMachineName: "NodeB", AuthState: "pending",
	}
	hub.Unlock()
	hub.Push(stB.HubMachineID, hubtest.Frame{Type: "directional-access-request", From: stA.HubMachineID, To: stB.HubMachineID})
	syncFleet(hB)
	syncFleet(hA)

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
		hub.Lock()
		st := edges[stA.HubMachineID+"->"+stB.HubMachineID].AuthState
		hub.Unlock()
		if st == "granted" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	syncFleet(hA)

	hub.Lock()
	gotState := edges[stA.HubMachineID+"->"+stB.HubMachineID].AuthState
	hub.Unlock()
	if gotState != "granted" {
		t.Fatalf("expected Hub edge authState=granted after B approved, got %q", gotState)
	}
	if !slices.ContainsFunc(hA.buildSnapshot().GetMachines(), func(m *loomnetv1.LoomMachineNode) bool {
		return !m.GetIsSelf() && m.GetSpkiFingerprint() == hB.identity.SPKIFingerprint && m.GetHubMachineId() == stB.HubMachineID
	}) {
		t.Fatal("paired peer missing its Hub registration in the local fleet")
	}

	// A heartbeat changes the candidate while the grant and its edge ID stay the same.
	previous := ""
	for _, current := range []string{"127.0.0.1:43101", "127.0.0.1:43102", ""} {
		if _, _, err := hB.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			s.Direct.Enabled = true
			s.Direct.PublicHostPort = current
			return s, nil
		}); err != nil {
			t.Fatal(err)
		}
		syncFleet(hB)
		syncFleet(hA)
		state, _ := hA.store.Get()
		eps := state.Peers[0].DialEndpoints()
		if (current != "" && !slices.Contains(eps, current)) || (previous != "" && slices.Contains(eps, previous)) {
			t.Fatalf("expected %q to replace %q after heartbeat, got %v", current, previous, eps)
		}
		previous = current
	}

	// Pinning an already paired device must suppress even a healthy direct route.
	key := stA.HubMachineID + "->" + stB.HubMachineID
	for _, pin := range []string{"relay-a", "relay-b", ""} {
		hub.Lock()
		edge := edges[key]
		edge.PinnedVia = pin
		edges[key] = edge
		hub.Unlock()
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
		hub.Lock()
		edge := edges[key]
		edge.ID = id
		edges[key] = edge
		hub.Unlock()
		if err := hB.reconcileHubTopologyOnce(ctx); err != nil {
			t.Fatal(err)
		}
		state, _ := hB.store.Get()
		allowed := len(state.Peers) == 1 && state.Peers[0].InboundAllowed()
		if allowed != (id == "replacement") {
			t.Fatalf("unexpected inbound permission for %s: %v", id, allowed)
		}
	}
	hub.Lock()
	delete(edges, stA.HubMachineID+"->"+stB.HubMachineID)
	hub.Unlock()
	syncFleet(hB)
	syncFleet(hA)

	stBAfter, _ := hB.store.Get()
	for _, p := range stBAfter.Peers {
		if p.InboundAllowed() {
			t.Fatalf("expected B to revoke inbound access when Hub deleted edge A->B, peer=%+v", p)
		}
	}
}

func TestHubEndpointRefreshAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	open := func() *Handler {
		h, err := NewHandler(t.Context(), dir, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := open()
	defer func() { h.Close() }()
	const manual = "127.0.0.1:41000"
	fp := fingerprint("a")
	if _, err := h.persistVerifiedPeer(mesh.PeerTrust{
		ID: "paired", SPKIFingerprint: fp, Endpoints: []string{manual}, AllowInbound: mesh.BoolPtr(true),
	}); err != nil {
		t.Fatal(err)
	}
	dst := hubPeerInfoDTO{ID: "hub-id", SPKIFingerprint: fp}
	edge := hubTopologyEdgeDTO{AuthState: "granted", PinnedVia: "relay"}
	check := func(next []string, changed bool, want ...string) {
		t.Helper()
		dst.OverlayEndpoints = next
		if h.reconcileOutboundEdgeFromHub(t.Context(), "self", dst, "paired", edge) != changed {
			t.Fatal("unexpected change notification")
		}
		s, _ := h.store.Get()
		p := s.Peers[0]
		if !slices.Equal(peerTrustToProto(p).Endpoints, want) || !p.InboundAllowed() || p.PublicPin != "relay" {
			t.Fatalf("unexpected peer: %+v", p)
		}
	}
	a := []string{"127.0.0.1:41001", "127.0.0.1:41002"}
	b := []string{"127.0.0.1:41003"}
	check(a, true, a[0], a[1], manual)
	check(b, true, b[0], manual)
	h.Close()
	h = open()
	check(b, false, b[0], manual)
	check(nil, false, b[0], manual)
	check([]string{}, true, manual)
	check(a, true, a[0], a[1], manual)
}

func TestHubInboundRefreshAndP2PSeparation(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	fp := fingerprint("b")
	src := hubPeerInfoDTO{ID: "source", SPKIFingerprint: fp, OverlayEndpoints: []string{"127.0.0.1:42001"}}
	if _, err := h.persistVerifiedPeer(mesh.PeerTrust{ID: src.ID, SPKIFingerprint: fp, Endpoints: []string{"127.0.0.1:42000"}, AllowOutbound: mesh.BoolPtr(false)}); err != nil {
		t.Fatal(err)
	}
	if !h.acceptHubGrant(src, src.ID) || h.acceptHubGrant(src, src.ID) {
		t.Fatal("expected a single refresh for an already approved inbound device")
	}
	state, _ := h.store.Get()
	if p := state.Peers[0]; p.OutboundAllowed() || !slices.Equal(peerTrustToProto(p).Endpoints, src.OverlayEndpoints) {
		t.Fatalf("legacy hub address or outbound permission survived: %+v", p)
	}
	h.tpMu.Lock()
	h.transportProviders["p2p"] = cachedTransportProvider{summary: &loomnetv1.LoomTransportProviderSummary{
		Enabled: true, PublicEndpoint: "203.0.113.12:42222", LocalCandidates: []string{"10.0.0.3:42222"},
	}}
	eps := h.transportProviders["p2p"].summary
	h.tpMu.Unlock()
	if got, _ := h.collectLocalOverlayEndpoints(state); slices.Contains(got, eps.PublicEndpoint) || slices.Contains(got, eps.LocalCandidates[0]) {
		t.Fatal("P2P-only socket advertised for direct dialing")
	}
}

func TestHubRevocationAcrossRestart(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	open := func() *Handler {
		h, err := NewHandler(ctx, dir, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := open()
	fp, lan := fingerprint("a"), fingerprint("b")
	for _, p := range []mesh.PeerTrust{
		{ID: "local-name", SPKIFingerprint: fp, AllowInbound: mesh.BoolPtr(true), AllowOutbound: mesh.BoolPtr(true), AllowTransit: mesh.BoolPtr(true)},
		{ID: "lan-only", SPKIFingerprint: lan, AllowInbound: mesh.BoolPtr(true)},
	} {
		if _, err := h.persistVerifiedPeer(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		s.InboundEdgeIDs = map[string]string{fp: "old"}
		s.OutboundEdgeIDs = map[string]string{fp: "reverse"}
		s.PendingPrompts = []persistedInboundPrompt{{RequestID: "hub-old", FromSPKI: fp}, {RequestID: "req-lan", FromSPKI: lan}}
		return s, nil
	}); err != nil {
		t.Fatal(err)
	}
	h.Close()
	h = open()
	defer h.Close()
	cur, _ := h.store.Get()
	if changed, err := h.dropExpiredHubAccess(cur, map[string]string{fp: "pending"}, map[string]string{fp: "new"}, cur.OutboundEdgeIDs); err != nil || !changed {
		t.Fatalf("replacement: changed=%v error=%v", changed, err)
	}
	cur, _ = h.store.Get()
	if len(cur.Peers) != 2 || cur.Peers[0].InboundAllowed() || !cur.Peers[0].OutboundAllowed() || cur.Peers[0].TransitAllowed() || len(cur.PendingPrompts) != 1 || cur.PendingPrompts[0].RequestID != "req-lan" {
		t.Fatal("new pending edge inherited access, or unrelated direction changed")
	}
	if _, err := h.dropExpiredHubAccess(cur, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	cur, _ = h.store.Get()
	if len(cur.Peers) != 1 || cur.Peers[0].ID != "lan-only" || !cur.Peers[0].InboundAllowed() {
		t.Fatal("device removal affected LAN peer or left a grant")
	}
}
