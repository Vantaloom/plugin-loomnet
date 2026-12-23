package service

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

// TestHubTopologyBidirectionalSync (`C-04`) verifies end-to-end Hub <-> LoomNet topology sync:
// Hub `A -> B` pending edge raises prompt on `B`, approving on `B` marks Hub edge `granted` & enables `A -> B`, and deleting on Hub revokes `B`.
func TestHubTopologyBidirectionalSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hub := startFakeHub(t)
	edges := hub.edges
	kA, _ := hub.kernel(t, hub.URL, nil)
	kB, _ := hub.kernel(t, hub.URL, nil)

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

	_, _ = hA.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))
	_, _ = hB.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))

	stA, _ := hA.store.Get()
	stB, _ := hB.store.Get()
	if stA.HubMachineID == "" || stB.HubMachineID == "" {
		t.Fatalf("expected both A and B to auto-register HubMachineID, got A=%q B=%q", stA.HubMachineID, stB.HubMachineID)
	}

	hub.mu.Lock()
	edges[stA.HubMachineID+"->"+stB.HubMachineID] = hubTopologyEdgeDTO{
		ID:            "first",
		FromMachineID: stA.HubMachineID, ToMachineID: stB.HubMachineID,
		FromMachineName: "NodeA", ToMachineName: "NodeB", AuthState: "pending",
	}
	hub.mu.Unlock()
	hub.push(stB.HubMachineID, hubSignalFrame{Type: "directional-access-request", From: stA.HubMachineID, To: stB.HubMachineID})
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
		hub.mu.Lock()
		st := edges[stA.HubMachineID+"->"+stB.HubMachineID].AuthState
		hub.mu.Unlock()
		if st == "granted" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	_, _ = hA.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))

	hub.mu.Lock()
	gotState := edges[stA.HubMachineID+"->"+stB.HubMachineID].AuthState
	hub.mu.Unlock()
	if gotState != "granted" {
		t.Fatalf("expected Hub edge authState=granted after B approved, got %q", gotState)
	}

	// Pinning an already paired device must suppress even a healthy direct route.
	key := stA.HubMachineID + "->" + stB.HubMachineID
	for _, pin := range []string{"relay-a", "relay-b", ""} {
		hub.mu.Lock()
		edge := edges[key]
		edge.PinnedVia = pin
		edges[key] = edge
		hub.mu.Unlock()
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
		hub.mu.Lock()
		edge := edges[key]
		edge.ID = id
		edges[key] = edge
		hub.mu.Unlock()
		if err := hB.reconcileHubTopologyOnce(ctx); err != nil {
			t.Fatal(err)
		}
		state, _ := hB.store.Get()
		allowed := len(state.Peers) == 1 && state.Peers[0].InboundAllowed()
		if allowed != (id == "replacement") {
			t.Fatalf("unexpected inbound permission for %s: %v", id, allowed)
		}
	}
	hub.mu.Lock()
	delete(edges, stA.HubMachineID+"->"+stB.HubMachineID)
	hub.mu.Unlock()
	_, _ = hB.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))
	_, _ = hA.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))

	stBAfter, _ := hB.store.Get()
	for _, p := range stBAfter.Peers {
		if p.InboundAllowed() {
			t.Fatalf("expected B to revoke inbound access when Hub deleted edge A->B, peer=%+v", p)
		}
	}
}
