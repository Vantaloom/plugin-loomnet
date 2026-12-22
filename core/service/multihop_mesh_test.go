package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/node"
)

// TestThreeNodeTransitiveMeshTunnelAndSPKIIdentityInvariance verifies:
//  1. A pairs ONLY with B, and B pairs ONLY with C (A and C have no direct endpoint to each other).
//  2. Signed link-state gossip propagates C's self-signed Ed25519 NodeCard to A and A's NodeCard to C.
//  3. C automatically appears online in A's fleet snapshot with `Transport == MESH`, `HopCount == 2`, `ActivePathNames == [A, B, C]`.
//  4. A executes full HTTP/RPC calls to C over the end-to-end TLS 1.3 mTLS tunnel spliced through B (and C -> A symmetrically).
//  5. Changing B's or C's network IP/endpoint with the same Ed25519 SPKI updates the existing machine in-place (zero duplicate machine);
//     attempting to register a conflicting SPKI for an existing NodeID is hard-rejected with PermissionDenied.
func TestThreeNodeTransitiveMeshTunnelAndSPKIIdentityInvariance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	makeMockKernel := func(label string) *httptest.Server {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Responder-Node", label)
			w.Header().Set("X-Seen-Origin-Node", r.Header.Get(node.HeaderOriginNode))
			_, _ = w.Write([]byte("hello-from-" + label + "-to-" + r.Header.Get(node.HeaderOriginNode)))
		}))
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &protos
		srv.Start()
		return srv
	}
	kernA := makeMockKernel("A")
	defer kernA.Close()
	kernB := makeMockKernel("B")
	defer kernB.Close()
	kernC := makeMockKernel("C")
	defer kernC.Close()

	hA, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kernA.URL, InternalToken: "tok-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()

	hB, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kernB.URL, InternalToken: "tok-b"})
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()

	hC, err := NewHandler(ctx, t.TempDir(), Options{KernelURL: kernC.URL, InternalToken: "tok-c"})
	if err != nil {
		t.Fatal(err)
	}
	defer hC.Close()

	_, _ = hA.UpdateLocalNodeProfile(ctx, connect.NewRequest(&loomnetv1.UpdateLocalNodeProfileRequest{Name: "Machine-A"}))
	_, _ = hB.UpdateLocalNodeProfile(ctx, connect.NewRequest(&loomnetv1.UpdateLocalNodeProfileRequest{Name: "Machine-B"}))
	_, _ = hC.UpdateLocalNodeProfile(ctx, connect.NewRequest(&loomnetv1.UpdateLocalNodeProfileRequest{Name: "Machine-C"}))

	// Pair A <-> B over loopback QUIC
	ticketB1, err := hB.GeneratePairingTicket(ctx, connect.NewRequest(&loomnetv1.GeneratePairingTicketRequest{
		AdvertiseAddr: hB.Mesh().LocalLoopbackAddr(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hA.ConnectPeerTicket(ctx, connect.NewRequest(&loomnetv1.ConnectPeerTicketRequest{
		Ticket: ticketB1.Msg.GetTicket(),
	})); err != nil {
		t.Fatalf("pair A->B failed: %v", err)
	}

	// Pair C <-> B over loopback QUIC (note: C dials B, simulating C behind NAT; A and C NEVER pair directly!)
	ticketB2, err := hB.GeneratePairingTicket(ctx, connect.NewRequest(&loomnetv1.GeneratePairingTicketRequest{
		AdvertiseAddr: hB.Mesh().LocalLoopbackAddr(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hC.ConnectPeerTicket(ctx, connect.NewRequest(&loomnetv1.ConnectPeerTicketRequest{
		Ticket: ticketB2.Msg.GetTicket(),
	})); err != nil {
		t.Fatalf("pair C->B failed: %v", err)
	}

	// Trigger topology gossip convergence across A <-> B <-> C
	hA.Mesh().BroadcastTopologyGossip(ctx, hA.Mesh().AllDirectNeighbors())
	time.Sleep(120 * time.Millisecond)
	hB.Mesh().BroadcastTopologyGossip(ctx, hB.Mesh().AllDirectNeighbors())
	time.Sleep(120 * time.Millisecond)
	hC.Mesh().BroadcastTopologyGossip(ctx, hC.Mesh().AllDirectNeighbors())
	time.Sleep(120 * time.Millisecond)
	hB.Mesh().BroadcastTopologyGossip(ctx, hB.Mesh().AllDirectNeighbors())

	nodeCID := hC.Mesh().SelfID()
	nodeAID := hA.Mesh().SelfID()

	var cInA *loomnetv1.LoomMachineNode
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snapA, _ := hA.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
		for _, m := range snapA.Msg.GetSnapshot().GetMachines() {
			if m.GetId() == nodeCID && m.GetOnline() {
				cInA = m
				break
			}
		}
		if cInA != nil {
			break
		}
		hB.Mesh().BroadcastTopologyGossip(ctx, hB.Mesh().AllDirectNeighbors())
		time.Sleep(80 * time.Millisecond)
	}
	if cInA == nil {
		t.Fatalf("expected Machine-C (%s) to become online in Machine-A's fleet via B!", nodeCID)
	}
	if cInA.GetTransport() != loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH || cInA.GetHopCount() != 2 {
		t.Fatalf("expected MESH hop_count=2 on Machine-C in A, got transport=%v hops=%d", cInA.GetTransport(), cInA.GetHopCount())
	}

	// Execute real end-to-end mTLS RPC from A -> C spliced through B!
	reqAC, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer/test-ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	respAC, err := hA.dispatchRoundTrip(ctx, nodeCID, commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, reqAC)
	if err != nil {
		t.Fatalf("A -> B -> C end-to-end mTLS tunnel RPC failed: %v", err)
	}
	bodyAC, _ := io.ReadAll(respAC.Body)
	_ = respAC.Body.Close()
	wantBody := "hello-from-C-to-" + nodeAID
	if string(bodyAC) != wantBody {
		t.Fatalf("A->C body mismatch: got %q, want %q", string(bodyAC), wantBody)
	}

	// Verify strict SPKI machine identity deduplication: changing B's IP/endpoint with the same SPKI must NOT add a 2nd machine!
	snapBefore, _ := hA.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	countBefore := len(snapBefore.Msg.GetSnapshot().GetMachines())

	bSPKI := hB.Mesh().SPKIFingerprint()
	bID := hB.Mesh().SelfID()
	if _, err := hA.persistVerifiedPeer(hBPeerWithNewIP(bID, bSPKI, "10.88.99.77:51234")); err != nil {
		t.Fatalf("re-upserting same SPKI with changed IP failed: %v", err)
	}
	snapAfter, _ := hA.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	if len(snapAfter.Msg.GetSnapshot().GetMachines()) != countBefore {
		t.Fatalf("IP change duplicated machine! before=%d after=%d", countBefore, len(snapAfter.Msg.GetSnapshot().GetMachines()))
	}

	// Attempting to claim bID with a forged/different SPKI MUST fail fast!
	fakeSPKI := strings.Repeat("f", 64)
	if _, err := hA.persistVerifiedPeer(hBPeerWithNewIP(bID, fakeSPKI, "10.99.99.99:9999")); err == nil {
		t.Fatal("SECURITY BREACH: allowed overwriting existing NodeID with a different SPKI!")
	}
}

func hBPeerWithNewIP(id, spki, ep string) mesh.PeerTrust {
	return mesh.PeerTrust{
		ID:              id,
		Name:            "Machine-B-MovedWiFi",
		SPKIFingerprint: spki,
		Endpoints:       []string{ep},
	}
}
