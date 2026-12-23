package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/lan/lan"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	loomnetlanv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_lan/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

func mustMakeTestIdentity(t *testing.T, nodeID string) *loomwire.Identity {
	t.Helper()
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	id, err := loomwire.IdentityFromSeed(seed, nodeID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestLanSignedDiscoveryPinPairingBruteForceGuardAndDHCPRoamingReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	idA := mustMakeTestIdentity(t, "node-lan-a")
	idB := mustMakeTestIdentity(t, "node-lan-b")

	// Tampered beacon signature MUST be rejected
	nowMs := time.Now().UnixMilli()
	pkt, err := lan.EncodeLanBeacon(idB, "node-lan-b", "Office-Mac", "darwin/arm64", 49999, []string{"127.0.0.1:49999"}, nowMs)
	if err != nil {
		t.Fatal(err)
	}
	forged := append([]byte(nil), pkt...)
	forged[len(forged)-6] ^= 0xff
	if _, vErr := lan.DecodeAndVerifyLanBeacon(forged, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 47786}, nowMs); vErr == nil {
		t.Fatal("SECURITY BREACH: tampered LAN beacon passed signature verification!")
	}

	hA, err := NewHandler(ctx, t.TempDir(), Options{
		DiscoveryPort:  0,
		DirectIdentity: idA,
		DirectNodeID:   "node-lan-a",
		DirectSelfName: "Workstation-A",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()

	hB, err := NewHandler(ctx, t.TempDir(), Options{
		DiscoveryPort:  0,
		DirectIdentity: idB,
		DirectNodeID:   "node-lan-b",
		DirectSelfName: "Laptop-B",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()

	// Cross-point discovery sockets on loopback so beacons exchange deterministically
	hA.UpdateExtraDiscoveryTargets([]string{hB.DiscoveryTxAddr4()})
	hB.UpdateExtraDiscoveryTargets([]string{hA.DiscoveryTxAddr4()})
	_, _ = hB.ScanLanNow(ctx, connect.NewRequest(&loomnetlanv1.ScanLanNowRequest{}))

	var foundB *loomnetlanv1.LanDiscoveredPeer
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snapA, _ := hA.GetLanSnapshot(ctx, connect.NewRequest(&loomnetlanv1.GetLanSnapshotRequest{}))
		for _, p := range snapA.Msg.GetSnapshot().GetDiscoveredPeers() {
			if p.GetNodeId() == "node-lan-b" && p.GetSignatureVerified() {
				foundB = p
				break
			}
		}
		if foundB != nil {
			break
		}
		_, _ = hB.ScanLanNow(ctx, connect.NewRequest(&loomnetlanv1.ScanLanNowRequest{}))
		time.Sleep(50 * time.Millisecond)
	}
	if foundB == nil {
		t.Fatal("expected Node-A to discover signed LAN beacon from Node-B")
	}

	bEndpoint := fmt.Sprintf("127.0.0.1:%d", hB.quicNode.ListenPort())

	// Issue 6-digit PIN on B; verify 3 wrong guesses invalidate the PIN!
	tkBad, err := hB.GenerateLanPairingTicket(ctx, connect.NewRequest(&loomnetlanv1.GenerateLanPairingTicketRequest{AdvertiseAddr: bEndpoint}))
	if err != nil {
		t.Fatal(err)
	}
	wrongPin := "000000"
	if tkBad.Msg.GetPinCode() == wrongPin {
		wrongPin = "999999"
	}
	for range 3 {
		res, _ := hA.ConnectLanPeer(ctx, connect.NewRequest(&loomnetlanv1.ConnectLanPeerRequest{
			HostPort:        bEndpoint,
			SpkiFingerprint: idB.SPKIFingerprint,
			PinCode:         wrongPin,
		}))
		if res.Msg.GetOk() {
			t.Fatal("wrong PIN unexpectedly succeeded")
		}
	}
	// Even the real PIN from `tkBad` MUST now fail because 3 failed attempts locked it out!
	lockedOutRes, _ := hA.ConnectLanPeer(ctx, connect.NewRequest(&loomnetlanv1.ConnectLanPeerRequest{
		HostPort:        bEndpoint,
		SpkiFingerprint: idB.SPKIFingerprint,
		PinCode:         tkBad.Msg.GetPinCode(),
	}))
	if lockedOutRes.Msg.GetOk() {
		t.Fatal("PIN brute-force lockout failed: PIN succeeded on 4th attempt!")
	}

	// Issue fresh PIN on B and pair A -> B using 6-digit PIN!
	tkGood, err := hB.GenerateLanPairingTicket(ctx, connect.NewRequest(&loomnetlanv1.GenerateLanPairingTicketRequest{AdvertiseAddr: bEndpoint}))
	if err != nil {
		t.Fatal(err)
	}
	pairRes, err := hA.ConnectLanPeer(ctx, connect.NewRequest(&loomnetlanv1.ConnectLanPeerRequest{
		HostPort:        bEndpoint,
		SpkiFingerprint: idB.SPKIFingerprint,
		PinCode:         tkGood.Msg.GetPinCode(),
	}))
	if err != nil || !pairRes.Msg.GetOk() {
		t.Fatalf("valid 6-digit PIN pairing failed: err=%v msg=%s", err, pairRes.Msg.GetErrorMessage())
	}

	// Simulate DHCP / Wi-Fi roaming on B: drop old connection, rebind B to a brand-new UDP port, and broadcast a signed LAN beacon!
	oldPort := hB.quicNode.ListenPort()
	hA.quicNode.DisconnectPeer("node-lan-b")
	hB.quicNode.DisconnectPeer("node-lan-a")
	if err := hB.quicNode.Rebind(0); err != nil {
		t.Fatal(err)
	}
	newPort := hB.quicNode.ListenPort()
	if newPort == oldPort || newPort == 0 {
		t.Fatalf("expected new UDP port after DHCP rebind, old=%d new=%d", oldPort, newPort)
	}

	// Sync B as trusted in A (preserving only stale endpoint) and let signed LAN beacon auto-reconnect A -> B on `newPort`!
	_, _ = hA.SyncTrustedPeers(ctx, connect.NewRequest(&loomnetv1.SyncTrustedPeersRequest{
		TrustedPeers: []*loomnetv1.TrustedPeerRecord{{
			Id:              "node-lan-b",
			Name:            "Laptop-B",
			SpkiFingerprint: idB.SPKIFingerprint,
			Endpoints:       []string{fmt.Sprintf("127.0.0.1:%d", oldPort)},
		}},
	}))

	var reconnected bool
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		_, _ = hB.ScanLanNow(ctx, connect.NewRequest(&loomnetlanv1.ScanLanNowRequest{}))
		desc, _ := hA.DescribeTransport(ctx, connect.NewRequest(&loomnetv1.DescribeTransportRequest{}))
		for _, lnk := range desc.Msg.GetLinks() {
			if lnk.GetPeerId() == "node-lan-b" && lnk.GetConnected() && strings.HasSuffix(lnk.GetRemoteEndpoint(), fmt.Sprintf(":%d", newPort)) {
				reconnected = true
				break
			}
		}
		if reconnected {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !reconnected {
		t.Fatalf("expected Node-A to auto-reconnect to trusted SPKI Node-B on new port %d with zero duplicate machine!", newPort)
	}
}
