package service

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

func testHandler(t *testing.T, nodeID string) (*Handler, *loomwire.Identity) {
	t.Helper()
	id := mustTestIdentity(t, nodeID)
	h, err := NewHandler(t.Context(), t.TempDir(), Options{
		DefaultStunServers: []string{startMockStunServer(t, nil, nil)}, DirectIdentity: id, DirectNodeID: nodeID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h, id
}

func offerFrom(t *testing.T, id *loomwire.Identity, nodeID, targetSPKI string) *loomnetv1.RelayP2PSignalingOverMeshRequest {
	t.Helper()
	now := time.Now().UnixMilli()
	capsule, _, err := p2p.MintSignedCapsule(id, "offer", "", "", targetSPKI, nodeID, nodeID, "", &loomnetp2pv1.NatProfile{}, 9, now, now+60_000)
	if err != nil {
		t.Fatal(err)
	}
	return &loomnetv1.RelayP2PSignalingOverMeshRequest{
		TargetNodeId: "b", SenderNodeId: nodeID, SenderSpki: id.SPKIFingerprint, Kind: "offer", Capsule: capsule, SenderUnixMs: now,
		Ed25519Signature: ed25519.Sign(id.PrivateKey, meshEnvelopeSigningBytes("b", nodeID, id.SPKIFingerprint, "offer", capsule, now)),
	}
}

func TestOnlyApprovedDevicesGetAnAnswer(t *testing.T) {
	b, idB := testHandler(t, "b")
	idA, stranger := mustTestIdentity(t, "a"), mustTestIdentity(t, "x")
	peer := p2p.TrustedPeer{ID: "a-on-hub", SPKI: idA.SPKIFingerprint, AllowedScopes: []string{"files"}, AllowInbound: p2p.BoolPtr(true), AllowOutbound: p2p.BoolPtr(false)}
	with := func(change func(*p2p.TrustedPeer)) p2p.TrustedPeer { p := peer; change(&p); return p }
	good := offerFrom(t, idA, "a", idB.SPKIFingerprint)
	forged := offerFrom(t, idA, "a", idB.SPKIFingerprint)
	forged.Ed25519Signature = offerFrom(t, stranger, "a", idB.SPKIFingerprint).Ed25519Signature
	impostor := offerFrom(t, stranger, "a", idB.SPKIFingerprint)
	impostor.SenderSpki = idA.SPKIFingerprint
	for _, c := range []struct {
		name  string
		peer  p2p.TrustedPeer
		offer *loomnetv1.RelayP2PSignalingOverMeshRequest
		want  reason.Code
	}{
		{"没有批准", with(func(p *p2p.TrustedPeer) { p.AllowInbound = p2p.BoolPtr(false) }), good, reason.AuthPending},
		{"不认识", with(func(p *p2p.TrustedPeer) { p.SPKI = stranger.SPKIFingerprint }), good, reason.AuthPending},
		{"隔离了", with(func(p *p2p.TrustedPeer) { p.Isolated = true }), good, reason.AuthDenied},
		{"签名是别人的", peer, forged, reason.KeyMismatch},
		{"冒用别人的指纹", peer, impostor, reason.KeyMismatch},
		{"给别的设备的邀请", peer, offerFrom(t, idA, "a", strings.Repeat("0", 64)), reason.DirectFailed},
		{"批准过", peer, good, ""},
	} {
		b.engine.SyncTrustedPeers([]p2p.TrustedPeer{c.peer}, "", "")
		answer, err := b.acceptOffer(t.Context(), c.offer)
		if reason.Of(err) != c.want || (answer != "") != (c.want == "") {
			t.Errorf("%s：得到 %q、%v", c.name, answer, err)
		}
	}
	// 自动打洞不能改动登记好的权限。
	time.Sleep(50 * time.Millisecond)
	got, ok := b.engine.TrustedPeerBySPKI(idA.SPKIFingerprint)
	if !ok || got.ID != "a-on-hub" || !slices.Equal(got.AllowedScopes, []string{"files"}) || got.OutboundAllowed() {
		t.Fatalf("登记的权限被改了：%+v", got)
	}
}

func TestRetrySkipsBackoffButDoesNotStartASecondPunch(t *testing.T) {
	h, _ := testHandler(t, "a")
	h.mu.Lock()
	h.punches["b"] = &punchState{next: time.Now().Add(punchRetryMax), failures: 7}
	h.mu.Unlock()
	if h.beginPunch("b", "", false) || !h.beginPunch("b", "", true) || h.beginPunch("b", "", true) {
		t.Fatal("退避期间仅允许一次主动重试")
	}
}

func TestWhenAnApprovedLinkIsPunched(t *testing.T) {
	const granted, pending = loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED, loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_PENDING
	const public, mesh = loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_PUBLIC, loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH
	for _, c := range []struct {
		name       string
		edge       *loomnetv1.LoomDirectionalEdge
		preference string
		want       bool
	}{
		{"没有批准", &loomnetv1.LoomDirectionalEdge{AuthState: pending}, loomwire.RoutePrefP2P, false},
		{"没连上", &loomnetv1.LoomDirectionalEdge{AuthState: granted}, "auto", true},
		{"经公网直达", &loomnetv1.LoomDirectionalEdge{AuthState: granted, Connected: true, Transport: public}, "auto", false},
		{"经公网直达，但指定了直接打洞", &loomnetv1.LoomDirectionalEdge{AuthState: granted, Connected: true, Transport: public}, loomwire.RoutePrefP2P, true},
		{"经别的电脑中转", &loomnetv1.LoomDirectionalEdge{AuthState: granted, Connected: true, Transport: public, ViaHopNodeIds: []string{"c"}}, "auto", true},
		{"经互联网络转发", &loomnetv1.LoomDirectionalEdge{AuthState: granted, Connected: true, Transport: mesh}, "auto", true},
	} {
		if got := wantsPunch(c.edge, c.preference); got != c.want {
			t.Errorf("%s：得到 %v", c.name, got)
		}
	}
}

func TestPunchProblem(t *testing.T) {
	const (
		blocked  = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UDP_BLOCKED
		cone     = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE
		hard     = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC
		stepping = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_EASY_SYMMETRIC_LINEAR
	)
	verified := reason.New(reason.DirectFailed, "").With("stage", "handshake")
	if got := punchProblem(blocked, cone, verified); got != verified {
		t.Fatalf("已收到对端探测包时不应继续报告 UDP 被阻断，得到 %v", got)
	}
	for _, c := range []struct {
		self, other loomnetp2pv1.NatBehaviorClass
		want        reason.Code
		side        string
	}{
		{blocked, cone, reason.UDPBlocked, "this"},
		{cone, blocked, reason.UDPBlocked, "other"},
		{hard, stepping, reason.SymmetricNAT, ""},
		{hard, cone, reason.DirectFailed, ""},
	} {
		why := reason.Parse(punchProblem(c.self, c.other, errors.New("超时")).Error())
		if why == nil || why.Code != c.want || why.Params.Get("side") != c.side {
			t.Errorf("%v 对 %v：%+v", c.self, c.other, why)
		}
	}
}

func TestBlockedNetworkIsNoticedAfterTwoProbes(t *testing.T) {
	// Keep the background loop's successful startup probe out of the two misses.
	engine := p2p.NewEngine(t.Context(), "", "", p2p.EngineCallbacks{})
	defer engine.Close()
	if err := engine.ConfigureIdentity(mustTestIdentity(t, "a"), "a", "a", "p2p", 0); err != nil {
		t.Fatal(err)
	}
	if engine.ProbeNAT(t.Context(), []string{startMockStunServer(t, nil, nil)}, false).GetMappedPort() == 0 {
		t.Fatal("应该探测得到地址")
	}
	for i, want := range []bool{false, true} {
		engine.ProbeNAT(t.Context(), []string{"127.0.0.1:9"}, false)
		if got := engine.CachedNAT().GetBehavior() == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UDP_BLOCKED; got != want {
			t.Fatalf("第 %d 次没有回应之后，认定不通应该是 %v", i+1, want)
		}
	}
}

func TestRebindDiscardsPreviousSocketMapping(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{
		DirectIdentity: mustTestIdentity(t, "a"), DirectNodeID: "a",
		DefaultStunServers: []string{startMockStunServer(t, nil, func(port int) int {
			return port%30000 + 20000
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	old := h.ensureFreshNAT(t.Context())
	if old.GetMappedPort() == 0 {
		t.Fatal("missing initial STUN result")
	}
	if err := h.engine.Rebind(0); err != nil {
		t.Fatal(err)
	}
	if got := h.ensureFreshNAT(t.Context()); got == old || got.GetMappedPort() != h.engine.ListenPort()%30000+20000 {
		t.Fatalf("advertised a stale mapping after listener replacement")
	}
}

func TestPortChangeReleasesBackoff(t *testing.T) {
	h, _ := testHandler(t, "a")
	prof := &loomnetp2pv1.NatProfile{MappedIpv4: "203.0.113.9", MappedPort: 48000}
	h.mu.Lock()
	h.punches["b"] = &punchState{network: mappingKey(prof), next: time.Now().Add(punchRetryMax), failures: 7}
	h.mu.Unlock()
	if h.beginPunch("b", mappingKey(prof), false) {
		t.Fatal("unchanged mapping bypassed backoff")
	}
	prof.MappedPort++
	if !h.beginPunch("b", mappingKey(prof), false) || h.beginPunch("b", mappingKey(prof), false) {
		t.Fatal("port change must allow exactly one new attempt")
	}
}
