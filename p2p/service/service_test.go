package service

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/node"
)

func TestSameSocketControlWithSilentPeer(t *testing.T) {
	for _, result := range []string{"stable", "changed"} {
		t.Run(result, func(t *testing.T) {
			t.Parallel()
			id, peer := mustTestIdentity(t, "a"), mustTestIdentity(t, "b")
			engine := p2p.NewEngine(t.Context(), "", "", p2p.EngineCallbacks{})
			defer engine.Close()
			if err := engine.ConfigureIdentity(id, "a", "a", "p2p", 0); err != nil {
				t.Fatal(err)
			}
			engine.UpsertTrustedPeer(p2p.TrustedPeer{ID: "b", SPKI: peer.SPKIFingerprint})
			server := startMockStunServer(t, nil, nil)
			prof := engine.ProbeNAT(t.Context(), []string{server}, false).CloneVT()
			if result == "changed" {
				prof.MappedPort = 1
				prof.Witnesses[0].MappedAddr = "127.0.0.1:1"
			}
			attempt := p2p.NewAttempt(false, false)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			// The mock STUN listener answers STUN but ignores custom probes.
			res, err := engine.ExecuteHolePunch(ctx, p2p.PunchOptions{
				AdvertisedProfile: prof, Attempt: attempt, SessionID: "control", HMACSecret: []byte("test"),
				RemoteCapsule: p2p.SignedCapsule{Candidates: []string{server}, Card: loomwire.SignedNodeCard{SPKI: peer.SPKIFingerprint}},
			})
			attempt.Finish(res, err)
			report := attempt.Snapshot()
			if err == nil || report.ProbeWindow.GetMappingCheck() != result || report.ProbeWindow.GetStunPackets() == 0 ||
				report.ProbeWindow.GetPunchPackets() != 0 || report.DialAttempts != 0 {
				t.Fatalf("unexpected control evidence: %v", report)
			}
		})
	}
}

func TestOutboundFirstRetryKeepsPrimaryMapping(t *testing.T) {
	engine := p2p.NewEngine(t.Context(), "", "", p2p.EngineCallbacks{})
	defer engine.Close()
	var mu sync.Mutex
	var sent []string
	engine.PassUDP(func(dst *net.UDPAddr) bool {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, dst.String())
		return dst.IP.IsLoopback()
	})
	id := mustTestIdentity(t, "a")
	if err := engine.ConfigureIdentity(id, "a", "a", "p2p", 0); err != nil {
		t.Fatal(err)
	}
	remote, peer := testHandler(t, "b")
	server := startMockStunServer(t, nil, nil)
	profile := engine.ProbeNAT(t.Context(), []string{server}, false)
	primary := engine.ListenPort()
	const cone = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE
	const mapped = "203.0.113.1:47000"
	opts := p2p.PunchOptions{
		Attempt: p2p.NewAttempt(false, false), SessionID: "first", HMACSecret: []byte("probe"),
		AdvertisedProfile: profile,
		RemoteCapsule: p2p.SignedCapsule{
			Kind: "answer", NatBehavior: cone, Card: loomwire.SignedNodeCard{SPKI: peer.SPKIFingerprint},
			MappedIPv4: "203.0.113.1", MappedPort: 47000, Candidates: []string{mapped},
			ExpiresUnixMs: time.Now().Add(time.Minute).UnixMilli(),
		},
	}
	engine.UpsertTrustedPeer(p2p.TrustedPeer{ID: "b", SPKI: peer.SPKIFingerprint})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	res, err := engine.ExecuteHolePunch(ctx, opts)
	opts.Attempt.Finish(res, err)
	target := opts.SilentRetry()
	if err == nil || !target.Valid() {
		t.Fatal("silent cone should allow an outbound-first retry")
	}
	engine.SyncTrustedPeers(nil, "", "")
	if _, _, err := engine.OpenRetry(t.Context(), "b", target, []string{server}); err == nil {
		t.Fatal("accepted revoked peer")
	}
	engine.UpsertTrustedPeer(p2p.TrustedPeer{ID: "b", SPKI: peer.SPKIFingerprint})
	mu.Lock()
	sent = nil
	mu.Unlock()
	retry, next, err := engine.OpenRetry(t.Context(), "b", target, []string{server})
	if err != nil {
		t.Fatal(err)
	}
	defer retry.Release()
	mu.Lock()
	initial := append([]string(nil), sent...)
	mu.Unlock()
	if len(initial) < 2 || initial[0] != mapped || initial[1] != server {
		t.Fatalf("expected signed mapping before STUN, got %v", initial)
	}
	if next.GetMappedPort() != retry.Port() || retry.Port() == primary ||
		engine.ListenPort() != primary || engine.CachedNAT() != profile {
		t.Fatal("retry must measure its own mapping and preserve the primary")
	}
	opts.Retry = retry
	if opts.SilentRetry() != nil {
		t.Fatal("a retry cannot schedule another fresh socket")
	}

	remote.engine.UpsertTrustedPeer(p2p.TrustedPeer{ID: "a", SPKI: id.SPKIFingerprint})
	demux, _, _ := remote.engine.PrimaryDemux()
	opts.SessionID, opts.HMACSecret = "second", []byte("new probe")
	opts.AdvertisedProfile = next
	opts.Attempt = p2p.NewAttempt(false, false)
	addr := net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(remote.engine.ListenPort())}
	opts.RemoteCapsule.Candidates = []string{addr.String()}
	opts.RemoteCapsule.MappedIPv4 = addr.IP.String()
	opts.RemoteCapsule.MappedPort = uint32(addr.Port)
	unregister := demux.RegisterPunchSession(opts.SessionID, opts.HMACSecret, func(*net.UDPAddr, bool) {})
	defer unregister()
	second, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	if _, err := engine.ExecuteHolePunch(second, opts); err != nil {
		t.Fatal(err)
	}
	retry.Release()
	conn, _ := engine.ActiveConn("b")
	if conn == nil || conn.LocalAddr().(*net.UDPAddr).Port != int(next.MappedPort) {
		t.Fatal("winning connection did not keep the new socket")
	}
	engine.DisconnectPeer("b")
	if engine.ListenPort() != primary || engine.CachedNAT() != profile {
		t.Fatal("disconnecting retry disrupted primary listener")
	}
}

func TestSavingP2PSettingsPreservesListener(t *testing.T) {
	h, _ := testHandler(t, "a")
	demux, tr, port := h.engine.PrimaryDemux()
	cfg := h.buildP2PSnapshot().GetConfig()
	cfg.EnableBirthdayParadox = !cfg.EnableBirthdayParadox
	update := connect.NewRequest(&loomnetp2pv1.UpdateP2PConfigRequest{Config: cfg})
	if _, err := h.UpdateP2PConfig(t.Context(), update); err != nil {
		t.Fatal(err)
	}
	if d, transport, p := h.engine.PrimaryDemux(); d != demux || transport != tr || p != port {
		t.Fatal("saving a probe preference replaced the shared QUIC listener")
	}
	cfg.Enabled = false
	if _, err := h.UpdateP2PConfig(t.Context(), update); err != nil || h.engine.ListenPort() != 0 {
		t.Fatalf("park: %v", err)
	}
	cfg.Enabled = true
	if _, err := h.UpdateP2PConfig(t.Context(), update); err != nil || h.engine.ListenPort() == 0 {
		t.Fatalf("resume: %v", err)
	}
}

func mustTestIdentity(t *testing.T, nodeID string) *loomwire.Identity {
	t.Helper()
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	id, err := loomwire.IdentityFromSeed(seed, nodeID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// buildXorMappedStunResponse builds a genuine RFC 5389 Binding Success Response with `XOR-MAPPED-ADDRESS` for `seenAddr`.
func buildXorMappedStunResponse(req []byte, seenAddr *net.UDPAddr) []byte {
	v4 := seenAddr.IP.To4()
	var resp [32]byte
	binary.BigEndian.PutUint16(resp[0:2], 0x0101) // Binding Success Response
	binary.BigEndian.PutUint16(resp[2:4], 12)     // Attribute length = 12 bytes
	binary.BigEndian.PutUint32(resp[4:8], p2p.StunMagicCookie)
	copy(resp[8:20], req[8:20]) // 96-bit transaction ID

	// Attribute 0x0020 XOR-MAPPED-ADDRESS (len 8)
	binary.BigEndian.PutUint16(resp[20:22], 0x0020)
	binary.BigEndian.PutUint16(resp[22:24], 8)
	resp[24] = 0x00
	resp[25] = 0x01 // IPv4
	xPort := uint16(seenAddr.Port) ^ uint16(p2p.StunMagicCookie>>16)
	binary.BigEndian.PutUint16(resp[26:28], xPort)
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], p2p.StunMagicCookie)
	for i := range 4 {
		resp[28+i] = v4[i] ^ cookie[i]
	}
	return resp[:]
}

func startMockStunServer(t *testing.T, overrideIP net.IP, portStepper func(realPort int) int) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, cli, rErr := conn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if !p2p.IsStunPacket(buf[:n]) {
				continue
			}
			seenIP := cli.IP
			if overrideIP != nil {
				seenIP = overrideIP
			}
			seenPort := cli.Port
			if portStepper != nil {
				seenPort = portStepper(cli.Port)
			}
			pkt := buildXorMappedStunResponse(buf[:n], &net.UDPAddr{IP: seenIP, Port: seenPort})
			_, _ = conn.WriteToUDP(pkt, cli)
		}
	}()
	return conn.LocalAddr().String()
}

// statefulPortRestrictedNAT simulates a real Port-Restricted Cone OR Linear-Delta Symmetric NAT firewall:
//   - Any packet from `insideAddr` to an external `dst` allocates/reuses a WAN `*net.UDPConn` and opens the `(wanSock, dst)` firewall pinhole!
//   - Any unsolicited packet arriving on a WAN socket from an unknown `src` (no prior outbound packet to `src`!) is DROPPED!
type statefulNATBox struct {
	mu           sync.Mutex
	insideAddr   *net.UDPAddr
	lanGateway   *net.UDPConn // Actually not needed when inside node sends directly? Wait: in real life inside node sends to WAN directly through default route; here we wrap/proxy or test symmetric port prediction via STUN!
	wanSockets   map[string]*net.UDPConn
	allowedPeers map[string]bool // "wanLocalPort|remoteAddr" -> firewall open!
}

func TestStunMultiWitnessNatAndCgnatClassification(t *testing.T) {
	now := time.Now().UnixMilli()

	// 1. Open Internet
	openProf := p2p.ClassifyWitnessSamples([]p2p.WitnessObservation{{IP: "198.51.100.10", Port: 48000}, {IP: "198.51.100.10", Port: 48000}}, 48000, []string{"198.51.100.10"}, true, nil, nil, now)
	if openProf.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_OPEN_INTERNET {
		t.Fatalf("expected OPEN_INTERNET, got %v", openProf.GetBehavior())
	}

	// 2. Endpoint-Independent Cone
	coneProf := p2p.ClassifyWitnessSamples([]p2p.WitnessObservation{{IP: "203.0.113.5", Port: 61000}, {IP: "203.0.113.5", Port: 61000}}, 48000, []string{"192.168.1.20"}, false, nil, nil, now)
	if coneProf.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE {
		t.Fatalf("expected EIM_CONE, got %v", coneProf.GetBehavior())
	}

	// 3. Easy Symmetric Linear Delta (Δ = +2)
	linProf := p2p.ClassifyWitnessSamples([]p2p.WitnessObservation{{IP: "203.0.113.5", Port: 41002}, {IP: "203.0.113.5", Port: 41004}, {IP: "203.0.113.5", Port: 41006}}, 48000, []string{"192.168.1.20"}, false, nil, nil, now)
	if linProf.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_EASY_SYMMETRIC_LINEAR || linProf.GetPortDeltaStep() != 2 {
		t.Fatalf("expected EASY_SYMMETRIC_LINEAR step=2, got %v step=%d", linProf.GetBehavior(), linProf.GetPortDeltaStep())
	}

	// 4. CGNAT PBA/64 block detection
	pbaProf := p2p.ClassifyWitnessSamples([]p2p.WitnessObservation{{IP: "100.64.12.9", Port: 12804}, {IP: "100.64.12.9", Port: 12849}}, 48000, []string{"100.64.12.9"}, false, nil, nil, now)
	if pbaProf.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_CGNAT_PBA || !pbaProf.GetCgnatDetected() || pbaProf.GetPbaBlockSize() != 64 {
		t.Fatalf("expected CGNAT_PBA/64, got %+v", pbaProf)
	}

	// 5. Hard Symmetric
	hardProf := p2p.ClassifyWitnessSamples([]p2p.WitnessObservation{{IP: "203.0.113.5", Port: 14000}, {IP: "203.0.113.5", Port: 53911}}, 48000, []string{"192.168.1.20"}, false, nil, nil, now)
	if hardProf.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC {
		t.Fatalf("expected HARD_SYMMETRIC, got %v", hardProf.GetBehavior())
	}
}

func TestEndToEndStunDemuxSignedCapsuleHolePunchAndQuicRPC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Start 2 local RFC 5389 STUN witness servers on 127.0.0.1
	stun1 := startMockStunServer(t, net.IPv4(127, 0, 0, 1), nil)
	stun2 := startMockStunServer(t, net.IPv4(127, 0, 0, 1), nil)

	makeMockKernel := func(label string) *httptest.Server {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("p2p-ok-from-" + label + "-caller-" + r.Header.Get(node.HeaderOriginNode)))
		}))
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &protos
		srv.Start()
		return srv
	}
	kernA := makeMockKernel("NodeA")
	defer kernA.Close()
	kernB := makeMockKernel("NodeB")
	defer kernB.Close()

	idA := mustTestIdentity(t, "node-p2p-a")
	idB := mustTestIdentity(t, "node-p2p-b")

	hA, err := NewHandler(ctx, t.TempDir(), Options{
		KernelURL:          kernA.URL,
		InternalToken:      "tok-a",
		DefaultStunServers: []string{stun1, stun2},
		DirectIdentity:     idA,
		DirectNodeID:       "node-p2p-a",
		DirectSelfName:     "Cloud-Linux-A",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()

	var answerDelivered atomic.Bool
	hB, err := NewHandler(ctx, t.TempDir(), Options{
		PassUDP: func(dst *net.UDPAddr) bool {
			return answerDelivered.Load() || dst.String() == stun1 || dst.String() == stun2
		},
		KernelURL:          kernB.URL,
		InternalToken:      "tok-b",
		DefaultStunServers: []string{stun1, stun2},
		DirectIdentity:     idB,
		DirectNodeID:       "node-p2p-b",
		DirectSelfName:     "Home-Windows-B",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()

	// Verify single-socket STUN probing over the live QUIC UDP socket!
	profA, err := hA.ProbeNatProfile(ctx, connect.NewRequest(&loomnetp2pv1.ProbeNatProfileRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if profA.Msg.GetNatProfile().GetMappedIpv4() != "127.0.0.1" || profA.Msg.GetNatProfile().GetMappedPort() != hA.Engine().ListenPort() {
		t.Fatalf("expected single-socket STUN mapped port %d, got %+v", hA.Engine().ListenPort(), profA.Msg.GetNatProfile())
	}

	// Step 1: Node A generates signed Offer capsule
	offerRes, err := hA.CreateP2POfferCapsule(ctx, connect.NewRequest(&loomnetp2pv1.CreateP2POfferCapsuleRequest{}))
	if err != nil {
		t.Fatal(err)
	}

	// Tampered Offer capsule MUST be rejected by Node B!
	badCapsule := offerRes.Msg.GetOfferCapsule()
	badCapsule = badCapsule[:len(badCapsule)-4] + "AAAA"
	if _, badErr := hB.AcceptP2POfferCapsule(ctx, connect.NewRequest(&loomnetp2pv1.AcceptP2POfferCapsuleRequest{OfferCapsule: badCapsule})); badErr == nil {
		t.Fatal("SECURITY BREACH: tampered P2P offer capsule accepted!")
	}

	// Step 2: Node B accepts valid Offer capsule -> returns signed Answer capsule & starts B's hole puncher
	ansRes, err := hB.AcceptP2POfferCapsule(ctx, connect.NewRequest(&loomnetp2pv1.AcceptP2POfferCapsuleRequest{
		OfferCapsule: offerRes.Msg.GetOfferCapsule(),
	}))
	if err != nil {
		t.Fatalf("AcceptP2POfferCapsule failed: %v", err)
	}

	// Simulate the periodic coordinator refresh before the answer is pasted.
	for {
		if _, ok := hB.engine.TrustedPeerBySPKI(idA.SPKIFingerprint); ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("accepted peer never registered")
		case <-time.After(10 * time.Millisecond):
		}
	}
	hB.engine.SyncTrustedPeers(nil, "", "")
	if _, ok := hB.engine.TrustedPeerBySPKI(idA.SPKIFingerprint); !ok {
		t.Fatal("coordinator refresh interrupted a pending pairing")
	}
	answerDelivered.Store(true)

	// Step 3: Node A completes handshake with Node B's Answer capsule -> UDP punch + SPKI-pinned QUIC TLS 1.3 mTLS!
	doneRes, err := hA.CompleteP2PHandshake(ctx, connect.NewRequest(&loomnetp2pv1.CompleteP2PHandshakeRequest{
		SessionId:     offerRes.Msg.GetSessionId(),
		AnswerCapsule: ansRes.Msg.GetAnswerCapsule(),
	}))
	if err != nil || !doneRes.Msg.GetConnected() {
		t.Fatalf("CompleteP2PHandshake failed: err=%v msg=%s", err, doneRes.Msg.GetErrorMessage())
	}

	// Verify real bidirectional HTTP/RPC execution over the punched QUIC P2P session (A -> B and B -> A)!
	reqAB, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer/ping", nil)
	respAB, err := hA.Engine().RoundTripPeer(ctx, "node-p2p-b", commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, reqAB)
	if err != nil {
		t.Fatalf("A -> B P2P RoundTripPeer failed: %v", err)
	}
	bodyAB, _ := io.ReadAll(respAB.Body)
	_ = respAB.Body.Close()
	if !strings.Contains(string(bodyAB), "p2p-ok-from-NodeB-caller-node-p2p-a") {
		t.Fatalf("unexpected A->B response body: %q", string(bodyAB))
	}

	// Wait briefly for B's inbound session adoption if A's dial won first, then verify B -> A reverse RPC over the same punched tunnel!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, _ := hB.Engine().ActiveConn("node-p2p-a"); c != nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	reqBA, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer/ping", nil)
	respBA, err := hB.Engine().RoundTripPeer(ctx, "node-p2p-a", commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, reqBA)
	if err != nil {
		t.Fatalf("B -> A reverse P2P RoundTripPeer failed: %v", err)
	}
	bodyBA, _ := io.ReadAll(respBA.Body)
	_ = respBA.Body.Close()
	if !strings.Contains(string(bodyBA), "p2p-ok-from-NodeA-caller-node-p2p-b") {
		t.Fatalf("unexpected B->A response body: %q", string(bodyBA))
	}

	// Both reports must identify the same offer even after a delayed answer.
	outbound := hA.peerDiagnostics("node-p2p-b")
	inbound := hB.peerDiagnostics("node-p2p-a")
	for inbound.Connecting && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
		inbound = hB.peerDiagnostics("node-p2p-a")
	}
	if len(outbound.Attempts) != 1 || len(inbound.Attempts) != 1 {
		t.Fatal("missing pairing diagnostics")
	}
	a, b := outbound.Attempts[0], inbound.Attempts[0]
	if a.Inbound || !b.Inbound || !a.Manual || !b.Manual || a.OfferUnixMs == 0 || a.OfferUnixMs != b.OfferUnixMs ||
		a.Stage != "connected" || b.Stage != "connected" || !a.ProbeWindow.GetHasMapping() || !b.ProbeWindow.GetHasMapping() {
		t.Fatalf("incorrect pairing diagnostics: %v / %v", a, b)
	}
}

func TestDemuxPacketConnNeverPromotesOOBBypass(t *testing.T) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	demux := p2p.WrapDemuxPacketConn(udpConn)

	type oobReader interface {
		ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	}
	if _, ok := any(demux).(oobReader); ok {
		t.Fatal("DemuxPacketConn MUST NOT expose ReadMsgUDP (causes quic-go on Linux/macOS to bypass DemuxPacketConn.ReadFrom and swallow STUN/punch packets)")
	}
}

func TestDelayedAnswerPasteAdoptsQuarantinedPrePunchedConn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	stun1 := startMockStunServer(t, net.IPv4(127, 0, 0, 1), nil)
	makeMockKernel := func(label string) *httptest.Server {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("delayed-ok-" + label))
		}))
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &protos
		srv.Start()
		return srv
	}
	kernA := makeMockKernel("OffererA")
	defer kernA.Close()
	kernB := makeMockKernel("ResponderB")
	defer kernB.Close()

	hA, err := NewHandler(ctx, t.TempDir(), Options{
		KernelURL: kernA.URL, InternalToken: "tok-a", DefaultStunServers: []string{stun1},
		DirectIdentity: mustTestIdentity(t, "node-delay-a"), DirectNodeID: "node-delay-a", DirectSelfName: "Win-Cone-A",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()

	hB, err := NewHandler(ctx, t.TempDir(), Options{
		KernelURL: kernB.URL, InternalToken: "tok-b", DefaultStunServers: []string{stun1},
		DirectIdentity: mustTestIdentity(t, "node-delay-b"), DirectNodeID: "node-delay-b", DirectSelfName: "Mac-Cloud-B",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()

	offerRes, err := hA.CreateP2POfferCapsule(ctx, connect.NewRequest(&loomnetp2pv1.CreateP2POfferCapsuleRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	acceptRes, err := hB.AcceptP2POfferCapsule(ctx, connect.NewRequest(&loomnetp2pv1.AcceptP2POfferCapsuleRequest{
		OfferCapsule: offerRes.Msg.GetOfferCapsule(),
	}))
	if err != nil {
		t.Fatal(err)
	}

	// Simulate real human delay (1.2s): Responder B already punched & connected TLS 1.3 into Offerer A BEFORE A pastes Answer!
	time.Sleep(1200 * time.Millisecond)

	// Zero-Trust check: BEFORE A pastes B's Answer, A MUST NOT have promoted B into an active RPC session!
	if connBefore, _ := hA.Engine().ActiveConn("node-delay-b"); connBefore != nil {
		t.Fatal("Zero-Trust violation: Offerer A promoted inbound peer BEFORE verifying signed Answer capsule")
	}

	t0 := time.Now()
	compRes, err := hA.CompleteP2PHandshake(ctx, connect.NewRequest(&loomnetp2pv1.CompleteP2PHandshakeRequest{
		SessionId:     offerRes.Msg.GetSessionId(),
		AnswerCapsule: acceptRes.Msg.GetAnswerCapsule(),
	}))
	if err != nil || !compRes.Msg.GetConnected() {
		t.Fatalf("CompleteP2PHandshake after human paste delay failed: err=%v msg=%+v", err, compRes)
	}
	if time.Since(t0) > 400*time.Millisecond || compRes.Msg.GetStrategyUsed() != "pre-punched-inbound" {
		t.Fatalf("expected instant adoption of pre-punched-inbound conn, got strategy=%q elapsed=%v", compRes.Msg.GetStrategyUsed(), time.Since(t0))
	}

	reqAB, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer/ping", nil)
	respAB, err := hA.Engine().RoundTripPeer(ctx, "node-delay-b", commonv1.QosTier_QOS_TIER_P0_INTERACTIVE, reqAB)
	if err != nil {
		t.Fatalf("A -> B RPC over adopted pre-punched conn failed: %v", err)
	}
	_ = respAB.Body.Close()
}
