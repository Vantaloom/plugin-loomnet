package service_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/core/service"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/transport"
)

func newH2CTestServer(h http.Handler) *httptest.Server {
	return httptest.NewUnstartedServer(h2c.NewHandler(h, &http2.Server{
		MaxConcurrentStreams: 4096,
	}))
}

func startH2CTestServer(h http.Handler) *httptest.Server {
	srv := newH2CTestServer(h)
	srv.Start()
	return srv
}

func TestQUICMultiMachineForwardingQoSUnderBulkFloodAndZeroTrustSPKI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Simulated remote business services hosted on Node B's local h2c kernel:
	remoteSecretDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(remoteSecretDir, "remote-only-proof.txt"), []byte("hello from Node B"), 0o644)

	bulkChunk := make([]byte, 256*1024)
	_, _ = rand.Read(bulkChunk)

	nodeBKernelMux := http.NewServeMux()
	nodeBKernelMux.HandleFunc("POST /mock.machine.files/List", func(w http.ResponseWriter, r *http.Request) {
		entries, _ := os.ReadDir(remoteSecretDir)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"remoteFile":"` + entries[0].Name() +
			`","nodeTarget":"` + r.Header.Get(node.HeaderTargetNode) +
			`","originNode":"` + r.Header.Get(node.HeaderOriginNode) +
			`","peerAuth":"` + r.Header.Get(node.HeaderPeerAuth) +
			`","callerPlugin":"` + r.Header.Get(transport.CallerPluginHeader) + `"}`))
	})
	nodeBKernelMux.HandleFunc("POST /mock.terminal/KeystrokeP0", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
	nodeBKernelMux.HandleFunc("POST /mock.bulk/StreamP3", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		for range 32 {
			if _, err := w.Write(bulkChunk); err != nil {
				return
			}
		}
	})
	nodeBKernelMux.HandleFunc("POST /vantaloom.plugins.account.v1.AccountService/ResolveInternalHubToken", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(transport.InternalTokenHeader) == "internal_cap_A" {
			t.Errorf("caller internal token leaked across QUIC boundary")
		}
		if r.Header.Get(node.HeaderOriginNode) != "" {
			http.Error(w, "permission denied for remote peer origin", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("LEAKED"))
	})
	nodeBKernelSrv := startH2CTestServer(nodeBKernelMux)
	defer nodeBKernelSrv.Close()

	nodeAKernelSrv := startH2CTestServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer nodeAKernelSrv.Close()

	// Boot Node A & Node B LoomNet services with real UDP `quic-go` TLS 1.3 listeners!
	svcA, err := service.NewHandler(ctx, t.TempDir(), service.Options{
		KernelURL:     nodeAKernelSrv.URL,
		InternalToken: "internal_cap_A",
	})
	if err != nil {
		t.Fatalf("NewHandler A failed: %v", err)
	}
	defer svcA.Close()

	svcB, err := service.NewHandler(ctx, t.TempDir(), service.Options{
		KernelURL:     nodeBKernelSrv.URL,
		InternalToken: "internal_cap_B",
	})
	if err != nil {
		t.Fatalf("NewHandler B failed: %v", err)
	}
	defer svcB.Close()

	muxA := http.NewServeMux()
	pathA, hA := loomnetv1connect.NewLoomNetServiceHandler(svcA, transport.DefaultHandlerOptions()...)
	muxA.Handle(pathA, hA)
	srvA := httptest.NewServer(svcA.WrapMux(muxA))
	defer srvA.Close()

	muxB := http.NewServeMux()
	pathB, hB := loomnetv1connect.NewLoomNetServiceHandler(svcB, transport.DefaultHandlerOptions()...)
	muxB.Handle(pathB, hB)
	srvB := httptest.NewServer(svcB.WrapMux(muxB))
	defer srvB.Close()

	cliA := loomnetv1connect.NewLoomNetServiceClient(srvA.Client(), srvA.URL, transport.DefaultConnectOptions()...)
	cliB := loomnetv1connect.NewLoomNetServiceClient(srvB.Client(), srvB.URL, transport.DefaultConnectOptions()...)

	// 1. Pair Node A -> Node B directly via GeneratePairingTicket + ConnectPeerTicket over loopback UDP QUIC!
	snapB, err := cliB.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	if err != nil {
		t.Fatalf("GetFleetSnapshot B failed: %v", err)
	}
	if snapB.Msg.GetSnapshot().GetHub().GetConnected() {
		t.Fatalf("expected truthful Hub.Connected == false when no Hub session exists")
	}
	spkiB := snapB.Msg.GetSnapshot().GetHub().GetSpkiFingerprint()
	if len(spkiB) != 64 {
		t.Fatalf("expected 64-hex SPKI fingerprint on Node B, got %q", spkiB)
	}

	ticketRes, err := cliB.GeneratePairingTicket(ctx, connect.NewRequest(&loomnetv1.GeneratePairingTicketRequest{
		AdvertiseAddr: svcB.Mesh().LocalLoopbackAddr(),
	}))
	if err != nil {
		t.Fatalf("GeneratePairingTicket failed: %v", err)
	}
	connRes, err := cliA.ConnectPeerTicket(ctx, connect.NewRequest(&loomnetv1.ConnectPeerTicketRequest{
		Ticket:     ticketRes.Msg.GetTicket(),
		CustomName: "Cloud-Mac-Studio",
	}))
	if err != nil || !connRes.Msg.GetOk() {
		t.Fatalf("ConnectPeerTicket failed: %v (ok=%v)", err, connRes.Msg.GetOk())
	}
	peerBID := connRes.Msg.GetPeer().GetId()
	if peerBID == "" {
		t.Fatalf("expected non-empty peerBID from ConnectPeerTicket")
	}

	snapA, err := cliA.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	if err != nil {
		t.Fatalf("GetFleetSnapshot A failed: %v", err)
	}
	foundPeerOnline := false
	for _, m := range snapA.Msg.GetSnapshot().GetMachines() {
		if m.GetId() == peerBID && m.GetOnline() {
			foundPeerOnline = true
		}
	}
	if !foundPeerOnline {
		t.Fatalf("expected paired peer %s online in Node A snapshot", peerBID)
	}

	// 2. Zero-Trust Cross-Machine Forwarding: verify mTLS origin headers stamped & spoofed Caller-Plugin stripped!
	fwdReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srvA.URL+"/mock.machine.files/List", bytes.NewReader([]byte("{}")))
	fwdReq.Header.Set(node.HeaderTargetNode, peerBID)
	fwdReq.Header.Set("X-Vantaloom-Remote-Forward", "1")
	fwdReq.Header.Set("X-Vantaloom-Internal-Token", "internal_cap_A")
	fwdReq.Header.Set(transport.CallerPluginHeader, "spoofed.plugin")
	fwdReq.Header.Set(node.HeaderOriginNode, "spoofed-node")

	fwdResp, err := srvA.Client().Do(fwdReq)
	if err != nil {
		t.Fatalf("remote forward failed: %v", err)
	}
	fwdBody, _ := io.ReadAll(fwdResp.Body)
	_ = fwdResp.Body.Close()
	nodeAID := svcA.Mesh().SelfID()
	if fwdResp.StatusCode != http.StatusOK ||
		!bytes.Contains(fwdBody, []byte("remote-only-proof.txt")) ||
		!bytes.Contains(fwdBody, []byte(`"nodeTarget":"local"`)) ||
		!bytes.Contains(fwdBody, []byte(`"originNode":"`+nodeAID+`"`)) ||
		!bytes.Contains(fwdBody, []byte(`"peerAuth":"loomnet-mtls-v1"`)) ||
		!bytes.Contains(fwdBody, []byte(`"callerPlugin":"builtin.loomnet"`)) {
		t.Fatalf("unexpected forwarded response (%d): %s", fwdResp.StatusCode, string(fwdBody))
	}

	// 3. Security Iron Gate #1: Remote peer origin header present & caller internal token stripped!
	secReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srvA.URL+"/vantaloom.plugins.account.v1.AccountService/ResolveInternalHubToken", bytes.NewReader([]byte("{}")))
	secReq.Header.Set(node.HeaderTargetNode, peerBID)
	secReq.Header.Set("X-Vantaloom-Remote-Forward", "1")
	secReq.Header.Set("X-Vantaloom-Internal-Token", "internal_cap_A")
	secResp, err := srvA.Client().Do(secReq)
	if err != nil {
		t.Fatalf("security forward call error: %v", err)
	}
	_ = secResp.Body.Close()
	if secResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: remote peer origin not blocked, got HTTP %d", secResp.StatusCode)
	}

	// 4. Security Iron Gate #2: Rogue unpinned QUIC node attempting to invoke RPC on Node B must be rejected with 403!
	rogueVault, _ := config.OpenAESVault(t.TempDir())
	rogueID, _ := mesh.LoadOrCreateIdentity(ctx, rogueVault, "rogue-node")
	rogueMesh, err := mesh.NewMeshNode(ctx, mesh.MeshOptions{
		SelfID:         "rogue-node",
		SelfName:       "Rogue",
		Identity:       rogueID,
		LocalKernelURL: nodeAKernelSrv.URL,
		InitialPeers: []mesh.PeerTrust{{
			ID:              peerBID,
			Name:            "NodeB",
			SPKIFingerprint: spkiB,
			Endpoints:       []string{svcB.Mesh().LocalLoopbackAddr()},
		}},
	})
	if err != nil {
		t.Fatalf("NewMeshNode rogue failed: %v", err)
	}
	defer rogueMesh.Close()

	rogueReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://peer/mock.machine.files/List", bytes.NewReader([]byte("{}")))
	rogueResp, err := rogueMesh.RoundTripPeer(ctx, peerBID, commonv1.QosTier_QOS_TIER_P1_CONTROL, rogueReq)
	if err == nil {
		_ = rogueResp.Body.Close()
		if rogueResp.StatusCode != http.StatusForbidden {
			t.Fatalf("SECURITY FAILURE: rogue unpinned SPKI got HTTP %d instead of 403!", rogueResp.StatusCode)
		}
	}

	// 5. Extreme QoS Saturation Gate (`M09` Red Line):
	var stopBulk atomic.Bool
	var bulkBytes atomic.Int64
	var bulkWg sync.WaitGroup
	for range 4 {
		bulkWg.Add(1)
		go func() {
			defer bulkWg.Done()
			for !stopBulk.Load() {
				bReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srvA.URL+"/mock.bulk/StreamP3", nil)
				bReq.Header.Set(node.HeaderTargetNode, peerBID)
				bReq.Header.Set(node.HeaderQosTier, "4") // QOS_TIER_P3_BULK
				bReq.Header.Set("X-Vantaloom-Remote-Forward", "1")
				bResp, bErr := srvA.Client().Do(bReq)
				if bErr != nil {
					return
				}
				n, _ := io.Copy(io.Discard, bResp.Body)
				_ = bResp.Body.Close()
				bulkBytes.Add(n)
			}
		}()
	}

	time.Sleep(80 * time.Millisecond)

	const samples = 80
	latenciesUs := make([]int64, 0, samples)
	for i := range samples {
		t0 := time.Now()
		kReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srvA.URL+"/mock.terminal/KeystrokeP0", bytes.NewReader([]byte{0x03}))
		kReq.Header.Set(node.HeaderTargetNode, peerBID)
		kReq.Header.Set(node.HeaderQosTier, "1") // QOS_TIER_P0_INTERACTIVE
		kReq.Header.Set("X-Vantaloom-Remote-Forward", "1")
		kResp, kErr := srvA.Client().Do(kReq)
		if kErr != nil {
			t.Fatalf("P0 keystroke #%d failed: %v", i, kErr)
		}
		echo, _ := io.ReadAll(kResp.Body)
		_ = kResp.Body.Close()
		if len(echo) != 1 || echo[0] != 0x03 {
			t.Fatalf("unexpected P0 echo: %v", echo)
		}
		latenciesUs = append(latenciesUs, time.Since(t0).Microseconds())
		time.Sleep(5 * time.Millisecond)
	}

	stopBulk.Store(true)
	bulkWg.Wait()

	slices.Sort(latenciesUs)
	p50Ms := float64(latenciesUs[samples*50/100]) / 1000.0
	p95Ms := float64(latenciesUs[samples*95/100]) / 1000.0
	p99Ms := float64(latenciesUs[samples*99/100]) / 1000.0
	mbTransferred := float64(bulkBytes.Load()) / (1024 * 1024)
	t.Logf("QUIC QoS Preemption under %.1f MiB P3_BULK flood: P0 Keystroke p50=%.2fms | p95=%.2fms | p99=%.2fms",
		mbTransferred, p50Ms, p95Ms, p99Ms)

	if p95Ms > 10.0 {
		t.Fatalf("P0 keystroke p95 %.2fms exceeded 10ms red line under P3_BULK flood!", p95Ms)
	}
}
