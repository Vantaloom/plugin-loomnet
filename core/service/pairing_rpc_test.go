package service_test

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/core/service"
	kernelv1 "vantaloom.dev/proto/gen/vantaloom/kernel/v1"
	"vantaloom.dev/proto/gen/vantaloom/kernel/v1/kernelv1connect"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

type faultInjectVault struct {
	mu         sync.Mutex
	data       map[string][]byte
	resolveErr error
	putCount   int
}

func newFaultInjectVault() *faultInjectVault {
	return &faultInjectVault{data: make(map[string][]byte)}
}

func (v *faultInjectVault) PutSecret(_ context.Context, scope, key string, plaintext []byte) (config.SecretRef, error) {
	ref, err := config.NewSecretRef(scope, key)
	if err != nil {
		return "", err
	}
	v.mu.Lock()
	v.putCount++
	v.data[string(ref)] = append([]byte(nil), plaintext...)
	v.mu.Unlock()
	return ref, nil
}

func (v *faultInjectVault) ResolveSecret(_ context.Context, ref config.SecretRef) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.resolveErr != nil {
		return nil, v.resolveErr
	}
	val, ok := v.data[string(ref)]
	if !ok {
		return nil, config.ErrSecretNotFound
	}
	return append([]byte(nil), val...), nil
}

func (v *faultInjectVault) DeleteSecret(_ context.Context, ref config.SecretRef) error {
	v.mu.Lock()
	delete(v.data, string(ref))
	v.mu.Unlock()
	return nil
}

type loomKernelVaultMock struct {
	kernelv1connect.UnimplementedKernelVaultServiceHandler
	mu      sync.Mutex
	secrets map[string][]byte
}

func (m *loomKernelVaultMock) PutVaultSecret(_ context.Context, req *connect.Request[kernelv1.PutVaultSecretRequest]) (*connect.Response[kernelv1.PutVaultSecretResponse], error) {
	m.mu.Lock()
	m.secrets[req.Msg.GetNamespace()+"/"+req.Msg.GetKey()] = append([]byte(nil), req.Msg.GetPlaintext()...)
	m.mu.Unlock()
	return connect.NewResponse(&kernelv1.PutVaultSecretResponse{}), nil
}

func (m *loomKernelVaultMock) GetVaultSecret(_ context.Context, req *connect.Request[kernelv1.GetVaultSecretRequest]) (*connect.Response[kernelv1.GetVaultSecretResponse], error) {
	m.mu.Lock()
	raw, ok := m.secrets[req.Msg.GetNamespace()+"/"+req.Msg.GetKey()]
	m.mu.Unlock()
	if !ok {
		return connect.NewResponse(&kernelv1.GetVaultSecretResponse{Exists: false}), nil
	}
	return connect.NewResponse(&kernelv1.GetVaultSecretResponse{
		Exists:    true,
		Plaintext: append([]byte(nil), raw...),
	}), nil
}

func (m *loomKernelVaultMock) DeleteVaultSecret(_ context.Context, req *connect.Request[kernelv1.DeleteVaultSecretRequest]) (*connect.Response[kernelv1.DeleteVaultSecretResponse], error) {
	m.mu.Lock()
	delete(m.secrets, req.Msg.GetNamespace()+"/"+req.Msg.GetKey())
	m.mu.Unlock()
	return connect.NewResponse(&kernelv1.DeleteVaultSecretResponse{}), nil
}

func TestLoomNetIdentityFailFastZeroVaultKeyAsyncProbeAndSyncHubUnimplemented(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fv := newFaultInjectVault()
	id1, err := mesh.LoadOrCreateIdentity(ctx, fv, "node-test-1")
	if err != nil {
		t.Fatalf("initial LoadOrCreateIdentity failed: %v", err)
	}
	if fv.putCount != 1 {
		t.Fatalf("expected 1 PutSecret on initial identity creation, got %d", fv.putCount)
	}

	fv.resolveErr = errors.New("rpc timeout talking to KernelVaultService")
	if _, err := mesh.LoadOrCreateIdentity(ctx, fv, "node-test-1"); err == nil {
		t.Fatalf("expected LoadOrCreateIdentity to fail fast on transient Vault error")
	}
	if fv.putCount != 1 {
		t.Fatalf("CRITICAL: LoadOrCreateIdentity overwrote existing seed during transient Vault error!")
	}
	fv.resolveErr = nil

	id2, err := mesh.LoadOrCreateIdentity(ctx, fv, "node-test-1")
	if err != nil || id2.SPKIFingerprint != id1.SPKIFingerprint {
		t.Fatalf("expected preserved SPKI %s after transient error recovery, got %+v err=%v", id1.SPKIFingerprint, id2, err)
	}

	fv.data["vault://loomnet/ed25519_seed"] = []byte("corrupt-short")
	if _, err := mesh.LoadOrCreateIdentity(ctx, fv, "node-test-1"); !errors.Is(err, config.ErrVaultCorrupt) {
		t.Fatalf("expected ErrVaultCorrupt on corrupt seed length, got %v", err)
	}

	vaultMock := &loomKernelVaultMock{secrets: make(map[string][]byte)}
	kernelMux := http.NewServeMux()
	vPath, vHandler := kernelv1connect.NewKernelVaultServiceHandler(vaultMock)
	kernelMux.Handle(vPath, vHandler)
	kernelMux.HandleFunc("/internal/kernel/lease", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	kernelMux.HandleFunc("/internal/kernel/publish-topic", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	kernelSrv := startH2CTestServer(kernelMux)
	defer kernelSrv.Close()

	dataDir := t.TempDir()
	const internalTok = "cap_loomnet_secret"
	unreachablePeers := []mesh.PeerTrust{
		{ID: "peer-dead-1", Name: "Dead 1", SPKIFingerprint: strings.Repeat("a", 64), Endpoints: []string{"127.0.0.1:1"}},
		{ID: "peer-dead-2", Name: "Dead 2", SPKIFingerprint: strings.Repeat("b", 64), Endpoints: []string{"127.0.0.1:2"}},
		{ID: "peer-dead-3", Name: "Dead 3", SPKIFingerprint: strings.Repeat("c", 64), Endpoints: []string{"192.0.2.1:49999"}},
		{ID: "peer-dead-4", Name: "Dead 4", SPKIFingerprint: strings.Repeat("d", 64), Endpoints: []string{"198.51.100.1:49999"}},
	}
	svc, err := service.NewHandler(ctx, dataDir, service.Options{
		Env: plugin.RuntimeEnv{
			PluginID:      "builtin.loomnet",
			NodeID:        "node-custom001122",
			DataDir:       dataDir,
			KernelURL:     kernelSrv.URL,
			InternalToken: internalTok,
			BaseClient:    kernelSrv.Client(),
		},
		KernelURL:     kernelSrv.URL,
		InternalToken: internalTok,
		HubHTTPClient: kernelSrv.Client(),
		InitialPeers:  unreachablePeers,
	})
	if err != nil {
		t.Fatalf("NewHandler with KernelURL failed: %v", err)
	}
	defer svc.Close()

	err = filepath.WalkDir(dataDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		if filepath.Base(p) == "vault.key" {
			t.Fatalf("SECURITY VIOLATION: per-plugin vault.key created at %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir failed: %v", err)
	}

	rpcMux := http.NewServeMux()
	lPath, lH := loomnetv1connect.NewLoomNetServiceHandler(svc, transport.DefaultHandlerOptions()...)
	rpcMux.Handle(lPath, lH)
	rpcSrv := httptest.NewServer(svc.WrapMux(rpcMux))
	defer rpcSrv.Close()

	cli := loomnetv1connect.NewLoomNetServiceClient(rpcSrv.Client(), rpcSrv.URL, transport.DefaultConnectOptions()...)

	t0 := time.Now()
	snapRes, err := cli.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("GetFleetSnapshot failed: %v", err)
	}
	if elapsed >= 50*time.Millisecond {
		t.Fatalf("GetFleetSnapshot blocked for %v (want < 50ms)", elapsed)
	}
	if snapRes.Msg.GetSnapshot().GetResource().GetNodeId() != "node-custom001122" {
		t.Fatalf("expected canonical nodeId node-custom001122, got %q", snapRes.Msg.GetSnapshot().GetResource().GetNodeId())
	}

	_, err = cli.SyncHubFleet(ctx, connect.NewRequest(&loomnetv1.SyncHubFleetRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected SyncHubFleet without Hub login to return CodeUnauthenticated, got %v", err)
	}
}

func TestLoomNetOfflinePairingRPCsIsolationRemovalAndStreamCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	streamStarted := make(chan struct{}, 1)
	streamCanceled := make(chan struct{}, 1)

	nodeBKernelMux := http.NewServeMux()
	nodeBKernelMux.HandleFunc("POST /mock.stream/Hold", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: ready\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		streamStarted <- struct{}{}
		<-r.Context().Done()
		streamCanceled <- struct{}{}
	})
	nodeBKernelMux.HandleFunc("/internal/kernel/publish-topic", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	nodeBKernelMux.HandleFunc("/internal/kernel/lease", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	nodeBKernelSrv := startH2CTestServer(nodeBKernelMux)
	defer nodeBKernelSrv.Close()

	nodeAKernelMux := http.NewServeMux()
	nodeAKernelMux.HandleFunc("/internal/kernel/publish-topic", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	nodeAKernelMux.HandleFunc("/internal/kernel/lease", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	nodeAKernelSrv := startH2CTestServer(nodeAKernelMux)
	defer nodeAKernelSrv.Close()

	svcA, err := service.NewHandler(ctx, t.TempDir(), service.Options{KernelURL: nodeAKernelSrv.URL, InternalToken: "tokA"})
	if err != nil {
		t.Fatalf("NewHandler A: %v", err)
	}
	defer svcA.Close()

	svcB, err := service.NewHandler(ctx, t.TempDir(), service.Options{KernelURL: nodeBKernelSrv.URL, InternalToken: "tokB"})
	if err != nil {
		t.Fatalf("NewHandler B: %v", err)
	}
	defer svcB.Close()

	muxA := http.NewServeMux()
	pA, hA := loomnetv1connect.NewLoomNetServiceHandler(svcA, transport.DefaultHandlerOptions()...)
	muxA.Handle(pA, hA)
	srvA := startH2CTestServer(svcA.WrapMux(muxA))
	defer srvA.Close()

	muxB := http.NewServeMux()
	pB, hB := loomnetv1connect.NewLoomNetServiceHandler(svcB, transport.DefaultHandlerOptions()...)
	muxB.Handle(pB, hB)
	srvB := startH2CTestServer(svcB.WrapMux(muxB))
	defer srvB.Close()

	h2Cli := transport.NewH2CLoopbackClient()
	cliA := loomnetv1connect.NewLoomNetServiceClient(h2Cli, srvA.URL, transport.DefaultConnectOptions()...)
	cliB := loomnetv1connect.NewLoomNetServiceClient(h2Cli, srvB.URL, transport.DefaultConnectOptions()...)

	// 1. UpdateLocalNodeProfile & UpdateDirectIngress + ProbeDirectIngress
	if _, err := cliB.UpdateLocalNodeProfile(ctx, connect.NewRequest(&loomnetv1.UpdateLocalNodeProfileRequest{
		Name: "Workstation-B",
		Role: "gpu-worker",
	})); err != nil {
		t.Fatalf("UpdateLocalNodeProfile: %v", err)
	}
	if _, err := cliB.UpdateDirectIngress(ctx, connect.NewRequest(&loomnetv1.UpdateDirectIngressRequest{
		Config: &loomnetv1.DirectIngressConfig{
			Enabled:           true,
			PublicHostPort:    svcB.Mesh().LocalLoopbackAddr(),
			AllowLanDiscovery: true,
		},
	})); err != nil {
		t.Fatalf("UpdateDirectIngress: %v", err)
	}

	probeRes, err := cliA.ProbeDirectIngress(ctx, connect.NewRequest(&loomnetv1.ProbeDirectIngressRequest{
		HostPort: svcB.Mesh().LocalLoopbackAddr(),
	}))
	if err != nil || !probeRes.Msg.GetReachable() || probeRes.Msg.GetRemoteNodeId() != svcB.Mesh().SelfID() {
		t.Fatalf("ProbeDirectIngress failed: res=%+v err=%v", probeRes, err)
	}

	// 2. GeneratePairingTicket (uses Direct.PublicHostPort offline!) -> ConnectPeerTicket
	tkRes, err := cliB.GeneratePairingTicket(ctx, connect.NewRequest(&loomnetv1.GeneratePairingTicketRequest{}))
	if err != nil {
		t.Fatalf("GeneratePairingTicket: %v", err)
	}
	pairRes, err := cliA.ConnectPeerTicket(ctx, connect.NewRequest(&loomnetv1.ConnectPeerTicketRequest{
		Ticket: tkRes.Msg.GetTicket(),
	}))
	if err != nil || !pairRes.Msg.GetOk() {
		t.Fatalf("ConnectPeerTicket: %v", err)
	}
	peerBID := pairRes.Msg.GetPeer().GetId()

	// 3. Verify stream cancellation propagates across QUIC -> h2c loopback immediately!
	sCtx, sCancel := context.WithCancel(ctx)
	sReq, _ := http.NewRequestWithContext(sCtx, http.MethodPost, srvA.URL+"/mock.stream/Hold", nil)
	sReq.Header.Set(node.HeaderTargetNode, peerBID)
	sReq.Header.Set("X-Vantaloom-Remote-Forward", "1")
	sResp, err := h2Cli.Do(sReq)
	if err != nil {
		t.Fatalf("stream Do failed: %v", err)
	}
	buf := make([]byte, 64)
	_, _ = sResp.Body.Read(buf)
	<-streamStarted

	sCancel()
	_ = sResp.Body.Close()

	select {
	case <-streamCanceled:
	case <-time.After(2 * time.Second):
		t.Fatalf("LEAK: remote inbound h2c stream context was NOT canceled after client stream cancellation!")
	}

	// 4. SetMachineIsolation -> blocks RPCs -> RemovePeerMachine
	if _, err := cliA.SetMachineIsolation(ctx, connect.NewRequest(&loomnetv1.SetMachineIsolationRequest{
		MachineId: peerBID,
		Isolated:  true,
	})); err != nil {
		t.Fatalf("SetMachineIsolation: %v", err)
	}
	remRes, err := cliA.RemovePeerMachine(ctx, connect.NewRequest(&loomnetv1.RemovePeerMachineRequest{
		MachineId: peerBID,
	}))
	if err != nil || len(remRes.Msg.GetSnapshot().GetMachines()) != 1 {
		t.Fatalf("RemovePeerMachine failed: err=%v machines=%d", err, len(remRes.Msg.GetSnapshot().GetMachines()))
	}
}
