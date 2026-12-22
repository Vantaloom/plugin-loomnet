package mesh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	"vantaloom.dev/sdk/go/config"
)

func TestCrossNodeHeaderSanitizationBlocksSmugglingAndTokenLeaks(t *testing.T) {
	in := make(http.Header)
	in.Set("Origin", "http://127.0.0.1:3010")
	in.Set("Referer", "http://127.0.0.1:3010/chat")
	in.Set("Sec-Fetch-Site", "same-origin")
	in.Set("Sec-Fetch-Mode", "cors")
	in.Set("Sec-Ch-Ua", `"Chromium";v="131"`)
	in.Set("X-Vantaloom-Internal-Token", "vtlp_secret_local_token")
	in.Set("X-Vantaloom-Caller-Plugin", "core.harness")
	in.Set("X-Vantaloom-Origin-Node", "node-spoofed")
	in.Set("X-Vantaloom-Allowed-Scopes", "*")
	in.Set("X-Vantaloom-Peer-Auth", "loomnet-mtls-v1")
	in.Set("X-Vantaloom-Remote-Forward", "1")
	in.Set("X-Vantaloom-Node-Id", "node-other")
	in.Set("X-Vantaloom-Evil-Custom", "smuggled")

	// Legitimate cross-node metadata headers that MUST survive.
	in.Set("X-Vantaloom-Origin-Plugin", "core.harness")
	in.Set("X-Vantaloom-Hop-Count", "1")
	in.Set("X-Vantaloom-Harness-Stage2", "1")
	in.Set("X-Vantaloom-Capability", "workspaceFiles")
	in.Set("X-Vantaloom-Qos-Tier", "2")
	in.Set("X-Vantaloom-Command-Id", "cmd-123")
	in.Set("Content-Type", "application/proto")

	out := sanitizeOutboundPeerHeaders(in)
	for _, forbidden := range []string{
		"Origin", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Ch-Ua",
		"X-Vantaloom-Internal-Token", "X-Vantaloom-Caller-Plugin", "X-Vantaloom-Origin-Node",
		"X-Vantaloom-Allowed-Scopes", "X-Vantaloom-Peer-Auth", "X-Vantaloom-Remote-Forward",
		"X-Vantaloom-Node-Id", "X-Vantaloom-Evil-Custom",
	} {
		if _, exists := out[http.CanonicalHeaderKey(forbidden)]; exists {
			t.Fatalf("SECURITY [CRITICAL-1]: forbidden header %q leaked through sanitizeOutboundPeerHeaders: %v", forbidden, out)
		}
	}
	for _, allowed := range []string{
		"X-Vantaloom-Origin-Plugin", "X-Vantaloom-Hop-Count", "X-Vantaloom-Harness-Stage2",
		"X-Vantaloom-Capability", "X-Vantaloom-Qos-Tier", "X-Vantaloom-Command-Id", "Content-Type",
	} {
		if len(out[http.CanonicalHeaderKey(allowed)]) == 0 {
			t.Fatalf("expected allowed cross-node header %q to be preserved, got %v", allowed, out)
		}
	}
}

func TestInboundQUICRejectsAuthorityHijackSSRFWithZeroOutboundDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var canaryHits atomic.Int32
	canary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		canaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer canary.Close()
	canaryHostPort := strings.TrimPrefix(canary.URL, "http://")

	var localHits atomic.Int32
	localKernel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits.Add(1)
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer localKernel.Close()

	vA, err := config.OpenAESVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vB, err := config.OpenAESVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	idA, err := LoadOrCreateIdentity(ctx, vA, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	idB, err := LoadOrCreateIdentity(ctx, vB, "node-b")
	if err != nil {
		t.Fatal(err)
	}

	nodeB, err := NewMeshNode(ctx, MeshOptions{
		SelfID:             "node-b",
		Identity:           idB,
		LocalKernelURL:     localKernel.URL,
		LocalInternalToken: "vtlp_super_secret_token",
		InitialPeers: []PeerTrust{
			{ID: "node-a", SPKIFingerprint: idA.SPKIFingerprint},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeB.localHTTP = localKernel.Client()
	defer nodeB.Close()

	addrB := strings.Replace(nodeB.ListenAddr(), "0.0.0.0:", "127.0.0.1:", 1)
	if strings.HasPrefix(addrB, "[::]:") {
		addrB = "127.0.0.1:" + strings.TrimPrefix(addrB, "[::]:")
	}
	nodeA, err := NewMeshNode(ctx, MeshOptions{
		SelfID:         "node-a",
		Identity:       idA,
		LocalKernelURL: localKernel.URL,
		InitialPeers: []PeerTrust{
			{ID: "node-b", SPKIFingerprint: idB.SPKIFingerprint, Endpoints: []string{addrB}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()

	conn, err := nodeA.ensurePeerConn(ctx, "node-b")
	if err != nil {
		t.Fatalf("ensurePeerConn: %v", err)
	}

	sendRawURI := func(rawURI string) rpcWireResponse {
		t.Helper()
		st, sErr := conn.OpenStreamSync(ctx)
		if sErr != nil {
			t.Fatalf("OpenStreamSync: %v", sErr)
		}
		defer st.Close()
		if _, wErr := st.Write([]byte{streamKindRPC, byte(commonv1.QosTier_QOS_TIER_P0_INTERACTIVE)}); wErr != nil {
			t.Fatalf("write stream header: %v", wErr)
		}
		if wErr := writeLenJSON(st, rpcWireRequest{Method: http.MethodGet, URI: rawURI}); wErr != nil {
			t.Fatalf("writeLenJSON: %v", wErr)
		}
		_ = st.Close()
		var resp rpcWireResponse
		if rErr := readLenJSON(st, &resp); rErr != nil {
			t.Fatalf("readLenJSON(%q): %v", rawURI, rErr)
		}
		return resp
	}

	for _, maliciousURI := range []string{
		"@" + canaryHostPort + "/steal",
		"//" + canaryHostPort + "/x",
		"http://" + canaryHostPort + "/x",
		"relative/no-leading-slash",
		"/bad\r\nHost: evil",
	} {
		resp := sendRawURI(maliciousURI)
		if resp.Status != http.StatusBadRequest {
			t.Fatalf("SECURITY [R5 CRITICAL-2]: expected 400 Bad Request for malicious wireReq.URI %q, got %+v", maliciousURI, resp)
		}
	}
	if canaryHits.Load() != 0 {
		t.Fatalf("SECURITY BREACH [R5 CRITICAL-2]: outbound SSRF dial hit canary server %d time(s)!", canaryHits.Load())
	}

	okResp := sendRawURI("/healthz")
	if okResp.Status != http.StatusOK || localHits.Load() != 1 {
		t.Fatalf("expected valid /healthz to reach localKernel once with 200 OK, got status=%d hits=%d", okResp.Status, localHits.Load())
	}
}
