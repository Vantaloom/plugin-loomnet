// Package service implements Vantaloom v3's `LoomNetService` & `LoomNetCoordinatorService` (`M09` / `L96` / `L98`):
//   - Aggregator router discovering modular `loomnet.transport.*` plugins (`builtin.loomnet-lan`, `builtin.loomnet-p2p`)
//   - Strict Ed25519 SPKI <-> NodeID machine identity deduplication (immune to IP/Wi-Fi/transport/browser changes)
//   - Signed link-state gossip & end-to-end TLS 1.3 mTLS multi-hop tunneling (`A - B - C`)
//   - Learned EWMA latency/failure/bandwidth route scoring with manual route preference override
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/egress"
	"vantaloom.dev/plugins/loomnet/reason"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

const (
	peerProbeCacheTTL  = 20 * time.Second
	peerProbeMinPeriod = 5 * time.Second
)

type persistedDirectConfig struct {
	Enabled           bool   `json:"enabled"`
	PublicHostPort    string `json:"publicHostPort"`
	ListenPort        uint32 `json:"listenPort"`
	AllowLANDiscovery bool   `json:"allowLanDiscovery"`
	AllowHubRelay     bool   `json:"allowHubRelay"`
}

type persistedInboundPrompt struct {
	RequestID         string   `json:"requestId"`
	FromNodeID        string   `json:"fromNodeId"`
	FromHubID         string   `json:"fromHubId,omitempty"`
	FromNodeName      string   `json:"fromNodeName"`
	FromRole          string   `json:"fromRole,omitempty"`
	FromOS            string   `json:"fromOs,omitempty"`
	FromSPKI          string   `json:"fromSpki"`
	FromEndpoints     []string `json:"fromEndpoints"`
	ViaNodeName       string   `json:"viaNodeName,omitempty"`
	RequestedAtUnixMs int64    `json:"requestedAtUnixMs"`
}

type persistedLoomState struct {
	NodeID            string                   `json:"nodeId"`
	HardwareID        string                   `json:"hardwareId"`
	HubMachineID      string                   `json:"hubMachineId,omitempty"`
	SelfName          string                   `json:"selfName"`
	SelfRole          string                   `json:"selfRole"`
	Direct            persistedDirectConfig    `json:"direct"`
	Peers             []mesh.PeerTrust         `json:"peers"`
	RoutePrefs        map[string]string        `json:"routePrefs,omitempty"`
	PendingPrompts    []persistedInboundPrompt `json:"pendingPrompts,omitempty"`
	BlockedTransitIDs []string                 `json:"blockedTransitIds,omitempty"`
	RevokedInbound    []string                 `json:"revokedInbound,omitempty"`
	InboundEdgeIDs    map[string]string        `json:"inboundEdgeIds,omitempty"`
	OutboundEdgeIDs   map[string]string        `json:"outboundEdgeIds,omitempty"`
}

func randomShortHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func defaultPersistedLoomState(preferredNodeID string) persistedLoomState {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = "Vantaloom-" + runtime.GOOS
	}
	nID := strings.TrimSpace(preferredNodeID)
	if nID == "" || nID == node.LocalID {
		nID = "node-" + randomShortHex(6)
	}
	return persistedLoomState{
		NodeID: nID, HardwareID: "hw-" + randomShortHex(12),
		SelfName: host, SelfRole: runtime.GOOS + "/" + runtime.GOARCH,
		Direct: persistedDirectConfig{AllowLANDiscovery: true, AllowHubRelay: true},
	}
}

type Options struct {
	Env           plugin.RuntimeEnv
	Vault         config.Vault
	KernelURL     string
	InternalToken string
	HubHTTPClient *http.Client
	ListenPort    uint32
	InitialPeers  []mesh.PeerTrust
	Proxy         egress.Proxy // 空着用用户的默认代理
}

type cachedPeerProbe struct {
	online         bool
	rttMs          uint32
	probedAtUnixMs int64
	cancel         context.CancelFunc
}

type Handler struct {
	loomnetv1connect.UnimplementedLoomNetServiceHandler
	loomnetv1connect.UnimplementedLoomNetCoordinatorServiceHandler

	env                plugin.RuntimeEnv
	releaseLease       func()
	rootCtx            context.Context
	rootCancel         context.CancelFunc
	store              *config.Store[persistedLoomState]
	vault              config.Vault
	identity           *mesh.Identity
	meshNode           *mesh.MeshNode
	routeBook          *loomwire.RouteBook
	kernelURL          string
	internalToken      string
	hubHTTP            *http.Client
	internalHTTP       *http.Client
	hubMu              sync.RWMutex
	hubReconcileMu     sync.Mutex
	hubLoggedIn        bool
	hubConnected       bool
	hubEndpoint        string
	hubLastError       string // 信令的问题
	hubSyncError       error  // 同步设备和连线的问题
	hubWS              *websocket.Conn
	proxy              egress.Proxy
	punchMu            sync.Mutex
	punchWaiters       map[string]punchWaiter // 发出去还没回答的打洞邀请
	punchOffers        chan struct{}
	hubPresence        map[string]hubPresence // 按密钥指纹
	hubGrants          []hubGrant             // 账号里批准过的连线
	hubReported        map[string]hubReport   // 连线 → 发起的一端报给 Hub 的情况
	lastCheckedMs      int64
	hubNodeToMachineID map[string]string
	hubSyncedEdges     map[string]string
	hubSignalWakeCh    chan struct{}
	hubRetries         map[string]string // Hub 设备 ID → 建议的公网中转机，下一次授权同步后处理
	lastLinks          map[string]linkState
	probeMu            sync.RWMutex
	probeCache         map[string]cachedPeerProbe
	tpMu               sync.RWMutex
	transportProviders map[string]cachedTransportProvider
}

func NewHandler(parentCtx context.Context, dataRoot string, opts Options) (*Handler, error) {
	vlt := opts.Vault
	if vlt == nil {
		if strings.TrimSpace(opts.Env.KernelURL) != "" {
			vlt = config.NewRemoteVault(opts.Env.VaultClient(), nil)
		} else {
			localVlt, err := config.OpenAESVault(filepath.Join(dataRoot, "vault", "loomnet"))
			if err != nil {
				return nil, err
			}
			vlt = localVlt
		}
	}
	canonicalNodeID := strings.TrimSpace(opts.Env.NodeID)
	if canonicalNodeID == "" || canonicalNodeID == node.LocalID {
		if loaded, lErr := node.LoadOrInitNodeID(dataRoot); lErr == nil && loaded != "" && loaded != node.LocalID {
			canonicalNodeID = loaded
		}
	}
	st, err := config.LoadStore(filepath.Join(dataRoot, "config", "loomnet.json"), defaultPersistedLoomState(canonicalNodeID))
	if err != nil {
		return nil, err
	}
	cur, _ := st.Get()
	if cur.NodeID == "" || len(opts.InitialPeers) > 0 {
		updated, _, uErr := st.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			def := defaultPersistedLoomState(canonicalNodeID)
			if s.NodeID == "" {
				s.NodeID = def.NodeID
			}
			if s.HardwareID == "" {
				s.HardwareID = def.HardwareID
			}
			if s.SelfName == "" {
				s.SelfName = def.SelfName
			}
			for _, p := range opts.InitialPeers {
				if p.ID != "" && p.SPKIFingerprint != "" {
					s.Peers, _ = upsertPeerStrictSlice(s.Peers, p, s.NodeID, "")
				}
			}
			return s, nil
		})
		if uErr != nil {
			return nil, uErr
		}
		cur = updated
	}

	id, err := mesh.LoadOrCreateIdentity(parentCtx, vlt, cur.NodeID)
	if err != nil {
		return nil, err
	}
	listenPort := cur.Direct.ListenPort
	if opts.ListenPort > 0 {
		listenPort = opts.ListenPort
	}

	internalTok := strings.TrimSpace(opts.InternalToken)
	if internalTok == "" {
		internalTok = strings.TrimSpace(opts.Env.InternalToken)
	}
	rb := loomwire.NewRouteBook()
	if len(cur.RoutePrefs) > 0 {
		rb.LoadPreferences(cur.RoutePrefs)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	h := &Handler{
		env: opts.Env, releaseLease: opts.Env.StayAwake("loomnet.quic-mesh"),
		rootCtx: ctx, rootCancel: cancel, store: st, vault: vlt, identity: id, routeBook: rb,
		kernelURL: strings.TrimRight(opts.KernelURL, "/"), internalToken: internalTok,
		hubHTTP: opts.HubHTTPClient, internalHTTP: transport.NewH2CLoopbackClient(),
		proxy: egress.Default(opts.Env), punchWaiters: map[string]punchWaiter{}, punchOffers: make(chan struct{}, punchOffersMax), probeCache: make(map[string]cachedPeerProbe),
		hubNodeToMachineID: make(map[string]string),
		hubSyncedEdges:     make(map[string]string),
		hubSignalWakeCh:    make(chan struct{}, 1),
		transportProviders: make(map[string]cachedTransportProvider),
	}
	if opts.Proxy != nil {
		h.proxy = opts.Proxy
	}
	if h.hubHTTP == nil {
		h.hubHTTP = &http.Client{Timeout: 8 * time.Second}
	}

	mn, err := mesh.NewMeshNode(ctx, mesh.MeshOptions{
		SelfID: cur.NodeID, SelfName: cur.SelfName, SelfRole: cur.SelfRole,
		Identity: id, LocalKernelURL: h.kernelURL, LocalInternalToken: h.internalToken,
		ListenPort: listenPort, InitialPeers: cur.Peers, RouteBook: rb,
		OnPeerPaired: func(p mesh.PeerTrust) {
			_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
				if merged, mErr := upsertPeerStrictSlice(s.Peers, p, s.NodeID, id.SPKIFingerprint); mErr == nil {
					s.Peers = merged
				}
				return s, nil
			})
			h.syncTrustedPeersToTransportsAsync()
			go h.publishFleetTopic()
		},
		OnTopologyChanged: func() {
			go h.publishFleetTopic()
		},
		ExtStreamOpener: h.openExternalTransportStream,
	})
	if err != nil {
		if h.releaseLease != nil {
			h.releaseLease()
		}
		cancel()
		return nil, err
	}
	mn.SetExternalNeighborsProvider(h.externalDirectNeighbors)
	mn.SetAccessKnockHandler(h.handleInboundAccessKnock)
	if len(cur.BlockedTransitIDs) > 0 {
		mn.LoadBlockedTransits(cur.BlockedTransitIDs)
	}
	h.meshNode = mn
	go h.backgroundLoop(ctx)
	go h.hubSignalingLoop(ctx)
	return h, nil
}

// upsertPeerStrictSlice enforces 1:1 SPKI <-> NodeID deduplication in persistent state without mutating caller backing slices.
func upsertPeerStrictSlice(inPeers []mesh.PeerTrust, p mesh.PeerTrust, selfID, selfSPKI string) ([]mesh.PeerTrust, error) {
	peers := slices.Clone(inPeers)
	spki := strings.ToLower(strings.TrimSpace(p.SPKIFingerprint))
	id := strings.TrimSpace(p.ID)
	if id == "" || len(spki) != 64 {
		return peers, fmt.Errorf("invalid peer id or spki")
	}
	if id == selfID || (selfSPKI != "" && strings.EqualFold(spki, selfSPKI)) {
		return peers, fmt.Errorf("cannot pair node with itself")
	}
	if idx := slices.IndexFunc(peers, func(x mesh.PeerTrust) bool { return strings.EqualFold(x.SPKIFingerprint, spki) }); idx >= 0 {
		prev := peers[idx]
		prev.MergeEndpoints(p)
		if strings.TrimSpace(p.Name) != "" {
			prev.Name = strings.TrimSpace(p.Name)
		}
		if strings.TrimSpace(p.Role) != "" {
			prev.Role = strings.TrimSpace(p.Role)
		}
		if strings.TrimSpace(p.OS) != "" {
			prev.OS = strings.TrimSpace(p.OS)
		}
		prev.PublicPin = p.PublicPin
		prev.Isolated = p.Isolated
		if p.AllowOutbound != nil {
			prev.AllowOutbound = mesh.BoolPtr(*p.AllowOutbound)
		}
		if p.AllowInbound != nil {
			prev.AllowInbound = mesh.BoolPtr(*p.AllowInbound)
		}
		if p.AllowTransit != nil {
			prev.AllowTransit = mesh.BoolPtr(*p.AllowTransit)
		}
		if p.OutboundAuthState != "" || (p.AllowOutbound != nil && !*p.AllowOutbound) {
			prev.OutboundAuthState = p.OutboundAuthState
		}
		if p.ViaHopNodeID != "" {
			prev.ViaHopNodeID = p.ViaHopNodeID
			prev.ViaHopNodeName = p.ViaHopNodeName
		}
		if len(p.AllowedScopes) > 0 {
			prev.AllowedScopes = slices.Clone(p.AllowedScopes)
		}
		peers[idx] = prev
		return peers, nil
	}
	if idx := slices.IndexFunc(peers, func(x mesh.PeerTrust) bool { return x.ID == id }); idx >= 0 {
		return peers, fmt.Errorf("%w: node_id %s already bound to different SPKI", mesh.ErrPeerSPKIConflict, id)
	}
	p.SPKIFingerprint = spki
	if len(p.AllowedScopes) == 0 {
		p.AllowedScopes = []string{"*"}
	}
	p.UpdateFromHub = ""
	return append(peers, p), nil
}

func (h *Handler) persistVerifiedPeer(p mesh.PeerTrust) (mesh.PeerTrust, error) {
	canonical, err := h.meshNode.UpsertTrustedPeerStrict(p)
	if err != nil {
		return mesh.PeerTrust{}, err
	}
	_, _, uErr := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		update := canonical
		update.UpdateFromHub = p.UpdateFromHub
		merged, mErr := upsertPeerStrictSlice(s.Peers, update, s.NodeID, h.identity.SPKIFingerprint)
		if mErr != nil {
			return s, mErr
		}
		s.Peers = merged
		return s, nil
	})
	if uErr != nil {
		return mesh.PeerTrust{}, uErr
	}
	if p.UpdateFromHub != "" {
		h.clearProbe(canonical.ID)
	}
	return canonical, nil
}

func (h *Handler) backgroundLoop(ctx context.Context) {
	h.refreshAllPeersAsync()
	select {
	case <-ctx.Done():
		return
	case <-time.After(80 * time.Millisecond):
	}
	h.refreshTransportProviders(ctx)
	h.syncTrustedPeersToTransportsAsync()
	h.syncHub(ctx)
	h.meshNode.BroadcastTopologyGossip(ctx, h.meshNode.AllDirectNeighbors())
	h.publishFleetTopic()

	ticker := time.NewTicker(8 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.hubSignalWakeCh:
			h.syncHub(ctx)
		case <-ticker.C:
			h.refreshTransportProviders(ctx)
			h.refreshAllPeersAsync()
			h.syncHub(ctx)
			h.meshNode.BroadcastTopologyGossip(ctx, h.meshNode.AllDirectNeighbors())
		}
	}
}

func (h *Handler) refreshAllPeersAsync() {
	cur, _ := h.store.Get()
	for _, p := range cur.Peers {
		if p.PublicPin == "" && p.OutboundAllowed() && p.OutboundAuthState == "pending" && len(p.DialEndpoints()) > 0 {
			go h.pollPendingOutboundDecision(p)
		}
		if p.OutboundAllowed() {
			if online, _ := h.meshNode.PeerLiveState(p.ID); !online {
				h.triggerAsyncProbe(p)
			}
		}
	}
}

func (h *Handler) triggerAsyncProbe(p mesh.PeerTrust) {
	h.probeEndpoints(p, false)
}

func (h *Handler) clearProbe(id string) {
	h.probeMu.Lock()
	defer h.probeMu.Unlock()
	if cancel := h.probeCache[id].cancel; cancel != nil {
		cancel()
	}
	delete(h.probeCache, id)
}

func (h *Handler) probeEndpoints(p mesh.PeerTrust, retry bool) {
	endpoints := p.DialEndpoints()
	if p.ID == "" || !p.OutboundAllowed() || p.PublicPin != "" || len(endpoints) == 0 || h.rootCtx.Err() != nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	h.probeMu.Lock()
	entry := h.probeCache[p.ID]
	if entry.cancel != nil || (!retry && entry.probedAtUnixMs > 0 && nowMs-entry.probedAtUnixMs < peerProbeMinPeriod.Milliseconds()) {
		h.probeMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(h.rootCtx)
	entry.cancel = cancel
	h.probeCache[p.ID] = entry
	h.probeMu.Unlock()

	go func(peer mesh.PeerTrust) {
		defer cancel()
		var reachable bool
		var bestRTT uint32
		for _, ep := range endpoints {
			if ctx.Err() != nil {
				return
			}
			if _, rtt, err := h.meshNode.ProbeEndpoint(ctx, ep, peer.SPKIFingerprint); err == nil {
				reachable, bestRTT = true, rtt
				break
			}
		}
		h.probeMu.Lock()
		if ctx.Err() != nil {
			h.probeMu.Unlock()
			return
		}
		if reachable {
			h.routeBook.RecordSample(peer.ID, "direct", true, bestRTT, 0, 0, time.Now().UnixMilli())
		}
		changed := h.probeCache[peer.ID].online != reachable
		h.probeCache[peer.ID] = cachedPeerProbe{online: reachable, rttMs: bestRTT, probedAtUnixMs: time.Now().UnixMilli()}
		h.probeMu.Unlock()
		if changed && h.rootCtx.Err() == nil {
			h.meshNode.BroadcastTopologyGossip(h.rootCtx, h.meshNode.AllDirectNeighbors())
			h.publishFleetTopic()
		}
	}(p)
}

func (h *Handler) cachedProbeState(peerID string) (bool, uint32) {
	h.probeMu.RLock()
	entry, ok := h.probeCache[peerID]
	h.probeMu.RUnlock()
	if !ok || !entry.online || time.Now().UnixMilli()-entry.probedAtUnixMs > peerProbeCacheTTL.Milliseconds() {
		return false, 0
	}
	return true, entry.rttMs
}

func (h *Handler) Close() {
	if h.releaseLease != nil {
		h.releaseLease()
		h.releaseLease = nil
	}
	h.rootCancel()
	if h.meshNode != nil {
		h.meshNode.Close()
	}
}

func (h *Handler) Mesh() *mesh.MeshNode { return h.meshNode }

func (h *Handler) WrapMux(connectMux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/loomnet/v1/public" {
			h.servePublicDirectory(w, r)
			return
		}
		if r.URL.Path == InternalCoordinatorInboundStreamPath && r.Header.Get("X-Vantaloom-Remote-Forward") != "1" {
			h.serveInternalInboundStream(w, r)
			return
		}
		if r.Header.Get("X-Vantaloom-Remote-Forward") == "1" {
			ctx := node.ExtractContext(r.Context(), r.Header)
			targetID := node.TargetNodeFrom(ctx)
			cur, _ := h.store.Get()
			if node.IsLocal(targetID, cur.NodeID) {
				http.Error(w, "loopback forward prevented", http.StatusLoopDetected)
				return
			}
			resp, err := h.dispatchRoundTrip(ctx, targetID, node.QosFrom(ctx), r)
			if err != nil {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": "unavailable", "message": reason.Plain(err)})
				return
			}
			transport.ForwardResponse(w, resp)
			return
		}
		connectMux.ServeHTTP(w, r)
	})
}
