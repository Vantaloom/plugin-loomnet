// Package service implements `LoomNetP2pService` and `LoomTransportProviderService` for `builtin.loomnet-p2p`.
package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1/loomnet_p2pv1connect"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

type persistedP2pConfig struct {
	Enabled               bool     `json:"enabled"`
	ListenPort            uint32   `json:"listenPort"`
	StunServers           []string `json:"stunServers"`
	EnableIPv6            bool     `json:"enableIpv6"`
	EnableBirthdayParadox bool     `json:"enableBirthdayParadox"`
	BirthdaySocketBudget  uint32   `json:"birthdaySocketBudget"`
	AutoMeshDirectUpgrade bool     `json:"autoMeshDirectUpgrade"`
	InitialMaxPacketSize  uint32   `json:"initialMaxPacketSize"`
}

func defaultPersistedP2pConfig() persistedP2pConfig {
	return persistedP2pConfig{
		Enabled:               true,
		ListenPort:            0,
		StunServers:           slices.Clone(p2p.DefaultStunServers),
		EnableIPv6:            true,
		EnableBirthdayParadox: true,
		BirthdaySocketBudget:  24,
		AutoMeshDirectUpgrade: true,
		InitialMaxPacketSize:  1250,
	}
}

type pendingOfferRecord struct {
	offer         p2p.SignedCapsule
	hmacSecret    []byte
	unregPrePunch func()
	expiresUnixMs int64
}

type Options struct {
	Env                plugin.RuntimeEnv
	KernelURL          string
	InternalToken      string
	DefaultStunServers []string
	// DirectIdentity allows standalone unit & NAT-simulation testing without a running Kernel supervisor.
	DirectIdentity *loomwire.Identity
	DirectNodeID   string
	DirectSelfName string
}

type Handler struct {
	loomnet_p2pv1connect.UnimplementedLoomNetP2PServiceHandler
	loomnetv1connect.UnimplementedLoomTransportProviderServiceHandler

	env           plugin.RuntimeEnv
	releaseLease  func()
	rootCtx       context.Context
	rootCancel    context.CancelFunc
	store         *config.Store[persistedP2pConfig]
	kernelURL     string
	internalToken string
	internalHTTP  *http.Client

	engine *p2p.Engine

	mu            sync.RWMutex
	identity      *loomwire.Identity
	nodeID        string
	selfName      string
	selfRole      string
	pendingOffers map[string]pendingOfferRecord // sessionID -> pending offer
	lastAutoPunch map[string]int64              // peerID -> lastMeshUpgradeUnixMs
}

func NewHandler(parentCtx context.Context, dataRoot string, opts Options) (*Handler, error) {
	def := defaultPersistedP2pConfig()
	if opts.DefaultStunServers != nil {
		def.StunServers = slices.Clone(opts.DefaultStunServers)
	}
	st, err := config.LoadStore(filepath.Join(dataRoot, "config", "loomnet-p2p.json"), def)
	if err != nil {
		return nil, err
	}
	cur, _ := st.Get()
	if opts.DefaultStunServers == nil && slices.Equal(cur.StunServers, p2p.LegacyDefaultStunServers) {
		if upgraded, _, uErr := st.Update(0, func(s persistedP2pConfig) (persistedP2pConfig, error) {
			if slices.Equal(s.StunServers, p2p.LegacyDefaultStunServers) {
				s.StunServers = slices.Clone(p2p.DefaultStunServers)
			}
			return s, nil
		}); uErr == nil {
			cur = upgraded
		}
	}

	kURL := strings.TrimRight(opts.KernelURL, "/")
	if kURL == "" {
		kURL = strings.TrimRight(opts.Env.KernelURL, "/")
	}
	tok := strings.TrimSpace(opts.InternalToken)
	if tok == "" {
		tok = strings.TrimSpace(opts.Env.InternalToken)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	h := &Handler{
		env:           opts.Env,
		releaseLease:  opts.Env.StayAwake("loomnet.transport.p2p"),
		rootCtx:       ctx,
		rootCancel:    cancel,
		store:         st,
		kernelURL:     kURL,
		internalToken: tok,
		internalHTTP:  transport.NewH2CLoopbackClient(),
		pendingOffers: make(map[string]pendingOfferRecord),
		lastAutoPunch: make(map[string]int64),
	}
	h.engine = p2p.NewEngine(ctx, kURL, tok, p2p.EngineCallbacks{
		OnPeerConnected:   h.reportConnectedPeerToCoordinator,
		ForwardMeshStream: h.forwardInboundMeshStreamToCoordinator,
	})
	h.engine.SetInitialPacketSize(cur.InitialMaxPacketSize)

	if opts.DirectIdentity != nil {
		nID := opts.DirectNodeID
		if nID == "" {
			nID = "node-p2p-direct"
		}
		name := opts.DirectSelfName
		if name == "" {
			name = nID
		}
		h.mu.Lock()
		h.identity = opts.DirectIdentity
		h.nodeID = nID
		h.selfName = name
		h.mu.Unlock()
		if cur.Enabled {
			_ = h.engine.ConfigureIdentity(opts.DirectIdentity, nID, name, "p2p", cur.ListenPort)
		}
	}

	go h.backgroundLoop(ctx)
	return h, nil
}

func (h *Handler) Close() {
	if h.releaseLease != nil {
		h.releaseLease()
		h.releaseLease = nil
	}
	h.rootCancel()
	h.mu.Lock()
	for k, rec := range h.pendingOffers {
		if rec.unregPrePunch != nil {
			rec.unregPrePunch()
		}
		delete(h.pendingOffers, k)
	}
	h.mu.Unlock()
	h.engine.Close()
}

func (h *Handler) Engine() *p2p.Engine { return h.engine }

func (h *Handler) loomnetHTTPClient() *http.Client {
	if h.env.KernelURL != "" {
		return h.env.CapabilityClient("loomnet")
	}
	return transport.CapabilityHTTPClient(h.internalHTTP, "loomnet", h.internalToken, "builtin.loomnet-p2p")
}

func (h *Handler) coordinatorClient() loomnetv1connect.LoomNetCoordinatorServiceClient {
	if h.kernelURL == "" {
		return nil
	}
	return loomnetv1connect.NewLoomNetCoordinatorServiceClient(h.loomnetHTTPClient(), h.kernelURL, transport.DefaultConnectOptions()...)
}

func (h *Handler) hasIdentity() bool {
	h.mu.RLock()
	ok := h.identity != nil
	h.mu.RUnlock()
	return ok
}

func (h *Handler) syncIdentityFromCoordinator(ctx context.Context) bool {
	cli := h.coordinatorClient()
	if cli == nil {
		return h.hasIdentity()
	}
	sCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	res, err := cli.GetLocalTransportIdentity(sCtx, connect.NewRequest(&loomnetv1.GetLocalTransportIdentityRequest{ProviderId: "p2p"}))
	if err != nil {
		return h.hasIdentity()
	}
	id, err := loomwire.IdentityFromSeed(res.Msg.GetEd25519Seed(), res.Msg.GetNodeId(), res.Msg.GetCertDer())
	if err != nil {
		return h.hasIdentity()
	}
	h.mu.Lock()
	h.identity = id
	h.nodeID = res.Msg.GetNodeId()
	h.selfName = res.Msg.GetSelfName()
	h.selfRole = res.Msg.GetSelfRole()
	h.mu.Unlock()

	cur, _ := h.store.Get()
	if cur.Enabled {
		_ = h.engine.ConfigureIdentity(id, res.Msg.GetNodeId(), res.Msg.GetSelfName(), res.Msg.GetSelfRole(), cur.ListenPort)
	}
	h.engine.SyncTrustedPeers(protoPeersToP2p(res.Msg.GetTrustedPeers()), res.Msg.GetSelfName(), res.Msg.GetSelfRole())
	return true
}

func (h *Handler) backgroundLoop(ctx context.Context) {
	if h.syncIdentityFromCoordinator(ctx) {
		cur, _ := h.store.Get()
		if cur.Enabled && len(cur.StunServers) > 0 {
			h.engine.ProbeNAT(ctx, cur.StunServers, cur.EnableIPv6)
		}
	}

	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()
	var ticks int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ticks++
			h.gcExpiredOffers()
			h.mu.RLock()
			needID := h.identity == nil
			hasPendingOffers := len(h.pendingOffers) > 0
			h.mu.RUnlock()
			if needID || ticks%4 == 0 {
				_ = h.syncIdentityFromCoordinator(ctx)
			}
			cur, _ := h.store.Get()
			cached := h.engine.CachedNAT()
			unprobed := cached == nil ||
				cached.GetBehavior() == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UNSPECIFIED ||
				(ticks <= 3 && cached.GetBehavior() == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UDP_BLOCKED)
			if cur.Enabled && (unprobed || ticks%10 == 0) && len(cur.StunServers) > 0 && h.hasIdentity() {
				h.engine.ProbeNAT(ctx, cur.StunServers, cur.EnableIPv6)
			} else if cur.Enabled && hasPendingOffers && len(cur.StunServers) > 0 && h.hasIdentity() {
				// Keep NAT / UDP-ASSOCIATE public mapping warm every 12s across all configured witnesses while user exchanges Offer/Answer codes!
				h.engine.ProbeNAT(ctx, cur.StunServers, false)
			}
			if cur.Enabled && cur.AutoMeshDirectUpgrade {
				h.tryAutoUpgradeMeshPeers(ctx)
			}
		}
	}
}

func (h *Handler) gcExpiredOffers() {
	nowMs := time.Now().UnixMilli()
	h.mu.Lock()
	for sid, rec := range h.pendingOffers {
		if rec.expiresUnixMs < nowMs {
			if rec.unregPrePunch != nil {
				rec.unregPrePunch()
			}
			delete(h.pendingOffers, sid)
		}
	}
	h.mu.Unlock()
}

// tryAutoUpgradeMeshPeers automatically upgrades multi-hop `A - B - C` mesh paths into direct 1-hop P2P links via signed mesh signaling!
func (h *Handler) tryAutoUpgradeMeshPeers(ctx context.Context) {
	if h.kernelURL == "" {
		return
	}
	loomCli := loomnetv1connect.NewLoomNetServiceClient(h.loomnetHTTPClient(), h.kernelURL, transport.DefaultConnectOptions()...)
	fCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	res, err := loomCli.GetFleetSnapshot(fCtx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	cancel()
	if err != nil || res.Msg.GetSnapshot() == nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	for _, m := range res.Msg.GetSnapshot().GetMachines() {
		if m.GetIsSelf() || !m.GetOnline() || m.GetIsolated() {
			continue
		}
		if m.GetTransport() != loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH || m.GetHopCount() < 2 {
			continue
		}
		if conn, _ := h.engine.ActiveConn(m.GetId()); conn != nil {
			continue
		}
		h.mu.Lock()
		lastMs := h.lastAutoPunch[m.GetId()]
		if nowMs-lastMs < 60_000 {
			h.mu.Unlock()
			continue
		}
		h.lastAutoPunch[m.GetId()] = nowMs
		h.mu.Unlock()

		go func(peerID string) {
			pCtx, pCancel := context.WithTimeout(h.rootCtx, 10*time.Second)
			defer pCancel()
			_, _ = h.punchPeerViaMesh(pCtx, peerID)
		}(m.GetId())
	}
}

func (h *Handler) ensureFreshNAT(ctx context.Context) *loomnetp2pv1.NatProfile {
	cur, _ := h.store.Get()
	prof := h.engine.CachedNAT()
	if prof != nil &&
		prof.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UNSPECIFIED &&
		prof.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UDP_BLOCKED &&
		time.Now().UnixMilli()-prof.GetProbedAtUnixMs() < 30_000 {
		return prof
	}
	return h.engine.ProbeNAT(ctx, cur.StunServers, cur.EnableIPv6)
}

func (h *Handler) buildP2PSnapshot() *loomnetp2pv1.P2PSnapshot {
	cur, rev := h.store.Get()
	nowMs := time.Now().UnixMilli()
	port := h.engine.ListenPort()
	listenAddr := ""
	if port > 0 {
		listenAddr = fmt.Sprintf("0.0.0.0:%d", port)
	}
	prof := h.engine.CachedNAT()
	if prof == nil {
		cands, cg, v6, _ := p2p.CollectLocalP2PCandidates(port, cur.EnableIPv6)
		prof = &loomnetp2pv1.NatProfile{
			Behavior:         loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UNSPECIFIED,
			BehaviorLabel:    "待探测",
			CgnatDetected:    cg,
			Ipv6GuaAvailable: v6,
			LocalCandidates:  cands,
		}
	}
	h.mu.RLock()
	nID := h.nodeID
	h.mu.RUnlock()
	if nID == "" {
		nID = h.env.EffectiveNodeID()
	}

	return &loomnetp2pv1.P2PSnapshot{
		Resource: &commonv1.ResourceMeta{Revision: rev, UpdatedAtUnixMs: nowMs, NodeId: nID},
		Config: &loomnetp2pv1.P2PTransportConfig{
			Enabled:               cur.Enabled,
			ListenPort:            cur.ListenPort,
			StunServers:           slices.Clone(cur.StunServers),
			EnableIpv6:            cur.EnableIPv6,
			EnableBirthdayParadox: cur.EnableBirthdayParadox,
			BirthdaySocketBudget:  cur.BirthdaySocketBudget,
			AutoMeshDirectUpgrade: cur.AutoMeshDirectUpgrade,
			InitialMaxPacketSize:  cur.InitialMaxPacketSize,
		},
		NatProfile:           prof,
		ListenAddr:           listenAddr,
		Sessions:             h.engine.SessionsSnapshot(),
		HubSignalingReserved: true,
		DefaultStunServers:   slices.Clone(p2p.DefaultStunServers),
	}
}

func (h *Handler) GetP2PSnapshot(ctx context.Context, _ *connect.Request[loomnetp2pv1.GetP2PSnapshotRequest]) (*connect.Response[loomnetp2pv1.GetP2PSnapshotResponse], error) {
	h.mu.RLock()
	needSync := h.identity == nil
	h.mu.RUnlock()
	if needSync {
		_ = h.syncIdentityFromCoordinator(ctx)
	}
	return connect.NewResponse(&loomnetp2pv1.GetP2PSnapshotResponse{Snapshot: h.buildP2PSnapshot()}), nil
}

func (h *Handler) UpdateP2PConfig(ctx context.Context, req *connect.Request[loomnetp2pv1.UpdateP2PConfigRequest]) (*connect.Response[loomnetp2pv1.UpdateP2PConfigResponse], error) {
	in := req.Msg.GetConfig()
	if in == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("config is required"))
	}
	if in.GetListenPort() > 65535 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("listen_port must be 0..65535"))
	}
	budget := in.GetBirthdaySocketBudget()
	if budget == 0 {
		budget = 24
	} else if budget > 48 {
		budget = 48
	}
	pktSz := in.GetInitialMaxPacketSize()
	if pktSz < 1200 || pktSz > 1350 {
		pktSz = 1250
	}
	var stuns []string
	for _, raw := range in.GetStunServers() {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		canon, vErr := p2p.ValidateStunServerAddr(trimmed)
		if vErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
		}
		if !slices.Contains(stuns, canon) {
			stuns = append(stuns, canon)
		}
	}
	if len(stuns) == 0 {
		stuns = slices.Clone(p2p.DefaultStunServers)
	}

	updated, _, err := h.store.Update(0, func(_ persistedP2pConfig) (persistedP2pConfig, error) {
		return persistedP2pConfig{
			Enabled:               in.GetEnabled(),
			ListenPort:            in.GetListenPort(),
			StunServers:           stuns,
			EnableIPv6:            in.GetEnableIpv6(),
			EnableBirthdayParadox: in.GetEnableBirthdayParadox(),
			BirthdaySocketBudget:  budget,
			AutoMeshDirectUpgrade: in.GetAutoMeshDirectUpgrade(),
			InitialMaxPacketSize:  pktSz,
		}, nil
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	h.engine.SetInitialPacketSize(updated.InitialMaxPacketSize)
	if updated.Enabled {
		_ = h.syncIdentityFromCoordinator(ctx)
		_ = h.engine.Rebind(updated.ListenPort)
		h.engine.ProbeNAT(ctx, updated.StunServers, updated.EnableIPv6)
	} else {
		h.engine.Park()
	}
	return connect.NewResponse(&loomnetp2pv1.UpdateP2PConfigResponse{Snapshot: h.buildP2PSnapshot()}), nil
}

func (h *Handler) ProbeNatProfile(ctx context.Context, _ *connect.Request[loomnetp2pv1.ProbeNatProfileRequest]) (*connect.Response[loomnetp2pv1.ProbeNatProfileResponse], error) {
	_ = h.syncIdentityFromCoordinator(ctx)
	cur, _ := h.store.Get()
	prof := h.engine.ProbeNAT(ctx, cur.StunServers, cur.EnableIPv6)
	return connect.NewResponse(&loomnetp2pv1.ProbeNatProfileResponse{
		NatProfile: prof,
		Snapshot:   h.buildP2PSnapshot(),
	}), nil
}
