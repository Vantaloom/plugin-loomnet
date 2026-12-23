// Package service implements `LoomNetLanService` and `LoomTransportProviderService` for `builtin.loomnet-lan`.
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

	"vantaloom.dev/plugins/loomnet/lan/lan"
	"vantaloom.dev/plugins/loomnet/portmap"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	loomnetlanv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_lan/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_lan/v1/loomnet_lanv1connect"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

type persistedLanConfig struct {
	Enabled                  bool   `json:"enabled"`
	ListenPort               uint32 `json:"listenPort"`
	MulticastDiscovery       bool   `json:"multicastDiscovery"`
	SubnetBroadcastDiscovery bool   `json:"subnetBroadcastDiscovery"`
	IPv6Discovery            bool   `json:"ipv6Discovery"`
	AutoConnectTrusted       bool   `json:"autoConnectTrusted"`
	UpnpNatPmpEnabled        bool   `json:"upnpNatPmpEnabled"`
	PublicAdvertiseHostPort  string `json:"publicAdvertiseHostPort"`
}

func defaultPersistedLanConfig() persistedLanConfig {
	return persistedLanConfig{
		Enabled:                  true,
		ListenPort:               0,
		MulticastDiscovery:       true,
		SubnetBroadcastDiscovery: true,
		IPv6Discovery:            true,
		AutoConnectTrusted:       true,
		UpnpNatPmpEnabled:        false,
	}
}

type Options struct {
	Env                 plugin.RuntimeEnv
	KernelURL           string
	InternalToken       string
	DiscoveryPort       int
	ExtraDiscoveryAddrs []string
	PortMapperOpts      portmap.Options
	// DirectIdentity allows standalone unit testing without a running Kernel supervisor.
	DirectIdentity *loomwire.Identity
	DirectNodeID   string
	DirectSelfName string
}

type Handler struct {
	loomnet_lanv1connect.UnimplementedLoomNetLanServiceHandler
	loomnetv1connect.UnimplementedLoomTransportProviderServiceHandler

	env           plugin.RuntimeEnv
	releaseLease  func()
	rootCtx       context.Context
	rootCancel    context.CancelFunc
	store         *config.Store[persistedLanConfig]
	kernelURL     string
	internalToken string
	internalHTTP  *http.Client

	quicNode   *lan.QuicNode
	discovery  *lan.DiscoveryEngine
	portMapper *portmap.Mapper

	mu          sync.RWMutex
	identity    *loomwire.Identity
	nodeID      string
	selfName    string
	selfRole    string
	autoDialing map[string]int64 // spkiLower -> lastDialAttemptMs
}

func NewHandler(parentCtx context.Context, dataRoot string, opts Options) (*Handler, error) {
	st, err := config.LoadStore(filepath.Join(dataRoot, "config", "loomnet-lan.json"), defaultPersistedLanConfig())
	if err != nil {
		return nil, err
	}
	cur, _ := st.Get()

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
		releaseLease:  opts.Env.StayAwake("loomnet.transport.lan"),
		rootCtx:       ctx,
		rootCancel:    cancel,
		store:         st,
		kernelURL:     kURL,
		internalToken: tok,
		internalHTTP:  transport.NewH2CLoopbackClient(),
		portMapper:    portmap.New(opts.PortMapperOpts),
		autoDialing:   make(map[string]int64),
	}

	h.quicNode = lan.NewQuicNode(ctx, kURL, tok, lan.QuicNodeCallbacks{
		RedeemCoordinatorToken: h.redeemTokenViaCoordinator,
		OnPeerConnected:        h.reportConnectedPeerToCoordinator,
		ForwardMeshStream:      h.forwardInboundMeshStreamToCoordinator,
	})
	h.discovery = lan.NewDiscoveryEngine(ctx, lan.DiscoveryConfig{
		Port:             opts.DiscoveryPort,
		Multicast:        cur.MulticastDiscovery,
		SubnetBroadcast:  cur.SubnetBroadcastDiscovery,
		IPv6:             cur.IPv6Discovery,
		ExtraTargets:     opts.ExtraDiscoveryAddrs,
		OnVerifiedBeacon: h.onVerifiedBeacon,
	})

	if opts.DirectIdentity != nil {
		nID := opts.DirectNodeID
		if nID == "" {
			nID = "node-lan-direct"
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
			_ = h.quicNode.ConfigureIdentity(opts.DirectIdentity, nID, name, "lan", cur.ListenPort)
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
	h.portMapper.Release()
	h.discovery.Close()
	h.quicNode.Close()
}

func (h *Handler) DiscoveryTxAddr4() string { return h.discovery.TxLocalAddr4() }
func (h *Handler) UpdateExtraDiscoveryTargets(targets []string) {
	cur, _ := h.store.Get()
	h.discovery.UpdateConfig(cur.MulticastDiscovery, cur.SubnetBroadcastDiscovery, cur.IPv6Discovery, targets)
}

func (h *Handler) coordinatorClient() loomnetv1connect.LoomNetCoordinatorServiceClient {
	if h.kernelURL == "" {
		return nil
	}
	var hc *http.Client
	if h.env.KernelURL != "" {
		hc = h.env.CapabilityClient("loomnet")
	} else {
		hc = transport.CapabilityHTTPClient(h.internalHTTP, "loomnet", h.internalToken, "builtin.loomnet-lan")
	}
	return loomnetv1connect.NewLoomNetCoordinatorServiceClient(hc, h.kernelURL, transport.DefaultConnectOptions()...)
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
	res, err := cli.GetLocalTransportIdentity(sCtx, connect.NewRequest(&loomnetv1.GetLocalTransportIdentityRequest{}))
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
		_ = h.quicNode.ConfigureIdentity(id, res.Msg.GetNodeId(), res.Msg.GetSelfName(), res.Msg.GetSelfRole(), cur.ListenPort)
	}
	h.quicNode.SyncTrustedPeers(protoPeersToLan(res.Msg.GetTrustedPeers()), res.Msg.GetSelfName(), res.Msg.GetSelfRole())
	return true
}

func (h *Handler) backgroundLoop(ctx context.Context) {
	_ = h.syncIdentityFromCoordinator(ctx)
	h.announceOnce()
	h.refreshPortMapIfEnabled(ctx)

	ticker := time.NewTicker(6 * time.Second)
	defer ticker.Stop()
	var ticks int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ticks++
			h.mu.RLock()
			needID := h.identity == nil
			h.mu.RUnlock()
			if needID || ticks%5 == 0 {
				_ = h.syncIdentityFromCoordinator(ctx)
			}
			h.announceOnce()
			if ticks%30 == 0 {
				h.refreshPortMapIfEnabled(ctx)
			}
		}
	}
}

func (h *Handler) announceOnce() {
	cur, _ := h.store.Get()
	if !cur.Enabled {
		return
	}
	h.mu.RLock()
	id, nID, name, role := h.identity, h.nodeID, h.selfName, h.selfRole
	h.mu.RUnlock()
	port := h.quicNode.ListenPort()
	if id == nil || port == 0 {
		return
	}
	eps := h.advertisedEndpoints(cur, port)
	h.discovery.Announce(id, nID, name, role, port, eps)
}

func (h *Handler) refreshPortMapIfEnabled(ctx context.Context) {
	cur, _ := h.store.Get()
	if !cur.Enabled || !cur.UpnpNatPmpEnabled {
		return
	}
	port := h.quicNode.ListenPort()
	if port > 0 && port <= 65535 {
		h.portMapper.AcquireOrRenew(ctx, uint16(port), uint16(port))
	}
}

func (h *Handler) advertisedEndpoints(cur persistedLanConfig, port uint32) []string {
	eps := lan.CollectLocalEndpoints(port)
	if pm := h.portMapper.State(); pm.Active && pm.ExternalIP != "" && pm.ExternalPort > 0 {
		mapped := fmt.Sprintf("%s:%d", pm.ExternalIP, pm.ExternalPort)
		if !slices.Contains(eps, mapped) {
			eps = append([]string{mapped}, eps...)
		}
	}
	if pub := strings.TrimSpace(cur.PublicAdvertiseHostPort); pub != "" && !slices.Contains(eps, pub) {
		eps = append([]string{pub}, eps...)
	}
	return eps
}

func (h *Handler) onVerifiedBeacon(entry lan.DiscoveredEntry) {
	cur, _ := h.store.Get()
	if !cur.Enabled || !cur.AutoConnectTrusted || len(entry.Endpoints) == 0 {
		return
	}
	h.mu.RLock()
	selfSPKI := ""
	if h.identity != nil {
		selfSPKI = h.identity.SPKIFingerprint
	}
	h.mu.RUnlock()
	if strings.EqualFold(entry.SPKI, selfSPKI) {
		return
	}
	trusted, ok := h.quicNode.TrustedPeerBySPKI(entry.SPKI)
	if !ok || trusted.Isolated {
		return
	}
	if connected, _ := h.quicNode.IsConnected(trusted.ID); connected {
		return
	}

	nowMs := time.Now().UnixMilli()
	h.mu.Lock()
	if nowMs-h.autoDialing[entry.SPKI] < 3000 {
		h.mu.Unlock()
		return
	}
	h.autoDialing[entry.SPKI] = nowMs
	h.mu.Unlock()

	go func(peer lan.TrustedPeer, eps []string) {
		for _, ep := range eps {
			if _, _, err := h.quicNode.ConnectOrPair(h.rootCtx, ep, peer.SPKI, "", "", ""); err == nil {
				return
			}
		}
	}(trusted, slices.Clone(entry.Endpoints))
}

func (h *Handler) buildLanSnapshot() *loomnetlanv1.LanSnapshot {
	cur, rev := h.store.Get()
	nowMs := time.Now().UnixMilli()
	port := h.quicNode.ListenPort()
	eps := h.advertisedEndpoints(cur, port)
	listenAddr := ""
	if len(eps) > 0 {
		listenAddr = eps[0]
	}
	pm := h.portMapper.State()

	h.mu.RLock()
	selfSPKI := ""
	nID := h.nodeID
	if h.identity != nil {
		selfSPKI = h.identity.SPKIFingerprint
	}
	h.mu.RUnlock()
	if nID == "" {
		nID = h.env.EffectiveNodeID()
	}

	discovered := h.discovery.Snapshot(selfSPKI, nowMs)
	peersOut := make([]*loomnetlanv1.LanDiscoveredPeer, 0, len(discovered))
	for _, d := range discovered {
		tp, trusted := h.quicNode.TrustedPeerBySPKI(d.SPKI)
		var connected bool
		var rtt uint32
		if trusted {
			connected, rtt = h.quicNode.IsConnected(tp.ID)
		}
		peersOut = append(peersOut, &loomnetlanv1.LanDiscoveredPeer{
			NodeId:            d.NodeID,
			Name:              d.Name,
			Role:              d.Role,
			Os:                d.OS,
			SpkiFingerprint:   d.SPKI,
			Endpoints:         slices.Clone(d.Endpoints),
			InterfaceName:     d.InterfaceName,
			RttMs:             rtt,
			AlreadyTrusted:    trusted,
			Connected:         connected,
			SignatureVerified: d.SignatureVerified,
			LastSeenUnixMs:    d.LastSeenUnixMs,
		})
	}

	return &loomnetlanv1.LanSnapshot{
		Resource: &commonv1.ResourceMeta{Revision: rev, UpdatedAtUnixMs: nowMs, NodeId: nID},
		Config: &loomnetlanv1.LanTransportConfig{
			Enabled:                  cur.Enabled,
			ListenPort:               cur.ListenPort,
			MulticastDiscovery:       cur.MulticastDiscovery,
			SubnetBroadcastDiscovery: cur.SubnetBroadcastDiscovery,
			Ipv6Discovery:            cur.IPv6Discovery,
			AutoConnectTrusted:       cur.AutoConnectTrusted,
			UpnpNatPmpEnabled:        cur.UpnpNatPmpEnabled,
			PublicAdvertiseHostPort:  cur.PublicAdvertiseHostPort,
		},
		PortMapping: &loomnetlanv1.LanPortMappingStatus{
			Active:             pm.Active,
			Protocol:           pm.Protocol,
			ExternalIp:         pm.ExternalIP,
			ExternalPort:       pm.ExternalPort,
			LeaseExpiresUnixMs: pm.LeaseExpiresUnixMs,
			LastError:          pm.LastError,
		},
		ListenAddr:      listenAddr,
		LocalEndpoints:  eps,
		DiscoveredPeers: peersOut,
		HubAuthReserved: true,
	}
}

func (h *Handler) GetLanSnapshot(ctx context.Context, _ *connect.Request[loomnetlanv1.GetLanSnapshotRequest]) (*connect.Response[loomnetlanv1.GetLanSnapshotResponse], error) {
	h.mu.RLock()
	needSync := h.identity == nil
	h.mu.RUnlock()
	if needSync {
		_ = h.syncIdentityFromCoordinator(ctx)
	}
	return connect.NewResponse(&loomnetlanv1.GetLanSnapshotResponse{Snapshot: h.buildLanSnapshot()}), nil
}

func (h *Handler) UpdateLanConfig(ctx context.Context, req *connect.Request[loomnetlanv1.UpdateLanConfigRequest]) (*connect.Response[loomnetlanv1.UpdateLanConfigResponse], error) {
	in := req.Msg.GetConfig()
	if in == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("config is required"))
	}
	if in.GetListenPort() > 65535 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("listen_port must be 0..65535"))
	}
	updated, _, err := h.store.Update(0, func(s persistedLanConfig) (persistedLanConfig, error) {
		return persistedLanConfig{
			Enabled:                  in.GetEnabled(),
			ListenPort:               in.GetListenPort(),
			MulticastDiscovery:       in.GetMulticastDiscovery(),
			SubnetBroadcastDiscovery: in.GetSubnetBroadcastDiscovery(),
			IPv6Discovery:            in.GetIpv6Discovery(),
			AutoConnectTrusted:       in.GetAutoConnectTrusted(),
			UpnpNatPmpEnabled:        in.GetUpnpNatPmpEnabled(),
			PublicAdvertiseHostPort:  strings.TrimSpace(in.GetPublicAdvertiseHostPort()),
		}, nil
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	h.discovery.UpdateConfig(updated.MulticastDiscovery, updated.SubnetBroadcastDiscovery, updated.IPv6Discovery, nil)
	if updated.Enabled {
		_ = h.syncIdentityFromCoordinator(ctx)
		_ = h.quicNode.Rebind(updated.ListenPort)
		if updated.UpnpNatPmpEnabled {
			go h.refreshPortMapIfEnabled(h.rootCtx)
		} else {
			h.portMapper.Release()
		}
		h.announceOnce()
	} else {
		h.discovery.UpdateConfig(false, false, false, nil)
		h.portMapper.Release()
		h.quicNode.Park()
	}
	return connect.NewResponse(&loomnetlanv1.UpdateLanConfigResponse{Snapshot: h.buildLanSnapshot()}), nil
}

func (h *Handler) ScanLanNow(_ context.Context, _ *connect.Request[loomnetlanv1.ScanLanNowRequest]) (*connect.Response[loomnetlanv1.ScanLanNowResponse], error) {
	h.announceOnce()
	return connect.NewResponse(&loomnetlanv1.ScanLanNowResponse{Snapshot: h.buildLanSnapshot()}), nil
}
