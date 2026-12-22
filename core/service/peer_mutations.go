package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	accountv1 "vantaloom.dev/proto/gen/vantaloom/plugins/account/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/account/v1/accountv1connect"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

const defaultPairingTicketTTL = 10 * time.Minute

func (h *Handler) UpdateLocalNodeProfile(
	_ context.Context,
	req *connect.Request[loomnetv1.UpdateLocalNodeProfileRequest],
) (*connect.Response[loomnetv1.UpdateLocalNodeProfileResponse], error) {
	name := strings.TrimSpace(req.Msg.GetName())
	role := strings.TrimSpace(req.Msg.GetRole())
	if name == "" && role == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("name or role is required"))
	}
	targetID := strings.TrimSpace(req.Msg.GetMachineId())
	cur, _ := h.store.Get()

	if targetID == "" || node.IsLocal(targetID, cur.NodeID) {
		updated, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
			if name != "" {
				s.SelfName = name
			}
			if role != "" {
				s.SelfRole = role
			}
			return s, nil
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		h.meshNode.UpdateSelfMeta(updated.SelfName, updated.SelfRole)
		h.publishFleetTopic()
		return connect.NewResponse(&loomnetv1.UpdateLocalNodeProfileResponse{Snapshot: h.buildSnapshot()}), nil
	}

	var matchedPeer *mesh.PeerTrust
	_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		idx := slices.IndexFunc(s.Peers, func(p mesh.PeerTrust) bool { return p.ID == targetID })
		if idx < 0 {
			return s, fmt.Errorf("peer machine %q not found", targetID)
		}
		p := s.Peers[idx]
		if name != "" {
			p.Name = name
		}
		if role != "" {
			p.Role = role
		}
		s.Peers[idx] = p
		matchedPeer = &p
		return s, nil
	})
	if err != nil {
		if matchedPeer == nil {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	h.meshNode.UpsertTrustedPeer(*matchedPeer)
	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.UpdateLocalNodeProfileResponse{Snapshot: h.buildSnapshot()}), nil
}

func (h *Handler) UpdateDirectIngress(
	_ context.Context,
	req *connect.Request[loomnetv1.UpdateDirectIngressRequest],
) (*connect.Response[loomnetv1.UpdateDirectIngressResponse], error) {
	cfg := req.Msg.GetConfig()
	if cfg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("direct ingress config is required"))
	}
	if cfg.GetListenPort() > 65535 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("listen_port must be <= 65535"))
	}
	pubHP := strings.TrimSpace(cfg.GetPublicHostPort())
	if pubHP != "" {
		if _, _, err := net.SplitHostPort(pubHP); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid public_host_port %q: %w", pubHP, err))
		}
	}

	cur, _ := h.store.Get()
	if cfg.GetListenPort() != cur.Direct.ListenPort {
		if err := h.meshNode.RebindListener(cfg.GetListenPort()); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("rebind QUIC listener on port %d: %w", cfg.GetListenPort(), err))
		}
	}

	if _, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		s.Direct = persistedDirectConfig{
			Enabled:           cfg.GetEnabled(),
			PublicHostPort:    pubHP,
			ListenPort:        cfg.GetListenPort(),
			AllowLANDiscovery: cfg.GetAllowLanDiscovery(),
			AllowHubRelay:     cfg.GetAllowHubRelay(),
		}
		return s, nil
	}); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.UpdateDirectIngressResponse{Snapshot: h.buildSnapshot()}), nil
}

func (h *Handler) ProbeDirectIngress(
	ctx context.Context,
	req *connect.Request[loomnetv1.ProbeDirectIngressRequest],
) (*connect.Response[loomnetv1.ProbeDirectIngressResponse], error) {
	hostPort := strings.TrimSpace(req.Msg.GetHostPort())
	if hostPort == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("host_port is required"))
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid host_port %q: %w", hostPort, err))
	}
	rep, rtt, err := h.meshNode.ProbeEndpoint(ctx, hostPort, "")
	if err != nil {
		return connect.NewResponse(&loomnetv1.ProbeDirectIngressResponse{
			Reachable:    false,
			ErrorMessage: err.Error(),
		}), nil
	}
	return connect.NewResponse(&loomnetv1.ProbeDirectIngressResponse{
		Reachable:    true,
		RttMs:        rtt,
		RemoteNodeId: rep.NodeID,
		RemoteSpki:   rep.SPKI,
	}), nil
}

func (h *Handler) GeneratePairingTicket(
	_ context.Context,
	req *connect.Request[loomnetv1.GeneratePairingTicketRequest],
) (*connect.Response[loomnetv1.GeneratePairingTicketResponse], error) {
	addr := strings.TrimSpace(req.Msg.GetAdvertiseAddr())
	if addr == "" {
		cur, _ := h.store.Get()
		if cur.Direct.Enabled && strings.TrimSpace(cur.Direct.PublicHostPort) != "" {
			addr = strings.TrimSpace(cur.Direct.PublicHostPort)
		}
		if addr == "" {
			addr = h.meshNode.ListenAddr()
		}
		if addr == "" {
			addr = h.meshNode.LocalLoopbackAddr()
		}
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid advertise_addr %q: %w", addr, err))
	}

	secret, expMs := h.meshNode.IssuePairSecret(defaultPairingTicketTTL)
	u := &url.URL{
		Scheme: "vtl-peer",
		Host:   addr,
	}
	q := u.Query()
	q.Set("spki", h.identity.SPKIFingerprint)
	q.Set("token", secret)
	u.RawQuery = q.Encode()

	return connect.NewResponse(&loomnetv1.GeneratePairingTicketResponse{
		Ticket:          u.String(),
		QuicListenAddr:  addr,
		SpkiFingerprint: h.identity.SPKIFingerprint,
		ExpiresAtUnixMs: expMs,
	}), nil
}

func parsePairingTicketURI(raw string) (hostPort, spki, token string, err error) {
	u, parseErr := url.Parse(strings.TrimSpace(raw))
	if parseErr != nil || u.Scheme != "vtl-peer" || u.Host == "" {
		return "", "", "", errors.New("ticket must be a vtl-peer://<host:port>?spki=<64hex>&token=<secret> URI")
	}
	if _, _, splitErr := net.SplitHostPort(u.Host); splitErr != nil {
		return "", "", "", fmt.Errorf("invalid ticket endpoint %q: %w", u.Host, splitErr)
	}
	spki = strings.ToLower(strings.TrimSpace(u.Query().Get("spki")))
	if len(spki) != 64 {
		return "", "", "", errors.New("ticket missing 64-hex spki fingerprint")
	}
	if _, hexErr := hex.DecodeString(spki); hexErr != nil {
		return "", "", "", errors.New("ticket spki fingerprint is not valid hex")
	}
	token = strings.TrimSpace(u.Query().Get("token"))
	if token == "" {
		return "", "", "", errors.New("ticket missing secret token")
	}
	return u.Host, spki, token, nil
}

func (h *Handler) ConnectPeerTicket(
	ctx context.Context,
	req *connect.Request[loomnetv1.ConnectPeerTicketRequest],
) (*connect.Response[loomnetv1.ConnectPeerTicketResponse], error) {
	hostPort, spki, token, err := parsePairingTicketURI(req.Msg.GetTicket())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if strings.EqualFold(spki, h.identity.SPKIFingerprint) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("cannot pair node with itself"))
	}

	paired, rtt, err := h.meshNode.RedeemTicket(ctx, hostPort, spki, token, req.Msg.GetCustomName())
	if err != nil {
		if errors.Is(err, mesh.ErrPeerSPKIConflict) || strings.Contains(err.Error(), "invalid or expired") {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}

	canonical, uErr := h.persistVerifiedPeer(*paired)
	if uErr != nil {
		if errors.Is(uErr, mesh.ErrPeerSPKIConflict) {
			return nil, connect.NewError(connect.CodePermissionDenied, uErr)
		}
		return nil, connect.NewError(connect.CodeInternal, uErr)
	}
	h.probeMu.Lock()
	h.probeCache[canonical.ID] = cachedPeerProbe{online: true, rttMs: rtt, probedAtUnixMs: time.Now().UnixMilli()}
	h.probeMu.Unlock()
	h.routeBook.RecordSample(canonical.ID, "direct", true, rtt, 0, 0, time.Now().UnixMilli())
	h.syncTrustedPeersToTransportsAsync()
	go h.meshNode.BroadcastTopologyGossip(h.rootCtx, h.meshNode.AllDirectNeighbors())

	h.publishFleetTopic()
	snap := h.buildSnapshot()
	var peerNode *loomnetv1.LoomMachineNode
	for _, m := range snap.GetMachines() {
		if m.GetId() == canonical.ID {
			peerNode = m
			break
		}
	}
	return connect.NewResponse(&loomnetv1.ConnectPeerTicketResponse{
		Ok:       true,
		Peer:     peerNode,
		Snapshot: snap,
	}), nil
}

func (h *Handler) RemovePeerMachine(
	_ context.Context,
	req *connect.Request[loomnetv1.RemovePeerMachineRequest],
) (*connect.Response[loomnetv1.RemovePeerMachineResponse], error) {
	id := strings.TrimSpace(req.Msg.GetMachineId())
	cur, _ := h.store.Get()
	if id == "" || node.IsLocal(id, cur.NodeID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid remote machine_id is required"))
	}
	removed := false
	_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		idx := slices.IndexFunc(s.Peers, func(p mesh.PeerTrust) bool { return p.ID == id })
		if idx < 0 {
			return s, fmt.Errorf("peer machine %q not found", id)
		}
		next := slices.Clone(s.Peers)
		s.Peers = slices.Delete(next, idx, idx+1)
		removed = true
		return s, nil
	})
	if err != nil {
		if !removed {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	h.meshNode.RemoveTrustedPeer(id)
	h.probeMu.Lock()
	delete(h.probeCache, id)
	h.probeMu.Unlock()
	h.syncTrustedPeersToTransportsAsync()

	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.RemovePeerMachineResponse{Snapshot: h.buildSnapshot()}), nil
}

func (h *Handler) SetMachineIsolation(
	_ context.Context,
	req *connect.Request[loomnetv1.SetMachineIsolationRequest],
) (*connect.Response[loomnetv1.SetMachineIsolationResponse], error) {
	id := strings.TrimSpace(req.Msg.GetMachineId())
	cur, _ := h.store.Get()
	if id == "" || node.IsLocal(id, cur.NodeID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid remote machine_id is required"))
	}
	var updatedPeer *mesh.PeerTrust
	_, _, err := h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		idx := slices.IndexFunc(s.Peers, func(p mesh.PeerTrust) bool { return p.ID == id })
		if idx < 0 {
			return s, fmt.Errorf("peer machine %q not found", id)
		}
		next := slices.Clone(s.Peers)
		p := next[idx]
		p.Isolated = req.Msg.GetIsolated()
		next[idx] = p
		s.Peers = next
		updatedPeer = &p
		return s, nil
	})
	if err != nil {
		if updatedPeer == nil {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	h.meshNode.UpsertTrustedPeer(*updatedPeer)
	h.syncTrustedPeersToTransportsAsync()
	if req.Msg.GetIsolated() {
		h.probeMu.Lock()
		delete(h.probeCache, id)
		h.probeMu.Unlock()
	} else {
		h.triggerAsyncProbe(*updatedPeer)
	}
	h.publishFleetTopic()
	return connect.NewResponse(&loomnetv1.SetMachineIsolationResponse{Snapshot: h.buildSnapshot()}), nil
}

func (h *Handler) publishFleetTopic() {
	if h.kernelURL == "" || h.internalToken == "" {
		return
	}
	snap := h.buildSnapshot()
	onlineCount := 0
	fleetMachines := make([]map[string]any, 0, len(snap.Machines))
	for _, m := range snap.Machines {
		if m.Online {
			onlineCount++
		}
		trWire, _ := transportLabel(m.Transport)
		item := map[string]any{
			"id": m.Id, "name": m.Name, "role": m.Role, "os": m.Os,
			"isSelf": m.IsSelf, "online": m.Online, "transport": trWire, "statusText": m.StatusText,
			"routePreference": m.RoutePreference, "activeRouteId": m.ActiveRouteId,
			"hopCount": m.HopCount, "activePathNames": m.ActivePathNames,
		}
		if m.LatencyMs > 0 {
			item["latencyMs"] = m.LatencyMs
		}
		if tf := m.GetTraffic(); tf != nil {
			item["traffic"] = map[string]any{
				"txBytes":       tf.GetTxBytes(),
				"rxBytes":       tf.GetRxBytes(),
				"txBytesPerSec": tf.GetTxBytesPerSec(),
				"rxBytesPerSec": tf.GetRxBytesPerSec(),
				"activeStreams": tf.GetActiveStreams(),
				"totalStreams":  tf.GetTotalStreams(),
				"errorCount":    tf.GetErrorCount(),
			}
		}
		fleetMachines = append(fleetMachines, item)
	}
	lastCheckedISO := time.Now().UTC().Format(time.RFC3339)
	if snap.Hub.LastCheckedUnixMs > 0 {
		lastCheckedISO = time.UnixMilli(snap.Hub.LastCheckedUnixMs).UTC().Format(time.RFC3339)
	}
	fleetTfMap := map[string]any{}
	if ft := snap.GetFleetTraffic(); ft != nil {
		fleetTfMap = map[string]any{
			"txBytes":       ft.GetTxBytes(),
			"rxBytes":       ft.GetRxBytes(),
			"txBytesPerSec": ft.GetTxBytesPerSec(),
			"rxBytesPerSec": ft.GetRxBytesPerSec(),
			"activeStreams": ft.GetActiveStreams(),
			"totalStreams":  ft.GetTotalStreams(),
			"errorCount":    ft.GetErrorCount(),
		}
	}
	topicData := map[string]any{
		"hub": map[string]any{
			"loggedIn": snap.Hub.LoggedIn, "connected": snap.Hub.Connected,
			"overlay": snap.Hub.OverlayActive, "lastCheckedAt": lastCheckedISO, "lastError": snap.Hub.LastError,
		},
		"totals":       map[string]any{"online": onlineCount, "machines": len(fleetMachines)},
		"machines":     fleetMachines,
		"fleetTraffic": fleetTfMap,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	env := h.env
	if env.KernelURL == "" || env.InternalToken == "" {
		env = plugin.RuntimeEnv{PluginID: "builtin.loomnet", KernelURL: h.kernelURL, InternalToken: h.internalToken, BaseClient: h.hubHTTP}
	}
	_ = env.PublishTopic(ctx, "loomnet.fleet", topicData)
}

func (h *Handler) resolveHubAuth(ctx context.Context) (bool, string) {
	if h.kernelURL == "" || h.internalToken == "" {
		return false, ""
	}
	capHC := transport.CapabilityHTTPClient(h.hubHTTP, "account", h.internalToken, "builtin.loomnet")
	accCli := accountv1connect.NewAccountServiceClient(capHC, h.kernelURL, transport.DefaultConnectOptions()...)
	req := connect.NewRequest(&accountv1.ResolveInternalHubTokenRequest{})
	req.Header().Set("X-Vantaloom-Internal-Token", h.internalToken)
	res, err := accCli.ResolveInternalHubToken(ctx, req)
	if err != nil {
		return false, ""
	}
	return res.Msg.SignedIn, strings.TrimRight(res.Msg.HubEndpoint, "/")
}
