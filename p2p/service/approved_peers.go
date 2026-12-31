package service

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/transport"
)

const (
	punchWindow   = 15 * time.Second // 两边同时打洞的时间
	punchAttempt  = 32 * time.Second // 加上探测网络和交换地址
	punchRetry    = 12 * time.Second // 没打成洞（对方不在线等）时多久再试
	punchRetryMax = 10 * time.Minute // 打过却不通时，间隔最多拉到这么长
)

// punchState 是和一台批准过的设备自动直连的进度。
type punchState struct {
	outboundFirst *p2p.RetryTarget
	busy          bool
	failures      int // 连续几次打过却不通
	next          time.Time
	network       string // 上次打洞时本机的网络，换了网络就马上重试
	problem       error  // 最近一次没连上的原因，带编号
}

// connectApprovedPeers 给每条批准过、还没有直达线路的连线打洞。
func (h *Handler) connectApprovedPeers(ctx context.Context) {
	if h.kernelURL == "" || !h.hasIdentity() {
		return
	}
	loomCli := loomnetv1connect.NewLoomNetServiceClient(h.loomnetHTTPClient(), h.kernelURL, transport.DefaultConnectOptions()...)
	fCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	res, err := loomCli.GetFleetSnapshot(fCtx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
	cancel()
	if err != nil {
		return // 核心插件还没有起来，下一轮再看
	}
	network := mappingKey(h.engine.CachedNAT())
	preference := map[string]string{}
	for _, m := range res.Msg.GetSnapshot().GetMachines() {
		preference[m.GetId()] = m.GetRoutePreference()
	}
	wanted := map[string]bool{}
	for _, edge := range res.Msg.GetSnapshot().GetOutboundEdges() {
		id := edge.GetToNodeId()
		if conn, _ := h.engine.ActiveConn(id); conn != nil || !wantsPunch(edge, preference[id]) {
			continue
		}
		wanted[id] = true
		if h.beginPunch(id, network, false) {
			go func() {
				_, _ = h.connectPeer(h.rootCtx, id, false) // 结果记在 punchState 里
			}()
		}
	}
	h.mu.Lock()
	for id, state := range h.punches {
		if !wanted[id] && !state.busy {
			delete(h.punches, id)
		}
	}
	h.mu.Unlock()
}

func mappingKey(prof *loomnetp2pv1.NatProfile) string {
	if prof.GetMappedIpv4() == "" || prof.GetMappedPort() == 0 {
		return ""
	}
	return net.JoinHostPort(prof.GetMappedIpv4(), strconv.Itoa(int(prof.GetMappedPort())))
}

// 自动重试、Hub 唤起和手动打洞共用同一台设备的在途标记。
func (h *Handler) beginPunch(id, network string, retry bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	state := h.punches[id]
	if state == nil {
		state = &punchState{}
		h.punches[id] = state
	}
	if state.busy || (!retry && state.network == network && time.Now().Before(state.next)) {
		return false
	}
	state.busy = true
	if state.network != network {
		state.outboundFirst = nil
	}
	if retry || state.network != network {
		state.failures = 0
		state.problem = nil
	}
	state.network = network
	return true
}

// wantsPunch 说这条连线要不要打洞：有别的直达线路就不用，除非用户指定了走直接打洞。
func wantsPunch(edge *loomnetv1.LoomDirectionalEdge, preference string) bool {
	if edge.GetAuthState() != loomnetv1.LoomEdgeAuthState_LOOM_EDGE_AUTH_STATE_GRANTED {
		return false
	}
	direct := edge.GetConnected() && len(edge.GetViaHopNodeIds()) == 0 && edge.GetTransport() != loomnetv1.LoomTransportKind_LOOM_TRANSPORT_KIND_MESH
	return !direct || preference == loomwire.RoutePrefP2P
}

// connectPeer 打一次洞并记下结果。
func (h *Handler) connectPeer(ctx context.Context, id string, manual bool) (*p2p.PunchResult, error) {
	ctx, cancel := context.WithTimeout(ctx, punchAttempt)
	defer cancel()
	attempt := h.startAttempt(id, false, manual)
	res, punched, err := h.punchPeer(ctx, id, attempt, manual)
	attempt.Finish(res, err)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		delete(h.punches, id)
		return res, nil
	}
	state := h.punches[id]
	if state == nil {
		state = &punchState{}
		h.punches[id] = state
	}
	state.busy, state.problem = false, err
	wait := punchRetry
	if punched {
		state.failures++
		wait = min(30*time.Second<<min(state.failures-1, 5), punchRetryMax)
		if state.outboundFirst.Valid() {
			// Recheck the route and grant while the signed mapping is fresh.
			wait = 0
			h.wakeAutoConnect()
		}
	} else {
		state.failures = 0
	}
	state.next = time.Now().Add(wait)
	return nil, err
}

// 一次打洞持续 15 秒，下一轮不能继续广播上次失败时的旧映射。
// 允许同一批设备共用刚测完的结果，主动重试则立刻重新测量。
func (h *Handler) punchProfile(ctx context.Context, attempt *p2p.Attempt, manual bool) *loomnetp2pv1.NatProfile {
	previous := h.engine.CachedNAT()
	var prof *loomnetp2pv1.NatProfile
	if manual || time.Now().UnixMilli()-previous.GetProbedAtUnixMs() >= 10_000 {
		cur, _ := h.store.Get()
		prof = h.engine.ProbeNAT(ctx, cur.StunServers, cur.EnableIPv6)
	} else {
		prof = h.ensureFreshNAT(ctx)
	}
	old, current := mappingKey(previous), mappingKey(prof)
	attempt.Mapping(prof, old != "" && current != "" && old != current)
	return prof
}

func (h *Handler) punchPeer(ctx context.Context, id string, attempt *p2p.Attempt, manual bool) (res *p2p.PunchResult, punched bool, err error) {
	attempt.Stage("queue")
	select {
	case h.punchSlots <- struct{}{}:
		defer func() { <-h.punchSlots }()
	case <-ctx.Done():
		return nil, false, reason.New(reason.DirectFailed, "前面还有别的设备在连")
	}
	attempt.Stage("coordinator")
	cli := h.coordinatorClient()
	if cli == nil || !h.syncIdentityFromCoordinator(ctx) {
		return nil, false, reason.New(reason.DirectFailed, "多机互联插件没有运行")
	}
	attempt.Stage("authorization")
	peer, ok := h.engine.TrustedPeerByID(id)
	if !ok || !peer.OutboundAllowed() {
		return nil, false, reason.New(reason.AuthPending, "")
	}
	h.mu.Lock()
	var target *p2p.RetryTarget
	if state := h.punches[id]; state != nil {
		target, state.outboundFirst = state.outboundFirst, nil
	}
	h.mu.Unlock()
	var retry *p2p.RetrySocket
	var prof *loomnetp2pv1.NatProfile
	port := h.engine.ListenPort()
	if target.Valid() {
		attempt.Stage("outboundFirst")
		cur, _ := h.store.Get()
		retry, prof, err = h.engine.OpenRetry(ctx, id, target, cur.StunServers)
		if err != nil {
			return nil, true, reason.Wrap(reason.DirectFailed, err)
		}
		defer retry.Release()
		port = retry.Port()
		attempt.Mapping(prof, mappingKey(h.engine.CachedNAT()) != mappingKey(prof))
	} else {
		attempt.Stage("nat")
		prof = h.punchProfile(ctx, attempt, manual)
		h.mu.Lock()
		if state := h.punches[id]; state != nil {
			state.network = mappingKey(prof)
		}
		h.mu.Unlock()
	}
	now := time.Now().UnixMilli()
	attempt.Network(now, prof.GetBehavior(), 0)
	attempt.Stage("offer")
	h.mu.RLock()
	identity, nodeID, name, role := h.identity, h.nodeID, h.selfName, h.selfRole
	h.mu.RUnlock()
	capsule, offer, err := p2p.MintSignedCapsule(identity, "offer", "", "", peer.SPKI, nodeID, name, role, prof, port, now, now+2*60*1000)
	if err != nil {
		return nil, false, reason.Wrap(reason.DirectFailed, err)
	}
	attempt.Stage("signal")
	reply, err := cli.RelayP2PSignalingOverMesh(ctx, connect.NewRequest(&loomnetv1.RelayP2PSignalingOverMeshRequest{
		TargetNodeId: id, SenderNodeId: nodeID, SenderSpki: identity.SPKIFingerprint, Kind: "offer", Capsule: capsule, SenderUnixMs: now,
		Ed25519Signature: ed25519.Sign(identity.PrivateKey, meshEnvelopeSigningBytes(id, nodeID, identity.SPKIFingerprint, "offer", capsule, now)),
	}))
	if err != nil {
		return nil, false, reason.Wrap(reason.DirectFailed, err)
	}
	if !reply.Msg.GetAccepted() {
		return nil, false, reason.FromText(reason.DirectFailed, reply.Msg.GetErrorMessage())
	}
	attempt.Stage("answer")
	answer, err := p2p.ParseAndVerifyCapsule(reply.Msg.GetAnswerCapsule(), "answer", time.Now().UnixMilli())
	if err != nil {
		return nil, false, reason.Wrap(reason.DirectFailed, err)
	}
	if !strings.EqualFold(answer.Card.SPKI, peer.SPKI) {
		return nil, false, reason.New(reason.KeyMismatch, "")
	}
	if answer.SessionID != offer.SessionID || !strings.EqualFold(answer.TargetSPKI, identity.SPKIFingerprint) {
		return nil, false, reason.New(reason.DirectFailed, "对方的回答和这次邀请对不上")
	}
	pCtx, cancel := context.WithTimeout(ctx, punchWindow)
	defer cancel()
	attempt.Network(now, prof.GetBehavior(), answer.NatBehavior)
	opts := h.punchOptions(offer, *answer, prof, attempt)
	opts.Retry = retry
	res, err = h.engine.ExecuteHolePunch(pCtx, opts)
	if err != nil {
		if ctx.Err() == nil && pCtx.Err() == context.DeadlineExceeded {
			next := opts.SilentRetry()
			h.mu.Lock()
			if state := h.punches[id]; state != nil {
				state.outboundFirst = next
			}
			h.mu.Unlock()
		}
		return nil, true, punchProblem(prof.GetBehavior(), answer.NatBehavior, err)
	}
	return res, true, nil
}

func (h *Handler) punchOptions(offer, remote p2p.SignedCapsule, prof *loomnetp2pv1.NatProfile, attempt *p2p.Attempt) p2p.PunchOptions {
	cur, _ := h.store.Get()
	return p2p.PunchOptions{
		AdvertisedProfile: prof,
		Attempt:           attempt,
		SessionID:         offer.SessionID, HMACSecret: p2p.DerivePunchHMACKey(offer.SessionID, offer.Card.SPKI, offer.PunchNonceHex),
		RemoteCapsule: remote, EnableIPv6: cur.EnableIPv6, EnableBirthday: cur.EnableBirthdayParadox, BirthdaySocketBudget: cur.BirthdaySocketBudget,
	}
}

// punchProblem 按两边的网络说明为什么没打通。side 是哪一边的网络挡住了。
func punchProblem(self, other loomnetp2pv1.NatBehaviorClass, err error) error {
	// A verified peer packet is stronger evidence than the network classification.
	var why *reason.Error
	if errors.As(err, &why) && why.Code == reason.DirectFailed && why.Params.Get("stage") == "handshake" {
		return err
	}
	const blocked = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UDP_BLOCKED
	unpredictable := func(b loomnetp2pv1.NatBehaviorClass) bool {
		return b == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC || b == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_EASY_SYMMETRIC_LINEAR
	}
	switch {
	case self == blocked:
		return reason.Wrap(reason.UDPBlocked, err).With("side", "this")
	case other == blocked:
		return reason.Wrap(reason.UDPBlocked, err).With("side", "other")
	case unpredictable(self) && unpredictable(other):
		return reason.Wrap(reason.SymmetricNAT, err)
	}
	return reason.Or(reason.DirectFailed, err)
}

func (h *Handler) PunchTrustedPeer(ctx context.Context, req *connect.Request[loomnetp2pv1.PunchTrustedPeerRequest]) (*connect.Response[loomnetp2pv1.PunchTrustedPeerResponse], error) {
	id := strings.TrimSpace(req.Msg.GetPeerNodeId())
	if id == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("peer_node_id is required"))
	}
	if !h.beginPunch(id, mappingKey(h.engine.CachedNAT()), true) {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("正在连接这台设备"))
	}
	res, err := h.connectPeer(ctx, id, true)
	if err != nil {
		return connect.NewResponse(&loomnetp2pv1.PunchTrustedPeerResponse{ErrorMessage: err.Error(), Snapshot: h.buildP2PSnapshot()}), nil
	}
	return connect.NewResponse(&loomnetp2pv1.PunchTrustedPeerResponse{
		Connected: true, StrategyUsed: res.StrategyUsed, RemoteAddr: res.RemoteAddr, RttMs: res.RTTMs, Snapshot: h.buildP2PSnapshot(),
	}), nil
}

func meshEnvelopeSigningBytes(targetID, senderID, senderSPKI, kind, capsule string, tsMs int64) []byte {
	return []byte(fmt.Sprintf("vtl-p2p-mesh-sig-v3|%s|%s|%s|%s|%s|%d",
		targetID, senderID, strings.ToLower(senderSPKI), kind, capsule, tsMs,
	))
}

// DeliverMeshP2PSignaling 收下另一台电脑的打洞邀请，马上开始打洞并给出自己的地址。核心插件已经核对过发件人，
// 这里再核对一次密钥和签名，并且只接受批准过的设备。
func (h *Handler) DeliverMeshP2PSignaling(ctx context.Context, req *connect.Request[loomnetv1.DeliverMeshP2PSignalingRequest]) (*connect.Response[loomnetv1.DeliverMeshP2PSignalingResponse], error) {
	if h.kernelURL != "" && strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader)) != "builtin.loomnet" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("DeliverMeshP2PSignaling restricted to builtin.loomnet"))
	}
	reply := &loomnetv1.RelayP2PSignalingOverMeshResponse{}
	if answer, err := h.acceptOffer(ctx, req.Msg.GetEnvelope()); err != nil {
		reply.ErrorMessage = err.Error()
	} else {
		reply.Accepted, reply.AnswerCapsule, reply.ResponderUnixMs = true, answer, time.Now().UnixMilli()
	}
	return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{Reply: reply}), nil
}

func (h *Handler) acceptOffer(ctx context.Context, env *loomnetv1.RelayP2PSignalingOverMeshRequest) (string, error) {
	bad := func(detail string) (string, error) { return "", reason.New(reason.DirectFailed, detail) }
	if cur, _ := h.store.Get(); !cur.Enabled {
		return bad("对方停用了打洞")
	}
	if env.GetKind() != "offer" || strings.TrimSpace(env.GetSenderNodeId()) == "" {
		return bad("打洞邀请不完整")
	}
	if !h.syncIdentityFromCoordinator(ctx) {
		return bad("对方的多机互联插件没有运行")
	}
	now := time.Now().UnixMilli()
	offer, err := p2p.ParseAndVerifyCapsule(env.GetCapsule(), "offer", now)
	if err != nil {
		return "", reason.Wrap(reason.DirectFailed, err)
	}
	h.mu.RLock()
	identity, nodeID, name, role := h.identity, h.nodeID, h.selfName, h.selfRole
	h.mu.RUnlock()
	if offer.Card.NodeID != strings.TrimSpace(env.GetSenderNodeId()) || !strings.EqualFold(offer.Card.SPKI, strings.TrimSpace(env.GetSenderSpki())) {
		return "", reason.New(reason.KeyMismatch, "")
	}
	pubKey, _ := hex.DecodeString(offer.Card.PubKeyHex)
	if len(pubKey) != ed25519.PublicKeySize || !ed25519.Verify(pubKey,
		meshEnvelopeSigningBytes(env.GetTargetNodeId(), env.GetSenderNodeId(), env.GetSenderSpki(), env.GetKind(), env.GetCapsule(), env.GetSenderUnixMs()),
		env.GetEd25519Signature()) {
		return "", reason.New(reason.KeyMismatch, "签名不对")
	}
	if offer.TargetSPKI != "" && !strings.EqualFold(offer.TargetSPKI, identity.SPKIFingerprint) {
		return bad("这份邀请是给别的设备的")
	}
	peer, ok := h.engine.TrustedPeerBySPKI(offer.Card.SPKI)
	switch {
	case !ok || !peer.InboundAllowed() && !peer.OutboundAllowed() && !peer.Isolated:
		return "", reason.New(reason.AuthPending, "")
	case peer.Isolated:
		return "", reason.New(reason.AuthDenied, "")
	}
	// 对方有连接时不会来邀请，所以本机这条是它那边已经断掉、这边还没发觉的。刚建好的除外：两边可能同时在邀请。
	if _, session := h.engine.ActiveConn(peer.ID); session != nil && time.Now().UnixMilli()-session.EstablishedAtUnixMs > punchWindow.Milliseconds() {
		h.engine.DisconnectPeer(peer.ID)
	}

	attempt := h.startAttempt(peer.ID, true, false)
	attempt.Stage("nat")
	prof := h.punchProfile(ctx, attempt, false)
	attempt.Network(env.GetSenderUnixMs(), prof.GetBehavior(), offer.NatBehavior)
	attempt.Stage("answer")
	answer, _, err := p2p.MintSignedCapsule(
		identity, "answer", offer.SessionID, offer.PunchNonceHex, offer.Card.SPKI,
		nodeID, name, role, prof, h.engine.ListenPort(), now, offer.ExpiresUnixMs,
	)
	if err != nil {
		attempt.Finish(nil, err)
		return "", reason.Wrap(reason.DirectFailed, err)
	}
	go func() {
		pCtx, cancel := context.WithTimeout(h.rootCtx, punchWindow)
		defer cancel()
		res, err := h.engine.ExecuteHolePunch(pCtx, h.punchOptions(*offer, *offer, prof, attempt))
		attempt.Finish(res, err)
	}()
	return answer, nil
}
