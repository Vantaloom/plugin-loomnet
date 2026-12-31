package p2p

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/plugins/loomnet/heartbeat"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/transport"
)

type TrustedPeer struct {
	ID            string
	Name          string
	Role          string
	OS            string
	SPKI          string
	Endpoints     []string
	Isolated      bool
	AllowedScopes []string
	AllowOutbound *bool
	AllowInbound  *bool
	AllowTransit  *bool
	// Only for a newly accepted manual pairing, until QUIC succeeds or
	// the coordinator provides an authoritative grant for this identity.
	pendingPairings int
}

func BoolPtr(v bool) *bool { return &v }

func (p TrustedPeer) OutboundAllowed() bool {
	return !p.Isolated && (p.AllowOutbound == nil || *p.AllowOutbound)
}

func (p TrustedPeer) InboundAllowed() bool {
	return !p.Isolated && (p.AllowInbound == nil || *p.AllowInbound)
}

func (p TrustedPeer) TransitAllowed() bool {
	return !p.Isolated && (p.AllowTransit == nil || *p.AllowTransit)
}

type SessionState struct {
	evidence            *loomnetp2pv1.P2PSessionEvidence // guarded by sessMu
	PeerID              string
	PeerName            string
	SPKI                string
	StrategyUsed        string
	LocalAddr           string
	RemoteAddr          string
	RTTMs               uint32
	EstablishedAtUnixMs int64
	LastError           string
	conn                *quic.Conn
	outbound            bool
	beat                *heartbeat.Beat
	auxClose            func() // Closes the winning auxiliary transport and UDP socket.
}

type EngineCallbacks struct {
	OnPeerConnected   func(peer TrustedPeer, activeEndpoint, strategy string, rttMs uint32)
	ForwardMeshStream func(st loomwire.StreamReadWriteCloser, peerSPKILower string, kind byte)
}

type Engine struct {
	rootCtx    context.Context
	rootCancel context.CancelFunc

	localKernelURL     string
	localInternalToken string
	localHTTP          *http.Client
	pacer              *loomwire.QosPacer
	traffic            *loomwire.TrafficTracker
	cbs                EngineCallbacks

	mu             sync.RWMutex
	identity       *loomwire.Identity
	selfID         string
	selfName       string
	selfRole       string
	initialPktSize uint16
	trustedByID    map[string]TrustedPeer
	trustedBySPKI  map[string]string
	lastNatProfile *loomnetp2pv1.NatProfile
	blockedProbes  int // 连续几次探测没有任何回应
	passes         func(to *net.UDPAddr) bool

	listenerMu sync.Mutex
	demux      *DemuxPacketConn
	quicTr     *quic.Transport
	quicLn     *quic.Listener
	listenPort uint32

	sessMu         sync.Mutex
	closedSessions []closedSession
	sessions       map[string]*SessionState // peerID -> active/recent session

	quarantineMu       sync.Mutex
	offerAcceptUntilMs int64
	quarantinedBySPKI  map[string]*quarantinedInbound
}

type quarantinedInbound struct {
	conn      *quic.Conn
	authCh    chan struct{}
	adoptedCh chan struct{}
}

func NewEngine(parentCtx context.Context, kernelURL, internalToken string, cbs EngineCallbacks) *Engine {
	ctx, cancel := context.WithCancel(parentCtx)
	return &Engine{
		rootCtx:            ctx,
		rootCancel:         cancel,
		localKernelURL:     strings.TrimRight(kernelURL, "/"),
		localInternalToken: strings.TrimSpace(internalToken),
		localHTTP:          transport.NewH2CLoopbackClient(),
		pacer:              loomwire.NewQosPacer(),
		traffic:            loomwire.NewTrafficTracker(),
		cbs:                cbs,
		initialPktSize:     1250,
		trustedByID:        make(map[string]TrustedPeer),
		trustedBySPKI:      make(map[string]string),
		sessions:           make(map[string]*SessionState),
		quarantinedBySPKI:  make(map[string]*quarantinedInbound),
	}
}

func (e *Engine) ExtendOfferAcceptWindow(expiresUnixMs int64) {
	e.quarantineMu.Lock()
	if expiresUnixMs > e.offerAcceptUntilMs {
		e.offerAcceptUntilMs = expiresUnixMs
	}
	e.quarantineMu.Unlock()
}

func (e *Engine) wakeQuarantinedPeer(spkiLower string) {
	e.quarantineMu.Lock()
	q, ok := e.quarantinedBySPKI[spkiLower]
	if ok {
		delete(e.quarantinedBySPKI, spkiLower)
	}
	e.quarantineMu.Unlock()
	if ok && q != nil {
		close(q.authCh)
		if q.conn.Context().Err() == nil {
			select {
			case <-q.adoptedCh:
			case <-q.conn.Context().Done():
			case <-time.After(300 * time.Millisecond):
			}
		}
	}
}

func (e *Engine) quicConfig() *quic.Config {
	e.mu.RLock()
	pktSz := e.initialPktSize
	e.mu.RUnlock()
	if pktSz < 1200 || pktSz > 1350 {
		pktSz = 1250
	}
	return &quic.Config{
		InitialPacketSize:              pktSz,
		MaxIncomingStreams:             4096,
		MaxIncomingUniStreams:          1024,
		InitialStreamReceiveWindow:     4 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                12 * time.Second, // Keep NAT UDP binding alive across strict 20-30s home/CGNAT firewalls!
	}
}

// PassUDP 模拟挡住 UDP 的网络，只给测试用：返回 false 的目的地收不到包。要在 ConfigureIdentity 之前设。
func (e *Engine) PassUDP(passes func(to *net.UDPAddr) bool) { e.passes = passes }

func (e *Engine) SetInitialPacketSize(sz uint32) {
	if sz < 1200 {
		sz = 1200
	} else if sz > 1350 {
		sz = 1350
	}
	e.mu.Lock()
	e.initialPktSize = uint16(sz)
	e.mu.Unlock()
}

func (e *Engine) ConfigureIdentity(id *loomwire.Identity, selfID, selfName, selfRole string, listenPort uint32) error {
	e.mu.Lock()
	prevSPKI := ""
	if e.identity != nil {
		prevSPKI = e.identity.SPKIFingerprint
	}
	e.identity = id
	e.selfID = selfID
	if selfName != "" {
		e.selfName = selfName
	}
	e.selfRole = selfRole
	e.mu.Unlock()

	e.listenerMu.Lock()
	alreadyBound := e.demux != nil && prevSPKI == id.SPKIFingerprint && (listenPort == 0 || e.listenPort == listenPort)
	e.listenerMu.Unlock()
	if alreadyBound {
		return nil
	}
	return e.Rebind(listenPort)
}

func (e *Engine) Rebind(port uint32) error {
	e.mu.RLock()
	id := e.identity
	e.mu.RUnlock()
	if id == nil {
		return errors.New("p2p engine: identity not initialized")
	}

	e.listenerMu.Lock()
	defer e.listenerMu.Unlock()
	e.closeListenerLocked()

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: nil, Port: int(port)})
	if err != nil {
		udpConn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(port)})
		if err != nil {
			return err
		}
	}
	demux := WrapDemuxPacketConn(udpConn)
	demux.passes = e.passes
	tr := &quic.Transport{Conn: demux}
	ln, err := tr.Listen(id.ServerTLSConfig(loomwire.AlpnLoomNet), e.quicConfig())
	if err != nil {
		_ = udpConn.Close()
		return err
	}
	e.demux = demux
	e.quicTr = tr
	e.quicLn = ln
	e.listenPort = uint32(udpConn.LocalAddr().(*net.UDPAddr).Port)
	go e.acceptLoop(ln)
	return nil
}

func (e *Engine) closeListenerLocked() {
	// STUN 测出的公网端口和本地候选都只对原套接字有效。
	e.mu.Lock()
	e.lastNatProfile = nil
	e.blockedProbes = 0
	e.mu.Unlock()
	if e.quicLn != nil {
		_ = e.quicLn.Close()
		e.quicLn = nil
	}
	if e.quicTr != nil {
		_ = e.quicTr.Close()
		e.quicTr = nil
	}
	if e.demux != nil {
		_ = e.demux.Close()
		e.demux = nil
	}
	e.listenPort = 0
}

func (e *Engine) ListenPort() uint32 {
	e.listenerMu.Lock()
	defer e.listenerMu.Unlock()
	return e.listenPort
}

func (e *Engine) PrimaryDemux() (*DemuxPacketConn, *quic.Transport, uint32) {
	e.listenerMu.Lock()
	defer e.listenerMu.Unlock()
	return e.demux, e.quicTr, e.listenPort
}

func (e *Engine) ProbeNAT(ctx context.Context, stunServers []string, enableIPv6 bool) *loomnetp2pv1.NatProfile {
	demux, _, port := e.PrimaryDemux()
	prof := ProbeAndClassifyNAT(ctx, demux, port, stunServers, enableIPv6)
	e.listenerMu.Lock()
	defer e.listenerMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	// 配置更新或并发探测时，迟到的结果不能盖掉新监听器的映射。
	if demux != e.demux || prof.GetProbedAtUnixMs() < e.lastNatProfile.GetProbedAtUnixMs() {
		return e.lastNatProfile
	}
	// 偶尔一次全部没有回应多半是丢包，保留上一次的结论。连着两次就是真的不通了。
	if prof.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UDP_BLOCKED {
		e.blockedProbes = 0
	} else {
		e.blockedProbes++
	}
	if e.blockedProbes != 1 || e.lastNatProfile == nil {
		e.lastNatProfile = prof
	}
	return prof
}

func (e *Engine) CachedNAT() *loomnetp2pv1.NatProfile {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.lastNatProfile
}

func (e *Engine) UpsertTrustedPeerStrict(p TrustedPeer) (TrustedPeer, error) {
	return e.upsertPeer(p, false)
}

func (e *Engine) upsertPeer(p TrustedPeer, pairing bool) (TrustedPeer, error) {
	spki := strings.ToLower(strings.TrimSpace(p.SPKI))
	id := strings.TrimSpace(p.ID)
	if id == "" || len(spki) != 64 {
		return TrustedPeer{}, errors.New("p2p: invalid peer id or SPKI")
	}
	e.mu.Lock()
	if e.selfID != "" && id == e.selfID {
		e.mu.Unlock()
		return TrustedPeer{}, errors.New("p2p: cannot register self as remote peer")
	}
	if existingID, hasSPKI := e.trustedBySPKI[spki]; hasSPKI {
		prev := e.trustedByID[existingID]
		if pairing {
			if prev.Isolated {
				e.mu.Unlock()
				return TrustedPeer{}, errUnapproved
			}
			if prev.pendingPairings > 0 {
				prev.pendingPairings++
				e.trustedByID[existingID] = prev
			}
			e.mu.Unlock()
			e.wakeQuarantinedPeer(spki)
			return prev, nil
		}
		prev.pendingPairings = 0
		if strings.TrimSpace(p.Name) != "" {
			prev.Name = strings.TrimSpace(p.Name)
		}
		if strings.TrimSpace(p.Role) != "" {
			prev.Role = strings.TrimSpace(p.Role)
		}
		if strings.TrimSpace(p.OS) != "" {
			prev.OS = strings.TrimSpace(p.OS)
		}
		for _, ep := range p.Endpoints {
			if ep != "" && !slices.Contains(prev.Endpoints, ep) {
				prev.Endpoints = append([]string{ep}, prev.Endpoints...)
			}
		}
		prev.Isolated = p.Isolated
		if p.AllowOutbound != nil {
			prev.AllowOutbound = BoolPtr(*p.AllowOutbound)
		}
		if p.AllowInbound != nil {
			prev.AllowInbound = BoolPtr(*p.AllowInbound)
		}
		if p.AllowTransit != nil {
			prev.AllowTransit = BoolPtr(*p.AllowTransit)
		}
		if len(p.AllowedScopes) > 0 {
			prev.AllowedScopes = slices.Clone(p.AllowedScopes)
		} else if len(prev.AllowedScopes) == 0 {
			prev.AllowedScopes = []string{"*"}
		}
		e.trustedByID[existingID] = prev
		e.mu.Unlock()
		if !prev.Isolated {
			e.wakeQuarantinedPeer(spki)
		}
		return prev, nil
	}
	if prev, hasID := e.trustedByID[id]; hasID && !strings.EqualFold(prev.SPKI, spki) {
		e.mu.Unlock()
		return TrustedPeer{}, fmt.Errorf("p2p: node_id %s conflicts with pinned SPKI", id)
	}
	p.ID = id
	p.SPKI = spki
	p.pendingPairings = 0
	if pairing {
		p.pendingPairings = 1
	}
	if len(p.AllowedScopes) == 0 {
		p.AllowedScopes = []string{"*"}
	}
	e.trustedByID[id] = p
	e.trustedBySPKI[spki] = id
	e.mu.Unlock()
	if !p.Isolated {
		e.wakeQuarantinedPeer(spki)
	}
	return p, nil
}

func (e *Engine) finishPairing(peer TrustedPeer) {
	e.mu.Lock()
	defer e.mu.Unlock()
	current := e.trustedByID[peer.ID]
	if current.SPKI != peer.SPKI || current.pendingPairings == 0 {
		return
	}
	current.pendingPairings--
	if conn, session := e.ActiveConn(peer.ID); conn != nil && session.SPKI == peer.SPKI {
		current.pendingPairings = 0
	} else if current.pendingPairings == 0 {
		delete(e.trustedByID, peer.ID)
		delete(e.trustedBySPKI, peer.SPKI)
		return
	}
	e.trustedByID[peer.ID] = current
}

func (e *Engine) UpsertTrustedPeer(p TrustedPeer) {
	_, _ = e.UpsertTrustedPeerStrict(p)
}

func (e *Engine) SyncTrustedPeers(peers []TrustedPeer, selfName, selfRole string) {
	e.mu.Lock()
	if selfName != "" {
		e.selfName = selfName
	}
	if selfRole != "" {
		e.selfRole = selfRole
	}
	nextByID := make(map[string]TrustedPeer, len(peers))
	nextBySPKI := make(map[string]string, len(peers))
	var toDrop []string
	for _, p := range peers {
		spki := strings.ToLower(strings.TrimSpace(p.SPKI))
		if p.ID == "" || len(spki) != 64 {
			continue
		}
		p.SPKI = spki
		p.pendingPairings = 0
		if len(p.AllowedScopes) == 0 {
			p.AllowedScopes = []string{"*"}
		}
		nextByID[p.ID] = p
		nextBySPKI[spki] = p.ID
		if p.Isolated {
			toDrop = append(toDrop, p.ID)
		}
	}
	for oldID, old := range e.trustedByID {
		if _, ok := nextByID[oldID]; !ok {
			if old.pendingPairings > 0 && nextBySPKI[old.SPKI] == "" {
				nextByID[oldID] = old
				nextBySPKI[old.SPKI] = oldID
				continue
			}
			toDrop = append(toDrop, oldID)
		}
	}
	e.trustedByID = nextByID
	e.trustedBySPKI = nextBySPKI
	e.mu.Unlock()

	for _, id := range toDrop {
		e.DisconnectPeer(id)
	}
}

func (e *Engine) TrustedPeerByID(id string) (TrustedPeer, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	p, ok := e.trustedByID[id]
	return p, ok
}

func (e *Engine) TrustedPeerBySPKI(spki string) (TrustedPeer, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	p, ok := e.trustedByID[e.trustedBySPKI[strings.ToLower(strings.TrimSpace(spki))]]
	return p, ok
}

func (e *Engine) DisconnectPeer(peerID string) {
	e.sessMu.Lock()
	s, ok := e.sessions[peerID]
	delete(e.sessions, peerID)
	e.sessMu.Unlock()
	if ok && s != nil {
		if s.conn != nil {
			_ = s.conn.CloseWithError(0, "disconnect")
		}
		if s.auxClose != nil {
			s.auxClose()
		}
	}
}

// Park closes the UDP listener and all active P2P QUIC sessions without cancelling `e.rootCtx` so the engine can be re-enabled.
func (e *Engine) Park() {
	e.listenerMu.Lock()
	e.closeListenerLocked()
	e.listenerMu.Unlock()

	e.quarantineMu.Lock()
	for spki, q := range e.quarantinedBySPKI {
		if q.conn != nil {
			_ = q.conn.CloseWithError(0, "p2p transport disabled")
		}
		delete(e.quarantinedBySPKI, spki)
	}
	e.offerAcceptUntilMs = 0
	e.quarantineMu.Unlock()

	e.sessMu.Lock()
	for id, s := range e.sessions {
		if s.conn != nil {
			_ = s.conn.CloseWithError(0, "p2p transport disabled")
		}
		if s.auxClose != nil {
			s.auxClose()
		}
		delete(e.sessions, id)
	}
	e.sessMu.Unlock()
}

func (e *Engine) SessionsSnapshot() []*loomnetp2pv1.P2PPeerSession {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	out := make([]*loomnetp2pv1.P2PPeerSession, 0, len(e.sessions))
	for _, s := range e.sessions {
		connected := s.conn != nil && s.conn.Context().Err() == nil && s.beat.Alive()
		out = append(out, &loomnetp2pv1.P2PPeerSession{
			PeerId:              s.PeerID,
			PeerName:            s.PeerName,
			SpkiFingerprint:     s.SPKI,
			Connected:           connected,
			StrategyUsed:        s.StrategyUsed,
			LocalAddr:           s.LocalAddr,
			RemoteAddr:          s.RemoteAddr,
			RttMs:               s.RTTMs,
			EstablishedAtUnixMs: s.EstablishedAtUnixMs,
			LastError:           s.LastError,
		})
	}
	slices.SortFunc(out, func(a, b *loomnetp2pv1.P2PPeerSession) int {
		return strings.Compare(a.GetPeerId(), b.GetPeerId())
	})
	return out
}

func (e *Engine) PeerTraffic(peerID string) *loomnetv1.LoomTrafficStats {
	return e.traffic.PeerProto(peerID)
}

func (e *Engine) ActiveConn(peerID string) (*quic.Conn, *SessionState) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if s, ok := e.sessions[peerID]; ok && s.conn != nil && s.conn.Context().Err() == nil {
		return s.conn, s
	}
	return nil, nil
}
