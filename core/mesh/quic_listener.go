package mesh

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"

	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/transport"
)

const (
	streamKindRPC      = loomwire.StreamKindRPC
	streamKindProbe    = loomwire.StreamKindProbe
	streamKindPair     = loomwire.StreamKindPair
	streamKindTunnel   = loomwire.StreamKindTunnel
	streamKindTopology = loomwire.StreamKindTopology
)

// ExternalStreamOpener opens a raw control/tunnel stream (`StreamKindTunnel` or `StreamKindTopology`)
// to an immediate neighbor over a modular transport plugin (`loomnet.transport.lan`, `loomnet.transport.p2p`).
type ExternalStreamOpener func(ctx context.Context, peerID, expectedSPKI string, streamKind byte) (io.ReadWriteCloser, error)

// MeshNode manages the local UDP QUIC TLS 1.3 listener, outbound/inbound peer QUIC sessions, SPKI-pinned trust table,
// Ed25519-signed topology gossip, end-to-end TLS 1.3 multi-hop tunnels (`A-B-C`), and 4-tier QoS stream forwarding.
type MeshNode struct {
	rootCtx    context.Context
	rootCancel context.CancelFunc

	selfID             string
	identity           *Identity
	localKernelURL     string
	localInternalToken string
	localHTTP          *http.Client
	pacer              *loomwire.QosPacer
	directTraffic      *loomwire.TrafficTracker
	meshTraffic        *loomwire.TrafficTracker
	routeBook          *loomwire.RouteBook
	onPeerPaired       func(PeerTrust)
	onTopologyChanged  func()
	onAccessKnock      func(AccessKnockEnvelope) AccessKnockReply
	extStreamOpener    ExternalStreamOpener
	extNeighborsFn     func() []loomwire.TopologyNeighbor

	transitMu      sync.Mutex
	bridgeTransits map[string]*BridgeTransitState

	mu            sync.RWMutex
	selfName      string
	selfRole      string
	trustedByID   map[string]PeerTrust
	trustedBySPKI map[string]string // spkiLower -> canonical peerID
	pairSecrets   map[string]int64  // hmac hex -> expiresUnixMs
	topoSeq       atomic.Uint64

	listenerMu sync.Mutex
	udpConn    *net.UDPConn
	quicTr     *quic.Transport
	quicLn     *quic.Listener
	listenAddr string

	connMu              sync.Mutex
	peerConns           map[string]*quic.Conn
	peerUrgentConns     map[string]*quic.Conn
	peerRTTMs           map[string]uint32
	peerHandshakeUnixMs map[string]int64

	tunnelDialMu          sync.Mutex
	tunnelMu              sync.Mutex
	tunnelSessions        map[tunnelSessionKey]*yamux.Session
	tunnelHandshakeUnixMs map[string]int64
	inboundTunnels        map[string]map[*yamux.Session]struct{}
}

type tunnelSessionKey struct {
	targetID   string
	firstHopID string
}

type MeshOptions struct {
	SelfID             string
	SelfName           string
	SelfRole           string
	Identity           *Identity
	LocalKernelURL     string
	LocalInternalToken string
	ListenPort         uint32
	InitialPeers       []PeerTrust
	RouteBook          *loomwire.RouteBook
	OnPeerPaired       func(PeerTrust)
	OnTopologyChanged  func()
	ExtStreamOpener    ExternalStreamOpener
}

func NewMeshNode(parentCtx context.Context, opts MeshOptions) (*MeshNode, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	rb := opts.RouteBook
	if rb == nil {
		rb = loomwire.NewRouteBook()
	}
	m := &MeshNode{
		rootCtx:            ctx,
		rootCancel:         cancel,
		selfID:             opts.SelfID,
		selfName:           opts.SelfName,
		selfRole:           opts.SelfRole,
		identity:           opts.Identity,
		localKernelURL:     strings.TrimRight(opts.LocalKernelURL, "/"),
		localInternalToken: strings.TrimSpace(opts.LocalInternalToken),
		localHTTP:          transport.NewH2CLoopbackClient(),
		pacer:              loomwire.NewQosPacer(),
		directTraffic: loomwire.NewTrafficTracker(func(peerID string, bytesTransferred, durationMs uint64, hadErr bool) {
			if bytesTransferred >= 64*1024 && !hadErr {
				rb.RecordSample(peerID, "direct", true, 0, bytesTransferred, durationMs, time.Now().UnixMilli())
			}
		}),
		meshTraffic:           loomwire.NewTrafficTracker(),
		routeBook:             rb,
		onPeerPaired:          opts.OnPeerPaired,
		onTopologyChanged:     opts.OnTopologyChanged,
		extStreamOpener:       opts.ExtStreamOpener,
		trustedByID:           make(map[string]PeerTrust),
		trustedBySPKI:         make(map[string]string),
		pairSecrets:           make(map[string]int64),
		peerConns:             make(map[string]*quic.Conn),
		peerUrgentConns:       make(map[string]*quic.Conn),
		peerRTTMs:             make(map[string]uint32),
		peerHandshakeUnixMs:   make(map[string]int64),
		tunnelSessions:        make(map[tunnelSessionKey]*yamux.Session),
		tunnelHandshakeUnixMs: make(map[string]int64),
		inboundTunnels:        make(map[string]map[*yamux.Session]struct{}),
	}
	if opts.SelfID != "" && opts.Identity != nil {
		rb.PinTrustedPeer(opts.SelfID, opts.Identity.SPKIFingerprint)
	}
	for _, p := range opts.InitialPeers {
		_, _ = m.UpsertTrustedPeerStrict(p)
	}
	if err := m.RebindListener(opts.ListenPort); err != nil {
		cancel()
		return nil, err
	}
	return m, nil
}

func defaultQuicConfig() *quic.Config {
	return &quic.Config{
		MaxIncomingStreams:             4096,
		MaxIncomingUniStreams:          1024,
		InitialStreamReceiveWindow:     4 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
	}
}

func (m *MeshNode) serverTLSConfig() *tls.Config {
	return m.identity.ServerTLSConfig(AlpnProtocol)
}

func (m *MeshNode) clientTLSConfig(expectedSPKI string) *tls.Config {
	return m.identity.ClientTLSConfig(expectedSPKI, AlpnProtocol)
}

// RebindListener binds or rebinds the dual-stack UDP QUIC listener on `port` (`0` = OS-assigned port).
func (m *MeshNode) RebindListener(port uint32) error {
	m.listenerMu.Lock()
	defer m.listenerMu.Unlock()

	if m.quicLn != nil {
		_ = m.quicLn.Close()
		m.quicLn = nil
	}
	if m.quicTr != nil {
		_ = m.quicTr.Close()
		m.quicTr = nil
	}
	if m.udpConn != nil {
		_ = m.udpConn.Close()
		m.udpConn = nil
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: nil, Port: int(port)})
	if err != nil {
		udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: int(port)})
		if err != nil {
			return err
		}
	}
	for _, sz := range []int{4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10} {
		if udpConn.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range []int{4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10} {
		if udpConn.SetWriteBuffer(sz) == nil {
			break
		}
	}

	tr := &quic.Transport{Conn: udpConn}
	ln, err := tr.Listen(m.serverTLSConfig(), defaultQuicConfig())
	if err != nil {
		_ = udpConn.Close()
		return err
	}

	localUDP := udpConn.LocalAddr().(*net.UDPAddr)
	advIP := PrimaryLANIP()
	if advIP == "" {
		advIP = "127.0.0.1"
	}
	m.udpConn = udpConn
	m.quicTr = tr
	m.quicLn = ln
	m.listenAddr = fmt.Sprintf("%s:%d", advIP, localUDP.Port)

	go m.acceptLoop(ln)
	return nil
}

func (m *MeshNode) SelfID() string                 { return m.selfID }
func (m *MeshNode) SPKIFingerprint() string        { return m.identity.SPKIFingerprint }
func (m *MeshNode) RouteBook() *loomwire.RouteBook { return m.routeBook }
func (m *MeshNode) DirectPeerTraffic(peerID string) *loomnetv1.LoomTrafficStats {
	return m.directTraffic.PeerProto(peerID)
}
func (m *MeshNode) MeshPeerTraffic(peerID string) *loomnetv1.LoomTrafficStats {
	return m.meshTraffic.PeerProto(peerID)
}

func (m *MeshNode) PeerLastHandshakeUnixMs(peerID string) int64 {
	m.connMu.Lock()
	if c, ok := m.peerConns[peerID]; ok && c.Context().Err() == nil {
		ts := m.peerHandshakeUnixMs[peerID]
		m.connMu.Unlock()
		return ts
	}
	if c, ok := m.peerUrgentConns[peerID]; ok && c.Context().Err() == nil {
		ts := m.peerHandshakeUnixMs[peerID]
		m.connMu.Unlock()
		return ts
	}
	m.connMu.Unlock()
	m.tunnelMu.Lock()
	defer m.tunnelMu.Unlock()
	for key, sess := range m.tunnelSessions {
		if key.targetID == peerID && sess != nil && !sess.IsClosed() {
			return m.tunnelHandshakeUnixMs[peerID]
		}
	}
	return 0
}

func (m *MeshNode) SetExternalStreamOpener(fn ExternalStreamOpener) {
	m.mu.Lock()
	m.extStreamOpener = fn
	m.mu.Unlock()
}

func (m *MeshNode) SetExternalNeighborsProvider(fn func() []loomwire.TopologyNeighbor) {
	m.mu.Lock()
	m.extNeighborsFn = fn
	m.mu.Unlock()
}

func (m *MeshNode) ListenAddr() string {
	m.listenerMu.Lock()
	defer m.listenerMu.Unlock()
	return m.listenAddr
}

func (m *MeshNode) LocalLoopbackAddr() string {
	m.listenerMu.Lock()
	defer m.listenerMu.Unlock()
	if m.udpConn == nil {
		return ""
	}
	port := m.udpConn.LocalAddr().(*net.UDPAddr).Port
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func (m *MeshNode) UpdateSelfMeta(name, role string) {
	m.mu.Lock()
	if name != "" {
		m.selfName = name
	}
	m.selfRole = role
	m.mu.Unlock()
}

func (m *MeshNode) SetLocalKernelURL(u string) {
	m.mu.Lock()
	m.localKernelURL = strings.TrimRight(u, "/")
	m.mu.Unlock()
}

func (m *MeshNode) Close() {
	m.rootCancel()
	m.listenerMu.Lock()
	if m.quicLn != nil {
		_ = m.quicLn.Close()
	}
	if m.quicTr != nil {
		_ = m.quicTr.Close()
	}
	if m.udpConn != nil {
		_ = m.udpConn.Close()
	}
	m.listenerMu.Unlock()

	m.tunnelMu.Lock()
	for k, sess := range m.tunnelSessions {
		_ = sess.Close()
		delete(m.tunnelSessions, k)
	}
	for pid, set := range m.inboundTunnels {
		for sess := range set {
			_ = sess.Close()
		}
		delete(m.inboundTunnels, pid)
	}
	m.tunnelMu.Unlock()

	m.connMu.Lock()
	for _, c := range m.peerConns {
		_ = c.CloseWithError(0, "shutdown")
	}
	for _, uc := range m.peerUrgentConns {
		_ = uc.CloseWithError(0, "shutdown")
	}
	m.peerConns = make(map[string]*quic.Conn)
	m.peerUrgentConns = make(map[string]*quic.Conn)
	m.connMu.Unlock()
}

func (m *MeshNode) acceptLoop(ln *quic.Listener) {
	for {
		conn, err := ln.Accept(m.rootCtx)
		if err != nil {
			return
		}
		go m.serveInboundConn(conn)
	}
}

func (m *MeshNode) adoptInboundConnIfTrusted(conn *quic.Conn, peerSPKILower string) {
	m.mu.RLock()
	peerID, trusted := m.trustedBySPKI[peerSPKILower]
	isolated := false
	if trusted {
		isolated = m.trustedByID[peerID].Isolated
	}
	m.mu.RUnlock()
	if !trusted || isolated {
		return
	}
	m.connMu.Lock()
	if existing, ok := m.peerConns[peerID]; !ok || existing.Context().Err() != nil {
		m.peerConns[peerID] = conn
		m.peerHandshakeUnixMs[peerID] = time.Now().UnixMilli()
		if m.peerRTTMs[peerID] == 0 {
			m.peerRTTMs[peerID] = 5
		}
	}
	m.connMu.Unlock()
}

func (m *MeshNode) serveInboundConn(conn *quic.Conn) {
	peerSPKI, err := PeerSPKIFromTLS(conn.ConnectionState().TLS)
	if err != nil {
		_ = conn.CloseWithError(1, "missing client certificate")
		return
	}
	peerSPKILower := strings.ToLower(peerSPKI)
	m.adoptInboundConnIfTrusted(conn, peerSPKILower)

	for {
		st, sErr := conn.AcceptStream(m.rootCtx)
		if sErr != nil {
			return
		}
		go m.handleInboundStream(conn, st, peerSPKILower)
	}
}

func (m *MeshNode) handleInboundStream(conn *quic.Conn, st *quic.Stream, peerSPKILower string) {
	var kind [1]byte
	if _, err := io.ReadFull(st, kind[:]); err != nil {
		st.CancelRead(0)
		_ = st.Close()
		return
	}

	switch kind[0] {
	case streamKindProbe:
		m.handleInboundProbe(st)

	case streamKindPair:
		m.handleInboundPair(conn, st, peerSPKILower)

	case streamKindAccessRequest:
		m.handleInboundAccessRequestStream(st, peerSPKILower)

	case streamKindTopology:
		m.mu.RLock()
		tPeerID := m.trustedBySPKI[peerSPKILower]
		m.mu.RUnlock()
		var tSt loomwire.StreamReadWriteCloser = &quicStreamAdapter{Stream: st}
		if tPeerID != "" {
			tSt = m.directTraffic.WrapStream(tPeerID, tSt)
		}
		m.handleInboundTopologyStream(tSt, peerSPKILower)

	case streamKindTunnel:
		m.mu.RLock()
		tPeerID := m.trustedBySPKI[peerSPKILower]
		m.mu.RUnlock()
		var tSt loomwire.StreamReadWriteCloser = &quicStreamAdapter{Stream: st}
		if tPeerID != "" {
			tSt = m.directTraffic.WrapStream(tPeerID, tSt)
		}
		m.handleInboundTunnelStream(tSt, peerSPKILower)

	case streamKindRPC:
		peerID, allowedScopes, kernelURL, internalToken, errMsg := m.authorizeDirectOrVerifiedPeer(peerSPKILower)
		if errMsg != "" {
			_ = loomwire.WriteLenJSON(st, loomwire.RPCWireResponse{Status: http.StatusForbidden, Error: errMsg})
			st.CancelRead(1)
			_ = st.Close()
			return
		}
		loomwire.ServeInboundRPC(m.directTraffic.WrapStream(peerID, &quicStreamAdapter{Stream: st}), loomwire.InboundRPCConfig{
			RootCtx:        m.rootCtx,
			StreamDone:     st.Context().Done(),
			LocalHTTP:      m.localHTTP,
			Pacer:          m.pacer,
			KernelURL:      kernelURL,
			InternalToken:  internalToken,
			CallerPluginID: "builtin.loomnet",
			PeerID:         peerID,
			AllowedScopes:  allowedScopes,
		})

	default:
		st.CancelRead(1)
		_ = st.Close()
	}
}

type quicStreamAdapter struct {
	*quic.Stream
}

func (q *quicStreamAdapter) CancelReadSide() {
	q.Stream.CancelRead(1)
}
