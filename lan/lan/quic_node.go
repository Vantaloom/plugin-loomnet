package lan

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/plugins/loomnet/heartbeat"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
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

type probeWire struct {
	NodeID string `json:"nodeId"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	OS     string `json:"os"`
	SPKI   string `json:"spki"`
}

type pairWireReq struct {
	Token      string `json:"token,omitempty"`
	PinCode    string `json:"pinCode,omitempty"`
	CallerID   string `json:"callerId"`
	CallerName string `json:"callerName"`
	CallerRole string `json:"callerRole"`
	CallerOS   string `json:"callerOs"`
	CallerAddr string `json:"callerAddr"`
}

type pairWireResp struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	NodeID string `json:"nodeId"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	OS     string `json:"os"`
	SPKI   string `json:"spki"`
}

type pinRecord struct {
	pin           string
	token         string
	expiresUnixMs int64
	failedCount   int
}

type QuicNodeCallbacks struct {
	// RedeemCoordinatorToken validates a full ticket token via `LoomNetCoordinatorService.RedeemTransportPairToken`.
	RedeemCoordinatorToken func(ctx context.Context, token string, peer TrustedPeer) (TrustedPeer, error)
	// OnPeerConnected notifies the service whenever a peer is newly paired or auto-connected on LAN.
	OnPeerConnected func(peer TrustedPeer, activeEndpoint string, rttMs uint32)
	// ForwardMeshStream pipes inbound `StreamKindTopology` or `StreamKindTunnel` full-duplex to `builtin.loomnet`.
	ForwardMeshStream func(st loomwire.StreamReadWriteCloser, peerSPKILower string, kind byte)
}

type QuicNode struct {
	rootCtx    context.Context
	rootCancel context.CancelFunc

	localKernelURL     string
	localInternalToken string
	localHTTP          *http.Client
	pacer              *loomwire.QosPacer
	traffic            *loomwire.TrafficTracker
	cbs                QuicNodeCallbacks

	mu            sync.RWMutex
	identity      *loomwire.Identity
	selfID        string
	selfName      string
	selfRole      string
	trustedByID   map[string]TrustedPeer
	trustedBySPKI map[string]string
	activePin     *pinRecord

	listenerMu sync.Mutex
	udpConn    *net.UDPConn
	quicTr     *quic.Transport
	quicLn     *quic.Listener
	listenPort uint32

	connMu    sync.Mutex
	peerConns map[string]*quic.Conn
	peerAddrs map[string]string
	peerRTTMs map[string]uint32
	peerBeats map[string]*heartbeat.Beat
}

func NewQuicNode(parentCtx context.Context, kernelURL, internalToken string, cbs QuicNodeCallbacks) *QuicNode {
	ctx, cancel := context.WithCancel(parentCtx)
	return &QuicNode{
		rootCtx:            ctx,
		rootCancel:         cancel,
		localKernelURL:     strings.TrimRight(kernelURL, "/"),
		localInternalToken: strings.TrimSpace(internalToken),
		localHTTP:          transport.NewH2CLoopbackClient(),
		pacer:              loomwire.NewQosPacer(),
		traffic:            loomwire.NewTrafficTracker(),
		cbs:                cbs,
		trustedByID:        make(map[string]TrustedPeer),
		trustedBySPKI:      make(map[string]string),
		peerConns:          make(map[string]*quic.Conn),
		peerAddrs:          make(map[string]string),
		peerRTTMs:          make(map[string]uint32),
		peerBeats:          make(map[string]*heartbeat.Beat),
	}
}

func lanQuicConfig() *quic.Config {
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

func (q *QuicNode) ConfigureIdentity(id *loomwire.Identity, selfID, selfName, selfRole string, listenPort uint32) error {
	q.mu.Lock()
	prevSPKI := ""
	if q.identity != nil {
		prevSPKI = q.identity.SPKIFingerprint
	}
	q.identity = id
	q.selfID = selfID
	if selfName != "" {
		q.selfName = selfName
	}
	q.selfRole = selfRole
	q.mu.Unlock()

	q.listenerMu.Lock()
	alreadyBound := q.udpConn != nil && prevSPKI == id.SPKIFingerprint && (listenPort == 0 || q.listenPort == listenPort)
	q.listenerMu.Unlock()
	if alreadyBound {
		return nil
	}
	return q.Rebind(listenPort)
}

func (q *QuicNode) Rebind(port uint32) error {
	q.mu.RLock()
	id := q.identity
	q.mu.RUnlock()
	if id == nil {
		return errors.New("lan quic: identity not initialized yet")
	}

	q.listenerMu.Lock()
	defer q.listenerMu.Unlock()
	q.closeListenerLocked()

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: nil, Port: int(port)})
	if err != nil {
		udpConn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(port)})
		if err != nil {
			return err
		}
	}
	for _, sz := range []int{4 << 20, 2 << 20, 1 << 20} {
		if udpConn.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range []int{4 << 20, 2 << 20, 1 << 20} {
		if udpConn.SetWriteBuffer(sz) == nil {
			break
		}
	}
	tr := &quic.Transport{Conn: udpConn}
	ln, err := tr.Listen(id.ServerTLSConfig(loomwire.AlpnLoomNet), lanQuicConfig())
	if err != nil {
		_ = udpConn.Close()
		return err
	}
	q.udpConn = udpConn
	q.quicTr = tr
	q.quicLn = ln
	q.listenPort = uint32(udpConn.LocalAddr().(*net.UDPAddr).Port)
	go q.acceptLoop(ln)
	return nil
}

func (q *QuicNode) closeListenerLocked() {
	if q.quicLn != nil {
		_ = q.quicLn.Close()
		q.quicLn = nil
	}
	if q.quicTr != nil {
		_ = q.quicTr.Close()
		q.quicTr = nil
	}
	if q.udpConn != nil {
		_ = q.udpConn.Close()
		q.udpConn = nil
	}
	q.listenPort = 0
}

func (q *QuicNode) ListenPort() uint32 {
	q.listenerMu.Lock()
	defer q.listenerMu.Unlock()
	return q.listenPort
}

// Park closes the UDP listener and all active QUIC connections without cancelling `q.rootCtx` so the transport can be re-enabled later.
func (q *QuicNode) Park() {
	q.listenerMu.Lock()
	q.closeListenerLocked()
	q.listenerMu.Unlock()

	q.connMu.Lock()
	for id, c := range q.peerConns {
		_ = c.CloseWithError(0, "lan transport disabled")
		delete(q.peerConns, id)
		delete(q.peerAddrs, id)
		delete(q.peerRTTMs, id)
	}
	q.connMu.Unlock()
}

func (q *QuicNode) DisconnectPeer(peerID string) {
	q.connMu.Lock()
	if c, ok := q.peerConns[peerID]; ok {
		_ = c.CloseWithError(0, "disconnect")
		delete(q.peerConns, peerID)
	}
	delete(q.peerAddrs, peerID)
	delete(q.peerRTTMs, peerID)
	q.connMu.Unlock()
}

func (q *QuicNode) ActiveLinks() []struct {
	PeerID   string
	SPKI     string
	Endpoint string
	RTTMs    uint32
} {
	q.mu.RLock()
	peers := make(map[string]TrustedPeer, len(q.trustedByID))
	for id, p := range q.trustedByID {
		peers[id] = p
	}
	q.mu.RUnlock()

	q.connMu.Lock()
	defer q.connMu.Unlock()
	var out []struct {
		PeerID   string
		SPKI     string
		Endpoint string
		RTTMs    uint32
	}
	for id, c := range q.peerConns {
		if c.Context().Err() != nil {
			delete(q.peerConns, id)
			continue
		}
		p, ok := peers[id]
		if !ok || p.Isolated || !q.peerBeats[id].Alive() {
			continue
		}
		out = append(out, struct {
			PeerID   string
			SPKI     string
			Endpoint string
			RTTMs    uint32
		}{
			PeerID:   id,
			SPKI:     p.SPKI,
			Endpoint: q.peerAddrs[id],
			RTTMs:    max(1, q.peerRTTMs[id]),
		})
	}
	return out
}

func (q *QuicNode) PeerTraffic(peerID string) *loomnetv1.LoomTrafficStats {
	return q.traffic.PeerProto(peerID)
}

func (q *QuicNode) IsConnected(peerID string) (bool, uint32) {
	q.connMu.Lock()
	defer q.connMu.Unlock()
	if c, ok := q.peerConns[peerID]; ok && c.Context().Err() == nil && q.peerBeats[peerID].Alive() {
		return true, max(1, q.peerRTTMs[peerID])
	}
	return false, 0
}

func (q *QuicNode) dialQUIC(ctx context.Context, hostPort, expectedSPKI string) (*quic.Conn, error) {
	q.mu.RLock()
	id := q.identity
	q.mu.RUnlock()
	if id == nil {
		return nil, errors.New("lan quic: identity not ready")
	}
	raddr, err := net.ResolveUDPAddr("udp", hostPort)
	if err != nil {
		return nil, err
	}
	q.listenerMu.Lock()
	tr := q.quicTr
	q.listenerMu.Unlock()
	if tr == nil {
		return nil, errors.New("lan quic: listener closed")
	}
	return tr.Dial(ctx, raddr, id.ClientTLSConfig(expectedSPKI, loomwire.AlpnLoomNet), lanQuicConfig())
}

// Probe dials `hostPort` (with optional `expectedSPKI` or unpinned discovery probe when empty, returning actual SPKI from TLS).
func (q *QuicNode) Probe(ctx context.Context, hostPort string) (nodeID, name, spki string, rttMs uint32, err error) {
	q.mu.RLock()
	id := q.identity
	q.mu.RUnlock()
	if id == nil {
		return "", "", "", 0, errors.New("identity not initialized")
	}
	raddr, err := net.ResolveUDPAddr("udp", hostPort)
	if err != nil {
		return "", "", "", 0, err
	}
	q.listenerMu.Lock()
	tr := q.quicTr
	q.listenerMu.Unlock()
	if tr == nil {
		return "", "", "", 0, errors.New("listener closed")
	}
	tlsCfg := id.ServerTLSConfig(loomwire.AlpnLoomNet)
	tlsCfg.ClientAuth = 0
	tlsCfg.InsecureSkipVerify = true
	dCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	t0 := time.Now()
	conn, err := tr.Dial(dCtx, raddr, tlsCfg, lanQuicConfig())
	if err != nil {
		return "", "", "", 0, err
	}
	defer conn.CloseWithError(0, "probe")
	tlsSPKI, err := loomwire.PeerSPKIFromTLS(conn.ConnectionState().TLS)
	if err != nil {
		return "", "", "", 0, err
	}
	st, err := conn.OpenStreamSync(dCtx)
	if err != nil {
		return "", "", "", 0, err
	}
	_, _ = st.Write([]byte{loomwire.StreamKindProbe})
	var rep probeWire
	if err := loomwire.ReadLenJSON(st, &rep); err != nil {
		_ = st.Close()
		return "", "", "", 0, err
	}
	_ = st.Close()
	if !strings.EqualFold(rep.SPKI, tlsSPKI) {
		return "", "", "", 0, errors.New("probe SPKI mismatch with TLS certificate")
	}
	return rep.NodeID, rep.Name, tlsSPKI, max(1, uint32(time.Since(t0).Milliseconds())), nil
}
