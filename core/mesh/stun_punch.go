package mesh

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/node"
)

type probeWireReply struct {
	NodeID string `json:"nodeId"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	OS     string `json:"os"`
	SPKI   string `json:"spki"`
}

type pairWireRequest struct {
	Token      string `json:"token"`
	CallerID   string `json:"callerId"`
	CallerName string `json:"callerName"`
	CallerRole string `json:"callerRole"`
	CallerOS   string `json:"callerOs"`
	CallerAddr string `json:"callerAddr"`
}

type pairWireResponse struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	NodeID string `json:"nodeId"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	OS     string `json:"os"`
	SPKI   string `json:"spki"`
}

type cryptoRandReader struct{}

func (cryptoRandReader) Read(p []byte) (int, error) {
	return bytes.NewReader(makeSeedEntropy(len(p))).Read(p)
}

func (m *MeshNode) IssuePairSecret(ttl time.Duration) (string, int64) {
	var nonce [16]byte
	_, _ = io.ReadFull(cryptoRandReader{}, nonce[:])
	mac := hmac.New(sha256.New, m.identity.Seed)
	mac.Write(nonce[:])
	token := hex.EncodeToString(mac.Sum(nil)[:16])
	expMs := time.Now().Add(ttl).UnixMilli()

	m.mu.Lock()
	m.pairSecrets[token] = expMs
	m.mu.Unlock()
	return token, expMs
}

// ConsumePairSecret atomically validates and consumes a one-time pairing secret issued by `IssuePairSecret`.
func (m *MeshNode) ConsumePairSecret(token string) bool {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return false
	}
	nowMs := time.Now().UnixMilli()
	m.mu.Lock()
	defer m.mu.Unlock()
	expMs, valid := m.pairSecrets[trimmed]
	if valid && expMs >= nowMs {
		delete(m.pairSecrets, trimmed)
		return true
	}
	if valid {
		delete(m.pairSecrets, trimmed)
	}
	return false
}

func (m *MeshNode) handleInboundProbe(st *quic.Stream) {
	m.mu.RLock()
	rep := probeWireReply{
		NodeID: m.selfID,
		Name:   m.selfName,
		Role:   m.selfRole,
		OS:     runtime.GOOS + "/" + runtime.GOARCH,
		SPKI:   m.identity.SPKIFingerprint,
	}
	m.mu.RUnlock()
	_ = loomwire.WriteLenJSON(st, rep)
	_ = st.Close()
}

func (m *MeshNode) handleInboundPair(conn *quic.Conn, st *quic.Stream, peerSPKILower string) {
	var req pairWireRequest
	if err := loomwire.ReadLenJSON(st, &req); err != nil {
		_ = st.Close()
		return
	}
	if !m.ConsumePairSecret(req.Token) {
		_ = loomwire.WriteLenJSON(st, pairWireResponse{OK: false, Error: "invalid or expired pairing ticket"})
		_ = st.Close()
		return
	}

	m.mu.RLock()
	selfName, selfRole := m.selfName, m.selfRole
	m.mu.RUnlock()

	peer := PeerTrust{
		ID:              req.CallerID,
		Name:            req.CallerName,
		Role:            req.CallerRole,
		OS:              req.CallerOS,
		SPKIFingerprint: peerSPKILower,
		AllowedScopes:   []string{"*"},
	}
	if req.CallerAddr != "" {
		peer.Endpoints = []string{req.CallerAddr}
	} else if conn != nil && conn.RemoteAddr() != nil {
		peer.Endpoints = []string{conn.RemoteAddr().String()}
	}
	canonical, err := m.UpsertTrustedPeerStrict(peer)
	if err != nil {
		_ = loomwire.WriteLenJSON(st, pairWireResponse{OK: false, Error: err.Error()})
		_ = st.Close()
		return
	}
	if conn != nil {
		m.adoptInboundConnIfTrusted(conn, peerSPKILower)
	}
	if m.onPeerPaired != nil {
		m.onPeerPaired(canonical)
	}
	_ = loomwire.WriteLenJSON(st, pairWireResponse{
		OK:     true,
		NodeID: m.selfID,
		Name:   selfName,
		Role:   selfRole,
		OS:     runtime.GOOS + "/" + runtime.GOARCH,
		SPKI:   m.identity.SPKIFingerprint,
	})
	_ = st.Close()
}

func (m *MeshNode) dialQUIC(ctx context.Context, hostPort, expectedSPKI string) (*quic.Conn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", hostPort)
	if err != nil {
		return nil, err
	}
	m.listenerMu.Lock()
	tr := m.quicTr
	m.listenerMu.Unlock()
	if tr == nil {
		return nil, errors.New("loomnet: QUIC transport closed")
	}
	return tr.Dial(ctx, udpAddr, m.clientTLSConfig(expectedSPKI), defaultQuicConfig())
}

// ProbeEndpoint dials a QUIC endpoint, measures handshake + round-trip latency, and returns its identity.
func (m *MeshNode) ProbeEndpoint(ctx context.Context, hostPort string, expectedSPKI string) (*probeWireReply, uint32, error) {
	dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	t0 := time.Now()
	conn, err := m.dialQUIC(dCtx, hostPort, expectedSPKI)
	if err != nil {
		return nil, 0, err
	}
	defer conn.CloseWithError(0, "probe done")

	st, err := conn.OpenStreamSync(dCtx)
	if err != nil {
		return nil, 0, err
	}
	if _, err := st.Write([]byte{streamKindProbe}); err != nil {
		_ = st.Close()
		return nil, 0, err
	}
	var rep probeWireReply
	if err := loomwire.ReadLenJSON(st, &rep); err != nil {
		_ = st.Close()
		return nil, 0, err
	}
	_ = st.Close()
	rtt := max(uint32(time.Since(t0).Milliseconds()), 1)
	return &rep, rtt, nil
}

// RedeemTicket dials a peer over QUIC mTLS (pinned to `expectedSPKI`), verifies `secretToken`, and mutually trusts both nodes.
func (m *MeshNode) RedeemTicket(ctx context.Context, hostPort, expectedSPKI, secretToken, customName string) (*PeerTrust, uint32, error) {
	dCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	t0 := time.Now()
	conn, err := m.dialQUIC(dCtx, hostPort, expectedSPKI)
	if err != nil {
		return nil, 0, err
	}

	st, err := conn.OpenStreamSync(dCtx)
	if err != nil {
		_ = conn.CloseWithError(1, "stream open failed")
		return nil, 0, err
	}
	callerAddr := m.ListenAddr()
	if host, _, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost") {
			if lo := m.LocalLoopbackAddr(); lo != "" {
				callerAddr = lo
			}
		}
	}
	m.mu.RLock()
	pReq := pairWireRequest{
		Token:      secretToken,
		CallerID:   m.selfID,
		CallerName: m.selfName,
		CallerRole: m.selfRole,
		CallerOS:   runtime.GOOS + "/" + runtime.GOARCH,
		CallerAddr: callerAddr,
	}
	m.mu.RUnlock()

	if _, err := st.Write([]byte{streamKindPair}); err != nil {
		_ = conn.CloseWithError(1, "write failed")
		return nil, 0, err
	}
	if err := loomwire.WriteLenJSON(st, pReq); err != nil {
		_ = conn.CloseWithError(1, "write failed")
		return nil, 0, err
	}
	var pResp pairWireResponse
	if err := loomwire.ReadLenJSON(st, &pResp); err != nil {
		_ = conn.CloseWithError(1, "read failed")
		return nil, 0, err
	}
	_ = st.Close()
	if !pResp.OK {
		_ = conn.CloseWithError(1, "pair rejected")
		return nil, 0, errors.New(pResp.Error)
	}
	tlsSPKI, spkiErr := PeerSPKIFromTLS(conn.ConnectionState().TLS)
	if spkiErr != nil || (expectedSPKI != "" && !strings.EqualFold(tlsSPKI, expectedSPKI)) || !strings.EqualFold(pResp.SPKI, tlsSPKI) {
		_ = conn.CloseWithError(1, "tls spki payload mismatch")
		return nil, 0, errors.New("loomnet: peer pairing response SPKI does not match authenticated TLS certificate")
	}

	rtt := max(uint32(time.Since(t0).Milliseconds()), 1)
	name := strings.TrimSpace(customName)
	if name == "" {
		name = pResp.Name
	}
	peer := PeerTrust{
		ID:              pResp.NodeID,
		Name:            name,
		Role:            pResp.Role,
		OS:              pResp.OS,
		SPKIFingerprint: strings.ToLower(pResp.SPKI),
		Endpoints:       []string{hostPort},
		AllowedScopes:   []string{"*"},
	}
	canonical, uErr := m.UpsertTrustedPeerStrict(peer)
	if uErr != nil {
		_ = conn.CloseWithError(1, "identity conflict")
		return nil, 0, uErr
	}
	if m.onPeerPaired != nil {
		m.onPeerPaired(canonical)
	}

	m.connMu.Lock()
	if old, ok := m.peerConns[canonical.ID]; ok {
		_ = old.CloseWithError(0, "replaced")
		delete(m.peerConns, canonical.ID)
	}
	if oldU, ok := m.peerUrgentConns[canonical.ID]; ok {
		_ = oldU.CloseWithError(0, "replaced")
	}
	m.peerUrgentConns[canonical.ID] = conn
	m.peerConns[canonical.ID] = conn
	m.peerRTTMs[canonical.ID] = rtt
	m.peerHandshakeUnixMs[canonical.ID] = time.Now().UnixMilli()
	m.connMu.Unlock()

	go m.serveInboundConn(conn)
	return &canonical, rtt, nil
}

func (m *MeshNode) ensurePeerConn(ctx context.Context, peerID string) (*quic.Conn, error) {
	return m.ensurePeerConnForQos(ctx, peerID, false)
}

func (m *MeshNode) ensurePeerConnForQos(ctx context.Context, peerID string, urgent bool) (*quic.Conn, error) {
	m.mu.RLock()
	peer, ok := m.trustedByID[peerID]
	m.mu.RUnlock()
	if !ok {
		return nil, node.ErrNodeOffline
	}
	if peer.Isolated {
		return nil, fmt.Errorf("%w: peer %q is isolated", node.ErrNodeOffline, peerID)
	}

	pool := m.peerConns
	fallbackPool := m.peerUrgentConns
	if urgent {
		pool = m.peerUrgentConns
		fallbackPool = m.peerConns
	}

	m.connMu.Lock()
	if existing, ok := pool[peerID]; ok && existing.Context().Err() == nil {
		m.connMu.Unlock()
		return existing, nil
	}
	// If peer is behind NAT and dialed in, reuse the active inbound connection when no outbound endpoints exist!
	endpoints := peer.DialEndpoints()
	if len(endpoints) == 0 {
		if inb, ok := fallbackPool[peerID]; ok && inb.Context().Err() == nil {
			m.connMu.Unlock()
			return inb, nil
		}
	}
	m.connMu.Unlock()

	var lastErr error
	for _, ep := range endpoints {
		dCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		t0 := time.Now()
		conn, err := m.dialQUIC(dCtx, ep, peer.SPKIFingerprint)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		rtt := max(uint32(time.Since(t0).Milliseconds()), 1)
		m.connMu.Lock()
		if err := m.rootCtx.Err(); err != nil {
			m.connMu.Unlock()
			_ = conn.CloseWithError(0, "shutdown")
			return nil, err
		}
		if raced, exists := pool[peerID]; exists && raced.Context().Err() == nil {
			m.connMu.Unlock()
			_ = conn.CloseWithError(0, "duplicate dial")
			return raced, nil
		}
		pool[peerID] = conn
		m.peerRTTMs[peerID] = rtt
		m.peerHandshakeUnixMs[peerID] = time.Now().UnixMilli()
		m.connMu.Unlock()
		go m.serveInboundConn(conn)
		return conn, nil
	}
	// Fallback to any active connection in the sibling pool (e.g. inbound NAT connection whose advertised LAN IP was unreachable)
	m.connMu.Lock()
	if inb, ok := fallbackPool[peerID]; ok && inb.Context().Err() == nil {
		m.connMu.Unlock()
		return inb, nil
	}
	m.connMu.Unlock()

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, node.ErrNodeOffline
}

func (m *MeshNode) PeerLiveState(peerID string) (online bool, rttMs uint32) {
	m.connMu.Lock()
	defer m.connMu.Unlock()
	if c, ok := m.peerConns[peerID]; ok && c.Context().Err() == nil {
		return true, m.peerRTTMs[peerID]
	}
	if uc, ok := m.peerUrgentConns[peerID]; ok && uc.Context().Err() == nil {
		return true, m.peerRTTMs[peerID]
	}
	return false, 0
}
