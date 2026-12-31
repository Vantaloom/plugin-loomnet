package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/yamux"

	"vantaloom.dev/plugins/loomnet/delivery"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

func closeFullStream(rwc io.ReadWriteCloser) {
	if rwc == nil {
		return
	}
	if sr, ok := rwc.(interface{ CancelReadSide() }); ok {
		sr.CancelReadSide()
	}
	_ = rwc.Close()
}

// OpenHopStream opens a raw stream (`StreamKindTunnel` or `StreamKindTopology`) to immediate neighbor `hopPeerID`
// via either an active modular transport plugin (`loomnet-lan` / `loomnet-p2p`) or built-in QUIC.
func (m *MeshNode) OpenHopStream(ctx context.Context, hopPeerID string, streamKind byte) (io.ReadWriteCloser, error) {
	m.mu.RLock()
	peer, trusted := m.trustedByID[hopPeerID]
	extOpener := m.extStreamOpener
	m.mu.RUnlock()

	if trusted && peer.Isolated {
		return nil, fmt.Errorf("hop peer %q is isolated", hopPeerID)
	}
	var expectedSPKI string
	if trusted {
		expectedSPKI = peer.SPKIFingerprint
	} else if card, ok := m.routeBook.VerifiedCardFor(hopPeerID); ok {
		expectedSPKI = card.SPKI
	}

	if extOpener != nil {
		if st, err := extOpener(ctx, hopPeerID, expectedSPKI, streamKind); err == nil && st != nil {
			return st, nil
		}
	}

	conn, err := m.ensurePeerConn(ctx, hopPeerID)
	if err != nil {
		return nil, err
	}
	qst, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok && streamKind == streamKindTopology {
		_ = qst.SetDeadline(dl)
	}
	if _, err := qst.Write([]byte{streamKind}); err != nil {
		qst.CancelRead(1)
		_ = qst.Close()
		return nil, err
	}
	return &quicStreamAdapter{Stream: qst}, nil
}

func (m *MeshNode) HandleExternalInboundStream(st loomwire.StreamReadWriteCloser, peerSPKILower string, kind byte) {
	switch kind {
	case streamKindAccessRequest:
		m.handleInboundAccessRequestStream(st, peerSPKILower)
	case streamKindTopology:
		m.handleInboundTopologyStream(st, peerSPKILower)
	case streamKindTunnel:
		m.handleInboundTunnelStream(st, peerSPKILower)
	default:
		st.CancelReadSide()
		_ = st.Close()
	}
}

func (m *MeshNode) handleInboundTunnelStream(st loomwire.StreamReadWriteCloser, prevHopSPKILower string) {
	if errMsg := m.verifyTrustedTransitNeighbor(prevHopSPKILower); errMsg != "" {
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: errMsg})
		st.CancelReadSide()
		_ = st.Close()
		return
	}

	var hdr loomwire.TunnelHeader
	if err := loomwire.ReadLenJSON(st, &hdr); err != nil {
		st.CancelReadSide()
		_ = st.Close()
		return
	}
	if slices.Contains(hdr.Visited, m.selfID) || len(hdr.Visited) >= loomwire.MaxTunnelHops {
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: "tunnel hop limit or loop detected"})
		st.CancelReadSide()
		_ = st.Close()
		return
	}
	if m.isPeerIsolated(hdr.OriginNodeID) || m.isPeerIsolated(hdr.TargetNodeID) {
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: "endpoint isolated"})
		st.CancelReadSide()
		_ = st.Close()
		return
	}

	if hdr.TargetNodeID == m.selfID {
		m.terminateInboundTunnel(st, hdr)
		return
	}

	// Intermediate relay hop (`B` in `A -> B -> C`): splice raw encrypted TLS 1.3 bytes to next hop!
	nextHop := m.resolveNextTunnelHop(hdr.TargetNodeID, hdr.Visited)
	if nextHop == "" {
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: "no route to target " + hdr.TargetNodeID})
		st.CancelReadSide()
		_ = st.Close()
		return
	}
	_, transitRec, transitOK := m.isTransitRelayAllowed(hdr.OriginNodeID, nextHop)
	if !transitOK {
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: "transit relay disabled on bridge node"})
		st.CancelReadSide()
		_ = st.Close()
		return
	}
	transitRec.TargetNodeID = hdr.TargetNodeID
	nextSt, err := m.OpenHopStream(m.rootCtx, nextHop, streamKindTunnel)
	if err != nil {
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: err.Error()})
		st.CancelReadSide()
		_ = st.Close()
		return
	}

	fwdHdr := hdr
	fwdHdr.Visited = append(append([]string(nil), hdr.Visited...), m.selfID)
	if err := loomwire.WriteLenJSON(nextSt, fwdHdr); err != nil {
		closeFullStream(nextSt)
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: err.Error()})
		closeFullStream(st)
		return
	}
	var ack loomwire.TunnelAck
	if err := loomwire.ReadLenJSON(nextSt, &ack); err != nil {
		closeFullStream(nextSt)
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: err.Error()})
		closeFullStream(st)
		return
	}
	if err := loomwire.WriteLenJSON(st, ack); err != nil || !ack.OK {
		closeFullStream(nextSt)
		closeFullStream(st)
		return
	}
	transitRec.ActiveStreams.Add(1)
	transitRec.TotalStreams.Add(1)
	transitRec.LastSeenUnixMs.Store(time.Now().UnixMilli())
	unregister := transitRec.RegisterActiveSplice(func() {
		closeFullStream(st)
		closeFullStream(nextSt)
	})
	defer func() {
		unregister()
		transitRec.ActiveStreams.Add(-1)
	}()
	loomwire.SpliceBidirectional(st, nextSt)
}

func (m *MeshNode) terminateInboundTunnel(st loomwire.StreamReadWriteCloser, hdr loomwire.TunnelHeader) {
	originSPKI := strings.ToLower(strings.TrimSpace(hdr.OriginSPKI))
	peerID, _, _, _, errMsg := m.authorizeDirectOrVerifiedPeer(originSPKI)
	if errMsg != "" {
		_ = loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: false, Error: errMsg})
		closeFullStream(st)
		return
	}
	if err := loomwire.WriteLenJSON(st, loomwire.TunnelAck{OK: true}); err != nil {
		closeFullStream(st)
		return
	}

	tlsConn := tls.Server(loomwire.NewStreamNetConn(st, m.selfID, peerID), m.identity.ServerTLSConfig(loomwire.AlpnLoomNetTunnel))
	hCtx, cancel := context.WithTimeout(m.rootCtx, 6*time.Second)
	hErr := tlsConn.HandshakeContext(hCtx)
	cancel()
	if hErr != nil {
		_ = tlsConn.Close()
		return
	}
	gotSPKI, spkiErr := loomwire.PeerSPKIFromTLS(tlsConn.ConnectionState())
	if spkiErr != nil || !strings.EqualFold(gotSPKI, originSPKI) {
		_ = tlsConn.Close()
		return
	}

	sess, yErr := yamux.Server(tlsConn, loomwire.DefaultTunnelYamuxConfig())
	if yErr != nil {
		_ = tlsConn.Close()
		return
	}
	m.tunnelMu.Lock()
	if m.inboundTunnels[peerID] == nil {
		m.inboundTunnels[peerID] = make(map[*yamux.Session]struct{})
	}
	m.inboundTunnels[peerID][sess] = struct{}{}
	m.tunnelMu.Unlock()
	defer func() {
		_ = sess.Close()
		m.tunnelMu.Lock()
		if set, ok := m.inboundTunnels[peerID]; ok {
			delete(set, sess)
			if len(set) == 0 {
				delete(m.inboundTunnels, peerID)
			}
		}
		m.tunnelMu.Unlock()
	}()

	for {
		yst, aErr := sess.AcceptStream()
		if aErr != nil {
			return
		}
		go func(stream *yamux.Stream) {
			var kind [1]byte
			if _, rErr := io.ReadFull(stream, kind[:]); rErr != nil || kind[0] != streamKindRPC {
				_ = stream.Close()
				return
			}
			curPeerID, curScopes, curKernelURL, curToken, authErr := m.authorizeDirectOrVerifiedPeer(originSPKI)
			if authErr != "" || curPeerID != peerID {
				_ = loomwire.WriteLenJSON(stream, loomwire.RPCWireResponse{Status: http.StatusForbidden, Error: "tunnel peer authorization revoked"})
				_ = stream.Close()
				return
			}
			loomwire.ServeInboundRPC(m.meshTraffic.WrapStream(curPeerID, loomwire.WrapStream(stream)), loomwire.InboundRPCConfig{
				RootCtx:        m.rootCtx,
				LocalHTTP:      m.localHTTP,
				Pacer:          m.pacer,
				KernelURL:      curKernelURL,
				InternalToken:  curToken,
				CallerPluginID: "builtin.loomnet",
				PeerID:         curPeerID,
				AllowedScopes:  curScopes,
			})
		}(yst)
	}
}

func (m *MeshNode) isPeerIsolated(nodeID string) bool {
	m.mu.RLock()
	p, ok := m.trustedByID[nodeID]
	m.mu.RUnlock()
	return ok && p.Isolated
}

func (m *MeshNode) resolveNextTunnelHop(targetID string, visited []string) string {
	directMap := make(map[string]uint32)
	for _, nb := range m.AllDirectNeighbors() {
		if !slices.Contains(visited, nb.NodeID) {
			directMap[nb.NodeID] = nb.RTTMs
		}
	}
	m.mu.RLock()
	for id, p := range m.trustedByID {
		if p.Isolated || !p.OutboundAllowed() || !p.TransitAllowed() || len(p.DialEndpoints()) == 0 || slices.Contains(visited, id) {
			continue
		}
		if _, exists := directMap[id]; !exists {
			directMap[id] = 5
		}
	}
	m.mu.RUnlock()
	if _, ok := directMap[targetID]; ok {
		return targetID
	}
	m.mu.RLock()
	isolated := make(map[string]bool)
	for id, p := range m.trustedByID {
		if p.Isolated {
			isolated[id] = true
		}
	}
	for _, v := range visited {
		isolated[v] = true
	}
	selfName := m.selfName
	m.mu.RUnlock()

	paths := m.routeBook.ComputeMultiHopPaths(m.selfID, selfName, directMap, isolated, TopologyMaxAgeMs, time.Now().UnixMilli())
	cands := paths[targetID]
	if len(cands) == 0 {
		return ""
	}
	best := cands[0]
	for _, c := range cands[1:] {
		if c.TotalRTTMs < best.TotalRTTMs {
			best = c
		}
	}
	return best.FirstHopID
}

func (m *MeshNode) OutboundTransitBlocked(firstHopID, targetID string) bool {
	tid := m.selfID + "->" + firstHopID + "->" + targetID
	m.transitMu.Lock()
	defer m.transitMu.Unlock()
	rec := m.bridgeTransits[tid]
	return rec != nil && rec.Blocked.Load()
}

func (m *MeshNode) ensureTunnelSession(ctx context.Context, targetID, targetSPKI, firstHopID string) (*yamux.Session, error) {
	if m.OutboundTransitBlocked(firstHopID, targetID) {
		return nil, errors.New("本机已关闭这条跳板链路")
	}
	key := tunnelSessionKey{targetID: targetID, firstHopID: firstHopID}
	m.tunnelMu.Lock()
	if existing, ok := m.tunnelSessions[key]; ok {
		if !existing.IsClosed() {
			m.tunnelMu.Unlock()
			return existing, nil
		}
		delete(m.tunnelSessions, key)
	}
	m.tunnelMu.Unlock()

	m.tunnelDialMu.Lock()
	defer m.tunnelDialMu.Unlock()

	m.tunnelMu.Lock()
	if existing, ok := m.tunnelSessions[key]; ok {
		if !existing.IsClosed() {
			m.tunnelMu.Unlock()
			return existing, nil
		}
		delete(m.tunnelSessions, key)
	}
	m.tunnelMu.Unlock()

	dCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	// Persistent multi-hop Yamux sessions MUST bind their underlying HTTP/2 / QUIC stream lifetime to `m.rootCtx`
	// (NOT the short-lived handshake `dCtx`), using `context.AfterFunc` only while the handshake is in flight!
	rawSt, err := m.OpenHopStream(m.rootCtx, firstHopID, streamKindTunnel)
	if err != nil {
		return nil, err
	}
	stopHandshakeTimer := context.AfterFunc(dCtx, func() {
		closeFullStream(rawSt)
	})
	hdr := loomwire.TunnelHeader{
		OriginNodeID: m.selfID,
		OriginSPKI:   m.identity.SPKIFingerprint,
		TargetNodeID: targetID,
		TargetSPKI:   strings.ToLower(strings.TrimSpace(targetSPKI)),
		Visited:      []string{m.selfID},
	}
	if err := loomwire.WriteLenJSON(rawSt, hdr); err != nil {
		stopHandshakeTimer()
		closeFullStream(rawSt)
		return nil, err
	}
	var ack loomwire.TunnelAck
	if err := loomwire.ReadLenJSON(rawSt, &ack); err != nil {
		stopHandshakeTimer()
		closeFullStream(rawSt)
		return nil, err
	}
	if !ack.OK {
		stopHandshakeTimer()
		closeFullStream(rawSt)
		return nil, errors.New("tunnel rejected: " + ack.Error)
	}

	tlsCli := tls.Client(loomwire.NewStreamNetConn(rawSt, m.selfID, targetID), m.identity.ClientTLSConfig(targetSPKI, loomwire.AlpnLoomNetTunnel))
	if err := tlsCli.HandshakeContext(dCtx); err != nil {
		stopHandshakeTimer()
		_ = tlsCli.Close()
		return nil, fmt.Errorf("end-to-end tunnel mTLS handshake with %s failed: %w", targetID, err)
	}
	stopHandshakeTimer()
	handshakeUnixMs := time.Now().UnixMilli()
	if dCtx.Err() != nil {
		_ = tlsCli.Close()
		return nil, dCtx.Err()
	}
	sess, err := yamux.Client(tlsCli, loomwire.DefaultTunnelYamuxConfig())
	if err != nil {
		_ = tlsCli.Close()
		return nil, err
	}

	m.tunnelMu.Lock()
	// Revocation can race the handshake. Do not cache a session after pruning.
	if m.OutboundTransitBlocked(firstHopID, targetID) {
		m.tunnelMu.Unlock()
		_ = sess.Close()
		return nil, errors.New("本机已关闭这条跳板链路")
	}
	if raced, ok := m.tunnelSessions[key]; ok && !raced.IsClosed() {
		m.tunnelMu.Unlock()
		_ = sess.Close()
		return raced, nil
	}
	m.tunnelSessions[key] = sess
	m.tunnelHandshakeUnixMs[targetID] = handshakeUnixMs
	m.tunnelMu.Unlock()
	return sess, nil
}

func (m *MeshNode) ActiveTunnelFirstHop(targetID string) (string, bool) {
	m.tunnelMu.Lock()
	defer m.tunnelMu.Unlock()
	for key, sess := range m.tunnelSessions {
		if key.targetID == targetID && sess != nil && !sess.IsClosed() {
			return key.firstHopID, true
		}
	}
	return "", false
}

func (m *MeshNode) SnapshotActiveTunnels() map[string]string {
	m.tunnelMu.Lock()
	defer m.tunnelMu.Unlock()
	out := make(map[string]string, len(m.tunnelSessions))
	for key, sess := range m.tunnelSessions {
		if sess != nil && !sess.IsClosed() {
			out[key.targetID] = key.firstHopID
		}
	}
	return out
}

// RoundTripViaTunnel executes an end-to-end TLS 1.3 mTLS RPC to `targetID` spliced through `firstHopID`.
func (m *MeshNode) RoundTripViaTunnel(
	ctx context.Context,
	targetID, targetSPKI, firstHopID string,
	qos commonv1.QosTier,
	req *http.Request,
) (*http.Response, error) {
	sess, err := m.ensureTunnelSession(ctx, targetID, targetSPKI, firstHopID)
	if err != nil {
		m.meshTraffic.RecordError(targetID)
		return nil, delivery.NotSent(err)
	}
	yst, err := sess.OpenStream()
	if err != nil {
		m.meshTraffic.RecordError(targetID)
		m.tunnelMu.Lock()
		key := tunnelSessionKey{targetID: targetID, firstHopID: firstHopID}
		if m.tunnelSessions[key] == sess {
			delete(m.tunnelSessions, key)
		}
		m.tunnelMu.Unlock()
		_ = sess.Close()
		return nil, delivery.NotSent(err)
	}
	return loomwire.RoundTripOverStream(ctx, m.meshTraffic.WrapStream(targetID, loomwire.WrapStream(yst)), m.pacer, qos, req)
}
