package lan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/plugins/loomnet/delivery"
	"vantaloom.dev/plugins/loomnet/heartbeat"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/node"
)

// ConnectOrPair dials a peer over SPKI-pinned QUIC mTLS, optionally redeeming `token` or `pinCode` if pairing.
func (q *QuicNode) ConnectOrPair(ctx context.Context, hostPort, expectedSPKI, token, pinCode, customName string) (*TrustedPeer, uint32, error) {
	dCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	t0 := time.Now()
	conn, err := q.dialQUIC(dCtx, hostPort, expectedSPKI)
	if err != nil {
		return nil, 0, err
	}
	tlsSPKI, spkiErr := loomwire.PeerSPKIFromTLS(conn.ConnectionState().TLS)
	if spkiErr != nil || (expectedSPKI != "" && !strings.EqualFold(tlsSPKI, expectedSPKI)) {
		_ = conn.CloseWithError(1, "tls spki mismatch")
		return nil, 0, errors.New("lan: peer TLS certificate SPKI mismatch")
	}

	// If no token/pin is provided, this is an auto-reconnect to an already-trusted SPKI!
	if strings.TrimSpace(token) == "" && strings.TrimSpace(pinCode) == "" {
		trusted, ok := q.TrustedPeerBySPKI(tlsSPKI)
		if !ok || trusted.Isolated {
			_ = conn.CloseWithError(1, "untrusted auto-reconnect")
			return nil, 0, errors.New("lan: auto-reconnect requires an already-trusted non-isolated SPKI")
		}
		st, sErr := conn.OpenStreamSync(dCtx)
		if sErr != nil {
			_ = conn.CloseWithError(1, "probe failed")
			return nil, 0, sErr
		}
		_, _ = st.Write([]byte{loomwire.StreamKindProbe})
		var rep probeWire
		if rErr := loomwire.ReadLenJSON(st, &rep); rErr != nil {
			_ = st.Close()
			_ = conn.CloseWithError(1, "probe read failed")
			return nil, 0, rErr
		}
		_ = st.Close()
		if rep.NodeID != trusted.ID || !strings.EqualFold(rep.SPKI, tlsSPKI) {
			_ = conn.CloseWithError(1, "probe identity mismatch")
			return nil, 0, errors.New("lan: peer probe NodeID/SPKI does not match pinned trusted machine")
		}
		rtt := max(1, uint32(time.Since(t0).Milliseconds()))
		peer := trusted
		peer.Endpoints = []string{hostPort}
		q.retainOutboundConn(peer.ID, hostPort, rtt, conn)
		if q.cbs.OnPeerConnected != nil {
			q.cbs.OnPeerConnected(peer, hostPort, rtt)
		}
		return &peer, rtt, nil
	}

	st, err := conn.OpenStreamSync(dCtx)
	if err != nil {
		_ = conn.CloseWithError(1, "pair stream failed")
		return nil, 0, err
	}
	q.mu.RLock()
	pReq := pairWireReq{
		Token: token, PinCode: pinCode,
		CallerID: q.selfID, CallerName: q.selfName, CallerRole: q.selfRole,
		CallerOS: runtime.GOOS + "/" + runtime.GOARCH,
	}
	q.mu.RUnlock()
	if eps := CollectLocalEndpoints(q.ListenPort()); len(eps) > 0 {
		pReq.CallerAddr = eps[0]
	}

	_, _ = st.Write([]byte{loomwire.StreamKindPair})
	if err := loomwire.WriteLenJSON(st, pReq); err != nil {
		_ = conn.CloseWithError(1, "pair write failed")
		return nil, 0, err
	}
	var pResp pairWireResp
	if err := loomwire.ReadLenJSON(st, &pResp); err != nil {
		_ = conn.CloseWithError(1, "pair read failed")
		return nil, 0, err
	}
	_ = st.Close()
	if !pResp.OK {
		_ = conn.CloseWithError(1, "pair rejected")
		return nil, 0, errors.New(pResp.Error)
	}
	if !strings.EqualFold(pResp.SPKI, tlsSPKI) {
		_ = conn.CloseWithError(1, "pair payload spki mismatch")
		return nil, 0, errors.New("lan: pairing response SPKI does not match authenticated TLS certificate")
	}
	rtt := max(1, uint32(time.Since(t0).Milliseconds()))
	name := strings.TrimSpace(customName)
	if name == "" {
		name = pResp.Name
	}
	peer := TrustedPeer{
		ID: pResp.NodeID, Name: name, Role: pResp.Role, OS: pResp.OS,
		SPKI: tlsSPKI, Endpoints: []string{hostPort}, AllowedScopes: []string{"*"},
	}
	q.mu.Lock()
	canonical, uErr := q.upsertTrustedPeerLocked(peer)
	q.mu.Unlock()
	if uErr != nil {
		_ = conn.CloseWithError(1, "spki conflict")
		return nil, 0, uErr
	}

	q.retainOutboundConn(canonical.ID, hostPort, rtt, conn)
	if q.cbs.OnPeerConnected != nil {
		q.cbs.OnPeerConnected(canonical, hostPort, rtt)
	}
	return &canonical, rtt, nil
}

func (q *QuicNode) retainOutboundConn(peerID, hostPort string, rtt uint32, conn *quic.Conn) {
	q.connMu.Lock()
	if old, ok := q.peerConns[peerID]; ok && old != conn {
		_ = old.CloseWithError(0, "replaced")
	}
	q.peerConns[peerID] = conn
	q.peerAddrs[peerID] = hostPort
	q.peerRTTMs[peerID] = rtt
	q.peerBeats[peerID] = heartbeat.Watch(conn)
	q.connMu.Unlock()
	go q.serveConn(conn)
}

func (q *QuicNode) ensureConn(ctx context.Context, peerID string) (*quic.Conn, error) {
	q.mu.RLock()
	peer, ok := q.trustedByID[peerID]
	q.mu.RUnlock()
	if !ok || peer.Isolated {
		return nil, node.ErrNodeOffline
	}

	q.connMu.Lock()
	if c, has := q.peerConns[peerID]; has && c.Context().Err() == nil {
		beat := q.peerBeats[peerID]
		q.connMu.Unlock()
		if err := beat.Ready(ctx); err != nil {
			return nil, err
		}
		return c, nil
	}
	q.connMu.Unlock()

	var lastErr error
	for _, ep := range peer.Endpoints {
		dCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		t0 := time.Now()
		c, err := q.dialQUIC(dCtx, ep, peer.SPKI)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		rtt := max(1, uint32(time.Since(t0).Milliseconds()))
		q.retainOutboundConn(peerID, ep, rtt, c)
		return c, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, node.ErrNodeOffline
}

func (q *QuicNode) RoundTripPeer(ctx context.Context, peerID string, qos commonv1.QosTier, req *http.Request) (*http.Response, error) {
	q.mu.RLock()
	peer, ok := q.trustedByID[peerID]
	q.mu.RUnlock()
	if !ok || !peer.OutboundAllowed() {
		q.traffic.RecordError(peerID)
		return nil, delivery.NotSent(errors.New("lan: outbound directional access not authorized"))
	}
	conn, err := q.ensureConn(ctx, peerID)
	if err != nil {
		q.traffic.RecordError(peerID)
		return nil, delivery.NotSent(err)
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		q.traffic.RecordError(peerID)
		q.DisconnectPeer(peerID)
		return nil, delivery.NotSent(err)
	}
	return loomwire.RoundTripOverStream(ctx, q.traffic.WrapStream(peerID, &lanStreamAdapter{Stream: st}), q.pacer, qos, req)
}

func (q *QuicNode) OpenRawStream(ctx context.Context, peerID string, kind byte) (loomwire.StreamReadWriteCloser, error) {
	conn, err := q.ensureConn(ctx, peerID)
	if err != nil {
		q.traffic.RecordError(peerID)
		return nil, err
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		q.traffic.RecordError(peerID)
		q.DisconnectPeer(peerID)
		return nil, err
	}
	wrapped := q.traffic.WrapStream(peerID, &lanStreamAdapter{Stream: st})
	if _, err := wrapped.Write([]byte{kind}); err != nil {
		wrapped.CancelReadSide()
		_ = wrapped.Close()
		return nil, err
	}
	return wrapped, nil
}

func (q *QuicNode) acceptLoop(ln *quic.Listener) {
	for {
		conn, err := ln.Accept(q.rootCtx)
		if err != nil {
			return
		}
		go q.serveConn(conn)
	}
}

func (q *QuicNode) serveConn(conn *quic.Conn) {
	peerSPKI, err := loomwire.PeerSPKIFromTLS(conn.ConnectionState().TLS)
	if err != nil {
		_ = conn.CloseWithError(1, "missing client certificate")
		return
	}
	spkiLower := strings.ToLower(peerSPKI)
	q.adoptIfTrusted(conn, spkiLower)

	for {
		st, err := conn.AcceptStream(q.rootCtx)
		if err != nil {
			return
		}
		go q.handleStream(conn, st, spkiLower)
	}
}

func (q *QuicNode) adoptIfTrusted(conn *quic.Conn, spkiLower string) {
	q.mu.RLock()
	id, ok := q.trustedBySPKI[spkiLower]
	isolated := ok && q.trustedByID[id].Isolated
	q.mu.RUnlock()
	if !ok || isolated {
		return
	}
	q.connMu.Lock()
	if cur, has := q.peerConns[id]; !has || cur.Context().Err() != nil {
		q.peerConns[id] = conn
		q.peerBeats[id] = heartbeat.Watch(conn)
		if conn.RemoteAddr() != nil {
			q.peerAddrs[id] = conn.RemoteAddr().String()
		}
		if q.peerRTTMs[id] == 0 {
			q.peerRTTMs[id] = 2
		}
	}
	q.connMu.Unlock()
}

func (q *QuicNode) handleStream(conn *quic.Conn, st *quic.Stream, spkiLower string) {
	var kind [1]byte
	if _, err := io.ReadFull(st, kind[:]); err != nil {
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	switch kind[0] {
	case loomwire.StreamKindProbe:
		q.mu.RLock()
		rep := probeWire{
			NodeID: q.selfID, Name: q.selfName, Role: q.selfRole,
			OS: runtime.GOOS + "/" + runtime.GOARCH, SPKI: q.identity.SPKIFingerprint,
		}
		q.mu.RUnlock()
		_ = loomwire.WriteLenJSON(st, rep)
		_ = st.Close()

	case loomwire.StreamKindPair:
		q.handleInboundPair(conn, st, spkiLower)

	case loomwire.StreamKindTopology, loomwire.StreamKindTunnel, loomwire.StreamKindAccessRequest:
		if q.cbs.ForwardMeshStream != nil {
			q.mu.RLock()
			peerID := q.trustedBySPKI[spkiLower]
			q.mu.RUnlock()
			var wrapped loomwire.StreamReadWriteCloser = &lanStreamAdapter{Stream: st}
			if peerID != "" {
				wrapped = q.traffic.WrapStream(peerID, wrapped)
			}
			q.cbs.ForwardMeshStream(wrapped, spkiLower, kind[0])
		} else {
			st.CancelRead(1)
			_ = st.Close()
		}

	case loomwire.StreamKindRPC:
		q.mu.RLock()
		id, ok := q.trustedBySPKI[spkiLower]
		var p TrustedPeer
		if ok {
			p = q.trustedByID[id]
		}
		q.mu.RUnlock()
		if !ok || !p.InboundAllowed() {
			_ = loomwire.WriteLenJSON(st, loomwire.RPCWireResponse{Status: http.StatusForbidden, Error: "untrusted, isolated, or inbound-unauthorized LAN peer"})
			st.CancelRead(1)
			_ = st.Close()
			return
		}
		loomwire.ServeInboundRPC(q.traffic.WrapStream(p.ID, &lanStreamAdapter{Stream: st}), loomwire.InboundRPCConfig{
			RootCtx:        q.rootCtx,
			StreamDone:     st.Context().Done(),
			LocalHTTP:      q.localHTTP,
			Pacer:          q.pacer,
			KernelURL:      q.localKernelURL,
			InternalToken:  q.localInternalToken,
			CallerPluginID: "builtin.loomnet-lan",
			PeerID:         p.ID,
			AllowedScopes:  p.AllowedScopes,
		})

	default:
		st.CancelRead(1)
		_ = st.Close()
	}
}

func (q *QuicNode) handleInboundPair(conn *quic.Conn, st *quic.Stream, spkiLower string) {
	var req pairWireReq
	if err := loomwire.ReadLenJSON(st, &req); err != nil {
		_ = st.Close()
		return
	}
	tok, err := q.resolveIncomingPairToken(req)
	if err != nil {
		_ = loomwire.WriteLenJSON(st, pairWireResp{OK: false, Error: err.Error()})
		_ = st.Close()
		return
	}
	ep := req.CallerAddr
	if ep == "" && conn != nil && conn.RemoteAddr() != nil {
		ep = conn.RemoteAddr().String()
	}
	inPeer := TrustedPeer{
		ID: req.CallerID, Name: req.CallerName, Role: req.CallerRole, OS: req.CallerOS,
		SPKI: spkiLower, Endpoints: []string{ep}, AllowedScopes: []string{"*"},
	}
	if q.cbs.RedeemCoordinatorToken != nil {
		canonical, rErr := q.cbs.RedeemCoordinatorToken(q.rootCtx, tok, inPeer)
		if rErr != nil {
			_ = loomwire.WriteLenJSON(st, pairWireResp{OK: false, Error: rErr.Error()})
			_ = st.Close()
			return
		}
		inPeer = canonical
	}
	q.mu.Lock()
	canonical, uErr := q.upsertTrustedPeerLocked(inPeer)
	selfID, selfName, selfRole := q.selfID, q.selfName, q.selfRole
	selfSPKI := q.identity.SPKIFingerprint
	q.mu.Unlock()
	if uErr != nil {
		_ = loomwire.WriteLenJSON(st, pairWireResp{OK: false, Error: uErr.Error()})
		_ = st.Close()
		return
	}
	inPeer = canonical

	if conn != nil {
		q.adoptIfTrusted(conn, spkiLower)
	}
	if q.cbs.OnPeerConnected != nil {
		q.cbs.OnPeerConnected(inPeer, ep, 2)
	}
	_ = loomwire.WriteLenJSON(st, pairWireResp{
		OK: true, NodeID: selfID, Name: selfName, Role: selfRole,
		OS: runtime.GOOS + "/" + runtime.GOARCH, SPKI: selfSPKI,
	})
	_ = st.Close()
}

func (q *QuicNode) Close() {
	q.rootCancel()
	q.listenerMu.Lock()
	q.closeListenerLocked()
	q.listenerMu.Unlock()

	q.connMu.Lock()
	for id, c := range q.peerConns {
		_ = c.CloseWithError(0, "shutdown")
		delete(q.peerConns, id)
	}
	q.connMu.Unlock()
}

type lanStreamAdapter struct {
	*quic.Stream
}

func (l *lanStreamAdapter) CancelReadSide() {
	l.Stream.CancelRead(1)
}
