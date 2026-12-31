package p2p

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

func (e *Engine) RoundTripPeer(ctx context.Context, peerID string, qos commonv1.QosTier, req *http.Request) (response *http.Response, err error) {
	peer, ok := e.TrustedPeerByID(peerID)
	if !ok || !peer.OutboundAllowed() {
		e.traffic.RecordError(peerID)
		return nil, delivery.NotSent(errors.New("p2p: outbound directional access not authorized"))
	}
	conn, session := e.ActiveConn(peerID)
	if conn == nil {
		e.traffic.RecordError(peerID)
		return nil, delivery.NotSent(node.ErrNodeOffline)
	}
	if e.beginFirstRequest(session) {
		defer func() { e.finishFirstRequest(session, err) }()
	}
	if err := session.beat.Ready(ctx); err != nil {
		e.traffic.RecordError(peerID)
		return nil, delivery.NotSent(err)
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		e.traffic.RecordError(peerID)
		return nil, delivery.NotSent(err)
	}
	return loomwire.RoundTripOverStream(ctx, e.traffic.WrapStream(peerID, &p2pStreamAdapter{Stream: st}), e.pacer, qos, req)
}

func (e *Engine) OpenRawStream(ctx context.Context, peerID string, kind byte) (loomwire.StreamReadWriteCloser, error) {
	conn, session := e.ActiveConn(peerID)
	if conn == nil {
		e.traffic.RecordError(peerID)
		return nil, node.ErrNodeOffline
	}
	if err := session.beat.Ready(ctx); err != nil {
		e.traffic.RecordError(peerID)
		return nil, err
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		e.traffic.RecordError(peerID)
		return nil, err
	}
	wrapped := e.traffic.WrapStream(peerID, &p2pStreamAdapter{Stream: st})
	if _, err := wrapped.Write([]byte{kind}); err != nil {
		wrapped.CancelReadSide()
		_ = wrapped.Close()
		return nil, err
	}
	return wrapped, nil
}

func (e *Engine) acceptLoop(ln *quic.Listener) {
	for {
		conn, err := ln.Accept(e.rootCtx)
		if err != nil {
			return
		}
		go e.serveConn(conn, "inbound-punch")
	}
}

func (e *Engine) installWinningSession(peer TrustedPeer, pairing bool, conn *quic.Conn, auxClose func(), strategy string, rttMs uint32) error {
	tlsSPKI, spkiErr := loomwire.PeerSPKIFromTLS(conn.ConnectionState().TLS)
	if spkiErr != nil || !strings.EqualFold(tlsSPKI, peer.SPKI) {
		_ = conn.CloseWithError(1, "tls spki mismatch")
		if auxClose != nil {
			auxClose()
		}
		return errors.New("p2p: authenticated TLS SPKI does not match capsule SPKI")
	}
	// 打洞期间可能刚被移除或隔离。只有正在手工配对的设备可以在这里登记。
	canonical, known := e.TrustedPeerBySPKI(peer.SPKI)
	var uErr error
	switch {
	case known && canonical.Isolated || !known && !pairing:
		uErr = errUnapproved
	case !known:
		canonical, uErr = e.UpsertTrustedPeerStrict(peer)
	}
	if uErr != nil {
		_ = conn.CloseWithError(1, "untrusted or isolated P2P peer")
		if auxClose != nil {
			auxClose()
		}
		return uErr
	}
	e.registerSession(canonical, conn, true, auxClose, strategy, rttMs)
	return nil
}

// 同时打洞时双方约定优先由指纹较小的一端拨号，选中同一条连接。
func preferOutboundDial(self, peer string) bool {
	return strings.ToLower(self) < strings.ToLower(peer)
}

func (e *Engine) registerSession(peer TrustedPeer, conn *quic.Conn, outbound bool, auxClose func(), strategy string, rttMs uint32) {
	e.mu.RLock()
	preferOutbound := preferOutboundDial(e.identity.SPKIFingerprint, peer.SPKI)
	e.mu.RUnlock()

	e.sessMu.Lock()
	old := e.sessions[peer.ID]
	if old != nil && old.conn != nil && old.conn.Context().Err() == nil {
		if old.outbound == outbound || old.outbound == preferOutbound {
			e.sessMu.Unlock()
			_ = conn.CloseWithError(0, "duplicate p2p session")
			if auxClose != nil {
				auxClose()
			}
			return
		}
	}
	session := &SessionState{
		PeerID:              peer.ID,
		PeerName:            peer.Name,
		SPKI:                peer.SPKI,
		StrategyUsed:        strategy,
		RTTMs:               max(1, rttMs),
		EstablishedAtUnixMs: time.Now().UnixMilli(),
		conn:                conn,
		outbound:            outbound,
		beat:                heartbeat.Watch(conn),
		auxClose:            auxClose,
	}
	if addr := conn.LocalAddr(); addr != nil {
		session.LocalAddr = addr.String()
	}
	if addr := conn.RemoteAddr(); addr != nil {
		session.RemoteAddr = addr.String()
	}
	e.sessions[peer.ID] = session
	e.watchSession(session)
	e.sessMu.Unlock()

	if old != nil && old.conn != nil {
		_ = old.conn.CloseWithError(0, "replaced p2p session")
	}
	if auxClose != nil {
		go func() {
			<-conn.Context().Done()
			auxClose()
		}()
	}
	go e.serveStreams(conn, strings.ToLower(peer.SPKI))
	if e.cbs.OnPeerConnected != nil {
		e.cbs.OnPeerConnected(peer, session.RemoteAddr, strategy, session.RTTMs)
	}
}

func (e *Engine) serveStreams(conn *quic.Conn, spkiLower string) {
	for {
		st, err := conn.AcceptStream(e.rootCtx)
		if err != nil {
			return
		}
		go e.handleStream(st, spkiLower)
	}
}

func (e *Engine) parkQuarantinedInbound(spkiLower string, conn *quic.Conn) (*quarantinedInbound, time.Duration) {
	nowMs := time.Now().UnixMilli()
	e.quarantineMu.Lock()
	defer e.quarantineMu.Unlock()
	remMs := e.offerAcceptUntilMs - nowMs
	if remMs <= 0 {
		return nil, 0
	}
	// Evict any dead quarantined connections first, capping live quarantine slots at 16
	for k, prev := range e.quarantinedBySPKI {
		if prev.conn == nil || prev.conn.Context().Err() != nil {
			delete(e.quarantinedBySPKI, k)
		}
	}
	if old, has := e.quarantinedBySPKI[spkiLower]; has && old.conn != nil && old.conn.Context().Err() == nil && old.conn != conn {
		// Responder B's `installWinningSession` keeps the FIRST live connection and closes duplicates;
		// mirror the exact same first-wins tiebreaker here so both ends retain the same `*quic.Conn`!
		_ = conn.CloseWithError(0, "duplicate pre-punched connection")
		return nil, 0
	}
	if len(e.quarantinedBySPKI) >= 16 {
		return nil, 0
	}
	q := &quarantinedInbound{
		conn:      conn,
		authCh:    make(chan struct{}),
		adoptedCh: make(chan struct{}),
	}
	e.quarantinedBySPKI[spkiLower] = q
	waitDur := time.Duration(remMs) * time.Millisecond
	if waitDur > 6*time.Minute {
		waitDur = 6 * time.Minute
	}
	return q, waitDur
}

func (e *Engine) serveConn(conn *quic.Conn, defaultStrategy string) {
	peerSPKI, err := loomwire.PeerSPKIFromTLS(conn.ConnectionState().TLS)
	if err != nil {
		_ = conn.CloseWithError(1, "missing client cert")
		return
	}
	spkiLower := strings.ToLower(peerSPKI)

	e.mu.RLock()
	id, trusted := e.trustedBySPKI[spkiLower]
	var peer TrustedPeer
	if trusted {
		peer = e.trustedByID[id]
	}
	e.mu.RUnlock()

	var adoptedSignal chan struct{}
	if !trusted {
		// Responder B often finishes hole-punching & dials QUIC TLS 1.3 into Offerer A while the user is still
		// copying B's Answer capsule back to A. Hold the authenticated TLS connection in zero-stream quarantine
		// until A verifies B's signed Answer capsule (or the offer window expires).
		q, waitDur := e.parkQuarantinedInbound(spkiLower, conn)
		if q == nil {
			_ = conn.CloseWithError(1, "untrusted or isolated P2P peer")
			return
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-q.authCh:
			timer.Stop()
			adoptedSignal = q.adoptedCh
		case <-conn.Context().Done():
			timer.Stop()
			close(q.adoptedCh)
			return
		case <-e.rootCtx.Done():
			timer.Stop()
			close(q.adoptedCh)
			return
		case <-timer.C:
			e.quarantineMu.Lock()
			if cur := e.quarantinedBySPKI[spkiLower]; cur == q {
				delete(e.quarantinedBySPKI, spkiLower)
			}
			e.quarantineMu.Unlock()
			close(q.adoptedCh)
			_ = conn.CloseWithError(1, "untrusted P2P peer timeout")
			return
		}
		e.mu.RLock()
		id, trusted = e.trustedBySPKI[spkiLower]
		if trusted {
			peer = e.trustedByID[id]
		}
		e.mu.RUnlock()
		defaultStrategy = "pre-punched-inbound"
	}
	if !trusted || peer.Isolated {
		if adoptedSignal != nil {
			close(adoptedSignal)
		}
		_ = conn.CloseWithError(1, "untrusted or isolated P2P peer")
		return
	}

	e.registerSession(peer, conn, false, nil, defaultStrategy, 5)
	if adoptedSignal != nil {
		close(adoptedSignal)
	}
}

func (e *Engine) handleStream(st *quic.Stream, spkiLower string) {
	var kind [1]byte
	if _, err := io.ReadFull(st, kind[:]); err != nil {
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	switch kind[0] {
	case loomwire.StreamKindProbe:
		e.mu.RLock()
		rep := map[string]string{
			"nodeId": e.selfID, "name": e.selfName, "role": e.selfRole,
			"os": runtime.GOOS + "/" + runtime.GOARCH, "spki": e.identity.SPKIFingerprint,
		}
		e.mu.RUnlock()
		_ = loomwire.WriteLenJSON(st, rep)
		_ = st.Close()

	case loomwire.StreamKindTopology, loomwire.StreamKindTunnel, loomwire.StreamKindAccessRequest:
		if e.cbs.ForwardMeshStream != nil {
			e.mu.RLock()
			peerID := e.trustedBySPKI[spkiLower]
			e.mu.RUnlock()
			var wrapped loomwire.StreamReadWriteCloser = &p2pStreamAdapter{Stream: st}
			if peerID != "" {
				wrapped = e.traffic.WrapStream(peerID, wrapped)
			}
			e.cbs.ForwardMeshStream(wrapped, spkiLower, kind[0])
		} else {
			st.CancelRead(1)
			_ = st.Close()
		}

	case loomwire.StreamKindRPC:
		e.mu.RLock()
		id, ok := e.trustedBySPKI[spkiLower]
		var p TrustedPeer
		if ok {
			p = e.trustedByID[id]
		}
		e.mu.RUnlock()
		if !ok || !p.InboundAllowed() {
			_ = loomwire.WriteLenJSON(st, loomwire.RPCWireResponse{Status: http.StatusForbidden, Error: "untrusted, isolated, or inbound-unauthorized P2P peer"})
			st.CancelRead(1)
			_ = st.Close()
			return
		}
		loomwire.ServeInboundRPC(e.traffic.WrapStream(p.ID, &p2pStreamAdapter{Stream: st}), loomwire.InboundRPCConfig{
			RootCtx:        e.rootCtx,
			StreamDone:     st.Context().Done(),
			LocalHTTP:      e.localHTTP,
			Pacer:          e.pacer,
			KernelURL:      e.localKernelURL,
			InternalToken:  e.localInternalToken,
			CallerPluginID: "builtin.loomnet-p2p",
			PeerID:         p.ID,
			AllowedScopes:  p.AllowedScopes,
		})

	default:
		st.CancelRead(1)
		_ = st.Close()
	}
}

func (e *Engine) Close() {
	e.rootCancel()
	e.listenerMu.Lock()
	e.closeListenerLocked()
	e.listenerMu.Unlock()

	e.sessMu.Lock()
	for id, s := range e.sessions {
		if s.conn != nil {
			_ = s.conn.CloseWithError(0, "shutdown")
		}
		if s.auxClose != nil {
			s.auxClose()
		}
		delete(e.sessions, id)
	}
	e.sessMu.Unlock()
}

type p2pStreamAdapter struct {
	*quic.Stream
}

func (p *p2pStreamAdapter) CancelReadSide() {
	p.Stream.CancelRead(1)
}
