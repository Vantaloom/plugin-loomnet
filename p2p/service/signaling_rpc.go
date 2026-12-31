package service

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

func (h *Handler) CreateP2POfferCapsule(ctx context.Context, _ *connect.Request[loomnetp2pv1.CreateP2POfferCapsuleRequest]) (*connect.Response[loomnetp2pv1.CreateP2POfferCapsuleResponse], error) {
	if !h.syncIdentityFromCoordinator(ctx) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("loomnet identity unavailable"))
	}
	prof := h.ensureFreshNAT(ctx)
	nowMs := time.Now().UnixMilli()
	expMs := nowMs + 10*60*1000

	h.mu.RLock()
	id, nID, name, role := h.identity, h.nodeID, h.selfName, h.selfRole
	h.mu.RUnlock()

	capStr, capObj, err := p2p.MintSignedCapsule(id, "offer", "", "", "", nID, name, role, prof, h.engine.ListenPort(), nowMs, expMs)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	hmacSecret := p2p.DerivePunchHMACKey(capObj.SessionID, capObj.Card.SPKI, capObj.PunchNonceHex)

	h.engine.ExtendOfferAcceptWindow(expMs)
	var unreg func()
	if demux, _, _ := h.engine.PrimaryDemux(); demux != nil {
		unreg = demux.RegisterPunchSession(capObj.SessionID, hmacSecret, func(_ *net.UDPAddr, _ bool) {})
	}
	h.mu.Lock()
	h.pendingOffers[capObj.SessionID] = pendingOfferRecord{
		offer:         capObj,
		profile:       prof,
		unregPrePunch: unreg,
		expiresUnixMs: expMs,
	}
	h.mu.Unlock()

	return connect.NewResponse(&loomnetp2pv1.CreateP2POfferCapsuleResponse{
		SessionId:       capObj.SessionID,
		OfferCapsule:    capStr,
		NatProfile:      prof,
		ExpiresAtUnixMs: expMs,
	}), nil
}

func (h *Handler) AcceptP2POfferCapsule(ctx context.Context, req *connect.Request[loomnetp2pv1.AcceptP2POfferCapsuleRequest]) (*connect.Response[loomnetp2pv1.AcceptP2POfferCapsuleResponse], error) {
	if !h.syncIdentityFromCoordinator(ctx) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("loomnet identity unavailable"))
	}
	nowMs := time.Now().UnixMilli()
	offer, err := p2p.ParseAndVerifyCapsule(req.Msg.GetOfferCapsule(), "offer", nowMs)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	h.mu.RLock()
	id, nID, name, role := h.identity, h.nodeID, h.selfName, h.selfRole
	h.mu.RUnlock()
	if strings.EqualFold(offer.Card.SPKI, id.SPKIFingerprint) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("cannot accept P2P offer from self"))
	}

	prof := h.ensureFreshNAT(ctx)
	expMs := offer.ExpiresUnixMs
	ansStr, _, err := p2p.MintSignedCapsule(
		id, "answer", offer.SessionID, offer.PunchNonceHex, offer.Card.SPKI,
		nID, name, role, prof, h.engine.ListenPort(), nowMs, expMs,
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	customName := strings.TrimSpace(req.Msg.GetCustomName())

	// Immediately launch background hole-puncher on B (up to 6m window until capsule expiry) so B's NAT punches stay warm while user copies Answer back to A!
	go func(offerCap p2p.SignedCapsule) {
		ttlMs := offerCap.ExpiresUnixMs - time.Now().UnixMilli()
		win := 360 * time.Second
		if ttlMs > 5000 && time.Duration(ttlMs)*time.Millisecond < win {
			win = time.Duration(ttlMs) * time.Millisecond
		}
		pCtx, cancel := context.WithTimeout(h.rootCtx, win)
		defer cancel()
		for pCtx.Err() == nil {
			res, pErr := h.pairWithCapsule(pCtx, offerCap, offerCap, prof, customName)
			if pErr != nil || res == nil {
				return
			}
			conn, _ := h.engine.ActiveConn(res.PeerID)
			if conn == nil {
				return
			}
			select {
			case <-pCtx.Done():
				return
			case <-conn.Context().Done():
				if p, ok := h.engine.TrustedPeerByID(res.PeerID); !ok || p.Isolated {
					return
				}
				select {
				case <-pCtx.Done():
					return
				case <-time.After(800 * time.Millisecond):
				}
			}
		}
	}(*offer)

	peerName := customName
	if peerName == "" {
		peerName = offer.Card.Name
	}
	return connect.NewResponse(&loomnetp2pv1.AcceptP2POfferCapsuleResponse{
		SessionId:       offer.SessionID,
		AnswerCapsule:   ansStr,
		PeerNodeId:      offer.Card.NodeID,
		PeerName:        peerName,
		ExpiresAtUnixMs: expMs,
		Snapshot:        h.buildP2PSnapshot(),
	}), nil
}

func (h *Handler) CompleteP2PHandshake(ctx context.Context, req *connect.Request[loomnetp2pv1.CompleteP2PHandshakeRequest]) (*connect.Response[loomnetp2pv1.CompleteP2PHandshakeResponse], error) {
	if !h.syncIdentityFromCoordinator(ctx) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("loomnet identity unavailable"))
	}
	nowMs := time.Now().UnixMilli()
	ans, err := p2p.ParseAndVerifyCapsule(req.Msg.GetAnswerCapsule(), "answer", nowMs)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if sid := strings.TrimSpace(req.Msg.GetSessionId()); sid != "" && sid != ans.SessionID {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("answer capsule session_id mismatch"))
	}

	h.mu.Lock()
	rec, ok := h.pendingOffers[ans.SessionID]
	if ok {
		if rec.unregPrePunch != nil {
			rec.unregPrePunch()
		}
		delete(h.pendingOffers, ans.SessionID)
	}
	selfSPKI := h.identity.SPKIFingerprint
	h.mu.Unlock()

	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no matching pending P2P offer session found"))
	}
	if !strings.EqualFold(ans.TargetSPKI, selfSPKI) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("answer capsule is bound to a different machine SPKI"))
	}

	pCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	res, err := h.pairWithCapsule(pCtx, rec.offer, *ans, rec.profile, req.Msg.GetCustomName())
	if err != nil {
		return connect.NewResponse(&loomnetp2pv1.CompleteP2PHandshakeResponse{
			Connected:    false,
			PeerNodeId:   ans.Card.NodeID,
			ErrorMessage: err.Error(),
			Snapshot:     h.buildP2PSnapshot(),
		}), nil
	}
	return connect.NewResponse(&loomnetp2pv1.CompleteP2PHandshakeResponse{
		Connected:    true,
		PeerNodeId:   res.PeerID,
		StrategyUsed: res.StrategyUsed,
		RemoteAddr:   res.RemoteAddr,
		RttMs:        res.RTTMs,
		Snapshot:     h.buildP2PSnapshot(),
	}), nil
}

func (h *Handler) pairWithCapsule(ctx context.Context, offer, remote p2p.SignedCapsule, prof *loomnetp2pv1.NatProfile, name string) (*p2p.PunchResult, error) {
	attempt := h.startAttempt(remote.Card.NodeID, remote.Kind == "offer", true)
	attempt.Network(offer.Card.TimestampUnixMs, prof.GetBehavior(), remote.NatBehavior)
	attempt.Mapping(prof, false)
	opts := h.punchOptions(offer, remote, prof, attempt)
	opts.Pairing = true
	opts.CustomPeerName = name
	res, err := h.engine.ExecuteHolePunch(ctx, opts)
	attempt.Finish(res, err)
	return res, err
}
