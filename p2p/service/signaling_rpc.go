package service

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/transport"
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
		hmacSecret:    hmacSecret,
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

	hmacSecret := p2p.DerivePunchHMACKey(offer.SessionID, offer.Card.SPKI, offer.PunchNonceHex)
	cur, _ := h.store.Get()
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
			res, pErr := h.engine.ExecuteHolePunch(pCtx, p2p.PunchOptions{
				SessionID:            offerCap.SessionID,
				HMACSecret:           hmacSecret,
				RemoteCapsule:        offerCap,
				CustomPeerName:       customName,
				EnableIPv6:           cur.EnableIPv6,
				EnableBirthday:       cur.EnableBirthdayParadox,
				BirthdaySocketBudget: cur.BirthdaySocketBudget,
			})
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

	cur, _ := h.store.Get()
	pCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	res, err := h.engine.ExecuteHolePunch(pCtx, p2p.PunchOptions{
		SessionID:            ans.SessionID,
		HMACSecret:           rec.hmacSecret,
		RemoteCapsule:        *ans,
		CustomPeerName:       req.Msg.GetCustomName(),
		EnableIPv6:           cur.EnableIPv6,
		EnableBirthday:       cur.EnableBirthdayParadox,
		BirthdaySocketBudget: cur.BirthdaySocketBudget,
	})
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

func meshEnvelopeSigningBytes(targetID, senderID, senderSPKI, kind, capsule string, tsMs int64) []byte {
	return []byte(fmt.Sprintf("vtl-p2p-mesh-sig-v3|%s|%s|%s|%s|%s|%d",
		targetID, senderID, strings.ToLower(senderSPKI), kind, capsule, tsMs,
	))
}

func (h *Handler) punchPeerViaMesh(ctx context.Context, peerNodeID string) (*p2p.PunchResult, error) {
	cli := h.coordinatorClient()
	if cli == nil {
		return nil, errors.New("loomnet coordinator unavailable for mesh signaling")
	}
	if !h.syncIdentityFromCoordinator(ctx) {
		return nil, errors.New("loomnet identity unavailable")
	}
	prof := h.ensureFreshNAT(ctx)
	nowMs := time.Now().UnixMilli()
	expMs := nowMs + 2*60*1000

	h.mu.RLock()
	id, nID, name, role := h.identity, h.nodeID, h.selfName, h.selfRole
	h.mu.RUnlock()

	offerStr, offerObj, err := p2p.MintSignedCapsule(id, "offer", "", "", "", nID, name, role, prof, h.engine.ListenPort(), nowMs, expMs)
	if err != nil {
		return nil, err
	}
	hmacSecret := p2p.DerivePunchHMACKey(offerObj.SessionID, offerObj.Card.SPKI, offerObj.PunchNonceHex)

	envSig := ed25519.Sign(id.PrivateKey, meshEnvelopeSigningBytes(peerNodeID, nID, id.SPKIFingerprint, "offer", offerStr, nowMs))
	relayRes, err := cli.RelayP2PSignalingOverMesh(ctx, connect.NewRequest(&loomnetv1.RelayP2PSignalingOverMeshRequest{
		TargetNodeId:     peerNodeID,
		SenderNodeId:     nID,
		SenderSpki:       id.SPKIFingerprint,
		Kind:             "offer",
		Capsule:          offerStr,
		SenderUnixMs:     nowMs,
		Ed25519Signature: envSig,
	}))
	if err != nil {
		return nil, err
	}
	if !relayRes.Msg.GetAccepted() {
		return nil, errors.New(relayRes.Msg.GetErrorMessage())
	}

	ans, err := p2p.ParseAndVerifyCapsule(relayRes.Msg.GetAnswerCapsule(), "answer", time.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	if ans.SessionID != offerObj.SessionID || !strings.EqualFold(ans.TargetSPKI, id.SPKIFingerprint) {
		return nil, errors.New("mesh answer capsule session/target mismatch")
	}

	cur, _ := h.store.Get()
	return h.engine.ExecuteHolePunch(ctx, p2p.PunchOptions{
		SessionID:            offerObj.SessionID,
		HMACSecret:           hmacSecret,
		RemoteCapsule:        *ans,
		EnableIPv6:           cur.EnableIPv6,
		EnableBirthday:       cur.EnableBirthdayParadox,
		BirthdaySocketBudget: cur.BirthdaySocketBudget,
	})
}

func (h *Handler) PunchTrustedPeer(ctx context.Context, req *connect.Request[loomnetp2pv1.PunchTrustedPeerRequest]) (*connect.Response[loomnetp2pv1.PunchTrustedPeerResponse], error) {
	peerID := strings.TrimSpace(req.Msg.GetPeerNodeId())
	if peerID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("peer_node_id is required"))
	}
	pCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	res, err := h.punchPeerViaMesh(pCtx, peerID)
	if err != nil {
		return connect.NewResponse(&loomnetp2pv1.PunchTrustedPeerResponse{
			Connected:    false,
			ErrorMessage: err.Error(),
			Snapshot:     h.buildP2PSnapshot(),
		}), nil
	}
	return connect.NewResponse(&loomnetp2pv1.PunchTrustedPeerResponse{
		Connected:    true,
		StrategyUsed: res.StrategyUsed,
		RemoteAddr:   res.RemoteAddr,
		RttMs:        res.RTTMs,
		Snapshot:     h.buildP2PSnapshot(),
	}), nil
}

// DeliverMeshP2PSignaling handles an incoming Ed25519-signed P2P Offer delivered over an existing `A - B - C` mesh path,
// immediately starting `C`'s hole puncher toward `A` and returning `C`'s signed Answer capsule!
func (h *Handler) DeliverMeshP2PSignaling(ctx context.Context, req *connect.Request[loomnetv1.DeliverMeshP2PSignalingRequest]) (*connect.Response[loomnetv1.DeliverMeshP2PSignalingResponse], error) {
	if h.kernelURL != "" && strings.TrimSpace(req.Header().Get(transport.CallerPluginHeader)) != "builtin.loomnet" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("DeliverMeshP2PSignaling restricted to builtin.loomnet"))
	}
	env := req.Msg.GetEnvelope()
	if env == nil || env.GetKind() != "offer" || strings.TrimSpace(env.GetSenderNodeId()) == "" || strings.TrimSpace(env.GetSenderSpki()) == "" {
		return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
			Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: "invalid mesh signaling envelope"},
		}), nil
	}
	if !h.syncIdentityFromCoordinator(ctx) {
		return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
			Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: "p2p identity not ready"},
		}), nil
	}
	nowMs := time.Now().UnixMilli()
	offer, err := p2p.ParseAndVerifyCapsule(env.GetCapsule(), "offer", nowMs)
	if err != nil {
		return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
			Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: err.Error()},
		}), nil
	}
	if offer.Card.NodeID != strings.TrimSpace(env.GetSenderNodeId()) || !strings.EqualFold(offer.Card.SPKI, strings.TrimSpace(env.GetSenderSpki())) {
		return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
			Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: "capsule identity does not match authenticated mesh sender"},
		}), nil
	}
	if existing, hasExisting := h.engine.TrustedPeerByID(offer.Card.NodeID); hasExisting && !strings.EqualFold(existing.SPKI, offer.Card.SPKI) {
		return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
			Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: "capsule SPKI conflicts with pinned trusted peer"},
		}), nil
	}
	// Verify outer envelope signature matches the verified inner capsule's Ed25519 public key!
	pubBytes, _ := hex.DecodeString(offer.Card.PubKeyHex)
	if len(pubBytes) != ed25519.PublicKeySize || !ed25519.Verify(
		ed25519.PublicKey(pubBytes),
		meshEnvelopeSigningBytes(env.GetTargetNodeId(), env.GetSenderNodeId(), env.GetSenderSpki(), env.GetKind(), env.GetCapsule(), env.GetSenderUnixMs()),
		env.GetEd25519Signature(),
	) {
		return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
			Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: "forged mesh signaling envelope signature"},
		}), nil
	}

	prof := h.ensureFreshNAT(ctx)
	h.mu.RLock()
	id, nID, name, role := h.identity, h.nodeID, h.selfName, h.selfRole
	h.mu.RUnlock()

	ansStr, _, err := p2p.MintSignedCapsule(
		id, "answer", offer.SessionID, offer.PunchNonceHex, offer.Card.SPKI,
		nID, name, role, prof, h.engine.ListenPort(), nowMs, offer.ExpiresUnixMs,
	)
	if err != nil {
		return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
			Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: false, ErrorMessage: err.Error()},
		}), nil
	}

	hmacSecret := p2p.DerivePunchHMACKey(offer.SessionID, offer.Card.SPKI, offer.PunchNonceHex)
	cur, _ := h.store.Get()
	go func(offerCap p2p.SignedCapsule) {
		pCtx, cancel := context.WithTimeout(h.rootCtx, 15*time.Second)
		defer cancel()
		_, _ = h.engine.ExecuteHolePunch(pCtx, p2p.PunchOptions{
			SessionID:            offerCap.SessionID,
			HMACSecret:           hmacSecret,
			RemoteCapsule:        offerCap,
			EnableIPv6:           cur.EnableIPv6,
			EnableBirthday:       cur.EnableBirthdayParadox,
			BirthdaySocketBudget: cur.BirthdaySocketBudget,
		})
	}(*offer)

	return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{
		Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{
			Accepted:        true,
			AnswerCapsule:   ansStr,
			ResponderUnixMs: time.Now().UnixMilli(),
		},
	}), nil
}
