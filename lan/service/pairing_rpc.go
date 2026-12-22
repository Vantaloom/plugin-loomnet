package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"

	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	loomnetlanv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_lan/v1"
)

func (h *Handler) GenerateLanPairingTicket(ctx context.Context, req *connect.Request[loomnetlanv1.GenerateLanPairingTicketRequest]) (*connect.Response[loomnetlanv1.GenerateLanPairingTicketResponse], error) {
	if !h.syncIdentityFromCoordinator(ctx) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("loomnet identity unavailable"))
	}
	var tok string
	expMs := time.Now().Add(10 * time.Minute).UnixMilli()
	if cli := h.coordinatorClient(); cli != nil {
		res, err := cli.IssueTransportPairToken(ctx, connect.NewRequest(&loomnetv1.IssueTransportPairTokenRequest{TtlMs: 600_000}))
		if err != nil {
			return nil, err
		}
		tok = res.Msg.GetToken()
		expMs = res.Msg.GetExpiresAtUnixMs()
	} else {
		tok = "standalone-" + fmt.Sprintf("%d", expMs)
	}
	pin := h.quicNode.IssuePairingCredentials(tok, expMs)

	cur, _ := h.store.Get()
	eps := h.advertisedEndpoints(cur, h.quicNode.ListenPort())
	adv := strings.TrimSpace(req.Msg.GetAdvertiseAddr())
	if adv == "" && len(eps) > 0 {
		adv = eps[0]
	}
	h.mu.RLock()
	spki := h.identity.SPKIFingerprint
	h.mu.RUnlock()

	ticketURI := fmt.Sprintf("vtl-lan://%s?spki=%s&token=%s&pin=%s", adv, spki, url.QueryEscape(tok), pin)
	return connect.NewResponse(&loomnetlanv1.GenerateLanPairingTicketResponse{
		Ticket:          ticketURI,
		PinCode:         pin,
		Endpoints:       eps,
		SpkiFingerprint: spki,
		ExpiresAtUnixMs: expMs,
	}), nil
}

func parseLanTicket(raw string) (hostPort, spki, token, pin string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", "", "", err
	}
	if u.Scheme != "vtl-lan" && u.Scheme != "vtl-peer" {
		return "", "", "", "", errors.New("ticket scheme must be vtl-lan:// or vtl-peer://")
	}
	spki = strings.ToLower(strings.TrimSpace(u.Query().Get("spki")))
	if len(spki) != 64 {
		return "", "", "", "", errors.New("invalid 64-hex spki in ticket")
	}
	if _, hErr := hex.DecodeString(spki); hErr != nil {
		return "", "", "", "", hErr
	}
	return u.Host, spki, strings.TrimSpace(u.Query().Get("token")), strings.TrimSpace(u.Query().Get("pin")), nil
}

func (h *Handler) ConnectLanPeer(ctx context.Context, req *connect.Request[loomnetlanv1.ConnectLanPeerRequest]) (*connect.Response[loomnetlanv1.ConnectLanPeerResponse], error) {
	if !h.syncIdentityFromCoordinator(ctx) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("loomnet identity unavailable"))
	}
	hostPort := strings.TrimSpace(req.Msg.GetHostPort())
	spki := strings.ToLower(strings.TrimSpace(req.Msg.GetSpkiFingerprint()))
	pin := strings.TrimSpace(req.Msg.GetPinCode())
	var token string

	if rawTicket := strings.TrimSpace(req.Msg.GetTicket()); rawTicket != "" {
		var err error
		hostPort, spki, token, pin, err = parseLanTicket(rawTicket)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	if hostPort == "" || len(spki) != 64 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("host_port and 64-hex spki_fingerprint are required"))
	}
	h.mu.RLock()
	selfSPKI := h.identity.SPKIFingerprint
	h.mu.RUnlock()
	if strings.EqualFold(spki, selfSPKI) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("cannot pair machine with itself"))
	}

	paired, rtt, err := h.quicNode.ConnectOrPair(ctx, hostPort, spki, token, pin, req.Msg.GetCustomName())
	if err != nil {
		return connect.NewResponse(&loomnetlanv1.ConnectLanPeerResponse{
			Ok:           false,
			ErrorMessage: err.Error(),
			Snapshot:     h.buildLanSnapshot(),
		}), nil
	}
	return connect.NewResponse(&loomnetlanv1.ConnectLanPeerResponse{
		Ok:         true,
		PeerNodeId: paired.ID,
		RttMs:      rtt,
		Snapshot:   h.buildLanSnapshot(),
	}), nil
}

func (h *Handler) ProbeLanEndpoint(ctx context.Context, req *connect.Request[loomnetlanv1.ProbeLanEndpointRequest]) (*connect.Response[loomnetlanv1.ProbeLanEndpointResponse], error) {
	hp := strings.TrimSpace(req.Msg.GetHostPort())
	if hp == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("host_port is required"))
	}
	_ = h.syncIdentityFromCoordinator(ctx)
	nID, name, spki, rtt, err := h.quicNode.Probe(ctx, hp)
	if err != nil {
		return connect.NewResponse(&loomnetlanv1.ProbeLanEndpointResponse{
			Reachable:    false,
			ErrorMessage: err.Error(),
		}), nil
	}
	return connect.NewResponse(&loomnetlanv1.ProbeLanEndpointResponse{
		Reachable:    true,
		RttMs:        rtt,
		RemoteNodeId: nID,
		RemoteName:   name,
		RemoteSpki:   spki,
	}), nil
}
