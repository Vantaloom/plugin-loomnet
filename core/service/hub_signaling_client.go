package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/websocket"

	"vantaloom.dev/plugins/loomnet/reason"
	accountv1 "vantaloom.dev/proto/gen/vantaloom/plugins/account/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/account/v1/accountv1connect"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/sdk/go/transport"
)

type hubPeerInfoDTO struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Platform           string   `json:"platform"`
	Arch               string   `json:"arch"`
	LocalIP            string   `json:"localIp"`
	PublicIP           string   `json:"publicIp"`
	OverlayFingerprint string   `json:"overlayFingerprint"`
	SPKIFingerprint    string   `json:"spkiFingerprint"`
	OverlayEndpoints   []string `json:"overlayEndpoints"`
	HubConnected       bool     `json:"hubConnected"`
	HubViaMachineID    string   `json:"hubViaMachineId"`
}

type hubTopologyEdgeDTO struct {
	ID              string   `json:"id"`
	PinnedVia       string   `json:"pinnedVia"`
	FromMachineID   string   `json:"fromMachineId"`
	ToMachineID     string   `json:"toMachineId"`
	FromMachineName string   `json:"fromMachineName"`
	ToMachineName   string   `json:"toMachineName"`
	AuthState       string   `json:"authState"`
	Connected       bool     `json:"connected"`
	Transport       string   `json:"transport"`
	ViaMachineIDs   []string `json:"viaMachineIds"`
	ViaMachineNames []string `json:"viaMachineNames"`
	RTTMs           int      `json:"rttMs"`
	LastError       string   `json:"lastError"`
}

type hubTopologyResponseDTO struct {
	Machines []hubPeerInfoDTO     `json:"machines"`
	Edges    []hubTopologyEdgeDTO `json:"edges"`
}

type hubSignalFrame struct {
	Type    string          `json:"type"`
	From    string          `json:"from,omitempty"` // Hub 按登录的设备填，发送方写了也不算
	To      string          `json:"to,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

func (h *Handler) hubSignedIn(ctx context.Context) (signedIn bool, endpoint string, err error) {
	res, err := h.hubCredentials(ctx, false)
	if err != nil {
		return false, "", err
	}
	return res.SignedIn, strings.TrimRight(res.HubEndpoint, "/"), nil
}

func (h *Handler) hubCredentials(ctx context.Context, signal bool) (*accountv1.ResolveInternalHubTokenResponse, error) {
	if h.kernelURL == "" || h.internalToken == "" {
		return &accountv1.ResolveInternalHubTokenResponse{}, nil
	}
	capHC := transport.CapabilityHTTPClient(h.internalHTTP, "account", h.internalToken, "builtin.loomnet")
	accCli := accountv1connect.NewAccountServiceClient(capHC, h.kernelURL, transport.DefaultConnectOptions()...)
	req := connect.NewRequest(&accountv1.ResolveInternalHubTokenRequest{ForSignaling: signal})
	req.Header().Set("X-Vantaloom-Internal-Token", h.internalToken)
	res, err := accCli.ResolveInternalHubToken(ctx, req)
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (h *Handler) callHubViaAccountProxy(ctx context.Context, method, hubPath string, payload any) (int, []byte, error) {
	if h.kernelURL == "" || h.internalToken == "" {
		return 0, nil, errors.New("kernel URL unset")
	}
	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		rawPayload = b
	}
	envBytes, _ := json.Marshal(map[string]any{
		"method": method,
		"path":   hubPath,
		"body":   rawPayload,
	})
	hc := transport.CapabilityHTTPClient(h.internalHTTP, "account", h.internalToken, "builtin.loomnet")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.kernelURL+"/internal/account/hub-forward", bytes.NewReader(envBytes))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, body, nil
}

// hubHTTPProblem 给 Hub（或者替它转发的账号插件）的失败回应编号。
func hubHTTPProblem(status int, raw []byte) error {
	if status == http.StatusUnauthorized {
		return errSignedOut
	}
	var body struct{ Error string }
	if json.Unmarshal(raw, &body) != nil || body.Error == "" {
		body.Error = fmt.Sprintf("HTTP %d", status)
	}
	return reason.New(reason.HubUnreachable, body.Error)
}

func (h *Handler) collectLocalOverlayEndpoints(cur persistedLoomState) ([]string, string) {
	// An empty array explicitly withdraws our last advertised addresses.
	eps := []string{}
	addEP := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" || slices.Contains(eps, ep) {
			return
		}
		if host, _, err := net.SplitHostPort(ep); err == nil && (host == "0.0.0.0" || host == "::") {
			return
		}
		eps = append(eps, ep)
	}
	if cur.Direct.Enabled && cur.Direct.PublicHostPort != "" {
		addEP(cur.Direct.PublicHostPort)
	}
	h.tpMu.RLock()
	for id, tp := range h.transportProviders {
		// Only the signed punch exchange can advertise a P2P socket.
		if id == "p2p" {
			continue
		}
		if tp.summary != nil && tp.summary.GetEnabled() {
			addEP(tp.summary.GetPublicEndpoint())
			for _, lc := range tp.summary.GetLocalCandidates() {
				addEP(lc)
			}
		}
	}
	h.tpMu.RUnlock()
	if lo := h.meshNode.LocalLoopbackAddr(); lo != "" {
		addEP(lo)
	}
	addEP(h.meshNode.ListenAddr())

	localIP := "127.0.0.1"
	for _, ep := range eps {
		if host, _, err := net.SplitHostPort(ep); err == nil {
			if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
				localIP = host
				break
			}
		}
	}
	return eps, localIP
}

func (h *Handler) ensureHubMachineRegistered(ctx context.Context, cur persistedLoomState) (string, error) {
	if id := strings.TrimSpace(cur.HubMachineID); id != "" {
		return id, nil
	}
	code, raw, err := h.callHubViaAccountProxy(ctx, http.MethodPost, "/api/machines/token", map[string]any{})
	if err != nil {
		return "", err
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return "", hubHTTPProblem(code, raw)
	}
	var tokRes struct {
		DeviceToken string `json:"deviceToken"`
	}
	if json.Unmarshal(raw, &tokRes) != nil || tokRes.DeviceToken == "" {
		return "", errors.New("hub returned empty deviceToken")
	}
	_, localIP := h.collectLocalOverlayEndpoints(cur)
	hwID := strings.TrimSpace(cur.HardwareID)
	if hwID == "" {
		hwID = cur.NodeID
	}
	cCode, cRaw, cErr := h.callHubViaAccountProxy(ctx, http.MethodPost, "/api/connect", map[string]any{
		"deviceToken": tokRes.DeviceToken,
		"hardwareId":  hwID,
		"name":        cur.SelfName,
		"platform":    runtime.GOOS,
		"arch":        runtime.GOARCH,
		"localIp":     localIP,
	})
	if cErr != nil {
		return "", cErr
	}
	if cCode != http.StatusCreated && cCode != http.StatusOK {
		return "", hubHTTPProblem(cCode, cRaw)
	}
	var connRes struct {
		Machine struct {
			ID string `json:"id"`
		} `json:"machine"`
	}
	if json.Unmarshal(cRaw, &connRes) != nil || strings.TrimSpace(connRes.Machine.ID) == "" {
		return "", errors.New("hub connect returned empty machine.id")
	}
	hubID := strings.TrimSpace(connRes.Machine.ID)
	_, _, _ = h.store.Update(0, func(s persistedLoomState) (persistedLoomState, error) {
		s.HubMachineID = hubID
		return s, nil
	})
	return hubID, nil
}

func (h *Handler) wakeHubReconcile() {
	select {
	case h.hubSignalWakeCh <- struct{}{}:
	default:
	}
}

func (h *Handler) hubSignalingLoop(ctx context.Context) {
	backoff := 200 * time.Millisecond
	failures := 0
	useAlternate := false
	var lastHub string
	var lastPreference bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		credentials, err := h.hubCredentials(ctx, true)
		if err != nil {
			h.hubState(false, "", reason.Wrap(reason.HubUnreachable, err))
			backoff = 2 * time.Second
			continue
		}
		hubURL := strings.TrimRight(credentials.HubEndpoint, "/")
		if lastHub != hubURL || lastPreference != credentials.PreferDirect {
			failures = 0
			useAlternate = false
			lastHub = hubURL
			lastPreference = credentials.PreferDirect
		}
		if !credentials.SignedIn || hubURL == "" || strings.TrimSpace(credentials.BearerToken) == "" {
			h.hubState(false, hubURL, errSignedOut)
			backoff = 2 * time.Second
			continue
		}
		cur, _ := h.store.Get()
		hubID, err := h.ensureHubMachineRegistered(ctx, cur)
		if err != nil {
			h.hubState(true, hubURL, reason.Or(reason.HubUnreachable, err))
			backoff = 3 * time.Second
			continue
		}
		endpoint := hubURL
		direct := credentials.DirectEndpoint != "" && credentials.PreferDirect != useAlternate
		if direct {
			endpoint = credentials.DirectEndpoint
		}
		dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		ws, err := h.dialHubSignal(dialCtx, credentials, endpoint, direct, hubID)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			if failures >= 2 && credentials.DirectEndpoint != "" {
				useAlternate = !useAlternate
				failures = 0
			}
			h.hubState(true, hubURL, reason.Or(reason.HubUnreachable, err))
			backoff = min(max(backoff*2, time.Second), 8*time.Second)
			continue
		}
		failures = 0
		useAlternate = false
		backoff = time.Second
		h.hubMu.Lock()
		h.hubWS, h.lastCheckedMs = ws, time.Now().UnixMilli()
		h.lastLinks, h.hubRetries = nil, nil
		h.hubMu.Unlock()
		h.hubState(true, hubURL, nil)
		h.wakeHubReconcile()

		err = h.receiveHubSignals(ctx, ws, hubID)
		h.hubMu.Lock()
		h.hubWS = nil
		h.hubMu.Unlock()
		if ctx.Err() != nil {
			return
		}
		h.hubState(true, hubURL, reason.Wrap(reason.HubUnreachable, err))
	}
}

func (h *Handler) receiveHubSignals(ctx context.Context, ws *websocket.Conn, hubID string) error {
	stopWatch := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer func() {
		stopWatch()
		_ = ws.Close()
	}()
	for {
		var raw string
		if err := websocket.Message.Receive(ws, &raw); err != nil {
			return err
		}
		var sig hubSignalFrame
		if json.Unmarshal([]byte(raw), &sig) != nil {
			continue
		}
		switch sig.Type {
		case "loom-retry":
			if sig.To != hubID || sig.From == "" || sig.From == hubID {
				continue
			}
			var hint struct{ Via string }
			if json.Unmarshal(sig.Payload, &hint) != nil {
				continue
			}
			h.hubMu.Lock()
			if h.hubRetries == nil {
				h.hubRetries = map[string]string{}
			}
			h.hubRetries[sig.From] = hint.Via
			h.hubMu.Unlock()
			h.wakeHubReconcile()
		case "loom-refresh-relay":
			if sig.To == hubID && sig.From == "" {
				go h.retryProvider("public", &loomnetv1.ProbeTransportPeerRequest{Reconnect: true})
			}
		case "directional-access-request", "directional-edge-updated":
			h.wakeHubReconcile()
		case signalPunchOffer:
			go h.receivePunchOffer(ctx, sig)
		case signalPunchAnswer, signalPunchRefused:
			h.receivePunchAnswer(sig)
		case "directional-access-revoked":
			h.hubReconcileMu.Lock()
			h.applyHubEdgeRevocation(hubID, strings.TrimSpace(sig.From), strings.TrimSpace(sig.To))
			h.hubReconcileMu.Unlock()
			h.wakeHubReconcile()
		}
	}
}

func buildHubSignalWSURL(hubURL, machineID string) (string, error) {
	u, err := url.Parse(hubURL)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	default:
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/ws/signal"
	q := u.Query()
	q.Set("machineId", machineID)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
