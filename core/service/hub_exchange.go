package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

// 打洞要先交换两边的地址。两台电脑还没有别的线路时，经 Hub 的信令交换；内容由两端签名，Hub 改不了。
const (
	signalPunchOffer   = "loom-offer"  // 发起的一端 → 对方
	signalPunchAnswer  = "loom-answer" // 对方 → 发起的一端
	signalPunchRefused = "loom-nack"   // Hub → 发起的一端：没有转过去

	punchAnswerWait = 12 * time.Second
	punchFrameLimit = 32 << 10
	punchOffersMax  = 8 // 同时处理几个，多的直接回绝
)

type punchOffer struct {
	Version int           `json:"v"`
	ID      string        `json:"id"`
	Offer   punchEnvelope `json:"offer"`
}

type punchEnvelope struct {
	TargetNodeID string `json:"targetNodeId"`
	SenderNodeID string `json:"senderNodeId"`
	SenderSPKI   string `json:"senderSpki"`
	Kind         string `json:"kind"`
	Capsule      string `json:"capsule"`
	SenderUnixMs int64  `json:"senderUnixMs"`
	Signature    []byte `json:"ed25519Signature"`
}

// punchAnswer 也是 loom-nack 的内容，那时只有 Code 和 Message。
type punchAnswer struct {
	Version  int         `json:"v"`
	ID       string      `json:"id"`
	Accepted bool        `json:"accepted"`
	Answer   string      `json:"answer,omitempty"`
	Code     reason.Code `json:"code,omitempty"`
	Message  string      `json:"message,omitempty"`
}

type punchWaiter struct {
	from   string // 只收这台设备的回答
	answer chan punchAnswer
}

// exchangeOverHub 把打洞邀请经 Hub 交给 peer，等它回答。
func (h *Handler) exchangeOverHub(ctx context.Context, peer mesh.PeerTrust, req *loomnetv1.RelayP2PSignalingOverMeshRequest) (string, error) {
	h.hubMu.RLock()
	spki := strings.ToLower(peer.SPKIFingerprint)
	hubID, presence := h.hubNodeToMachineID[spki], h.hubPresence[spki]
	h.hubMu.RUnlock()
	switch problem := h.hubProblem(); {
	case problem != "":
		return "", reason.FromText(reason.HubUnreachable, problem)
	case hubID == "":
		return "", reason.New(reason.TargetOffline, "Hub 上没有这台设备")
	case !presence.connected && presence.via:
		return "", reason.New(reason.DirectFailed, "对方没有直接连着 Hub，没法交换打洞信息")
	case !presence.connected:
		return "", reason.New(reason.TargetOffline, "")
	}

	id := make([]byte, 12)
	_, _ = rand.Read(id)
	offer := punchOffer{Version: 1, ID: hex.EncodeToString(id), Offer: punchEnvelope{
		TargetNodeID: req.GetTargetNodeId(), SenderNodeID: req.GetSenderNodeId(), SenderSPKI: req.GetSenderSpki(),
		Kind: req.GetKind(), Capsule: req.GetCapsule(), SenderUnixMs: req.GetSenderUnixMs(), Signature: req.GetEd25519Signature(),
	}}
	payload, err := json.Marshal(offer)
	if err != nil {
		return "", err
	}
	waiter := punchWaiter{from: hubID, answer: make(chan punchAnswer, 1)}
	h.punchMu.Lock()
	h.punchWaiters[offer.ID] = waiter
	h.punchMu.Unlock()
	defer func() {
		h.punchMu.Lock()
		delete(h.punchWaiters, offer.ID)
		h.punchMu.Unlock()
	}()
	if err := h.sendHubSignal(hubSignalFrame{Type: signalPunchOffer, To: hubID, Payload: payload}); err != nil {
		return "", reason.Wrap(reason.HubUnreachable, err)
	}
	ctx, cancel := context.WithTimeout(ctx, punchAnswerWait)
	defer cancel()
	select {
	case got := <-waiter.answer:
		if !got.Accepted {
			code := got.Code
			if !slices.Contains(reason.Codes(), code) {
				code = reason.DirectFailed
			}
			return "", reason.New(code, got.Message)
		}
		return got.Answer, nil
	case <-ctx.Done():
		return "", reason.New(reason.DirectFailed, "对方没有回答打洞邀请，可能是旧版本")
	}
}

// receivePunchAnswer 把 Hub 转来的回答交给等着的那一次。对不上的丢掉。
func (h *Handler) receivePunchAnswer(frame hubSignalFrame) {
	var got punchAnswer
	if len(frame.Payload) > punchFrameLimit || json.Unmarshal(frame.Payload, &got) != nil {
		return
	}
	h.punchMu.Lock()
	defer h.punchMu.Unlock()
	waiter, ok := h.punchWaiters[got.ID]
	if !ok || frame.Type == signalPunchAnswer && frame.From != waiter.from {
		return
	}
	got.Accepted = got.Accepted && frame.Type == signalPunchAnswer
	select {
	case waiter.answer <- got:
	default:
	}
}

// receivePunchOffer 替本机的打洞插件收下邀请。发件人由 Hub 填，还要和登记的密钥对得上，并且批准过连线。
func (h *Handler) receivePunchOffer(ctx context.Context, frame hubSignalFrame) {
	var got punchOffer
	if len(frame.Payload) > punchFrameLimit || json.Unmarshal(frame.Payload, &got) != nil || got.Version != 1 || got.ID == "" || frame.From == "" {
		return
	}
	reply := punchAnswer{Version: 1, ID: got.ID}
	select {
	case h.punchOffers <- struct{}{}:
		answer, err := h.answerPunchOffer(ctx, frame.From, got.Offer)
		<-h.punchOffers
		if err != nil {
			reply.Code = reason.Of(err)
		} else {
			reply.Accepted, reply.Answer = true, answer
		}
	default:
		reply.Code, reply.Message = reason.DirectFailed, "对方正忙着处理别的连接"
	}
	payload, err := json.Marshal(reply)
	if err != nil {
		return
	}
	// 发不出去时对方等不到回答，会按没有应答处理，然后重试。
	_ = h.sendHubSignal(hubSignalFrame{Type: signalPunchAnswer, To: frame.From, Payload: payload})
}

func (h *Handler) answerPunchOffer(ctx context.Context, from string, offer punchEnvelope) (string, error) {
	peer, ok := h.approvedPeerOnHub(from)
	if !ok {
		h.syncHub(ctx) // 可能刚刚批准，这边还没有同步到
		if peer, ok = h.approvedPeerOnHub(from); !ok {
			return "", reason.New(reason.AuthPending, "")
		}
	}
	if peer.Isolated {
		return "", reason.New(reason.AuthDenied, "")
	}
	if !strings.EqualFold(peer.SPKIFingerprint, strings.TrimSpace(offer.SenderSPKI)) {
		return "", reason.New(reason.KeyMismatch, "")
	}
	ctx, cancel := context.WithTimeout(ctx, punchAnswerWait)
	defer cancel()
	res, err := h.transportRPCClient("p2p").DeliverMeshP2PSignaling(ctx, connect.NewRequest(&loomnetv1.DeliverMeshP2PSignalingRequest{
		Envelope: &loomnetv1.RelayP2PSignalingOverMeshRequest{
			TargetNodeId: offer.TargetNodeID, SenderNodeId: offer.SenderNodeID, SenderSpki: offer.SenderSPKI,
			Kind: offer.Kind, Capsule: offer.Capsule, SenderUnixMs: offer.SenderUnixMs, Ed25519Signature: offer.Signature,
		},
	}))
	if err != nil {
		return "", reason.Wrap(reason.DirectFailed, err)
	}
	if !res.Msg.GetReply().GetAccepted() {
		return "", reason.FromText(reason.DirectFailed, res.Msg.GetReply().GetErrorMessage())
	}
	return res.Msg.GetReply().GetAnswerCapsule(), nil
}

// approvedPeerOnHub 找 Hub 设备 ID 对应的、任一方向批准过连线的设备。隔离的也返回，好让调用方说清楚。
func (h *Handler) approvedPeerOnHub(hubID string) (mesh.PeerTrust, bool) {
	cur, _ := h.store.Get()
	h.hubMu.RLock()
	defer h.hubMu.RUnlock()
	for _, p := range cur.Peers {
		if h.hubNodeToMachineID[strings.ToLower(p.SPKIFingerprint)] != hubID {
			continue
		}
		return p, p.Isolated || p.InboundAllowed() || outboundGranted(p)
	}
	return mesh.PeerTrust{}, false
}

func outboundGranted(p mesh.PeerTrust) bool {
	return p.OutboundAllowed() && p.OutboundAuthState != "pending" && p.OutboundAuthState != "denied"
}
