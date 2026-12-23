package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/transport"
)

type fakePunchPlugin struct {
	loomnetv1connect.UnimplementedLoomTransportProviderServiceHandler
	delivered int
}

func (f *fakePunchPlugin) DeliverMeshP2PSignaling(context.Context, *connect.Request[loomnetv1.DeliverMeshP2PSignalingRequest]) (*connect.Response[loomnetv1.DeliverMeshP2PSignalingResponse], error) {
	f.delivered++
	return connect.NewResponse(&loomnetv1.DeliverMeshP2PSignalingResponse{Reply: &loomnetv1.RelayP2PSignalingOverMeshResponse{Accepted: true, AnswerCapsule: "vtl-p2p-answer://"}}), nil
}

// 已经经公网入口连上时，打洞的邀请走那条线过来：入口插件转交，两边叫对方的 ID 也不一样。
func TestInvitationArrivesOverAnExistingLink(t *testing.T) {
	punch := &fakePunchPlugin{}
	mux := http.NewServeMux()
	mux.Handle(loomnetv1connect.NewLoomTransportProviderServiceHandler(punch, transport.DefaultHandlerOptions()...))
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	defer srv.Close()
	h, err := NewHandler(t.Context(), t.TempDir(), Options{KernelURL: srv.URL, InternalToken: "t", InitialPeers: []mesh.PeerTrust{{
		ID: "a-on-hub", Name: "公司电脑", SPKIFingerprint: fingerprint("b"), AllowInbound: mesh.BoolPtr(true), AllowOutbound: mesh.BoolPtr(false),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	send := func(origin, spki string) error {
		req := connect.NewRequest(&loomnetv1.RelayP2PSignalingOverMeshRequest{TargetNodeId: "this-on-hub", SenderNodeId: "node-a", SenderSpki: spki, Kind: "offer"})
		req.Header().Set(transport.CallerPluginHeader, "builtin.loomnet-public")
		if origin != "" {
			req.Header().Set(node.HeaderOriginNode, origin)
		}
		res, err := h.RelayP2PSignalingOverMesh(t.Context(), req)
		if err == nil && !res.Msg.GetAccepted() {
			t.Fatal(res.Msg.GetErrorMessage())
		}
		return err
	}
	if err := send("a-on-hub", fingerprint("b")); err != nil || punch.delivered != 1 {
		t.Fatal(err, punch.delivered)
	}
	for name, err := range map[string]error{
		"冒用别人的公钥": send("a-on-hub", fingerprint("c")),
		"没有登记的电脑": send("x", fingerprint("b")),
		"入口插件自己来": send("", fingerprint("b")),
	} {
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s：%v", name, err)
		}
	}
	if punch.delivered != 1 {
		t.Fatal(punch.delivered)
	}
}

func TestPunchAnswerOnlyFromTheInvitedDevice(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	waiter := punchWaiter{from: "m-对方", answer: make(chan punchAnswer, 1)}
	h.punchWaiters["1"] = waiter
	say := func(kind, from, id string) {
		payload, _ := json.Marshal(punchAnswer{Version: 1, ID: id, Accepted: true, Answer: "vtl-p2p-answer://"})
		h.receivePunchAnswer(hubSignalFrame{Type: kind, From: from, Payload: payload})
	}
	say(signalPunchAnswer, "m-别人", "1")
	say(signalPunchAnswer, "m-对方", "2")
	if len(waiter.answer) != 0 {
		t.Fatal("收下了不该收的回答")
	}
	say(signalPunchAnswer, "m-对方", "1")
	if got := <-waiter.answer; !got.Accepted {
		t.Fatal(got)
	}
	say(signalPunchRefused, "", "1") // Hub 的回绝不能带着「同意」
	if got := <-waiter.answer; got.Accepted {
		t.Fatal(got)
	}
}

func TestInvitationSaysWhyItCannotBeSent(t *testing.T) {
	h, err := NewHandler(t.Context(), t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.hubState(true, "", nil)
	peer := mesh.PeerTrust{ID: "peer", SPKIFingerprint: fingerprint("a")}
	ask := func() reason.Code {
		_, err := h.exchangeOverHub(t.Context(), peer, &loomnetv1.RelayP2PSignalingOverMeshRequest{})
		return reason.Of(err)
	}
	if got := ask(); got != reason.TargetOffline {
		t.Fatal("Hub 上没有的设备：", got)
	}
	h.hubNodeToMachineID[peer.SPKIFingerprint] = "m2"
	h.hubPresence = map[string]hubPresence{peer.SPKIFingerprint: {via: true}}
	if got := ask(); got != reason.DirectFailed {
		t.Fatal("只能经别的电脑到的设备：", got)
	}
	h.hubPresence[peer.SPKIFingerprint] = hubPresence{connected: true}
	if got := ask(); got != reason.HubUnreachable { // 登记着在线，信令却没有连上
		t.Fatal(got)
	}
	if _, ok := h.approvedPeerOnHub("m2"); ok {
		t.Fatal("没有登记的设备不能算批准过")
	}
}
