package service

import (
	"encoding/json"
	"testing"

	"vantaloom.dev/plugins/loomnet/core/mesh"
	"vantaloom.dev/plugins/loomnet/reason"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
)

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
