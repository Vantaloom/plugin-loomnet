package p2p

import (
	"slices"
	"testing"

	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

func TestSharedAdapterDoesNotImplyCarrierNAT(t *testing.T) {
	mapping := WitnessObservation{IP: "203.0.113.5", Port: 61000}
	candidates := []string{"100.64.0.2:48000"}
	prof := ClassifyWitnessSamples([]WitnessObservation{mapping, mapping}, 48000, []string{"100.64.0.2"}, false, candidates, nil, 1000)
	if prof.CgnatDetected || prof.Behavior != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE || !slices.Equal(prof.LocalCandidates, candidates) {
		t.Fatal(prof)
	}
}

func TestDefaultStunServersAndValidation(t *testing.T) {
	for _, s := range []string{
		"stun.douyucdn.cn:18000",
		"stun1.douyucdn.cn:18000",
		"stun.miwifi.com:3478",
		"stun.chat.bilibili.com:3478",
		"stun.hitv.com:3478",
		"stun.cdnbye.com:3478",
		"stun.cloudflare.com:3478",
		"stun.l.google.com:19302",
	} {
		if !slices.Contains(DefaultStunServers, s) {
			t.Fatalf("DefaultStunServers missing expected domestic/global STUN %q", s)
		}
		got, err := ValidateStunServerAddr(s)
		if err != nil || got != s {
			t.Fatalf("ValidateStunServerAddr(%q) = %q, %v", s, got, err)
		}
	}

	canon, err := ValidateStunServerAddr("  stun:stun.miwifi.com:3478/ ")
	if err != nil || canon != "stun.miwifi.com:3478" {
		t.Fatalf("expected stun: prefix canonicalization, got %q err=%v", canon, err)
	}

	for _, bad := range []string{"", "stun.miwifi.com", "stun.miwifi.com:0", "stun.miwifi.com:70000", ":3478", "bad host:3478"} {
		if _, err := ValidateStunServerAddr(bad); err == nil {
			t.Fatalf("expected ValidateStunServerAddr(%q) to fail", bad)
		}
	}
}

func TestClassifyWitnessSamplesSplitTunnelVsMultiIPCarrierSymmetric(t *testing.T) {
	// Case 1: Mainland China broadband with TUN split-tunneling:
	// 2 domestic witnesses go DIRECT (22ms, 60ms) returning real ISP Cone NAT `203.0.113.8:54321`;
	// 2 foreign witnesses go via TUN proxy (930ms, 1180ms) returning proxy exit `198.51.100.99:38912`.
	// Must classify as ENDPOINT_INDEPENDENT_CONE on `203.0.113.8:54321` (NOT Hard Symmetric on proxy IP!).
	splitObs := []WitnessObservation{
		{IP: "198.51.100.99", Port: 38912, RttMs: 930},
		{IP: "203.0.113.8", Port: 54321, RttMs: 22},
		{IP: "203.0.113.8", Port: 54321, RttMs: 60},
		{IP: "198.51.100.99", Port: 38912, RttMs: 1180},
	}
	prof := ClassifyWitnessSamples(splitObs, 49152, []string{"192.168.1.5"}, false, nil, nil, 1000)
	if prof.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE {
		t.Fatalf("split-tunnel EIM Cone misclassified as %v (%s)", prof.GetBehavior(), prof.GetBehaviorLabel())
	}
	if prof.GetMappedIpv4() != "203.0.113.8" || prof.GetMappedPort() != 54321 {
		t.Fatalf("expected physical direct mapped endpoint 203.0.113.8:54321, got %s:%d", prof.GetMappedIpv4(), prof.GetMappedPort())
	}

	// Case 2: Nearby regional split-tunnel proxy (e.g. Shenzhen -> HK TUN exit @ 38ms) + sub-ms / fast domestic STUN (0ms, 14ms):
	// >=2 domestic witnesses agree on exact `203.0.113.19:60112`, while 1 global STUN exits HK proxy `198.51.100.8:44001` @ 38ms.
	hkSplitObs := []WitnessObservation{
		{IP: "198.51.100.8", Port: 44001, RttMs: 38},
		{IP: "203.0.113.19", Port: 60112, RttMs: 0},
		{IP: "203.0.113.19", Port: 60112, RttMs: 14},
	}
	hkProf := ClassifyWitnessSamples(hkSplitObs, 49152, []string{"192.168.1.5"}, false, nil, nil, 1000)
	if hkProf.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE {
		t.Fatalf("low-RTT HK split-tunnel Cone misclassified as %v (%s)", hkProf.GetBehavior(), hkProf.GetBehaviorLabel())
	}
	if hkProf.GetMappedIpv4() != "203.0.113.19" || hkProf.GetMappedPort() != 60112 {
		t.Fatalf("expected physical direct mapped endpoint 203.0.113.19:60112, got %s:%d", hkProf.GetMappedIpv4(), hkProf.GetMappedPort())
	}

	// Case 3: Cloud multi-IP Hard-Symmetric NAT (`192.0.2.5` @ 15ms and `192.0.2.9` @ 17ms within same `/16` and low RTT).
	// Must still classify as HARD_SYMMETRIC!
	cloudSym := []WitnessObservation{
		{IP: "192.0.2.5", Port: 41203, RttMs: 15},
		{IP: "192.0.2.9", Port: 58911, RttMs: 17},
	}
	symProf := ClassifyWitnessSamples(cloudSym, 50000, []string{"172.31.10.5"}, false, nil, nil, 1000)
	if symProf.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC {
		t.Fatalf("multi-IP cloud Hard Symmetric misclassified as %v", symProf.GetBehavior())
	}
}
