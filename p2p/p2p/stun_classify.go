package p2p

import (
	"fmt"
	"net"
	"slices"

	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

type WitnessObservation struct {
	IP    string
	Port  int
	RttMs uint32
}

func sameIPv4Slash16(ipA, ipB string) bool {
	a := net.ParseIP(ipA).To4()
	b := net.ParseIP(ipB).To4()
	if a == nil || b == nil {
		return ipA == ipB
	}
	return a[0] == b[0] && a[1] == b[1]
}

// filterSplitTunnelWitnesses removes proxy/TUN outlier egress IPs when direct broadband STUN witnesses succeeded
// on a distinct `/16` ASN, while preserving multi-IP carrier/cloud CGNATs (same `/16` or non-consensus symmetric pools).
func filterSplitTunnelWitnesses(valid []WitnessObservation) []WitnessObservation {
	if len(valid) <= 1 {
		return valid
	}
	type ipCluster struct {
		ip          string
		minRTT      uint32
		hasRTT      bool
		count       int
		firstPort   int
		allSamePort bool
	}
	byIP := make(map[string]*ipCluster)
	var order []string
	for _, v := range valid {
		c, ok := byIP[v.IP]
		if !ok {
			c = &ipCluster{
				ip:          v.IP,
				minRTT:      v.RttMs,
				hasRTT:      true,
				firstPort:   v.Port,
				allSamePort: true,
			}
			byIP[v.IP] = c
			order = append(order, v.IP)
		} else {
			if v.Port != c.firstPort {
				c.allSamePort = false
			}
			if !c.hasRTT || v.RttMs < c.minRTT {
				c.minRTT = v.RttMs
				c.hasRTT = true
			}
		}
		c.count++
	}
	if len(byIP) <= 1 {
		return valid
	}
	// Select anchor physical egress: prefer Cone consensus cluster (`count >= 2 && allSamePort`) with lowest RTT,
	// otherwise lowest minRTT (tie-breaking by larger witness count).
	var anchor *ipCluster
	isConeConsensus := func(c *ipCluster) bool { return c.count >= 2 && c.allSamePort }
	for _, ip := range order {
		c := byIP[ip]
		if anchor == nil {
			anchor = c
			continue
		}
		cCone, aCone := isConeConsensus(c), isConeConsensus(anchor)
		if cCone != aCone {
			if cCone {
				anchor = c
			}
			continue
		}
		if c.minRTT < anchor.minRTT || (c.minRTT == anchor.minRTT && c.count > anchor.count) {
			anchor = c
		}
	}
	if anchor == nil {
		return valid
	}
	anchorHasConeProof := isConeConsensus(anchor)
	rttCutoff := max(anchor.minRTT*3, anchor.minRTT+120)
	filtered := make([]WitnessObservation, 0, len(valid))
	// Emit anchor IP observations first so `primaryIP` always reflects the physical low-RTT egress!
	for _, v := range valid {
		if v.IP == anchor.ip {
			filtered = append(filtered, v)
		}
	}
	for _, v := range valid {
		if v.IP == anchor.ip {
			continue
		}
		c := byIP[v.IP]
		if !sameIPv4Slash16(anchor.ip, v.IP) {
			// 1. High-RTT foreign-ASN proxy egress outlier (`minRTT >= max(3*anchor, anchor+120ms)`).
			if c.minRTT >= rttCutoff {
				continue
			}
			// 2. Nearby regional split-tunnel proxy (e.g. HK/TW/JP/SG @ 25-90ms): when >=2 direct witnesses already
			// proved an exact-port Cone mapping on `anchor.ip`, a slower or minority cluster on a completely different `/16`
			// cannot be the same physical NAT and is dropped.
			if anchorHasConeProof && (c.count < anchor.count || c.minRTT > anchor.minRTT+10) {
				continue
			}
		}
		filtered = append(filtered, v)
	}
	if len(filtered) == 0 {
		return valid
	}
	return filtered
}

// ClassifyWitnessSamples is a pure deterministic NAT behavior classifier over observed STUN witness mappings.
func ClassifyWitnessSamples(
	valid []WitnessObservation,
	localPort uint32,
	localIPv4s []string,
	localCGNAT bool,
	hasIPv6GUA bool,
	localCands []string,
	witnessProto []*loomnetp2pv1.StunWitnessSample,
	nowMs int64,
) *loomnetp2pv1.NatProfile {
	prof := &loomnetp2pv1.NatProfile{
		CgnatDetected:    localCGNAT,
		Ipv6GuaAvailable: hasIPv6GUA,
		LocalCandidates:  localCands,
		Witnesses:        witnessProto,
		ProbedAtUnixMs:   nowMs,
	}
	if len(valid) == 0 {
		prof.Behavior = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UDP_BLOCKED
		prof.BehaviorLabel = "UDP 受阻 / 离线"
		return prof
	}
	valid = filterSplitTunnelWitnesses(valid)

	ips := make([]string, len(valid))
	ports := make([]int, len(valid))
	for i, v := range valid {
		ips[i] = v.IP
		ports[i] = v.Port
	}

	primaryIP := ips[0]
	primaryPort := ports[0]
	prof.MappedIpv4 = primaryIP
	prof.MappedPort = uint32(primaryPort)

	if parsed := net.ParseIP(primaryIP); IsCGNATIPv4(parsed) {
		prof.CgnatDetected = true
	}

	// Check Open Internet (no NAT: public mapped IP is directly assigned to local NIC & port preserved)
	if slices.Contains(localIPv4s, primaryIP) && uint32(primaryPort) == localPort {
		prof.Behavior = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_OPEN_INTERNET
		prof.BehaviorLabel = "公网直通 (Open Internet)"
		return prof
	}

	sameIP := true
	samePort := true
	for i := 1; i < len(valid); i++ {
		if ips[i] != primaryIP {
			sameIP = false
		}
		if ports[i] != primaryPort {
			samePort = false
		}
	}

	if sameIP && samePort {
		if prof.CgnatDetected {
			prof.Behavior = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_CGNAT_PBA
			prof.BehaviorLabel = "运营商级 CGNAT (端点无关锥形)"
		} else {
			prof.Behavior = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE
			prof.BehaviorLabel = "端点无关锥形 NAT (EIM Cone · 易穿透)"
		}
		return prof
	}

	if sameIP && len(ports) >= 2 {
		sorted := slices.Clone(ports)
		slices.Sort(sorted)
		maxDiff := sorted[len(sorted)-1] - sorted[0]
		step := sorted[1] - sorted[0]
		if step == 0 {
			step = 1
		}
		if maxDiff > 0 && maxDiff <= 32 && step <= 16 {
			prof.Behavior = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_EASY_SYMMETRIC_LINEAR
			prof.BehaviorLabel = fmt.Sprintf("线性步进对称 NAT (Δ=%+d · 可预测打洞)", step)
			prof.PortDeltaStep = int32(step)
			return prof
		}
		// Check CGNAT Port-Block Allocation (PBA): ports cluster within a single aligned power-of-2 block (64..512)
		for _, blk := range []int{64, 128, 256, 512} {
			if (sorted[0] / blk) == (sorted[len(sorted)-1] / blk) {
				prof.CgnatDetected = true
				prof.PbaBlockSize = uint32(blk)
				prof.Behavior = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_CGNAT_PBA
				prof.BehaviorLabel = fmt.Sprintf("CGNAT 端口块分配 (PBA/%d)", blk)
				return prof
			}
		}
	}

	prof.Behavior = loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC
	prof.BehaviorLabel = "强随机对称 NAT (Hard Symmetric · 启用生日悖论协同)"
	return prof
}
