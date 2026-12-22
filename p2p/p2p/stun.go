// Package p2p implements pure-Go RFC 5389/5780 multi-witness STUN NAT/CGNAT classification,
// single-socket STUN+HolePunch+QUIC UDP demultiplexing, synchronized micro-paced hole punching,
// and bounded birthday-paradox NAT traversal for `builtin.loomnet-p2p`.
package p2p

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

const (
	StunMagicCookie uint32 = 0x2112A442

	stunBindingRequest  uint16 = 0x0001
	stunBindingResponse uint16 = 0x0101

	stunAttrMappedAddress    uint16 = 0x0001
	stunAttrXorMappedAddress uint16 = 0x0020
)

var LegacyDefaultStunServers = []string{
	"stun.cloudflare.com:3478",
	"stun.l.google.com:19302",
	"stun1.l.google.com:19302",
	"stun.nextcloud.com:3478",
}

var DefaultStunServers = []string{
	"stun.douyucdn.cn:18000",
	"stun1.douyucdn.cn:18000",
	"stun.miwifi.com:3478",
	"stun.chat.bilibili.com:3478",
	"stun.hitv.com:3478",
	"stun.cdnbye.com:3478",
	"stun.cloudflare.com:3478",
	"stun.l.google.com:19302",
	"stun1.l.google.com:19302",
}

// ValidateStunServerAddr validates and canonicalizes a `host:port` (or `stun:host:port` / `udp://host:port`) STUN server address.
func ValidateStunServerAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	for _, pfx := range []string{"stun://", "stun:", "udp://"} {
		if len(s) >= len(pfx) && strings.EqualFold(s[:len(pfx)], pfx) {
			s = strings.TrimSpace(s[len(pfx):])
			break
		}
	}
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "", errors.New("STUN server address cannot be empty")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("invalid STUN server %q: expected host:port (e.g. stun.miwifi.com:3478)", raw)
	}
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " \t\r\n/@") {
		return "", fmt.Errorf("invalid STUN host in %q", raw)
	}
	portNum, pErr := strconv.Atoi(strings.TrimSpace(portStr))
	if pErr != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("invalid STUN port %q in %q (must be 1..65535)", portStr, raw)
	}
	return net.JoinHostPort(host, strconv.Itoa(portNum)), nil
}

// IsStunPacket detects RFC 5389 STUN frames on a shared UDP socket (`(b[0]&0xC0)==0` + magic cookie `0x2112A442`).
func IsStunPacket(b []byte) bool {
	if len(b) < 20 || (b[0]&0xC0) != 0 {
		return false
	}
	return binary.BigEndian.Uint32(b[4:8]) == StunMagicCookie
}

// BuildStunBindingRequest constructs a 20-byte RFC 5389 STUN Binding Request with a random 96-bit transaction ID.
func BuildStunBindingRequest() (pkt [20]byte, txID [12]byte) {
	_, _ = rand.Read(txID[:])
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], StunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID
}

// ParseStunBindingResponse extracts the transaction ID and `XOR-MAPPED-ADDRESS` (or fallback `MAPPED-ADDRESS`).
func ParseStunBindingResponse(b []byte) (txID [12]byte, mapped *net.UDPAddr, err error) {
	if !IsStunPacket(b) {
		return txID, nil, errors.New("not a valid RFC 5389 STUN packet")
	}
	msgType := binary.BigEndian.Uint16(b[0:2])
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	if msgType != stunBindingResponse {
		return txID, nil, fmt.Errorf("unexpected STUN message type 0x%04x", msgType)
	}
	if 20+msgLen > len(b) {
		return txID, nil, errors.New("truncated STUN message body")
	}
	copy(txID[:], b[8:20])

	var fallbackMapped *net.UDPAddr
	off := 20
	end := 20 + msgLen
	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(b[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if off+attrLen > end {
			break
		}
		val := b[off : off+attrLen]
		switch attrType {
		case stunAttrXorMappedAddress:
			if addr := parseStunAddrAttr(val, txID, true); addr != nil {
				mapped = addr
			}
		case stunAttrMappedAddress:
			if addr := parseStunAddrAttr(val, txID, false); addr != nil {
				fallbackMapped = addr
			}
		}
		// STUN attributes are padded to 4-byte boundaries
		padded := (attrLen + 3) & ^3
		off += padded
	}
	if mapped == nil {
		mapped = fallbackMapped
	}
	if mapped == nil {
		return txID, nil, errors.New("STUN response missing XOR-MAPPED-ADDRESS")
	}
	return txID, mapped, nil
}

func parseStunAddrAttr(val []byte, txID [12]byte, xor bool) *net.UDPAddr {
	if len(val) < 8 {
		return nil
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(StunMagicCookie >> 16)
	}
	switch family {
	case 0x01: // IPv4
		ip := make(net.IP, 4)
		copy(ip, val[4:8])
		if xor {
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], StunMagicCookie)
			for i := range 4 {
				ip[i] ^= cookie[i]
			}
		}
		return &net.UDPAddr{IP: ip, Port: int(port)}
	case 0x02: // IPv6
		if len(val) < 20 {
			return nil
		}
		ip := make(net.IP, 16)
		copy(ip, val[4:20])
		if xor {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], StunMagicCookie)
			copy(mask[4:16], txID[:])
			for i := range 16 {
				ip[i] ^= mask[i]
			}
		}
		return &net.UDPAddr{IP: ip, Port: int(port)}
	default:
		return nil
	}
}

// IsCGNATIPv4 checks RFC 6598 Carrier-Grade NAT shared address space `100.64.0.0/10`.
func IsCGNATIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 100 && (v4[1]&0xC0) == 64
}

// IsGlobalUnicastIPv6 returns true for routable global IPv6 addresses (excluding loopback, link-local, and RFC 4193 ULA `fc00::/7`).
func IsGlobalUnicastIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	v16 := ip.To16()
	if v16 == nil || !v16.IsGlobalUnicast() {
		return false
	}
	return (v16[0] & 0xfe) != 0xfc
}

// CollectLocalP2PCandidates enumerates local IPv4, CGNAT, and IPv6 GUA `host:port` candidates for hole punching.
func CollectLocalP2PCandidates(port uint32, enableIPv6 bool) (candidates []string, hasCGNATLocal bool, hasIPv6GUA bool, localIPv4s []string) {
	if port == 0 {
		return nil, false, false, nil
	}
	portStr := strconv.FormatUint(uint64(port), 10)
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, false, false, nil
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aErr := ifc.Addrs()
		if aErr != nil {
			continue
		}
		for _, raw := range addrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsUnspecified() {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				if (v4[0] == 169 && v4[1] == 254) || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
					continue // skip APIPA link-local and 198.18.0.0/15 virtual TUN Fake-IP adapters
				}
				if IsCGNATIPv4(v4) {
					hasCGNATLocal = true
				}
				s := v4.String()
				if !slices.Contains(localIPv4s, s) {
					localIPv4s = append(localIPv4s, s)
				}
				ep := net.JoinHostPort(s, portStr)
				if !slices.Contains(candidates, ep) {
					candidates = append(candidates, ep)
				}
			} else if enableIPv6 && IsGlobalUnicastIPv6(ipNet.IP) {
				hasIPv6GUA = true
				ep := net.JoinHostPort(ipNet.IP.String(), portStr)
				if !slices.Contains(candidates, ep) {
					// Prioritize IPv6 GUA candidates at the front!
					candidates = append([]string{ep}, candidates...)
				}
			}
		}
	}
	return candidates, hasCGNATLocal, hasIPv6GUA, localIPv4s
}

// ProbeAndClassifyNAT queries multiple STUN witnesses concurrently over `demux` (the actual QUIC UDP socket!)
// and derives the NAT behavior model (`fastp2p` multi-witness classification + PBA block & linear port delta analysis).
func ProbeAndClassifyNAT(ctx context.Context, demux *DemuxPacketConn, localPort uint32, stunServers []string, enableIPv6 bool) *loomnetp2pv1.NatProfile {
	servers := stunServers
	if len(servers) == 0 {
		servers = DefaultStunServers
	}
	localCands, localCGNAT, hasIPv6GUA, localIPv4s := CollectLocalP2PCandidates(localPort, enableIPv6)
	nowMs := time.Now().UnixMilli()

	samples := make([]*loomnetp2pv1.StunWitnessSample, len(servers))
	mappedResults := make([]*WitnessObservation, len(servers))

	var wg sync.WaitGroup
	for idx, srv := range servers {
		wg.Add(1)
		go func(i int, hostPort string) {
			defer wg.Done()
			trimmed := strings.TrimSpace(hostPort)
			sample := &loomnetp2pv1.StunWitnessSample{StunServer: trimmed}
			samples[i] = sample
			if trimmed == "" || demux == nil {
				sample.ErrorMessage = "STUN socket unavailable"
				return
			}
			pCtx, cancel := context.WithTimeout(ctx, 4800*time.Millisecond)
			defer cancel()
			addr, rtt, err := demux.QuerySTUN(pCtx, trimmed)
			if err != nil {
				sample.ErrorMessage = err.Error()
				return
			}
			sample.Reachable = true
			sample.RttMs = rtt
			sample.MappedAddr = addr.String()
			if v4 := addr.IP.To4(); v4 != nil {
				mappedResults[i] = &WitnessObservation{IP: v4.String(), Port: addr.Port, RttMs: rtt}
			} else if addr.IP != nil {
				mappedResults[i] = &WitnessObservation{IP: addr.IP.String(), Port: addr.Port, RttMs: rtt}
			}
		}(idx, srv)
	}
	wg.Wait()

	var valid []WitnessObservation
	for _, m := range mappedResults {
		if m != nil && m.IP != "" && m.Port > 0 {
			valid = append(valid, *m)
		}
	}

	return ClassifyWitnessSamples(valid, localPort, localIPv4s, localCGNAT, hasIPv6GUA, localCands, samples, nowMs)
}
