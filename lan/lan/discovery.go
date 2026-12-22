// Package lan implements multi-NIC dual-stack Ed25519-signed LAN discovery,
// pure-Go PCP/NAT-PMP/UPnP-IGD gateway port mapping, and SPKI-pinned QUIC TLS 1.3 direct transport.
package lan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"vantaloom.dev/sdk/go/loomwire"
)

const (
	DefaultDiscoveryPort  = 47786
	IPv4MulticastGroup    = "239.255.77.86"
	IPv6MulticastGroup    = "ff02::7674:6c33"
	BeaconMagic           = "VTL3LAN1"
	MaxBeaconSkewMs       = 90_000
	DiscoveredPeerStaleMs = 120_000
)

type LocalNIC struct {
	Name           string
	Index          int
	IPv4Addrs      []net.IP
	BroadcastAddrs []net.IP
	IPv6Addrs      []net.IP
}

type SignedLanBeacon struct {
	Card         loomwire.SignedNodeCard `json:"card"`
	QuicPort     uint32                  `json:"quicPort"`
	Endpoints    []string                `json:"endpoints"`
	BeaconSigHex string                  `json:"beaconSig"`
}

func lanBeaconCanonicalBytes(cardSigHex string, quicPort uint32, endpoints []string) []byte {
	return []byte(fmt.Sprintf("vtl-lan-beacon-v3|%s|%d|%s", strings.ToLower(cardSigHex), quicPort, strings.Join(endpoints, ",")))
}

type DiscoveredEntry struct {
	NodeID            string
	Name              string
	Role              string
	OS                string
	SPKI              string
	Endpoints         []string
	InterfaceName     string
	SignatureVerified bool
	LastSeenUnixMs    int64
}

// EnumerateActiveNICs scans all non-loopback UP interfaces (Ethernet, Wi-Fi, virtual bridges, Tailscale/WireGuard 100.64/10).
func EnumerateActiveNICs() []LocalNIC {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []LocalNIC
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aErr := ifc.Addrs()
		if aErr != nil || len(addrs) == 0 {
			continue
		}
		nic := LocalNIC{Name: ifc.Name, Index: ifc.Index}
		for _, raw := range addrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsUnspecified() {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				if (v4[0] == 169 && v4[1] == 254) || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
					continue // skip APIPA link-local and 198.18.0.0/15 virtual TUN Fake-IP adapters
				}
				ipCopy := append(net.IP(nil), v4...)
				nic.IPv4Addrs = append(nic.IPv4Addrs, ipCopy)
				if ifc.Flags&net.FlagBroadcast != 0 && len(ipNet.Mask) == 4 {
					ones, bits := ipNet.Mask.Size()
					if bits == 32 && ones >= 8 && ones <= 30 {
						bcast := make(net.IP, 4)
						for i := range 4 {
							bcast[i] = v4[i] | (^ipNet.Mask[i])
						}
						if !bcast.Equal(v4) && !slices.ContainsFunc(nic.BroadcastAddrs, bcast.Equal) {
							nic.BroadcastAddrs = append(nic.BroadcastAddrs, bcast)
						}
					}
				}
			} else if v16 := ipNet.IP.To16(); v16 != nil {
				nic.IPv6Addrs = append(nic.IPv6Addrs, append(net.IP(nil), v16...))
			}
		}
		if len(nic.IPv4Addrs) > 0 || len(nic.IPv6Addrs) > 0 {
			out = append(out, nic)
		}
	}
	return out
}

// CollectLocalEndpoints formats reachable `host:port` QUIC endpoints across all active NICs.
func CollectLocalEndpoints(quicPort uint32) []string {
	if quicPort == 0 {
		return nil
	}
	portStr := strconv.FormatUint(uint64(quicPort), 10)
	var eps []string
	for _, nic := range EnumerateActiveNICs() {
		for _, ip4 := range nic.IPv4Addrs {
			ep := net.JoinHostPort(ip4.String(), portStr)
			if !slices.Contains(eps, ep) {
				eps = append(eps, ep)
			}
		}
		for _, ip6 := range nic.IPv6Addrs {
			host := ip6.String()
			if ip6.IsLinkLocalUnicast() {
				continue // omit zone-bound link-local from cross-NIC endpoint list; sender source IP handles link-local automatically
			}
			ep := net.JoinHostPort(host, portStr)
			if !slices.Contains(eps, ep) {
				eps = append(eps, ep)
			}
		}
	}
	if len(eps) == 0 {
		eps = append(eps, net.JoinHostPort("127.0.0.1", portStr))
	}
	return eps
}

// EncodeLanBeacon serializes a cryptographically signed LAN announcement datagram (`<= 1200` bytes).
func EncodeLanBeacon(id *loomwire.Identity, nodeID, name, role string, quicPort uint32, endpoints []string, nowMs int64) ([]byte, error) {
	if id == nil || quicPort == 0 {
		return nil, errors.New("lan beacon: missing identity or quic port")
	}
	card, err := id.SignNodeCard(nodeID, name, role, runtime.GOOS+"/"+runtime.GOARCH, nowMs)
	if err != nil {
		return nil, err
	}
	capped := endpoints
	if len(capped) > 8 {
		capped = capped[:8]
	}
	bSig := ed25519.Sign(id.PrivateKey, lanBeaconCanonicalBytes(card.SignatureHex, quicPort, capped))
	payload, err := json.Marshal(SignedLanBeacon{
		Card:         card,
		QuicPort:     quicPort,
		Endpoints:    capped,
		BeaconSigHex: hex.EncodeToString(bSig),
	})
	if err != nil {
		return nil, err
	}
	frame := make([]byte, len(BeaconMagic)+2+len(payload))
	copy(frame[:len(BeaconMagic)], BeaconMagic)
	binary.BigEndian.PutUint16(frame[len(BeaconMagic):len(BeaconMagic)+2], uint16(len(payload)))
	copy(frame[len(BeaconMagic)+2:], payload)
	return frame, nil
}

// DecodeAndVerifyLanBeacon parses a UDP beacon datagram and verifies its Ed25519 signature + SPKI hash + clock skew.
func DecodeAndVerifyLanBeacon(pkt []byte, senderUDP *net.UDPAddr, nowMs int64) (*DiscoveredEntry, error) {
	if len(pkt) < len(BeaconMagic)+4 || !bytes.Equal(pkt[:len(BeaconMagic)], []byte(BeaconMagic)) {
		return nil, errors.New("not a VTL3LAN1 beacon")
	}
	bodyLen := int(binary.BigEndian.Uint16(pkt[len(BeaconMagic) : len(BeaconMagic)+2]))
	if bodyLen <= 0 || len(BeaconMagic)+2+bodyLen > len(pkt) {
		return nil, errors.New("truncated VTL3LAN1 beacon")
	}
	var b SignedLanBeacon
	if err := json.Unmarshal(pkt[len(BeaconMagic)+2:len(BeaconMagic)+2+bodyLen], &b); err != nil {
		return nil, err
	}
	if b.QuicPort == 0 || b.QuicPort > 65535 {
		return nil, errors.New("invalid beacon quic port")
	}
	if err := b.Card.Verify(); err != nil {
		return nil, fmt.Errorf("forged LAN beacon card rejected: %w", err)
	}
	pubBytes, pErr := hex.DecodeString(b.Card.PubKeyHex)
	bSigBytes, sErr := hex.DecodeString(b.BeaconSigHex)
	if pErr != nil || sErr != nil || len(pubBytes) != ed25519.PublicKeySize || len(bSigBytes) != ed25519.SignatureSize {
		return nil, errors.New("malformed LAN beacon signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), lanBeaconCanonicalBytes(b.Card.SignatureHex, b.QuicPort, b.Endpoints), bSigBytes) {
		return nil, errors.New("forged LAN beacon endpoint/port signature rejected")
	}
	skew := nowMs - b.Card.TimestampUnixMs
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxBeaconSkewMs {
		return nil, errors.New("stale or replayed LAN beacon")
	}

	var eps []string
	portStr := strconv.FormatUint(uint64(b.QuicPort), 10)
	var ifName string
	if senderUDP != nil && senderUDP.IP != nil && !senderUDP.IP.IsUnspecified() {
		host := senderUDP.IP.String()
		if senderUDP.Zone != "" && senderUDP.IP.To4() == nil {
			host = host + "%" + senderUDP.Zone
			ifName = senderUDP.Zone
		}
		eps = append(eps, net.JoinHostPort(host, portStr))
	}
	for _, raw := range b.Endpoints {
		ep := strings.TrimSpace(raw)
		if _, p, err := net.SplitHostPort(ep); err == nil && p != "" && !slices.Contains(eps, ep) {
			eps = append(eps, ep)
		}
	}
	if len(eps) == 0 {
		return nil, errors.New("beacon contains zero valid endpoints")
	}

	return &DiscoveredEntry{
		NodeID:            b.Card.NodeID,
		Name:              b.Card.Name,
		Role:              b.Card.Role,
		OS:                b.Card.OS,
		SPKI:              strings.ToLower(b.Card.SPKI),
		Endpoints:         eps,
		InterfaceName:     ifName,
		SignatureVerified: true,
		LastSeenUnixMs:    nowMs,
	}, nil
}

type DiscoveryConfig struct {
	Port             int
	Multicast        bool
	SubnetBroadcast  bool
	IPv6             bool
	ExtraTargets     []string // Optional explicit UDP `host:port` targets (e.g. multi-instance loopback tests)
	OnVerifiedBeacon func(DiscoveredEntry)
}

type DiscoveryEngine struct {
	mu      sync.RWMutex
	cfg     DiscoveryConfig
	bySPKI  map[string]DiscoveredEntry // deduplicated strictly by 64-hex SPKI
	conns   []*net.UDPConn
	txConn4 *net.UDPConn
	txConn6 *net.UDPConn
	cancel  context.CancelFunc
}

func NewDiscoveryEngine(parentCtx context.Context, cfg DiscoveryConfig) *DiscoveryEngine {
	if cfg.Port <= 0 {
		cfg.Port = DefaultDiscoveryPort
	}
	d := &DiscoveryEngine{
		cfg:    cfg,
		bySPKI: make(map[string]DiscoveredEntry),
	}
	d.start(parentCtx)
	return d
}

func (d *DiscoveryEngine) start(parentCtx context.Context) {
	ctx, cancel := context.WithCancel(parentCtx)
	d.cancel = cancel

	if tx4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}); err == nil {
		d.txConn4 = tx4
		d.conns = append(d.conns, tx4)
		go d.readLoop(ctx, tx4)
	}
	if d.cfg.IPv6 {
		if tx6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0}); err == nil {
			d.txConn6 = tx6
			d.conns = append(d.conns, tx6)
			go d.readLoop(ctx, tx6)
		}
	}

	// Best-effort multicast group listeners across active NICs (non-fatal if port 47786 is shared with another local process).
	if d.cfg.Multicast {
		maddr4 := &net.UDPAddr{IP: net.ParseIP(IPv4MulticastGroup), Port: d.cfg.Port}
		for _, nic := range EnumerateActiveNICs() {
			if len(nic.IPv4Addrs) == 0 {
				continue
			}
			if ifc, err := net.InterfaceByIndex(nic.Index); err == nil {
				if mc, mErr := net.ListenMulticastUDP("udp4", ifc, maddr4); mErr == nil {
					d.conns = append(d.conns, mc)
					go d.readLoop(ctx, mc)
				}
			}
		}
	}
	if d.cfg.IPv6 && d.cfg.Multicast {
		maddr6 := &net.UDPAddr{IP: net.ParseIP(IPv6MulticastGroup), Port: d.cfg.Port}
		for _, nic := range EnumerateActiveNICs() {
			if len(nic.IPv6Addrs) == 0 {
				continue
			}
			if ifc, err := net.InterfaceByIndex(nic.Index); err == nil {
				if mc6, mErr := net.ListenMulticastUDP("udp6", ifc, maddr6); mErr == nil {
					d.conns = append(d.conns, mc6)
					go d.readLoop(ctx, mc6)
				}
			}
		}
	}
	// Also bind direct unicast/subnet-broadcast listener on `d.cfg.Port` when free.
	if bcastLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: d.cfg.Port}); err == nil {
		d.conns = append(d.conns, bcastLn)
		go d.readLoop(ctx, bcastLn)
	}
}

func (d *DiscoveryEngine) TxLocalAddr4() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.txConn4 == nil {
		return ""
	}
	return fmt.Sprintf("127.0.0.1:%d", d.txConn4.LocalAddr().(*net.UDPAddr).Port)
}

func (d *DiscoveryEngine) UpdateConfig(multicast, subnetBroadcast, ipv6 bool, extraTargets []string) {
	d.mu.Lock()
	d.cfg.Multicast = multicast
	d.cfg.SubnetBroadcast = subnetBroadcast
	d.cfg.IPv6 = ipv6
	if extraTargets != nil {
		d.cfg.ExtraTargets = slices.Clone(extraTargets)
	}
	d.mu.Unlock()
}

func (d *DiscoveryEngine) Announce(id *loomwire.Identity, selfID, selfName, selfRole string, quicPort uint32, endpoints []string) {
	if id == nil || quicPort == 0 {
		return
	}
	pkt, err := EncodeLanBeacon(id, selfID, selfName, selfRole, quicPort, endpoints, time.Now().UnixMilli())
	if err != nil {
		return
	}

	d.mu.RLock()
	cfg := d.cfg
	tx4 := d.txConn4
	tx6 := d.txConn6
	d.mu.RUnlock()

	if tx4 != nil {
		if cfg.Multicast {
			_, _ = tx4.WriteToUDP(pkt, &net.UDPAddr{IP: net.ParseIP(IPv4MulticastGroup), Port: cfg.Port})
		}
		if cfg.SubnetBroadcast {
			for _, nic := range EnumerateActiveNICs() {
				for _, bcast := range nic.BroadcastAddrs {
					_, _ = tx4.WriteToUDP(pkt, &net.UDPAddr{IP: bcast, Port: cfg.Port})
				}
			}
			_, _ = tx4.WriteToUDP(pkt, &net.UDPAddr{IP: net.IPv4bcast, Port: cfg.Port})
		}
		for _, rawTarget := range cfg.ExtraTargets {
			if ua, rErr := net.ResolveUDPAddr("udp", rawTarget); rErr == nil && ua.IP.To4() != nil {
				_, _ = tx4.WriteToUDP(pkt, ua)
			}
		}
	}
	if tx6 != nil && cfg.IPv6 && cfg.Multicast {
		for _, nic := range EnumerateActiveNICs() {
			if len(nic.IPv6Addrs) > 0 {
				_, _ = tx6.WriteToUDP(pkt, &net.UDPAddr{IP: net.ParseIP(IPv6MulticastGroup), Port: cfg.Port, Zone: nic.Name})
			}
		}
	}
}

func (d *DiscoveryEngine) readLoop(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			return
		}
		entry, vErr := DecodeAndVerifyLanBeacon(buf[:n], src, time.Now().UnixMilli())
		if vErr != nil || entry == nil {
			continue
		}
		d.ingestVerified(*entry)
	}
}

func (d *DiscoveryEngine) ingestVerified(entry DiscoveredEntry) {
	d.mu.Lock()
	if prev, exists := d.bySPKI[entry.SPKI]; exists {
		for _, ep := range prev.Endpoints {
			if !slices.Contains(entry.Endpoints, ep) {
				entry.Endpoints = append(entry.Endpoints, ep)
			}
		}
		if entry.InterfaceName == "" {
			entry.InterfaceName = prev.InterfaceName
		}
	}
	d.bySPKI[entry.SPKI] = entry
	cb := d.cfg.OnVerifiedBeacon
	d.mu.Unlock()

	if cb != nil {
		cb(entry)
	}
}

func (d *DiscoveryEngine) Snapshot(selfSPKI string, nowMs int64) []DiscoveredEntry {
	selfLower := strings.ToLower(strings.TrimSpace(selfSPKI))
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DiscoveredEntry, 0, len(d.bySPKI))
	for spki, e := range d.bySPKI {
		if nowMs-e.LastSeenUnixMs > DiscoveredPeerStaleMs {
			delete(d.bySPKI, spki)
			continue
		}
		if selfLower != "" && spki == selfLower {
			continue
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b DiscoveredEntry) int {
		return strings.Compare(a.NodeID, b.NodeID)
	})
	return out
}

func (d *DiscoveryEngine) Close() {
	if d.cancel != nil {
		d.cancel()
	}
	d.mu.Lock()
	conns := d.conns
	d.conns = nil
	d.txConn4 = nil
	d.txConn6 = nil
	d.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}
