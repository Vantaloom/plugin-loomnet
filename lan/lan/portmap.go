package lan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	pcpServerPort     = 5351
	ssdpMulticastAddr = "239.255.255.250:1900"
	defaultLeaseSec   = 300
	maxUPnPXMLBytes   = 64 * 1024
)

type PortMappingState struct {
	Active             bool
	Protocol           string // "PCP" | "NAT-PMP" | "UPnP-IGD" | ""
	ExternalIP         string
	ExternalPort       uint32
	LeaseExpiresUnixMs int64
	LastError          string
	upnpControlURL     string
	upnpServiceURN     string
	gatewayIP          net.IP
	internalPort       uint16
}

type PortMapperOptions struct {
	// Optional explicit overrides for deterministic protocol unit tests.
	OverrideGatewayAddr string // e.g. "127.0.0.1:55351" for PCP/NAT-PMP test server
	OverrideSSDPAddr    string // e.g. "127.0.0.1:51900" for SSDP test server
	OverrideLocalIP     net.IP
}

type PortMapper struct {
	mu   sync.RWMutex
	opts PortMapperOptions
	st   PortMappingState
}

func NewPortMapper(opts PortMapperOptions) *PortMapper {
	return &PortMapper{
		opts: opts,
	}
}

func (pm *PortMapper) State() PortMappingState {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.st
}

// AcquireOrRenew attempts PCP (RFC 6887) -> NAT-PMP (RFC 6886) -> UPnP-IGD cascading UDP port mapping.
func (pm *PortMapper) AcquireOrRenew(ctx context.Context, internalPort uint16) PortMappingState {
	if internalPort == 0 {
		return pm.setError("invalid internal port 0")
	}
	localIP, gwIP, gwPCPAddr := pm.resolveLocalAndGateway()
	if localIP == nil || gwIP == nil {
		return pm.setError("no private IPv4 gateway detected")
	}

	// 1. Try PCP (RFC 6887)
	if st, err := tryPCPMap(ctx, gwPCPAddr, localIP, internalPort, defaultLeaseSec); err == nil {
		st.gatewayIP = gwIP
		st.internalPort = internalPort
		pm.setState(st)
		return st
	}

	// 2. Try NAT-PMP (RFC 6886)
	if st, err := tryNATPMPMap(ctx, gwPCPAddr, internalPort, defaultLeaseSec); err == nil {
		st.gatewayIP = gwIP
		st.internalPort = internalPort
		pm.setState(st)
		return st
	}

	// 3. Try UPnP-IGD (with strict anti-SSRF gateway origin validation from `fastp2p/src/port_mapping.c`)
	ssdpTarget := ssdpMulticastAddr
	if pm.opts.OverrideSSDPAddr != "" {
		ssdpTarget = pm.opts.OverrideSSDPAddr
	}
	st, err := pm.tryUPnPIGDMap(ctx, ssdpTarget, gwIP, localIP, internalPort, defaultLeaseSec)
	if err != nil {
		return pm.setError(err.Error())
	}
	st.gatewayIP = gwIP
	st.internalPort = internalPort
	pm.setState(st)
	return st
}

// Release cleanly deletes any active PCP / NAT-PMP / UPnP-IGD lease on daemon shutdown (`lifetime = 0`).
func (pm *PortMapper) Release() {
	pm.mu.Lock()
	cur := pm.st
	pm.st = PortMappingState{}
	pm.mu.Unlock()

	if !cur.Active || cur.internalPort == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	localIP, _, gwPCPAddr := pm.resolveLocalAndGateway()
	switch cur.Protocol {
	case "PCP":
		if localIP != nil && gwPCPAddr != "" {
			_, _ = tryPCPMap(ctx, gwPCPAddr, localIP, cur.internalPort, 0)
		}
	case "NAT-PMP":
		if gwPCPAddr != "" {
			_, _ = tryNATPMPMap(ctx, gwPCPAddr, cur.internalPort, 0)
		}
	case "UPnP-IGD":
		if cur.upnpControlURL != "" && cur.upnpServiceURN != "" && cur.gatewayIP != nil {
			_ = pm.upnpDeletePortMapping(ctx, cur.gatewayIP, cur.upnpControlURL, cur.upnpServiceURN, uint16(cur.ExternalPort))
		}
	}
}

func (pm *PortMapper) setState(st PortMappingState) {
	pm.mu.Lock()
	pm.st = st
	pm.mu.Unlock()
}

func (pm *PortMapper) setError(msg string) PortMappingState {
	st := PortMappingState{Active: false, LastError: msg}
	pm.setState(st)
	return st
}

func (pm *PortMapper) resolveLocalAndGateway() (localIP net.IP, gwIP net.IP, gwPCPAddr string) {
	if pm.opts.OverrideGatewayAddr != "" {
		host, _, err := net.SplitHostPort(pm.opts.OverrideGatewayAddr)
		if err == nil {
			gwIP = net.ParseIP(host).To4()
			localIP = pm.opts.OverrideLocalIP
			if localIP == nil {
				localIP = net.IPv4(127, 0, 0, 1)
			}
			return localIP.To4(), gwIP, pm.opts.OverrideGatewayAddr
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, ""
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
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() || len(ipNet.Mask) != 4 {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 8 || ones > 30 {
				continue
			}
			gw := make(net.IP, 4)
			for i := range 4 {
				gw[i] = ip4[i] & ipNet.Mask[i]
			}
			gw[3] |= 1
			if gw.Equal(ip4) {
				bcast := make(net.IP, 4)
				for i := range 4 {
					bcast[i] = ip4[i] | (^ipNet.Mask[i])
				}
				bcast[3] &= 0xfe
				gw = bcast
			}
			return ip4, gw, net.JoinHostPort(gw.String(), strconv.Itoa(pcpServerPort))
		}
	}
	return nil, nil, ""
}

// tryPCPMap sends an RFC 6887 PCP v2 MAP request (60 bytes) for UDP (`protocol = 17`).
func tryPCPMap(ctx context.Context, gwHostPort string, localIPv4 net.IP, internalPort uint16, lifetimeSec uint32) (PortMappingState, error) {
	v4 := localIPv4.To4()
	if v4 == nil {
		return PortMappingState{}, errors.New("pcp requires ipv4")
	}
	raddr, err := net.ResolveUDPAddr("udp4", gwHostPort)
	if err != nil {
		return PortMappingState{}, err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return PortMappingState{}, err
	}
	defer conn.Close()

	var req [60]byte
	req[0] = 2 // PCP Version 2
	req[1] = 1 // Opcode 1 = MAP
	binary.BigEndian.PutUint32(req[4:8], lifetimeSec)
	// Client IP as IPv4-mapped IPv6 (bytes 8..24)
	req[18], req[19] = 0xff, 0xff
	copy(req[20:24], v4)
	// Mapping Nonce (bytes 24..36)
	_, _ = rand.Read(req[24:36])
	req[36] = 17 // Protocol 17 = UDP
	binary.BigEndian.PutUint16(req[40:42], internalPort)
	binary.BigEndian.PutUint16(req[42:44], internalPort) // suggested external port
	// Suggested external IP = ::ffff:0.0.0.0 (bytes 44..60)
	req[54], req[55] = 0xff, 0xff

	dl := time.Now().Add(900 * time.Millisecond)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(req[:]); err != nil {
		return PortMappingState{}, err
	}
	var resp [64]byte
	n, err := conn.Read(resp[:])
	if err != nil || n < 60 {
		return PortMappingState{}, errors.New("pcp timeout or short reply")
	}
	if resp[0] != 2 || resp[1] != (0x80|1) || resp[3] != 0 {
		return PortMappingState{}, fmt.Errorf("pcp rejected: code=%d", resp[3])
	}
	if !bytes.Equal(resp[24:36], req[24:36]) {
		return PortMappingState{}, errors.New("pcp nonce mismatch")
	}
	assignedLifetime := binary.BigEndian.Uint32(resp[4:8])
	extPort := binary.BigEndian.Uint16(resp[42:44])
	extIP := parseMappedOrV6IP(resp[44:60])
	if lifetimeSec > 0 && (extPort == 0 || extIP == "") {
		return PortMappingState{}, errors.New("pcp returned empty external mapping")
	}
	return PortMappingState{
		Active:             lifetimeSec > 0,
		Protocol:           "PCP",
		ExternalIP:         extIP,
		ExternalPort:       uint32(extPort),
		LeaseExpiresUnixMs: time.Now().Add(time.Duration(assignedLifetime) * time.Second).UnixMilli(),
	}, nil
}

func parseMappedOrV6IP(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	ip := net.IP(b)
	if ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// tryNATPMPMap sends RFC 6886 NAT-PMP external-IP (`opcode 0`) + UDP mapping (`opcode 1`).
func tryNATPMPMap(ctx context.Context, gwHostPort string, internalPort uint16, lifetimeSec uint32) (PortMappingState, error) {
	raddr, err := net.ResolveUDPAddr("udp4", gwHostPort)
	if err != nil {
		return PortMappingState{}, err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return PortMappingState{}, err
	}
	defer conn.Close()

	dl := time.Now().Add(900 * time.Millisecond)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)

	// Step A: Opcode 0 -> fetch external IPv4
	var extIPStr string
	if lifetimeSec > 0 {
		if _, err := conn.Write([]byte{0, 0}); err != nil {
			return PortMappingState{}, err
		}
		var ipResp [16]byte
		n, err := conn.Read(ipResp[:])
		if err != nil || n < 12 || ipResp[0] != 0 || ipResp[1] != 128 || binary.BigEndian.Uint16(ipResp[2:4]) != 0 {
			return PortMappingState{}, errors.New("nat-pmp public ip query failed")
		}
		extIP := net.IP(ipResp[8:12]).To4()
		if extIP == nil || extIP.IsUnspecified() {
			return PortMappingState{}, errors.New("nat-pmp returned unspecified ip")
		}
		extIPStr = extIP.String()
	}

	// Step B: Opcode 1 -> map UDP port
	var mapReq [12]byte
	mapReq[0] = 0
	mapReq[1] = 1 // UDP
	binary.BigEndian.PutUint16(mapReq[4:6], internalPort)
	binary.BigEndian.PutUint16(mapReq[6:8], internalPort)
	binary.BigEndian.PutUint32(mapReq[8:12], lifetimeSec)
	if _, err := conn.Write(mapReq[:]); err != nil {
		return PortMappingState{}, err
	}
	var mapResp [20]byte
	n, err := conn.Read(mapResp[:])
	if err != nil || n < 16 || mapResp[0] != 0 || mapResp[1] != 129 || binary.BigEndian.Uint16(mapResp[2:4]) != 0 {
		return PortMappingState{}, errors.New("nat-pmp map query failed")
	}
	extPort := binary.BigEndian.Uint16(mapResp[10:12])
	assignedLifetime := binary.BigEndian.Uint32(mapResp[12:16])
	return PortMappingState{
		Active:             lifetimeSec > 0,
		Protocol:           "NAT-PMP",
		ExternalIP:         extIPStr,
		ExternalPort:       uint32(extPort),
		LeaseExpiresUnixMs: time.Now().Add(time.Duration(assignedLifetime) * time.Second).UnixMilli(),
	}, nil
}
