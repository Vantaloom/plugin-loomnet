// Package portmap 请路由器把一个外部端口转到本机（PCP、NAT-PMP、UPnP 依次试）。不属于任何插件，局域网和公网入口都用。
package portmap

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

type Protocol byte

const (
	UDP Protocol = 17 // 数值就是 PCP 里的协议号
	TCP Protocol = 6
)

func (p Protocol) String() string {
	if p == TCP {
		return "TCP"
	}
	return "UDP"
}

type State struct {
	Active             bool
	Protocol           string // "PCP" | "NAT-PMP" | "UPnP-IGD" | ""
	ExternalIP         string
	ExternalPort       uint32
	LeaseExpiresUnixMs int64
	LastError          string
	upnpControlURL     string
	upnpServiceURN     string
	gatewayIP          net.IP
	localIP            net.IP
	internalPort       uint16
}

type Options struct {
	Protocol Protocol // 空着是 UDP
	// 测试用的假路由器。
	OverrideGatewayAddr string // PCP / NAT-PMP
	OverrideSSDPAddr    string // UPnP
	OverrideLocalIP     net.IP
}

type Mapper struct {
	mu    sync.RWMutex
	opts  Options
	st    State
	nonce [12]byte // PCP 只让同一个 nonce 续期和删除（RFC 6887 11.3）
}

func New(opts Options) *Mapper {
	if opts.Protocol == 0 {
		opts.Protocol = UDP
	}
	pm := &Mapper{opts: opts}
	_, _ = rand.Read(pm.nonce[:])
	return pm
}

func (pm *Mapper) State() State {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.st
}

type mapping struct {
	protocol           Protocol
	nonce              [12]byte
	internal, external uint16
	lifetimeSec        uint32
}

// AcquireOrRenew 请路由器把 externalPort 转到本机的 internalPort。路由器可以给另一个外部端口，以返回的为准。
func (pm *Mapper) AcquireOrRenew(ctx context.Context, internalPort, externalPort uint16) State {
	if internalPort == 0 || externalPort == 0 {
		return pm.setError("invalid port 0")
	}
	localIP, gwIP, gwPCPAddr, err := pm.resolveLocalAndGateway()
	if err != nil {
		return pm.setError(err.Error())
	}
	if old := pm.State(); old.Active && (old.internalPort != internalPort || !old.localIP.Equal(localIP)) {
		pm.Release() // 换了端口或换了网络，旧的转发留着会指向别处
	}
	want := mapping{protocol: pm.opts.Protocol, nonce: pm.nonce, internal: internalPort, external: externalPort, lifetimeSec: defaultLeaseSec}

	st, err := tryPCPMap(ctx, gwPCPAddr, localIP, want)
	if err != nil {
		st, err = tryNATPMPMap(ctx, gwPCPAddr, want)
	}
	if err != nil {
		ssdpTarget := ssdpMulticastAddr
		if pm.opts.OverrideSSDPAddr != "" {
			ssdpTarget = pm.opts.OverrideSSDPAddr
		}
		st, err = tryUPnPIGDMap(ctx, ssdpTarget, gwIP, localIP, want)
	}
	if err != nil {
		return pm.setError(err.Error())
	}
	st.gatewayIP, st.localIP, st.internalPort = gwIP, localIP, internalPort
	pm.setState(st)
	return st
}

// Release 删掉路由器上的转发。
func (pm *Mapper) Release() {
	pm.mu.Lock()
	cur := pm.st
	pm.st = State{}
	pm.mu.Unlock()

	if !cur.Active || cur.internalPort == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	gone := mapping{protocol: pm.opts.Protocol, nonce: pm.nonce, internal: cur.internalPort, external: uint16(cur.ExternalPort)}
	gwPCPAddr := pm.opts.OverrideGatewayAddr
	if gwPCPAddr == "" {
		gwPCPAddr = net.JoinHostPort(cur.gatewayIP.String(), strconv.Itoa(pcpServerPort))
	}
	switch cur.Protocol {
	case "PCP":
		_, _ = tryPCPMap(ctx, gwPCPAddr, cur.localIP, gone)
	case "NAT-PMP":
		_, _ = tryNATPMPMap(ctx, gwPCPAddr, gone)
	case "UPnP-IGD":
		_ = upnpDeletePortMapping(ctx, cur.gatewayIP, cur.upnpControlURL, cur.upnpServiceURN, gone)
	}
}

func (pm *Mapper) setState(st State) {
	pm.mu.Lock()
	pm.st = st
	pm.mu.Unlock()
}

func (pm *Mapper) setError(msg string) State {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if !pm.st.Active || time.Now().UnixMilli() >= pm.st.LeaseExpiresUnixMs {
		pm.st = State{}
	}
	pm.st.LastError = msg // 续期失败一次，没到期的转发还在
	return pm.st
}

func (pm *Mapper) resolveLocalAndGateway() (localIP, gwIP net.IP, gwPCPAddr string, err error) {
	if pm.opts.OverrideGatewayAddr != "" {
		host, _, err := net.SplitHostPort(pm.opts.OverrideGatewayAddr)
		if err != nil {
			return nil, nil, "", err
		}
		local := pm.opts.OverrideLocalIP
		if local == nil {
			local = net.IPv4(127, 0, 0, 1)
		}
		return local.To4(), net.ParseIP(host).To4(), pm.opts.OverrideGatewayAddr, nil
	}
	gw, err := gateway()
	if err != nil {
		return nil, nil, "", err
	}
	addr := net.JoinHostPort(gw.String(), strconv.Itoa(pcpServerPort))
	local, err := localAddressTo(addr)
	if err != nil {
		return nil, nil, "", err
	}
	return local, gw.To4(), addr, nil
}

// localAddressTo 是系统连 addr 时用的本机地址。UDP 的 Dial 只选路，不发包。
func localAddressTo(addr string) (net.IP, error) {
	conn, err := net.Dial("udp4", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.To4(), nil
}

// LocalAddress 是本机在路由器这一侧的地址，也就是上网用的那块网卡。
func LocalAddress() (net.IP, error) {
	gw, err := gateway()
	if err != nil {
		return nil, err
	}
	return localAddressTo(net.JoinHostPort(gw.String(), strconv.Itoa(pcpServerPort)))
}

var errNoGateway = errors.New("no private IPv4 gateway detected")

// tryPCPMap sends an RFC 6887 PCP v2 MAP request (60 bytes) .
func tryPCPMap(ctx context.Context, gwHostPort string, localIPv4 net.IP, m mapping) (State, error) {
	v4 := localIPv4.To4()
	if v4 == nil {
		return State{}, errors.New("pcp requires ipv4")
	}
	raddr, err := net.ResolveUDPAddr("udp4", gwHostPort)
	if err != nil {
		return State{}, err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return State{}, err
	}
	defer conn.Close()

	var req [60]byte
	req[0] = 2 // PCP Version 2
	req[1] = 1 // Opcode 1 = MAP
	binary.BigEndian.PutUint32(req[4:8], m.lifetimeSec)
	// Client IP as IPv4-mapped IPv6 (bytes 8..24)
	req[18], req[19] = 0xff, 0xff
	copy(req[20:24], v4)
	// Mapping Nonce (bytes 24..36)
	copy(req[24:36], m.nonce[:])
	req[36] = byte(m.protocol)
	binary.BigEndian.PutUint16(req[40:42], m.internal)
	binary.BigEndian.PutUint16(req[42:44], m.external) // suggested external port
	// Suggested external IP = ::ffff:0.0.0.0 (bytes 44..60)
	req[54], req[55] = 0xff, 0xff

	dl := time.Now().Add(900 * time.Millisecond)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(req[:]); err != nil {
		return State{}, err
	}
	var resp [64]byte
	n, err := conn.Read(resp[:])
	if err != nil || n < 60 {
		return State{}, errors.New("pcp timeout or short reply")
	}
	if resp[0] != 2 || resp[1] != (0x80|1) || resp[3] != 0 {
		return State{}, fmt.Errorf("pcp rejected: code=%d", resp[3])
	}
	if !bytes.Equal(resp[24:36], req[24:36]) {
		return State{}, errors.New("pcp nonce mismatch")
	}
	assignedLifetime := binary.BigEndian.Uint32(resp[4:8])
	extPort := binary.BigEndian.Uint16(resp[42:44])
	extIP := parseMappedOrV6IP(resp[44:60])
	if m.lifetimeSec > 0 && (extPort == 0 || extIP == "") {
		return State{}, errors.New("pcp returned empty external mapping")
	}
	return State{
		Active:             m.lifetimeSec > 0,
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

// tryNATPMPMap sends RFC 6886 NAT-PMP external-IP (`opcode 0`) + port mapping.
func tryNATPMPMap(ctx context.Context, gwHostPort string, m mapping) (State, error) {
	raddr, err := net.ResolveUDPAddr("udp4", gwHostPort)
	if err != nil {
		return State{}, err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return State{}, err
	}
	defer conn.Close()

	dl := time.Now().Add(900 * time.Millisecond)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)

	// Step A: Opcode 0 -> fetch external IPv4
	var extIPStr string
	if m.lifetimeSec > 0 {
		if _, err := conn.Write([]byte{0, 0}); err != nil {
			return State{}, err
		}
		var ipResp [16]byte
		n, err := conn.Read(ipResp[:])
		if err != nil || n < 12 || ipResp[0] != 0 || ipResp[1] != 128 || binary.BigEndian.Uint16(ipResp[2:4]) != 0 {
			return State{}, errors.New("nat-pmp public ip query failed")
		}
		extIP := net.IP(ipResp[8:12]).To4()
		if extIP == nil || extIP.IsUnspecified() {
			return State{}, errors.New("nat-pmp returned unspecified ip")
		}
		extIPStr = extIP.String()
	}

	// Step B: map the port
	var mapReq [12]byte
	mapReq[0] = 0
	opcode := byte(1) // UDP
	if m.protocol == TCP {
		opcode = 2
	}
	mapReq[1] = opcode
	binary.BigEndian.PutUint16(mapReq[4:6], m.internal)
	binary.BigEndian.PutUint16(mapReq[6:8], m.external)
	binary.BigEndian.PutUint32(mapReq[8:12], m.lifetimeSec)
	if _, err := conn.Write(mapReq[:]); err != nil {
		return State{}, err
	}
	var mapResp [20]byte
	n, err := conn.Read(mapResp[:])
	if err != nil || n < 16 || mapResp[0] != 0 || mapResp[1] != 128+opcode || binary.BigEndian.Uint16(mapResp[2:4]) != 0 {
		return State{}, errors.New("nat-pmp map query failed")
	}
	extPort := binary.BigEndian.Uint16(mapResp[10:12])
	assignedLifetime := binary.BigEndian.Uint32(mapResp[12:16])
	return State{
		Active:             m.lifetimeSec > 0,
		Protocol:           "NAT-PMP",
		ExternalIP:         extIPStr,
		ExternalPort:       uint32(extPort),
		LeaseExpiresUnixMs: time.Now().Add(time.Duration(assignedLifetime) * time.Second).UnixMilli(),
	}, nil
}
