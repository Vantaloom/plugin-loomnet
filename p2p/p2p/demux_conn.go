package p2p

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	PunchMagic       = "VTL3P2P1"
	punchOpProbe     = byte(1)
	punchOpAck       = byte(2)
	punchPacketBytes = 8 + 1 + 16 + 16 + 32 // magic(8) + op(1) + sessionTag(16) + nonce(16) + hmac-sha256(32) = 73 bytes
)

type stunReply struct {
	mapped *net.UDPAddr
	err    error
}

type punchHandler struct {
	attempt *Attempt
	secret  []byte
	onHit   func(remote *net.UDPAddr, isAck bool)
}

// DemuxPacketConn multiplexes a single OS `*net.UDPConn` across:
//  1. RFC 5389 STUN Binding Responses (`IsStunPacket`)
//  2. `VTL3P2P1` HMAC-SHA256 authenticated NAT hole-punch PROBE/ACK datagrams
//  3. `quic.Transport` TLS 1.3 QUIC streams (zero extra copy on the data path!)
//
// IMPORTANT: `raw` MUST NOT be embedded! Embedding `*net.UDPConn` promotes `SyscallConn` and
// `ReadMsgUDP` (`quic.OOBCapablePacketConn`), causing `quic-go` on Linux/macOS to invoke `ReadMsgUDP`
// directly on the OS socket and bypass `DemuxPacketConn.ReadFrom` (swallowing STUN & punch packets).
type DemuxPacketConn struct {
	raw    *net.UDPConn
	passes func(to *net.UDPAddr) bool // 见 Engine.PassUDP

	stunMu      sync.Mutex
	stunWaiters map[[12]byte]chan stunReply

	punchMu        sync.RWMutex
	punchSessions  map[[16]byte]punchHandler
	traffic        socketTraffic
	lastSTUNSource atomic.Pointer[netip.Addr]
}

var _ net.PacketConn = (*DemuxPacketConn)(nil)

func WrapDemuxPacketConn(raw *net.UDPConn) *DemuxPacketConn {
	for _, sz := range []int{4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10} {
		if raw.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range []int{4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10} {
		if raw.SetWriteBuffer(sz) == nil {
			break
		}
	}
	return &DemuxPacketConn{
		raw:           raw,
		stunWaiters:   make(map[[12]byte]chan stunReply),
		punchSessions: make(map[[16]byte]punchHandler),
	}
}

func (d *DemuxPacketConn) Close() error                       { return d.raw.Close() }
func (d *DemuxPacketConn) LocalAddr() net.Addr                { return d.raw.LocalAddr() }
func (d *DemuxPacketConn) SetDeadline(t time.Time) error      { return d.raw.SetDeadline(t) }
func (d *DemuxPacketConn) SetReadDeadline(t time.Time) error  { return d.raw.SetReadDeadline(t) }
func (d *DemuxPacketConn) SetWriteDeadline(t time.Time) error { return d.raw.SetWriteDeadline(t) }
func (d *DemuxPacketConn) SetReadBuffer(bytes int) error      { return d.raw.SetReadBuffer(bytes) }
func (d *DemuxPacketConn) SetWriteBuffer(bytes int) error     { return d.raw.SetWriteBuffer(bytes) }

func (d *DemuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if u, ok := addr.(*net.UDPAddr); ok {
		return d.send(p, u)
	}
	return d.raw.WriteTo(p, addr)
}

func (d *DemuxPacketConn) send(p []byte, to *net.UDPAddr) (int, error) {
	if d.passes != nil && !d.passes(to) {
		return len(p), nil // 和真的被网络丢掉一样，发送方看不出来
	}
	return d.raw.WriteToUDP(p, to)
}

func deriveSessionTag(sessionID string) [16]byte {
	sum := sha256.Sum256([]byte("vtl-p2p-tag|" + sessionID))
	var tag [16]byte
	copy(tag[:], sum[:16])
	return tag
}

func encodePunchPacket(op byte, tag [16]byte, secret []byte) []byte {
	var pkt [punchPacketBytes]byte
	copy(pkt[0:8], PunchMagic)
	pkt[8] = op
	copy(pkt[9:25], tag[:])
	_, _ = rand.Read(pkt[25:41])
	mac := hmac.New(sha256.New, secret)
	mac.Write(pkt[0:41])
	copy(pkt[41:73], mac.Sum(nil))
	return pkt[:]
}

func verifyPunchPacket(pkt []byte, secret []byte) (op byte, ok bool) {
	if len(pkt) != punchPacketBytes || !bytes.Equal(pkt[0:8], []byte(PunchMagic)) {
		return 0, false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(pkt[0:41])
	if !hmac.Equal(pkt[41:73], mac.Sum(nil)) {
		return 0, false
	}
	return pkt[8], pkt[8] == punchOpProbe || pkt[8] == punchOpAck
}

func (d *DemuxPacketConn) RegisterPunchSession(sessionID string, secret []byte, onHit func(remote *net.UDPAddr, isAck bool)) (unregister func()) {
	return d.registerPunchSession(sessionID, secret, nil, onHit)
}

func (d *DemuxPacketConn) registerPunchSession(sessionID string, secret []byte, attempt *Attempt, onHit func(remote *net.UDPAddr, isAck bool)) (unregister func()) {
	tag := deriveSessionTag(sessionID)
	secCopy := append([]byte(nil), secret...)
	d.punchMu.Lock()
	d.punchSessions[tag] = punchHandler{secret: secCopy, onHit: onHit, attempt: attempt}
	d.punchMu.Unlock()
	return func() {
		d.punchMu.Lock()
		delete(d.punchSessions, tag)
		d.punchMu.Unlock()
	}
}

func (d *DemuxPacketConn) SendPunchProbe(target *net.UDPAddr, sessionID string, secret []byte) error {
	if target == nil || len(secret) == 0 {
		return errors.New("invalid punch target or secret")
	}
	pkt := encodePunchPacket(punchOpProbe, deriveSessionTag(sessionID), secret)
	_, err := d.send(pkt, target)
	return err
}

// QuerySTUN sends a STUN Binding Request from this exact UDP socket and awaits the matching transaction ID response.
// DNS resolution runs under its own 2.5s budget so cold DNS caches never starve the UDP STUN round-trip timer.
func (d *DemuxPacketConn) QuerySTUN(ctx context.Context, serverHostPort string) (*net.UDPAddr, uint32, error) {
	host, portStr, err := net.SplitHostPort(serverHostPort)
	if err != nil {
		return nil, 0, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, 0, errors.New("invalid STUN port")
	}
	var targetIP net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		targetIP = parsed
	} else {
		dnsCtx, dnsCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		ips, lErr := net.DefaultResolver.LookupIPAddr(dnsCtx, host)
		dnsCancel()
		if lErr != nil || len(ips) == 0 {
			if lErr != nil {
				return nil, 0, lErr
			}
			return nil, 0, errors.New("STUN host resolved zero IPs")
		}
		for _, cand := range ips {
			if v4 := cand.IP.To4(); v4 != nil {
				targetIP = v4
				break
			}
		}
		if targetIP == nil {
			targetIP = ips[0].IP
		}
	}
	raddr := &net.UDPAddr{IP: targetIP, Port: portNum}
	reqPkt, txID := BuildStunBindingRequest()
	ch := make(chan stunReply, 1)

	d.stunMu.Lock()
	d.stunWaiters[txID] = ch
	d.stunMu.Unlock()
	defer func() {
		d.stunMu.Lock()
		delete(d.stunWaiters, txID)
		d.stunMu.Unlock()
	}()

	udpCtx, udpCancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer udpCancel()

	t0 := time.Now()
	if _, err := d.send(reqPkt[:], raddr); err != nil {
		return nil, 0, err
	}

	// Retry once at +600ms against UDP loss
	retryTimer := time.NewTimer(600 * time.Millisecond)
	defer retryTimer.Stop()

	for {
		select {
		case <-udpCtx.Done():
			return nil, 0, udpCtx.Err()
		case <-retryTimer.C:
			_, _ = d.send(reqPkt[:], raddr)
		case rep := <-ch:
			if rep.err != nil {
				return nil, 0, rep.err
			}
			if raddr.IP.To4() != nil {
				source := routeSource(raddr)
				d.lastSTUNSource.Store(&source)
			}
			return rep.mapped, max(1, uint32(time.Since(t0).Milliseconds())), nil
		}
	}
}

// ReadFrom intercepts STUN and `VTL3P2P1` punch packets transparently while passing all QUIC frames directly to `quic.Transport`.
func (d *DemuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := d.raw.ReadFromUDP(p)
		if err != nil {
			return n, addr, err
		}
		pkt := p[:n]
		d.traffic.packets.Add(1)

		// Branch 1: RFC 5389 STUN Binding Response
		if IsStunPacket(pkt) {
			d.traffic.stun.Add(1)
			txID, mapped, pErr := ParseStunBindingResponse(pkt)
			if pErr == nil {
				d.stunMu.Lock()
				waiter, ok := d.stunWaiters[txID]
				d.stunMu.Unlock()
				if ok {
					select {
					case waiter <- stunReply{mapped: mapped}:
					default:
					}
				}
			}
			continue
		}

		// Branch 2: HMAC-SHA256 authenticated `VTL3P2P1` hole-punch packet
		if bytes.HasPrefix(pkt, []byte(PunchMagic)) {
			d.traffic.punch.Add(1)
			if n != punchPacketBytes {
				d.traffic.malformed.Add(1)
				continue
			}
			var tag [16]byte
			copy(tag[:], pkt[9:25])
			d.punchMu.RLock()
			handler, ok := d.punchSessions[tag]
			d.punchMu.RUnlock()
			if !ok {
				d.traffic.unmatched.Add(1)
				continue
			}
			if op, valid := verifyPunchPacket(pkt, handler.secret); valid {
				var ackErr error
				if op == punchOpProbe && addr != nil {
					ack := encodePunchPacket(punchOpAck, tag, handler.secret)
					_, ackErr = d.send(ack, addr)
				}
				handler.attempt.received(addr, op, true, ackErr)
				if handler.onHit != nil && addr != nil {
					// Copy `addr` so caller owns an immutable `*net.UDPAddr`
					ipCopy := append(net.IP(nil), addr.IP...)
					handler.onHit(&net.UDPAddr{IP: ipCopy, Port: addr.Port, Zone: addr.Zone}, op == punchOpAck)
				}
			} else {
				handler.attempt.received(addr, op, false, nil)
			}
			continue
		}

		// Branch 3: QUIC datagram -> return directly to `quic.Transport`!
		var _ = binary.BigEndian
		return n, addr, nil
	}
}
