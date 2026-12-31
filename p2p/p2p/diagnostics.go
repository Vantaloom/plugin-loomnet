package p2p

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"vantaloom.dev/plugins/loomnet/reason"
	pb "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

// Attempt only retains counters and categories. Never keep an endpoint or raw error.
type Attempt struct {
	mu       sync.Mutex
	start    time.Time
	record   *pb.P2PAttempt
	traffic  *socketTraffic
	baseline pb.P2PProbeWindow
}

// A shared UDP listener can also receive traffic for other attempts. These
// counters describe the socket, never a particular peer's verified traffic.
type socketTraffic struct {
	packets, stun, punch, unmatched, malformed atomic.Uint32
}

func (s *socketTraffic) capture(w, start *pb.P2PProbeWindow) {
	w.SocketPackets = s.packets.Load() - start.GetSocketPackets()
	w.StunPackets = s.stun.Load() - start.GetStunPackets()
	w.PunchPackets = s.punch.Load() - start.GetPunchPackets()
	w.UnmatchedPackets = s.unmatched.Load() - start.GetUnmatchedPackets()
	w.MalformedPackets = s.malformed.Load() - start.GetMalformedPackets()
}

// Ask the OS which source address it would use, without writing a packet.
// This cannot observe address translation or prove which WAN carried traffic.
func routeSource(dst *net.UDPAddr) netip.Addr {
	conn, err := net.DialUDP("udp4", nil, dst)
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

func (a *Attempt) Mapping(prof *pb.NatProfile, changed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w := &pb.P2PProbeWindow{MappingChanged: changed, HasMapping: prof.GetMappedPort() != 0}
	if probed := prof.GetProbedAtUnixMs(); probed > 0 {
		w.MappingAgeMs = uint32(max(0, time.Now().UnixMilli()-probed))
	}
	for _, witness := range prof.GetWitnesses() {
		if witness.GetReachable() {
			w.ReachableWitnesses++
		}
	}
	a.record.ProbeWindow = w
}

func (a *Attempt) checkMapping(ctx context.Context, d *DemuxPacketConn, prof *pb.NatProfile) {
	expected := net.JoinHostPort(prof.GetMappedIpv4(), strconv.Itoa(int(prof.GetMappedPort())))
	for _, witness := range prof.GetWitnesses() {
		if !witness.GetReachable() || witness.GetMappedAddr() != expected {
			continue
		}
		addr, _, err := d.QuerySTUN(ctx, witness.GetStunServer())
		if ctx.Err() != nil {
			return
		}
		check := "no-reply"
		if err == nil {
			check = "changed"
			if addr.String() == expected {
				check = "stable"
			}
		}
		a.mu.Lock()
		a.record.ProbeWindow.MappingCheck = check
		a.mu.Unlock()
		return
	}
}

func (a *Attempt) observeSocket(d *DemuxPacketConn, mapped *net.UDPAddr) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.record.ProbeWindow == nil {
		a.record.ProbeWindow = &pb.P2PProbeWindow{}
	}
	a.traffic = &d.traffic
	a.traffic.capture(&a.baseline, nil)
	if src := d.lastSTUNSource.Load(); mapped != nil && src != nil && src.IsValid() {
		if route := routeSource(mapped); route.IsValid() {
			a.record.ProbeWindow.RouteComparison = "different-source"
			if route == *src {
				a.record.ProbeWindow.RouteComparison = "same-source"
			}
		}
	}
}

func NewAttempt(inbound, manual bool) *Attempt {
	now := time.Now()
	return &Attempt{start: now, record: &pb.P2PAttempt{
		StartedUnixMs: now.UnixMilli(), Inbound: inbound, Manual: manual,
		Outcome: "running", StageMs: make(map[string]uint32),
	}}
}

func (a *Attempt) Stage(stage string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record.Stage = stage
	if _, exists := a.record.StageMs[stage]; !exists {
		a.record.StageMs[stage] = uint32(time.Since(a.start).Milliseconds())
	}
}

func (a *Attempt) Network(offerMs int64, local, remote pb.NatBehaviorClass) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record.OfferUnixMs = offerMs
	a.record.LocalNat = local
	a.record.RemoteNat = remote
}

func (a *Attempt) Snapshot() *pb.P2PAttempt {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.record.CloneVT()
	if a.traffic != nil {
		a.traffic.capture(r.ProbeWindow, &a.baseline)
	}
	if r.Outcome == "running" {
		r.ElapsedMs = uint32(time.Since(a.start).Milliseconds())
	}
	return r
}

func (a *Attempt) Finish(res *PunchResult, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.record
	if a.traffic != nil {
		a.traffic.capture(r.ProbeWindow, &a.baseline)
		a.traffic = nil
	}
	r.ElapsedMs = uint32(time.Since(a.start).Milliseconds())
	if err == nil && res != nil {
		r.Stage = "connected"
		r.Outcome = "success"
		host, _, _ := net.SplitHostPort(res.RemoteAddr)
		r.ConnectedPath = networkPath(net.ParseIP(host))
		return
	}
	r.Outcome = errorClass(err)
	if code := reason.Of(err); reason.Text(code) != "" {
		r.Outcome = string(code)
	}
}

func errorClass(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, socketDenied), errors.Is(err, syscall.EPERM):
		return "permission"
	case errors.Is(err, socketNetworkUnreachable), errors.Is(err, socketHostUnreachable),
		errors.Is(err, socketAddressUnavailable), errors.Is(err, socketFamilyUnsupported):
		return "unreachable"
	case errors.Is(err, socketRefused):
		return "refused"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	default:
		return "failed"
	}
}

func networkPath(ip net.IP) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case IsCGNATIPv4(ip):
		return "shared"
	case ip.IsPrivate():
		return "private"
	case !ip.IsGlobalUnicast():
		return "other"
	case ip.To4() != nil:
		return "public-v4"
	default:
		return "public-v6"
	}
}

// Caller holds mu. The set of buckets is bounded by networkPath.
func (a *Attempt) path(ip net.IP) *pb.P2PProbeStats {
	key := networkPath(ip)
	for _, p := range a.record.Paths {
		if p.Path == key {
			return p
		}
	}
	p := &pb.P2PProbeStats{Path: key}
	a.record.Paths = append(a.record.Paths, p)
	return p
}

func (a *Attempt) targets(targets []punchTarget) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, t := range targets {
		a.path(t.addr.IP).Candidates++
	}
}

func (opts PunchOptions) sendProbe(d *DemuxPacketConn, addr *net.UDPAddr, source string) error {
	err := d.SendPunchProbe(addr, opts.SessionID, opts.HMACSecret)
	a := opts.Attempt
	if a == nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.record.Outcome != "running" {
		return err
	}
	p := a.path(addr.IP)
	w := a.record.ProbeWindow
	switch source {
	case "mapped":
		if err == nil {
			w.MappedSent++
		} else {
			w.MappedSendErrors++
		}
	case "predicted":
		if err == nil {
			w.PredictedSent++
		} else {
			w.PredictedSendErrors++
		}
	}
	if err != nil {
		p.SendErrors++
		a.record.SendError = errorClass(err)
	} else {
		p.Sent++
	}
	return err
}

func (a *Attempt) received(addr *net.UDPAddr, op byte, valid bool, ackErr error) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.record.Outcome != "running" {
		return
	}
	if !valid {
		a.record.RejectedPackets++
		return
	}
	p := a.path(addr.IP)
	if op == punchOpAck {
		p.Acknowledgements++
	} else {
		p.Received++
	}
	if ackErr != nil {
		p.AckErrors++
	}
}

func (a *Attempt) dialResult(err error, speculative bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record.DialAttempts++
	if speculative {
		a.record.ProbeWindow.MappedDial = true
		if err != nil {
			a.record.ProbeWindow.MappedDialError = errorClass(err)
			a.record.Stage = "probe"
		}
	}
	if err != nil {
		a.record.DialFailures++
		a.record.DialError = errorClass(err)
	}
}
