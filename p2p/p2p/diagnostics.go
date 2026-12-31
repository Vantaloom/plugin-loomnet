package p2p

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"vantaloom.dev/plugins/loomnet/reason"
	pb "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

// Attempt only retains counters and categories. Never keep an endpoint or raw error.
type Attempt struct {
	mu     sync.Mutex
	start  time.Time
	record *pb.P2PAttempt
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
	if r.Outcome == "running" {
		r.ElapsedMs = uint32(time.Since(a.start).Milliseconds())
	}
	return r
}

func (a *Attempt) Finish(res *PunchResult, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.record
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
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "permission"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, syscall.ECONNREFUSED):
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

func (opts PunchOptions) sendProbe(d *DemuxPacketConn, addr *net.UDPAddr) {
	err := d.SendPunchProbe(addr, opts.SessionID, opts.HMACSecret)
	a := opts.Attempt
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.record.Outcome != "running" {
		return
	}
	p := a.path(addr.IP)
	if err != nil {
		p.SendErrors++
		a.record.SendError = errorClass(err)
	} else {
		p.Sent++
	}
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

func (a *Attempt) dialResult(err error) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record.DialAttempts++
	if err != nil {
		a.record.DialFailures++
		a.record.DialError = errorClass(err)
	}
}
