package p2p

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	pb "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

// Some NATs allocate a different external port for just one destination if
// a datagram from it arrives before the first outbound packet. Retain one
// pre-encoded probe, never the secret, only for an immediate retry.
type RetryTarget struct {
	addr    *net.UDPAddr
	spki    string
	expires time.Time
	probe   []byte
}

func (t *RetryTarget) Valid() bool {
	return t != nil && time.Now().Before(t.expires)
}

func (opts PunchOptions) SilentRetry() *RetryTarget {
	remote := opts.RemoteCapsule
	if opts.Attempt == nil || opts.Pairing || opts.Retry != nil || remote.Kind != "answer" ||
		!isConeOrOpen(remote.NatBehavior) || !isConeOrOpen(opts.AdvertisedProfile.GetBehavior()) {
		return nil
	}
	report := opts.Attempt.Snapshot()
	if report.ProbeWindow.GetMappedSent() == 0 || report.ProbeWindow.GetMappingCheck() != "stable" {
		return nil
	}
	for _, path := range report.Paths {
		if path.Received != 0 || path.Acknowledgements != 0 {
			return nil
		}
	}
	primary, _ := buildPunchTargetWindows(remote, false)
	addr := mappedTarget(primary, remote)
	if addr == nil {
		return nil
	}
	return &RetryTarget{
		addr: addr, spki: remote.Card.SPKI,
		expires: time.UnixMilli(min(remote.ExpiresUnixMs, time.Now().Add(30*time.Second).UnixMilli())),
		probe:   encodePunchPacket(punchOpProbe, deriveSessionTag(opts.SessionID), opts.HMACSecret),
	}
}

// RetrySocket belongs to one peer. Never rebind the shared listener or
// publish this socket's mapping to other peers.
type RetrySocket struct {
	demux     *DemuxPacketConn
	tr        *quic.Transport
	handedOff bool
}

func (s *RetrySocket) close() {
	_ = s.tr.Close()
	_ = s.demux.Close()
}

func (s *RetrySocket) Release() {
	if !s.handedOff {
		s.close()
	}
}

func (s *RetrySocket) Port() uint32 {
	return uint32(s.demux.LocalAddr().(*net.UDPAddr).Port)
}

func (e *Engine) OpenRetry(ctx context.Context, peerID string, target *RetryTarget, servers []string) (*RetrySocket, *pb.NatProfile, error) {
	if !target.Valid() || ctx.Err() != nil || e.ListenPort() == 0 {
		return nil, nil, errors.New("p2p: retry expired or listener stopped")
	}
	peer, ok := e.TrustedPeerByID(peerID)
	if !ok || !peer.OutboundAllowed() || !strings.EqualFold(peer.SPKI, target.spki) {
		return nil, nil, errUnapproved
	}
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, nil, err
	}
	d := WrapDemuxPacketConn(raw)
	d.passes = e.passes
	s := &RetrySocket{demux: d, tr: &quic.Transport{Conn: d}}
	// The last probe of the old session opens the outbound NAT mapping.
	// No reply is required. WriteTo starts quic-go's packet reader for STUN.
	// Only the next signed exchange registers a session and dials from here.
	if _, err := s.tr.WriteTo(target.probe, target.addr); err != nil {
		s.close()
		return nil, nil, err
	}
	prof := ProbeAndClassifyNAT(ctx, d, s.Port(), servers, false)
	if ctx.Err() != nil || prof.GetMappedPort() == 0 {
		s.close()
		return nil, nil, errors.New("p2p: no mapping for outbound-first retry")
	}
	return s, prof, nil
}
