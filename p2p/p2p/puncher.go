package p2p

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/plugins/loomnet/reason"
	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

type PunchOptions struct {
	Retry                *RetrySocket
	AdvertisedProfile    *loomnetp2pv1.NatProfile
	Attempt              *Attempt
	SessionID            string
	HMACSecret           []byte
	RemoteCapsule        SignedCapsule
	CustomPeerName       string
	Pairing              bool // 用户亲手交换过连接码，可以把对方登记成新设备；否则对方必须已经批准过
	EnableIPv6           bool
	EnableBirthday       bool
	BirthdaySocketBudget uint32
}

type PunchResult struct {
	PeerID       string
	StrategyUsed string
	RemoteAddr   string
	RTTMs        uint32
}

type punchHit struct {
	remote   *net.UDPAddr
	auxDemux *DemuxPacketConn // nil = hit on primary DemuxPacketConn
	strategy string
}

var errUnapproved = errors.New("p2p: device is not approved")

// Both manual pairing and Hub negotiation have exchanged addresses by this point.
// A completed STUN lookup alone does not show that the peer can reach us.
func punchDeadline(err error, sawPeer bool) error {
	if !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	stage := "probe"
	if sawPeer {
		stage = "handshake"
	}
	return reason.Wrap(reason.DirectFailed, err).With("stage", stage)
}

// ExecuteHolePunch runs the 3-tier cascading NAT hole-punch state machine (`fastp2p` synthesis + QUIC TLS 1.3 SPKI mTLS):
//   - Tier 1: Dual-stack IPv6 GUA / LAN-CGNAT Hairpin / Open-Internet Reverse Dial
//   - Tier 2: Time-synchronized micro-paced Cone & Linear-Delta / PBA port-window UDP hole punch on primary socket
//   - Tier 3: Bounded Birthday-Paradox auxiliary socket pool (`<= 48` sockets) for `Hard-Symmetric <-> Cone`
func (e *Engine) ExecuteHolePunch(ctx context.Context, opts PunchOptions) (*PunchResult, error) {
	demux, primaryTr, _ := e.PrimaryDemux()
	e.mu.RLock()
	id := e.identity
	localProf := e.lastNatProfile
	e.mu.RUnlock()
	if id == nil || demux == nil || primaryTr == nil {
		return nil, errors.New("p2p hole punch: engine not initialized")
	}
	if opts.Retry != nil {
		opts.EnableIPv6 = false
		opts.EnableBirthday = false
		demux, primaryTr = opts.Retry.demux, opts.Retry.tr
		localProf = opts.AdvertisedProfile
	}

	peerSPKI := strings.ToLower(strings.TrimSpace(opts.RemoteCapsule.Card.SPKI))
	if strings.EqualFold(peerSPKI, id.SPKIFingerprint) {
		return nil, errors.New("cannot punch P2P tunnel to self")
	}
	// 批准过的设备只用登记好的那份权限，连接码里的不算。
	peer, known := e.TrustedPeerBySPKI(peerSPKI)
	if known && peer.Isolated || !known && !opts.Pairing {
		return nil, errUnapproved
	}
	if !known {
		peerName := strings.TrimSpace(opts.CustomPeerName)
		if peerName == "" {
			peerName = opts.RemoteCapsule.Card.Name
		}
		peer = TrustedPeer{
			ID:            opts.RemoteCapsule.Card.NodeID,
			Name:          peerName,
			Role:          opts.RemoteCapsule.Card.Role,
			OS:            opts.RemoteCapsule.Card.OS,
			SPKI:          peerSPKI,
			Endpoints:     slices.Clone(opts.RemoteCapsule.Candidates),
			AllowedScopes: []string{"*"},
		}
	}
	// Pre-register peer trust in memory so if the remote peer's inbound QUIC ClientHello wins the race,
	// `acceptLoop` -> `serveConn` immediately authenticates and adopts the inbound `*quic.Conn`!
	if opts.Pairing {
		canonicalPeer, uErr := e.upsertPeer(peer, true)
		if uErr != nil {
			return nil, uErr
		}
		peer = canonicalPeer
		if peer.pendingPairings > 0 {
			defer func() {
				conn, _ := e.ActiveConn(peer.ID)
				e.finishPairing(peer, conn != nil)
			}()
		}
	}

	// Fast check if an inbound QUIC connection from `peer.ID` already completed!
	if existingConn, existingSess := e.ActiveConn(peer.ID); existingConn != nil && existingSess != nil {
		return &PunchResult{
			PeerID:       peer.ID,
			StrategyUsed: existingSess.StrategyUsed,
			RemoteAddr:   existingSess.RemoteAddr,
			RTTMs:        existingSess.RTTMs,
		}, nil
	}

	primaryTargets, predictedTargets := buildPunchTargetWindows(opts.RemoteCapsule, opts.EnableIPv6)
	mapped := mappedTarget(primaryTargets, opts.RemoteCapsule)
	opts.Attempt.observeSocket(demux, mapped)
	opts.Attempt.Stage("probe")
	opts.Attempt.targets(primaryTargets)
	opts.Attempt.targets(predictedTargets)
	hitCh := make(chan punchHit, 16)

	unregPrimary := demux.registerPunchSession(opts.SessionID, opts.HMACSecret, opts.Attempt, func(remote *net.UDPAddr, _ bool) {
		strat := classifyHitStrategy(remote, opts.RemoteCapsule)
		select {
		case hitCh <- punchHit{remote: remote, strategy: strat}:
		default:
		}
	})
	defer unregPrimary()

	punchCtx, cancelPunch := context.WithCancel(ctx)

	// Auxiliary birthday-paradox socket pool (only when `Hard-Symmetric <-> Open/Cone`!)
	var auxMu sync.Mutex
	var auxSockets []*DemuxPacketConn
	var winningAux *DemuxPacketConn
	var punchWG sync.WaitGroup
	defer func() {
		cancelPunch()
		punchWG.Wait()
		auxMu.Lock()
		for _, a := range auxSockets {
			if a != winningAux {
				_ = a.Close()
			}
		}
		auxMu.Unlock()
	}()

	// 同一时间、同一端口重测刚才确实返回该映射的 STUN，区分
	// “主端口完全收不到包”和“主端口能收回包，但等不到对端”。
	if opts.Attempt != nil && opts.AdvertisedProfile.GetMappedPort() != 0 {
		punchWG.Go(func() {
			select {
			case <-punchCtx.Done():
				return
			case <-time.After(3 * time.Second):
				opts.Attempt.checkMapping(punchCtx, demux, opts.AdvertisedProfile)
			}
		})
	}

	// Wave 1 & 2: Micro-paced synchronized UDP hole punching on primary socket
	punchWG.Add(1)
	go func() {
		defer punchWG.Done()
		// Register the receiver immediately but give the initiator time to
		// receive the signed answer and create its outbound mapping first.
		if mapped != nil && !opts.Pairing && opts.RemoteCapsule.Kind == "offer" &&
			isConeOrOpen(opts.RemoteCapsule.NatBehavior) && isConeOrOpen(opts.AdvertisedProfile.GetBehavior()) {
			select {
			case <-punchCtx.Done():
				return
			case <-time.After(750 * time.Millisecond):
			}
		}
		ticker := time.NewTicker(160 * time.Millisecond)
		defer ticker.Stop()
		wave := 0
		// Retry unreachable candidates occasionally in case routing changes.
		unreachable := make(map[*net.UDPAddr]bool)
		sendWave := func() {
			for _, tgt := range primaryTargets {
				if punchCtx.Err() != nil {
					return
				}
				if unreachable[tgt.addr] && wave%8 != 0 {
					continue
				}
				source := "advertised"
				if tgt.addr == mapped {
					source = "mapped"
				}
				err := opts.sendProbe(demux, tgt.addr, source)
				unreachable[tgt.addr] = err != nil && errorClass(err) == "unreachable"
				time.Sleep(1 * time.Millisecond)
			}
			// 稳定映射优先走实测端口。保留少量预测机会，避免每轮对
			// 同一个公网地址的 20 个邻近端口持续发包。
			wave++
			if isConeOrOpen(opts.RemoteCapsule.NatBehavior) && wave%8 != 0 {
				return
			}
			for _, tgt := range predictedTargets {
				if punchCtx.Err() != nil {
					return
				}
				opts.sendProbe(demux, tgt.addr, "predicted")
				time.Sleep(2 * time.Millisecond) // 2ms micro-pacing protects home NAT tables
			}
		}
		sendWave()
		for {
			select {
			case <-punchCtx.Done():
				return
			case <-ticker.C:
				sendWave()
			}
		}
	}()

	// Wave 3: Bounded Birthday-Paradox (`Hard-Symmetric <-> Cone`) launched at +350ms if primary wave hasn't hit yet
	if opts.EnableBirthday && shouldRunBirthdayParadox(localProf, opts.RemoteCapsule.NatBehavior) {
		budget := int(opts.BirthdaySocketBudget)
		if budget <= 0 || budget > 48 {
			budget = 40
		} else if budget < 36 {
			budget = 36
		}
		punchWG.Add(1)
		go func() {
			defer punchWG.Done()
			select {
			case <-punchCtx.Done():
				return
			case <-time.After(350 * time.Millisecond):
			}
			e.runBirthdayParadoxPool(punchCtx, demux, opts, localProf, budget, &auxMu, &auxSockets, hitCh)
		}()
	}

	// Event loop: race HMAC-verified UDP punch hits + inbound QUIC acceptance!
	checkInboundTick := time.NewTicker(60 * time.Millisecond)
	defer checkInboundTick.Stop()
	dialedAddrs := make(map[string]int64)

	// 双方持续发送 UDP 探测包，但优先让一方建立 QUIC，避免刚交给首个 RPC
	// 的连接马上被另一个方向替换。首轮握手没到时，另一方仍能用收到的地址反向拨号。
	var reverseDial <-chan time.Time
	hits := hitCh
	if opts.Retry == nil && !preferOutboundDial(id.SPKIFingerprint, peerSPKI) {
		hits = nil
		reverseDial = time.After(500 * time.Millisecond)
	}
	// Some paths pass QUIC while filtering the small custom probe. Only the
	// approved initiator may try the exact public mapping in the signed answer.
	var mappedDial <-chan time.Time
	if mapped != nil && known && peer.OutboundAllowed() && !opts.Pairing &&
		opts.RemoteCapsule.Kind == "answer" && isConeOrOpen(opts.RemoteCapsule.NatBehavior) {
		mappedDial = time.After(1200 * time.Millisecond)
	}
	for {
		var hit punchHit
		select {
		case <-reverseDial:
			reverseDial = nil
			hits = hitCh
			continue
		case <-mappedDial:
			mappedDial = nil
			if len(hitCh) != 0 || len(dialedAddrs) != 0 {
				continue
			}
			current, ok := e.TrustedPeerBySPKI(peerSPKI)
			if !ok || !current.OutboundAllowed() {
				return nil, errUnapproved
			}
			hit = punchHit{remote: mapped, strategy: "mapped-quic"}
		case <-ctx.Done():
			if conn, sess := e.ActiveConn(peer.ID); conn != nil && sess != nil {
				return &PunchResult{PeerID: peer.ID, StrategyUsed: sess.StrategyUsed, RemoteAddr: sess.RemoteAddr, RTTMs: sess.RTTMs}, nil
			}
			return nil, punchDeadline(ctx.Err(), len(dialedAddrs) > 0 || len(hitCh) > 0)

		case <-checkInboundTick.C:
			if conn, sess := e.ActiveConn(peer.ID); conn != nil && sess != nil {
				return &PunchResult{
					PeerID:       peer.ID,
					StrategyUsed: sess.StrategyUsed,
					RemoteAddr:   sess.RemoteAddr,
					RTTMs:        sess.RTTMs,
				}, nil
			}

			continue
		case hit = <-hits:
			mappedDial = nil
		}
		speculative := hit.strategy == "mapped-quic"
		if !speculative {
			if hit.remote == nil {
				continue
			}
			key := hit.remote.String()
			nowMs := time.Now().UnixMilli()
			if nowMs-dialedAddrs[key] < 500 {
				continue
			}
			dialedAddrs[key] = nowMs
			opts.Attempt.Stage("handshake")
		}

		var tr *quic.Transport
		var auxTr *quic.Transport
		if hit.auxDemux != nil {
			auxTr = &quic.Transport{Conn: hit.auxDemux}
			tr = auxTr
		} else {
			tr = primaryTr
		}

		timeout := 2500 * time.Millisecond
		if speculative {
			timeout = 1200 * time.Millisecond
			opts.Attempt.Stage("mappedDial")
		}
		dCtx, dCancel := context.WithTimeout(ctx, timeout)
		t0 := time.Now()
		conn, err := tr.Dial(dCtx, hit.remote, id.ClientTLSConfig(peerSPKI, loomwire.AlpnLoomNet), e.quicConfig())
		dCancel()
		opts.Attempt.dialResult(err, speculative)
		if err != nil {
			if auxTr != nil {
				_ = auxTr.Close()
			}
			// Check if peer's simultaneous QUIC ClientHello won in the meantime!
			if inConn, inSess := e.ActiveConn(peer.ID); inConn != nil && inSess != nil {
				return &PunchResult{PeerID: peer.ID, StrategyUsed: inSess.StrategyUsed, RemoteAddr: inSess.RemoteAddr, RTTMs: inSess.RTTMs}, nil
			}
			continue
		}
		var auxClose func()
		if opts.Retry != nil && hit.auxDemux == nil {
			opts.Retry.handedOff = true
			auxClose = sync.OnceFunc(opts.Retry.close)
		}
		if hit.auxDemux != nil {
			auxMu.Lock()
			winningAux = hit.auxDemux
			auxMu.Unlock()
			wonTr := auxTr
			wonDemux := hit.auxDemux
			auxClose = sync.OnceFunc(func() {
				_ = wonTr.Close()
				_ = wonDemux.Close()
			})
		}
		rtt := max(1, uint32(time.Since(t0).Milliseconds()))
		if err := e.installWinningSession(peer, conn, auxClose, hit.strategy, rtt); err != nil {
			return nil, err
		}
		return &PunchResult{
			PeerID:       peer.ID,
			StrategyUsed: hit.strategy,
			RemoteAddr:   hit.remote.String(),
			RTTMs:        rtt,
		}, nil
	}
}

type punchTarget struct {
	addr     *net.UDPAddr
	strategy string
}

func mappedTarget(primary []punchTarget, remote SignedCapsule) *net.UDPAddr {
	ip := net.ParseIP(remote.MappedIPv4)
	if networkPath(ip) != "public-v4" || remote.MappedPort < 1024 {
		return nil
	}
	for _, target := range primary {
		if target.addr.IP.Equal(ip) && target.addr.Port == int(remote.MappedPort) {
			return target.addr
		}
	}
	return nil
}

func buildPunchTargetWindows(capObj SignedCapsule, enableIPv6 bool) (primary []punchTarget, predicted []punchTarget) {
	seen := make(map[string]bool)
	add := func(dst *[]punchTarget, ua *net.UDPAddr, strat string) {
		if ua == nil || ua.IP == nil || ua.Port <= 0 || ua.Port > 65535 {
			return
		}
		if ua.IP.To4() == nil && !enableIPv6 {
			return
		}
		k := ua.String()
		if !seen[k] {
			seen[k] = true
			*dst = append(*dst, punchTarget{addr: ua, strategy: strat})
		}
	}

	for _, raw := range capObj.Candidates {
		ua, err := net.ResolveUDPAddr("udp", raw)
		if err != nil {
			continue
		}
		add(&primary, ua, classifyHitStrategy(ua, capObj))
	}

	// Linear-delta & PBA port prediction window (`fastp2p` easy-symmetric & CGNAT PBA traversal)
	if mip := net.ParseIP(capObj.MappedIPv4); mip != nil && capObj.MappedPort > 0 {
		base := int(capObj.MappedPort)
		step := int(capObj.PortDeltaStep)
		if step == 0 {
			step = 1
		}
		for k := -4; k <= 16; k++ {
			if k == 0 {
				continue
			}
			p := base + k*step
			if p >= 1024 && p <= 65535 {
				add(&predicted, &net.UDPAddr{IP: mip, Port: p}, "linear-delta-punch")
			}
		}
		if blk := int(capObj.PBABlockSize); blk >= 32 && blk <= 512 {
			blkStart := (base / blk) * blk
			for p := max(1024, blkStart); p < min(65535, blkStart+blk); p += 2 {
				add(&predicted, &net.UDPAddr{IP: mip, Port: p}, "cgnat-pba-punch")
			}
		}
	}
	return primary, predicted
}

func classifyHitStrategy(remote *net.UDPAddr, capObj SignedCapsule) string {
	if remote == nil || remote.IP == nil {
		return "sync-cone-punch"
	}
	if remote.IP.To4() == nil {
		return "ipv6-direct"
	}
	if remote.IP.IsPrivate() || remote.IP.IsLoopback() || IsCGNATIPv4(remote.IP) {
		return "lan-hairpin"
	}
	if capObj.NatBehavior == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_OPEN_INTERNET {
		return "reverse-dial"
	}
	if capObj.MappedPort > 0 && uint32(remote.Port) != capObj.MappedPort {
		return "linear-delta-punch"
	}
	return "sync-cone-punch"
}

func isConeOrOpen(b loomnetp2pv1.NatBehaviorClass) bool {
	return b == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_OPEN_INTERNET ||
		b == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE
}

func shouldRunBirthdayParadox(local *loomnetp2pv1.NatProfile, remoteNat loomnetp2pv1.NatBehaviorClass) bool {
	localNat := loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_ENDPOINT_INDEPENDENT_CONE
	if local != nil && local.GetBehavior() != loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_UNSPECIFIED {
		localNat = local.GetBehavior()
	}
	localHard := localNat == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC
	remoteHard := remoteNat == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC
	if localHard && remoteHard {
		return false
	}
	return (localHard && isConeOrOpen(remoteNat)) || (remoteHard && !localHard)
}

func collectRemotePublicIPv4s(cap SignedCapsule) []net.IP {
	var ips []net.IP
	addIP := func(raw string) {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if v4 := ip.To4(); v4 != nil && !v4.IsPrivate() && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
			if !slices.ContainsFunc(ips, v4.Equal) {
				ips = append(ips, append(net.IP(nil), v4...))
			}
		}
	}
	addIP(cap.MappedIPv4)
	for _, cand := range cap.Candidates {
		if h, _, err := net.SplitHostPort(cand); err == nil {
			addIP(h)
		}
	}
	return ips
}

func (e *Engine) runBirthdayParadoxPool(
	ctx context.Context,
	primaryDemux *DemuxPacketConn,
	opts PunchOptions,
	localProf *loomnetp2pv1.NatProfile,
	budget int,
	auxMu *sync.Mutex,
	auxSockets *[]*DemuxPacketConn,
	hitCh chan<- punchHit,
) {
	remoteIPs := collectRemotePublicIPv4s(opts.RemoteCapsule)
	if len(remoteIPs) == 0 {
		return
	}
	localHard := localProf != nil && localProf.GetBehavior() == loomnetp2pv1.NatBehaviorClass_NAT_BEHAVIOR_CLASS_HARD_SYMMETRIC

	if !localHard {
		// Local is Cone (`primaryDemux` owns `MyCapsule.MappedPort`), Remote is Hard-Symmetric:
		// Spray coprime-permuted ports `1024..65535` FROM `primaryDemux` across all observed remote public IPv4s!
		if primaryDemux == nil {
			return
		}
		const span = 65535 - 1024
		var seedBytes [4]byte
		_, _ = rand.Read(seedBytes[:])
		curIdx := int(binary.BigEndian.Uint16(seedBytes[0:2])) % span
		const coprimeStep = 25951 // gcd(25951, 64511) == 1 -> visits all 64,511 ports without self-collision
		// Batch 32 ports per sleep tick so Windows's 15.6ms OS timer resolution still sweeps ~2,050 ports/sec (~149 KB/s),
		// covering all 64,511 ports inside a 32s handshake window (mean hit time < 1s against 40 Hard-Symmetric pinholes).
		for ctx.Err() == nil {
			for range 32 {
				port := 1024 + curIdx
				curIdx = (curIdx + coprimeStep) % span
				for _, rip := range remoteIPs {
					if ctx.Err() != nil {
						return
					}
					opts.sendProbe(primaryDemux, &net.UDPAddr{IP: rip, Port: port}, "predicted")
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		return
	}

	// Local is Hard-Symmetric, Remote is Cone: allocate `budget` auxiliary sockets targeting Remote Cone's fixed `MappedPort`,
	// and refresh all auxiliary NAT bindings every 1.5s continuously until `ctx.Done()`!
	if opts.RemoteCapsule.MappedPort == 0 {
		return
	}
	coneTarget := &net.UDPAddr{IP: remoteIPs[0], Port: int(opts.RemoteCapsule.MappedPort)}
	var opened []*DemuxPacketConn
	for i := 0; i < budget && ctx.Err() == nil; i++ {
		rawUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			continue
		}
		aux := WrapDemuxPacketConn(rawUDP)
		aux.passes = e.passes
		var handedOff atomic.Bool
		var pendingHit atomic.Pointer[net.UDPAddr]
		aux.registerPunchSession(opts.SessionID, opts.HMACSecret, opts.Attempt, func(remote *net.UDPAddr, _ bool) {
			if handedOff.CompareAndSwap(false, true) {
				pendingHit.Store(remote)
				_ = aux.SetReadDeadline(time.Now())
			}
		})
		auxMu.Lock()
		*auxSockets = append(*auxSockets, aux)
		auxMu.Unlock()
		opened = append(opened, aux)

		go func(d *DemuxPacketConn) {
			var scratch [1500]byte
			for ctx.Err() == nil && !handedOff.Load() {
				_ = d.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				_, _, rErr := d.ReadFrom(scratch[:])
				if handedOff.Load() {
					break
				}
				if rErr != nil {
					if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
			}
			if winRemote := pendingHit.Load(); winRemote != nil {
				_ = d.SetReadDeadline(time.Time{})
				select {
				case hitCh <- punchHit{remote: winRemote, auxDemux: d, strategy: "birthday-paradox"}:
				default:
				}
			}
		}(aux)

		opts.sendProbe(aux, coneTarget, "auxiliary")
		time.Sleep(3 * time.Millisecond)
	}

	keepalive := time.NewTicker(1500 * time.Millisecond)
	defer keepalive.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-keepalive.C:
			for _, aux := range opened {
				if ctx.Err() != nil {
					return
				}
				opts.sendProbe(aux, coneTarget, "auxiliary")
			}
		}
	}
}
