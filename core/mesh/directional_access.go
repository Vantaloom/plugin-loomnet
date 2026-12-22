package mesh

import (
	"context"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vantaloom.dev/sdk/go/loomwire"
)

const streamKindAccessRequest byte = loomwire.StreamKindAccessRequest

// AccessKnockEnvelope carries either an initiator's unidirectional access request (`Kind == "request"`, A -> B)
// or a target's immediate decision push back to the initiator (`Kind == "decision"`, B -> A).
type AccessKnockEnvelope struct {
	Kind              string   `json:"kind"` // "request" | "decision"
	RequestID         string   `json:"requestId"`
	FromNodeID        string   `json:"fromNodeId"`
	FromName          string   `json:"fromName"`
	FromRole          string   `json:"fromRole"`
	FromOS            string   `json:"fromOs"`
	FromSPKI          string   `json:"fromSpki"`
	FromEndpoints     []string `json:"fromEndpoints,omitempty"`
	ViaNodeName       string   `json:"viaNodeName,omitempty"`
	Decision          string   `json:"decision,omitempty"` // "granted" | "denied"
	RequestedAtUnixMs int64    `json:"requestedAtUnixMs"`
}

// AccessKnockReply is returned by the target node for `streamKindAccessRequest`.
type AccessKnockReply struct {
	Status string `json:"status"` // "pending" | "granted" | "denied" | "ack"
	NodeID string `json:"nodeId"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	OS     string `json:"os"`
	SPKI   string `json:"spki"`
	Error  string `json:"error,omitempty"`
}

// BridgeTransitState tracks a multi-hop tunnel spliced through this machine (`Source -> Self -> Target`).
type BridgeTransitState struct {
	TransitID      string
	SourceNodeID   string
	TargetNodeID   string
	NextHopNodeID  string
	ActiveStreams  atomic.Int32
	TotalStreams   atomic.Uint64
	LastSeenUnixMs atomic.Int64
	Blocked        atomic.Bool

	spliceMu  sync.Mutex
	spliceSeq uint64
	closers   map[uint64]func()
}

func (b *BridgeTransitState) RegisterActiveSplice(closeFn func()) func() {
	b.spliceMu.Lock()
	if b.closers == nil {
		b.closers = make(map[uint64]func())
	}
	b.spliceSeq++
	id := b.spliceSeq
	b.closers[id] = closeFn
	b.spliceMu.Unlock()
	if b.Blocked.Load() {
		b.CloseAllSplices()
	}
	return func() {
		b.spliceMu.Lock()
		delete(b.closers, id)
		b.spliceMu.Unlock()
	}
}

func (b *BridgeTransitState) CloseAllSplices() {
	b.spliceMu.Lock()
	fns := make([]func(), 0, len(b.closers))
	for id, fn := range b.closers {
		fns = append(fns, fn)
		delete(b.closers, id)
	}
	b.spliceMu.Unlock()
	for _, fn := range fns {
		if fn != nil {
			fn()
		}
	}
}

func (m *MeshNode) SetAccessKnockHandler(fn func(AccessKnockEnvelope) AccessKnockReply) {
	m.mu.Lock()
	m.onAccessKnock = fn
	m.mu.Unlock()
}

func (m *MeshNode) handleInboundAccessRequestStream(st io.ReadWriteCloser, peerSPKILower string) {
	defer func() { _ = st.Close() }()
	var env AccessKnockEnvelope
	if err := loomwire.ReadLenJSON(st, &env); err != nil {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(env.FromSPKI), peerSPKILower) {
		_ = loomwire.WriteLenJSON(st, AccessKnockReply{
			Status: "denied",
			Error:  "TLS client certificate SPKI does not match envelope FromSPKI",
		})
		return
	}
	env.FromSPKI = peerSPKILower

	m.mu.RLock()
	fn := m.onAccessKnock
	selfID := m.selfID
	selfName := m.selfName
	selfRole := m.selfRole
	selfSPKI := m.identity.SPKIFingerprint
	m.mu.RUnlock()

	rep := AccessKnockReply{
		Status: "pending",
		NodeID: selfID,
		Name:   selfName,
		Role:   selfRole,
		OS:     runtime.GOOS + "/" + runtime.GOARCH,
		SPKI:   selfSPKI,
	}
	if fn != nil {
		custom := fn(env)
		if custom.Status != "" {
			rep.Status = custom.Status
		}
		if custom.Error != "" {
			rep.Error = custom.Error
		}
	}
	_ = loomwire.WriteLenJSON(st, rep)
}

// SendDirectionalAccessKnock dials `hostPort` (or an existing hop stream to `targetPeerID`) over QUIC mTLS
// and exchanges an `AccessKnockEnvelope` without granting reverse inbound access to the remote node.
func (m *MeshNode) SendDirectionalAccessKnock(
	ctx context.Context,
	targetPeerID string,
	hostPort string,
	expectedSPKI string,
	env AccessKnockEnvelope,
) (*AccessKnockReply, uint32, error) {
	dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	m.mu.RLock()
	env.FromNodeID = m.selfID
	env.FromName = m.selfName
	env.FromRole = m.selfRole
	env.FromOS = runtime.GOOS + "/" + runtime.GOARCH
	env.FromSPKI = m.identity.SPKIFingerprint
	m.mu.RUnlock()

	callerAddr := m.ListenAddr()
	if hostPort != "" {
		if host, _, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
			if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost") {
				if lo := m.LocalLoopbackAddr(); lo != "" {
					callerAddr = lo
				}
			}
		}
	}
	if callerAddr != "" && !slices.Contains(env.FromEndpoints, callerAddr) {
		env.FromEndpoints = append([]string{callerAddr}, env.FromEndpoints...)
	}

	t0 := time.Now()
	var st io.ReadWriteCloser
	if strings.TrimSpace(hostPort) != "" {
		conn, err := m.dialQUIC(dCtx, strings.TrimSpace(hostPort), strings.TrimSpace(expectedSPKI))
		if err != nil {
			return nil, 0, err
		}
		defer conn.CloseWithError(0, "access knock done")
		qst, err := conn.OpenStreamSync(dCtx)
		if err != nil {
			return nil, 0, err
		}
		if _, err := qst.Write([]byte{streamKindAccessRequest}); err != nil {
			_ = qst.Close()
			return nil, 0, err
		}
		st = qst
	} else {
		hopSt, err := m.OpenHopStream(dCtx, strings.TrimSpace(targetPeerID), streamKindAccessRequest)
		if err != nil {
			return nil, 0, err
		}
		st = hopSt
	}
	defer func() { _ = st.Close() }()

	if err := loomwire.WriteLenJSON(st, env); err != nil {
		return nil, 0, err
	}
	var rep AccessKnockReply
	if err := loomwire.ReadLenJSON(st, &rep); err != nil {
		return nil, 0, err
	}
	rtt := max(uint32(time.Since(t0).Milliseconds()), 1)
	return &rep, rtt, nil
}

func (m *MeshNode) verifyTrustedTransitNeighbor(peerSPKILower string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.trustedBySPKI[peerSPKILower]
	if !ok {
		return "untrusted peer SPKI"
	}
	p, exists := m.trustedByID[id]
	if !exists {
		return "untrusted peer SPKI"
	}
	if p.Isolated {
		return "peer is isolated"
	}
	if !p.InboundAllowed() && !p.TransitAllowed() {
		return "inbound or transit access not authorized"
	}
	return ""
}

func (m *MeshNode) isTransitRelayAllowed(originID, nextHopID string) (string, *BridgeTransitState, bool) {
	m.mu.RLock()
	if p, ok := m.trustedByID[originID]; ok && !p.TransitAllowed() {
		m.mu.RUnlock()
		return "", nil, false
	}
	if p, ok := m.trustedByID[nextHopID]; ok && !p.TransitAllowed() {
		m.mu.RUnlock()
		return "", nil, false
	}
	selfID := m.selfID
	m.mu.RUnlock()

	tid := originID + "->" + selfID + "->" + nextHopID
	m.transitMu.Lock()
	if m.bridgeTransits == nil {
		m.bridgeTransits = make(map[string]*BridgeTransitState)
	}
	rec, ok := m.bridgeTransits[tid]
	if !ok {
		rec = &BridgeTransitState{
			TransitID:     tid,
			SourceNodeID:  originID,
			TargetNodeID:  nextHopID,
			NextHopNodeID: nextHopID,
		}
		m.bridgeTransits[tid] = rec
	}
	m.transitMu.Unlock()
	if rec.Blocked.Load() {
		return tid, rec, false
	}
	return tid, rec, true
}

func (m *MeshNode) SnapshotBridgeTransits() []*BridgeTransitState {
	m.transitMu.Lock()
	defer m.transitMu.Unlock()
	out := make([]*BridgeTransitState, 0, len(m.bridgeTransits))
	for _, v := range m.bridgeTransits {
		out = append(out, v)
	}
	return out
}

func (m *MeshNode) LoadBlockedTransits(transitIDs []string) {
	m.transitMu.Lock()
	if m.bridgeTransits == nil {
		m.bridgeTransits = make(map[string]*BridgeTransitState)
	}
	for _, raw := range transitIDs {
		tid := strings.TrimSpace(raw)
		if tid == "" {
			continue
		}
		rec, ok := m.bridgeTransits[tid]
		if !ok {
			parts := strings.Split(tid, "->")
			var src, dst string
			if len(parts) == 3 {
				src, dst = parts[0], parts[2]
			}
			rec = &BridgeTransitState{
				TransitID:     tid,
				SourceNodeID:  src,
				TargetNodeID:  dst,
				NextHopNodeID: dst,
			}
			m.bridgeTransits[tid] = rec
		}
		rec.Blocked.Store(true)
	}
	m.transitMu.Unlock()
}

func (m *MeshNode) BlockedTransitIDs() []string {
	m.transitMu.Lock()
	defer m.transitMu.Unlock()
	var out []string
	for tid, rec := range m.bridgeTransits {
		if rec != nil && rec.Blocked.Load() {
			out = append(out, tid)
		}
	}
	slices.Sort(out)
	return out
}

func (m *MeshNode) SetBridgeTransitBlocked(transitID string, blocked bool) {
	tid := strings.TrimSpace(transitID)
	if tid == "" {
		return
	}
	var toKill *BridgeTransitState
	m.transitMu.Lock()
	if m.bridgeTransits == nil {
		m.bridgeTransits = make(map[string]*BridgeTransitState)
	}
	rec, ok := m.bridgeTransits[tid]
	if !ok && blocked {
		parts := strings.Split(tid, "->")
		var src, dst string
		if len(parts) == 3 {
			src, dst = parts[0], parts[2]
		}
		rec = &BridgeTransitState{
			TransitID:     tid,
			SourceNodeID:  src,
			TargetNodeID:  dst,
			NextHopNodeID: dst,
		}
		m.bridgeTransits[tid] = rec
	}
	if rec != nil {
		rec.Blocked.Store(blocked)
		if blocked {
			toKill = rec
		}
	}
	m.transitMu.Unlock()
	if toKill != nil {
		toKill.CloseAllSplices()
	}
}

func (m *MeshNode) CloseActiveTransitsInvolvingPeer(peerID string) {
	m.transitMu.Lock()
	var toKill []*BridgeTransitState
	for _, rec := range m.bridgeTransits {
		if rec != nil && (rec.SourceNodeID == peerID || rec.TargetNodeID == peerID || rec.NextHopNodeID == peerID) {
			toKill = append(toKill, rec)
		}
	}
	m.transitMu.Unlock()
	for _, rec := range toKill {
		rec.CloseAllSplices()
	}
}
