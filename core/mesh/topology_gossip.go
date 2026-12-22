package mesh

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"time"

	"vantaloom.dev/sdk/go/loomwire"
)

const TopologyMaxAgeMs = 60_000

// BroadcastTopologyGossip signs this node's current direct neighbor table and pushes it to every online direct neighbor.
func (m *MeshNode) BroadcastTopologyGossip(_ context.Context, directLinks []loomwire.TopologyNeighbor) {
	nowMs := time.Now().UnixMilli()
	m.mu.RLock()
	selfName, selfRole := m.selfName, m.selfRole
	m.mu.RUnlock()

	selfCard, err := m.identity.SignNodeCard(m.selfID, selfName, selfRole, runtime.GOOS+"/"+runtime.GOARCH, nowMs)
	if err != nil {
		return
	}
	known := m.routeBook.VerifiedCards()
	known = append(known, selfCard)
	seq := m.topoSeq.Add(1)
	ad, err := m.identity.SignTopologyAd(selfCard, directLinks, known, seq, nowMs)
	if err != nil {
		return
	}
	_ = m.routeBook.IngestTopologyAd(ad, TopologyMaxAgeMs, nowMs)

	for _, nb := range directLinks {
		if nb.NodeID == "" || nb.NodeID == m.selfID {
			continue
		}
		go func(peerID string) {
			gCtx, cancel := context.WithTimeout(m.rootCtx, 4*time.Second)
			defer cancel()
			st, oErr := m.OpenHopStream(gCtx, peerID, streamKindTopology)
			if oErr != nil {
				return
			}
			defer closeFullStream(st)
			_ = loomwire.WriteLenJSON(st, ad)
			var replyAd loomwire.SignedTopologyAd
			if rErr := loomwire.ReadLenJSON(st, &replyAd); rErr == nil {
				if m.routeBook.IngestTopologyAd(replyAd, TopologyMaxAgeMs, time.Now().UnixMilli()) == nil && m.onTopologyChanged != nil {
					m.onTopologyChanged()
				}
			}
		}(nb.NodeID)
	}
}

func (m *MeshNode) BuildSelfTopologyAd(directLinks []loomwire.TopologyNeighbor) (loomwire.SignedTopologyAd, error) {
	nowMs := time.Now().UnixMilli()
	m.mu.RLock()
	selfName, selfRole := m.selfName, m.selfRole
	m.mu.RUnlock()

	selfCard, err := m.identity.SignNodeCard(m.selfID, selfName, selfRole, runtime.GOOS+"/"+runtime.GOARCH, nowMs)
	if err != nil {
		return loomwire.SignedTopologyAd{}, err
	}
	known := append(m.routeBook.VerifiedCards(), selfCard)
	return m.identity.SignTopologyAd(selfCard, directLinks, known, m.topoSeq.Add(1), nowMs)
}

func (m *MeshNode) AllDirectNeighbors() []loomwire.TopologyNeighbor {
	out := m.DirectQUICNeighbors()
	m.mu.RLock()
	extFn := m.extNeighborsFn
	dirOnly := make(map[string]bool, len(m.trustedByID))
	for id, p := range m.trustedByID {
		if p.IsDirectionalEdge() || !p.TransitAllowed() {
			dirOnly[id] = true
		}
	}
	m.mu.RUnlock()
	if extFn != nil {
		for _, ext := range extFn() {
			if ext.NodeID == "" || ext.NodeID == m.selfID || m.isPeerIsolated(ext.NodeID) {
				continue
			}
			ext.DirectionalOnly = ext.DirectionalOnly || dirOnly[ext.NodeID]
			idx := slices.IndexFunc(out, func(x loomwire.TopologyNeighbor) bool { return x.NodeID == ext.NodeID })
			if idx < 0 {
				out = append(out, ext)
			} else if ext.RTTMs > 0 && ext.RTTMs < out[idx].RTTMs {
				out[idx] = ext
			}
		}
	}
	return out
}

func (m *MeshNode) DirectQUICNeighbors() []loomwire.TopologyNeighbor {
	m.mu.RLock()
	peers := make([]PeerTrust, 0, len(m.trustedByID))
	for _, p := range m.trustedByID {
		if !p.Isolated {
			peers = append(peers, p)
		}
	}
	m.mu.RUnlock()

	var out []loomwire.TopologyNeighbor
	for _, p := range peers {
		if online, rtt := m.PeerLiveState(p.ID); online {
			out = append(out, loomwire.TopologyNeighbor{
				NodeID:          p.ID,
				SPKI:            p.SPKIFingerprint,
				Transport:       "direct",
				RTTMs:           max(1, rtt),
				DirectionalOnly: p.IsDirectionalEdge() || !p.TransitAllowed(),
			})
		}
	}
	return out
}

func (m *MeshNode) handleInboundTopologyStream(st loomwire.StreamReadWriteCloser, peerSPKILower string) {
	defer closeFullStream(st)
	if _, _, _, _, errMsg := m.authorizeDirectOrVerifiedPeer(peerSPKILower); errMsg != "" {
		return
	}
	var ad loomwire.SignedTopologyAd
	if err := loomwire.ReadLenJSON(st, &ad); err != nil {
		return
	}
	if !strings.EqualFold(ad.OriginCard.SPKI, peerSPKILower) {
		return
	}
	if err := m.routeBook.IngestTopologyAd(ad, TopologyMaxAgeMs, time.Now().UnixMilli()); err != nil {
		return
	}
	if replyAd, rErr := m.BuildSelfTopologyAd(m.AllDirectNeighbors()); rErr == nil {
		_ = loomwire.WriteLenJSON(st, replyAd)
	}
	if m.onTopologyChanged != nil {
		m.onTopologyChanged()
	}
}
