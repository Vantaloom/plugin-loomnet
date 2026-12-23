package mesh

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"vantaloom.dev/plugins/loomnet/delivery"
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

type rpcWireRequest = loomwire.RPCWireRequest
type rpcWireResponse = loomwire.RPCWireResponse

func sanitizeOutboundPeerHeaders(in http.Header) map[string][]string {
	return loomwire.SanitizeOutboundPeerHeaders(in)
}

func writeLenJSON(w io.Writer, v any) error  { return loomwire.WriteLenJSON(w, v) }
func readLenJSON(r io.Reader, dst any) error { return loomwire.ReadLenJSON(r, dst) }

func (m *MeshNode) hasMutualTicketMeshPathFrom(originNodeID string) bool {
	m.mu.RLock()
	isolated := make(map[string]bool, len(m.trustedByID))
	mutualNeighbor := make(map[string]bool, len(m.trustedByID))
	for id, p := range m.trustedByID {
		if p.Isolated {
			isolated[id] = true
			continue
		}
		if !p.IsDirectionalEdge() && p.InboundAllowed() && p.OutboundAllowed() && p.TransitAllowed() {
			mutualNeighbor[id] = true
		}
	}
	selfName := m.selfName
	m.mu.RUnlock()
	if isolated[originNodeID] {
		return false
	}
	directMap := make(map[string]uint32)
	for _, nb := range m.AllDirectNeighbors() {
		if mutualNeighbor[nb.NodeID] && !nb.DirectionalOnly {
			directMap[nb.NodeID] = nb.RTTMs
		}
	}
	if len(directMap) == 0 {
		return false
	}
	paths := m.routeBook.ComputeMutualMeshPaths(m.selfID, selfName, directMap, isolated, TopologyMaxAgeMs, time.Now().UnixMilli())
	return len(paths[originNodeID]) > 0
}

func (m *MeshNode) hasActiveMultiHopPathTo(targetNodeID string) bool {
	directMap := make(map[string]uint32)
	for _, nb := range m.AllDirectNeighbors() {
		directMap[nb.NodeID] = nb.RTTMs
	}
	m.mu.RLock()
	isolated := make(map[string]bool, len(m.trustedByID))
	for id, p := range m.trustedByID {
		if p.Isolated {
			isolated[id] = true
		}
	}
	selfName := m.selfName
	m.mu.RUnlock()
	if isolated[targetNodeID] {
		return false
	}
	paths := m.routeBook.ComputeMultiHopPaths(m.selfID, selfName, directMap, isolated, TopologyMaxAgeMs, time.Now().UnixMilli())
	return len(paths[targetNodeID]) > 0
}

// VerifiedSPKIForNode resolves the authenticated lowercase 64-hex SPKI for a direct trusted peer or live multi-hop peer.
func (m *MeshNode) VerifiedSPKIForNode(nodeID string) (string, bool) {
	id := strings.TrimSpace(nodeID)
	if id == "" {
		return "", false
	}
	m.mu.RLock()
	p, hasDirect := m.trustedByID[id]
	m.mu.RUnlock()
	if hasDirect {
		if p.Isolated {
			return "", false
		}
		return strings.ToLower(p.SPKIFingerprint), true
	}
	card, ok := m.routeBook.VerifiedFreshCardFor(id, time.Now().UnixMilli(), TopologyMaxAgeMs)
	if !ok || !m.hasActiveMultiHopPathTo(card.NodeID) {
		return "", false
	}
	return strings.ToLower(card.SPKI), true
}

func (m *MeshNode) authorizeDirectOrVerifiedPeer(peerSPKILower string) (peerID string, allowedScopes []string, kernelURL, internalToken, errMsg string) {
	nowMs := time.Now().UnixMilli()
	m.mu.RLock()
	id, trusted := m.trustedBySPKI[peerSPKILower]
	var isolated bool
	var spkiConflict bool
	var inboundDenied bool
	if trusted {
		if p, ok := m.trustedByID[id]; ok {
			isolated = p.Isolated
			inboundDenied = !p.InboundAllowed()
			if len(p.AllowedScopes) > 0 {
				allowedScopes = append([]string(nil), p.AllowedScopes...)
			} else {
				allowedScopes = []string{"*"}
			}
		} else {
			trusted = false
		}
	} else if card, verified := m.routeBook.VerifiedFreshCardFor(peerSPKILower, nowMs, TopologyMaxAgeMs); verified {
		if p, hasID := m.trustedByID[card.NodeID]; hasID {
			if !strings.EqualFold(p.SPKIFingerprint, peerSPKILower) {
				spkiConflict = true
			} else if p.Isolated {
				isolated = true
			} else if !p.InboundAllowed() {
				inboundDenied = true
			} else {
				trusted = true
				id = p.ID
				if len(p.AllowedScopes) > 0 {
					allowedScopes = append([]string(nil), p.AllowedScopes...)
				} else {
					allowedScopes = []string{"*"}
				}
			}
		} else {
			id = card.NodeID
		}
	}
	kernelURL = m.localKernelURL
	internalToken = m.localInternalToken
	m.mu.RUnlock()

	if spkiConflict {
		return "", nil, "", "", "peer SPKI conflicts with pinned trusted machine"
	}
	if isolated {
		return "", nil, "", "", "peer is isolated"
	}
	if inboundDenied {
		return "", nil, "", "", "inbound directional access not authorized"
	}
	if !trusted {
		if id != "" && m.hasMutualTicketMeshPathFrom(id) {
			return id, []string{"*"}, kernelURL, internalToken, ""
		}
		if id != "" {
			return "", nil, "", "", "inbound directional access not authorized"
		}
		return "", nil, "", "", "untrusted peer SPKI"
	}
	return id, allowedScopes, kernelURL, internalToken, ""
}

// RoundTripPeer executes an HTTP/ConnectRPC request on `peerID` over a dedicated 1-hop QUIC stream with 4-tier QoS preemption.
func (m *MeshNode) RoundTripPeer(ctx context.Context, peerID string, qos commonv1.QosTier, req *http.Request) (*http.Response, error) {
	urgent := loomwire.IsUrgentQos(qos)
	conn, err := m.ensurePeerConnForQos(ctx, peerID, urgent)
	if err != nil {
		m.directTraffic.RecordError(peerID)
		return nil, delivery.NotSent(err)
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		m.directTraffic.RecordError(peerID)
		m.connMu.Lock()
		if urgent {
			if m.peerUrgentConns[peerID] == conn {
				delete(m.peerUrgentConns, peerID)
			}
		} else if m.peerConns[peerID] == conn {
			delete(m.peerConns, peerID)
		}
		m.connMu.Unlock()
		return nil, delivery.NotSent(err)
	}
	return loomwire.RoundTripOverStream(ctx, m.directTraffic.WrapStream(peerID, &quicStreamAdapter{Stream: st}), m.pacer, qos, req)
}
