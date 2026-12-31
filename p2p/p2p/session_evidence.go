package p2p

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/quic-go/quic-go"

	"vantaloom.dev/plugins/loomnet/heartbeat"
	pb "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

type closedSession struct {
	peerID   string
	evidence *pb.P2PSessionEvidence
}

// Called under sessMu. Track the actual installed QUIC connection, including
// inbound winners and replacements, independently of concurrent punch attempts.
func (e *Engine) watchSession(s *SessionState) {
	host, _, _ := net.SplitHostPort(s.RemoteAddr)
	s.evidence = &pb.P2PSessionEvidence{EstablishedMs: s.EstablishedAtUnixMs, Path: networkPath(net.ParseIP(host)), OutboundDial: s.outbound}
	ctx := s.conn.Context()
	context.AfterFunc(ctx, func() {
		e.sessMu.Lock()
		defer e.sessMu.Unlock()
		s.evidence.ClosedMs = time.Now().UnixMilli()
		s.evidence.CloseReason = closeReason(context.Cause(ctx))
		if len(e.closedSessions) == 128 {
			e.closedSessions = slices.Delete(e.closedSessions, 0, 1)
		}
		e.closedSessions = append(e.closedSessions, closedSession{s.PeerID, s.evidence})
	})
}

func closeReason(err error) string {
	var app *quic.ApplicationError
	if !errors.As(err, &app) {
		return errorClass(err)
	}
	if app.Remote {
		return "peer-closed"
	}
	switch app.ErrorMessage {
	case heartbeat.ErrSilent.Error():
		return "heartbeat"
	case "replaced p2p session":
		return "replaced"
	case "disconnect", "shutdown", "p2p transport disabled":
		return "local-closed"
	default:
		return "failed"
	}
}

// Only measure transport delivery. Never retain request paths, bodies or headers.
func (e *Engine) beginFirstRequest(s *SessionState) bool {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if s.evidence == nil || s.evidence.FirstRequestMs != 0 {
		return false
	}
	s.evidence.FirstRequestMs = time.Now().UnixMilli()
	s.evidence.FirstRequestResult = "running"
	return true
}

func (e *Engine) finishFirstRequest(s *SessionState, err error) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	result := "response"
	if err != nil {
		result = errorClass(err)
	}
	s.evidence.FirstRequestResult = result
}

func (e *Engine) SessionEvidence(peerID string) []*pb.P2PSessionEvidence {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	var rows []*pb.P2PSessionEvidence
	if s := e.sessions[peerID]; s != nil && s.evidence != nil && s.evidence.ClosedMs == 0 {
		rows = append(rows, s.evidence.CloneVT())
	}
	cutoff := time.Now().Add(-time.Hour).UnixMilli()
	for i := len(e.closedSessions) - 1; i >= 0 && len(rows) < 8; i-- {
		s := e.closedSessions[i]
		if s.peerID == peerID && s.evidence.ClosedMs > cutoff {
			rows = append(rows, s.evidence.CloneVT())
		}
	}
	return rows
}
