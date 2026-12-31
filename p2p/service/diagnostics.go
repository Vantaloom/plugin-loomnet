package service

import (
	"slices"
	"time"

	"vantaloom.dev/plugins/loomnet/p2p/p2p"
	pb "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
)

const (
	attemptTTL   = time.Hour
	historyLimit = 128
	peerLimit    = 8
)

type peerAttempt struct {
	id      string
	expires time.Time
	attempt *p2p.Attempt
}

func (h *Handler) startAttempt(id string, inbound, manual bool) *p2p.Attempt {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := p2p.NewAttempt(inbound, manual)
	if len(h.attempts) == historyLimit {
		h.attempts = slices.Delete(h.attempts, 0, 1)
	}
	h.attempts = append(h.attempts, peerAttempt{id, time.Now().Add(attemptTTL), a})
	return a
}

func (h *Handler) expireAttempts() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	h.attempts = slices.DeleteFunc(h.attempts, func(a peerAttempt) bool { return !a.expires.After(now) })
}

func (h *Handler) peerDiagnostics(id string) *pb.P2PDiagnostics {
	h.mu.RLock()
	defer h.mu.RUnlock()
	now := time.Now()
	d := &pb.P2PDiagnostics{}
	if state := h.punches[id]; state != nil {
		d.Connecting = state.busy
		d.ConsecutiveFailures = uint32(state.failures)
		if !state.busy && state.next.After(now) {
			d.RetryAtUnixMs = state.next.UnixMilli()
		}
	}
	for i := len(h.attempts) - 1; i >= 0 && len(d.Attempts) < peerLimit; i-- {
		a := h.attempts[i]
		if a.id == id && a.expires.After(now) {
			record := a.attempt.Snapshot()
			d.Attempts = append(d.Attempts, record)
			d.Connecting = d.Connecting || record.Outcome == "running"
		}
	}
	return d
}
