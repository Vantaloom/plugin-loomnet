package service

import (
	"testing"
	"time"
)

func TestAttemptRetention(t *testing.T) {
	h := new(Handler)
	for range historyLimit + 1 {
		h.startAttempt("one", false, false)
	}
	if len(h.attempts) != historyLimit || len(h.peerDiagnostics("one").Attempts) != peerLimit {
		t.Fatal("history limits")
	}
	a := h.startAttempt("two", true, false)
	a.Stage("nat")
	d := h.peerDiagnostics("two")
	if len(d.Attempts) != 1 || !d.Connecting {
		t.Fatal("mixed peer histories")
	}
	a.Stage("answer")
	if d.Attempts[0].Stage != "nat" {
		t.Fatal("live state escaped snapshot")
	}
	h.attempts[len(h.attempts)-1].expires = time.Now().Add(-time.Second)
	if len(h.peerDiagnostics("two").Attempts) != 0 {
		t.Fatal("expired attempt")
	}
	h.expireAttempts()
	if len(h.attempts) != historyLimit-1 {
		t.Fatal("retained expired attempt")
	}
}
