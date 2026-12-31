package p2p

import (
	"strings"
	"testing"
)

func TestPendingPairingsRespectCoordinatorGrants(t *testing.T) {
	e := NewEngine(t.Context(), "", "", EngineCallbacks{})
	defer e.Close()
	peer := TrustedPeer{ID: "peer", SPKI: strings.Repeat("a", 64)}
	start := func() TrustedPeer {
		t.Helper()
		p, err := e.upsertPeer(peer, true)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	first, second := start(), start()
	e.SyncTrustedPeers(nil, "", "")
	e.finishPairing(first, false)
	if _, ok := e.TrustedPeerBySPKI(peer.SPKI); !ok {
		t.Fatal("one cancellation interrupted the other pending offer")
	}
	e.finishPairing(second, false)
	if _, ok := e.TrustedPeerByID(peer.ID); ok {
		t.Fatal("last cancellation left temporary trust behind")
	}

	pending := start()
	isolated := peer
	isolated.Isolated = true
	e.SyncTrustedPeers([]TrustedPeer{isolated}, "", "")
	e.finishPairing(pending, true)
	if _, err := e.upsertPeer(peer, true); err != errUnapproved {
		t.Fatal("pairing overrode isolation")
	}

	e.SyncTrustedPeers([]TrustedPeer{peer}, "", "")
	known := start()
	e.SyncTrustedPeers(nil, "", "")
	e.finishPairing(known, true)
	if _, ok := e.TrustedPeerBySPKI(peer.SPKI); ok {
		t.Fatal("pairing restored a revoked grant")
	}
}
