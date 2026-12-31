package p2p

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	common "vantaloom.dev/proto/gen/vantaloom/common/v1"
	pb "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

// Only QUIC traffic to the exact advertised mapping is delivered to the
// loopback peer. The demux drops every custom probe before the OS write.
type mappedQUICConn struct {
	net.PacketConn
	mapped, local *net.UDPAddr
}

func (c *mappedQUICConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr.String() != c.mapped.String() {
		return 0, net.ErrClosed
	}
	return c.PacketConn.WriteTo(p, c.local)
}

func (c *mappedQUICConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, err := c.PacketConn.ReadFrom(p)
	return n, c.mapped, err
}

func TestSignedMappingConnectsWhenProbesAreFiltered(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	kernel := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "connected")
	}))
	kernel.Config.Protocols = new(http.Protocols)
	kernel.Config.Protocols.SetUnencryptedHTTP2(true)
	kernel.Start()
	defer kernel.Close()
	client := NewEngine(ctx, "", "", EngineCallbacks{})
	defer client.Close()
	server := NewEngine(ctx, kernel.URL, "test", EngineCallbacks{})
	defer server.Close()
	identity := func(name string) *loomwire.Identity {
		seed := make([]byte, 32)
		_, _ = rand.Read(seed)
		id, err := loomwire.IdentityFromSeed(seed, name, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := identity("a"), identity("b")
	// The responder cannot send probes to the initiator's simulated WAN either.
	server.PassUDP(func(dst *net.UDPAddr) bool { return dst.IP.IsLoopback() })
	if err := server.ConfigureIdentity(b, "b", "b", "p2p", 0); err != nil {
		t.Fatal(err)
	}
	client.identity = a
	client.UpsertTrustedPeer(TrustedPeer{ID: "b", SPKI: b.SPKIFingerprint})
	server.UpsertTrustedPeer(TrustedPeer{ID: "a", SPKI: a.SPKIFingerprint})
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	client.demux = WrapDemuxPacketConn(socket)
	client.demux.passes = func(dst *net.UDPAddr) bool { return dst.IP.IsLoopback() }
	public := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 47000}
	client.quicTr = &quic.Transport{Conn: &mappedQUICConn{
		PacketConn: client.demux, mapped: public, local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(server.ListenPort())},
	}}
	now := time.Now().UnixMilli()
	cone := func(ip string, port int) *pb.NatProfile {
		witness := WitnessObservation{IP: ip, Port: port}
		return ClassifyWitnessSamples([]WitnessObservation{witness, witness}, 0, nil, false, nil, nil, now)
	}
	offerRaw, _, err := MintSignedCapsule(a, "offer", "", "", b.SPKIFingerprint, "a", "a", "p2p",
		cone("198.51.100.5", 45000), 0, now, now+60000)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := ParseAndVerifyCapsule(offerRaw, "offer", now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := MintSignedCapsule(b, "answer", offer.SessionID, offer.PunchNonceHex, a.SPKIFingerprint,
		"b", "b", "p2p", cone(public.IP.String(), public.Port), 0, now, now+60000)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := ParseAndVerifyCapsule(raw, "answer", now)
	if err != nil {
		t.Fatal(err)
	}
	key := DerivePunchHMACKey(offer.SessionID, a.SPKIFingerprint, offer.PunchNonceHex)
	inbound := NewAttempt(true, false)
	done := make(chan error, 1)
	go func() {
		result, err := server.ExecuteHolePunch(ctx, PunchOptions{
			RemoteCapsule: *offer, SessionID: offer.SessionID, HMACSecret: key, Attempt: inbound,
		})
		inbound.Finish(result, err)
		done <- err
	}()
	attempt := NewAttempt(false, false)
	result, err := client.ExecuteHolePunch(ctx, PunchOptions{
		RemoteCapsule: *answer, SessionID: answer.SessionID, HMACSecret: key, Attempt: attempt,
	})
	attempt.Finish(result, err)
	if inboundErr := <-done; inboundErr != nil {
		t.Fatal(inboundErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if in := inbound.Snapshot(); in.DialAttempts != 0 || in.ProbeWindow.MappedSent == 0 ||
		in.ProbeWindow.PunchPackets != 0 || in.ProbeWindow.SocketPackets == 0 {
		t.Fatalf("unexpected inbound state: %v", in)
	}
	report := attempt.Snapshot()
	if result.StrategyUsed != "mapped-quic" || report.DialAttempts != 1 || !report.ProbeWindow.MappedDial ||
		report.ProbeWindow.SocketPackets == 0 || report.ProbeWindow.PunchPackets != 0 ||
		report.ProbeWindow.MappedSent == 0 || report.ProbeWindow.PredictedSent > 20 || report.Paths[0].Received != 0 {
		t.Fatalf("unexpected recovery: %v", report)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer/ping", nil)
	resp, err := client.RoundTripPeer(ctx, "b", common.QosTier_QOS_TIER_P0_INTERACTIVE, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "connected" {
		t.Fatalf("first RPC failed: %q %v", body, err)
	}
}

func TestManyIPv6CandidatesKeepMeasuredMapping(t *testing.T) {
	profile := &pb.NatProfile{MappedIpv4: "203.0.113.9", MappedPort: 47000}
	for i := 1; i <= 14; i++ {
		profile.LocalCandidates = append(profile.LocalCandidates, fmt.Sprintf("[2001:db8::%x]:41000", i))
	}
	remote := SignedCapsule{
		MappedIPv4: profile.MappedIpv4, MappedPort: profile.MappedPort,
		Candidates: BuildCandidateList(profile, 41000),
	}
	primary, _ := buildPunchTargetWindows(remote, false)
	if len(remote.Candidates) != 12 || mappedTarget(primary, remote) == nil {
		t.Fatalf("IPv4-only peer lost the measured mapping: %v", remote.Candidates)
	}
}

func TestMappedTargetMustBeAdvertisedAndPublic(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "192.168.1.8", "100.64.1.2", "169.254.1.2", "::1", "224.0.0.1", "203.0.113.7"} {
		c := SignedCapsule{MappedIPv4: ip, MappedPort: 48000}
		primary := []punchTarget{{addr: &net.UDPAddr{IP: net.ParseIP(ip), Port: 48000}}}
		if got := mappedTarget(primary, c); (got != nil) != (ip == "203.0.113.7") {
			t.Fatalf("wrong target for %s", ip)
		}
		c.MappedPort++
		if mappedTarget(primary, c) != nil {
			t.Fatal("unadvertised port")
		}
	}
}
