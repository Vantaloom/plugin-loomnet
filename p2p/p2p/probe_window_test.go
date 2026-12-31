package p2p

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSharedSocketWindowBeforeSessionMatching(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	d := WrapDemuxPacketConn(socket)
	defer d.Close()
	if err := d.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	send := func(data []byte) {
		t.Helper()
		if _, err := d.WriteTo(data, d.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	// A non-punch datagram returns control after all earlier packets were handled.
	drain := func() {
		t.Helper()
		send([]byte("other"))
		if _, _, err := d.ReadFrom(make([]byte, 1500)); err != nil {
			t.Fatal(err)
		}
	}
	drain()
	a, b := NewAttempt(false, false), NewAttempt(true, false)
	a.observeSocket(d, nil)
	b.observeSocket(d, nil)
	secret := []byte("test")
	defer d.registerPunchSession("a", secret, a, nil)()
	defer d.registerPunchSession("b", secret, b, nil)()
	stun, _ := BuildStunBindingRequest()
	send(stun[:])
	send([]byte(PunchMagic))
	send(encodePunchPacket(punchOpProbe, deriveSessionTag("expired"), secret))
	send(encodePunchPacket(punchOpProbe, deriveSessionTag("a"), []byte("wrong")))
	send(encodePunchPacket(punchOpAck, deriveSessionTag("b"), secret))
	drain()
	a.Finish(nil, context.DeadlineExceeded)
	drain()
	record := a.Snapshot()
	w := record.ProbeWindow
	if w.SocketPackets != 6 || w.StunPackets != 1 || w.PunchPackets != 4 || w.MalformedPackets != 1 || w.UnmatchedPackets != 1 {
		t.Fatalf("unexpected socket counters: %v", w)
	}
	other := b.Snapshot()
	if record.RejectedPackets != 1 || len(record.Paths) != 0 || other.RejectedPackets != 0 ||
		other.ProbeWindow.SocketPackets != 7 || len(other.Paths) != 1 || other.Paths[0].Acknowledgements != 1 {
		t.Fatalf("session attribution: %v / %v", record, other)
	}
}
