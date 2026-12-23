package p2p

import (
	"context"
	"errors"
	"testing"

	"vantaloom.dev/plugins/loomnet/reason"
)

func TestPunchDeadline(t *testing.T) {
	for received, want := range map[bool]string{false: "probe", true: "handshake"} {
		err := punchDeadline(context.DeadlineExceeded, received)
		why := reason.Parse(err.Error())
		if !errors.Is(err, context.DeadlineExceeded) || why == nil || why.Code != reason.DirectFailed || why.Params.Get("stage") != want {
			t.Fatalf("received=%v: %v", received, err)
		}
	}
	if punchDeadline(context.Canceled, false) != context.Canceled {
		t.Fatal("cancellation must not be reported as a timeout")
	}
}
