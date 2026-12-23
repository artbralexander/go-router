package main

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

// A tunnel that goes down for a moment, as when it is moved into a VRF, may not end the
// reader of its NHRP packets.
func TestNHRPReceiveSurvivesALinkFlap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, tc := range []struct {
		name  string
		after error // what ends it
		stop  bool
	}{
		{"the socket is closed", os.ErrClosed, false},
		{"NHRP stops", errors.New("bad file descriptor"), true},
	} {
		calls, got := 0, 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			nhrpReceive(ctx, "Tunnel0", func() error {
				calls++
				switch calls {
				case 1:
					return syscall.ENETDOWN
				case 2, 3:
					got++
					return nil
				}
				if tc.stop {
					cancel()
				}
				return tc.after
			})
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the reader goes on", tc.name)
		}
		if got != 2 {
			t.Errorf("%s: %d packets read after the flap, want 2", tc.name, got)
		}
	}
}
