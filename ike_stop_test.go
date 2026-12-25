package main

import (
	"slices"
	"testing"
	"time"
)

// The end of the SAs is repeated until the peer has it, and nothing new begins meanwhile.
func TestIKELeave(t *testing.T) {
	n := newIKEPair(t, 71, nil) // both ends connect by themselves
	n.until(20*time.Second, "tunnel", n.settled)
	lost := 0
	n.drop = func(from int, _ ikePacket) bool {
		if from == 0 && lost == 0 {
			lost++
			return true
		}
		return false
	}
	n.ends[0].e.Leave()
	if len(n.ends[0].k.sas) != 0 {
		t.Error("the ESP SAs did not go at once")
	}
	if n.ends[0].e.Left() {
		t.Error("it did not wait for the answer")
	}
	n.until(ipsecGoodbye, "the peer knows, and the router knows that it does", func() bool {
		return n.ends[0].e.Left() && !slices.ContainsFunc(n.ends[1].conn().sas, func(sa *ikeSA) bool { return sa.state == saUp })
	})
	if lost != 1 {
		t.Fatal("nothing was lost")
	}
	n.run(30 * time.Second) // the peer tries again and again
	if !n.ends[0].e.Left() || len(n.ends[0].k.sas) != 0 {
		t.Error("a stopping router negotiated again: " + n.ends[0].state())
	}
}

// A peer that is gone does not hold up the stop beyond the limit, and Shutdown takes the rest.
func TestIKELeaveDeadPeer(t *testing.T) {
	n := newIKEPair(t, 72, nil)
	n.until(20*time.Second, "tunnel", n.settled)
	n.ends[1].frozen = true
	n.ends[0].e.Leave()
	n.run(ipsecGoodbye)
	if n.ends[0].e.Left() {
		t.Error("nobody answered, but it says so")
	}
	n.ends[0].e.Shutdown()
	if !n.ends[0].e.Left() || len(n.ends[0].k.sas)+len(n.ends[0].k.policies)+len(n.ends[0].e.sas) != 0 {
		t.Error("something is left: " + n.ends[0].state())
	}
}

// The socket of a VRF that no tunnel uses any more closes after its tunnels have ended.
func TestIPsecMoveSockets(t *testing.T) {
	x := newIPsecRunner(&lockedXFRM{fakeXFRM: &fakeXFRM{}}, func() {})
	open := map[string]bool{}
	x.binder = newVRFBinder("ipsec", nil, func(dev string, _ func(error)) (func(), error) {
		open[dev] = true
		return func() { delete(open, dev) }, nil
	})
	x.binder.index = func(string) int { return 1 }
	x.binder.want = nil
	during := func(from, to svcVRFs, want ...string) {
		t.Helper()
		x.moveSockets(from, to, func() {
			for _, d := range want {
				if !open[d] {
					t.Errorf("%v to %v: the socket of %q is closed too early", from, to, d)
				}
			}
		})
	}
	during(nil, svcVRFs{"RED"}, "RED")
	during(svcVRFs{"RED"}, svcVRFs{"BLUE"}, "RED", "BLUE")
	if open["RED"] || !open["BLUE"] || len(open) != 1 {
		t.Errorf("open at the end: %v", open)
	}
}
