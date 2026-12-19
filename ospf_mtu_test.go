package main

import (
	"testing"
	"time"
)

// The interface MTU changes after OSPF started on it ("mtu 9000" applied later): the
// router must take the new MTU, or it keeps rejecting the neighbor's database
// description packets ("dbd mtu mismatch") and the adjacency never leaves ExStart.
func TestOSPFFollowsInterfaceMTU(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10})
	eventually(t, 5*time.Second, "r1 up", func() bool { return len(r1.Status().Interfaces) == 1 })
	l.setMTU("r1-a", 9000) // r1 started with 1500
	l.setMTU("r2-a", 9000) // r2 starts with 9000
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10},
		labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
}

// The same for OSPFv3.
func TestOSPF6FollowsInterfaceMTU(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{},
		labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10})
	eventually(t, 5*time.Second, "r1 up", func() bool { return len(r1.Status().Interfaces) == 1 })
	l.setMTU("r1-a", 9000)
	l.setMTU("r2-a", 9000)
	l.router("r2", "2.2.2.2", OSPF6Config{},
		labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10},
		labIf6{addr: "2001:db8:2::2/128", loop: true})
	ospf6WantRoute(t, r1, "2001:db8:2::2/128", 10)
}
