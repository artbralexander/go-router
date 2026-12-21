package main

import (
	"slices"
	"strings"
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

// Neighbors whose MTUs differ (9000 against 1500): the side with the smaller MTU
// rejects the other's database description packets and the adjacency never forms.
// "ip ospf mtu-ignore" set in place on that side lets it form, without a reset.
func TestOSPFMTUIgnoreInPlace(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.setMTU("r1-a", 9000)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10},
		labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10},
		labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantNoRoute(t, r2, "10.1.1.1/32")

	cfg := *r2.cfg
	cfg.Interfaces = slices.Clone(cfg.Interfaces)
	for i := range cfg.Interfaces {
		cfg.Interfaces[i].MTUIgnore = true
	}
	r2.reconfigure(&cfg)
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
}

// With mtu-ignore on the side with the larger MTU, it advertises MTU 0, which a
// neighbor without mtu-ignore accepts.
func TestOSPFMTUIgnoreAdvertisesZero(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.setMTU("r1-a", 9000)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10, mtuIgnore: true},
		labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10},
		labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
}

// The same for OSPFv3: without mtu-ignore no adjacency, with it on the larger side one.
func TestOSPF6MTUIgnore(t *testing.T) {
	t.Parallel()
	for _, ignore := range []bool{false, true} {
		l := newOSPF6Lab(t)
		l.setMTU("r1-a", 9000)
		l.router("r1", "1.1.1.1", OSPF6Config{},
			labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10, mtuIgnore: ignore},
			labIf6{addr: "2001:db8:1::1/128", loop: true})
		r2 := l.router("r2", "2.2.2.2", OSPF6Config{},
			labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10})
		if ignore {
			ospf6WantRoute(t, r2, "2001:db8:1::1/128", 10)
			continue
		}
		time.Sleep(2 * time.Second)
		if r, ok := r2.route("2001:db8:1::1/128"); ok {
			t.Fatalf("adjacency formed despite the MTU mismatch: %+v", r)
		}
	}
}

func TestOSPFMTUIgnoreRules(t *testing.T) {
	for _, c := range []struct {
		theirs, ours int
		ignore, bad  bool
	}{
		{9000, 1500, false, true},
		{9000, 1500, true, false},
		{1500, 9000, false, false},
		{1500, 1500, false, false},
		{0, 1500, false, false}, // a neighbor with mtu-ignore
		{9000, 0, false, false}, // our MTU unknown
	} {
		if got := ospfMTUMismatch(c.theirs, c.ours, c.ignore); got != c.bad {
			t.Errorf("ospfMTUMismatch(%d, %d, %v) = %v", c.theirs, c.ours, c.ignore, got)
		}
	}
	if ospfDBDMTU(9000, true) != 0 || ospfDBDMTU(9000, false) != 9000 || ospfDBDMTU(70000, false) != 0 {
		t.Error("ospfDBDMTU")
	}
}

func TestOSPFMTUIgnoreIOS(t *testing.T) {
	txt := `router-id 1.1.1.1
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip ospf 1 area 0.0.0.0
 ip ospf mtu-ignore
 ipv6 address 2001:db8::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf mtu-ignore
router ospf 1
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	if !c.OSPF.Interfaces[0].MTUIgnore || !c.OSPF6.Interfaces[0].MTUIgnore {
		t.Fatalf("mtu-ignore not parsed: %+v %+v", c.OSPF.Interfaces[0], c.OSPF6.Interfaces[0])
	}
	out := renderIOS(c)
	for _, want := range []string{" ip ospf mtu-ignore\n", " ipv6 ospf mtu-ignore\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("render lacks %q:\n%s", want, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	// changeable in place: not part of the circuit
	a := c.OSPF.Interfaces[0]
	b := a
	b.MTUIgnore = false
	if ospfCircuit(a) != ospfCircuit(b) || ospf6Circuit(c.OSPF6.Interfaces[0]) != ospf6Circuit(OSPF6IfaceConf{Name: "eth0", Area: c.OSPF6.Interfaces[0].Area}) {
		t.Error("mtu-ignore change would reset the adjacency")
	}
}
