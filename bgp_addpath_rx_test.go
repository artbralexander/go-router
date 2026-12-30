package main

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

// A neighbor with addpath-tx-all-paths re-sends every path of a prefix when any
// of them changes. These tests cover what that does on the receiving side.

// A path sent again unchanged must not restart its age: between two eBGP paths
// the older wins, so a restarted age flips the best path and rewrites the FIB.
func TestAddPathRXDuplicateKeepsBest(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "rx"})
	se.addRX = map[afiSafi]bool{famIPv4: true}
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPathID(se, n, 1, apAttrs("10.0.0.2", 65002, 65010), nil)
	time.Sleep(2 * time.Millisecond)
	b.addPathID(se, n, 2, apAttrs("10.0.0.3", 65002, 65020), nil)
	d := b.dests[n]
	if d.best.rid != 1 {
		t.Fatalf("the older eBGP path wins: id %d", d.best.rid)
	}
	best, learned := d.best, d.best.learned
	for i := 0; i < 3; i++ {
		time.Sleep(2 * time.Millisecond)
		b.addPathID(se, n, 1, apAttrs("10.0.0.2", 65002, 65010), nil) // unchanged
		b.addPathID(se, n, 2, apAttrs("10.0.0.3", 65002, 65020), nil)
		if d.best != best || !d.best.learned.Equal(learned) {
			t.Fatalf("round %d: a duplicate changed the best path: id %d", i, d.best.rid)
		}
	}
	// a real change still replaces the path and restarts its age
	b.addPathID(se, n, 1, apAttrs("10.0.0.2", 65002, 65011), nil)
	if d.best.rid != 2 {
		t.Errorf("the changed path is now the younger one: best id %d", d.best.rid)
	}
}

// The same holds without ADD-PATH, for two eBGP neighbors.
func TestBGPDuplicateUpdateKeepsOlderPath(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	se2 := &session{peer: &Peer{addr: ip("10.0.0.9"), cfg: se.peer.cfg}, local4: ip("10.0.0.1"), families: se.families, adjOut: map[nlri]struct{}{}}
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPath(se2, n, apAttrs("10.0.0.9", 65002, 65010), nil)
	time.Sleep(2 * time.Millisecond)
	b.addPath(se, n, apAttrs("10.0.0.2", 65002, 65020), nil)
	if b.dests[n].best.src != se2 {
		t.Fatal("the older path wins")
	}
	time.Sleep(2 * time.Millisecond)
	b.addPath(se2, n, apAttrs("10.0.0.9", 65002, 65010), nil)
	if b.dests[n].best.src != se2 {
		t.Error("an unchanged re-advertisement made the path younger")
	}
}

// Equal paths from one neighbor are decided by the lower path ID, whatever the
// order they arrived in; the ECMP set is in a fixed order.
func TestAddPathRXPathIDTieBreak(t *testing.T) {
	for _, order := range [][]uint32{{5, 3, 9}, {9, 5, 3}, {3, 9, 5}} {
		b, _, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
		b.cfg.MaximumPathsIBGP = 4
		si.addRX = map[afiSafi]bool{famIPv4: true}
		n := prefixNLRI(pfx("10.1.0.0/16"))
		for _, id := range order {
			b.addPathID(si, n, id, &pathAttrs{NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
		}
		d := b.dests[n]
		if d.best.rid != 3 {
			t.Errorf("order %v: best id %d, want 3", order, d.best.rid)
		}
		if _, why := b.betterWhy(d.paths[0], d.paths[1]); why != "Path ID" {
			t.Errorf("order %v: decided by %q", order, why)
		}
		if len(d.multi) != 2 || d.multi[0].rid != 5 || d.multi[1].rid != 9 {
			t.Errorf("order %v: multipath %v", order, ridsOf(d.multi))
		}
	}
}

func ridsOf(ps []*bgpPath) []uint32 {
	var out []uint32
	for _, p := range ps {
		out = append(out, p.rid)
	}
	return out
}

// soft-reconfiguration inbound stores every path, and a withdrawal removes only
// the one it names: a policy change replays all of them.
func TestAddPathRXSoftReconfigKeepsEveryPath(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "rx", SoftReconfigIn: true})
	se.addRX = map[afiSafi]bool{famIPv4: true}
	n := prefixNLRI(pfx("10.1.0.0/16"))
	for id := uint32(1); id <= 3; id++ {
		b.addPathID(se, n, id, apAttrs("10.0.0.2", 65002, 65000+id), nil)
	}
	if len(se.adjIn) != 3 {
		t.Fatalf("Adj-RIB-In must hold all three paths: %d", len(se.adjIn))
	}
	b.withdrawPathID(se, n, 2)
	if len(se.adjIn) != 2 {
		t.Fatalf("withdrawing id 2 must leave the other two: %d", len(se.adjIn))
	}
	// drop the RIB copy and rebuild it from the stored routes
	delete(b.dests, n)
	if err := b.softIn(se); err != nil {
		t.Fatal(err)
	}
	d := b.dests[n]
	if d == nil || len(d.paths) != 2 {
		t.Fatalf("soft reconfiguration must restore both paths: %+v", d)
	}
	got := map[uint32]bool{}
	for _, x := range d.paths {
		got[x.rid] = true
	}
	if !got[1] || !got[3] {
		t.Errorf("restored ids %v, want 1 and 3", got)
	}
	rs, err := b.AdjRIBIn("10.0.0.2")
	if err != nil || len(rs) != 2 {
		t.Fatalf("received-routes lists each path: %v %v", rs, err)
	}
}

// Dampening counts each path's flaps on its own: one path flapping must not
// suppress the neighbor's other paths to the prefix.
func TestAddPathRXDampingPerPath(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "rx"})
	b.damp = newDamp(&DampeningConfig{})
	se.addRX = map[afiSafi]bool{famIPv4: true}
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPathID(se, n, 1, apAttrs("10.0.0.2", 65002), nil)
	for i := 0; i < 3; i++ {
		b.addPathID(se, n, 2, apAttrs("10.0.0.3", 65002, 65020), nil)
		b.withdrawPathID(se, n, 2)
	}
	b.addPathID(se, n, 2, apAttrs("10.0.0.3", 65002, 65020), nil)
	d := b.dests[n]
	for _, x := range d.paths {
		if x.rid == 1 && x.damped {
			t.Error("the stable path was suppressed by the other path's flaps")
		}
		if x.rid == 2 && !x.damped {
			t.Error("the flapping path must be suppressed")
		}
	}
	if d.best == nil || d.best.rid != 1 {
		t.Errorf("the stable path stays best: %+v", d.best)
	}
	// a re-sent stable path is not a flap either
	b.addPathID(se, n, 1, apAttrs("10.0.0.2", 65002), nil)
	if st := b.damp.state[dampKey{se.peer.addr, n, 1}]; st != nil {
		t.Errorf("a duplicate counted as a flap: %+v", st)
	}
}

// IPv6 paths (MP_REACH next hop) are compared too: encoding them as IPv4
// attributes panicked during a soft reset in the lab.
func TestAddPathRXDuplicateIPv6(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "rx"})
	se.addRX = map[afiSafi]bool{famIPv6: true}
	n := prefixNLRI(pfx("2001:db8:1::/48"))
	a := func(ll string) *pathAttrs {
		return &pathAttrs{NextHop: ip("2001:db8::2"), LinkLocal: netip.MustParseAddr(ll), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
	}
	b.addPathID(se, n, 1, a("fe80::1"), nil)
	first := b.dests[n].best
	b.addPathID(se, n, 1, a("fe80::1"), nil)
	if b.dests[n].best != first {
		t.Error("an unchanged IPv6 path was replaced")
	}
	b.addPathID(se, n, 1, a("fe80::2"), nil)
	if b.dests[n].best == first {
		t.Error("a new link-local next hop is a change")
	}
}

// attrsSame compares field by field: a new pathAttrs field must be added there.
func TestAttrsSameCoversEveryField(t *testing.T) {
	if n := reflect.TypeOf(pathAttrs{}).NumField(); n != 35 {
		t.Fatalf("pathAttrs has %d fields: compare the new one in attrsSame (bgp_damp.go), then update this count", n)
	}
	base := func() *pathAttrs {
		return &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}, Communities: []uint32{1}}
	}
	for name, mod := range map[string]func(*pathAttrs){
		"as path":     func(a *pathAttrs) { a.ASPath[0].ASNs = []uint32{65003} },
		"next hop":    func(a *pathAttrs) { a.NextHop = ip("10.0.0.3") },
		"med":         func(a *pathAttrs) { a.HasMED = true },
		"aigp":        func(a *pathAttrs) { a.HasAIGP = true },
		"d-path":      func(a *pathAttrs) { a.DPath = []byte{1, 0, 0, 0, 1, 0, 1, 70} },
		"d-path flag": func(a *pathAttrs) { a.DPathPartial = true },
		"fabric":      func(a *pathAttrs) { a.fabric = 1 },
		"site":        func(a *pathAttrs) { a.site = siteFar },
		"aigp metric": func(a *pathAttrs) { a.AIGP = 1 },
		"community":   func(a *pathAttrs) { a.Communities = []uint32{2} },
		"unknown":     func(a *pathAttrs) { a.Unknown = []rawAttr{{Flags: 0xc0, Type: 99}} },
		"label":       func(a *pathAttrs) { a.mplsLabel = true },
		"ospf":        func(a *pathAttrs) { a.ospf = &ospfRouteInfo{Type: 1} },
		"cluster":     func(a *pathAttrs) { a.ClusterList = []netip.Addr{ip("1.1.1.1")} },
		"originator":  func(a *pathAttrs) { a.OriginatorID = ip("1.1.1.1") },
		"tunnel":      func(a *pathAttrs) { a.TunnelEncap = []byte{1} },
		"prefix sid":  func(a *pathAttrs) { a.PrefixSID = []byte{1} },
		"sid partial": func(a *pathAttrs) { a.PrefixSIDPartial = true },
		"local pref":  func(a *pathAttrs) { a.LocalPref = 5 },
		"aggregator":  func(a *pathAttrs) { a.AggregatorAS = 5 },
		"otc":         func(a *pathAttrs) { a.OTC = 65001 },
		"otc present": func(a *pathAttrs) { a.HasOTC = true },
		"otc partial": func(a *pathAttrs) { a.OTCPartial = true },
		"link state":  func(a *pathAttrs) { a.LinkState = []byte{1} },
		"large comms": func(a *pathAttrs) { a.LargeCommunities = make([]largeComm, 1) },
	} {
		x, y := base(), base()
		if !attrsSame(x, y) {
			t.Fatal("equal attributes differ")
		}
		mod(y)
		if attrsSame(x, y) {
			t.Errorf("%s: change not seen", name)
		}
	}
}
