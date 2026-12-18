package main

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func asPath(a *pathAttrs) []uint32 {
	var out []uint32
	for _, s := range a.ASPath {
		out = append(out, s.ASNs...)
	}
	return out
}

func npaths(b *BGP, n nlri) int {
	if d := b.dests[n]; d != nil {
		return len(d.paths)
	}
	return 0
}

func ebgpAttrs(path ...uint32) *pathAttrs {
	return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, path}}}
}

func TestBGPAllowASIn(t *testing.T) {
	n := prefixNLRI(pfx("198.51.100.0/24"))
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.addPath(se, n, ebgpAttrs(65002, 65000, 64999), nil)
	if npaths(b, n) != 0 {
		t.Fatal("own AS in the path must be rejected by default")
	}
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{AllowASIn: 1})
	b.addPath(se, n, ebgpAttrs(65002, 65000, 64999), nil)
	if npaths(b, n) != 1 {
		t.Fatal("allowas-in 1 must accept one occurrence")
	}
	b.addPath(se, n, ebgpAttrs(65002, 65000, 65000), nil)
	if npaths(b, n) != 0 {
		t.Fatal("two occurrences exceed allowas-in 1")
	}
}

func TestBGPMaxPrefix(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{MaxPrefix: 2, MaxPrefixWarnOnly: true})
	for i, p := range []string{"10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"} {
		b.addPath(se, prefixNLRI(pfx(p)), ebgpAttrs(65002), nil)
		if want := i + 1; se.nrecv != want {
			t.Fatalf("nrecv = %d, want %d", se.nrecv, want)
		}
	}
	if !se.maxHit {
		t.Error("limit exceeded but not flagged")
	}
	if len(b.dests) != 3 {
		t.Error("warning-only must keep accepting routes")
	}
	b.withdrawPath(se, prefixNLRI(pfx("10.3.0.0/24")))
	if se.nrecv != 2 {
		t.Errorf("withdraw must decrement the count, got %d", se.nrecv)
	}
	// restart: the peer is held off
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{MaxPrefix: 1, MaxPrefixRestart: 5})
	se.peer.bgp = b
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/24")), ebgpAttrs(65002), nil)
	b.addPath(se, prefixNLRI(pfx("10.2.0.0/24")), ebgpAttrs(65002), nil)
	if !se.peer.quiet() {
		t.Error("maximum-prefix restart must hold the neighbor off")
	}
}

func TestBGPShutdownQuiet(t *testing.T) {
	p := &Peer{cfg: NeighborConfig{Shutdown: true}}
	if !p.quiet() {
		t.Error("shutdown neighbor must be quiet")
	}
	p = &Peer{bgp: &BGP{cfg: &BGPConfig{HoldTime: 90}}, cfg: NeighborConfig{HoldTime: 30}}
	if p.quiet() || p.holdTime() != 30 {
		t.Errorf("hold time override: %d", p.holdTime())
	}
	p.cfg.HoldTime = 0
	if p.holdTime() != 90 {
		t.Error("default hold time")
	}
}

func TestBGPExportASRewrites(t *testing.T) {
	n := prefixNLRI(pfx("198.51.100.0/24"))
	// as-override: the peer's own AS is replaced by ours
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{ASOverride: true})
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), ASPath: []asSegment{{asSequence, []uint32{65100, 65002, 65200}}}, HasLocalPref: true, LocalPref: 100}, nil)
	out := b.exportAttrs(se, b.dests[n].best)
	if out == nil || !slices.Equal(asPath(out), []uint32{65000, 65100, 65000, 65200}) {
		t.Errorf("as-override: %v", out)
	}
	// without it the route is suppressed (the peer would see a loop)
	b, se, si = policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}, HasLocalPref: true, LocalPref: 100}, nil)
	if b.exportAttrs(se, b.dests[n].best) != nil {
		t.Error("route containing the peer's AS must not be sent")
	}
	// remove-private-as all / replace
	for mode, want := range map[string][]uint32{"all": {65000, 100, 200}, "replace": {65000, 100, 65000, 200}} {
		b, se, si = policyBGP(t, &PolicyConfig{}, NeighborConfig{RemovePrivateAS: mode})
		b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), ASPath: []asSegment{{asSequence, []uint32{100, 64600, 200}}}, HasLocalPref: true, LocalPref: 100}, nil)
		out = b.exportAttrs(se, b.dests[n].best)
		if out == nil || !slices.Equal(asPath(out), want) {
			t.Errorf("remove-private-as %s: %v, want %v", mode, asPath(out), want)
		}
	}
}

func TestBGPLocalAS(t *testing.T) {
	n := prefixNLRI(pfx("198.51.100.0/24"))
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{LocalAS: 64512})
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
	out := b.exportAttrs(se, b.dests[n].best)
	if !slices.Equal(asPath(out), []uint32{64512, 65000}) {
		t.Errorf("local-as export: %v", asPath(out))
	}
	b, se, si = policyBGP(t, &PolicyConfig{}, NeighborConfig{LocalAS: 64512, LocalASReplace: true, LocalASNoPrepend: true})
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
	if out = b.exportAttrs(se, b.dests[n].best); !slices.Equal(asPath(out), []uint32{64512}) {
		t.Errorf("local-as replace-as export: %v", asPath(out))
	}
	// import: local-as is prepended unless no-prepend
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{LocalAS: 64512})
	b.addPath(se, n, ebgpAttrs(65002), nil)
	if got := asPath(b.dests[n].best.Attrs); !slices.Equal(got, []uint32{64512, 65002}) {
		t.Errorf("local-as import: %v", got)
	}
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{LocalAS: 64512, LocalASNoPrepend: true})
	b.addPath(se, n, ebgpAttrs(65002), nil)
	if got := asPath(b.dests[n].best.Attrs); !slices.Equal(got, []uint32{65002}) {
		t.Errorf("local-as no-prepend import: %v", got)
	}
}

func TestBGPNextHopUnchanged(t *testing.T) {
	n := prefixNLRI(pfx("198.51.100.0/24"))
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{NextHopUnchanged: true})
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("192.0.2.99"), HasLocalPref: true, LocalPref: 100}, nil)
	if out := b.exportAttrs(se, b.dests[n].best); out == nil || out.NextHop != netip.MustParseAddr("192.0.2.99") {
		t.Errorf("next-hop-unchanged: %v", out)
	}
	b, se, si = policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("192.0.2.99"), HasLocalPref: true, LocalPref: 100}, nil)
	if out := b.exportAttrs(se, b.dests[n].best); out == nil || out.NextHop != ip("10.0.0.1") {
		t.Errorf("default eBGP next hop: %v", out)
	}
}

func TestBGPPeerGroupInheritance(t *testing.T) {
	bg := &BGPConfig{ASN: 65000, PeerGroups: map[string]NeighborConfig{
		"CLIENTS": {RemoteAS: 65000, RRClient: true, HoldTime: 30, RouteMapIn: "IN"},
	}}
	n := bg.effective(NeighborConfig{Address: "10.0.0.2", PeerGroup: "CLIENTS", HoldTime: 60})
	if n.RemoteAS != 65000 || !n.RRClient || n.RouteMapIn != "IN" || n.Address != "10.0.0.2" {
		t.Errorf("inherited: %+v", n)
	}
	if n.HoldTime != 60 {
		t.Error("an explicit neighbor setting must win over the group")
	}
	if got := bg.effective(NeighborConfig{Address: "1.1.1.1"}); got.RRClient {
		t.Error("no group, no inheritance")
	}
}

func TestBGPConfigValidation(t *testing.T) {
	base := func(mod func(*BGPConfig)) error {
		c := &Config{BGP: &BGPConfig{ASN: 65000, PeerGroups: map[string]NeighborConfig{"G": {RemoteAS: 65001}}}}
		mod(c.BGP)
		return c.validateBGP()
	}
	cases := map[string]func(*BGPConfig){
		"unknown group": func(b *BGPConfig) { b.Neighbors = []NeighborConfig{{Address: "10.0.0.2", PeerGroup: "X"}} },
		"no remote-as":  func(b *BGPConfig) { b.Neighbors = []NeighborConfig{{Address: "10.0.0.2"}} },
		"rr on ebgp": func(b *BGPConfig) {
			b.Neighbors = []NeighborConfig{{Address: "10.0.0.2", RemoteAS: 65001, RRClient: true}}
		},
		"bad range":      func(b *BGPConfig) { b.ListenRanges = []ListenRange{{Prefix: "nope", PeerGroup: "G"}} },
		"range no group": func(b *BGPConfig) { b.ListenRanges = []ListenRange{{Prefix: "10.0.0.0/8", PeerGroup: "Z"}} },
		"bad private-as": func(b *BGPConfig) {
			b.Neighbors = []NeighborConfig{{Address: "10.0.0.2", RemoteAS: 1, RemovePrivateAS: "x"}}
		},
		"multihop + gtsm": func(b *BGPConfig) {
			b.Neighbors = []NeighborConfig{{Address: "10.0.0.2", RemoteAS: 1, EBGPMultihop: 2, TTLSecurity: 1}}
		},
		"keepalive>hold": func(b *BGPConfig) {
			b.Neighbors = []NeighborConfig{{Address: "10.0.0.2", RemoteAS: 1, HoldTime: 9, Keepalive: 10}}
		},
		"bad cluster-id": func(b *BGPConfig) { b.ClusterID = "abc" },
		"bad aggregate":  func(b *BGPConfig) { b.Aggregates = []AggregateConfig{{Prefix: "x"}} },
		"local-as opts": func(b *BGPConfig) {
			b.Neighbors = []NeighborConfig{{Address: "10.0.0.2", RemoteAS: 1, LocalASNoPrepend: true}}
		},
	}
	for name, mod := range cases {
		if err := base(mod); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if err := base(func(b *BGPConfig) {
		b.Neighbors = []NeighborConfig{{Address: "10.0.0.2", PeerGroup: "G"}}
		b.ListenRanges = []ListenRange{{Prefix: "10.9.0.0/16", PeerGroup: "G", Limit: 2}}
	}); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
}

func TestBGPDynamicNeighbor(t *testing.T) {
	bg := &BGPConfig{ASN: 65000, PeerGroups: map[string]NeighborConfig{"DYN": {RemoteAS: 65001, HoldTime: 30}},
		ListenRanges: []ListenRange{{Prefix: "192.168.7.0/24", PeerGroup: "DYN", Limit: 1}}}
	n, ok := bg.dynamicNeighbor(ip("192.168.7.9"), func(ListenRange) int { return 0 })
	if !ok || n.RemoteAS != 65001 || n.HoldTime != 30 || !n.Passive || n.Address != "192.168.7.9" {
		t.Errorf("dynamic neighbor: %+v ok=%v", n, ok)
	}
	if _, ok := bg.dynamicNeighbor(ip("192.168.8.9"), func(ListenRange) int { return 0 }); ok {
		t.Error("address outside the range accepted")
	}
	if _, ok := bg.dynamicNeighbor(ip("192.168.7.10"), func(ListenRange) int { return 1 }); ok {
		t.Error("limit not enforced")
	}
}

func TestBGPPeerGroupIOSRoundTrip(t *testing.T) {
	txt := `router-id 1.1.1.1
router bgp 65000
 bgp listen limit 10
 bgp listen range 192.168.7.0/24 peer-group DYN
 neighbor CLIENTS peer-group
 neighbor CLIENTS remote-as 65000
 neighbor CLIENTS route-reflector-client
 neighbor CLIENTS timers 10 30
 neighbor DYN peer-group
 neighbor DYN remote-as 65001
 neighbor DYN maximum-prefix 500 warning-only
 neighbor 10.0.0.2 peer-group CLIENTS
 neighbor 10.0.0.3 remote-as 65002
 neighbor 10.0.0.3 allowas-in 2
 neighbor 10.0.0.3 as-override
 neighbor 10.0.0.3 remove-private-as all replace-as
 neighbor 10.0.0.3 local-as 64512 no-prepend replace-as
 neighbor 10.0.0.3 ebgp-multihop 5
 neighbor 10.0.0.3 password s3cret
 neighbor 10.0.0.3 next-hop-unchanged
 neighbor 10.0.0.3 default-originate route-map DEF
 neighbor 10.0.0.3 shutdown
 neighbor 10.0.0.3 maximum-prefix 100 restart 5
!
route-map DEF permit 10
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	g := c.BGP.PeerGroups["CLIENTS"]
	if !g.RRClient || g.Keepalive != 10 || g.HoldTime != 30 || c.BGP.PeerGroups["DYN"].MaxPrefix != 500 {
		t.Fatalf("groups: %+v", c.BGP.PeerGroups)
	}
	if len(c.BGP.ListenRanges) != 1 || c.BGP.ListenRanges[0].Limit != 10 {
		t.Fatalf("ranges: %+v", c.BGP.ListenRanges)
	}
	var n NeighborConfig
	for _, x := range c.BGP.Neighbors {
		if x.Address == "10.0.0.3" {
			n = x
		}
	}
	if n.AllowASIn != 2 || !n.ASOverride || n.RemovePrivateAS != "replace" || n.LocalAS != 64512 || !n.LocalASNoPrepend || !n.LocalASReplace ||
		n.EBGPMultihop != 5 || n.Password != "s3cret" || !n.NextHopUnchanged || n.DefaultOriginateMap != "DEF" || !n.Shutdown ||
		n.MaxPrefix != 100 || n.MaxPrefixRestart != 5 {
		t.Fatalf("neighbor: %+v", n)
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatalf("re-parse: %v\n%s", err, out)
	}
	if renderIOS(c2) != out {
		t.Errorf("render is not stable:\n%s\n---\n%s", out, renderIOS(c2))
	}
}

func TestBGPAggregate(t *testing.T) {
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.Aggregates = []AggregateConfig{{Prefix: "10.0.0.0/8", SummaryOnly: true, ASSet: true}}
	b.initAggregates()
	b.sessions[se] = struct{}{}
	agg := prefixNLRI(pfx("10.0.0.0/8"))
	a := func(path ...uint32) *pathAttrs {
		return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), ASPath: []asSegment{{asSequence, path}}, HasLocalPref: true, LocalPref: 100}
	}
	if b.dests[agg] != nil {
		t.Fatal("aggregate must not exist without contributors")
	}
	b.addPath(si, prefixNLRI(pfx("10.1.0.0/16")), a(65100, 65101), nil)
	b.addPath(si, prefixNLRI(pfx("10.2.0.0/16")), a(65200), nil)
	d := b.dests[agg]
	if d == nil || d.best == nil {
		t.Fatal("aggregate not originated")
	}
	if got := d.best.Attrs.ASPath; len(got) != 1 || got[0].Type != asSet || !slices.Equal(got[0].ASNs, []uint32{65100, 65101, 65200}) {
		t.Errorf("as-set: %+v", got)
	}
	if _, ok := se.adjOut[agg]; !ok {
		t.Error("aggregate not advertised")
	}
	for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16"} {
		if _, ok := se.adjOut[prefixNLRI(pfx(p))]; ok {
			t.Errorf("summary-only: %s must be suppressed", p)
		}
	}
	// the last contributor goes: the aggregate is withdrawn
	b.withdrawPath(si, prefixNLRI(pfx("10.1.0.0/16")))
	if b.dests[agg] == nil {
		t.Fatal("aggregate must survive while a contributor remains")
	}
	b.withdrawPath(si, prefixNLRI(pfx("10.2.0.0/16")))
	if b.dests[agg] != nil {
		t.Error("aggregate must be withdrawn without contributors")
	}
	if _, ok := se.adjOut[agg]; ok {
		t.Error("aggregate still advertised")
	}
}

func TestBGPAggregateNoSummaryOnly(t *testing.T) {
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.Aggregates = []AggregateConfig{{Prefix: "10.0.0.0/8"}}
	b.initAggregates()
	b.sessions[se] = struct{}{}
	b.addPath(si, prefixNLRI(pfx("10.1.0.0/16")), &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
	for _, p := range []string{"10.0.0.0/8", "10.1.0.0/16"} {
		if _, ok := se.adjOut[prefixNLRI(pfx(p))]; !ok {
			t.Errorf("%s must be advertised without summary-only", p)
		}
	}
	if d := b.dests[prefixNLRI(pfx("10.0.0.0/8"))]; d == nil || !d.best.Attrs.AtomicAggregate {
		t.Error("aggregate without as-set carries ATOMIC_AGGREGATE")
	}
}

func TestBGPBestpathIOSRoundTrip(t *testing.T) {
	txt := `router-id 1.1.1.1
router bgp 65000
 bgp always-compare-med
 bgp deterministic-med
 bgp bestpath as-path ignore
 bgp bestpath as-path multipath-relax
 bgp bestpath compare-routerid
 bgp bestpath med missing-as-worst
 bgp default local-preference 150
 maximum-paths 4
 maximum-paths ibgp 8
 aggregate-address 10.0.0.0/8 as-set summary-only
 aggregate-address 2001:db8::/32
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	bg := c.BGP
	if !bg.AlwaysCompareMED || !bg.DeterministicMED || !bg.ASPathIgnore || !bg.ASPathMultipathRelax || !bg.CompareRouterID ||
		!bg.MEDMissingAsWorst || bg.DefaultLocalPref != 150 || bg.MaximumPathsEBGP != 4 || bg.MaximumPathsIBGP != 8 {
		t.Fatalf("options: %+v", bg)
	}
	if len(bg.Aggregates) != 2 || !bg.Aggregates[0].ASSet || !bg.Aggregates[0].SummaryOnly || bg.Aggregates[1].SummaryOnly {
		t.Fatalf("aggregates: %+v", bg.Aggregates)
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
}

func TestBGPDefaultOriginate(t *testing.T) {
	pc := &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"DEF": {{Seq: 10, Action: "permit", Set: RouteMapSet{Community: []string{"65000:7"}}}}, "NONE": {{Seq: 10, Action: "deny"}}}}
	for _, tc := range []struct {
		name string
		cfg  NeighborConfig
		want bool
	}{
		{"off", NeighborConfig{}, false},
		{"on", NeighborConfig{DefaultOriginate: true}, true},
		{"map permit", NeighborConfig{DefaultOriginate: true, DefaultOriginateMap: "DEF"}, true},
		{"map deny", NeighborConfig{DefaultOriginate: true, DefaultOriginateMap: "NONE"}, false},
		{"outbound prefix-list does not block it", NeighborConfig{DefaultOriginate: true, PrefixListOut: "X"}, true},
	} {
		pc.PrefixLists = map[string][]PrefixListEntry{"X": {{Seq: 5, Action: "deny", Prefix: "0.0.0.0/0"}}}
		b, se, _ := policyBGP(t, pc, tc.cfg)
		se.families = map[afiSafi]bool{famIPv4: true}
		b.defaultOriginate(se)
		_, got := se.adjOut[prefixNLRI(pfx("0.0.0.0/0"))]
		if got != tc.want {
			t.Errorf("%s: advertised=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// A session that ends in an error soon after it came up is a flap: the peer is
// held idle, longer at each flap; a Cease or a session that stayed up resets it.
func TestBGPPeerOscillationDamping(t *testing.T) {
	p := &Peer{}
	p.upSince = time.Now()
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		if d := p.dampOscillation(notif(3, 9)); d != want {
			t.Fatalf("flap %d: hold %v, want %v", i+1, d, want)
		}
		if !p.quiet() {
			t.Fatalf("flap %d: not quiet", i+1)
		}
	}
	for i := 0; i < 20; i++ {
		p.dampOscillation(&receivedNotification{n: notif(3, 1)})
	}
	if d := p.dampOscillation(notif(4, 0)); d != flapIdleMax {
		t.Errorf("capped hold %v", d)
	}
	if d := p.dampOscillation(notif(6, 4)); d != 0 || p.flaps != 0 {
		t.Errorf("cease: hold %v flaps %d", d, p.flaps)
	}
	p.dampOscillation(notif(3, 9))
	p.upSince = time.Now().Add(-2 * flapStable)
	if d := p.dampOscillation(notif(3, 9)); d != 0 || p.flaps != 0 {
		t.Errorf("after a stable session: hold %v flaps %d", d, p.flaps)
	}
}
