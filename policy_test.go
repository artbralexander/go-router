package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestCommunityParsing(t *testing.T) {
	for in, want := range map[string]uint32{
		"65000:100": 65000<<16 | 100, "no-export": 0xFFFFFF01, "no-advertise": 0xFFFFFF02, "local-AS": 0xFFFFFF03,
		"no-export-subconfed": 0xFFFFFF03, "no-peer": 0xFFFFFF04, "graceful-shutdown": 0xFFFF0000, "blackhole": 0xFFFF029A,
		"accept-own": 0xFFFF0001, "llgr-stale": 0xFFFF0006, "no-llgr": 0xFFFF0007, "internet": 0, "4294967295": 0xFFFFFFFF,
	} {
		got, err := parseCommunity(in)
		if err != nil || got != want {
			t.Errorf("parseCommunity(%q) = %#x, %v; want %#x", in, got, err, want)
		}
	}
	for _, bad := range []string{"65536:1", "1:65536", "x", "1:2:3", ""} {
		if _, err := parseCommunity(bad); err == nil {
			t.Errorf("parseCommunity(%q) should fail", bad)
		}
	}
	if s := communitiesString([]uint32{65000<<16 | 1, commNoExport, commGracefulShutdown, 0}); s != "65000:1 no-export graceful-shutdown 0:0" {
		t.Errorf("communitiesString = %q", s)
	}
	lc, err := parseLargeCommunity("4200000000:1:2")
	if err != nil || lc != (largeComm{4200000000, 1, 2}) || lc.String() != "4200000000:1:2" {
		t.Errorf("large %v %v", lc, err)
	}
	if _, err := parseLargeCommunity("1:2"); err == nil {
		t.Error("two-part large community must fail")
	}
	// extended: 2-octet AS, 4-octet AS and IPv4 forms; route target and site of origin
	for _, c := range []struct{ kind, v, text string }{
		{"rt", "65000:100", "RT:65000:100"},
		{"soo", "65000:7", "SoO:65000:7"},
		{"soo", "10.0.0.1:7", "SoO:10.0.0.1:7"},
		{"soo", "4200000000:7", "SoO:4200000000:7"},
	} {
		x, err := parseExtCommunity(c.kind, c.v)
		if err != nil {
			t.Fatalf("%s %s: %v", c.kind, c.v, err)
		}
		if got := extCommText(x); got != c.text {
			t.Errorf("extCommText(%s %s) = %q, want %q", c.kind, c.v, got, c.text)
		}
	}
	if s := extCommText(linkBandwidth(65000, 1000)); s != "LB:65000:1056964608 (1000.000 Mbps)" && !strings.Contains(s, "(1000.000 Mbps)") {
		t.Errorf("bandwidth text %q", s)
	}
}

func TestLargeCommunityCodec(t *testing.T) {
	a := &pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}}, NextHop: ip("10.0.0.2"),
		Communities: []uint32{65002<<16 | 1, commNoExport}, LargeCommunities: []largeComm{{65002, 1, 2}, {4200000000, 3, 4}},
		ExtCommunities: []uint64{mustExt(t, "soo", "65002:9")}}
	raw := encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{pfx("10.1.0.0/16")}}, true)
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(u.Attrs.LargeCommunities, a.LargeCommunities) || !reflect.DeepEqual(u.Attrs.Communities, a.Communities) ||
		!reflect.DeepEqual(u.Attrs.ExtCommunities, a.ExtCommunities) {
		t.Fatalf("round trip: %+v", u.Attrs)
	}
	if len(u.Attrs.Unknown) != 0 {
		t.Fatal("large communities must be decoded, not passed through as unknown")
	}
	c := a.clone()
	c.LargeCommunities[0][0] = 1
	if a.LargeCommunities[0][0] != 65002 {
		t.Fatal("clone must copy large communities")
	}
}

func mustExt(t *testing.T, kind, v string) uint64 {
	t.Helper()
	x, err := parseExtCommunity(kind, v)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func mustPolicy(t *testing.T, c *PolicyConfig) *routePolicy {
	t.Helper()
	p, err := compilePolicy(c, 65000)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrefixLists(t *testing.T) {
	p := mustPolicy(t, &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{
			"EXACT": {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8"}},
			"LE24":  {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8", LE: 24}},
			"GE16":  {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8", GE: 16}},
			"RANGE": {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8", GE: 16, LE: 24}},
			"ORDER": {{Seq: 10, Action: "permit", Prefix: "0.0.0.0/0", LE: 32}, {Seq: 5, Action: "deny", Prefix: "10.0.0.0/8", LE: 32}},
		},
		PrefixLists6: map[string][]PrefixListEntry{"V6": {{Seq: 5, Action: "permit", Prefix: "2001:db8::/32", LE: 48}}},
	})
	cases := []struct {
		list, prefix string
		want         bool
	}{
		{"EXACT", "10.0.0.0/8", true}, {"EXACT", "10.1.0.0/16", false}, {"EXACT", "11.0.0.0/8", false},
		{"LE24", "10.0.0.0/8", true}, {"LE24", "10.1.2.0/24", true}, {"LE24", "10.1.2.0/25", false},
		{"GE16", "10.0.0.0/8", false}, {"GE16", "10.1.0.0/16", true}, {"GE16", "10.1.2.3/32", true},
		{"RANGE", "10.1.0.0/16", true}, {"RANGE", "10.1.2.0/24", true}, {"RANGE", "10.0.0.0/12", false}, {"RANGE", "10.1.2.0/28", false},
		{"ORDER", "10.1.0.0/16", false}, {"ORDER", "192.168.0.0/16", true},
		{"V6", "2001:db8:1::/48", true}, {"V6", "2001:db8:1:1::/64", false}, {"V6", "10.0.0.0/8", false},
		{"MISSING", "10.0.0.0/8", false}, {"EXACT", "2001:db8::/32", false},
	}
	for _, c := range cases {
		if got := p.PrefixListPermits(c.list, pfx(c.prefix)); got != c.want {
			t.Errorf("%s %s = %v, want %v", c.list, c.prefix, got, c.want)
		}
	}
}

func TestPolicyValidation(t *testing.T) {
	bad := map[string]*PolicyConfig{
		"bad action":     {PrefixLists: map[string][]PrefixListEntry{"A": {{Seq: 5, Action: "allow", Prefix: "10.0.0.0/8"}}}},
		"ge too short":   {PrefixLists: map[string][]PrefixListEntry{"A": {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/16", GE: 8}}}},
		"le too long":    {PrefixLists: map[string][]PrefixListEntry{"A": {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8", LE: 33}}}},
		"v6 in v4":       {PrefixLists: map[string][]PrefixListEntry{"A": {{Seq: 5, Action: "permit", Prefix: "2001:db8::/32"}}}},
		"bad comm":       {CommunityLists: map[string]*CommList{"C": {Entries: []CommListEntry{{Seq: 5, Action: "permit", Values: []string{"70000:1"}}}}}},
		"bad regexp":     {CommunityLists: map[string]*CommList{"C": {Expanded: true, Entries: []CommListEntry{{Seq: 5, Action: "permit", Regex: "("}}}}},
		"undefined pl":   {RouteMaps: map[string][]RouteMapEntry{"RM": {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "NOPE"}}}}},
		"undefined cl":   {RouteMaps: map[string][]RouteMapEntry{"RM": {{Seq: 10, Action: "permit", Set: RouteMapSet{CommListDelete: "NOPE"}}}}},
		"undefined call": {RouteMaps: map[string][]RouteMapEntry{"RM": {{Seq: 10, Action: "permit", Call: "OTHER"}}}},
		"dup seq":        {RouteMaps: map[string][]RouteMapEntry{"RM": {{Seq: 10, Action: "permit"}, {Seq: 10, Action: "deny"}}}},
		"goto back":      {RouteMaps: map[string][]RouteMapEntry{"RM": {{Seq: 10, Action: "permit", OnMatch: "goto 5"}}}},
		"bad metric":     {RouteMaps: map[string][]RouteMapEntry{"RM": {{Seq: 10, Action: "permit", Set: RouteMapSet{Metric: "+x"}}}}},
		"bad origin":     {RouteMaps: map[string][]RouteMapEntry{"RM": {{Seq: 10, Action: "permit", Set: RouteMapSet{Origin: "bgp"}}}}},
	}
	for name, c := range bad {
		if _, err := compilePolicy(c, 65000); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func testRoute(prefix string, asns []uint32, comms ...string) *polRoute {
	a := &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2")}
	if len(asns) > 0 {
		a.ASPath = []asSegment{{asSequence, asns}}
	}
	for _, c := range comms {
		v, _ := parseCommunity(c)
		a.Communities = append(a.Communities, v)
	}
	return &polRoute{n: prefixNLRI(pfx(prefix)), a: a, peer: ip("10.0.0.2")}
}

func u32(v uint32) *uint32 { return &v }

func TestRouteMapMatching(t *testing.T) {
	p := mustPolicy(t, &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"CUST": {{Seq: 5, Action: "permit", Prefix: "192.0.2.0/24", LE: 32}}},
		CommunityLists: map[string]*CommList{
			"BOTH":  {Entries: []CommListEntry{{Seq: 5, Action: "permit", Values: []string{"65000:1", "65000:2"}}}},
			"NOEXP": {Entries: []CommListEntry{{Seq: 5, Action: "permit", Values: []string{"no-export"}}}},
			"REGEX": {Expanded: true, Entries: []CommListEntry{{Seq: 5, Action: "deny", Regex: "^65000:666$"}, {Seq: 10, Action: "permit", Regex: "^65000:"}}},
		},
		LargeCommLists: map[string]*CommList{"L": {Entries: []CommListEntry{{Seq: 5, Action: "permit", Values: []string{"65000:1:1"}}}}},
		ExtCommLists:   map[string]*CommList{"E": {Entries: []CommListEntry{{Seq: 5, Action: "permit", Values: []string{"rt 65000:100"}}}}},
		ASPathLists: map[string][]ASPathEntry{
			"FROM65002": {{Seq: 5, Action: "permit", Regex: "^65002_"}},
			"VIA65003":  {{Seq: 5, Action: "permit", Regex: "_65003_"}},
			"ORIG65004": {{Seq: 5, Action: "permit", Regex: "_65004$"}},
			"EMPTY":     {{Seq: 5, Action: "permit", Regex: "^$"}},
		},
		RouteMaps: map[string][]RouteMapEntry{
			"PL":     {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "CUST"}}},
			"BOTH":   {{Seq: 10, Action: "permit", Match: RouteMapMatch{Community: "BOTH"}}},
			"EXACT":  {{Seq: 10, Action: "permit", Match: RouteMapMatch{Community: "BOTH", CommunityExact: true}}},
			"REGEX":  {{Seq: 10, Action: "permit", Match: RouteMapMatch{Community: "REGEX"}}},
			"LARGE":  {{Seq: 10, Action: "permit", Match: RouteMapMatch{LargeCommunity: "L"}}},
			"EXT":    {{Seq: 10, Action: "permit", Match: RouteMapMatch{ExtCommunity: "E"}}},
			"FROM":   {{Seq: 10, Action: "permit", Match: RouteMapMatch{ASPath: "FROM65002"}}},
			"VIA":    {{Seq: 10, Action: "permit", Match: RouteMapMatch{ASPath: "VIA65003"}}},
			"ORIG":   {{Seq: 10, Action: "permit", Match: RouteMapMatch{ASPath: "ORIG65004"}}},
			"LOCAL":  {{Seq: 10, Action: "permit", Match: RouteMapMatch{ASPath: "EMPTY"}}},
			"MED":    {{Seq: 10, Action: "permit", Match: RouteMapMatch{Metric: u32(50)}}},
			"LP":     {{Seq: 10, Action: "permit", Match: RouteMapMatch{LocalPref: u32(100)}}},
			"ORIGIN": {{Seq: 10, Action: "permit", Match: RouteMapMatch{Origin: "incomplete"}}},
			"PEER":   {{Seq: 10, Action: "permit", Match: RouteMapMatch{Peer: "10.0.0.2"}}},
			"DENYNE": {{Seq: 10, Action: "deny", Match: RouteMapMatch{Community: "NOEXP"}}, {Seq: 20, Action: "permit"}},
		},
	})
	withLarge := testRoute("10.0.0.0/8", nil)
	withLarge.a.LargeCommunities = []largeComm{{65000, 1, 1}, {65000, 2, 2}}
	withExt := testRoute("10.0.0.0/8", nil)
	withExt.a.ExtCommunities = []uint64{mustExt(t, "rt", "65000:100"), mustExt(t, "soo", "65000:1")}
	withMED := testRoute("10.0.0.0/8", nil)
	withMED.a.MED, withMED.a.HasMED = 50, true
	cases := []struct {
		rm   string
		r    *polRoute
		want bool
	}{
		{"PL", testRoute("192.0.2.128/25", nil), true},
		{"PL", testRoute("198.51.100.0/24", nil), false},
		{"BOTH", testRoute("10.0.0.0/8", nil, "65000:1", "65000:2", "65000:3"), true},
		{"BOTH", testRoute("10.0.0.0/8", nil, "65000:1"), false},
		{"EXACT", testRoute("10.0.0.0/8", nil, "65000:2", "65000:1"), true},
		{"EXACT", testRoute("10.0.0.0/8", nil, "65000:1", "65000:2", "65000:3"), false},
		{"REGEX", testRoute("10.0.0.0/8", nil, "65000:5"), true},
		{"REGEX", testRoute("10.0.0.0/8", nil, "65000:666"), false},
		{"REGEX", testRoute("10.0.0.0/8", nil, "65001:5"), false},
		{"LARGE", withLarge, true},
		{"LARGE", testRoute("10.0.0.0/8", nil), false},
		{"EXT", withExt, true},
		{"EXT", testRoute("10.0.0.0/8", nil), false},
		{"FROM", testRoute("10.0.0.0/8", []uint32{65002, 65003}), true},
		{"FROM", testRoute("10.0.0.0/8", []uint32{650021}), false},
		{"FROM", testRoute("10.0.0.0/8", []uint32{65003, 65002}), false},
		{"VIA", testRoute("10.0.0.0/8", []uint32{65002, 65003, 65004}), true},
		{"VIA", testRoute("10.0.0.0/8", []uint32{65002, 165003}), false},
		{"ORIG", testRoute("10.0.0.0/8", []uint32{65002, 65004}), true},
		{"ORIG", testRoute("10.0.0.0/8", []uint32{65004, 65002}), false},
		{"LOCAL", testRoute("10.0.0.0/8", nil), true},
		{"LOCAL", testRoute("10.0.0.0/8", []uint32{1}), false},
		{"MED", withMED, true},
		{"MED", testRoute("10.0.0.0/8", nil), false},
		{"LP", testRoute("10.0.0.0/8", nil), true}, // missing LOCAL_PREF counts as the default 100
		{"ORIGIN", testRoute("10.0.0.0/8", nil), false},
		{"PEER", testRoute("10.0.0.0/8", nil), true},
		{"DENYNE", testRoute("10.0.0.0/8", nil, "no-export"), false},
		{"DENYNE", testRoute("10.0.0.0/8", nil, "65000:1"), true},
		{"UNDEFINED", testRoute("10.0.0.0/8", nil), false},
		{"", testRoute("10.0.0.0/8", nil), true},
	}
	for _, c := range cases {
		if got := p.Apply(c.rm, c.r); got != c.want {
			t.Errorf("route-map %s on %s [%s] = %v, want %v", c.rm, c.r.n, c.r.a.asPathString()+" "+communitiesString(c.r.a.Communities), got, c.want)
		}
	}
}

func TestRouteMapSets(t *testing.T) {
	p := mustPolicy(t, &PolicyConfig{
		CommunityLists: map[string]*CommList{
			"DEL": {Expanded: true, Entries: []CommListEntry{{Seq: 5, Action: "permit", Regex: "^65000:9[0-9]$"}}},
		},
		LargeCommLists: map[string]*CommList{"LDEL": {Entries: []CommListEntry{{Seq: 5, Action: "permit", Values: []string{"65000:0:1"}}}}},
		RouteMaps: map[string][]RouteMapEntry{
			"ALL": {{Seq: 10, Action: "permit", Set: RouteMapSet{
				LocalPref: u32(250), Metric: "+10", Weight: u32(500), Origin: "egp",
				ASPathPrepend: []uint32{65000, 65000}, Community: []string{"65000:1", "no-export"}, CommunityAdditive: true,
				CommListDelete: "DEL", LargeCommunity: []string{"65000:1:2"}, LargeAdditive: true, LargeCommListDelete: "LDEL",
				ExtCommunityRT: []string{"65000:100"}, ExtCommunitySoO: []string{"65000:7"}, ExtBandwidth: 100, NextHop: "192.0.2.1",
			}}},
			"REPLACE": {{Seq: 10, Action: "permit", Set: RouteMapSet{Community: []string{"65000:5"}, Metric: "-100", ASPathExclude: []uint32{65009}}}},
			"NONE":    {{Seq: 10, Action: "permit", Set: RouteMapSet{CommunityNone: true, LargeNone: true, ExtCommunityNone: true}}},
			"LASTAS":  {{Seq: 10, Action: "permit", Set: RouteMapSet{PrependLastAS: 2}}},
		},
	})
	r := testRoute("10.0.0.0/8", []uint32{65002}, "65000:91", "65000:2")
	r.a.MED, r.a.HasMED = 5, true
	r.a.LargeCommunities = []largeComm{{65000, 0, 1}, {65000, 0, 2}}
	r.a.ExtCommunities = []uint64{mustExt(t, "rt", "65000:1")}
	if !p.Apply("ALL", r) {
		t.Fatal("ALL denied")
	}
	a := r.a
	if !a.HasLocalPref || a.LocalPref != 250 || a.MED != 15 || r.weight != 500 || a.Origin != originEGP {
		t.Errorf("scalars: %+v weight %d", a, r.weight)
	}
	if a.asPathString() != "65000 65000 65002" {
		t.Errorf("prepend: %s", a.asPathString())
	}
	if got := communitiesString(a.Communities); got != "65000:2 65000:1 no-export" {
		t.Errorf("communities (additive, then delete 65000:9x): %s", got)
	}
	if got := largeCommsString(a.LargeCommunities); got != "65000:0:2 65000:1:2" {
		t.Errorf("large communities: %s", got)
	}
	if got := extCommsText(a.ExtCommunities); !strings.Contains(got, "RT:65000:100") || strings.Contains(got, "RT:65000:1 ") ||
		!strings.Contains(got, "SoO:65000:7") || !strings.Contains(got, "LB:") {
		t.Errorf("ext communities: %s", got)
	}
	if a.NextHop != ip("192.0.2.1") {
		t.Errorf("next hop %s", a.NextHop)
	}

	r = testRoute("10.0.0.0/8", []uint32{65002, 65009, 65003}, "65000:1", "65000:2")
	r.a.MED, r.a.HasMED = 50, true
	p.Apply("REPLACE", r)
	if communitiesString(r.a.Communities) != "65000:5" || r.a.MED != 0 || r.a.asPathString() != "65002 65003" {
		t.Errorf("replace: %s med %d path %s", communitiesString(r.a.Communities), r.a.MED, r.a.asPathString())
	}
	r = testRoute("10.0.0.0/8", nil, "65000:1")
	r.a.LargeCommunities = []largeComm{{1, 2, 3}}
	r.a.ExtCommunities = []uint64{1}
	p.Apply("NONE", r)
	if len(r.a.Communities)+len(r.a.LargeCommunities)+len(r.a.ExtCommunities) != 0 {
		t.Errorf("none: %+v", r.a)
	}
	// outbound to eBGP: our AS is already leftmost and stays leftmost
	r = testRoute("10.0.0.0/8", []uint32{65000, 65002})
	r.ebgpOut = true
	p.Apply("LASTAS", r)
	if r.a.asPathString() != "65000 65002 65002 65002" {
		t.Errorf("prepend last-as outbound: %s", r.a.asPathString())
	}
	r = testRoute("10.0.0.0/8", []uint32{65000, 65002})
	r.ebgpOut = true
	mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"P": {{Seq: 10, Action: "permit", Set: RouteMapSet{ASPathPrepend: []uint32{65000, 65000}}}}}}).Apply("P", r)
	if r.a.asPathString() != "65000 65000 65000 65002" {
		t.Errorf("prepend outbound: %s", r.a.asPathString())
	}
}

func TestRouteMapFlow(t *testing.T) {
	p := mustPolicy(t, &PolicyConfig{
		CommunityLists: map[string]*CommList{"C1": {Entries: []CommListEntry{{Seq: 5, Action: "permit", Values: []string{"65000:1"}}}}},
		RouteMaps: map[string][]RouteMapEntry{
			// on-match next: both entries' sets apply
			"NEXT": {
				{Seq: 10, Action: "permit", Set: RouteMapSet{LocalPref: u32(200)}, OnMatch: "next"},
				{Seq: 20, Action: "permit", Set: RouteMapSet{Weight: u32(7)}},
			},
			// goto skips 20
			"GOTO": {
				{Seq: 10, Action: "permit", Set: RouteMapSet{LocalPref: u32(200)}, OnMatch: "goto 30"},
				{Seq: 20, Action: "deny"},
				{Seq: 30, Action: "permit", Set: RouteMapSet{Weight: u32(9)}},
			},
			// call: the sub-map's sets apply; its deny denies
			"CALLER": {{Seq: 10, Action: "permit", Set: RouteMapSet{Weight: u32(1)}, Call: "SUB"}},
			"SUB": {
				{Seq: 10, Action: "deny", Match: RouteMapMatch{Community: "C1"}},
				{Seq: 20, Action: "permit", Set: RouteMapSet{LocalPref: u32(50)}},
			},
			// implicit deny when nothing matches
			"ONLYC1": {{Seq: 10, Action: "permit", Match: RouteMapMatch{Community: "C1"}}},
			// first match wins
			"FIRST": {
				{Seq: 10, Action: "permit", Set: RouteMapSet{LocalPref: u32(10)}},
				{Seq: 20, Action: "permit", Set: RouteMapSet{LocalPref: u32(20)}},
			},
		},
	})
	r := testRoute("10.0.0.0/8", nil)
	if !p.Apply("NEXT", r) || r.a.LocalPref != 200 || r.weight != 7 {
		t.Errorf("on-match next: lp %d weight %d", r.a.LocalPref, r.weight)
	}
	r = testRoute("10.0.0.0/8", nil)
	if !p.Apply("GOTO", r) || r.a.LocalPref != 200 || r.weight != 9 {
		t.Errorf("on-match goto: lp %d weight %d", r.a.LocalPref, r.weight)
	}
	r = testRoute("10.0.0.0/8", nil)
	if !p.Apply("CALLER", r) || r.weight != 1 || r.a.LocalPref != 50 {
		t.Errorf("call: lp %d weight %d", r.a.LocalPref, r.weight)
	}
	if p.Apply("CALLER", testRoute("10.0.0.0/8", nil, "65000:1")) {
		t.Error("a deny in the called route-map must deny")
	}
	if p.Apply("ONLYC1", testRoute("10.0.0.0/8", nil)) || !p.Apply("ONLYC1", testRoute("10.0.0.0/8", nil, "65000:1")) {
		t.Error("implicit deny")
	}
	r = testRoute("10.0.0.0/8", nil)
	if p.Apply("FIRST", r); r.a.LocalPref != 10 {
		t.Errorf("first match must win: %d", r.a.LocalPref)
	}
}

// policyBGP builds a BGP speaker with an eBGP and an iBGP session for engine tests.
func policyBGP(t *testing.T, pc *PolicyConfig, ebgpCfg NeighborConfig) (*BGP, *session, *session) {
	t.Helper()
	b := &BGP{cfg: &BGPConfig{ASN: 65000}, mrib: newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}}),
		dests: map[nlri]*bgpDest{}, sessions: map[*session]struct{}{}, pol: mustPolicy(t, pc), log: discardLogger()}
	ebgpCfg.RemoteAS = 65002
	all := map[afiSafi]bool{famIPv4: true, famIPv6: true}
	se := &session{peer: &Peer{addr: ip("10.0.0.2"), cfg: ebgpCfg, localAS: b.cfg.effectiveLocalAS(ebgpCfg)}, local4: ip("10.0.0.1"), families: all, adjOut: map[nlri]struct{}{}}
	si := &session{peer: &Peer{addr: ip("10.0.1.2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}, local4: ip("10.0.1.1"), families: all, adjOut: map[nlri]struct{}{}}
	return b, se, si
}

func TestBGPImportPolicy(t *testing.T) {
	pc := &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"NO-DEFAULT": {{Seq: 5, Action: "deny", Prefix: "0.0.0.0/0"}, {Seq: 10, Action: "permit", Prefix: "0.0.0.0/0", LE: 32}}},
		RouteMaps: map[string][]RouteMapEntry{"IN": {
			{Seq: 10, Action: "permit", Match: RouteMapMatch{Origin: "incomplete"}, Set: RouteMapSet{LocalPref: u32(50), Community: []string{"65000:100"}, CommunityAdditive: true}},
			{Seq: 20, Action: "permit", Set: RouteMapSet{Weight: u32(100)}},
		}},
	}
	b, se, _ := policyBGP(t, pc, NeighborConfig{RouteMapIn: "IN", PrefixListIn: "NO-DEFAULT"})
	a := &pathAttrs{Origin: originIncomplete, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}, Communities: []uint32{65002<<16 | 1}}
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), a, nil)
	b.addPath(se, prefixNLRI(pfx("0.0.0.0/0")), a, nil)
	b.addPath(se, prefixNLRI(pfx("10.2.0.0/16")), &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}, nil)
	if _, ok := b.dests[prefixNLRI(pfx("0.0.0.0/0"))]; ok {
		t.Error("default route must be filtered by the inbound prefix-list")
	}
	d := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]
	if d == nil || d.best == nil || d.best.Attrs.LocalPref != 50 || communitiesString(d.best.Attrs.Communities) != "65002:1 65000:100" {
		t.Fatalf("inbound route-map sets: %+v", d)
	}
	if a.HasLocalPref || len(a.Communities) != 1 {
		t.Fatal("import policy mutated the received attributes")
	}
	if d := b.dests[prefixNLRI(pfx("10.2.0.0/16"))]; d == nil || d.best.weight != 100 {
		t.Fatal("route-map weight not applied")
	}
	if r := b.mrib.All(); len(r) != 2 {
		t.Fatalf("main RIB should hold the two permitted routes: %+v", r)
	}
	// a route that becomes denied later (re-advertised with different attributes) is withdrawn
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), a, nil)
	pcDeny := mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"IN": {{Seq: 10, Action: "deny"}}}})
	b.pol = pcDeny
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), a, nil)
	if _, ok := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]; ok {
		t.Error("a denied update must withdraw the previous path")
	}
}

func TestBGPGracefulShutdownAndWeight(t *testing.T) {
	b, se, si := policyBGP(t, nil, NeighborConfig{Weight: 0})
	n := prefixNLRI(pfx("10.5.0.0/16"))
	b.addPath(se, n, &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}, Communities: []uint32{commGracefulShutdown}}, nil)
	b.addPath(si, n, &pathAttrs{NextHop: ip("10.0.1.2"), LocalPref: 100, HasLocalPref: true, ASPath: []asSegment{{asSequence, []uint32{65003, 65004, 65005}}}}, nil)
	best := b.dests[n].best
	if best.src != si {
		t.Fatalf("graceful-shutdown path (local-pref 0) must lose: best from %s", best.src.peer.addr)
	}
	// weight beats everything, even local-pref
	x := &bgpPath{src: se, weight: 10, Attrs: &pathAttrs{LocalPref: 0, HasLocalPref: true}}
	y := &bgpPath{src: si, Attrs: &pathAttrs{LocalPref: 500, HasLocalPref: true}}
	if !b.better(x, y) {
		t.Error("higher weight must win")
	}
}

func TestBGPExportCommunities(t *testing.T) {
	pc := &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"OUT": {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8", LE: 24}}},
		RouteMaps: map[string][]RouteMapEntry{"OUT": {
			{Seq: 10, Action: "permit", Set: RouteMapSet{ASPathPrepend: []uint32{65000}, Community: []string{"65000:1"}, CommunityAdditive: true, NextHop: "unchanged"}},
		}},
	}
	b, se, si := policyBGP(t, pc, NeighborConfig{RouteMapOut: "OUT", PrefixListOut: "OUT", NoSendCommunity: []string{"large"}})
	path := func(prefix string, comms ...uint32) *bgpPath {
		return &bgpPath{NLRI: prefixNLRI(pfx(prefix)), src: si, Attrs: &pathAttrs{NextHop: ip("10.0.1.9"), LocalPref: 100, HasLocalPref: true,
			ASPath: []asSegment{{asSequence, []uint32{65010}}}, Communities: comms, LargeCommunities: []largeComm{{1, 2, 3}}}}
	}
	a := b.exportAttrs(se, path("10.1.0.0/16", 65010<<16|5))
	if a == nil {
		t.Fatal("route denied")
	}
	if a.asPathString() != "65000 65000 65010" {
		t.Errorf("as path %s", a.asPathString())
	}
	if communitiesString(a.Communities) != "65010:5 65000:1" || len(a.LargeCommunities) != 0 {
		t.Errorf("communities %s large %v", communitiesString(a.Communities), a.LargeCommunities)
	}
	if a.NextHop != ip("10.0.1.9") {
		t.Errorf("next-hop unchanged: %s", a.NextHop)
	}
	if b.exportAttrs(se, path("192.168.0.0/16")) != nil {
		t.Error("outbound prefix-list must filter 192.168.0.0/16")
	}
	// well-known communities
	if b.exportAttrs(se, path("10.2.0.0/16", commNoExport)) != nil {
		t.Error("NO_EXPORT must not be sent to an eBGP peer")
	}
	if b.exportAttrs(se, path("10.2.0.0/16", commLocalAS)) != nil {
		t.Error("LOCAL_AS must not be sent to an eBGP peer")
	}
	local := &bgpPath{NLRI: prefixNLRI(pfx("10.3.0.0/16")), Attrs: &pathAttrs{Communities: []uint32{commNoExport}}}
	if b.exportAttrs(si, local) == nil {
		t.Error("NO_EXPORT routes are still sent to iBGP peers")
	}
	local.Attrs.Communities = []uint32{commNoAdvertise}
	if b.exportAttrs(si, local) != nil {
		t.Error("NO_ADVERTISE must not be sent to any peer")
	}
}

func TestBGPOriginationRouteMap(t *testing.T) {
	pc := &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{
		"NET":    {{Seq: 10, Action: "permit", Set: RouteMapSet{Community: []string{"65000:42", "no-export"}, LargeCommunity: []string{"65000:1:1"}}}},
		"DENYIT": {{Seq: 10, Action: "deny"}},
	}}
	b, _, _ := policyBGP(t, pc, NeighborConfig{})
	n := prefixNLRI(pfx("172.16.0.0/24"))
	b.originate(n, &pathAttrs{Origin: originIGP}, "NET")
	d := b.dests[n]
	if d == nil || communitiesString(d.best.Attrs.Communities) != "65000:42 no-export" || d.best.weight != weightLocal {
		t.Fatalf("network route-map: %+v", d)
	}
	b.originate(n, &pathAttrs{Origin: originIGP}, "DENYIT")
	if _, ok := b.dests[n]; ok {
		t.Error("deny must withdraw the local route")
	}
}

func TestPolicyConfigReferences(t *testing.T) {
	base := `{"router_id":"1.1.1.1","bgp":{"asn":65000,"networks":["10.0.0.0/24"],"redistribute":["static"],%s"neighbors":[{"address":"10.0.0.2","remote_as":65002%s}]},"policy":{"route_maps":{"RM":[{"seq":10,"action":"permit"}]},"prefix_lists":{"PL":[{"seq":5,"action":"permit","prefix":"10.0.0.0/8"}]}}}`
	ok := []string{
		`"route_map_in":"RM","route_map_out":"RM","prefix_list_in":"PL","no_send_community":["large"]`,
	}
	for _, n := range ok {
		if _, err := parseConfig([]byte(strings.Replace(strings.Replace(base, "%s", "", 1), "%s", ","+n, 1))); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	if _, err := parseConfig([]byte(strings.Replace(strings.Replace(base, "%s", `"network_route_maps":{"10.0.0.0/24":"RM"},"redistribute_route_maps":{"static":"RM"},`, 1), "%s", "", 1))); err != nil {
		t.Errorf("origination route-maps: %v", err)
	}
	for _, n := range []string{`"route_map_in":"NOPE"`, `"prefix_list_out":"NOPE"`, `"no_send_community":["all"]`} {
		if _, err := parseConfig([]byte(strings.Replace(strings.Replace(base, "%s", "", 1), "%s", ","+n, 1))); err == nil {
			t.Errorf("%s: expected an error", n)
		}
	}
	if _, err := parseConfig([]byte(strings.Replace(strings.Replace(base, "%s", `"redistribute_route_maps":{"ospf":"RM"},`, 1), "%s", "", 1))); err == nil {
		t.Error("route-map for a protocol that is not redistributed must be rejected")
	}
}

const policyIOS = `router-id 10.255.0.1
!
router bgp 65000
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 weight 10
 no neighbor 10.0.0.2 send-community large
 neighbor 10.0.0.2 prefix-list CUST in
 neighbor 10.0.0.2 route-map FROM-CUST in
 neighbor 10.0.0.2 route-map TO-CUST out
 !
 address-family ipv4 unicast
  neighbor 10.0.0.2 activate
  network 172.16.0.0 mask 255.255.255.0 route-map TAG
  redistribute static route-map TAG
 exit-address-family
!
ip prefix-list CUST seq 5 permit 192.0.2.0/24 le 28
ip prefix-list CUST seq 10 deny 0.0.0.0/0 le 32
ipv6 prefix-list CUST6 seq 5 permit 2001:db8::/32 ge 40 le 48
bgp community-list standard BLACKHOLE seq 5 permit blackhole
bgp community-list expanded CUSTOMER seq 5 permit ^65002:
bgp large-community-list standard LC seq 5 permit 65000:1:1 65000:1:2
bgp extcommunity-list standard SOO seq 5 permit soo 65002:1
bgp as-path access-list FROM65002 seq 5 permit ^65002(_[0-9]+)*$
!
route-map FROM-CUST deny 5
 match community BLACKHOLE
!
route-map FROM-CUST permit 10
 match ip address prefix-list CUST
 match as-path FROM65002
 set local-preference 200
 set community 65000:2002 additive
 set large-community 65000:2:2 additive
 set extcommunity soo 65002:1
 on-match next
!
route-map FROM-CUST permit 20
 set weight 50
!
route-map TAG permit 10
 set community 65000:100 no-export
 set extcommunity bandwidth 1000
!
route-map TO-CUST permit 10
 set as-path prepend 65000 65000
 set metric +10
 set comm-list CUSTOMER delete
 set ip next-hop peer-address
 call TAG
!
end
`

func TestIOSPolicyParse(t *testing.T) {
	c, err := parseIOS(policyIOS)
	if err != nil {
		t.Fatal(err)
	}
	n := c.BGP.Neighbors[0]
	if n.RouteMapIn != "FROM-CUST" || n.RouteMapOut != "TO-CUST" || n.PrefixListIn != "CUST" || n.Weight != 10 ||
		!reflect.DeepEqual(n.NoSendCommunity, []string{"large"}) {
		t.Errorf("neighbor %+v", n)
	}
	if c.BGP.NetworkRouteMap["172.16.0.0/24"] != "TAG" || c.BGP.RedistRouteMap["static"] != "TAG" {
		t.Errorf("origination route-maps %v %v", c.BGP.NetworkRouteMap, c.BGP.RedistRouteMap)
	}
	p := c.Policy
	if e := p.PrefixLists["CUST"]; len(e) != 2 || e[0].LE != 28 || e[1].Action != "deny" {
		t.Errorf("prefix-list %+v", e)
	}
	if e := p.PrefixLists6["CUST6"]; len(e) != 1 || e[0].GE != 40 || e[0].LE != 48 {
		t.Errorf("ipv6 prefix-list %+v", e)
	}
	if l := p.CommunityLists["CUSTOMER"]; !l.Expanded || l.Entries[0].Regex != "^65002:" {
		t.Errorf("expanded list %+v", l)
	}
	if l := p.LargeCommLists["LC"]; !reflect.DeepEqual(l.Entries[0].Values, []string{"65000:1:1", "65000:1:2"}) {
		t.Errorf("large list %+v", l)
	}
	if l := p.ExtCommLists["SOO"]; !reflect.DeepEqual(l.Entries[0].Values, []string{"soo 65002:1"}) {
		t.Errorf("ext list %+v", l)
	}
	rm := p.RouteMaps["FROM-CUST"]
	if len(rm) != 3 || rm[1].Match.PrefixList != "CUST" || *rm[1].Set.LocalPref != 200 || !rm[1].Set.CommunityAdditive ||
		rm[1].OnMatch != "next" || *rm[2].Set.Weight != 50 || rm[0].Action != "deny" {
		t.Errorf("route-map %+v", rm)
	}
	to := p.RouteMaps["TO-CUST"][0]
	if !reflect.DeepEqual(to.Set.ASPathPrepend, []uint32{65000, 65000}) || to.Set.Metric != "+10" || to.Set.CommListDelete != "CUSTOMER" ||
		to.Set.NextHop != "peer-address" || to.Call != "TAG" {
		t.Errorf("TO-CUST %+v", to)
	}
	// render and parse again: same configuration
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, text)
	}
	if !reflect.DeepEqual(c.Policy, c2.Policy) || !reflect.DeepEqual(c.BGP, c2.BGP) {
		t.Errorf("round trip changed the policy:\n%s", text)
	}
	for _, want := range []string{"ip prefix-list CUST seq 5 permit 192.0.2.0/24 le 28", "route-map FROM-CUST permit 10\n match ip address prefix-list CUST",
		"no neighbor 10.0.0.2 send-community large", "network 172.16.0.0 mask 255.255.255.0 route-map TAG", "bgp extcommunity-list standard SOO seq 5 permit soo 65002:1"} {
		if !strings.Contains(text, want) {
			t.Errorf("render missing %q:\n%s", want, text)
		}
	}
}

func TestIOSPolicyErrors(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"router-id 1.1.1.1\nbgp community-list standard X permit 70000:1\n", "bad community"},
		{"router-id 1.1.1.1\nbgp large-community-list standard X permit 1:2\n", "bad large community"},
		{"router-id 1.1.1.1\nbgp extcommunity-list standard X permit rt\n", "pairs"},
		{"router-id 1.1.1.1\nroute-map X permit 10\n match community NOPE\n", "undefined community-list"},
		{"router-id 1.1.1.1\nroute-map X permit 10\n set metric ++1\n", "bad metric"},
		{"router-id 1.1.1.1\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 route-map NOPE in\n", "not defined"},
		{"router-id 1.1.1.1\nip prefix-list A permit 10.0.0.0/16 ge 8\n", "invalid ge/le"},
		{"router-id 1.1.1.1\nbgp community-list standard X permit 1:1\nbgp community-list expanded X permit 1\n", "already defined"},
	} {
		_, err := parseIOS(c.text)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want error containing %q", c.text, err, c.want)
		}
	}
	// no seq given: FRR numbers entries in steps of 5
	c, err := parseIOS("router-id 1.1.1.1\nip prefix-list A permit 10.0.0.0/8\nip prefix-list A deny 0.0.0.0/0 le 32\nbgp as-path access-list P permit _65001_\n")
	if err != nil {
		t.Fatal(err)
	}
	if e := c.Policy.PrefixLists["A"]; e[0].Seq != 5 || e[1].Seq != 10 {
		t.Errorf("auto seq %+v", e)
	}
}
