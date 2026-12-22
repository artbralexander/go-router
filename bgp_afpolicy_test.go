package main

import (
	"strings"
	"testing"
)

// The production bug: prefix-lists given in address-family ipv4 and ipv6 overwrote
// each other, and the IPv6-only list then denied every IPv4 route.
const afPolicyHead = "router-id 192.0.2.1\n" +
	"ip prefix-list V4 seq 5 permit 192.0.2.0/24 le 32\n" +
	"ipv6 prefix-list V6 seq 5 permit 2001:db8::/32 le 64\n" +
	"route-map LP permit 10\n set local-preference 200\n" +
	"route-map TAG permit 10\n set community 65000:6\n" +
	"bgp as-path access-list 1 permit _65002_\n"

func afPolicyNeighbor(t *testing.T, c *Config, addr string) NeighborConfig {
	t.Helper()
	for _, n := range c.BGP.Neighbors {
		if n.Address == addr {
			return n
		}
	}
	t.Fatalf("no neighbor %s", addr)
	return NeighborConfig{}
}

func TestBGPAFPolicyIOS(t *testing.T) {
	c := afParse(t, afPolicyHead+`router bgp 65000
 bgp default ipv4-unicast
 neighbor 2001:db8::2 remote-as 65002
 neighbor 2001:db8::2 filter-list 1 in
 address-family ipv4 unicast
  neighbor 2001:db8::2 prefix-list V4 in
  neighbor 2001:db8::2 route-map LP in
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8::2 activate
  neighbor 2001:db8::2 prefix-list V6 in
  neighbor 2001:db8::2 prefix-list V6 out
  neighbor 2001:db8::2 route-map TAG out
 exit-address-family
`)
	n := afPolicyNeighbor(t, c, "2001:db8::2")
	if n.PrefixListIn != "" || n.RouteMapIn != "" || n.FilterListIn != "1" {
		t.Errorf("neighbor-level filters: %+v", n.levelPolicy())
	}
	want := map[string]NeighborAFPolicy{
		"ipv4": {PrefixListIn: "V4", RouteMapIn: "LP"},
		"ipv6": {PrefixListIn: "V6", PrefixListOut: "V6", RouteMapOut: "TAG"},
	}
	if !jsonEqual(n.AFPolicy, want) {
		t.Errorf("per-family filters %+v, want %+v", n.AFPolicy, want)
	}
	if got := n.familyPolicy(famIPv4); got != (NeighborAFPolicy{PrefixListIn: "V4", RouteMapIn: "LP", FilterListIn: "1"}) {
		t.Errorf("IPv4 filters: %+v", got)
	}
	if got := n.familyPolicy(famLU4); got != n.familyPolicy(famIPv4) {
		t.Errorf("labeled unicast must use the IPv4 unicast filters: %+v", got)
	}
	if got := n.familyPolicy(famVPNv4); got != (NeighborAFPolicy{FilterListIn: "1"}) {
		t.Errorf("VPNv4 filters: %+v", got)
	}
	// written where they were given
	run := renderIOS(c)
	for _, block := range []string{
		" address-family ipv4 unicast\n  neighbor 2001:db8::2 activate\n  neighbor 2001:db8::2 prefix-list V4 in\n  neighbor 2001:db8::2 route-map LP in\n",
		" address-family ipv6 unicast\n  neighbor 2001:db8::2 activate\n  neighbor 2001:db8::2 prefix-list V6 in\n  neighbor 2001:db8::2 prefix-list V6 out\n  neighbor 2001:db8::2 route-map TAG out\n",
		"\n neighbor 2001:db8::2 filter-list 1 in\n",
	} {
		if !strings.Contains(run, block) {
			t.Errorf("missing\n%s\nin\n%s", block, run)
		}
	}
	if strings.Contains(run, "\n neighbor 2001:db8::2 prefix-list") {
		t.Errorf("a per-family prefix-list written under router bgp:\n%s", run)
	}
}

// The neighbor-level form (what every older release wrote) still applies to every
// family; a per-family value overrides it for its family only.
func TestBGPAFPolicyNeighborLevelKeepsMeaning(t *testing.T) {
	c := afParse(t, afPolicyHead+`router bgp 65000
 bgp default ipv4-unicast
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 prefix-list V4 in
 neighbor 192.0.2.2 route-map LP in
 address-family ipv6 unicast
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 prefix-list V6 in
 exit-address-family
`)
	n := afPolicyNeighbor(t, c, "192.0.2.2")
	if n.PrefixListIn != "V4" || n.RouteMapIn != "LP" {
		t.Fatalf("neighbor-level filters: %+v", n.levelPolicy())
	}
	if p := n.familyPolicy(famIPv6); p.PrefixListIn != "V6" || p.RouteMapIn != "LP" {
		t.Errorf("IPv6: %+v", p)
	}
	if p := n.familyPolicy(famIPv4M); p.PrefixListIn != "V4" {
		t.Errorf("IPv4 multicast follows the neighbor level: %+v", p)
	}
}

func TestBGPAFPolicyApplied(t *testing.T) {
	pc := &PolicyConfig{
		PrefixLists:  map[string][]PrefixListEntry{"V4": {{Seq: 5, Action: "permit", Prefix: "192.0.2.0/24", LE: 32}}},
		PrefixLists6: map[string][]PrefixListEntry{"V6": {{Seq: 5, Action: "permit", Prefix: "2001:db8::/32", LE: 64}}},
		RouteMaps: map[string][]RouteMapEntry{
			"LP6": {{Seq: 10, Action: "permit", Set: RouteMapSet{LocalPref: u32(300)}}},
		},
	}
	attrs := func() *pathAttrs {
		return &pathAttrs{Origin: originIGP, NextHop: ip("192.0.2.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
	}
	imp := func(b *BGP, s *session, p string) (*pathAttrs, bool) {
		a, _, ok := b.importPolicy(s, prefixNLRI(pfx(p)), attrs())
		return a, ok
	}
	// per family: each list filters its own family only
	b, se, _ := policyBGP(t, pc, NeighborConfig{AFPolicy: map[string]NeighborAFPolicy{
		"ipv4": {PrefixListIn: "V4"}, "ipv6": {PrefixListIn: "V6", RouteMapIn: "LP6"}}})
	for p, want := range map[string]bool{"192.0.2.0/25": true, "198.51.100.0/24": false, "2001:db8:1::/48": true, "2001:db9::/32": false} {
		if _, ok := imp(b, se, p); ok != want {
			t.Errorf("import %s: %v, want %v", p, ok, want)
		}
	}
	if a, _ := imp(b, se, "2001:db8:1::/48"); a == nil || a.LocalPref != 300 {
		t.Errorf("IPv6 route-map not applied: %+v", a)
	}
	if a, _ := imp(b, se, "192.0.2.0/25"); a == nil || a.LocalPref == 300 {
		t.Errorf("IPv6 route-map applied to IPv4: %+v", a)
	}
	// the old neighbor-level form: one list for every family, as before
	b, se, _ = policyBGP(t, pc, NeighborConfig{PrefixListIn: "V6"})
	if _, ok := imp(b, se, "192.0.2.0/25"); ok {
		t.Error("a neighbor-level IPv6-only list must still deny IPv4 routes (old behaviour)")
	}
	// outbound
	b, se, _ = policyBGP(t, pc, NeighborConfig{AFPolicy: map[string]NeighborAFPolicy{"ipv6": {PrefixListOut: "V6"}}})
	exp := func(p string) bool {
		n := prefixNLRI(pfx(p))
		return b.exportPolicy(se, &bgpPath{NLRI: n, Attrs: attrs()}, attrs()) != nil
	}
	if !exp("198.51.100.0/24") || !exp("2001:db8::/48") || exp("2001:db9::/48") {
		t.Error("outbound IPv6 prefix-list must filter IPv6 only")
	}
}

// Peer groups: the neighbor's own settings (per family, then for all families) win
// over the group's (per family, then for all families).
func TestBGPAFPolicyPeerGroup(t *testing.T) {
	c := afParse(t, afPolicyHead+`router bgp 65000
 bgp default ipv4-unicast
 neighbor EDGE peer-group
 neighbor EDGE remote-as 65002
 neighbor EDGE route-map LP in
 neighbor 192.0.2.2 peer-group EDGE
 neighbor 192.0.2.3 peer-group EDGE
 neighbor 192.0.2.3 prefix-list V4 in
 address-family ipv6 unicast
  neighbor EDGE activate
  neighbor EDGE prefix-list V6 in
  neighbor EDGE route-map TAG in
 exit-address-family
`)
	g := c.BGP.PeerGroups["EDGE"]
	if g.AFPolicy["ipv6"] != (NeighborAFPolicy{PrefixListIn: "V6", RouteMapIn: "TAG"}) {
		t.Fatalf("group per-family filters: %+v", g.AFPolicy)
	}
	if !strings.Contains(renderIOS(c), "  neighbor EDGE prefix-list V6 in\n") {
		t.Errorf("group filter not written in its family:\n%s", renderIOS(c))
	}
	two := c.BGP.effective(afPolicyNeighbor(t, c, "192.0.2.2"))
	if p := two.familyPolicy(famIPv6); p != (NeighborAFPolicy{PrefixListIn: "V6", RouteMapIn: "TAG"}) {
		t.Errorf("member, IPv6: %+v", p)
	}
	if p := two.familyPolicy(famIPv4); p != (NeighborAFPolicy{RouteMapIn: "LP"}) {
		t.Errorf("member, IPv4: %+v", p)
	}
	three := c.BGP.effective(afPolicyNeighbor(t, c, "192.0.2.3"))
	if p := three.familyPolicy(famIPv6); p.PrefixListIn != "V4" || p.RouteMapIn != "TAG" {
		t.Errorf("member with its own prefix-list, IPv6: %+v", p)
	}
	// the group's map is not changed through a member
	three.setPolicy("ipv6", func(p *NeighborAFPolicy) { p.RouteMapIn = "X" })
	if c.BGP.PeerGroups["EDGE"].AFPolicy["ipv6"].RouteMapIn != "TAG" {
		t.Error("setPolicy changed the group's map")
	}
}

// VRF neighbors: per family where the blocks differ, on the neighbor where they agree.
func TestBGPAFPolicyVRF(t *testing.T) {
	head := afPolicyHead + "vrf definition red\n rd 65000:1\n"
	c := afParse(t, head+`router bgp 65000
 bgp default ipv4-unicast
 address-family ipv4 vrf red
  neighbor 198.51.100.2 remote-as 65009
  neighbor 198.51.100.2 prefix-list V4 in
  neighbor 198.51.100.2 route-map LP in
 exit-address-family
 address-family ipv6 vrf red
  neighbor 198.51.100.2 remote-as 65009
  neighbor 198.51.100.2 prefix-list V6 in
  neighbor 198.51.100.2 route-map LP in
 exit-address-family
`)
	n := c.VRFs[0].BGP.Neighbors[0]
	if n.RouteMapIn != "LP" || n.PrefixListIn != "" {
		t.Errorf("VRF neighbor-level filters: %+v", n.levelPolicy())
	}
	if !jsonEqual(n.AFPolicy, map[string]NeighborAFPolicy{"ipv4": {PrefixListIn: "V4"}, "ipv6": {PrefixListIn: "V6"}}) {
		t.Errorf("VRF per-family filters: %+v", n.AFPolicy)
	}
	bc := c.vrfBGPConfig(&c.VRFs[0])
	if p := bc.Neighbors[0].familyPolicy(famIPv6); p.PrefixListIn != "V6" || p.RouteMapIn != "LP" {
		t.Errorf("VRF instance, IPv6: %+v", p)
	}
	run := renderIOS(c)
	if strings.Count(run, "neighbor 198.51.100.2 route-map LP in") != 2 || strings.Count(run, "prefix-list V4 in") != 1 {
		t.Errorf("VRF rendering:\n%s", run)
	}
	// the same list in both blocks is one neighbor-level setting
	c = afParse(t, head+`router bgp 65000
 bgp default ipv4-unicast
 address-family ipv4 vrf red
  neighbor 198.51.100.2 remote-as 65009
  neighbor 198.51.100.2 route-map LP in
 exit-address-family
 address-family ipv6 vrf red
  neighbor 198.51.100.2 remote-as 65009
  neighbor 198.51.100.2 route-map LP in
 exit-address-family
`)
	if n := c.VRFs[0].BGP.Neighbors[0]; n.RouteMapIn != "LP" || n.AFPolicy != nil {
		t.Errorf("VRF filters the same in both blocks: %+v %+v", n.levelPolicy(), n.AFPolicy)
	}
}

// JSON: configurations without af_policy keep their meaning; af_policy is checked.
func TestBGPAFPolicyJSON(t *testing.T) {
	base := `{"router_id":"192.0.2.1","policy":{"prefix_lists":{"V4":[{"seq":5,"action":"permit","prefix":"192.0.2.0/24","le":32}]}},
		"bgp":{"asn":65000,"neighbors":[{"address":"192.0.2.2","remote_as":65002,"prefix_list_in":"V4"%s}]}}`
	c, err := parseConfig([]byte(strings.Replace(base, "%s", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	n := c.BGP.Neighbors[0]
	if n.AFPolicy != nil || n.familyPolicy(famIPv6).PrefixListIn != "V4" {
		t.Errorf("old JSON: %+v %+v", n.AFPolicy, n.familyPolicy(famIPv6))
	}
	if !strings.Contains(renderIOS(c), "\n neighbor 192.0.2.2 prefix-list V4 in\n") {
		t.Errorf("old JSON renders the neighbor-level line:\n%s", renderIOS(c))
	}
	c, err = parseConfig([]byte(strings.Replace(base, "%s", `,"af_policy":{"ipv6-unicast":{"prefix_list_out":"V4"},"ipv4":{}}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(c.BGP.Neighbors[0].AFPolicy, map[string]NeighborAFPolicy{"ipv6": {PrefixListOut: "V4"}}) {
		t.Errorf("af_policy not canonical: %+v", c.BGP.Neighbors[0].AFPolicy)
	}
	for _, bad := range []string{`,"af_policy":{"ipv5":{"prefix_list_in":"V4"}}`, `,"af_policy":{"ipv6":{"prefix_list_in":"NOPE"}}`,
		`,"af_policy":{"ipv6":{"filter_list_in":"NOPE"}}`, `,"af_policy":{"ipv6":{"route_map_out":"NOPE"}}`} {
		if _, err := parseConfig([]byte(strings.Replace(base, "%s", bad, 1))); err == nil {
			t.Errorf("accepted %s", bad)
		} else if !strings.Contains(err.Error(), "address-family") && !strings.Contains(err.Error(), "address family") {
			t.Errorf("%s: error does not name the family: %v", bad, err)
		}
	}
}

// configure terminal: the filter goes into the address family it was typed in, and
// "no" there removes it.
func TestCLIBGPAFPolicy(t *testing.T) {
	e := newE2ERig(t, afPolicyHead)
	e.mustApply(t, "router bgp 65000", "neighbor 2001:db8::2 remote-as 65002",
		"address-family ipv4 unicast", "neighbor 2001:db8::2 prefix-list V4 in", "exit-address-family",
		"address-family ipv6 unicast", "neighbor 2001:db8::2 activate", "neighbor 2001:db8::2 prefix-list V6 in", "end")
	n := afPolicyNeighbor(t, e.r.config(), "2001:db8::2")
	if n.AFPolicy["ipv4"].PrefixListIn != "V4" || n.AFPolicy["ipv6"].PrefixListIn != "V6" || n.PrefixListIn != "" {
		t.Fatalf("filters: %+v %+v\n%s", n.levelPolicy(), n.AFPolicy, e.r.runningIOS())
	}
	e.mustApply(t, "router bgp 65000", "address-family ipv6 unicast", "no neighbor 2001:db8::2 prefix-list V6 in", "end")
	n = afPolicyNeighbor(t, e.r.config(), "2001:db8::2")
	if n.AFPolicy["ipv4"].PrefixListIn != "V4" || n.AFPolicy["ipv6"].PrefixListIn != "" {
		t.Errorf("after no: %+v\n%s", n.AFPolicy, e.r.runningIOS())
	}
}

// A configuration saved by an older release (every filter under router bgp, VRF
// filters repeated in each block) loads with the filters for all families, as before.
func TestBGPAFPolicyOlderConfiguration(t *testing.T) {
	c, err := loadConfig("testdata/config-compat/v0.3.0-bgp-af-filters.cfg")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range c.BGP.Neighbors {
		if n.AFPolicy != nil {
			t.Errorf("neighbor %s: per-family filters from an old configuration: %+v", n.Address, n.AFPolicy)
		}
	}
	two := afPolicyNeighbor(t, c, "192.0.2.2")
	for _, f := range []afiSafi{famIPv4, famIPv6, famVPNv4} {
		if p := two.familyPolicy(f); p != (NeighborAFPolicy{PrefixListIn: "V4", PrefixListOut: "V6", RouteMapOut: "TAG", FilterListIn: "1"}) {
			t.Errorf("%v: %+v", f, p)
		}
	}
	three := c.BGP.effective(afPolicyNeighbor(t, c, "2001:db8::3"))
	if p := three.familyPolicy(famIPv4); p != (NeighborAFPolicy{PrefixListIn: "V6", RouteMapIn: "LP"}) {
		t.Errorf("group member: %+v", p)
	}
	if n := c.VRFs[0].BGP.Neighbors[0]; n.PrefixListIn != "V4" || n.AFPolicy != nil {
		t.Errorf("VRF neighbor: %+v %+v", n.levelPolicy(), n.AFPolicy)
	}
}
