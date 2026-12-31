package main

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const vrfGroupText = `router-id 192.0.2.1
vrf definition RED
 rd 65000:1
vrf definition BLUE
 rd 65000:2
interface eth5
 vrf forwarding RED
ip prefix-list V4 seq 5 permit 10.0.0.0/8 le 32
ipv6 prefix-list V6 seq 5 permit 2001:db8::/32 le 64
route-map RM permit 10
router bgp 65000
 bgp default ipv4-unicast
 neighbor CE peer-group
 neighbor CE remote-as 65099
 neighbor CE description default instance
 template peer-session SESS
  remote-as 65030
  timers 5 15
 exit-peer-session
 address-family ipv4 vrf RED
  neighbor CE peer-group
  neighbor CE remote-as 65010
  neighbor CE password one
  neighbor CE timers 3 9
  neighbor CE bfd
  neighbor CE update-source 10.1.0.1
  neighbor CE prefix-list V4 in
  neighbor CE capability orf prefix-list send
  neighbor CE activate
  bgp listen limit 20
  bgp listen range 10.2.0.0/24 peer-group CE
  neighbor 10.1.0.2 peer-group CE
  neighbor 10.1.0.3 peer-group CE
  neighbor 10.1.0.3 remote-as 65011
  neighbor 10.1.0.3 password two
  neighbor 10.1.0.3 route-map RM in
  neighbor 10.1.0.4 inherit peer-session SESS
  neighbor 10.1.0.5 remote-as 65012
  neighbor eth5 interface peer-group CE
 exit-address-family
 address-family ipv6 vrf RED
  neighbor CE peer-group
  neighbor CE prefix-list V6 in
  no neighbor CE activate
  neighbor 10.1.0.2 peer-group CE
  neighbor 10.1.0.3 peer-group CE
  neighbor 10.1.0.3 activate
 exit-address-family
 address-family ipv4 vrf BLUE
  neighbor CE peer-group
  neighbor CE remote-as 65020
  neighbor 10.1.0.2 peer-group CE
 exit-address-family
`

func vrfInstance(t *testing.T, c *Config, name string) *BGPConfig {
	t.Helper()
	for i := range c.VRFs {
		if c.VRFs[i].Name == name {
			return c.vrfBGPConfig(&c.VRFs[i])
		}
	}
	t.Fatalf("no vrf %s", name)
	return nil
}

func vrfEffective(t *testing.T, c *Config, vrf, addr string) NeighborConfig {
	t.Helper()
	bc := vrfInstance(t, c, vrf)
	for _, n := range bc.Neighbors {
		if n.Address == addr {
			return bc.effective(n)
		}
	}
	t.Fatalf("vrf %s has no neighbor %s", vrf, addr)
	return NeighborConfig{}
}

func TestVRFGroupInheritance(t *testing.T) {
	c := mustParse(t, vrfGroupText)
	a := vrfEffective(t, c, "RED", "10.1.0.2")
	if a.RemoteAS != 65010 || a.Password != "one" || a.HoldTime != 9 || !a.BFD || a.LocalAddress != "10.1.0.1" || a.Description != "" {
		t.Errorf("member: %+v", a)
	}
	if !slices.Equal(a.Families, []string{"ipv4"}) {
		t.Errorf("the group is off in ipv6, its member is in %v", a.Families)
	}
	if a.AFPolicy["ipv4"].PrefixListIn != "V4" || a.AFPolicy["ipv6"].PrefixListIn != "V6" || a.PrefixListIn != "" || a.AFOptions["ipv4"].ORF != "send" {
		t.Errorf("filters: %+v %+v", a.AFPolicy, a.AFOptions)
	}
	b := vrfEffective(t, c, "RED", "10.1.0.3")
	if b.RemoteAS != 65011 || b.Password != "two" || !b.BFD || !slices.Equal(b.Families, []string{"ipv4", "ipv6"}) {
		t.Errorf("own settings and activation: %+v", b)
	}
	if n := vrfEffective(t, c, "RED", "10.1.0.4"); n.RemoteAS != 65030 || n.HoldTime != 15 {
		t.Errorf("template: %+v", n)
	}
	if n := vrfEffective(t, c, "RED", "10.1.0.5"); n.Password != "" || n.BFD {
		t.Errorf("no member: %+v", n)
	}
	if n := vrfEffective(t, c, "RED", "eth5"); n.RemoteAS != 65010 || !n.Interface {
		t.Errorf("unnumbered: %+v", n)
	}
	if n := vrfEffective(t, c, "BLUE", "10.1.0.2"); n.RemoteAS != 65020 || n.Password != "" {
		t.Errorf("the group of another VRF: %+v", n)
	}
	if g := c.BGP.PeerGroups["CE"]; g.RemoteAS != 65099 || g.Password != "" {
		t.Errorf("the group of the default instance: %+v", g)
	}
	bc := vrfInstance(t, c, "RED")
	d, ok := bc.dynamicNeighbor(ip("10.2.0.9"), func(ListenRange) int { return 19 })
	if !ok || d.RemoteAS != 65010 || !slices.Equal(d.Families, []string{"ipv4"}) || !d.Passive {
		t.Errorf("dynamic: %+v %v", d, ok)
	}
	if _, ok := bc.dynamicNeighbor(ip("10.2.0.9"), func(ListenRange) int { return 20 }); ok {
		t.Error("over the limit")
	}
	if !needBFD(c) {
		t.Error("BFD only in a group of a VRF")
	}
	if w := vrfGroupWarnings(c); len(w) != 0 {
		t.Error(w)
	}
}

// The text, the JSON and what they mean survive any number of round trips.
func TestVRFGroupRoundTrip(t *testing.T) {
	c := mustParse(t, vrfGroupText)
	text := renderIOS(c)
	c2 := mustParse(t, text)
	if again := renderIOS(c2); again != text {
		t.Fatalf("text changed:\n%s\n---\n%s", text, again)
	}
	j, _ := json.Marshal(c)
	c3, err := parseConfig(j)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []*Config{c2, c3} {
		if !jsonEqual(c, x) {
			a, _ := json.Marshal(c.VRFs)
			b, _ := json.Marshal(x.VRFs)
			t.Fatalf("configuration changed:\n%s\n%s", a, b)
		}
		for _, v := range []string{"RED", "BLUE"} {
			if !jsonEqual(vrfInstance(t, c, v), vrfInstance(t, x, v)) {
				t.Fatalf("instance %s changed", v)
			}
		}
	}
	for _, l := range []string{"  neighbor 10.1.0.2 peer-group CE\n", "  bgp listen limit 20\n  bgp listen range 10.2.0.0/24 peer-group CE\n",
		"  neighbor eth5 interface peer-group CE\n", "  no neighbor CE activate\n", "  neighbor 10.1.0.4 inherit peer-session SESS\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
	// JSON without activation lists: both families, following the group
	c4, err := parseConfig([]byte(`{"router_id":"192.0.2.1","bgp":{"asn":65000},"vrfs":[{"name":"RED","bgp":{
		"peer_groups":{"G":{"remote_as":65010,"families":["ipv4"],"deactivated_families":["ipv6"],"prefix_list_in":""}},
		"neighbors":[{"address":"10.1.0.2","peer_group":"G"}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if n := vrfEffective(t, c4, "RED", "10.1.0.2"); !slices.Equal(n.Families, []string{"ipv4"}) {
		t.Errorf("JSON member: %v", n.Families)
	}
	if text := renderIOS(c4); renderIOS(mustParse(t, text)) != text {
		t.Error("JSON member changed as text")
	}
}

// Every setting of a neighbor reaches a member in a VRF just as in the default instance.
func TestVRFGroupInheritsLikeTheDefaultInstance(t *testing.T) {
	for _, line := range []string{"password x", "timers 3 9", "local-as 65100", "ebgp-multihop 3", "ttl-security hops 2", "tcp-ao hmac-sha-1-96 1 2 key",
		"update-source 10.1.0.1", "shutdown", "description text", "port 1179", "transport connection-mode passive", "bfd", "maximum-prefix 10", "allowas-in 2",
		"as-override", "remove-private-as", "next-hop-self", "default-originate", "addpath-tx-all-paths", "addpath-rx", "weight 5", "soft-reconfiguration inbound",
		"send-community both", "local-role customer", "slow-peer detection", "graceful-restart-disable", "capability extended-nexthop", "route-server-client",
		"disable-connected-check", "advertise-map RM exist-map RM", "next-hop-unchanged"} {
		g := "  neighbor G peer-group\n  neighbor G remote-as 65010\n  neighbor G " + line + "\n  neighbor 10.1.0.2 peer-group G\n"
		c, err := parseIOS("router-id 192.0.2.1\nvrf definition RED\nroute-map RM permit 10\nrouter bgp 65000\n bgp default ipv4-unicast\n" +
			strings.ReplaceAll(g, "  neighbor", " neighbor") + " address-family ipv4 vrf RED\n" + g)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			continue
		}
		def := c.BGP.effective(c.BGP.Neighbors[0])
		if vrf := vrfEffective(t, c, "RED", "10.1.0.2"); !reflect.DeepEqual(def, vrf) {
			t.Errorf("%s: %+v\n%+v", line, def, vrf)
		}
	}
}

func TestVRFGroupKeys(t *testing.T) {
	c := mustParse(t, vrfGroupText)
	b, err := newBGP(vrfInstance(t, c, "RED"), ip("192.0.2.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := b.wantKeys()
	for p, k := range map[string]string{"10.1.0.2/32": "one", "10.1.0.3/32": "two", "10.2.0.0/24": "one"} {
		if got[pfx(p)] != md5Key(k) {
			t.Errorf("%s: %+v", p, got[pfx(p)])
		}
	}
	if len(got) != 3 || b.rangeKey(ip("10.2.0.7")) != md5Key("one") {
		t.Errorf("keys %v", got)
	}
	// a range of the VRF comes before a neighbor of the default instance with that address
	g, err := newBGP(&BGPConfig{ASN: 65000, Neighbors: []NeighborConfig{{Address: "10.2.0.7", RemoteAS: 1}, {Address: "10.3.0.7", RemoteAS: 1}}}, ip("192.0.2.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	b.listenVia = g
	if owner, p := b.vrfPeer(ip("10.2.0.7")); owner != b || p != nil {
		t.Error("the default instance took a connection from the VRF's range")
	}
	if owner, p := b.vrfPeer(ip("10.3.0.7")); owner != g || p == nil {
		t.Error("a neighbor of the default instance reached through the VRF")
	}
}

func TestVRFGroupErrors(t *testing.T) {
	head := "router-id 192.0.2.1\nvrf definition RED\nrouter bgp 65000\n address-family ipv4 vrf RED\n"
	for text, want := range map[string]string{
		"  neighbor 10.1.0.2 peer-group G\n":                                                                                                  "remote-as",
		"  neighbor G peer-group\n  neighbor 10.1.0.2 peer-group G\n":                                                                         "remote-as",
		"  bgp listen range 10.2.0.0/24 peer-group G\n":                                                                                       "not defined in this VRF",
		"  neighbor G peer-group\n  bgp listen range 10.2.0.0/24 peer-group G\n":                                                              "needs a remote-as",
		"  neighbor G remote-as 1\n  bgp listen range 2001:db8::/64 peer-group G\n":                                                           "does not belong",
		"  neighbor G remote-as 1\n  neighbor G tcp-ao hmac-sha-1-96 1 1 k\n  bgp listen range 10.2.0.0/24 peer-group G\n":                    "static peer",
		"  neighbor G remote-as 1\n  neighbor G prefix-list NONE in\n":                                                                        "NONE",
		"  neighbor G remote-as 1\n  neighbor G ebgp-multihop 2\n  neighbor 10.1.0.2 peer-group G\n  neighbor 10.1.0.2 ttl-security hops 1\n": "mutually exclusive",
		"  neighbor G remote-as 1\n  neighbor G peer-group H\n":                                                                               "cannot join another",
	} {
		if _, err := parseIOS(head + text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"192.0.2.1","bgp":{"asn":65000,"neighbors":[{"address":"10.0.0.2","remote_as":1,"inherited_families":["ipv4"]}]}}`)); err == nil {
		t.Error("inherited_families outside of a VRF")
	}
}

// Older releases accepted the line and ignored it: the neighbor keeps running as it did, the
// line stays, and there is a warning.
func TestVRFGroupUndefined(t *testing.T) {
	text := "router-id 192.0.2.1\nvrf definition RED\nrouter bgp 65000\n bgp default ipv4-unicast\n neighbor G peer-group\n neighbor G password x\n" +
		" address-family ipv4 vrf RED\n  neighbor 10.1.0.2 remote-as 65010\n  neighbor 10.1.0.2 peer-group G\n  neighbor 10.1.0.2 activate\n" +
		"  neighbor 10.1.0.3 remote-as 65010\n  neighbor 10.1.0.3 peer-group NONE\n"
	c := mustParse(t, text)
	if n := vrfEffective(t, c, "RED", "10.1.0.2"); n.Password != "" || n.PeerGroup != "" || !slices.Equal(n.Families, []string{"ipv4"}) {
		t.Errorf("%+v", n)
	}
	w := vrfGroupWarnings(c)
	if len(w) != 2 || !strings.Contains(w[0], "outside of the VRF") || strings.Contains(w[1], "outside of the VRF") {
		t.Errorf("warnings %q", w)
	}
	if !strings.Contains(renderIOS(c), "  neighbor 10.1.0.2 peer-group G\n") {
		t.Error("the line is lost")
	}
	if got := vrfGroupNotes(parseCfgTree(renderIOS(c))); !slices.Equal(got, w) {
		t.Errorf("notes %q\nwarnings %q", got, w)
	}
	// templates that JSON named and nothing read
	c, err := parseConfig([]byte(`{"router_id":"192.0.2.1","bgp":{"asn":65000},"vrfs":[{"name":"RED","bgp":{"neighbors":[
		{"address":"10.1.0.2","remote_as":65010,"inherit_peer_session":"S"}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if w := vrfGroupWarnings(c); len(w) != 1 || !strings.Contains(w[0], `"S" is not defined`) {
		t.Errorf("warnings %q", w)
	}
	// a neighbor of an undefined group is no member: its templates count
	c = mustParse(t, "router-id 192.0.2.1\nvrf definition RED\nrouter bgp 65000\n template peer-session S\n  description from-s\n"+
		" address-family ipv4 vrf RED\n  neighbor 10.1.0.2 remote-as 65010\n  neighbor 10.1.0.2 peer-group NONE\n  neighbor 10.1.0.2 inherit peer-session S\n")
	if w := vrfGroupWarnings(c); len(w) != 1 || !strings.Contains(w[0], "peer-group NONE") {
		t.Errorf("warnings %q", w)
	}
	if n := vrfEffective(t, c, "RED", "10.1.0.2"); n.Description != "from-s" {
		t.Errorf("%+v", n)
	}
}

// vrfBlock is one address-family block of the running configuration.
func vrfBlock(g *modelRig, head string) string {
	_, rest, _ := strings.Cut(renderIOS(g.r.config()), " "+head+"\n")
	b, _, _ := strings.Cut(rest, " exit-address-family\n")
	return b
}

func TestVRFGroupSession(t *testing.T) {
	base := "router-id 192.0.2.1\nvrf definition RED\nrouter bgp 65000\n bgp default ipv4-unicast\n neighbor G peer-group\n neighbor G remote-as 65099\n"
	g := newModelRig(t, base, "eth5")
	v4 := []string{"router bgp 65000", "address-family ipv4 vrf RED"}
	v6 := []string{"router bgp 65000", "address-family ipv6 vrf RED"}
	in := func(block []string, lines ...string) string {
		return g.session(t, slices.Concat(block, lines, []string{"end"})...)
	}
	if out := in(v4, "neighbor 10.1.0.9 remote-as 65010", "neighbor 10.1.0.9 peer-group G"); !strings.Contains(out, "% Warning: vrf RED: neighbor 10.1.0.9 names peer-group G") {
		t.Errorf("no warning:\n%s", out)
	}
	in(v4, "no neighbor 10.1.0.9 peer-group G", "no neighbor 10.1.0.9")
	for _, b := range [][]string{v4, v6} {
		if bad := refusals(in(b, "neighbor G peer-group", "neighbor G remote-as 65010", "neighbor G password one", "neighbor 10.1.0.2 peer-group G",
			"neighbor 10.1.0.3 remote-as 65011", "neighbor 10.1.0.3 peer-group G")); len(bad) > 0 {
			t.Fatal(bad)
		}
	}
	// a setting of the group typed in one block replaces it in both
	in(v4, "neighbor G timers 5 15")
	in(v6, "neighbor G timers 3 9")
	in(v4, "neighbor G timers 7 21", "neighbor G password two")
	if n := vrfEffective(t, g.r.config(), "RED", "10.1.0.2"); n.HoldTime != 21 || n.Password != "two" {
		t.Errorf("typed in the ipv4 block: hold %d, password %q", n.HoldTime, n.Password)
	}
	in(v6, "no neighbor G timers")
	if n := vrfEffective(t, g.r.config(), "RED", "10.1.0.2"); n.HoldTime != 0 {
		t.Errorf("hold %d after no", n.HoldTime)
	}
	// a member's own AS goes, the group's counts
	in(v4, "no neighbor 10.1.0.3 remote-as")
	if n := vrfEffective(t, g.r.config(), "RED", "10.1.0.3"); n.RemoteAS != 65010 || len(n.Families) != 2 {
		t.Errorf("AS %d in %v", n.RemoteAS, n.Families)
	}
	// the group of the default instance goes, the VRF's stays
	if bad := refusals(g.session(t, "router bgp 65000", "no neighbor G peer-group", "end")); len(bad) > 0 {
		t.Fatal(bad)
	}
	if c := g.r.config(); len(c.BGP.PeerGroups) != 0 || len(c.VRFs[0].BGP.PeerGroups) != 1 || len(c.VRFs[0].BGP.Neighbors) != 2 {
		t.Fatalf("groups %v, vrf %+v", c.BGP.PeerGroups, c.VRFs[0].BGP)
	}
	// the VRF's group goes from both blocks, with the members that had nothing else
	in(v4, "neighbor 10.1.0.3 remote-as 65011", "neighbor eth5 interface remote-as 65012", "neighbor eth5 peer-group G", "bgp listen range 10.2.0.0/24 peer-group G")
	in(v6, "neighbor 10.1.0.3 remote-as 65011")
	if bad := refusals(in(v4, "no neighbor G peer-group")); len(bad) > 0 {
		t.Fatal(bad)
	}
	c := g.r.config()
	if text := vrfBlock(g, "address-family ipv4 vrf RED") + vrfBlock(g, "address-family ipv6 vrf RED"); strings.Contains(text, "G") || strings.Contains(text, "10.1.0.2") {
		t.Errorf("left:\n%s", text)
	}
	if n := vrfEffective(t, c, "RED", "10.1.0.3"); n.RemoteAS != 65011 || len(n.Families) != 2 {
		t.Errorf("%+v", n)
	}
}

// A change of the group reaches the running members, and resets only what the default
// instance resets.
func TestVRFGroupReconfigure(t *testing.T) {
	text := func(group string) *BGPConfig {
		return vrfInstance(t, mustParse(t, "router-id 192.0.2.1\nvrf definition RED\nip prefix-list P seq 5 permit 10.0.0.0/8\nrouter bgp 65000\n address-family ipv4 vrf RED\n"+
			"  neighbor G remote-as 65010\n"+group+"  neighbor 10.1.0.2 peer-group G\n"), "RED")
	}
	b, err := newBGP(text("  neighbor G timers 3 9\n"), ip("192.0.2.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	b.vrf = "RED"
	p := b.peerAt(ip("10.1.0.2"))
	next := text("  neighbor G timers 3 9\n  neighbor G prefix-list P in\n  neighbor G description new\n  neighbor G next-hop-self\n")
	if why := bgpRestartReason(b.cfg, next); why != "" {
		t.Fatal(why)
	}
	if err := b.reconfigure(next, b.pol, false); err != nil {
		t.Fatal(err)
	}
	if b.peerAt(ip("10.1.0.2")) != p || p.cfg.AFPolicy["ipv4"].PrefixListIn != "P" || !p.cfg.NextHopSelf {
		t.Errorf("policy of the group: the same neighbor %v, %+v", b.peerAt(ip("10.1.0.2")) == p, p.cfg)
	}
	if err := b.reconfigure(text("  neighbor G password x\n"), b.pol, false); err != nil {
		t.Fatal(err)
	}
	if q := b.peerAt(ip("10.1.0.2")); q.cfg.Password != "x" || b.wantKeys()[netip.MustParsePrefix("10.1.0.2/32")] != md5Key("x") {
		t.Error("password of the group")
	}
}

func TestVRFGroupFirewall(t *testing.T) {
	c := mustParse(t, "router-id 192.0.2.1\nvrf definition RED\nrouter bgp 65000\n bgp default ipv4-unicast\n address-family ipv4 vrf RED\n  neighbor G remote-as 65010\n  neighbor G bfd\n"+
		"  neighbor 10.1.0.2 peer-group G\n  bgp listen range 10.2.0.0/24 peer-group G\n")
	a := &allowList{c: c, seen: map[string]bool{}}
	a.bgp()
	got := strings.Join(a.lines, "\n")
	for _, want := range []string{"saddr 10.1.0.2/32 tcp dport 179", "saddr 10.1.0.2/32 udp dport { 3784, 3785, 4784 }", "saddr 10.2.0.0/24 tcp dport 179"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
}

func TestVRFGroupShow(t *testing.T) {
	c := mustParse(t, vrfGroupText)
	var out strings.Builder
	ctx := &cliCtx{out: &out}
	printBGPPeerGroups(ctx, vrfInstance(t, c, "RED"), []BGPNeighborStatus{{Address: "10.1.0.2", PeerGroup: "CE", State: "Established"},
		{Address: "10.2.0.8", PeerGroup: "CE", State: "Established"}}, nil)
	wantLines(t, out.String(), "BGP peer-group is CE, remote AS 65010", "Address families: IPv4 Unicast", "Listen range: 10.2.0.0/24", "10.1.0.2", "Established, dynamic", "eth5")
	out.Reset()
	printBGPPeerGroups(ctx, c.BGP, nil, []string{"NO"})
	wantLines(t, out.String(), "% No peer-group NO")
}
