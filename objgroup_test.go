package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const ogIOS = `router-id 1.1.1.1
object-group network SERVERS
 description web servers
 host 192.0.2.10
 192.0.2.64 255.255.255.192
 range 192.0.2.200 192.0.2.203
 host 2001:db8::10
 2001:db8:1::/64
 group-object MORE
object-group network MORE
 10.9.0.0 255.255.0.0
object-group service WEB
 tcp eq 80
 tcp eq 443
 udp source range 1000 2000 eq 53
 tcp-udp range 8000 8010
 icmp echo
 icmpv6 echo-request
 gre
 group-object DNS
object-group service DNS
 udp eq 53
object-group mac PRINTERS
 0011.2233.4455
 aa:bb:cc:dd:ee:ff
object-group interface INSIDE
 interface eth1
 interface eth2
ip access-list extended IN
 permit object-group WEB any object-group SERVERS
 permit tcp object-group MORE any eq 22
 deny ip any any
ipv6 access-list IN6
 permit object-group WEB any object-group SERVERS
interface eth0
 ip access-group IN in
 ipv6 traffic-filter IN6 in
`

func TestObjectGroupIOSRoundTrip(t *testing.T) {
	c := aclConfig(t, ogIOS)
	if len(c.ObjectGroups) != 6 {
		t.Fatalf("groups %+v", c.ObjectGroups)
	}
	out := renderIOS(c)
	wantLines(t, out, "object-group network SERVERS", " description web servers", " host 192.0.2.10",
		" 192.0.2.64 255.255.255.192", " range 192.0.2.200 192.0.2.203", " host 2001:db8::10", " 2001:db8:1::/64",
		" group-object MORE", "object-group service WEB", " tcp eq 80", " udp source range 1000 2000 eq 53",
		" tcp-udp range 8000 8010", " icmp echo", " icmpv6 echo-request", " gre", "object-group mac PRINTERS",
		" 0011.2233.4455", " aabb.ccdd.eeff", " interface eth1", " permit object-group WEB any object-group SERVERS",
		" permit tcp object-group MORE any eq 22")
	d, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !reflect.DeepEqual(c.ObjectGroups, d.ObjectGroups) || !reflect.DeepEqual(c.Firewall.ExtAccessLists, d.Firewall.ExtAccessLists) {
		t.Errorf("round trip differs:\n%s\n%s", out, renderIOS(d))
	}
	if renderIOS(d) != out {
		t.Errorf("render not stable")
	}
}

func TestObjectGroupResolve(t *testing.T) {
	c := aclConfig(t, ogIOS)
	ogs, err := c.objGroups()
	if err != nil {
		t.Fatal(err)
	}
	n, err := ogs.Network("SERVERS")
	if err != nil {
		t.Fatal(err)
	}
	for a, want := range map[string]bool{"192.0.2.10": true, "192.0.2.11": false, "192.0.2.100": true, "192.0.2.202": true,
		"192.0.2.204": false, "10.9.4.4": true, "2001:db8::10": true, "2001:db8:1::99": true, "2001:db8:2::1": false} {
		if got := n.Contains(netip.MustParseAddr(a)); got != want {
			t.Errorf("SERVERS contains %s: %v", a, got)
		}
	}
	s, _ := ogs.Service("WEB")
	cases := []struct {
		v6                 bool
		proto, sp, dp, typ int
		want               bool
	}{
		{false, 6, 5000, 80, -1, true},
		{false, 6, 5000, 81, -1, false},
		{false, 17, 1500, 53, -1, true}, // through the source-port entry and DNS
		{false, 17, 999, 53, -1, true},  // DNS (nested) has no source port
		{false, 17, 999, 8005, -1, true},
		{false, 1, -1, -1, 8, true},
		{false, 1, -1, -1, 0, false},
		{true, 58, -1, -1, 128, true},
		{true, 1, -1, -1, 8, false}, // icmp is IPv4 only
		{false, 47, -1, -1, -1, true},
	}
	for _, k := range cases {
		if got := s.Match(k.v6, k.proto, k.sp, k.dp, k.typ); got != k.want {
			t.Errorf("WEB %+v: %v", k, got)
		}
	}
	if ifs, _ := ogs.Interfaces("INSIDE"); !reflect.DeepEqual(ifs, []string{"eth1", "eth2"}) {
		t.Errorf("INSIDE %v", ifs)
	}
	if m, _ := ogs.MACs("PRINTERS"); len(m) != 2 {
		t.Errorf("PRINTERS %v", m)
	}
	if _, err := ogs.Network("WEB"); err == nil || !strings.Contains(err.Error(), "service group") {
		t.Errorf("wrong type: %v", err)
	}
	if _, err := ogs.Network("NOPE"); err == nil {
		t.Errorf("missing group resolved")
	}
	// nftables
	m, _ := ogs.NftAddrMatch("SERVERS", "daddr", true)
	if m != "ip6 daddr @og6_SERVERS" {
		t.Errorf("match %q", m)
	}
	alts, _ := ogs.NftServiceMatches("WEB", false)
	for _, want := range []string{"tcp dport 80", "udp sport 1000-2000 udp dport 53", "tcp dport 8000-8010", "udp dport 8000-8010", "icmp type 8", "meta l4proto 47"} {
		if !strings.Contains(strings.Join(alts, "|"), want) {
			t.Errorf("service alternatives %q lack %q", alts, want)
		}
	}
	var b strings.Builder
	ogs.NftDecls(func(f string, a ...any) { b.WriteString(fmt.Sprintf(f, a...) + "\n") }, []string{"SERVERS", "PRINTERS", "INSIDE", "WEB"}, "inet")
	for _, want := range []string{"set og4_SERVERS {", "type ipv4_addr;", "flags interval;", "192.0.2.10", "192.0.2.64/26",
		"192.0.2.200-192.0.2.203", "10.9.0.0/16", "set og6_SERVERS {", "2001:db8:1::/64", "set ogmac_PRINTERS {",
		"00:11:22:33:44:55", "set ogif_INSIDE {", `"eth1", "eth2"`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("declarations lack %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	ogs.NftDecls(func(f string, a ...any) { b.WriteString(fmt.Sprintf(f, a...) + "\n") }, []string{"SERVERS"}, "ip")
	if strings.Contains(b.String(), "og6_") {
		t.Errorf("ip table got an IPv6 set:\n%s", b.String())
	}
}

func TestObjectGroupErrors(t *testing.T) {
	for text, want := range map[string]string{
		"object-group network A\n group-object B\nobject-group network B\n group-object A\n":                 "loop",
		"object-group network A\n group-object A\n":                                                          "loop",
		"object-group network A\n group-object S\nobject-group service S\n tcp eq 1\n":                       "is a service group",
		"object-group network A\n group-object NOPE\n":                                                       "not configured",
		"object-group network A\n range 10.0.0.9 10.0.0.1\n":                                                 "ends before",
		"object-group network A\n range 10.0.0.1 2001:db8::1\n":                                              "Invalid input",
		"object-group network A\nobject-group service A\n":                                                   "already a network group",
		"ip access-list extended X\n permit tcp object-group NOPE any\n":                                     "not configured",
		"object-group service S\n tcp eq 1\nip access-list extended X\n permit ip object-group S any\n":      "service group",
		"object-group network N\n host 1.1.1.1\nip access-list extended X\n permit object-group N any any\n": "network group",
		"object-group network A\n 10.0.0.0 255.0.255.0\n":                                                    "mask",
	} {
		_, err := parseIOS("router-id 1.1.1.1\n" + text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
	// JSON entries are checked as strictly
	for _, g := range []ObjectGroup{
		{Name: "bad name!", Type: "network"},
		{Name: "A", Type: "other"},
		{Name: "A", Type: "network", Entries: []ObjEntry{{Address: "10.0.0.1", Range: "1.1.1.1-1.1.1.2"}}},
		{Name: "A", Type: "network", Entries: []ObjEntry{{Protocol: "tcp"}}},
		{Name: "A", Type: "service", Entries: []ObjEntry{{Protocol: "tcp", Port: "eq 70000"}}},
		{Name: "A", Type: "service", Entries: []ObjEntry{{Protocol: "gre", Port: "eq 1"}}},
		{Name: "A", Type: "service", Entries: []ObjEntry{{Protocol: "bogus"}}},
		{Name: "A", Type: "mac", Entries: []ObjEntry{{MAC: "zz"}}},
		{Name: "A", Type: "interface", Entries: []ObjEntry{{Interface: "a b"}}},
		{Name: "A", Type: "network", Entries: []ObjEntry{{Address: "::ffff:1.2.3.4"}}},
		{Name: "A", Type: "network", Entries: []ObjEntry{{}}},
	} {
		if _, err := buildObjectGroups([]ObjectGroup{g}); err == nil {
			t.Errorf("%+v accepted", g)
		}
	}
	if _, err := buildObjectGroups([]ObjectGroup{{Name: "A", Type: "mac"}, {Name: "A", Type: "mac"}}); err == nil {
		t.Errorf("duplicate accepted")
	}
}

func TestObjectGroupACLCompiles(t *testing.T) {
	c := aclConfig(t, ogIOS)
	script, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"set og4_SERVERS {", "set og4_MORE {", "ip daddr @og4_SERVERS tcp dport 80 counter accept",
		"ip daddr @og4_SERVERS icmp type 8 counter accept", "ip6 daddr @og6_SERVERS icmpv6 type 128 counter accept",
		"ip saddr @og4_MORE tcp dport 22 counter accept"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "ip6 daddr @og6_SERVERS icmp type 8") {
		t.Errorf("IPv4 ICMP in the IPv6 list:\n%s", script)
	}
	// the reference semantics follow the groups
	pol, err := buildFWPolicy(c.Firewall, nil)
	if err != nil {
		t.Fatal(err)
	}
	prog := pol.binding("eth0", false, false).Prog
	pkt := func(src, dst string, proto, dp int) aclPkt {
		return aclPkt{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: proto, SPort: 40000, DPort: dp, ICMPType: -1, ICMPCode: -1}
	}
	for _, k := range []struct {
		p    aclPkt
		want bool
	}{
		{pkt("8.8.8.8", "192.0.2.10", 6, 443), true},
		{pkt("8.8.8.8", "192.0.2.11", 6, 443), false},
		{pkt("10.9.1.1", "8.8.8.8", 6, 22), true},
		{pkt("10.8.1.1", "8.8.8.8", 6, 22), false},
	} {
		if _, ok := prog.eval(k.p); ok != k.want {
			t.Errorf("%+v: %v", k.p, ok)
		}
	}
	// a changed group changes the ruleset, so the firewall unit reloads
	c2 := aclConfig(t, strings.Replace(ogIOS, " host 192.0.2.10\n", " host 192.0.2.12\n", 1))
	if s1, s2 := firewallSpec(c), firewallSpec(c2); reflect.DeepEqual(s1, s2) {
		t.Errorf("a group change left the firewall spec unchanged")
	}
}

func TestRangePrefixes(t *testing.T) {
	got := rangePrefixes(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.6"))
	want := []string{"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range got {
		if got[i].String() != want[i] {
			t.Errorf("%v", got)
		}
	}
	if p := rangePrefixes(netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")); len(p) != 1 || p[0].Bits() != 0 {
		t.Errorf("full range %v", p)
	}
}
