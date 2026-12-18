package main

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const zbfIOS = `router-id 1.1.1.1
interface eth0
 ip address 203.0.113.1/24
 zone-member security OUTSIDE
 ip verify unicast source reachable-via any allow-default
 ipv6 verify unicast source reachable-via rx allow-default
 firewall drop-bogons
interface eth1
 ip address 10.1.0.1/24
 zone-member security INSIDE
interface eth2
 ip address 10.2.0.1/24
 zone-member security INSIDE
interface eth3
 ip address 10.3.0.1/24
 zone-member security DMZ
interface eth4
 ip address 10.4.0.1/24
zone security INSIDE
 description the LAN
zone security OUTSIDE
zone security DMZ
ip access-list extended WEB-SERVERS
 permit tcp any host 10.3.0.10 eq 443
 deny tcp any any eq 80
 permit tcp any 10.3.0.0 0.0.0.255
ipv6 access-list WEB-SERVERS
 permit tcp any host 2001:db8:3::10 eq 443
parameter-map type inspect LIMITS
 sessions maximum 100
class-map type inspect match-any OUT-PROTOS
 match protocol tcp
 match protocol udp
 match protocol icmp
class-map type inspect match-all WEB
 match access-group name WEB-SERVERS
 match protocol tcp
class-map type inspect match-any NOISE
 match protocol telnet
policy-map type inspect IN-OUT
 class type inspect NOISE
  reject tcp-reset log
 class type inspect OUT-PROTOS
  police rate 8000000 burst 100000
  inspect LIMITS
 class class-default
  drop log
policy-map type inspect TO-DMZ
 class type inspect WEB
  inspect
policy-map type inspect TO-ROUTER
 class type inspect OUT-PROTOS
  police rate 100 pps burst 10
  pass
zone-pair security IN-OUT source INSIDE destination OUTSIDE
 service-policy type inspect IN-OUT
zone-pair security OUT-DMZ source OUTSIDE destination DMZ
 service-policy type inspect TO-DMZ
zone-pair security OUT-SELF source OUTSIDE destination self
 service-policy type inspect TO-ROUTER
zone-pair security DMZ-OUT source DMZ destination OUTSIDE
`

func TestZoneIOSRoundTrip(t *testing.T) {
	c := aclConfig(t, zbfIOS)
	z := c.Firewall.Zones
	if z == nil || len(z.Zones) != 3 || len(z.ClassMaps) != 3 || len(z.PolicyMaps) != 3 || len(z.ZonePairs) != 4 {
		t.Fatalf("%+v", z)
	}
	if !reflect.DeepEqual(z.zone("INSIDE").Members, []string{"eth1", "eth2"}) || z.zone("INSIDE").Description != "the LAN" {
		t.Errorf("INSIDE %+v", z.zone("INSIDE"))
	}
	pm := z.policyMap("IN-OUT")
	if pm.Classes[0].Action != "reject" || pm.Classes[0].Reject != "tcp-reset" || !pm.Classes[0].Log ||
		pm.Classes[1].ParamMap != "LIMITS" || pm.Classes[1].Police.Rate != 8000000 || pm.Default.Action != "drop" || !pm.Default.Log {
		t.Errorf("IN-OUT %+v", pm)
	}
	if p := z.policyMap("TO-ROUTER").Classes[0].Police; p == nil || !p.PPS || p.Burst != 10 {
		t.Errorf("TO-ROUTER police %+v", p)
	}
	if len(c.Firewall.VerifyUnicast) != 2 || c.Firewall.VerifyUnicast[1].Mode != "rx" || !c.Firewall.VerifyUnicast[1].IPv6 ||
		!reflect.DeepEqual(c.Firewall.DropBogons, []string{"eth0"}) {
		t.Errorf("rpf %+v %+v", c.Firewall.VerifyUnicast, c.Firewall.DropBogons)
	}
	out := renderIOS(c)
	wantLines(t, out, " zone-member security OUTSIDE", " ip verify unicast source reachable-via any allow-default",
		" ipv6 verify unicast source reachable-via rx allow-default", " firewall drop-bogons", "zone security INSIDE",
		" description the LAN", "parameter-map type inspect LIMITS", " sessions maximum 100",
		"class-map type inspect match-any OUT-PROTOS", " match protocol icmp", "class-map type inspect match-all WEB",
		" match access-group name WEB-SERVERS", "policy-map type inspect IN-OUT", " class type inspect NOISE",
		"  reject tcp-reset log", "  police rate 8000000 burst 100000", "  inspect LIMITS", " class class-default", "  drop log",
		"  police rate 100 pps burst 10", "  pass", "zone-pair security OUT-SELF source OUTSIDE destination self",
		" service-policy type inspect TO-ROUTER", "zone-pair security DMZ-OUT source DMZ destination OUTSIDE")
	d, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !reflect.DeepEqual(c, d) {
		t.Errorf("round trip differs:\n%s\n%s", out, renderIOS(d))
	}
}

func TestZoneNftables(t *testing.T) {
	c := aclConfig(t, zbfIOS)
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, s,
		"  chain zbf_fwd {",
		`    iifname vmap { "eth0" : goto zf_OUTSIDE, "eth1" : goto zf_INSIDE, "eth2" : goto zf_INSIDE, "eth3" : goto zf_DMZ }`,
		`    oifname { "eth0", "eth1", "eth2", "eth3" } counter drop comment "no zone to a zone"`,
		"  chain zf_INSIDE {",
		`    oifname vmap { "eth0" : goto zp_IN_2dOUT, "eth1" : accept, "eth2" : accept, "eth3" : drop }`,
		`    counter drop comment "zone INSIDE to no zone"`,
		"  chain zp_IN_2dOUT {",
		"    meta nfproto ipv4 tcp dport 23 goto zp_IN_2dOUT_c0",
		"    meta nfproto ipv4 meta l4proto tcp goto zp_IN_2dOUT_c1",
		"    meta nfproto ipv6 meta l4proto ipv6-icmp goto zp_IN_2dOUT_c1",
		"    goto zp_IN_2dOUT_c2",
		`    meta l4proto tcp log prefix "zbf IN-OUT NOISE reject: " counter reject with tcp reset comment "zone-pair IN-OUT class NOISE"`,
		`    log prefix "zbf IN-OUT NOISE reject: " counter reject with icmpx type port-unreachable comment "zone-pair IN-OUT class NOISE/2"`,
		`    limit rate over 1000000 bytes/second burst 100000 bytes counter drop comment "zone-pair IN-OUT class OUT-PROTOS police"`,
		`    ct state new ct count over 100 counter drop comment "zone-pair IN-OUT class OUT-PROTOS sessions"`,
		`    counter accept comment "zone-pair IN-OUT class OUT-PROTOS"`,
		`    log prefix "zbf IN-OUT class-default drop: " counter drop comment "zone-pair IN-OUT class class-default"`,
		// match-all of an access list and tcp: the list's chain, permits restricted to tcp
		"    meta nfproto ipv4 jump zp_OUT_2dDMZ_a0", "    meta nfproto ipv6 jump zp_OUT_2dDMZ_a1",
		"    ip daddr 10.3.0.10 tcp dport 443 goto zp_OUT_2dDMZ_c0", "    ip daddr 10.3.0.0/24 meta l4proto 6 goto zp_OUT_2dDMZ_c0", "    tcp dport 80 return",
		// a zone-pair without a policy drops
		`    counter drop comment "zone-pair DMZ-OUT class class-default"`,
		// self
		"  chain zbf_in {", `    iifname vmap { "eth0" : goto zp_OUT_2dSELF }`,
		`    limit rate over 100/second burst 10 packets counter drop comment "zone-pair OUT-SELF class OUT-PROTOS police"`,
		"jump zbf_in", "jump zbf_fwd",
		// reverse path and bogons
		"  chain rpf {", "    type filter hook prerouting priority raw - 10; policy accept;",
		"table ip bgprouter_rpf {", "table ip6 bgprouter_rpf {",
		`    iifname "eth0" ip saddr != 0.0.0.0 fib saddr oif missing counter drop comment "verify unicast ip eth0"`,
		`    iifname "eth0" ip6 saddr != :: fib saddr . iif oif missing counter drop comment "verify unicast ipv6 eth0"`,
		`    iifname "eth0" ip saddr { 0.0.0.0/8, 10.0.0.0/8,`,
	)
	// state: replies and related are accepted before the policy, the original
	// direction is checked again
	fwd := s[strings.Index(s, "chain forward {"):]
	fwd = fwd[:strings.Index(fwd, "\n  }")]
	if !strings.Contains(fwd, "ct state established ct direction reply accept") || strings.Contains(fwd, "ct state established,related accept") {
		t.Errorf("forward state rules:\n%s", fwd)
	}
	if strings.Index(fwd, "ct direction reply accept") > strings.Index(fwd, "jump zbf_fwd") {
		t.Errorf("zone jump before the state rules:\n%s", fwd)
	}
}

func TestZoneErrors(t *testing.T) {
	base := "router-id 1.1.1.1\nzone security A\nzone security B\n"
	for text, want := range map[string]string{
		"zone security self\n":                                                                                                   "built in",
		"zone-pair security P source A destination NOPE\n":                                                                       "not configured",
		"zone-pair security P source self destination self\n":                                                                    "self to self",
		"zone-pair security P source A destination B\nzone-pair security Q source A destination B\n":                             "already have",
		"zone-pair security P source A destination B\n service-policy type inspect NOPE\n":                                       "not configured",
		"policy-map type inspect P\n class type inspect NOPE\n  inspect\n":                                                       "not configured",
		"class-map type inspect C\n match access-group name NOPE\npolicy-map type inspect P\n class type inspect C\n  inspect\n": "not configured",
		"class-map type inspect C\n match class-map D\nclass-map type inspect D\n match class-map C\npolicy-map type inspect P\n class type inspect C\n  inspect\n":                                                                                     "loop",
		"class-map type inspect C\npolicy-map type inspect P\n class type inspect C\n  inspect\n":                                                                                                                                                       "no match",
		"policy-map type inspect P\n class class-default\n  inspect\n":                                                                                                                                                                                  "class-default",
		"class-map type inspect C\n match protocol tcp\npolicy-map type inspect P\n class type inspect C\n  inspect\n  drop\n":                                                                                                                          "already has the action",
		"class-map type inspect C\n match protocol tcp\npolicy-map type inspect P\n class type inspect C\n  inspect NOPE\n":                                                                                                                             "not configured",
		"class-map type inspect C\n match protocol tcp\npolicy-map type inspect P\n class type inspect C\n  police rate 1000\n  drop\n":                                                                                                                 "police goes with",
		"ip access-list extended X\n permit ip any any\nip access-list extended Y\n permit ip any any\nclass-map type inspect C\n match access-group name X\n match access-group name Y\npolicy-map type inspect P\n class type inspect C\n  inspect\n": "more than one access-group",
		"interface eth0\n ip verify unicast source reachable-via rx\n":                                                                                                                                                                                  "allow-default",
	} {
		_, err := parseIOS(base + text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
	// an interface in two zones (JSON)
	f := &FirewallConfig{Zones: &ZoneFirewall{Zones: []SecurityZone{{Name: "A", Members: []string{"eth0"}}, {Name: "B", Members: []string{"eth0"}}}}}
	if _, err := planZones(f); err == nil || !strings.Contains(err.Error(), "member of zones") {
		t.Errorf("two zones: %v", err)
	}
}

func TestFirewallExplain(t *testing.T) {
	c := aclConfig(t, zbfIOS+"firewall\n rule forward accept in eth4 out eth0 proto tcp dport 25\n")
	rpfRoute = func(_ string, a netip.Addr) (string, bool, bool) {
		switch {
		case netip.MustParsePrefix("10.1.0.0/24").Contains(a):
			return "eth1", false, true
		case a.Is6():
			return "eth1", false, true
		}
		return "eth0", true, true
	}
	defer func() { rpfRoute = nil }()
	tcp := func(in, out, src, dst string, dport int) FWPacket {
		return FWPacket{In: in, Out: out, Proto: 6, Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), SPort: 40000, DPort: dport, ICMPType: -1, ICMPCode: -1}
	}
	for _, k := range []struct {
		p       FWPacket
		verdict string
		rule    string
	}{
		{tcp("eth1", "eth0", "10.1.0.5", "8.8.8.8", 443), "accept", "class OUT-PROTOS (protocol tcp): inspect"},
		{tcp("eth1", "eth0", "10.1.0.5", "8.8.8.8", 23), "reject", "class NOISE (protocol telnet): reject"},
		{tcp("eth1", "eth2", "10.1.0.5", "10.2.0.5", 23), "accept", "within zone INSIDE"},
		{tcp("eth1", "eth3", "10.1.0.5", "10.3.0.5", 443), "drop", "no zone-pair from INSIDE to DMZ"},
		{tcp("eth0", "eth3", "8.8.8.8", "10.3.0.10", 443), "accept", "WEB-SERVERS and protocol tcp: 10 permit tcp any host 10.3.0.10 eq 443"},
		{tcp("eth0", "eth3", "8.8.8.8", "10.3.0.20", 80), "drop", "class class-default"},
		{tcp("eth0", "eth3", "8.8.8.8", "10.3.0.20", 8080), "accept", "30 permit tcp any 10.3.0.0 0.0.0.255"},
		{tcp("eth0", "eth1", "10.1.0.9", "10.1.0.5", 443), "drop", "drop-bogons"},
		{tcp("eth0", "eth4", "8.8.8.8", "10.4.0.5", 443), "drop", "between zone OUTSIDE and an interface in no zone"},
		{tcp("eth4", "eth0", "10.4.0.5", "8.8.8.8", 25), "accept", "rule 1: forward accept in eth4 out eth0 proto tcp dport 25"},
		{tcp("eth0", "", "8.8.8.8", "203.0.113.1", 22), "accept", "zone-pair OUT-SELF"},
		{tcp("eth1", "", "10.1.0.5", "10.1.0.1", 22), "accept", "input-policy accept"},
		{tcp("", "eth0", "203.0.113.1", "8.8.8.8", 53), "accept", "policy accept"},
		{FWPacket{In: "eth0", Out: "eth1", Proto: 6, Src: netip.MustParseAddr("8.8.8.8"), Dst: netip.MustParseAddr("10.1.0.5"), SPort: 443, DPort: 40000, State: "reply"}, "accept", "reply"},
		{FWPacket{In: "eth0", Out: "eth3", Proto: 6, Src: netip.MustParseAddr("2001:470::1"), Dst: netip.MustParseAddr("2001:db8:3::10"), SPort: 1, DPort: 443}, "drop", "verify unicast rx: the route back"},
	} {
		x, err := explainFirewall(c, k.p)
		if err != nil {
			t.Fatal(err)
		}
		all := ""
		for _, s := range x.Steps {
			all += s.Stage + ": " + s.Rule + " => " + s.Verdict + "\n"
		}
		if x.Verdict != k.verdict || !strings.Contains(all, k.rule) {
			t.Errorf("%s: %s, want %s by %q\n%s", k.p, x.Verdict, k.verdict, k.rule, all)
		}
	}
	if _, err := explainFirewall(c, FWPacket{In: "eth0", Src: netip.MustParseAddr("1.1.1.1"), Dst: netip.MustParseAddr("::1")}); err == nil {
		t.Errorf("mixed families accepted")
	}
}

// QA: "ip nat inside" makes an interface trusted only when it is in no zone, and
// neighbor discovery is accepted before user rules that drop everything.
func TestNATInsideTrustAndND(t *testing.T) {
	c := aclConfig(t, `router-id 1.1.1.1
interface eth0
 ip address 203.0.113.1/24
 ip nat outside
interface eth1
 ip address 10.1.0.1/24
 ip nat inside
interface eth2
 ip address 10.2.0.1/24
 ip nat inside
 zone-member security GUEST
zone security GUEST
firewall
 rule input drop in eth2
`)
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, `iifname { "eth1" } counter accept comment "lan"`) || strings.Contains(s, `"eth2" } counter accept comment "lan"`) {
		t.Errorf("trusted LAN:\n%s", s)
	}
	nd := strings.Index(s, `comment "ipv6 nd"`)
	drop := strings.Index(s, `iifname "eth2" counter drop`)
	if nd < 0 || drop < 0 || nd > drop {
		t.Errorf("nd accept must come before user input rules (nd %d, rule %d):\n%s", nd, drop, s)
	}
	// NAT itself still covers the zone member
	if !strings.Contains(s, `"eth2"`) {
		t.Error("eth2 lost its NAT")
	}
	k := FWPacket{In: "eth2", Proto: 6, Src: netip.MustParseAddr("10.2.0.5"), Dst: netip.MustParseAddr("10.2.0.1"), DPort: 443, ICMPType: -1, ICMPCode: -1, TCPFlags: 2}
	c.Firewall.Rules = nil
	x, err := explainFirewall(c, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range x.Steps {
		if strings.Contains(st.Stage, "LAN") {
			t.Errorf("zone member treated as trusted LAN: %+v", x.Steps)
		}
	}
	k = FWPacket{In: "eth2", Proto: 58, Src: netip.MustParseAddr("fe80::1"), Dst: netip.MustParseAddr("ff02::2"), ICMPType: 133, ICMPCode: 0}
	if x, _ := explainFirewall(c, k); x.Verdict != "accept" {
		t.Errorf("router solicitation: %+v", x)
	}
}

// the guest example of docs/firewall.md
const guestDocIOS = `router-id 1.1.1.1
interface eth0
 ip address 203.0.113.1/24
interface eth1
 ip address 10.1.0.1/24
interface eth2
 ip address 10.2.0.1/24
zone security LAN
zone security GUEST
zone security WAN
interface eth0
 ip nat outside
 zone-member security WAN
interface eth1
 ip nat inside
 zone-member security LAN
interface eth2
 ip nat inside
 zone-member security GUEST
ip access-list extended GUEST-TO-ROUTER
 permit udp any host 10.2.0.1 eq 53
 permit udp any any eq 67
class-map type inspect match-any ANY
 match protocol tcp
 match protocol udp
 match protocol icmp
class-map type inspect match-all GUEST-SERVICES
 match access-group name GUEST-TO-ROUTER
policy-map type inspect ALLOW
 class type inspect ANY
  inspect
policy-map type inspect GUEST-SELF
 class type inspect GUEST-SERVICES
  pass
zone-pair security LAN-WAN source LAN destination WAN
 service-policy type inspect ALLOW
zone-pair security LAN-SELF source LAN destination self
 service-policy type inspect ALLOW
zone-pair security GUEST-WAN source GUEST destination WAN
 service-policy type inspect ALLOW
zone-pair security GUEST-SELF source GUEST destination self
 service-policy type inspect GUEST-SELF
`

func TestGuestZoneDocExample(t *testing.T) {
	c := aclConfig(t, guestDocIOS)
	if _, err := compileRouterFirewall(c); err != nil {
		t.Fatal(err)
	}
	pk := func(in, out string, proto int, src, dst string, dport int) string {
		x, err := explainFirewall(c, FWPacket{In: in, Out: out, Proto: proto, Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), SPort: 40000, DPort: dport, ICMPType: -1, ICMPCode: -1, TCPFlags: 2})
		if err != nil {
			t.Fatal(err)
		}
		return x.Verdict
	}
	for _, tc := range []struct {
		in, out  string
		proto    int
		src, dst string
		port     int
		want     string
	}{
		{"eth2", "", 17, "10.2.0.5", "10.2.0.1", 53, "accept"},
		{"eth2", "", 6, "10.2.0.5", "10.2.0.1", 443, "drop"},
		{"eth2", "", 17, "10.2.0.5", "10.1.0.1", 53, "drop"},
		{"eth2", "eth1", 6, "10.2.0.5", "10.1.0.9", 22, "drop"},
		{"eth2", "eth0", 6, "10.2.0.5", "8.8.8.8", 443, "accept"},
		{"eth1", "", 6, "10.1.0.5", "10.1.0.1", 443, "accept"},
		{"eth0", "", 6, "8.8.8.8", "203.0.113.1", 443, "drop"},
	} {
		if got := pk(tc.in, tc.out, tc.proto, tc.src, tc.dst, tc.port); got != tc.want {
			t.Errorf("%+v: %s", tc, got)
		}
	}
}

// nftables resolves a named set when it reads the rule that uses it, so every
// "@set" must be declared earlier in the script.
func TestFirewallSetsDeclaredBeforeUse(t *testing.T) {
	c := aclConfig(t, zbfIOS+`object-group network WEB
 host 10.3.0.10
 host 2001:db8:3::10
ip access-list extended OG
 permit tcp any object-group WEB eq 80
ipv6 access-list OG6
 permit tcp any object-group WEB eq 80
class-map type inspect match-any OGC
 match access-group name OG
 match access-group name OG6
policy-map type inspect TO-DMZ
 class type inspect OGC
  inspect
interface eth4
 ip access-group OG in
`)
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	used := 0
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "set" {
			declared[f[1]] = true
			continue
		}
		for _, w := range f {
			if strings.HasPrefix(w, "@") && w != "@ft" {
				used++
				if !declared[strings.TrimPrefix(w, "@")] {
					t.Errorf("%s used before its declaration: %s", w, l)
				}
			}
		}
	}
	if used == 0 {
		t.Fatalf("no set used:\n%s", s)
	}
}

func TestFibHint(t *testing.T) {
	e := fibHint(errors.New(`nft: exit status 1: Error: Could not process rule: No such file or directory
    iifname "eth0" ip6 saddr != :: fib saddr . iif oif missing counter drop`))
	if !strings.Contains(e.Error(), "nft_fib_ipv6") {
		t.Error(e)
	}
	if fibHint(nil) != nil || fibHint(errors.New("x")).Error() != "x" {
		t.Error("unrelated errors must pass unchanged")
	}
}
