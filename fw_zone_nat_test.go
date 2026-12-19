package main

import (
	"net/netip"
	"strings"
	"testing"
)

// A home router with zones and a port forward (as lab/scenarios/home-zones.conf):
// the WAN-LAN policy's access list names the forward's inside address, as on IOS.
const zbfNATIOS = `router-id 192.168.10.1
zone security LAN
zone security WAN
interface wan0
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
 zone-member security WAN
interface lan1
 ip address 192.168.10.1 255.255.255.0
 ip nat inside
 zone-member security LAN
interface lan2
 ip address 192.168.20.1 255.255.255.0
 zone-member security LAN
access-list 1 permit 192.168.0.0 0.0.255.255
ip nat inside source list 1 interface wan0 overload
ip nat inside source static tcp 192.168.10.50 80 interface wan0 8080
ip nat inside source static 192.168.10.60 203.0.113.60
ip access-list extended PORT-FORWARDS
 permit tcp any 192.168.0.0 0.0.255.255
class-map type inspect match-any ALL
 match protocol tcp
 match protocol udp
 match protocol icmp
class-map type inspect match-all FORWARDED
 match access-group name PORT-FORWARDS
policy-map type inspect ALLOW
 class type inspect ALL
  inspect
policy-map type inspect IN-FORWARDS
 class type inspect FORWARDED
  inspect
 class class-default
  drop
zone-pair security LAN-WAN source LAN destination WAN
 service-policy type inspect ALLOW
zone-pair security WAN-LAN source WAN destination LAN
 service-policy type inspect IN-FORWARDS
`

// IPv4 from the NAT outside to the NAT inside passes the zone-pair only when
// destination NAT translated it: a WAN host must not reach a port-forward
// target by its private address.
func TestZoneNATGuard(t *testing.T) {
	c := aclConfig(t, zbfNATIOS)
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	guard := `    meta nfproto ipv4 iifname { "wan0" } oifname { "lan1" } ct status ! dnat counter drop comment "nat outside to inside without destination NAT"`
	// first in zbf_fwd, before the zones' dispatch
	wantLines(t, s, "  chain zbf_fwd {", guard, `    iifname vmap { "lan1" : goto zf_LAN, "lan2" : goto zf_LAN, "wan0" : goto zf_WAN }`)
	// replies are still accepted before the zones
	fwd := s[strings.Index(s, "chain forward {"):]
	if i, j := strings.Index(fwd, "jump zbf_fwd"), strings.Index(fwd, "ct state established ct direction reply accept"); i < 0 || j < 0 || j > i {
		t.Errorf("replies not accepted before the zones")
	}

	pk := func(dst string, dport int) *FWExplain {
		x, err := explainFirewall(c, FWPacket{In: "wan0", Out: "lan1", Proto: 6, Src: netip.MustParseAddr("198.51.100.7"), Dst: netip.MustParseAddr(dst), SPort: 40000, DPort: dport, ICMPType: -1, ICMPCode: -1, TCPFlags: 2})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, tc := range []struct {
		dst    string
		port   int
		want   string
		reason string
	}{
		{"192.168.10.50", 80, "accept", "taken as translated by ip nat inside source static tcp 192.168.10.50:80"},
		{"192.168.10.60", 22, "accept", "taken as translated by ip nat inside source static 192.168.10.60 203.0.113.60"},
		{"192.168.10.50", 22, "drop", natGuardComment}, // the forward is for port 80 only
		{"192.168.10.70", 80, "drop", natGuardComment}, // the policy's list permits it, but nothing translates to it
	} {
		x := pk(tc.dst, tc.port)
		var rules []string
		for _, st := range x.Steps {
			rules = append(rules, st.Rule)
		}
		if x.Verdict != tc.want || !strings.Contains(strings.Join(rules, "\n"), tc.reason) {
			t.Errorf("%s:%d: %s\n%s", tc.dst, tc.port, x.Verdict, strings.Join(rules, "\n"))
		}
	}
	// lan2 is not "ip nat inside": routed traffic to it is left to the policy
	x, err := explainFirewall(c, FWPacket{In: "wan0", Out: "lan2", Proto: 6, Src: netip.MustParseAddr("198.51.100.7"), Dst: netip.MustParseAddr("192.168.20.5"), SPort: 40000, DPort: 80, ICMPType: -1, ICMPCode: -1, TCPFlags: 2})
	if err != nil || x.Verdict != "accept" {
		t.Errorf("WAN to a zone member without ip nat inside: %+v %v", x, err)
	}
	// IPv6 has no destination NAT here: the policy alone decides
	if strings.Contains(s, "meta nfproto ipv6 iifname { \"wan0\" } oifname { \"lan1\" } ct status") {
		t.Error("IPv6 guarded")
	}
}

// No guard without NAT on both sides, and the VRF form for outside interfaces in a VRF.
func TestZoneNATGuardScope(t *testing.T) {
	noNAT := strings.NewReplacer(" ip nat outside\n", "", " ip nat inside\n", "",
		"ip nat inside source list 1 interface wan0 overload\n", "",
		"ip nat inside source static tcp 192.168.10.50 80 interface wan0 8080\n", "",
		"ip nat inside source static 192.168.10.60 203.0.113.60\n", "").Replace(zbfNATIOS)
	s, err := compileRouterFirewall(aclConfig(t, noNAT))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, natGuardComment) {
		t.Error("guard without NAT")
	}
	p := &zbfPlan{NATOut: []string{"wan0", "wan1"}, NATIn: []string{"lan1"}}
	got := p.natGuard(func(n string) string {
		if n == "wan1" {
			return "red"
		}
		return ""
	})
	if len(got) != 2 || !strings.HasPrefix(got[1], `meta nfproto ipv4 meta sdifname { "wan1" } oifname { "lan1" } ct status ! dnat`) {
		t.Errorf("%q", got)
	}
}
