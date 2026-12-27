package main

import (
	"bytes"
	"strings"
	"testing"
)

const ftSkipText = `router-id 192.0.2.1
ip access-list extended WEB
 permit tcp any any eq 80
ip access-list extended DSCP
 permit udp any any dscp ef
route-map HOP permit 10
 match ip address WEB
 set ip next-hop 10.2.0.2
route-map SIZE permit 10
 match length 1000 1500
 set ip next-hop 10.2.0.2
route-map MARKED permit 10
 match ip address DSCP
 set ip next-hop 10.2.0.2
route-map SIX permit 10
 set ipv6 next-hop 2001:db8::2
class-map type inspect match-any ANY
 match protocol tcp
class-map type inspect match-any VOICE
 match access-group name DSCP
policy-map type inspect PLAIN
 class type inspect ANY
  inspect
policy-map type inspect LIMIT
 class type inspect ANY
  police rate 1000000 burst 15000
  inspect
policy-map type inspect LOG
 class type inspect ANY
  pass log
policy-map type inspect DROPLOG
 class type inspect ANY
  drop log
policy-map type inspect PERPACKET
 class type inspect VOICE
  inspect
zone security LAN
zone security WAN
firewall
 acceleration flowtable
interface eth0
 ip address 192.0.2.1 255.255.255.0
 firewall acceleration flowtable
interface eth1
 ip address 10.1.0.1 255.255.255.0
 firewall acceleration flowtable
interface eth2
 ip address 10.2.0.1 255.255.255.0
`

// What policy routing and zone policies decide for every packet is not offloaded, and
// nothing else is left out.
func TestFlowtableSkips(t *testing.T) {
	old := fwLinkPresent
	fwLinkPresent = func(string) bool { return true }
	defer func() { fwLinkPresent = old }()
	zones := "interface eth1\n zone-member security LAN\ninterface eth0\n zone-member security WAN\n" +
		"zone-pair security LW source LAN destination WAN\n service-policy type inspect "
	const cgn = "interface eth1\n ip nat inside\ninterface eth0\n ip nat outside\naccess-list 1 permit 10.1.0.0 0.0.0.255\n" +
		"ip nat pool SUBS 203.0.113.1 203.0.113.1 prefix-length 24\nip nat inside source list 1 pool SUBS overload\n" +
		"ip nat settings mode cgn\nip nat settings pap\n"
	const pair = `iifname { "eth1" } oifname { "eth0" } return`
	for _, x := range []struct {
		lines string
		rules []string
		say   string
	}{
		{"", nil, ""},
		{"interface eth1\n ip policy route-map HOP\n", []string{`meta nfproto ipv4 oifname { "eth1" } return`}, "ip policy route-map HOP"},
		{"interface eth1\n ipv6 policy route-map SIX\n", []string{`meta nfproto ipv6 oifname { "eth1" } return`}, "ipv6 policy route-map SIX"},
		{"interface eth1\n ip policy route-map SIZE\n", []string{`meta nfproto ipv4 oifname { "eth1" } return`, `meta nfproto ipv4 iifname { "eth1" } return`}, "packet length"},
		{"interface eth1\n ip policy route-map MARKED\n", []string{`meta nfproto ipv4 oifname { "eth1" } return`, `meta nfproto ipv4 iifname { "eth1" } return`}, "matches DSCP"},
		{"interface eth2\n ip policy route-map SIZE\n", nil, ""}, // no member
		{zones + "PLAIN\n", nil, ""},
		{zones + "DROPLOG\n", nil, ""}, // dropped packets are never offloaded
		{zones + "LIMIT\n", []string{pair}, "class ANY polices"},
		{zones + "LOG\n", []string{pair}, "class ANY logs"},
		{cgn, nil, ""}, // mappings that depend on the outside host need no packets
		{cgn + "no ip nat settings support mapping outside\n", []string{`meta nfproto ipv4 iifname { "eth1" } oifname { "eth0" } ct status snat return`}, "endpoint-independent"},
		{zones + "PERPACKET\n", []string{pair}, "matches DSCP"},
	} {
		c := mustIOS(t, ftSkipText+x.lines)
		script, err := compileRouterFirewall(c)
		if err != nil {
			t.Fatal(err)
		}
		_, chain, _ := strings.Cut(script, "chain ft_offload {")
		chain, _, _ = strings.Cut(chain, "ct direction original")
		var got []string
		for _, l := range strings.Split(chain, "\n") {
			if l = strings.TrimSpace(l); strings.HasSuffix(l, " return") {
				got = append(got, l)
			}
		}
		if strings.Join(got, "\n") != strings.Join(x.rules, "\n") {
			t.Errorf("%s: rules before the offload:\n%s\nwant\n%s", x.lines, strings.Join(got, "\n"), strings.Join(x.rules, "\n"))
		}
		_, pol, err := compileRulesetPol(c.Firewall, nil, nil, c.interfaceVRF, nil, fwCompileOpts{})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cc := &cliCtx{out: &out}
		if err := cc.fwAccelInterfaces(&FWAccelStatus{Interfaces: []AccelIfaceStatus{{Name: "eth1"}}, Skips: pol.Accel.Skips}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "Not offloaded") != (x.say != "") || !strings.Contains(out.String(), x.say) {
			t.Errorf("%s: show prints\n%s", x.lines, &out)
		}
	}
}
