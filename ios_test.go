package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const homeRouterIOS = `hostname home-gw
router-id 192.168.1.1
ip http server 192.168.1.1:80
username admin secret correct horse
!
ip dns server
ip domain name home
ip name-server 1.1.1.1
ip name-server 2606:4700:4700::1111
ip host nas 192.168.1.5
!
ip dhcp database /var/lib/bgprouter/leases.json
ip dhcp pool lan0
 address range 192.168.1.100 192.168.1.199
 dns-server 192.168.1.1 9.9.9.9
 lease 1 2 3
 address 192.168.1.5 hardware-address 0011.2233.4455
!
interface eth0
 description Uplink to ISP
 ip address dhcp hostname home-gw
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
 ip nat outside
!
interface lan0
 ip address 192.168.1.1 255.255.255.0
 ip address 10.0.0.1/24 secondary
 ipv6 address dhcp-pd subnet-id 1
 ipv6 nd ra
 ipv6 nd ra interval 30
 ipv6 nd other-config-flag
 ip nat inside
!
ip route 10.20.0.0 255.255.0.0 192.168.1.254
ipv6 route 2001:db8:99::/48 fe80::1 5
ip nat inside source static tcp 192.168.1.5 443 interface eth0 8443
ip nat inside source list 1 interface eth0 overload
access-list 1 permit 10.0.0.0 0.0.0.255
firewall
 forward-policy drop
 mss-clamp
 rule input accept in eth0 proto tcp dport 22 comment ssh from anywhere
!
end
`

func TestIOSParseHomeRouter(t *testing.T) {
	c, err := parseIOS(homeRouterIOS)
	if err != nil {
		t.Fatal(err)
	}
	if c.Hostname != "home-gw" || c.RouterID != "192.168.1.1" || c.Web.Listen != "192.168.1.1:80" || !webPasswordMatches(c.Web.Password, "correct horse") {
		t.Errorf("globals: %q %q %+v", c.Hostname, c.RouterID, c.Web)
	}
	if c.DNS == nil || c.DNS.Domain != "home" || !reflect.DeepEqual(c.DNS.Upstreams, []string{"1.1.1.1", "2606:4700:4700::1111"}) ||
		c.DNS.Hosts["nas"] != "192.168.1.5" {
		t.Errorf("dns %+v", c.DNS)
	}
	p := c.DHCP.Interfaces[0]
	if p.Name != "lan0" || p.RangeStart != "192.168.1.100" || p.LeaseTime != 86400+2*3600+3*60 ||
		!reflect.DeepEqual(p.DNS, []string{"192.168.1.1", "9.9.9.9"}) || p.Static[0].MAC != "00:11:22:33:44:55" {
		t.Errorf("dhcp pool %+v", p)
	}
	w := c.WAN
	if w.Interface != "eth0" || w.Mode != "dhcp" || w.Hostname != "home-gw" || !w.DHCPv6PD || w.PDLength != 56 ||
		w.AcceptRA == nil || !*w.AcceptRA || len(w.PDLAN) != 1 || w.PDLAN[0] != (PDLANConf{"lan0", 1}) {
		t.Errorf("wan %+v", w)
	}
	var lan InterfaceConf
	for _, i := range c.Interfaces {
		if i.Name == "lan0" {
			lan = i
		}
	}
	if !reflect.DeepEqual(lan.Addresses, []string{"192.168.1.1/24", "10.0.0.1/24"}) {
		t.Errorf("lan addresses %v", lan.Addresses)
	}
	if ra := c.RA.Interfaces[0]; ra.Name != "lan0" || ra.Interval != 30 || !ra.Other {
		t.Errorf("ra %+v", ra)
	}
	f := c.Firewall
	if !reflect.DeepEqual(f.LAN, []string{"lan0"}) || !reflect.DeepEqual(f.WAN, []string{"eth0"}) || f.ForwardPolicy != "drop" || !f.MSSClamp {
		t.Errorf("firewall %+v", f)
	}
	if f.PortForwards[0] != (StaticNAT{In: "eth0", Proto: "tcp", DPort: 8443, To: "192.168.1.5:443"}) {
		t.Errorf("port forward %+v", f.PortForwards[0])
	}
	if f.SourceNAT[0] != (SourceNAT{List: "1", Interface: "eth0"}) || f.AccessLists[0].Entries[0] != (ACLEntry{"permit", "10.0.0.0/24"}) {
		t.Errorf("nat %+v %+v", f.SourceNAT, f.AccessLists)
	}
	if r := f.Rules[0]; r.Chain != "input" || r.In != "eth0" || r.DPort != "22" || r.Comment != "ssh from anywhere" {
		t.Errorf("rule %+v", r)
	}
	if !reflect.DeepEqual(c.StaticRoutes, []StaticRoute{{Prefix: "10.20.0.0/16", NextHop: "192.168.1.254"}, {Prefix: "2001:db8:99::/48", NextHop: "fe80::1", Distance: 5}}) {
		t.Errorf("static routes %+v", c.StaticRoutes)
	}
	if !*c.IPForwarding {
		t.Error("forwarding should default on for a home router")
	}
}

// render(parse(render(c))) must equal render(c): the two directions agree.
func TestIOSRoundTrip(t *testing.T) {
	lab, err := loadConfig("lab/gorouter.json")
	if err != nil {
		t.Fatal(err)
	}
	home, err := parseIOS(homeRouterIOS)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*Config{"lab": lab, "home": home} {
		text := renderIOS(c)
		back, err := parseIOS(text)
		if err != nil {
			t.Fatalf("%s: rendered config does not parse: %v\n%s", name, err, text)
		}
		if again := renderIOS(back); again != text {
			t.Errorf("%s: round trip differs\n--- first\n%s\n--- second\n%s", name, text, again)
		}
	}
	// the lab rendering uses address-selected interfaces and keeps protocol details
	text := renderIOS(lab)
	for _, want := range []string{
		"router bgp 65001", " timers bgp 10 30", " neighbor 10.91.1.3 remote-as 65002", " neighbor 10.91.1.3 description frr-bgp",
		"  network 172.16.0.0 mask 255.255.255.0", "  network 2001:db8:172::/64", "  redistribute ospf",
		" address-family l2vpn evpn\n  neighbor 10.91.4.3 activate",
		"interface 10.91.2.2\n ip pim sparse-mode\n ip pim query-interval 10\n ip ospf 1 area 0.0.0.0\n ip ospf bfd\n ip ospf cost 10", "ip pim rp-address 10.91.2.2 group-list 239.9.0.0/16", "ip pim rp-address 192.168.2.1 group-list 239.8.0.0/16", "interface 172.16.0.1",
		"router ospf 1\n passive-interface 172.16.0.1", "router isis\n net 49.0001.0000.0000.0001.00\n hostname go-router",
		"l2vpn evpn\n vtep source 10.91.4.2\n vni 10100\n  route-target both 65000:10100\n  member interface h1",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lab rendering lacks %q\n%s", want, text)
		}
	}
	back, _ := parseIOS(text)
	if n := back.BGP.Neighbors[1]; n.Address != "10.91.4.3" || !reflect.DeepEqual(n.Families, []string{"evpn"}) {
		t.Errorf("evpn neighbor %+v", n)
	}
	if o := back.OSPF.Interfaces; len(o) != 3 || o[0].Address != "10.91.2.2" || o[0].Cost != 10 || o[1].Area != "0.0.0.1" || !o[2].Passive || o[0].Auth == nil || o[0].Auth.Type != "md5" {
		t.Errorf("ospf interfaces %+v", o)
	}
}

func TestIOSAbbreviationsAndErrors(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nint eth0\n ip add 10.0.0.1 255.255.255.0\nrouter bgp 65000\n nei 10.0.0.2 remot 65001\n address-f ipv4\n  nei 10.0.0.2 act\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.BGP.Neighbors[0].RemoteAS != 65001 || c.Interfaces[0].Addresses[0] != "10.0.0.1/24" || c.BGP.Neighbors[0].Families[0] != "ipv4" {
		t.Errorf("abbreviated config misread: %+v %+v", c.BGP, c.Interfaces)
	}
	bad := map[string]string{
		"router-id 1.1.1.1\nfrobnicate\n":                                                         "line 2",
		"router-id 1.1.1.1\ninterface eth0\n ip address 10.0.0.1 255.0.255.0\n":                   "non-contiguous",
		"router-id 1.1.1.1\nno hostname x\n":                                                      "not allowed",
		"router-id 1.1.1.1\nhostname x\n ip routing\n":                                            "indentation",
		"router-id 1.1.1.1\nrouter bgp 1\nrouter bgp 2\n":                                         "already running",
		"router-id 1.1.1.1\nrouter bgp 1\n address-family ipv6\n  network 10.0.0.0/8\n":           "address family",
		"router-id 1.1.1.1\ninterface lan0\n ipv6 address dhcp-pd subnet-id 1\n":                  "dhcp client pd",
		"router-id 1.1.1.1\ninterface eth0\n ip address dhcp\ninterface eth1\n ip address dhcp\n": "one WAN",
		"router-id 1.1.1.1\nip route 10.0.0.0 255.0.0.0 300.1.1.1\n":                              "Invalid input",
		"router-id 999.1.1.1\n":                                                                   "Invalid input",
		"router-id 1.1.1.1\nfirewall\n rule input accept proto tcp dport x\n":                     "bad dport",
	}
	for text, want := range bad {
		_, err := parseIOS(text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want it to mention %q", text, err, want)
		}
	}
}

func TestIOSFormatDetectionAndRedaction(t *testing.T) {
	if !isJSONConfig([]byte("  {\"router_id\":\"1.1.1.1\"}")) || isJSONConfig([]byte("hostname x")) {
		t.Fatal("format detection")
	}
	c, err := configFromBytes([]byte(homeRouterIOS))
	if err != nil {
		t.Fatal(err)
	}
	r := redactIOS(renderIOS(c))
	if strings.Contains(r, "correct horse") || !strings.Contains(r, "username admin secret "+redacted) {
		t.Fatalf("secret not redacted:\n%s", r)
	}
}

func TestIOSGrammarHelp(t *testing.T) {
	g := iosGrammar()
	h := strings.Join(help(g[modeIf], "ip ospf "), "\n")
	for _, w := range []string{"<1-65535>", "cost", "priority", "network"} {
		if !strings.Contains(h, w) {
			t.Errorf("interface 'ip ospf ?' lacks %s:\n%s", w, h)
		}
	}
	if got, _ := complete(g[modeBGP], "nei 10.0.0.1 remot"); got != "nei 10.0.0.1 remote-as " {
		t.Errorf("completion %q", got)
	}
	// typed parameters: a bad address is rejected at the right column
	_, _, _, err := parseCanon(g[modeGlobal], "ip route 10.0.0.0 255.0.0.0 10.0.0.300", false)
	if ce, ok := err.(*cliError); !ok || ce.pos != 28 {
		t.Errorf("error %v", err)
	}
	if _, err := maskToBits("255.255.255.0"); err != nil {
		t.Error(err)
	}
}

// "ip routing" that was configured stays configured while a feature that implies it
// comes and goes. It was left out of the running configuration as soon as an access
// list, a DHCP pool or a WAN made it the default, so that removing that feature turned
// forwarding off on a router that had been told to route.
func TestIOSExplicitForwardingOutlivesImpliedForwarding(t *testing.T) {
	const acl = "access-list 33 permit 10.9.8.0 0.0.0.255\n"
	load := func(text string) *Config {
		t.Helper()
		c, err := parseIOS(text)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	without := func(c *Config) string { return strings.Replace(renderIOS(c), acl, "", 1) }

	explicit := load("router-id 1.1.1.1\nip routing\n" + acl)
	if !strings.Contains(renderIOS(explicit), "\nip routing\n") {
		t.Errorf("ip routing is configured but not shown:\n%s", renderIOS(explicit))
	}
	if after := load(without(explicit)); !*after.IPForwarding {
		t.Error("removing the access list turned configured forwarding off")
	}

	implied := load("router-id 1.1.1.1\n" + acl)
	if !*implied.IPForwarding || strings.Contains(renderIOS(implied), "ip routing") {
		t.Errorf("implied forwarding must be on and not written out:\n%s", renderIOS(implied))
	}
	if after := load(without(implied)); *after.IPForwarding {
		t.Error("implied forwarding stayed on after the feature that implied it")
	}

	// the JSON form keeps the difference, and an edited value beats the default's mark
	js, _ := json.Marshal(implied)
	back, err := parseConfig(js)
	if err != nil {
		t.Fatal(err)
	}
	if !back.ForwardingImplied {
		t.Error("the JSON form made implied forwarding explicit")
	}
	back, err = parseConfig(bytes.Replace(js, []byte(`"ip_forwarding":true`), []byte(`"ip_forwarding":false`), 1))
	if err != nil {
		t.Fatal(err)
	}
	if *back.IPForwarding || back.ForwardingImplied {
		t.Error("ip_forwarding set to false in the JSON form was ignored")
	}
}
