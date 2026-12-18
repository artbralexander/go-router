package main

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

const l2vpnIOS = `hostname pe1
router-id 10.255.0.1
!
mpls ldp router-id 10.255.0.1
!
l2vpn router-id 10.255.0.11
!
pseudowire-class ETH
 encapsulation mpls
 control-word
 vc type ethernet
!
pseudowire-class VLAN
 encapsulation mpls
 no control-word
 vc type vlan
 no status
!
pseudowire-class PLAIN
 encapsulation mpls
!
l2vpn vfi context MANUAL
 vpn id 100
 mtu 9000
 control-word
 member 10.255.0.2 encapsulation mpls
 member 10.255.0.3 encapsulation mpls pw-class VLAN
!
l2vpn vfi context ADLDP
 vpn id 200
 no control-word
 autodiscovery bgp signaling ldp
  rd 65000:200
  route-target 65000:200
  route-target import 65000:201
  route-target export 65001:202
  vpls-id 65000:299
!
l2vpn vfi context ADBGP
 vpn id 300
 autodiscovery bgp signaling bgp
  ve id 7
  ve range 20
!
bridge-domain 100
 mac aging-time 600
 no mac withdrawal
 member eth2
 member eth3.100
 member vfi MANUAL
!
bridge-domain 200
 member eth4
 member vfi ADLDP
!
bridge-domain 300
 member vfi ADBGP
!
interface eth1
 ip address 10.0.1.1/24
 mpls ip
!
interface eth5
 xconnect 10.255.0.2 1000 encapsulation mpls
!
interface eth5.20
 xconnect 10.255.0.2 1001 encapsulation mpls pw-class ETH
!
interface eth6
 xconnect 10.255.0.3 1002 encapsulation mpls mtu 9000
!
interface eth7
 xconnect 10.255.0.4 1003 encapsulation mpls pw-class VLAN mtu 1600
!
router bgp 65000
 neighbor 10.255.0.2 remote-as 65000
 neighbor 10.255.0.2 send-community extended
 !
 address-family l2vpn vpls
  neighbor 10.255.0.2 activate
  neighbor 10.255.0.2 suppress-signaling-protocol ldp
 exit-address-family
!
end
`

func TestIOSL2VPNRoundTrip(t *testing.T) {
	c, err := parseIOS(l2vpnIOS)
	if err != nil {
		t.Fatal(err)
	}
	want := &L2VPNConfig{
		RouterID: "10.255.0.11",
		Classes: []PWClassConfig{
			{Name: "ETH", ControlWord: "include", VCType: "ethernet"},
			{Name: "VLAN", ControlWord: "exclude", VCType: "vlan", NoStatusTLV: true},
			{Name: "PLAIN"},
		},
		Xconnects: []XconnectConfig{
			{Interface: "eth5", Peer: "10.255.0.2", VCID: 1000},
			{Interface: "eth6", Peer: "10.255.0.3", VCID: 1002, MTU: 9000},
			{Interface: "eth7", Peer: "10.255.0.4", VCID: 1003, Class: "VLAN", MTU: 1600},
			{Interface: "eth5.20", Peer: "10.255.0.2", VCID: 1001, Class: "ETH"}, // interfaces before subinterfaces
		},
		VFIs: []VFIConfig{
			{Name: "MANUAL", VPNID: 100, MTU: 9000, ControlWord: "include",
				Members: []VFIMember{{Peer: "10.255.0.2"}, {Peer: "10.255.0.3", Class: "VLAN"}}},
			{Name: "ADLDP", VPNID: 200, ControlWord: "exclude", Autodiscovery: "ldp", RD: "65000:200",
				ImportRT: []string{"65000:200", "65000:201"}, ExportRT: []string{"65000:200", "65001:202"}, VPLSID: "65000:299"},
			{Name: "ADBGP", VPNID: 300, Autodiscovery: "bgp", VEID: 7, VERange: 20},
		},
		BridgeDomains: []BridgeDomainConfig{
			{ID: 100, Interfaces: []string{"eth2", "eth3.100"}, VFI: "MANUAL", MACAging: 600, NoMACWithdraw: true},
			{ID: 200, Interfaces: []string{"eth4"}, VFI: "ADLDP"},
			{ID: 300, VFI: "ADBGP"},
		},
	}
	if !reflect.DeepEqual(c.L2VPN, want) {
		t.Fatalf("parsed\n%+v\nwant\n%+v", c.L2VPN, want)
	}
	if n := c.BGP.Neighbors[0]; !reflect.DeepEqual(n.Families, []string{"vpls"}) {
		t.Errorf("families %v", n.Families)
	}
	text := renderIOS(c)
	for _, line := range []string{
		"l2vpn router-id 10.255.0.11", "pseudowire-class VLAN", " no control-word", " vc type vlan", " no status",
		"l2vpn vfi context ADLDP", "  route-target 65000:200", "  route-target import 65000:201",
		"  route-target export 65001:202", "  vpls-id 65000:299", "  ve id 7", "  ve range 20",
		" member vfi MANUAL", " no mac withdrawal", " mac aging-time 600",
		" xconnect 10.255.0.4 1003 encapsulation mpls pw-class VLAN mtu 1600",
		" address-family l2vpn vpls", "  neighbor 10.255.0.2 activate",
	} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("rendering lacks %q:\n%s", line, text)
		}
	}
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(again.L2VPN, c.L2VPN) {
		t.Errorf("round trip changed the L2VPN settings:\n%s", text)
	}
	if !reflect.DeepEqual(again.BGP.Neighbors, c.BGP.Neighbors) {
		t.Errorf("round trip changed the BGP neighbors:\n%s", text)
	}
	// Cisco interface names are mapped at the text boundary.
	c.InterfaceNaming = namingCisco
	cisco := renderIOS(c)
	if !strings.Contains(cisco, " member GigabitEthernet0/0/2\n") || !strings.Contains(cisco, "interface GigabitEthernet0/0/7\n xconnect") {
		t.Errorf("cisco names:\n%s", cisco)
	}
	again, err = parseIOS(cisco)
	if err != nil {
		t.Fatalf("%v\n%s", err, cisco)
	}
	if !reflect.DeepEqual(again.L2VPN, want) {
		t.Errorf("cisco round trip: %+v", again.L2VPN)
	}
}

func TestIOSL2VPNRejects(t *testing.T) {
	base := "router-id 10.255.0.1\nmpls ldp router-id 10.255.0.1\ninterface eth1\n mpls ip\n"
	for _, tc := range []struct{ text, want string }{
		{"interface eth2\n xconnect 10.0.0.2 0 encapsulation mpls\n", ""},
		{"interface eth2\n xconnect 10.0.0.2 5 encapsulation mpls mtu 10\n", ""},
		{"interface eth2\n xconnect 10.0.0.2 5 encapsulation mpls pw-class NOPE\n", "not defined"},
		{"interface eth1\n xconnect 10.0.0.2 5 encapsulation mpls\n", "core interface"},
		{"bridge-domain 0\n", ""},
		{"bridge-domain 5\n member vfi NOPE\n", "not defined"},
		{"l2vpn vfi context A\n vpn id 1\n autodiscovery bgp signaling ldp\n  ve id 3\nbridge-domain 1\n member vfi A\n", "ve id and ve range are for signaling bgp"},
		{"l2vpn vfi context A\n vpn id 1\n autodiscovery bgp signaling ldp\n autodiscovery bgp signaling bgp\n", "already uses signaling ldp"},
		{"l2vpn router-id nope\n", ""},
		{"pseudowire-class A\n vc type atm\n", ""},
		{"router bgp 1\n address-family ipv4 unicast\n  neighbor 10.0.0.2 suppress-signaling-protocol ldp\n", "l2vpn vpls"},
	} {
		_, err := parseIOS(base + tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want an error containing %q", tc.text, err, tc.want)
		}
	}
	// without MPLS
	if _, err := parseIOS("router-id 1.1.1.1\ninterface eth2\n xconnect 10.0.0.2 5 encapsulation mpls\n"); err == nil || !strings.Contains(err.Error(), "needs MPLS") {
		t.Errorf("l2vpn without mpls: %v", err)
	}
}

// Every mode takes its commands, and abbreviations resolve to the canonical words.
func TestIOSL2VPNGrammar(t *testing.T) {
	g := iosGrammar()
	for _, tc := range []struct {
		mode, line string
	}{
		{modeGlobal, "pseudowire-class X"},
		{modeGlobal, "l2vpn vfi context V"},
		{modeGlobal, "l2vpn router-id 1.2.3.4"},
		{modeGlobal, "bridge-domain 7"},
		{modeIf, "xconnect 10.0.0.2 7 encapsulation mpls pw-class X mtu 1500"},
		{modePWClass, "vc type vlan"},
		{modeVFI, "autodiscovery bgp signaling bgp"},
		{modeVFIAD, "route-target both 1:1"},
		{modeBDomain, "member vfi V"},
		{modeBDomain, "member eth3"},
		{modeBGPAF, "neighbor 10.0.0.2 suppress-signaling-protocol ldp"},
	} {
		if _, _, _, err := parseCanon(g[tc.mode], tc.line, false); err != nil {
			t.Errorf("%s: %q: %v", tc.mode, tc.line, err)
		}
	}
	// abbreviations resolve to the canonical words
	_, canon, _, err := parseCanon(g[modeIf], "xc 10.0.0.2 7 enc mpls pw X", false)
	if err != nil || strings.Join(canon, " ") != "xconnect 10.0.0.2 7 encapsulation mpls pw-class X" {
		t.Errorf("abbreviated: %v %v", canon, err)
	}
}

// configure terminal: a second xconnect replaces the first, the class settings
// toggle, and "no xconnect" removes the line.
func TestCLIE2EL2VPN(t *testing.T) {
	e := newE2ERig(t, "router-id 10.255.0.1\nmpls ldp router-id 10.255.0.1\ninterface eth1\n mpls ip\nend\n")
	e.mustApply(t, "pseudowire-class X", "vc type vlan", "control-word", "exit",
		"interface eth5", "xconnect 10.0.0.2 7 encapsulation mpls pw-class X", "xconnect 10.0.0.2 8 encapsulation mpls mtu 1600", "end")
	l := e.r.config().L2VPN
	if l == nil || !reflect.DeepEqual(l.Xconnects, []XconnectConfig{{Interface: "eth5", Peer: "10.0.0.2", VCID: 8, MTU: 1600}}) ||
		!reflect.DeepEqual(l.Classes, []PWClassConfig{{Name: "X", ControlWord: "include", VCType: "vlan"}}) {
		t.Fatalf("after the first session: %+v", l)
	}
	e.mustApply(t, "pseudowire-class X", "no control-word", "vc type ethernet", "no status", "end")
	if k := e.r.config().L2VPN.Classes[0]; k != (PWClassConfig{Name: "X", ControlWord: "exclude", VCType: "ethernet", NoStatusTLV: true}) {
		t.Errorf("class after the second session: %+v", k)
	}
	e.mustApply(t, "interface eth5", "no xconnect", "end")
	if l := e.r.config().L2VPN; len(l.Xconnects) != 0 {
		t.Errorf("no xconnect left %+v", l.Xconnects)
	}
	// xconnect is refused on an interface that cannot carry it
	if got := e.session(t, "interface Loopback1", "xconnect 10.0.0.2 9 encapsulation mpls", "end"); !strings.Contains(got, "does not apply") {
		t.Errorf("xconnect on a loopback:\n%s", got)
	}
}

// configure terminal applies every line: a VFI typed in IOS order, before its
// bridge-domain and router bgp exist, is accepted at each step, and
// exit-address-family leaves the l2vpn vpls family.
func TestCLIE2EVFILineByLine(t *testing.T) {
	e := newE2ERig(t, "router-id 10.255.0.1\nmpls ldp router-id 10.255.0.1\ninterface eth1\n mpls ip\nend\n")
	e.mustApply(t, "l2vpn vfi context V", "vpn id 30", "autodiscovery bgp signaling bgp", "ve id 2", "route-target both 65007:30", "exit", "exit",
		"bridge-domain 30", "member eth5", "member vfi V", "exit",
		"router bgp 65007", "neighbor 10.0.0.7 remote-as 65007", "address-family l2vpn vpls", "neighbor 10.0.0.7 activate",
		"exit-address-family", "neighbor 10.0.0.7 description pe7", "end")
	c := e.r.config()
	if v := c.L2VPN.vfi("V"); v == nil || v.VEID != 2 || c.L2VPN.incomplete(v, c.BGP != nil) != "" {
		t.Fatalf("vfi: %+v", v)
	}
	run := e.r.runningIOS()
	wantLines(t, run, "  neighbor 10.0.0.7 activate", " neighbor 10.0.0.7 description pe7")
	if strings.Count(run, "member vfi V") != 1 {
		t.Errorf("member vfi rendered more than once:\n%s", run)
	}
}

// The lab templates in lab/l2vpn parse, and render back unchanged.
func TestL2VPNLabConfigs(t *testing.T) {
	for _, f := range []string{"lab/l2vpn/pe1.cfg", "lab/l2vpn/pe3.cfg"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		c, err := parseIOS(string(b))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if c.L2VPN == nil || len(c.L2VPN.VFIs) != 3 || len(c.L2VPN.BridgeDomains) != 3 {
			t.Fatalf("%s: %+v", f, c.L2VPN)
		}
		c2, err := parseIOS(renderIOS(c))
		if err != nil || !reflect.DeepEqual(c2.L2VPN, c.L2VPN) {
			t.Errorf("%s: round trip %v", f, err)
		}
	}
}
