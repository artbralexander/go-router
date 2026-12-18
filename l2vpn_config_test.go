package main

import (
	"strings"
	"testing"
)

// validL2VPN is a configuration that passes validateL2VPN; each case changes it.
func validL2VPN() *Config {
	return &Config{
		MPLS: &MPLSConfig{Interfaces: []string{"eth1"}},
		BGP:  &BGPConfig{ASN: 65000},
		L2VPN: &L2VPNConfig{
			Classes:   []PWClassConfig{{Name: "C", ControlWord: "include", VCType: "vlan"}},
			Xconnects: []XconnectConfig{{Interface: "eth5", Peer: "10.0.0.2", VCID: 10, Class: "C", MTU: 1500}},
			VFIs: []VFIConfig{
				{Name: "M", VPNID: 100, Members: []VFIMember{{Peer: "10.0.0.2"}, {Peer: "10.0.0.3", Class: "C"}}},
				{Name: "L", VPNID: 200, Autodiscovery: "ldp", RD: "65000:200", ImportRT: []string{"65000:1"}, VPLSID: "65000:7"},
				{Name: "B", VPNID: 300, Autodiscovery: "bgp", VEID: 1, VERange: 10},
			},
			BridgeDomains: []BridgeDomainConfig{
				{ID: 1, Interfaces: []string{"eth2", "eth3.100"}, VFI: "M", MACAging: 300},
				{ID: 2, VFI: "L"},
				{ID: 3, VFI: "B"},
			},
		},
	}
}

func TestL2VPNValidate(t *testing.T) {
	if err := validL2VPN().validateL2VPN(); err != nil {
		t.Fatalf("valid configuration refused: %v", err)
	}
	if err := (&Config{}).validateL2VPN(); err != nil {
		t.Errorf("no l2vpn: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(c *Config)
		want string
	}{
		{"no mpls", func(c *Config) { c.MPLS = nil }, "needs MPLS"},
		{"router-id", func(c *Config) { c.L2VPN.RouterID = "::1" }, "want an IPv4 address"},
		{"class name", func(c *Config) { c.L2VPN.Classes[0].Name = "a b" }, "bad name"},
		{"class twice", func(c *Config) { c.L2VPN.Classes = append(c.L2VPN.Classes, PWClassConfig{Name: "C"}) }, "defined twice"},
		{"control word", func(c *Config) { c.L2VPN.Classes[0].ControlWord = "maybe" }, "want include or exclude"},
		{"vc type", func(c *Config) { c.L2VPN.Classes[0].VCType = "atm" }, "want ethernet or vlan"},
		{"xc peer", func(c *Config) { c.L2VPN.Xconnects[0].Peer = "224.0.0.1" }, "want an IPv4 address"},
		{"xc vcid", func(c *Config) { c.L2VPN.Xconnects[0].VCID = 0 }, "VC ID"},
		{"xc class", func(c *Config) { c.L2VPN.Xconnects[0].Class = "X" }, "not defined"},
		{"xc mtu", func(c *Config) { c.L2VPN.Xconnects[0].MTU = 20000 }, "out of range"},
		{"xc core", func(c *Config) { c.L2VPN.Xconnects[0].Interface = "eth1" }, "core interface"},
		{"xc ifname", func(c *Config) { c.L2VPN.Xconnects[0].Interface = "bad name" }, "xconnect"},
		{"ac twice", func(c *Config) { c.L2VPN.BridgeDomains[1].Interfaces = []string{"eth5"} }, "attached to both"},
		{"pw twice", func(c *Config) { c.L2VPN.Xconnects[0].VCID = 100 }, "also used by"},
		{"vfi name", func(c *Config) { c.L2VPN.VFIs[0].Name = "" }, "bad name"},
		{"vfi twice", func(c *Config) { c.L2VPN.VFIs[1].Name = "M" }, "defined twice"},
		{"vpn id twice", func(c *Config) { c.L2VPN.VFIs[1].VPNID = 100 }, "also used by vfi M"},
		{"vfi mtu", func(c *Config) { c.L2VPN.VFIs[0].MTU = 10 }, "out of range"},
		{"vfi cw", func(c *Config) { c.L2VPN.VFIs[0].ControlWord = "yes" }, "want include or exclude"},
		{"member class", func(c *Config) { c.L2VPN.VFIs[0].Members[0].Class = "X" }, "not defined"},
		{"member peer", func(c *Config) { c.L2VPN.VFIs[0].Members[0].Peer = "0.0.0.0" }, "want an IPv4 address"},
		{"manual rd", func(c *Config) { c.L2VPN.VFIs[0].RD = "1:1" }, "need autodiscovery bgp"},
		{"signaling", func(c *Config) { c.L2VPN.VFIs[1].Autodiscovery = "rsvp" }, "want ldp or bgp"},
		{"rd", func(c *Config) { c.L2VPN.VFIs[1].RD = "nope" }, "vfi L"},
		{"rt", func(c *Config) { c.L2VPN.VFIs[1].ExportRT = []string{"nope"} }, "vfi L"},
		{"ldp ve", func(c *Config) { c.L2VPN.VFIs[1].VEID = 3 }, "for signaling bgp"},
		{"vpls-id", func(c *Config) { c.L2VPN.VFIs[1].VPLSID = "nope" }, "vpls-id"},
		{"bgp vpls-id", func(c *Config) { c.L2VPN.VFIs[2].VPLSID = "1:1" }, "for signaling ldp"},
		{"ve id big", func(c *Config) { c.L2VPN.VFIs[2].VEID = 20000 }, "ve id out of range 1-16383"},
		{"ve range", func(c *Config) { c.L2VPN.VFIs[2].VERange = 1 }, "ve range 1 out of range"},
		{"bd id", func(c *Config) { c.L2VPN.BridgeDomains[0].ID = 20000 }, "out of range"},
		{"bd twice", func(c *Config) { c.L2VPN.BridgeDomains[1].ID = 1 }, "defined twice"},
		{"bd vfi", func(c *Config) { c.L2VPN.BridgeDomains[0].VFI = "X" }, "vfi X is not defined"},
		{"vfi in two", func(c *Config) { c.L2VPN.BridgeDomains[1].VFI = "M" }, "member of bridge-domain 1 and 2"},
		{"aging", func(c *Config) { c.L2VPN.BridgeDomains[0].MACAging = 5 }, "mac aging-time"},
		{"switch port", func(c *Config) { c.L2 = &L2Config{Ports: []L2Port{{Name: "eth2"}}} }, "also a switch port"},
	} {
		c := validL2VPN()
		tc.edit(c)
		err := c.validateL2VPN()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
}

// A VFI is entered a line at a time, each line applied: one that is not complete
// yet is accepted and stays down, with the reason.
func TestL2VPNIncompleteVFI(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(c *Config)
		vfi  int
		want string
	}{
		{"complete", func(c *Config) {}, 0, ""},
		{"vpn id", func(c *Config) { c.L2VPN.VFIs[0].VPNID = 0 }, 0, "no vpn id"},
		{"vfi alone", func(c *Config) { c.L2VPN.BridgeDomains = c.L2VPN.BridgeDomains[:2] }, 2, "not a member of any bridge-domain"},
		{"no bgp", func(c *Config) { c.BGP = nil }, 1, "autodiscovery bgp needs router bgp"},
		{"ve id", func(c *Config) { c.L2VPN.VFIs[2].VEID = 0 }, 2, "no ve id (signaling bgp)"},
	} {
		c := validL2VPN()
		tc.edit(c)
		if err := c.validateL2VPN(); err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := c.L2VPN.incomplete(&c.L2VPN.VFIs[tc.vfi], c.BGP != nil); got != tc.want {
			t.Errorf("%s: incomplete %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestL2VPNDefaults(t *testing.T) {
	c := validL2VPN()
	l := c.L2VPN
	v := l.vfi("L")
	if v.rd(65000) != "65000:200" || v.vplsID(65000) != "65000:7" || v.mtu() != 1500 || v.veRange() != 10 {
		t.Errorf("explicit values: rd %s vpls-id %s mtu %d range %d", v.rd(65000), v.vplsID(65000), v.mtu(), v.veRange())
	}
	imp, exp := v.rts(65000)
	if strings.Join(imp, ",") != "65000:1" || strings.Join(exp, ",") != "65000:200" {
		t.Errorf("route targets %v %v", imp, exp)
	}
	b := l.vfi("B")
	if b.rd(65000) != "65000:300" || b.vplsID(65000) != "65000:300" {
		t.Errorf("defaults: rd %s vpls-id %s", b.rd(65000), b.vplsID(65000))
	}
	if l.bridgeOf("B").ID != 3 || l.bridgeOf("none") != nil || l.vfi("none") != nil {
		t.Error("bridgeOf/vfi lookups")
	}
	if l.class("C").VCType != "vlan" || l.class("none") != (PWClassConfig{}) {
		t.Error("class lookup")
	}
	if !l.needsBGP() || (&L2VPNConfig{VFIs: []VFIConfig{{Name: "x"}}}).needsBGP() || (*L2VPNConfig)(nil).needsBGP() {
		t.Error("needsBGP")
	}
	if (&BridgeDomainConfig{}).aging() != 300 || (&XconnectConfig{}).mtu() != 1500 {
		t.Error("aging/mtu defaults")
	}
}
