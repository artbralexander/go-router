package main

import (
	"strings"
	"testing"
)

func TestLinuxName(t *testing.T) {
	for in, want := range map[string]string{
		"GigabitEthernet0/0/1":     "eth1",
		"gigabitethernet0/0/12":    "eth12",
		"Gi0/0/3":                  "eth3",
		"gi0/0/3.100":              "eth3.100",
		"g0/0/0":                   "eth0",
		"GigabitEthernet0/0/1.100": "eth1.100",
		"Port-channel3":            "po3",
		"Po3":                      "po3",
		"Vlan10":                   "vlan10",
		"eth4":                     "eth4",
		"lan0":                     "lan0",
		"Gi0/1/1":                  "Gi0/1/1", // only slot 0, subslot 0 exists
		"GigabitEthernet0/0":       "GigabitEthernet0/0",
		"ip address 10.0.0.1":      "ip address 10.0.0.1",
	} {
		if got := linuxName(in); got != want {
			t.Errorf("linuxName(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCiscoName(t *testing.T) {
	for in, want := range map[string]string{
		"eth0":                                 "GigabitEthernet0/0/0",
		"eth1.100":                             "GigabitEthernet0/0/1.100",
		"po2":                                  "Port-channel2",
		"vlan10":                               "Vlan10",
		"lan0":                                 "lan0",
		"lo":                                   "lo",
		"veth0":                                "veth0",
		"eth0x":                                "eth0x",
		"interface eth2":                       "interface GigabitEthernet0/0/2",
		"neighbor 10.0.0.1 update-source eth3": "neighbor 10.0.0.1 update-source GigabitEthernet0/0/3",
	} {
		if got := ciscoName(in); got != want {
			t.Errorf("ciscoName(%q)=%q want %q", in, got, want)
		}
	}
}

func TestNameMappingRoundTrips(t *testing.T) {
	for _, n := range []string{"eth0", "eth7", "eth0.100", "eth12.4094", "po1", "po9.5", "vlan1", "vlan4094", "lan0", "wan", "p1", "t1b", "lo", "bg1", "sw0"} {
		if got := linuxName(ciscoName(n)); got != n {
			t.Errorf("%s -> %s -> %s", n, ciscoName(n), got)
		}
	}
}

func TestDisplayName(t *testing.T) {
	if displayName("gi0/0/1", true) != "GigabitEthernet0/0/1" || displayName("Gi0/0/1", false) != "eth1" ||
		displayName("eth1", true) != "GigabitEthernet0/0/1" || displayName("lan0", true) != "lan0" {
		t.Error("displayName")
	}
}

func TestMapIfaceTextSkipsFreeText(t *testing.T) {
	in := "interface eth0\n description uplink to eth1 at the far end\n ip address 10.0.0.1 255.255.255.0\nhostname eth9\nrouter bgp 1\n neighbor 1.1.1.1 description via eth2\n neighbor 1.1.1.1 update-source eth2\n"
	got := ifaceTextToCisco(in)
	for _, want := range []string{"interface GigabitEthernet0/0/0\n", " description uplink to eth1 at the far end\n", "hostname eth9\n",
		" neighbor 1.1.1.1 description via eth2\n", " neighbor 1.1.1.1 update-source GigabitEthernet0/0/2\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if back := ifaceTextToLinux(got); back != in {
		t.Errorf("round trip:\n%s\nwant\n%s", back, in)
	}
}

func TestIfaceJSONToCisco(t *testing.T) {
	in := `[{"name":"eth0","via":"eth1.5","desc":"eth2 uplink","dev":"po1","svi":"vlan10","x":"lan0"}]`
	want := `[{"name":"GigabitEthernet0/0/0","via":"GigabitEthernet0/0/1.5","desc":"eth2 uplink","dev":"Port-channel1","svi":"Vlan10","x":"lan0"}]`
	if got := string(ifaceJSONToCisco([]byte(in))); got != want {
		t.Errorf("got %s", got)
	}
}

func TestSubInterface(t *testing.T) {
	for in, want := range map[string]struct {
		p  string
		v  int
		ok bool
	}{"eth1.100": {"eth1", 100, true}, "po2.7": {"po2", 7, true}, "lan0.3": {"lan0", 3, true}, "eth1": {"", 0, false}, "eth1.": {"", 0, false}, "eth1.x": {"", 0, false}, ".5": {"", 0, false}} {
		p, v, ok := subInterface(in)
		if p != want.p || v != want.v || ok != want.ok {
			t.Errorf("%s: %q %d %v", in, p, v, ok)
		}
	}
}
