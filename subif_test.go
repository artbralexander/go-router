package main

import (
	"reflect"
	"strings"
	"testing"
)

const ciscoNamedConfig = `router-id 1.1.1.1
service interface-naming cisco
!
interface GigabitEthernet0/0/0
 description wan side
 ip address 192.0.2.2 255.255.255.0
!
interface GigabitEthernet0/0/1.100
 encapsulation dot1q 100
 description users
 ip address 10.100.0.1 255.255.255.0
!
interface gi0/0/1.200
 encapsulation dot1q 200
 ip address 10.200.0.1 255.255.255.0
!
interface Port-channel1
 description uplink
end
`

func TestCiscoNamesParseToKernelNames(t *testing.T) {
	c, err := parseIOS(ciscoNamedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if c.InterfaceNaming != "cisco" {
		t.Errorf("naming %q", c.InterfaceNaming)
	}
	var names []string
	for _, ic := range c.Interfaces {
		names = append(names, ic.Name)
	}
	if !reflect.DeepEqual(names, []string{"eth0", "eth1.100", "eth1.200", "po1"}) {
		t.Fatalf("internal names %v", names)
	}
	if c.Interfaces[1].VLANID != 100 || c.Interfaces[2].vlan() != 200 || c.Interfaces[1].Addresses[0] != "10.100.0.1/24" {
		t.Errorf("subinterfaces %+v", c.Interfaces)
	}
}

func TestCiscoNamesRenderAndRoundTrip(t *testing.T) {
	c, err := parseIOS(ciscoNamedConfig)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, want := range []string{"service interface-naming cisco\n", "interface GigabitEthernet0/0/0\n", "interface GigabitEthernet0/0/1.100\n", " encapsulation dot1q 100\n",
		"interface GigabitEthernet0/0/1.200\n", "interface Port-channel1\n", " description wan side\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered configuration lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "eth") {
		t.Errorf("kernel names leaked into a cisco-named configuration:\n%s", out)
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, c2) {
		t.Errorf("round trip changed the configuration\n%+v\n%+v", c, c2)
	}
	if renderIOS(c2) != out {
		t.Error("rendering is not stable")
	}
	// the same configuration with linux naming spells the kernel names
	c.InterfaceNaming = "linux"
	lin := renderIOS(c)
	if !strings.Contains(lin, "interface eth1.100\n") || strings.Contains(lin, "GigabitEthernet") || strings.Contains(lin, "interface-naming cisco") {
		t.Errorf("linux naming:\n%s", lin)
	}
	// and both spellings are accepted whatever the naming
	c3, err := parseIOS(lin)
	if err != nil || len(c3.Interfaces) != 4 || c3.Interfaces[1].Name != "eth1.100" {
		t.Errorf("%v %+v", err, c3)
	}
}

func TestCiscoNamesLeaveFreeTextAlone(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nservice interface-naming cisco\nhostname eth9\ninterface Gi0/0/2\n description to eth7 side\n ip address 10.0.0.1 255.255.255.0\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Hostname != "eth9" || c.Interfaces[0].Name != "eth2" || c.Interfaces[0].Description != "to eth7 side" {
		t.Errorf("%+v %q", c.Interfaces[0], c.Hostname)
	}
	out := renderIOS(c)
	if !strings.Contains(out, "hostname eth9\n") || !strings.Contains(out, "description to eth7 side") || !strings.Contains(out, "interface GigabitEthernet0/0/2\n") {
		t.Errorf("%s", out)
	}
}

func TestSubinterfaceValidation(t *testing.T) {
	for name, text := range map[string]string{
		"encapsulation on a plain interface": "router-id 1.1.1.1\ninterface eth1\n encapsulation dot1q 100\nend\n",
		"vlan out of range in the name":      "router-id 1.1.1.1\ninterface eth1.5000\n ip address 10.0.0.1 255.255.255.0\nend\n",
		"tag 0":                              "router-id 1.1.1.1\ninterface eth1.0\n ip address 10.0.0.1 255.255.255.0\nend\n",
		"on a switchport":                    "router-id 1.1.1.1\ninterface eth1\n switchport mode access\ninterface eth1.100\n ip address 10.0.0.1 255.255.255.0\nend\n",
		"on a port-channel member":           "router-id 1.1.1.1\ninterface eth1\n channel-group 1 mode on\ninterface eth1.100\n ip address 10.0.0.1 255.255.255.0\nend\n",
		"on a vlan interface":                "router-id 1.1.1.1\ninterface vlan10\n ip address 10.9.0.1 255.255.255.0\ninterface vlan10.5\n ip address 10.0.0.1 255.255.255.0\nend\n",
		"bad naming":                         "router-id 1.1.1.1\nservice interface-naming windows\nend\n",
	} {
		if _, err := parseIOS(text); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// valid: a subinterface whose tag differs from its suffix, and one on a port-channel
	for _, text := range []string{
		"router-id 1.1.1.1\ninterface eth1.7\n encapsulation dot1q 300\n ip address 10.0.0.1 255.255.255.0\nend\n",
		"router-id 1.1.1.1\ninterface po1.20\n ip address 10.0.0.1 255.255.255.0\nend\n",
		"router-id 1.1.1.1\ninterface eth1.4094\n ip address 10.0.0.1 255.255.255.0\nend\n",
	} {
		if _, err := parseIOS(text); err != nil {
			t.Errorf("rejected %q: %v", text, err)
		}
	}
}

func TestPlanSubinterfaces(t *testing.T) {
	cmds := plan(t, ciscoNamedConfig, l2State{})
	has(t, cmds,
		"ip link add link eth1 name eth1.100 type vlan id 100", "ip link set eth1.100 alias bgprouter-l2", "ip link set eth1.100 up",
		"ip link add link eth1 name eth1.200 type vlan id 200", "ip link set eth1.200 up",
		"ip link set eth1 up")
	lacks(t, cmds, "eth0.", "link add link eth0")
	// a tag that differs from the suffix
	cmds = plan(t, "router-id 1.1.1.1\ninterface eth2.7\n encapsulation dot1q 300\n ip address 10.0.0.1 255.255.255.0\nend\n", l2State{})
	has(t, cmds, "ip link add link eth2 name eth2.7 type vlan id 300")
}

func TestPlanSubinterfaceIdempotentAndChanges(t *testing.T) {
	text := "router-id 1.1.1.1\ninterface eth1.100\n ip address 10.0.0.1 255.255.255.0\nend\n"
	have := l2State{Links: map[string]l2Link{"eth1.100": {Kind: "vlan", Alias: l2Alias, VLAN: 100, Parent: "eth1"}}}
	cmds := plan(t, text, have)
	lacks(t, cmds, "link add", "link del")
	// the tag changed: the device is recreated
	have.Links["eth1.100"] = l2Link{Kind: "vlan", Alias: l2Alias, VLAN: 50, Parent: "eth1"}
	cmds = plan(t, text, have)
	has(t, cmds, "ip link del eth1.100", "ip link add link eth1 name eth1.100 type vlan id 100")
	if index(cmds, "ip link del eth1.100") > index(cmds, "ip link add link eth1 name eth1.100 type vlan id 100") {
		t.Error("recreate must delete first")
	}
	// removed from the configuration: only a device we created is deleted
	cmds = plan(t, "router-id 1.1.1.1\nend\n", l2State{Links: map[string]l2Link{
		"eth1.100": {Kind: "vlan", Alias: l2Alias, VLAN: 100, Parent: "eth1"},
		"eth1.300": {Kind: "vlan", Alias: "someone else", VLAN: 300, Parent: "eth1"}}})
	has(t, cmds, "ip link del eth1.100")
	lacks(t, cmds, "eth1.300")
}

func TestLLDPSkipsSubinterfaces(t *testing.T) {
	for _, n := range []string{"eth1.100", "po1.5", "lan0.3"} {
		if !managedRE.MatchString(n) {
			t.Errorf("%s should be a managed device (excluded from LLDP)", n)
		}
	}
	if managedRE.MatchString("eth1") || managedRE.MatchString("lan0") {
		t.Error("plain ports are not managed devices")
	}
}

func TestJSONInterfaceNamingAndVLANID(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","interface_naming":"cisco","interfaces":[{"name":"eth1.100","vlan_id":100,"addresses":["10.0.0.1/24"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(renderIOS(c), "interface GigabitEthernet0/0/1.100\n encapsulation dot1q 100") {
		t.Errorf("%s", renderIOS(c))
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","interface_naming":"x"}`)); err == nil {
		t.Error("bad naming accepted")
	}
}
