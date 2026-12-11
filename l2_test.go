package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const l2IOS = `hostname sw
router-id 10.0.0.1
vlan 10
 name users
!
vlan 20
 name servers
!
vlan 30
!
spanning-tree mode rstp
spanning-tree priority 4096
spanning-tree forward-time 10
mac address-table aging-time 600
mac address-table static 00:11:22:33:44:55 vlan 10 interface eth1
bridge 1 protocol ieee
bridge 1 priority 100
port-channel load-balance src-dst-ip
port-channel 1 lacp rate fast
lldp run
lldp timer 15
lldp holdtime 60
!
interface eth1
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30-32
 switchport trunk native vlan 20
 switchport protected
 spanning-tree cost 100
 spanning-tree port-priority 64
 no lldp transmit
!
interface eth3
 switchport
!
interface eth4
 channel-group 1 mode active
!
interface eth5
 channel-group 1 mode active
!
interface po1
 switchport mode trunk
!
interface eth6
 bridge-group 1
 spanning-tree guard root
 no lldp receive
!
interface vlan10
 ip address 10.10.0.1 255.255.255.0
!
interface bg1
 ip address 10.50.0.1 255.255.255.0
!
end
`

func TestL2IOSParse(t *testing.T) {
	c, err := parseIOS(l2IOS)
	if err != nil {
		t.Fatal(err)
	}
	l := c.L2
	if l == nil || len(l.VLANs) != 3 || l.VLANs[0].Name != "users" || l.VLANs[2].Name != "" {
		t.Fatalf("vlans %+v", l)
	}
	if l.STP == nil || l.STP.Mode != "rstp" || l.STP.Priority != 4096 || l.STP.ForwardTime != 10 || l.MACAging != 600 || l.LoadBalance != "src-dst-ip" {
		t.Errorf("stp/mac/lb: %+v %+v", l.STP, l)
	}
	if len(l.StaticMACs) != 1 || l.StaticMACs[0].MAC != "00:11:22:33:44:55" || l.StaticMACs[0].VLAN != 10 || l.StaticMACs[0].Interface != "eth1" {
		t.Errorf("static mac %+v", l.StaticMACs)
	}
	if len(l.Bridges) != 1 || !l.Bridges[0].STP || l.Bridges[0].Priority != 100 {
		t.Errorf("bridge %+v", l.Bridges)
	}
	if len(l.Channels) != 1 || l.Channels[0].LACPRate != "fast" {
		t.Errorf("channels %+v", l.Channels)
	}
	if l.LLDP == nil || l.LLDP.Interval != 15 || l.LLDP.Holdtime != 60 {
		t.Errorf("lldp %+v", l.LLDP)
	}
	p1, p2 := l.port("eth1"), l.port("eth2")
	if p1.Mode != "access" || p1.AccessVLAN != 10 || !p1.PortFast || !p1.BPDUGuard {
		t.Errorf("eth1 %+v", p1)
	}
	if p2.Mode != "trunk" || p2.Allowed != "10,20,30-32" || p2.NativeVLAN != 20 || !p2.Protected || p2.STPCost != 100 || p2.STPPriority != 64 || !p2.NoLLDPTx || p2.NoLLDPRx {
		t.Errorf("eth2 %+v", p2)
	}
	if p := l.port("eth3"); !p.Switchport || p.Mode != "" || !p.isSwitchport() {
		t.Errorf("eth3 %+v", p)
	}
	if p := l.port("eth4"); p.ChannelGroup != 1 || p.ChannelMode != "active" {
		t.Errorf("eth4 %+v", p)
	}
	if p := l.port("eth6"); p.BridgeGroup != 1 || !p.RootGuard || !p.NoLLDPRx {
		t.Errorf("eth6 %+v", p)
	}
}

func TestL2IOSRoundTrip(t *testing.T) {
	c, err := parseIOS(l2IOS)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, want := range []string{"vlan 10\n name users\n", "spanning-tree mode rstp\n", "spanning-tree priority 4096\n",
		"mac address-table static 00:11:22:33:44:55 vlan 10 interface eth1\n", "bridge 1 protocol ieee\n",
		"port-channel 1 lacp rate fast\n", "lldp run\n", " switchport trunk allowed vlan 10,20,30-32\n", " switchport trunk native vlan 20\n",
		" channel-group 1 mode active\n", " bridge-group 1\n", " no lldp transmit\n", " spanning-tree bpduguard enable\n", "interface vlan10\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered config lacks %q\n%s", want, text)
		}
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	j1, _ := json.Marshal(c.L2)
	j2, _ := json.Marshal(c2.L2)
	if string(j1) != string(j2) {
		t.Errorf("round trip differs:\n%s\n%s", j1, j2)
	}
	if renderIOS(c2) != text {
		t.Error("second render differs")
	}
}

func TestL2JSONConfig(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","l2":{"vlans":[{"id":10}],"ports":[{"name":"eth1","mode":"access","access_vlan":10}]}}`))
	if err != nil || c.L2.port("eth1").access() != 10 {
		t.Fatalf("%v %+v", err, c.L2)
	}
}

func TestL2Validation(t *testing.T) {
	base := func() string {
		return "router-id 1.1.1.1\nbridge 1 protocol ieee\n"
	}
	bad := map[string]string{
		"vlan range":       "router-id 1.1.1.1\nvlan 4095\n",
		"mode conflict":    base() + "interface eth1\n switchport mode access\n bridge-group 1\n",
		"undefined bridge": "router-id 1.1.1.1\ninterface eth1\n bridge-group 7\n",
		"member+switch":    "router-id 1.1.1.1\nport-channel 1 lacp rate fast\ninterface eth1\n channel-group 1 mode active\n switchport mode access\n",
		"mixed lacp":       "router-id 1.1.1.1\nport-channel 1 lacp rate fast\ninterface eth1\n channel-group 1 mode active\ninterface eth2\n channel-group 1 mode on\n",
		"empty channel":    "router-id 1.1.1.1\nport-channel 3 lacp rate fast\n",
		"ip on port":       "router-id 1.1.1.1\ninterface eth1\n switchport mode access\n ip address 10.0.0.1 255.255.255.0\n",
		"trunk on access":  "router-id 1.1.1.1\ninterface eth1\n switchport mode access\n switchport trunk native vlan 5\n",
		"bad vlan list":    "router-id 1.1.1.1\ninterface eth1\n switchport mode trunk\n switchport trunk allowed vlan 10,x\n",
		"stp priority":     "router-id 1.1.1.1\nspanning-tree mode stp\nspanning-tree priority 100\n",
		"svi without id":   "router-id 1.1.1.1\ninterface vlan5000\n ip address 10.0.0.1 255.255.255.0\n",
		"bg undefined":     "router-id 1.1.1.1\ninterface bg4\n ip address 10.0.0.1 255.255.255.0\n",
		"lacp on physical": "router-id 1.1.1.1\ninterface eth1\n lacp rate fast\n",
	}
	for name, text := range bad {
		if _, err := parseIOS(text + "end\n"); err == nil {
			t.Errorf("%s accepted:\n%s", name, text)
		}
	}
	good := "router-id 1.1.1.1\nvlan 5\ninterface vlan5\n ip address 10.0.0.1 255.255.255.0\ninterface eth1\n switchport access vlan 5\nend\n"
	c, err := parseIOS(good)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.L2.port("eth1"); p.Mode != "access" || p.AccessVLAN != 5 {
		t.Errorf("access vlan implies access mode: %+v", p)
	}
	c, err = parseIOS("router-id 1.1.1.1\ninterface eth1\n switchport trunk native vlan 9\nend\n")
	if err != nil || c.L2.port("eth1").Mode != "trunk" {
		t.Errorf("native vlan implies trunk: %v %+v", err, c)
	}
}

func TestVLANList(t *testing.T) {
	ids, err := parseVLANList("30-32, 10,20,10")
	if err != nil || formatVLANList(ids) != "10,20,30-32" {
		t.Errorf("%v %v", ids, err)
	}
	if all, _ := parseVLANList("all"); len(all) != 4094 || formatVLANList(all) != "all" {
		t.Error("all")
	}
	if s, _ := canonVLANList("1-4094"); s != "" {
		t.Errorf("full range is the default, got %q", s)
	}
	for _, bad := range []string{"0", "4095", "5-3", "a", "1-", "-5", "1,,2"} {
		if _, err := parseVLANList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
