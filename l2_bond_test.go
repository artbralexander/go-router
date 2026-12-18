package main

import (
	"strings"
	"testing"
)

const bondIOS = `router-id 1.1.1.1
port-channel 3 mode active-backup
port-channel 3 min-links 1
port-channel 3 link-monitor arp 200
port-channel 3 arp-target 10.0.0.1
port-channel 3 arp-target 10.0.0.2
port-channel 3 primary eth2
lacp system-priority 100
interface eth1
 channel-group 3 mode on
interface eth2
 channel-group 3 mode on
end
`

func TestBondSettingsParseRender(t *testing.T) {
	c, err := parseIOS(bondIOS)
	if err != nil {
		t.Fatal(err)
	}
	ch := c.L2.Channels[0]
	if ch.Mode != "active-backup" || ch.MinLinks != 1 || ch.ARPInterval != 200 || strings.Join(ch.ARPTargets, ",") != "10.0.0.1,10.0.0.2" ||
		ch.Primary != "eth2" || c.L2.LACPSystemPriority != 100 {
		t.Fatalf("parsed %+v, system priority %d", ch, c.L2.LACPSystemPriority)
	}
	txt := renderIOS(c)
	for _, l := range []string{"port-channel 3 mode active-backup", "port-channel 3 min-links 1", "port-channel 3 link-monitor arp 200",
		"port-channel 3 arp-target 10.0.0.2", "port-channel 3 primary", "lacp system-priority 100"} {
		if !strings.Contains(txt, l) {
			t.Errorf("rendering lacks %q:\n%s", l, txt)
		}
	}
	c2, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(c2) != txt {
		t.Errorf("round trip differs:\n%s\n---\n%s", txt, renderIOS(c2))
	}
	// min-links given on the port-channel interface
	c, err = parseIOS("router-id 1.1.1.1\ninterface eth1\n channel-group 4 mode active\ninterface po4\n port-channel min-links 2\nend\n")
	if err != nil || c.L2.Channels[0].MinLinks != 2 {
		t.Fatalf("interface min-links: %v %+v", err, c)
	}
	if _, err := parseIOS("router-id 1.1.1.1\ninterface eth1\n port-channel min-links 2\nend\n"); err == nil {
		t.Error("min-links on a physical port is accepted")
	}
}

func TestBondSettingsRejected(t *testing.T) {
	m := "interface eth1\n channel-group 1 mode on\n"
	for _, tc := range []struct{ conf, want string }{
		{"port-channel 1 mode active-backup\ninterface eth1\n channel-group 1 mode active\n", "static members"},
		{"port-channel 1 link-monitor arp 200\nport-channel 1 arp-target 10.0.0.1\ninterface eth1\n channel-group 1 mode active\n", "LACP needs MII"},
		{"port-channel 1 link-monitor arp 200\n" + m, "at least one target"},
		{"port-channel 1 arp-target 10.0.0.1\n" + m, "at least one target"},
		{"port-channel 1 arp-target 224.0.0.1\nport-channel 1 link-monitor arp 200\n" + m, "unicast IPv4"},
		{"port-channel 1 link-monitor mii 5\n" + m, "Invalid input"},
		{"port-channel 1 mode active-backup\nport-channel 1 primary eth9\n" + m, "not a member"},
		{"port-channel 1 primary eth1\n" + m, "needs mode active-backup"},
	} {
		_, err := parseIOS("router-id 1.1.1.1\n" + tc.conf)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want an error with %q", tc.conf, err, tc.want)
		}
	}
}

func TestPlanBondSettings(t *testing.T) {
	cmds := plan(t, bondIOS, l2State{})
	has(t, cmds,
		"ip link add po3 type bond mode active-backup miimon 0 arp_interval 200 arp_ip_target 10.0.0.1,10.0.0.2 xmit_hash_policy layer2+3 min_links 1",
		"ip link set po3 type bond primary eth2")
	if index(cmds, "ip link set eth2 master po3") > index(cmds, "ip link set po3 type bond primary eth2") {
		t.Error("primary set before the member is enslaved")
	}
	// LACP with system priority and min-links
	lacp := "router-id 1.1.1.1\nlacp system-priority 100\nport-channel 1 min-links 2\nport-channel 1 link-monitor mii 50\ninterface eth1\n channel-group 1 mode active\nend\n"
	cmds = plan(t, lacp, l2State{})
	has(t, cmds, "ip link add po1 type bond mode 802.3ad miimon 50 xmit_hash_policy layer2+3 lacp_rate slow ad_actor_sys_prio 100 min_links 2")
	// a running bond: monitoring and min-links change in place, the system priority needs a new bond
	st := l2State{Links: map[string]l2Link{"po1": {Kind: "bond", Alias: l2Alias, BondMode: "802.3ad", LACPRate: "slow", Hash: "layer2+3", SysPrio: 100, MIIMon: 100, MinLinks: 0}}}
	cmds = plan(t, lacp, st)
	has(t, cmds, "ip link set po1 type bond miimon 50 min_links 2")
	lacks(t, cmds, "ip link del po1")
	st.Links["po1"] = l2Link{Kind: "bond", Alias: l2Alias, BondMode: "802.3ad", LACPRate: "slow", Hash: "layer2+3", SysPrio: 65535, MIIMon: 50, MinLinks: 2}
	cmds = plan(t, lacp, st)
	has(t, cmds, "ip link del po1")
	// a bond in its wanted state is left alone
	st.Links["po1"] = l2Link{Kind: "bond", Alias: l2Alias, BondMode: "802.3ad", LACPRate: "slow", Hash: "layer2+3", SysPrio: 100, MIIMon: 50, MinLinks: 2}
	cmds = plan(t, lacp, st)
	lacks(t, cmds, "link del po1", "link add po1", "type bond miimon")
	// a removed primary needs a new bond (the kernel cannot clear it)
	st.Links["po3"] = l2Link{Kind: "bond", Alias: l2Alias, BondMode: "active-backup", Hash: "layer2+3", Primary: "eth2", ARPInterval: 200, ARPTargets: []string{"10.0.0.1", "10.0.0.2"}, MinLinks: 1}
	cmds = plan(t, strings.Replace(bondIOS, "port-channel 3 primary eth2\n", "", 1), st)
	has(t, cmds, "ip link del po3")
	// back to MII monitoring in place (the plan above dropped po3 from the state)
	st.Links["po3"] = l2Link{Kind: "bond", Alias: l2Alias, BondMode: "active-backup", Hash: "layer2+3", Primary: "eth2", ARPInterval: 200, ARPTargets: []string{"10.0.0.1", "10.0.0.2"}, MinLinks: 1}
	cmds = plan(t, "router-id 1.1.1.1\nport-channel 3 mode active-backup\nport-channel 3 primary eth2\ninterface eth1\n channel-group 3 mode on\ninterface eth2\n channel-group 3 mode on\nend\n", st)
	has(t, cmds, "ip link set po3 type bond arp_interval 0 miimon 100 min_links 0")
	lacks(t, cmds, "ip link del po3")
}

func TestParseBondingDetail(t *testing.T) {
	txt := `Ethernet Channel Bonding Driver: v6.6

Bonding Mode: fault-tolerance (active-backup)
Primary Slave: eth2 (primary_reselect always)
Currently Active Slave: eth2
MII Status: up
MII Polling Interval (ms): 0
ARP Polling Interval (ms): 200
ARP Missed Max: 2
ARP IP target/s (n.n.n.n form): 10.0.0.1, 10.0.0.2

Slave Interface: eth1
MII Status: down
Speed: Unknown
Duplex: Unknown
Link Failure Count: 3

Slave Interface: eth2
MII Status: up
Speed: 10000
Duplex: full
Link Failure Count: 0
`
	cs := parseBonding(3, "po3", txt)
	if cs.Mode != "active-backup" || cs.Active != "eth2" || cs.Primary != "eth2" || cs.ARPInterval != 200 || cs.ARPTargets != "10.0.0.1, 10.0.0.2" {
		t.Fatalf("%+v", cs)
	}
	if len(cs.Members) != 2 || cs.Members[0].Failures != 3 || cs.Members[1].Speed != "10000" || cs.Members[1].Duplex != "full" || !cs.Members[1].Bundled {
		t.Fatalf("%+v", cs.Members)
	}
}

func TestIGMPSnooping(t *testing.T) {
	ios := "router-id 1.1.1.1\nno ip igmp snooping\nvlan 10\ninterface eth1\n switchport access vlan 10\ninterface eth3\n bridge-group 2\nbridge 2\nend\n"
	c, err := parseIOS(ios)
	if err != nil || !c.L2.NoSnooping {
		t.Fatalf("%v %+v", err, c.L2)
	}
	txt := renderIOS(c)
	if !strings.Contains(txt, "no ip igmp snooping") {
		t.Errorf("rendering:\n%s", txt)
	}
	if c2, err := parseIOS(txt); err != nil || renderIOS(c2) != txt {
		t.Errorf("round trip: %v", err)
	}
	cmds := plan(t, ios, l2State{})
	has(t, cmds, "ip link add sw0 type bridge stp_state 0 ageing_time 30000 vlan_filtering 1 vlan_default_pvid 0 mcast_snooping 0",
		"ip link add bg2 type bridge stp_state 0 ageing_time 30000 mcast_snooping 0")
	// snooping back on: only bridges the kernel has with snooping off are touched
	on := "router-id 1.1.1.1\nip igmp snooping querier\nvlan 10\ninterface eth1\n switchport access vlan 10\nend\n"
	st := l2State{Links: map[string]l2Link{"sw0": {Kind: "bridge", Alias: l2Alias, SnoopOff: true}}}
	cmds = plan(t, on, st)
	has(t, cmds, "ip link set sw0 type bridge stp_state 0 ageing_time 30000 vlan_filtering 1 mcast_snooping 1 mcast_querier 1")
	st = l2State{Links: map[string]l2Link{"sw0": {Kind: "bridge", Alias: l2Alias, Querier: true}}}
	cmds = plan(t, "router-id 1.1.1.1\nvlan 10\ninterface eth1\n switchport access vlan 10\nend\n", st)
	has(t, cmds, "ip link set sw0 type bridge stp_state 0 ageing_time 30000 vlan_filtering 1 mcast_querier 0")
	// the defaults add nothing
	cmds = plan(t, "router-id 1.1.1.1\nvlan 10\ninterface eth1\n switchport access vlan 10\nend\n", l2State{})
	lacks(t, cmds, "mcast_")
}
