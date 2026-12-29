package main

import (
	"strings"
	"testing"
)

const maintenanceConf = `hostname r1
router-id 192.0.2.1
system mode maintenance
!
interface eth0
 ip address 192.0.2.1 255.255.255.0
 ip ospf 1 area 0
 vrrp 5 address-family ipv4
  address 192.0.2.254 primary
  priority 200
!
router ospf 1
 max-metric router-lsa on-startup 60
!
router bgp 64500
 neighbor 192.0.2.2 remote-as 64501
!
`

// The drain is laid over the configuration the units see, and nowhere else.
func TestMaintenanceMode(t *testing.T) {
	c, err := parseIOS(maintenanceConf)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	if !strings.Contains(text, "system mode maintenance") || strings.Contains(text, "graceful-shutdown") {
		t.Fatalf("rendered:\n%s", text)
	}
	d := canonicalConfig(c)
	if !d.BGP.GracefulShutdown || !d.OSPF.MaxMetric.Administrative || d.OSPF.MaxMetric.External == nil || d.VRRP[0].Priority != 1 {
		t.Errorf("not drained: %+v %+v %+v", d.BGP, d.OSPF.MaxMetric, d.VRRP)
	}
	if c.BGP.GracefulShutdown || c.OSPF.MaxMetric.Administrative || c.VRRP[0].Priority != 200 {
		t.Error("the configuration itself was changed")
	}
	if renderIOS(c) != text {
		t.Error("the text was changed")
	}
	c.System.Maintenance = false
	if d := canonicalConfig(c); d.BGP.GracefulShutdown || d.OSPF.MaxMetric.Administrative || d.VRRP[0].Priority != 200 {
		t.Error("still drained in normal mode")
	}
}

// OSPFv3 instances of "router ospfv3" are resolved ones; the overlay must reach them, and
// VRFs.
func TestMaintenanceModeEverywhere(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
vrf definition red
 rd 64500:1
 address-family ipv4
!
system mode maintenance
interface eth0
 ipv6 address 2001:db8::1/64
 ospfv3 1 ipv6 area 0
 ip router isis
!
interface eth1
 vrf forwarding red
 ip address 198.51.100.1 255.255.255.0
 ip ospf 2 area 0
!
router ospfv3 1
 address-family ipv6 unicast
!
router ospf 2 vrf red
!
router isis
 net 49.0001.0000.0000.0001.00
!
router rip
 version 2
!
`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, i := range canonicalConfig(c).igpInstances() {
		if i.OSPF != nil && i.OSPF.MaxMetric != nil && i.OSPF.MaxMetric.Administrative {
			n++
		}
		if i.OSPF6 != nil && i.OSPF6.MaxMetric != nil && i.OSPF6.MaxMetric.Administrative {
			n++
		}
		if i.ISIS != nil && i.ISIS.SetOverload {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d of 3 instances drained", n)
	}
	s := systemMode(c, nil, []HSRPStatus{{ID: 7, Interface: "eth0", State: "Active"}})
	if s.Mode != "maintenance" || len(s.Drained) != 3 || len(s.Holds) != 2 {
		t.Errorf("%+v", s)
	}
}

// Leaving and entering is an in-place change: no session is reset.
func TestMaintenanceModeInPlace(t *testing.T) {
	in, err := parseIOS(maintenanceConf)
	if err != nil {
		t.Fatal(err)
	}
	out, err := parseIOS(strings.Replace(maintenanceConf, "system mode maintenance\n", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	a, b := canonicalConfig(out), canonicalConfig(in)
	if why := ospfRestartReason(a.OSPF, b.OSPF); why != "" {
		t.Errorf("OSPF restarts: %s", why)
	}
}
