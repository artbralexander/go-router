package main

import (
	"strings"
	"testing"
)

// An uplink with NAT drops what nobody asked for; OSPF enabled by a network statement
// asks for its packets as "ip ospf 1 area 0" does.
func TestFirewallAcceptsOSPFOfNetworkStatements(t *testing.T) {
	conf := func(ospf string) string {
		c, err := parseIOS(`router-id 192.0.2.1
interface eth0
 ip address 192.0.2.1 255.255.255.0
 ip nat outside
interface eth1
 ip address 198.51.100.1 255.255.255.0
 ip nat inside
access-list 1 permit 198.51.100.0 0.0.0.255
ip nat inside source list 1 interface eth0 overload
router ospf 1
` + ospf)
		if err != nil {
			t.Fatal(err)
		}
		a := &allowList{c: c, seen: map[string]bool{}}
		a.protocols()
		for _, l := range a.lines {
			if strings.Contains(l, "l4proto 89") {
				return l
			}
		}
		return ""
	}
	if s := conf(" network 192.0.2.0 0.0.0.255 area 0\n"); !strings.Contains(s, `"eth0"`) || strings.Contains(s, "eth1") {
		t.Errorf("rule: %q", s)
	}
	if s := conf(" network 192.0.2.0 0.0.0.255 area 0\n passive-interface eth0\n"); s != "" {
		t.Errorf("a passive interface was opened: %q", s)
	}
	if s := conf(" network 203.0.113.0 0.0.0.255 area 0\n"); s != "" {
		t.Errorf("an interface that runs no OSPF was opened: %q", s)
	}
}
