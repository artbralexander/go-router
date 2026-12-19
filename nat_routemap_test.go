package main

import (
	"reflect"
	"strings"
	"testing"
)

const natRouteMapConfig = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
 ip nat outside
!
interface eth1
 ip address 198.51.100.2/24
 ip nat outside
!
interface lan0
 ip address 10.0.0.1/24
 ip nat inside
!
ip access-list standard NONAT
 permit 10.0.0.9
ip access-list standard USERS
 deny 10.0.0.8
 permit 10.0.0.0 0.0.0.255
access-list 7 permit 10.0.1.0 0.0.0.255
route-map NATMAP deny 10
 match ip address NONAT
route-map NATMAP permit 20
 match ip address USERS 7
 match interface eth0
route-map NATMAP permit 30
ip nat inside source route-map NATMAP interface eth0 overload
`

// Route-map NAT: entries in order, a list's deny moves on, a deny entry exempts.
func TestNATRouteMap(t *testing.T) {
	c, s := natRuleset(t, natRouteMapConfig)
	for _, want := range []string{
		"chain list_1 {\n      ip saddr 10.0.0.9 counter return comment \"list 1 exempt\"\n      goto list_1_1_0\n    }",
		"chain list_1_1_0 {\n      oifname != { \"eth0\" } goto list_1_2_0\n      ip saddr 10.0.0.8 goto list_1_1_1\n      ip saddr 10.0.0.0/24 counter masquerade comment \"list 1 out\"\n      goto list_1_1_1\n    }",
		"chain list_1_1_1 {\n      oifname != { \"eth0\" } goto list_1_2_0\n      ip saddr 10.0.1.0/24 counter masquerade comment \"list 1 out\"\n      goto list_1_2_0\n    }",
		"chain list_1_2_0 {\n      counter masquerade comment \"list 1 out\"\n    }",
		`oifname "eth0" jump list_1`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
	text := renderIOS(c)
	wantLines(t, text, "ip nat inside source route-map NATMAP interface eth0 overload")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	// the statement follows a change to the route-map
	_, s2 := natRuleset(t, strings.Replace(natRouteMapConfig, "route-map NATMAP permit 30\n", "", 1))
	if strings.Contains(s2, "list_1_2_0") || !strings.Contains(s2, "goto list_1_1_1\n      ip saddr 10.0.0.0/24") {
		t.Errorf("a removed entry stayed:\n%s", s2)
	}
	if !strings.Contains(s2, "counter masquerade comment \"list 1 out\"\n      return\n    }") {
		t.Errorf("the last list must end the statement:\n%s", s2)
	}
}

func TestNATRouteMapErrors(t *testing.T) {
	base := strings.Replace(natRouteMapConfig, "ip nat inside source route-map NATMAP interface eth0 overload\n", "", 1)
	for _, bad := range []string{
		"ip nat inside source route-map NONE interface eth0 overload\n",
		"route-map NATMAP permit 40\n match tag 5\nip nat inside source route-map NATMAP interface eth0 overload\n",
		"route-map NATMAP permit 40\n set metric 5\nip nat inside source route-map NATMAP interface eth0 overload\n",
		"route-map NATMAP permit 40\n match ip address MISSING\nip nat inside source route-map NATMAP interface eth0 overload\n",
	} {
		c, err := parseIOS(base + bad)
		if err == nil {
			_, err = compileRouterFirewall(c)
		}
		if err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	// the statement names the route-map, not a list
	c, _ := natRuleset(t, natRouteMapConfig)
	if len(c.Firewall.SourceNAT) != 1 || c.Firewall.SourceNAT[0].RouteMap != "NATMAP" || c.Firewall.SourceNAT[0].List != "" {
		t.Fatalf("statement: %+v", c.Firewall.SourceNAT)
	}
}
