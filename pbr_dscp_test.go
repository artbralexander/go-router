package main

import (
	"strings"
	"testing"
)

// Policy routing matches DSCP through the access lists, IPv4 and IPv6, as IOS does.
func TestPBRMatchesDSCP(t *testing.T) {
	c, err := parseIOS(`router-id 1.1.1.1
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip policy route-map RM
 ipv6 address 2001:db8::1/64
 ipv6 policy route-map RM6
ip access-list extended VOICE
 permit ip any any dscp ef
ipv6 access-list V6
 permit ipv6 any any dscp af41
route-map RM permit 10
 match ip address VOICE
 set ip next-hop 10.0.0.9
route-map RM6 permit 10
 match ipv6 address V6
 set ipv6 next-hop 2001:db8::9
`)
	if err != nil {
		t.Fatal(err)
	}
	p, err := compilePBR(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip dscp 46 counter meta mark set", "ip6 dscp 34 counter meta mark set"} {
		if !strings.Contains(p.Script, want) {
			t.Errorf("missing %q in\n%s", want, p.Script)
		}
	}
}
