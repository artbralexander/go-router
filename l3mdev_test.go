package main

import "testing"

func TestL3mdevNeeds(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       l3mdevNeed
	}{
		{"nothing", "hostname r\n", l3mdevNeed{}},
		{"a VRF alone", "vrf definition red\n", l3mdevNeed{}},
		{"BGP alone", "router bgp 65001\n", l3mdevNeed{}},
		{"BGP and a VRF", "vrf definition red\nrouter bgp 65001\n", l3mdevNeed{true, true}},
		{"BFD of an IGP in a VRF, no BGP", "vrf definition red\ninterface eth1\n vrf forwarding red\n ip address 10.1.0.1 255.255.255.0\n ip ospf 2 area 0\n ip ospf bfd\nrouter ospf 2 vrf red\n", l3mdevNeed{false, true}},
		{"IPsec outside VRFs", "vrf definition red\ncrypto ikev2 keyring K\n peer any\n  address 0.0.0.0 0.0.0.0\n  pre-shared-key a-long-key-with-many-characters\ncrypto ikev2 profile P\n match identity remote any\n authentication local pre-share\n authentication remote pre-share\n keyring local K\ncrypto ipsec profile P\n set ikev2-profile P\ninterface Tunnel1\n ip address 10.9.1.1 255.255.255.252\n tunnel source 192.0.2.1\n tunnel destination 198.51.100.1\n tunnel mode ipsec ipv4\n tunnel protection ipsec profile P\n", l3mdevNeed{}},
		{"IPsec over the global table and a front-door VRF", "vrf definition red\ncrypto ikev2 keyring K\n peer any\n  address 0.0.0.0 0.0.0.0\n  pre-shared-key a-long-key-with-many-characters\ncrypto ikev2 profile P\n match identity remote any\n authentication local pre-share\n authentication remote pre-share\n keyring local K\ncrypto ipsec profile P\n set ikev2-profile P\ninterface Tunnel1\n ip address 10.9.1.1 255.255.255.252\n tunnel source 192.0.2.1\n tunnel destination 198.51.100.1\n tunnel mode ipsec ipv4\n tunnel protection ipsec profile P\ninterface Tunnel2\n ip address 10.9.2.1 255.255.255.252\n tunnel source 192.0.2.1\n tunnel destination 198.51.100.2\n tunnel vrf red\n tunnel mode ipsec ipv4\n tunnel protection ipsec profile P\n", l3mdevNeed{false, true}},
	} {
		c, err := parseIOS("router-id 10.0.0.1\n" + tc.text)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := l3mdevNeeds(c); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// The value from before comes back with the last user, whatever it was.
func TestL3mdevApplyRestores(t *testing.T) {
	const tcp, udp = "net/ipv4/tcp_l3mdev_accept", "net/ipv4/udp_l3mdev_accept"
	k := map[string]string{tcp: "0", udp: "1"}
	read := func(p string) (string, error) { return k[p], nil }
	write := func(p, v string) error { k[p] = v; return nil }
	saved := map[string]string{}
	for i, s := range []struct {
		need     l3mdevNeed
		tcp, udp string
	}{
		{l3mdevNeed{}, "0", "1"},
		{l3mdevNeed{true, true}, "1", "1"},
		{l3mdevNeed{false, true}, "0", "1"},
		{l3mdevNeed{true, true}, "1", "1"},
		{l3mdevNeed{}, "0", "1"},
	} {
		l3mdevApply(s.need, saved, read, write)
		if k[tcp] != s.tcp || k[udp] != s.udp {
			t.Errorf("step %d: tcp %s udp %s, want %s %s", i, k[tcp], k[udp], s.tcp, s.udp)
		}
	}
	if len(saved) != 0 {
		t.Errorf("saved values left: %v", saved)
	}
}
