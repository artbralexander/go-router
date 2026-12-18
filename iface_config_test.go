package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const ifaceIOS = `hostname r1
router-id 10.0.0.1
vrf definition red
!
arp 192.168.1.50 0011.2233.4455 arpa
arp vrf red 10.9.0.7 0011.2233.4466 arpa eth5
ipv6 neighbor 2001:db8:1::50 eth1 0011.2233.4477
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
interface eth1
 description uplink to core
 mac-address 0200.0000.0001
 ip address 192.168.1.1 255.255.255.0
 ip address 192.168.2.1 255.255.255.0 secondary
 ipv6 address 2001:db8:1::1/64
 ipv6 address 2001:db8:2::1/64
 ip proxy-arp
 ipv6 nd proxy 2001:db8:9::5
 speed 1000
 duplex full
 no negotiation auto
!
interface eth2
 ip unnumbered Loopback0
 shutdown
!
interface eth5
 vrf forwarding red
 ip address 10.9.0.1 255.255.255.0
!
interface eth3.100
 encapsulation dot1q 100 second-dot1q 200
 ip address 10.1.0.1 255.255.255.252
!
interface eth3.300
 encapsulation dot1ad 300 dot1q 7
 ip address 10.1.0.5 255.255.255.252
!
interface eth3.400
 encapsulation dot1ad 400
 ip address 10.1.0.9 255.255.255.252
!
`

func TestIfaceSettingsParseRender(t *testing.T) {
	c, err := parseIOS(ifaceIOS)
	if err != nil {
		t.Fatal(err)
	}
	eth1 := c.ifaceByName("eth1")
	want := InterfaceConf{Name: "eth1", Description: "uplink to core", MACAddress: "02:00:00:00:00:01",
		Addresses: []string{"192.168.1.1/24", "192.168.2.1/24", "2001:db8:1::1/64", "2001:db8:2::1/64"},
		ProxyARP:  true, ProxyND: []string{"2001:db8:9::5"}, Speed: 1000, Duplex: "full", NoNegotiation: true}
	if !reflect.DeepEqual(*eth1, want) {
		t.Errorf("eth1:\n got %+v\nwant %+v", *eth1, want)
	}
	if e := c.ifaceByName("eth2"); e.Unnumbered != "Loopback0" || !e.Shutdown {
		t.Errorf("eth2: %+v", *e)
	}
	if got := c.unnumberedAddrs(*c.ifaceByName("eth2")); !reflect.DeepEqual(got, []string{"10.255.0.1/32"}) {
		t.Errorf("unnumbered addresses %v", got)
	}
	q := c.ifaceByName("eth3.100")
	if q.VLANID != 100 || q.InnerVLAN != 200 || q.VLANProtocol != "" {
		t.Errorf("eth3.100: %+v", *q)
	}
	if o, p, ok := q.qinqOuter(); o != "eth3.q100" || p != "eth3" || !ok {
		t.Errorf("outer %s %s %v", o, p, ok)
	}
	ad := c.ifaceByName("eth3.300")
	if ad.VLANID != 300 || ad.InnerVLAN != 7 || ad.VLANProtocol != "802.1ad" {
		t.Errorf("eth3.300: %+v", *ad)
	}
	if o, _, _ := ad.qinqOuter(); o != "eth3.ad300" {
		t.Errorf("outer %s", o)
	}
	if _, _, ok := c.ifaceByName("eth3.400").qinqOuter(); ok {
		t.Error("a single 802.1ad tag has no outer device")
	}
	wantN := []StaticNeighbor{
		{Address: "192.168.1.50", MAC: "00:11:22:33:44:55"},
		{Address: "10.9.0.7", MAC: "00:11:22:33:44:66", Interface: "eth5", VRF: "red"},
		{Address: "2001:db8:1::50", MAC: "00:11:22:33:44:77", Interface: "eth1"},
	}
	if !reflect.DeepEqual(c.Neighbors, wantN) {
		t.Errorf("neighbors %+v", c.Neighbors)
	}
	if dev, err := c.neighborInterface(c.Neighbors[0]); dev != "eth1" || err != nil {
		t.Errorf("arp without interface resolves to %q, %v", dev, err)
	}
	// round trip: the text and the model
	text := renderIOS(c)
	for _, l := range []string{" encapsulation dot1q 100 second-dot1q 200", " encapsulation dot1ad 300 dot1q 7", " encapsulation dot1ad 400",
		" mac-address 0200.0000.0001", " no negotiation auto", " shutdown", " ip unnumbered Loopback0", "arp vrf red 10.9.0.7 0011.2233.4466 arpa eth5"} {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("rendering lacks %q:\n%s", l, text)
		}
	}
	back, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	a, _ := json.Marshal(c)
	b, _ := json.Marshal(back)
	if string(a) != string(b) {
		t.Errorf("round trip changed the configuration:\n%s\n%s", a, b)
	}
	if again := renderIOS(back); again != text {
		t.Errorf("second rendering differs:\n%s\n---\n%s", text, again)
	}
}

func TestIfaceSettingsRejected(t *testing.T) {
	base := "router-id 10.0.0.1\n"
	for _, tc := range []struct{ conf, want string }{
		{"interface eth1\n mac-address 0100.5e00.0001\n", "multicast"},
		{"interface eth1\n mac-address 0000.0000.0000\n", "all zeros"},
		{"interface Loopback1\n mac-address 0200.0000.0001\n", "Ethernet"},
		{"interface eth1\n speed 1234\n", "speed must be"},
		{"interface eth1\n speed 1000\n duplex half\n", "half duplex"},
		{"interface eth1.10\n speed 100\n", "Ethernet ports only"},
		{"interface Loopback1\n no negotiation auto\n", "Ethernet ports only"},
		{"interface eth1\n encapsulation dot1q 10 second-dot1q 20\n", "subinterface"},
		{"interface eth1.10\n encapsulation dot1q 10\n!\ninterface eth1.11\n encapsulation dot1q 10 second-dot1q 5\n", "already subinterface"},
		{"interface enp1s0f10.100\n encapsulation dot1ad 4000 dot1q 5\n", "15 characters"},
		{"interface eth2\n ip unnumbered eth9\n", "no IPv4 address"},
		{"interface eth2\n ip unnumbered eth2\n", "itself"},
		{"interface Loopback0\n ip address 10.0.0.9/32\n!\ninterface eth2\n ip unnumbered Loopback0\n ip address 10.1.1.1/24\n", "exclude"},
		{"vrf definition red\n!\ninterface Loopback0\n ip address 10.0.0.9/32\n!\ninterface eth2\n vrf forwarding red\n ip unnumbered Loopback0\n", "same VRF"},
		{"interface eth1\n ipv6 nd proxy fe80::1\n", "global IPv6"},
		{"arp 10.0.0.5 0011.2233.4455 arpa\n", "name the interface"},
		{"arp 10.0.0.5 ffff.ffff.ffff arpa eth1\n", "multicast"},
		{"arp 224.0.0.5 0011.2233.4455 arpa eth1\n", "unicast"},
		{"arp vrf blue 10.0.0.5 0011.2233.4455 arpa eth1\n", "not defined"},
	} {
		_, err := parseIOS(base + tc.conf)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want an error with %q", tc.conf, err, tc.want)
		}
	}
	// JSON input goes through the same checks
	for _, js := range []string{
		`{"router_id":"1.1.1.1","interfaces":[{"name":"eth1","duplex":"quarter"}]}`,
		`{"router_id":"1.1.1.1","interfaces":[{"name":"eth1.5","vlan_protocol":"802.1x"}]}`,
		`{"router_id":"1.1.1.1","interfaces":[{"name":"eth1.5","inner_vlan":5000}]}`,
		`{"router_id":"1.1.1.1","interfaces":[{"name":"lo","shutdown":true}]}`,
		`{"router_id":"1.1.1.1","static_neighbors":[{"address":"2001:db8::1","mac":"00:11:22:33:44:55"}]}`,
		`{"router_id":"1.1.1.1","static_neighbors":[{"address":"10.0.0.1","mac":"0011.2233.4455","interface":"eth1"}]}`,
		`{"router_id":"1.1.1.1","static_neighbors":[{"address":"10.0.0.1","mac":"00:11:22:33:44:55","interface":"eth1"},{"address":"10.0.0.1","mac":"00:11:22:33:44:56","interface":"eth1"}]}`,
		`{"router_id":"1.1.1.1","static_neighbors":[{"address":"bogus","mac":"00:11:22:33:44:55","interface":"eth1"}]}`,
	} {
		if _, err := parseConfig([]byte(js)); err == nil {
			t.Errorf("%s: accepted", js)
		}
	}
}

// The second encapsulation line replaces the first in configure terminal, and "speed
// auto" puts the default back.
func TestIfaceSettingsGrammarKeys(t *testing.T) {
	root := iosGrammar()[modeIf]
	for _, tc := range []struct{ a, b string }{
		{"encapsulation dot1q 100", "encapsulation dot1q 100 second-dot1q 5"},
		{"encapsulation dot1q 100 second-dot1q 5", "encapsulation dot1ad 100 dot1q 5"},
		{"speed 1000", "speed auto"},
		{"duplex full", "duplex auto"},
	} {
		na, ca, _, err := parseCanon(root, tc.a, false)
		if err != nil {
			t.Fatal(err)
		}
		nb, cb, _, err := parseCanon(root, tc.b, false)
		if err != nil {
			t.Fatal(err)
		}
		ka, kb := keyOf(na, ca, root), keyOf(nb, cb, root)
		if ka != kb || nodeAt(root, ca, ka) != nodeAt(root, cb, kb) {
			t.Errorf("%q and %q are different settings (keys %d, %d)", tc.a, tc.b, ka, kb)
		}
	}
}
