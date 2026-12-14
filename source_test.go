package main

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSourceAddr(t *testing.T) {
	old := interfaceAddrs
	defer func() { interfaceAddrs = old }()
	interfaceAddrs = func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"),
			netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::1")}, nil
	}
	for dest, want := range map[string]string{"192.0.2.9": "10.0.0.1", "2001:db8::9": "2001:db8::1", "fe80::9": "fe80::1"} {
		if a, err := sourceAddr("Loopback0", netip.MustParseAddr(dest)); err != nil || a.String() != want {
			t.Errorf("%s: %v %v", dest, a, err)
		}
	}
	interfaceAddrs = func(string) ([]netip.Addr, error) { return nil, nil }
	if _, err := sourceAddr("Loopback0", netip.MustParseAddr("192.0.2.9")); err == nil || !strings.Contains(err.Error(), "no IPv4 address") {
		t.Error(err)
	}
}

func TestInterfaceAsSource(t *testing.T) {
	const text = "router-id 1.1.1.1\ninterface loopback 0\n ip address 10.255.0.1 255.255.255.255\n" +
		"interface Tunnel1\n tunnel source Loopback 0\n tunnel destination 192.0.2.2\n" +
		"router bgp 65000\n neighbor 10.0.0.2 remote-as 65000\n neighbor 10.0.0.2 update-source lo0\n" +
		" neighbor 10.0.0.3 remote-as 65000\n neighbor 10.0.0.3 update-source GigabitEthernet0/0/1\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if got := []string{c.BGP.Neighbors[0].LocalAddress, c.BGP.Neighbors[1].LocalAddress}; !slices.Equal(got, []string{"Loopback0", "eth1"}) {
		t.Fatal(got)
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil {
		t.Fatal(err)
	}
	if e, err := parseIOS(renderIOS(d)); err != nil || renderIOS(e) != renderIOS(d) || !reflect.DeepEqual(c.Interfaces, d.Interfaces) {
		t.Fatal(err, renderIOS(d))
	}
	var cmds []string
	if _, err := startGRE(c.Interfaces, func(args ...string) ([]byte, error) {
		cmds = append(cmds, strings.Join(args, " "))
		return []byte("[]"), nil
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(cmds, "\n"), "type gre local 10.255.0.1 remote 192.0.2.2") {
		t.Fatalf("%q", cmds)
	}
	for _, bad := range []string{
		"interface Tunnel1\n tunnel source Loopback0\n tunnel destination 192.0.2.2\n",
		"router bgp 65000\n neighbor 10.0.0.2 remote-as 65000\n neighbor 10.0.0.2 update-source 10.0.0.300\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}
