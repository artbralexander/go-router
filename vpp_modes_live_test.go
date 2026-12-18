package main

import (
	"fmt"
	"testing"
)

// A live change that moves a VPP port to the kernel (here NAT) must change a unit
// that re-applies the ports' modes to VPP, or the port keeps forwarding in VPP
// past NAT and the firewall until a restart.
func TestVPPPortModeChangeIsLive(t *testing.T) {
	base := "router-id 192.0.2.1\ndataplane vpp\n port vpp1 af-packet veth1\n port vpp2 af-packet veth2\n" +
		"interface vpp1\n ip address 192.168.1.1/24\n" + "interface vpp2\n ip address 203.0.113.2/24\n"
	c1, err := parseIOS(base)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := parseIOS(base + "access-list 1 permit 192.168.1.0 0.0.0.255\n" +
		"interface vpp1\n ip nat inside\ninterface vpp2\n ip nat outside\n" +
		"ip nat inside source list 1 interface vpp2 overload\n")
	if err != nil {
		t.Fatal(err)
	}
	if vppPortModes(c1)["vpp1"] != "" || vppPortModes(c2)["vpp1"] == "" {
		t.Fatalf("modes: before %q, after %q", vppPortModes(c1), vppPortModes(c2))
	}
	r := &Router{}
	for _, u := range r.units(c1, c2) {
		if u.name == "mtu" {
			if fmt.Sprint(u.spec(c1)) == fmt.Sprint(u.spec(c2)) {
				t.Fatal("the mtu unit does not see the port mode change: VPP keeps the old modes")
			}
			return
		}
	}
	t.Fatal("no mtu unit")
}

// A named pool with "network" serves broadcasts on the interfaces of its VRF with an
// address in its subnet (dhcp.go): on VPP those ports must be in kernel mode too, or
// no client gets a lease (VPP does not hand broadcast DISCOVERs to the kernel).
func TestVPPNetworkPoolPortsInKernel(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\nvrf definition red\ndataplane vpp\n port vpp1 af-packet veth1\n port vpp2 af-packet veth2\n port vpp3 af-packet veth3\n" +
		"interface vpp1\n vrf forwarding red\n ip address 192.168.40.1/24\n" +
		"interface vpp2\n ip address 192.168.41.1/24\n" +
		"interface vpp3\n ip address 192.168.40.1/24\n" +
		"ip dhcp pool red\n vrf red\n network 192.168.40.0 255.255.255.0\n default-router 192.168.40.1\n")
	if err != nil {
		t.Fatal(err)
	}
	m := vppPortModes(c)
	if m["vpp1"] != "DHCP server" {
		t.Errorf("vpp1 (VRF red, in the pool's network): %q", m["vpp1"])
	}
	if m["vpp2"] != "" || m["vpp3"] != "" {
		t.Errorf("vpp2 (other subnet) %q, vpp3 (other VRF) %q: want VPP", m["vpp2"], m["vpp3"])
	}
}
