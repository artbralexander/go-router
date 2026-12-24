package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const v6A, v6B, v6C = "2001:db8::1", "2001:db8::2", "2001:db8::3"

func TestVTEPAddress(t *testing.T) {
	for s, ok := range map[string]bool{"10.0.0.1": true, "2001:db8::1": true, "fd00::1": true, "": false, "10.0.0": false,
		"fe80::1": false, "fe80::1%eth0": false, "::": false, "0.0.0.0": false, "ff02::1": false, "::ffff:10.0.0.1": false} {
		if _, err := parseVTEP(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
	for in, want := range map[string]string{"2001:DB8:0::1": "2001:db8::1", "10.0.0.1": "10.0.0.1"} {
		c, err := parseIOS("hostname r\nrouter-id 10.0.0.1\nrouter bgp 65000\nl2vpn evpn\n vtep source " + in + "\nend\n")
		if err != nil {
			t.Fatal(err)
		}
		if out := renderIOS(c); !strings.Contains(out, " vtep source "+want+"\n") {
			t.Errorf("%s:\n%s", in, out)
		}
	}
	if _, err := parseIOS("hostname r\nl2vpn evpn\n vtep source fe80::1\nend\n"); err == nil {
		t.Error("a link-local VTEP address was accepted")
	}
}

func TestVTEPNextHops(t *testing.T) {
	for a, want := range map[string]string{"10.0.0.1": "[10.0.0.1 ::ffff:10.0.0.1]", v6A: "[2001:db8::1]"} {
		if got := fmt.Sprint(vtepNextHops(ip(a))); got != want {
			t.Errorf("%s: %s", a, got)
		}
		if got, ok := pmsiEndpoint(pmsiIngressReplication(10100, ip(a))); !ok || got != ip(a) {
			t.Errorf("PMSI endpoint %s: %s", a, got)
		}
	}
	if _, ok := pmsiEndpoint([]byte{0, 6, 0, 0, 1, 10, 0}); ok {
		t.Error("an endpoint of 2 octets was taken")
	}
}

func TestVXLANMoved(t *testing.T) {
	link := func(vni uint32, a string) []byte {
		info := rtattr(rtattr(nil, 1, []byte("vxlan\x00")), 2|nlaFNested, vxlanLinkData(vni, ip(a)))
		return rtattr(nil, 18|nlaFNested, info)
	}
	for _, x := range []struct {
		attrs []byte
		moved bool
	}{
		{link(5, "10.0.0.1"), false}, {link(5, "10.0.0.2"), true}, {link(6, "10.0.0.1"), true}, {link(5, v6A), true},
		{nil, false}, {rtattr(nil, 18, rtattr(nil, 1, []byte("bridge\x00"))), false},
		{rtattr(nil, 18, rtattr(rtattr(nil, 1, []byte("vxlan\x00")), 2, rtattr(nil, iflaVxlanID, nlU32(5)))), false}, // no local address
	} {
		if got := vxlanMoved(x.attrs, 5, ip("10.0.0.1")); got != x.moved {
			t.Errorf("%x: moved %v", x.attrs, got)
		}
	}
	if vxlanMoved(link(5, v6A), 5, ip(v6A)) {
		t.Error("the IPv6 device is made again every time")
	}
}

func TestEVPNMHRulesIPv6(t *testing.T) {
	r := mhRules(map[netip.Addr]uint32{ip(v6B): 0x5e01})
	for _, w := range []string{"delete table ip bgprouter_evpnmh", "delete table ip6 bgprouter_evpnmh", "type ipv6_addr : mark", "2001:db8::2 : 0x5e01", "meta mark set ip6 saddr map @vteps"} {
		if !strings.Contains(r, w) {
			t.Errorf("no %q in\n%s", w, r)
		}
	}
}

// Routes of VTEPs of the other family are left out: a device has one family.
func TestEVPNOtherFamily(t *testing.T) {
	r := newMHRig(t, []string{vA, v6B, v6C}, map[string]mhSegPlan{vA: prefSeg(1), v6B: prefSeg(2)})
	for _, n := range r.nodes { // EVPN.run does it
		v := n.e.vnis[mhVNI]
		n.e.bgp.SetLocal(n.e.imetNLRI(v), n.e.attrs(v, true), nil)
	}
	r.hear(v6B, "po1", mhHost)
	r.poll(2 * time.Second)
	r.want("learned", map[string]string{vA: "", v6B: "po1", v6C: v6B})
	if f := r.nodes[vA].dp.floods; len(f) != 0 {
		t.Errorf("floods of the IPv4 VTEP: %v", f)
	}
	if f := r.nodes[v6B].dp.floods; len(f) != 1 || !f[ip(v6C)] {
		t.Errorf("floods of an IPv6 VTEP: %v", f)
	}
	// they do not see each other's segment routes, so both forward: the log and the
	// documentation say that a segment's VTEPs need one family
	if g := r.nodes[v6C].e.mh.groups; len(g) != 1 {
		t.Errorf("groups %v", g)
	}
}

func TestVPPEVPNIPv6Underlay(t *testing.T) {
	c := evpnVPPConfig(t)
	c.Interfaces[0].Addresses = append(c.Interfaces[0].Addresses, v6A+"/64")
	c.EVPN.VTEP = v6A
	if on, why := vppEVPN(c); !on {
		t.Fatalf("EVPN not in VPP: %s", why)
	}
	d, f := evpnRig(t)
	rmac := net.HardwareAddr{2, 0, 10, 255, 0, 1}
	x := &vppVRFDataplane{vrfDataplane: &fakeVRFDP{}, d: d, vnis: map[int]uint32{}}
	br, vx, err := x.EnsureL3VNI(7, 1001, 5000, ip(v6A), rmac)
	if err != nil {
		t.Fatal(err)
	}
	far := net.HardwareAddr{2, 0, 10, 255, 0, 9}
	if err := x.AddRMAC(br, vx, ip(v6B), far); err != nil {
		t.Fatal(err)
	}
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d, table: 1001}
	for _, p := range []string{"10.50.0.0/24", "2001:db8:50::/64"} {
		_ = tee.Replace(&Route{Prefix: netip.MustParsePrefix(p), NextHop: ip(v6B), Proto: "bgp", Encap: "vxlan", VNI: 5000, Ifindex: 50, Onlink: true})
	}
	d.sync()
	bvi, tun := f.bviOf(5000), f.vxlanSw(ip(v6B), 5000)
	if tun == 0 || f.l2fib["5000 02:00:0a:ff:00:09"] != tun {
		t.Fatalf("tunnel %d, MACs %v", tun, f.l2fib)
	}
	var nb []string
	for k := range f.neigh {
		if strings.HasPrefix(k, fmt.Sprintf("%d ", bvi)) {
			nb = append(nb, k)
		}
	}
	if want := []string{fmt.Sprintf("%d %s %s", bvi, v6B, far)}; !slices.Equal(nb, want) {
		t.Errorf("neighbours %v, want %v", nb, want)
	}
	for _, p := range []string{"10.50.0.0/24", "2001:db8:50::/64"} {
		if g := f.route(1001, p); g == nil || g.Paths[0].NextHop != ip(v6B) || g.Paths[0].Proto != vppNHIP6 || g.Paths[0].SwIfIndex != bvi {
			t.Errorf("route %s: %+v", p, g)
		}
	}
}
