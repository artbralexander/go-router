package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

type gwRig struct {
	*massRig
	fib *fakeFIB
}

func newGWRig(t *testing.T, resolve bool) *gwRig {
	r := &gwRig{newMassRig(t), &fakeFIB{routes: map[netip.Prefix]Route{}}}
	r.v.mrib.fib = r.fib
	r.v.bgp.nhTrack = true
	r.v.gw.Resolve = resolve
	return r
}

// follow does what the BGP instance's loop does after a change of the RIB.
func (r *gwRig) follow() { r.v.bgp.nextHopScan() }

func (r *gwRig) type5(vtep, prefix, gw string, vni uint32, esi esiID) nlri {
	e := &evpnRoute{Type: evpnIPPrefix, RD: rdIP(ip(vtep), 5), ESI: esi, Prefix: pfx(prefix), Labels: []uint32{vni}}
	if gw != "" {
		e.GW = ip(gw)
	}
	n := r.put(e, vtep, 0)
	r.follow()
	return n
}

func (r *gwRig) kernel(step, prefix, want string) {
	r.t.Helper()
	got := "none"
	if x, ok := r.fib.routes[pfx(prefix)]; ok {
		var hops []string
		for _, h := range x.paths() {
			hops = append(hops, h.Addr.String())
		}
		got = strings.TrimSpace(x.Encap + " " + strings.Join(hops, "+"))
		if x.Encap == "vxlan" && (x.VNI != 5000 || !x.Onlink || x.Ifindex != 7) {
			r.t.Errorf("%s: %+v", step, x)
		}
	}
	if got != want {
		r.t.Errorf("%s: %s: %s, want %s", step, prefix, got, want)
	}
}

func TestEVPNGatewayFollowsHost(t *testing.T) {
	const a, b, c, fw, net = "10.255.0.2", "10.255.0.3", "10.255.0.4", "192.168.100.50", "10.8.0.0/16"
	r := newGWRig(t, true)
	r.type5(a, net, fw, 5000, esiID{})
	r.kernel("nobody knows the gateway", net, "none")
	h := r.host(a, esiID{}, fw, 0)
	r.follow()
	r.kernel("behind a", net, "vxlan "+a)
	// it moves: only the MAC/IP route changes
	h2 := r.host(b, esiID{}, fw, 1)
	r.follow()
	r.kernel("behind b", net, "vxlan "+b)
	r.drop(h)
	r.follow()
	r.kernel("a has withdrawn it", net, "vxlan "+b)
	// through the subnet's route while the host has none
	r.host(b, esiID{}, "192.168.100.51", 0)
	r.type5(c, "192.168.101.0/24", "", 5000, esiID{})
	r.type5(c, "10.9.0.0/16", "192.168.101.7", 0, esiID{})
	r.kernel("through a subnet", "10.9.0.0/16", "vxlan "+c)
	// this VTEP has the gateway's subnet too: still where the gateway is
	testConnected(r.v.mrib, "192.168.100.0/24")
	r.follow()
	r.kernel("connected, but behind b", net, "vxlan "+b)
	// it comes to this VTEP, which has no route for a host of its own
	r.drop(h2)
	r.follow()
	r.kernel("here", net, fw)
	r.host(b, esiID{}, fw, 2)
	r.follow()
	r.kernel("and back behind b", net, "vxlan "+b)
}

func TestEVPNGatewayDefaults(t *testing.T) {
	const a, b, fw, net = "10.255.0.2", "10.255.0.3", "192.168.100.50", "10.8.0.0/16"
	r := newGWRig(t, false)
	r.host(b, esiID{}, fw, 0)
	r.type5(a, net, fw, 5000, esiID{})
	r.kernel("not asked to resolve: as before", net, "vxlan "+a)
	r.type5(a, net, fw, 0, esiID{})
	r.kernel("without a VNI there is only the gateway", net, "vxlan "+b)
	r.type5(a, net, "", 0, esiID{})
	r.kernel("neither", net, "none")
	r.type5(a, net, fw, 5000, mhTestESI)
	r.kernel("two overlay indexes", net, "none")
	r.type5(a, net, fw, 5000, esiID{})
	r.kernel("again", net, "vxlan "+a)
	r.v.gw.Resolve = true
	r.m.releak()
	r.m.drain()
	r.kernel("switched on", net, "vxlan "+b)
	if len(r.m.rmacRef) != 1 { // of the host
		t.Errorf("router MACs: %v", r.m.rmacRef)
	}
	// a gateway inside the prefix does not lead to itself
	r.type5(a, "192.168.200.0/24", "192.168.200.9", 5000, esiID{})
	r.kernel("own prefix", "192.168.200.0/24", "none")
	// IPv6
	r.type5(a, "2001:db8:8::/48", "2001:db8:100::50", 5000, esiID{})
	r.kernel("v6 gateway unknown", "2001:db8:8::/48", "none")
	r.host(b, esiID{}, "2001:db8:100::50", 0)
	r.follow()
	r.kernel("v6", "2001:db8:8::/48", "vxlan "+b)
}

// Gateways at several VTEPs share the traffic, with maximum-paths.
func TestEVPNGatewayECMP(t *testing.T) {
	r := newGWRig(t, true)
	r.v.bgp.cfg.MaximumPathsEBGP, r.v.bgp.cfg.MaximumPathsIBGP = 4, 4
	r.host("10.255.0.2", esiID{}, "192.168.100.50", 0)
	r.host("10.255.0.3", esiID{}, "192.168.100.51", 0)
	r.type5("10.255.0.2", "10.8.0.0/16", "192.168.100.50", 5000, esiID{})
	r.type5("10.255.0.3", "10.8.0.0/16", "192.168.100.51", 5000, esiID{})
	r.kernel("two gateways", "10.8.0.0/16", "vxlan 10.255.0.2+10.255.0.3")
}

func TestEVPNGatewayExport(t *testing.T) {
	const fw = "192.168.100.50"
	r := newGWRig(t, false)
	r.v.gw.Subnets = []netip.Prefix{pfx("192.168.100.1/24")}
	testConnected(r.v.mrib, "192.168.100.0/24")
	testConnected(r.v.mrib, "172.16.0.0/24")
	r.v.cfg.BGP = &VRFBGPConfig{AFOptions: map[string]BGPAFOptions{"ipv4": {ExportGatewayIP: true}}}
	gw := func(step, prefix, want string) {
		t.Helper()
		r.m.drain()
		n, _ := r.v.type5(pfx(prefix))
		d := r.global.dests[n]
		if d == nil || d.best == nil {
			t.Fatalf("%s: no type 5 route", step)
		}
		e, err := evpnFromKey(n.EVPN, d.best.extra)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if g := e.overlayGateway(); g.IsValid() {
			got = g.String()
		}
		if got != want || e.Labels[0] != 5000 || routerMACOf(d.best.Attrs) == nil {
			t.Errorf("%s: gateway %q (%+v), want %q", step, got, e, want)
		}
	}
	static := func(prefix string, nhs ...string) {
		x := &Route{Prefix: pfx(prefix), Proto: "static", Distance: 1, NextHop: ip(nhs[0])}
		for _, h := range nhs[1:] {
			x.Alt = append(x.Alt, PathNH{Addr: ip(h)})
		}
		r.v.mrib.Set(x)
		r.v.bgp.SetLocal(prefixNLRI(x.Prefix), &pathAttrs{Origin: originIncomplete}, nil)
	}
	static("10.8.0.0/16", fw)
	gw("a static route", "10.8.0.0/16", fw)
	static("10.8.0.0/16", fw, "192.168.100.51")
	gw("two next hops", "10.8.0.0/16", "")
	static("10.8.0.0/16", "172.16.0.9")
	gw("a next hop whose address is not advertised", "10.8.0.0/16", "")
	static("10.8.0.0/16", "192.168.100.1")
	gw("the router itself", "10.8.0.0/16", "")
	at := ceAttrs()
	at.NextHop = ip(fw)
	r.v.bgp.addPath(r.ce, prefixNLRI(pfx("10.9.0.0/16")), at, nil)
	gw("from BGP", "10.9.0.0/16", fw)
	r.v.cfg.BGP.AFOptions = nil
	r.m.releak()
	gw("off", "10.9.0.0/16", "")
}

func TestEVPNGatewayConfig(t *testing.T) {
	c, err := parseIOS(`router-id 10.0.0.1
fabric forwarding anycast-gateway-mac 0200.5e00.0001
vrf definition red
 vni 5000
interface br100
 vrf forwarding red
 ip address 192.168.100.1 255.255.255.0
 fabric forwarding mode anycast-gateway
interface br200
 vrf forwarding red
 ip address 192.168.200.1 255.255.255.0
router bgp 65001
 neighbor 10.0.0.9 remote-as 65001
 address-family l2vpn evpn
  neighbor 10.0.0.9 activate
  enable-resolve-overlay-index
 address-family ipv4 vrf red
  redistribute static
  export-gateway-ip
l2vpn evpn
 vtep source 10.0.0.1
 vni 100
 vni 200
end
`)
	if err != nil {
		t.Fatal(err)
	}
	if g := c.vrfGateways("red"); !g.Resolve || !reflect.DeepEqual(g.Subnets, []netip.Prefix{pfx("192.168.100.1/24")}) {
		t.Errorf("gateways %+v", g)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !jsonEqual(c, back) {
		t.Errorf("round trip: %v\n%s", err, renderIOS(c))
	}
	for _, bad := range []string{`"af_options":{"ipv4":{"resolve_overlay_index":true}}`, `"af_options":{"ipv4":{"export_gateway_ip":true}}`, `"af_options":{"evpn":{"dmzlink_bw":true}}`} {
		if _, err := parseConfig([]byte(`{"router_id":"10.0.0.1","bgp":{"asn":65001,` + bad + `}}`)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
