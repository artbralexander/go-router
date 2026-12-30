package main

import (
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// fabricGW is VRF red of a gateway whose fabrics have L3VNI 5000 and 6000.
func fabricGW() VRFConfig {
	return VRFConfig{VNI: 5000, RouteTargets: []string{"65000:5000"}, VNIExternal: 6000, RouteTargetsExternal: []string{"65000:6000"}}
}

// twoVNIs is TestEVPNBorderTwoFabrics' network with another L3VNI in fabric b.
func twoVNIs(t *testing.T, seed int64) *bgNet {
	w := &bgNet{t: t, nodes: map[string]*bgNode{}, r: rand.New(rand.NewSource(seed))}
	w.node("a", 1, borderPlan{})
	w.nodeVRF("b", 2, borderPlan{}, VRFConfig{VNI: 6000, RouteTargets: []string{"65000:6000"}})
	gw := borderPlan{Fabrics: true, External: []string{"b"}, EVPN: did("65000:1"), EVPNOther: did("65000:2")}
	for i, g := range []string{"g1", "g2"} {
		n := w.nodeVRF(g, 3+i, gw, fabricGW())
		n.v.brIdx, n.v.brExt, n.v.hostRoutes = 50, 60, true
		w.join("a", g, famEVPN, false)
		w.join("b", g, famEVPN, true)
		w.nodes["b"].sess[g].peer.cfg.AFOptions = nil
		n.m.syncFabricHosts()
	}
	w.nodes["a"].v.hostRoutes, w.nodes["b"].v.hostRoutes = true, true
	w.join("g1", "g2", famEVPN, false)
	return w
}

// host announces a host's address behind a leaf, as symmetric IRB does.
func (w *bgNet) host(leaf, addr string) nlri {
	n := w.nodes[leaf]
	e := &evpnRoute{Type: evpnMACIP, RD: rdIP(n.addr, 100), MAC: hwaddr(mhHost), IP: ip(addr), Labels: []uint32{10100, n.v.cfg.VNI}}
	k, extra := e.nlri()
	at := &pathAttrs{Origin: originIGP, NextHop: n.addr}
	at.ExtCommunities = append(slices.Clone(n.v.p.evpnExportRT), encapVXLAN(), routerMACComm(n.v.rmac))
	n.global.SetLocal(k, at, extra)
	return k
}

// Each fabric gets the routes with its own L3VNI and route targets, and each gateway sends
// with the VNI of the leaf, with two gateways, both address families and hosts.
func TestEVPNFabricVNI(t *testing.T) {
	for seed := range int64(20) {
		w := twoVNIs(t, seed)
		a, b := []string{"10.1.0.0/16", "2001:db8:1::/48", "10.3.0.9/32", "2001:db8:3::9/128"}, []string{"10.2.0.0/16", "2001:db8:2::/48", "10.4.0.9/32", "2001:db8:4::9/128"}
		for _, x := range []struct {
			leaf string
			ps   []string
		}{{"a", a}, {"b", b}} {
			w.originate(x.leaf, x.ps[0])
			w.originate(x.leaf, x.ps[1])
		}
		hosts := map[string][]nlri{"a": {w.host("a", "10.3.0.9"), w.host("a", "2001:db8:3::9")}, "b": {w.host("b", "10.4.0.9"), w.host("b", "2001:db8:4::9")}}
		w.settle("start")
		for i := range a {
			w.want("start", a[i], "b=g1|g2", "g1=a", "g2=a")
			w.want("start", b[i], "a=g1|g2", "g1=b", "g2=b")
		}
		for leaf, vni := range map[string]uint32{"a": 5000, "b": 6000} {
			rt := fmt.Sprintf("65000:%d", vni)
			for n, d := range w.nodes[leaf].global.dests {
				for _, x := range d.paths {
					if x.src == nil {
						continue
					}
					er, err := evpnFromKey(n.EVPN, x.extra)
					if err != nil || !isType5(n) || er.Labels[0] != vni || !hasRT(x.Attrs, rt) || hasRT(x.Attrs, fmt.Sprintf("65000:%d", 11000-vni)) ||
						routerMACOf(x.Attrs).String() != routerMAC(x.Attrs.NextHop).String() {
						t.Errorf("%s has %v with %+v from %s: %v", leaf, n, er, x.Attrs.NextHop, err)
					}
				}
			}
		}
		// the gateways' own table: the VNI and device of the leaf's fabric
		for _, g := range []string{"g1", "g2"} {
			seen := 0
			for _, r := range w.nodes[g].v.mrib.Selected() {
				want, dev := uint32(5000), 50
				if slices.Contains(b, r.Prefix.String()) {
					want, dev = 6000, 60
				}
				if seen++; r.VNI != want || r.Ifindex != dev {
					t.Errorf("%s: %s with vni %d through %d, want %d through %d", g, r.Prefix, r.VNI, r.Ifindex, want, dev)
				}
			}
			if seen < len(a)+len(b) {
				t.Errorf("%s has %d routes", g, seen)
			}
		}
		// a route of the gateway's own is announced to both, each time with that side's VNI
		w.originate("g1", "10.9.0.0/16")
		w.settle("own")
		w.want("own", "10.9.0.0/16", "a=g1", "b=g1", "g2=g1")
		w.stop("g1", "10.9.0.0/16")

		// g1 loses fabric b: through g2 with the first VNI, and b's way back is g2
		for _, e := range [][2]string{{"g1", "b"}, {"b", "g1"}} {
			n := w.nodes[e[0]]
			for k, d := range n.global.dests {
				if slices.ContainsFunc(d.paths, func(p *bgpPath) bool { return p.src == n.sess[e[1]] }) {
					n.global.withdrawPath(n.sess[e[1]], k)
				}
			}
			delete(n.sess, e[1])
			delete(n.sent, e[1])
		}
		w.settle("g1 lost b")
		for i := range a {
			w.want("g1 lost b", b[i], "a=g2", "g1=g2", "g2=b")
			w.want("g1 lost b", a[i], "b=g2")
		}
		for _, r := range w.nodes["g1"].v.mrib.Selected() {
			if r.VNI != 5000 || r.Ifindex != 50 {
				t.Errorf("g1 without b: %s with vni %d through %d", r.Prefix, r.VNI, r.Ifindex)
			}
		}

		for leaf, ps := range map[string][]string{"a": a, "b": b} {
			w.stop(leaf, ps[0])
			w.stop(leaf, ps[1])
			for _, h := range hosts[leaf] {
				w.nodes[leaf].global.RemoveLocal(h)
			}
		}
		w.settle("gone")
		for name, n := range w.nodes {
			if len(n.v.bgp.dests) != 0 || len(n.global.dests) != 0 || len(n.m.rmacRef) != 0 || len(n.v.imported) != 0 || len(n.m.hosts) != 0 {
				t.Errorf("%s keeps %v %v, router macs %v, hosts %v", name, n.v.bgp.dests, n.global.dests, n.m.rmacRef, n.m.hosts)
			}
		}
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

type rmacDP struct {
	fakeVRFDP
	have map[string]bool
}

func (x *rmacDP) AddRMAC(br, vx int, vtep netip.Addr, mac net.HardwareAddr) error {
	x.have[fmt.Sprintf("%d/%d %s %s", br, vx, vtep, mac)] = true
	return nil
}

func (x *rmacDP) DelRMAC(br, vx int, vtep netip.Addr, mac net.HardwareAddr) error {
	delete(x.have, fmt.Sprintf("%d/%d %s %s", br, vx, vtep, mac))
	return nil
}

// One VTEP with routes of both VNIs has its router MAC on both devices, and each goes with
// the last route that needs it. A VNI that the VRF does not have cannot be used.
func TestEVPNFabricVNIDevices(t *testing.T) {
	vc := fabricGW()
	vc.Name = "red"
	r := newVRFRig(t, vc, &PolicyConfig{})
	dp := &rmacDP{have: map[string]bool{}}
	r.m.dp = dp
	r.v.brIdx, r.v.vxIdx, r.v.brExt, r.v.vxExt = 50, 51, 60, 61
	mac := hwaddr("02:00:00:00:00:09")
	put := func(p string, vni uint32) nlri {
		n, extra := (&evpnRoute{Type: evpnIPPrefix, RD: rdIP(ip("2.2.2.2"), 1), Prefix: pfx(p), Labels: []uint32{vni}}).nlri()
		a := peAttrs("65000:5000")
		a.ExtCommunities = append(a.ExtCommunities, routerMACComm(mac))
		r.global.addPath(r.pe, n, a, extra)
		r.m.drain()
		return n
	}
	check := func(step string, want ...string) {
		t.Helper()
		if got := sortedKeys(dp.have); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", step, got, want)
		}
	}
	const one, two = "50/51 2.2.2.2 02:00:00:00:00:09", "60/61 2.2.2.2 02:00:00:00:00:09"
	n1 := put("10.1.0.0/16", 5000)
	check("first", one)
	n2 := put("10.2.0.0/16", 6000)
	check("both", one, two)
	put("10.3.0.0/16", 7000)
	check("a third vni", one, two)
	if len(r.v.imported) != 2 {
		t.Errorf("imported %v", r.v.imported)
	}
	put("10.1.0.0/16", 6000) // the same route with another VNI
	check("moved", two)
	r.global.withdrawPath(r.pe, n1)
	r.m.drain()
	check("one left", two)
	r.global.withdrawPath(r.pe, n2)
	r.m.drain()
	check("none")
}

// A VRF without a second L3VNI is not touched by another one's.
func TestEVPNFabricVNIOthers(t *testing.T) {
	r := newMassRig(t)
	ext := &session{peer: &Peer{addr: ip("10.9.9.9"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000, AFOptions: map[string]NeighborAFOptions{"evpn": {PeerType: peerFabricExternal}}}},
		local4: ip("10.0.0.1"), families: map[afiSafi]bool{famEVPN: true}, adjOut: map[nlri]struct{}{}}
	far := func(seq uint32) nlri {
		n, extra := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip("10.9.9.9"), 1), MAC: hwaddr(mhHost), IP: ip("192.168.100.50"), Labels: []uint32{10100, 5000}}).nlri()
		a := peAttrs("65000:10100", "65000:5000")
		a.NextHop = ip("10.9.9.9")
		a.ExtCommunities = append(a.ExtCommunities, routerMACComm(routerMAC(ip("10.9.9.9"))), macMobilityEC(seq, false))
		r.global.addPath(ext, n, a, extra)
		r.m.drain()
		return n
	}
	if n := far(1); r.global.dests[n] != nil && r.global.dests[n].best != nil {
		t.Error("a host route of another fabric was taken")
	}
	r.global.takeFabricHosts(true) // for another VRF
	n := far(9)
	if r.global.dests[n] == nil || r.global.dests[n].best == nil {
		t.Fatal("not taken")
	}
	r.want("another fabric's host", "192.168.100.50", "")
	r.host("10.255.0.2", esiID{}, "192.168.100.50", 3)
	r.want("ours, with a lower sequence number", "192.168.100.50", "10.255.0.2")
	// nothing of it is bridged, and it is passed on to nobody
	e := &EVPN{qsig: make(chan struct{}, 1)}
	e.far = &EVPN{home: e, qsig: make(chan struct{}, 1)}
	e.enqueue(n, r.global.dests[n].best)
	if e.queue[0].best != nil {
		t.Error("given to the bridges")
	}
	if e.far.queue[0].best == nil {
		t.Error("the instance of the other fabrics does not get their route") // evpn_sites.go
	}
	ext2 := &session{peer: &Peer{addr: ip("10.9.9.8"), ibgp: true, cfg: ext.peer.cfg}, local4: ip("10.0.0.1"), families: ext.families, adjOut: map[nlri]struct{}{}}
	r.pe.peer.cfg.RRClient, ext.peer.cfg.RRClient, ext2.peer.cfg.RRClient = true, true, true
	if r.global.exportAttrs(r.pe, r.global.dests[n].best) != nil || r.global.exportAttrs(ext2, r.global.dests[n].best) != nil {
		t.Error("passed on")
	}
}

const fabricVNIConf = `router-id 10.0.0.1
vrf definition red
 rd 65001:1
 route-target both 65001:1
 vni 5000
 vni 6000 fabric-external
 route-target both 65001:1 fabric-external
 route-target import 65002:6 fabric-external
 route-target export 65002:7 fabric-external
router bgp 65001
l2vpn evpn
 vtep source 10.0.0.1
end
`

func TestEVPNFabricVNIConfig(t *testing.T) {
	c, err := parseIOS(fabricVNIConf)
	if err != nil {
		t.Fatal(err)
	}
	v := c.VRFs[0]
	p, _ := v.params(65001, c.routerID)
	if v.VNI != 5000 || p.fabric == nil || p.fabric.vni != 6000 || p.fabric.rd.String() != "10.0.0.1:6000" || len(p.fabric.importRT) != 2 || len(p.evpnImportRT) != 1 ||
		!slices.Equal(rtStrings(p.fabric.exportRT), []string{"65001:1", "65002:7"}) {
		t.Errorf("%+v %+v", v, p.fabric)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !jsonEqual(c, back) {
		t.Errorf("round trip: %v\n%s", err, renderIOS(c))
	}
	if d := c.internalDevices(); !d["l3br6000"] || !d["l3vx6000"] || !d["l3br5000"] {
		t.Errorf("devices %v", d)
	}
	// without route targets of its own that side has the VRF's, and with none ASN:VNI
	var keep []string
	for _, l := range strings.Split(fabricVNIConf, "\n") {
		if !strings.HasPrefix(l, " route-target") || !strings.HasSuffix(l, fabricWord) {
			keep = append(keep, l)
		}
	}
	for text, want := range map[string][]string{
		strings.Join(keep, "\n"): {"65001:1", "65001:1"},
		strings.Replace(strings.Join(keep, "\n"), " route-target both 65001:1\n", "", 1): {"65001:6000", "65001:5000"},
	} {
		if c, err = parseIOS(text); err != nil {
			t.Fatal(err)
		}
		p, _ := c.VRFs[0].params(65001, c.routerID)
		if got := append(rtStrings(p.fabric.exportRT), rtStrings(p.evpnExportRT)...); !slices.Equal(got, want) {
			t.Errorf("route targets %v, want %v", got, want)
		}
	}
	// without a first L3VNI the line waits
	c, err = parseIOS(strings.Replace(fabricVNIConf, " vni 5000\n", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := c.VRFs[0].params(65001, c.routerID); p.fabric != nil || c.VRFs[0].VNIExternal != 6000 {
		t.Errorf("%+v", c.VRFs[0])
	}
	for what, r := range map[string][2]string{
		"already used":        {"vni 6000 ", "vni 5000 "},
		"out of range":        {"vni 6000 ", "vni 16777216 "},
		"route distinguisher": {"rd 65001:1", "rd 10.0.0.1:6000"},
		"route target":        {"65002:6 ", "x "},
	} {
		if _, err := parseIOS(strings.Replace(fabricVNIConf, r[0], r[1], 1)); err == nil {
			t.Errorf("accepted: %s", what)
		}
	}
	two := strings.Replace(fabricVNIConf, "router bgp", "vrf definition blue\n vni 5001\n vni 71536 fabric-external\nrouter bgp", 1)
	if _, err := parseIOS(two); err == nil || !strings.Contains(err.Error(), "route distinguisher") {
		t.Errorf("two second VNIs with one route distinguisher: %v", err)
	}
}

// Typed lines: the two L3VNIs and the two sets of route targets do not replace or remove
// each other.
func TestCLIFabricVNI(t *testing.T) {
	g := newModelRig(t, fabricVNIConf)
	run := func(lines ...string) string {
		t.Helper()
		out := g.session(t, append(append([]string{"vrf definition red"}, lines...), "end")...)
		if bad := refusals(out); len(bad) > 0 {
			t.Fatalf("%v: %v", lines, bad)
		}
		return g.state().running
	}
	is := func(s string, yes []string, no ...string) {
		t.Helper()
		for _, l := range yes {
			if !strings.Contains(s, " "+l+"\n") {
				t.Errorf("missing %q", l)
			}
		}
		for _, l := range no {
			if strings.Contains(s, " "+l+"\n") {
				t.Errorf("still has %q", l)
			}
		}
	}
	is(run("vni 5001"), []string{"vni 5001", "vni 6000 fabric-external"}, "vni 5000")
	is(run("vni 6001 fabric-external"), []string{"vni 5001", "vni 6001 fabric-external"}, "vni 6000 fabric-external")
	is(run("no route-target both 65001:1"), []string{"route-target both 65001:1 fabric-external"}, "route-target both 65001:1")
	is(run("route-target both 65001:1", "no route-target both 65001:1 fabric-external"), []string{"route-target both 65001:1"}, "route-target both 65001:1 fabric-external")
	is(run("no vni 5001"), []string{"vni 6001 fabric-external"}, "vni 5001")
	is(run("vni 5001", "no vni 6001 fabric-external"), []string{"vni 5001"}, "vni 6001 fabric-external")
	is(run("vni 6001 fabric-external", "no vni"), nil, "vni 5001", "vni 6001 fabric-external")
}

func TestShowVRFFabric(t *testing.T) {
	vc := fabricGW()
	vc.Name = "red"
	r := newVRFRig(t, vc, &PolicyConfig{})
	var b strings.Builder
	c := &cliCtx{out: &b}
	c.showVRFFabric(r.m.Status(nil)[0].Fabric)
	r.v.border.Fabrics = true
	c.showVRFFabric(r.m.Status(nil)[0].Fabric)
	want := `  Fabric-external L3VNI 6000, EVPN RD 1.1.1.1:6000
    Nothing is announced with it: no neighbor has peer-type fabric-external
    Import route-targets: 65000:6000
    Export route-targets: 65000:6000
  Fabric-external L3VNI 6000, EVPN RD 1.1.1.1:6000
    Import route-targets: 65000:6000
    Export route-targets: 65000:6000
`
	if b.String() != want {
		t.Errorf("%s", b.String())
	}
	b.Reset()
	c.showVRFFabric(&VRFFabricStatus{VNI: 6000, Idle: "the vrf has no vni of its own fabric"})
	if b.String() != "  Fabric-external L3VNI 6000: not used, the vrf has no vni of its own fabric\n" {
		t.Error(b.String())
	}
}

// Two L3VNIs of one VRF in VPP: two bridge domains whose BVIs route in the same table.
func TestVPPFabricVNI(t *testing.T) {
	d, f := evpnRig(t)
	x := &vppVRFDataplane{vrfDataplane: &numberedDP{}, d: d, vnis: map[int]uint32{}}
	rmac, farA, farB := hwaddr("02:00:0a:ff:00:01"), hwaddr("02:00:0a:ff:00:09"), hwaddr("02:00:0a:ff:00:0a")
	br1, vx1, err := x.EnsureL3VNI(7, 1001, 5000, src, rmac)
	if err != nil {
		t.Fatal(err)
	}
	br2, vx2, err := x.EnsureL3VNI(7, 1001, 6000, src, rmac)
	if err != nil || br1 == br2 {
		t.Fatal(br1, br2, err)
	}
	_, _ = x.AddRMAC(br1, vx1, vtepA, farA), x.AddRMAC(br2, vx2, vtepB, farB)
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d, table: 1001}
	_ = tee.Replace(&Route{Prefix: pfx("10.50.0.0/24"), NextHop: vtepA, Proto: "bgp", Encap: "vxlan", VNI: 5000, Ifindex: br1, Onlink: true})
	_ = tee.Replace(&Route{Prefix: pfx("10.60.0.0/24"), NextHop: vtepB, Proto: "bgp", Encap: "vxlan", VNI: 6000, Ifindex: br2, Onlink: true})
	d.sync()
	b1, b2 := f.bviOf(5000), f.bviOf(6000)
	if b1 == 0 || b2 == 0 || b1 == b2 || f.tables[b1] != 1001 || f.tables[b2] != 1001 {
		t.Fatalf("bvis %d %d, tables %v", b1, b2, f.tables)
	}
	for p, bvi := range map[string]uint32{"10.50.0.0/24": b1, "10.60.0.0/24": b2} {
		if g := f.route(1001, p); g == nil || len(g.Paths) != 1 || g.Paths[0].SwIfIndex != bvi {
			t.Errorf("%s: %+v, want through %d", p, g, bvi)
		}
	}
	if f.vxlanSw(vtepA, 5000) == 0 || f.vxlanSw(vtepB, 6000) == 0 || f.vxlanSw(vtepA, 6000) != 0 || f.vxlanSw(vtepB, 5000) != 0 {
		t.Errorf("tunnels %v", f.vxlans)
	}
	if err := x.DeleteL3VNI(6000); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if f.bviOf(6000) != 0 || f.bviOf(5000) != b1 || f.vxlanSw(vtepA, 5000) == 0 {
		t.Errorf("after one is gone: %v", f.bds)
	}
}

// numberedDP gives each L3VNI devices of its own.
type numberedDP struct{ fakeVRFDP }

func (x *numberedDP) EnsureL3VNI(_ int, _, vni uint32, _ netip.Addr, _ net.HardwareAddr) (int, int, error) {
	return int(vni), int(vni) + 1, nil
}
