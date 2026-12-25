package main

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const evMPLSConfig = `hostname pe1
router-id 10.0.0.1
fabric forwarding anycast-gateway-mac 0200.5e00.0001
vrf definition red
 rd 65000:1
 route-target both 65000:100
!
interface eth1
 ip address 10.1.0.1 255.255.255.0
 mpls ip
!
interface eth2
 channel-group 1 mode active
!
interface po1
 evpn ethernet-segment 1
!
interface po1.20
 encapsulation dot1q 20
!
interface Loopback0
 ip address 10.0.0.1 255.255.255.255
!
interface BDI10
 vrf forwarding red
 ip address 192.168.10.1 255.255.255.0
 fabric forwarding mode anycast-gateway
!
router bgp 65000
 neighbor 10.0.0.9 remote-as 65000
 address-family l2vpn evpn
  neighbor 10.0.0.9 activate
 exit-address-family
 address-family ipv4 vrf red
  advertise l2vpn evpn
  redistribute connected
 exit-address-family
!
l2vpn evpn
 router-id Loopback0
!
l2vpn evpn ethernet-segment 1
 identifier type 0 11.22.33.44.55.66.77.88.99
!
l2vpn evpn instance 10 vlan-based
 encapsulation mpls
 rd 65000:10
 route-target import 65000:10
 route-target export 65000:11
 control-word
!
l2vpn evpn instance 20 vlan-based
!
bridge-domain 10
 member eth3
 member po1
 member evpn-instance 10
!
bridge-domain 20
 member po1.20
 member evpn-instance 20
!
end
`

func TestIOSEVPNMPLS(t *testing.T) {
	c, err := parseIOS(evMPLSConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, "l2vpn evpn instance 10 vlan-based", " encapsulation mpls", " rd 65000:10", " route-target import 65000:10", " route-target export 65000:11",
		" control-word", "l2vpn evpn instance 20 vlan-based", " member evpn-instance 10", " router-id Loopback0", "interface l2bd10", "  advertise l2vpn evpn")
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if again := renderIOS(d); again != text { // which sorts the interfaces
		t.Errorf("round trip:\n%s\n%s", text, again)
	}
	if c.vxlanEVPN() {
		t.Error("VXLAN would start, without a VTEP")
	}
	p, idle := planEVPNMPLS(c)
	if p == nil || len(idle) != 0 || p.PE != ip("10.0.0.1") || len(p.EVIs) != 2 {
		t.Fatalf("plan %+v, idle %v", p, idle)
	}
	x, y := p.EVIs[0], p.EVIs[1]
	if x.RD.String() != "65000:10" || !x.CW || !x.Routed || x.Bridge != 10 || !slices.Equal(x.ACs, []string{"eth3", "po1"}) || x.Imp[0] != routeTarget(65000, 10) || x.Exp[0] != routeTarget(65000, 11) {
		t.Errorf("instance 10: %+v", x)
	}
	if y.RD.String() != "10.0.0.1:20" || y.Routed || y.Imp[0] != routeTarget(65000, 20) || y.Exp[0] != routeTarget(65000, 20) || y.MTU != 1500 {
		t.Errorf("instance 20: %+v", y)
	}
	s := planMHMPLS(c).Segs
	if len(s) != 1 || s[0].Access[10] != "po1" || s[0].Access[20] != "po1.20" || s[0].Tags[20] != 20 {
		t.Errorf("segments %+v", s)
	}
	if v := planMH(c).Segs; len(v) != 0 {
		t.Errorf("VXLAN has the segment too: %+v", v)
	}
	i := planIRBMPLS(c).VNIs[10]
	if !i.Gateway || !i.Learn || i.VRF != "red" || i.L3Label != 1000 || len(i.Addrs) != 1 || !c.vrfHostRoutes("red") || !c.evpnMPLSRouting() {
		t.Errorf("gateway %+v", i)
	}
	if len(c.pseudowires().BridgeDomains) != 0 || !c.evpnBridgesOnly() {
		t.Error("the pseudowire manager has the bridge domains too")
	}
	if got := c.evpnMPLSPorts(); !slices.Equal(got, []string{"eth3", "po1", "po1.20"}) {
		t.Errorf("ports %v", got)
	}
	if got := c.evpnMPLSCore(); !slices.Equal(got, []string{"eth1"}) {
		t.Errorf("core %v", got)
	}
}

// Lines in any order: what is not complete is idle and says why.
func TestEVPNMPLSIdle(t *testing.T) {
	for name, x := range map[string]struct{ old, new, why string }{
		"no bridge-domain": {" member evpn-instance 20\n", "", "not a member of any bridge-domain"},
		"no such address":  {" router-id Loopback0\n", " router-id Loopback7\n", "no PE address"},
		"rd of a vni":      {"l2vpn evpn\n router-id Loopback0\n", "l2vpn evpn\n router-id Loopback0\n vtep source 10.0.0.1\n vni 20\n", "vni 20 has the same route distinguisher"},
	} {
		if !strings.Contains(evMPLSConfig, x.old) {
			t.Fatalf("%s: the test is out of date", name)
		}
		c, err := parseIOS(strings.Replace(evMPLSConfig, x.old, x.new, 1))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, idle := planEVPNMPLS(c); len(idle) == 0 || !strings.Contains(idle[len(idle)-1].Why, x.why) {
			t.Errorf("%s: %+v", name, idle)
		}
	}
	for name, x := range map[string]struct{ old, new, why string }{
		"no rd":    {" rd 65000:1\n", "", "has no rd"},
		"an l3vni": {" rd 65000:1\n", " rd 65000:1\n vni 5000\n", "has a vni"},
	} {
		text := strings.Replace(evMPLSConfig, x.old, x.new, 1)
		text = strings.Replace(text, "l2vpn evpn\n router-id Loopback0\n", "l2vpn evpn\n router-id Loopback0\n vtep source 10.0.0.1\n", 1)
		c, err := parseIOS(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p := planIRBMPLS(c); p.VNIs[10].L3Label != 0 || len(p.Idle) != 1 || !strings.Contains(p.Idle[0].Why, x.why) {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestConfigValidationEVPNMPLS(t *testing.T) {
	for name, x := range map[string]struct{ old, new, err string }{
		"rd":              {" rd 65000:10\n", " rd x\n", "rd"},
		"same rd":         {"instance 20 vlan-based\n", "instance 20 vlan-based\n rd 65000:10\n", "has the rd of instance 10"},
		"group router-id": {" router-id Loopback0\n", " router-id 224.0.0.1\n", "want an IPv4 address"},
		"two domains":     {" member evpn-instance 20\n", " member evpn-instance 10\n", "is a member of bridge-domain 10 and 20"},
		"a port of a vni": {"l2vpn evpn\n router-id Loopback0\n", "l2vpn evpn\n vtep source 10.0.0.1\n vni 99\n  member interface eth3\n", "access port of vni 99"},
	} {
		text := strings.Replace(evMPLSConfig, x.old, x.new, 1)
		if text == evMPLSConfig {
			t.Fatalf("%s: the test is out of date", name)
		}
		if _, err := parseIOS(text); err == nil || !strings.Contains(err.Error(), x.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Typed line by line, and taken back.
func TestCLIE2EEVPNMPLS(t *testing.T) {
	e := newE2ERig(t, "router-id 10.0.0.1\ninterface eth1\n ip address 10.1.0.1 255.255.255.0\nend\n")
	e.mustApply(t, "l2vpn evpn instance 10 vlan-based", "encapsulation mpls", "route-target both 65000:10", "route-target export 65000:12", "exit",
		"bridge-domain 10", "member eth3", "member evpn-instance 10", "exit",
		"router bgp 65000", "neighbor 10.1.0.2 remote-as 65000", "address-family l2vpn evpn", "neighbor 10.1.0.2 activate", "end")
	c := e.r.config()
	p, idle := planEVPNMPLS(c)
	if p == nil || len(idle) != 0 || len(p.EVIs[0].Exp) != 2 || c.vxlanEVPN() {
		t.Fatalf("plan %+v %v", p, idle)
	}
	if core := c.evpnMPLSCore(); !slices.Equal(core, []string{"eth1"}) {
		t.Errorf("core %v", core)
	}
	e.mustApply(t, "l2vpn evpn instance 10 vlan-based", "no route-target export 65000:12", "no encapsulation mpls", "end")
	if in := e.r.config().EVPN.instance(10); !slices.Equal(in.ExportRT, []string{"65000:10"}) || in.Encapsulation != "" {
		t.Errorf("%+v", in)
	}
	e.mustApply(t, "bridge-domain 10", "no member evpn-instance 10", "end")
	if _, idle := planEVPNMPLS(e.r.config()); len(idle) != 1 {
		t.Errorf("idle %v", idle)
	}
	e.mustApply(t, "no l2vpn evpn instance 10", "no bridge-domain 10", "end")
	c = e.r.config()
	if c.EVPN != nil && len(c.EVPN.Instances) != 0 || c.L2VPN != nil && len(c.L2VPN.BridgeDomains) != 0 {
		t.Errorf("left: %+v %+v", c.EVPN, c.L2VPN)
	}
	if c.vxlanEVPN() { // the unit would ask for a VTEP and the change be rolled back
		t.Error("EVPN over VXLAN is to start without a VNI")
	}
}

// "interface BDI10" is the bridge; nothing else that contains the letters is touched.
func TestBDINames(t *testing.T) {
	for in, want := range map[string]string{
		"interface BDI10": "interface l2bd10", "interface BDI 10": "interface l2bd10", "no int BDI7": "no int l2bd7",
		"interface bdi10": "interface bdi10", "vrf definition BDI10": "vrf definition BDI10", " description interface BDI10": " description interface BDI10",
	} {
		if got := joinLoopback(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	c := &Config{Interfaces: []InterfaceConf{{Name: "l2bd10"}}}
	if c.hiddenL2VPN("l2bd10") || !c.hiddenL2VPN("l2bd11") || !c.hiddenL2VPN("l2ev10i") || c.hiddenL2VPN("eth1") {
		t.Error("hidden devices")
	}
}

func TestVPPEVPNMPLSReasons(t *testing.T) {
	c, err := parseIOS("router-id 10.0.0.1\ndataplane vpp\n port vpp1 af-packet eth9\n port vpp2 af-packet eth8\n port vpp3 af-packet eth7\ninterface vpp1\n ip address 10.0.0.1/24\n" +
		"router bgp 65000\n neighbor 10.0.0.2 remote-as 65000\n address-family l2vpn evpn\n  neighbor 10.0.0.2 activate\n" +
		"l2vpn evpn instance 5 vlan-based\nbridge-domain 5\n member vpp2\n member evpn-instance 5\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	m := vppPortModes(c)
	if !strings.Contains(m["vpp1"], "EVPN over MPLS") || m["vpp2"] == "" || m["vpp3"] != "" {
		t.Errorf("port modes %q", m)
	}
}

func TestCLIShowEVPNMPLS(t *testing.T) {
	r := newEVRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	r.push[vB] = []uint32{77}
	r.nodes[vA].e.mpls.flush()
	r.hear(vA, "s1", mhHost)
	r.hear(vB, "s1", "02:00:00:00:00:bb")
	r.poll(2 * time.Second)
	c, err := parseIOS("router-id 10.0.0.1\nrouter bgp 65000\nl2vpn evpn instance 7 vlan-based\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	cli, out := newStatusCLI(t, map[string]any{"/api/evpn/mpls": evpnMPLSStatus(r.nodes[vA].e, c)})
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn summary"), "PE address: 10.0.0.1", "EVPN Instances: 2 (1 up)", "Remote PEs: 1", "MAC addresses: 1 local, 1 remote", "Core interfaces: core0")
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn evi"), "idle", "EVPN instance 7 is idle: not a member of any bridge-domain", "10.0.0.1:10100")
	got := cliRun(t, cli, out, "show l2vpn evpn evi 10100 detail")
	wantLines(t, got, "PE 10.0.0.2: flood label", "transport labels 77", "Encapsulation:     mpls", "Interfaces:        po1, s1")
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn mac"), "02:00:00:00:00:bb", vB, mhHost, "s1")
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn evi 9"), "% No such EVPN instance")
}

func TestEVPNMPLSLabConfigs(t *testing.T) {
	for _, f := range []string{"lab/evpn-mpls/pe1.cfg", "lab/evpn-mpls/pe2.cfg", "lab/evpn-mpls/pe3.cfg"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		c, err := parseIOS(string(b))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if p, idle := planEVPNMPLS(c); p == nil || len(idle) != 0 {
			t.Errorf("%s: idle %v", f, idle)
		}
		if p := planIRBMPLS(c); len(p.Idle) != 0 || p.VNIs[10].L3Label == 0 {
			t.Errorf("%s: %+v", f, p)
		}
	}
}

// ---------------------------------------------------------------- routing

func TestVRFType5MPLS(t *testing.T) {
	adv := &VRFBGPConfig{AFOptions: map[string]BGPAFOptions{"ipv4": {AdvertiseEVPN: true}}}
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, BGP: adv}, &PolicyConfig{})
	p, p6 := pfx("192.168.1.0/24"), pfx("2001:db8:1::/64")
	r.v.bgp.addPath(r.ce, prefixNLRI(p), ceAttrs(), nil)
	r.v.bgp.addPath(r.ce, prefixNLRI(p6), ceAttrs(), nil)
	r.m.drain()
	type5 := func(p netip.Prefix) *bgpPath {
		n, _ := (&evpnRoute{Type: evpnIPPrefix, RD: r.v.p.rd, Prefix: p}).nlri()
		if d := r.global.dests[n]; d != nil {
			return d.best
		}
		return nil
	}
	b := type5(p)
	if b == nil {
		t.Fatal("no type 5 route")
	}
	n, _ := (&evpnRoute{Type: evpnIPPrefix, RD: r.v.p.rd, Prefix: p}).nlri()
	er, err := evpnFromKey(n.EVPN, b.extra)
	if err != nil || er.label() != 1000<<4 || !hasRT(b.Attrs, "65000:100") || routerMACOf(b.Attrs) != nil || !mplsEncap(b.Attrs.ExtCommunities) {
		t.Errorf("type 5 route %v label %d, %+v", err, er.label(), b.Attrs)
	}
	if type5(p6) != nil {
		t.Error("the IPv6 family does not advertise")
	}
	// sent with our address, not the CE's or none (FRR resets the session for that)
	r.pe.local4 = ip("10.0.1.1")
	if out := r.global.exportAttrs(r.pe, b); out == nil || out.NextHop != ip("10.0.1.1") {
		t.Errorf("sent %+v", out)
	}
	r.pe.local4 = netip.Addr{}
	if out := r.global.exportAttrs(r.pe, b); out != nil {
		t.Errorf("sent without a next hop: %+v", out)
	}
	r.pe.local4 = ip("10.0.1.1")

	// received ones
	remote := func(rd, pe, prefix string, label uint32, ecs ...uint64) nlri {
		d, _ := parseRD(rd)
		n, extra := (&evpnRoute{Type: evpnIPPrefix, RD: d, Prefix: pfx(prefix), Labels: []uint32{label << 4}}).nlri()
		at := peAttrs("65000:100")
		at.NextHop = ip(pe)
		at.ExtCommunities = append(at.ExtCommunities, ecs...)
		r.global.addPath(r.pe, n, at, extra)
		r.m.drain()
		return n
	}
	got := func(prefix string) *Route {
		for _, x := range r.v.mrib.Selected() {
			if x.Prefix == pfx(prefix) {
				return &x
			}
		}
		return nil
	}
	n = remote("65000:2", "2.2.2.2", "10.8.0.0/24", 3001)
	if g := got("10.8.0.0/24"); g == nil || g.Encap != "mpls" || !slices.Equal(g.Labels, []uint32{3001}) || g.NextHop != ip("2.2.2.2") {
		t.Fatalf("imported %+v", g)
	}
	remote("65000:2", "2.2.2.2", "10.9.0.0/24", 5000, encapVXLAN(), routerMACComm(routerMAC(ip("2.2.2.2"))))
	remote("65000:2", "2.2.2.2", "2001:db8:8::/64", 3001)
	if got("10.9.0.0/24") != nil || got("2001:db8:8::/64") != nil {
		t.Error("a VXLAN route, or one of a family that is off, was imported")
	}
	// an imported route goes no further
	if type5(pfx("10.8.0.0/24")) != nil {
		t.Error("the imported route is advertised again")
	}
	r.global.withdrawPath(r.pe, n)
	r.m.drain()
	if got("10.8.0.0/24") != nil {
		t.Error("not withdrawn")
	}
	remote("65000:2", "2.2.2.2", "10.8.0.0/24", 3001)

	// switched off, in place
	r.m.mu.Lock()
	vc := *r.v.cfg
	vc.BGP = nil
	r.v.cfg = &vc
	r.m.mu.Unlock()
	r.m.releak()
	r.m.drain()
	if type5(p) != nil || got("10.8.0.0/24") != nil || len(r.v.type5s) != 0 {
		t.Error("something is left")
	}
	if d := r.global.dests[nlri{Fam: famVPNv4, RD: r.v.p.rd, Prefix: p}]; d == nil || d.best == nil {
		t.Error("the VPNv4 route went too")
	}
}

// The addresses of hosts: learned at A, advertised with the VRF's label, and routed to by
// the VRF of another PE.
func TestEVPNMPLSHosts(t *testing.T) {
	r := newEVRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	rt, _ := parseRouteTarget("65000:100")
	for i, pe := range []string{vA, vB, vC} {
		p := irbTestPlan()
		x := p.VNIs[mhVNI]
		x.L3VNI, x.L3Label, x.L3RT = 0, uint32(1000+i), []uint64{rt}
		p.VNIs[mhVNI] = x
		r.nodes[pe].e.SetIRB(p)
		r.nodes[pe].e.irb.start()
	}
	r.sync()
	r.speak(vA, "po1", mhHost, irbHost)
	r.speak(vC, "s1", "02:00:00:00:00:cc", "192.168.100.30")
	r.wantHost("learned", irbHost, map[string]string{vA: "local " + mhHost, vB: "proxy " + mhHost, vC: "remote " + mhHost})
	r.wantAt("the route with the address is one for the MAC too", vC, vA+" po1", vB+" po1")

	// a VRF at a PE without the instance
	v := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:9", RouteTargets: []string{"65000:100"}}, &PolicyConfig{})
	v.v.hostRoutes = true
	feed := func() {
		for _, pe := range []string{vA, vB, vC} {
			for n, d := range r.bgp[pe].dests {
				if n.Fam == famEVPN && d.best != nil {
					v.global.addPath(v.pe, n, d.best.Attrs, d.best.extra)
				}
			}
		}
		v.m.drain()
	}
	feed()
	via := func(a string) (out []string) {
		for _, x := range v.v.mrib.Selected() {
			if x.Prefix.Addr() == ip(a) {
				for _, h := range x.paths() {
					out = append(out, h.Addr.String()+" "+strings.Trim(strings.Join(strings.Fields(mhJSON(h.Labels)), ""), "[]"))
				}
			}
		}
		slices.Sort(out)
		return
	}
	if got := via(irbHost); !slices.Equal(got, []string{vA + " 1000", vB + " 1001"}) {
		t.Errorf("the host on the segment: %q", got)
	}
	if got := via("192.168.100.30"); !slices.Equal(got, []string{vC + " 1002"}) {
		t.Errorf("the host at C: %q", got)
	}
	// it moves to A: the old route is still there for a moment
	r.age(vC, "02:00:00:00:00:cc")
	r.speak(vA, "s1", "02:00:00:00:00:cc", "192.168.100.30")
	feed()
	if got := via("192.168.100.30"); !slices.Equal(got, []string{vA + " 1000"}) {
		t.Errorf("after the move: %q", got)
	}
}

// The router's interface in a bridge domain can be typed before the bridge domain.
func TestCLIE2EBDI(t *testing.T) {
	e := newE2ERig(t, "router-id 10.0.0.1\nend\n")
	e.mustApply(t, "interface BDI10", "ip address 192.168.10.254 255.255.255.0", "end")
	if e.r.config().ifaceByName("l2bd10") == nil {
		t.Fatalf("no interface:\n%s", e.r.runningIOS())
	}
	e.mustApply(t, "no interface BDI10", "end")
	if e.r.config().ifaceByName("l2bd10") != nil {
		t.Error("still there")
	}
	for name, want := range map[string]bool{"l2bd1": true, "l2bd16384": true, "l2bd16385": false, "l2bd0": false, "l2bd": false, "l2bd99999999999999999999": false, "l2ev10i": false} {
		if validNewInterface(name, nil) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}
