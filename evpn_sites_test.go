package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two VXLAN fabrics joined by gateways, on the networks of evpn_multisite_test.go. There the
// fabric of xA and xB is the other one (instance x, port msVX), and that of pA and pB is ours
// (instance m, port msVH).

const (
	msVH = "vh"
	msHM = 20100 // the VNI at home, if it is another number
)

type msH struct {
	*mhBridge
	n *msRouter
}

func (d *msH) FarDataplane() (evpnDataplane, error) { return &msX{d.mhBridge, d.n}, nil }
func (d *msH) LocalFDB(v *evpnVNI) ([]localMAC, error) {
	return d.n.local(v, msVH)
}
func (d *msH) AddRemoteMAC(_ *evpnVNI, m net.HardwareAddr, a netip.Addr) error {
	d.n.free(m.String())
	d.n.hfdb[m.String()], d.n.fdb[m.String()] = a, msEntry{port: msVH, ext: true}
	return nil
}
func (d *msH) DelRemoteMAC(_ *evpnVNI, m net.HardwareAddr, _ netip.Addr) error {
	delete(d.n.hfdb, m.String())
	if d.n.fdb[m.String()].port == msVH {
		delete(d.n.fdb, m.String())
	}
	return nil
}
func (d *msH) AddFlood(_ *evpnVNI, a netip.Addr) error { d.n.hfloods[a] = true; return nil }
func (d *msH) DelFlood(_ *evpnVNI, a netip.Addr) error { delete(d.n.hfloods, a); return nil }
func (d *msH) JoinBridge(*evpnVNI, netip.Addr) (bool, error) {
	was := d.n.hjoined
	d.n.hjoined = true
	return !was, nil
}
func (d *msH) OpenVNI(_ *evpnVNI, up bool) error { d.n.hup = up; return nil }
func (d *msH) Fence(_ *evpnVNI, on bool) error {
	if on {
		d.n.net.fail("%s: the device of its own fabric is fenced", d.n.name)
	}
	return nil
}
func (d *msH) SetLease(time.Time) error                        { return nil }
func (d *msH) SendProbe(*evpnVNI, func(uint8) []byte)          {}
func (d *msH) ListenProbes(func(string, uint8, []byte)) func() { return func() {} }
func (d *msH) SideMTU(*evpnVNI) (int, int)                     { return 1450, 0 }
func (d *msH) AccessPort(_ *evpnVNI, port string) (int, bool)  { return 1, port == msAC }
func (d *msH) AddStaticMAC(_ *evpnVNI, _ string, m net.HardwareAddr) error {
	return d.n.hold(m.String(), true)
}
func (d *msH) DelStaticMAC(_ *evpnVNI, _ string, m net.HardwareAddr) error {
	return d.n.hold(m.String(), false)
}

func (d *msX) SetSources(l []farSources, _ bool) error {
	d.n.src = map[uint32]farSources{}
	for _, s := range l {
		d.n.src[s.VNI] = s
	}
	return nil
}

// hx: the device of its own fabric passes frames.
func (n *msRouter) hx() bool { return n.kern && n.hup }

// receive is a VXLAN packet with a VNI from another VTEP.
func (n *msRouter) receive(from netip.Addr, vni uint32, f func(o *msRouter, port string)) {
	s, both := n.src[vni]
	far, home := n.mode.vni && vni == mhVNI, n.mode.home == vni
	switch {
	case far && home && !both:
		return // the kernel has only the device of our fabric for it, and that would be wrong
	case both && slices.Contains(s.Far, from):
		home = false
	case both:
		far, home = false, slices.Contains(s.Home, from)
	}
	if far && n.vx() {
		f(n, msVX)
	} else if home && n.hx() {
		f(n, msVH)
	}
}

func msVNI(e *EVPN) *evpnVNI { return e.sortedVNIs()[0] }

var msMarked = NeighborConfig{AFOptions: map[string]NeighborAFOptions{"evpn": {PeerType: peerFabricExternal}}}

func msSession(ext bool) *session {
	p := &Peer{}
	if ext {
		p.cfg = msMarked
	}
	return &session{peer: p}
}

// crosses are the routes that go from one router to another, and which of them go over a
// marked session.
func (w *msNet) crosses(f, n *msRouter, now map[nlri]*bgpPath, sig map[nlri]string) (map[nlri]*bgpPath, map[nlri]string, map[nlri]bool) {
	if !f.mode.ext && !n.mode.ext {
		return now, sig, nil
	}
	far := f.rr[0] && n.rr[0]
	home := f.rr[1] && n.rr[1] || f.rr[2] && n.rr[2]
	paths, sigs, ext := map[nlri]*bgpPath{}, map[nlri]string{}, map[nlri]bool{}
	for x, p := range now {
		// a leaf's sessions are not marked, a gateway's to the other fabric are
		ours := home && f.bgp.evpnSends(msSession(false), p)
		theirs := far && f.bgp.evpnSends(msSession(f.mode.ext), p) && (!n.mode.ext || n.bgp.siteTakes(x))
		if ours || theirs {
			ext[x] = !ours && n.mode.ext
			paths[x], sigs[x] = p, sig[x]+fmt.Sprint(ext[x])
		}
	}
	return paths, sigs, ext
}

// msFabrics adds the networks with two fabrics, or three.
func msFabrics(kind string, m map[string]msMode) {
	home := uint32(msHM)
	if kind == "vxlan-same" || kind == "vxlan-ext" {
		home = mhVNI
	}
	ext := kind == "vxlan-ext"
	for _, g := range []string{gA, gB} {
		m[g] = msMode{vni: true, home: home, site: msSite, ext: ext}
	}
	m[pA], m[pB] = msMode{home: home}, msMode{home: home}
	if kind == "dci" { // a fabric between two, whose gateways are of different sites
		delete(m, xB)
		for _, g := range []string{gC, gD} {
			m[g] = msMode{vni: true, home: msHM + 1, fabric: 1, site: msSite + 1}
		}
		m[qA] = msMode{home: msHM + 1, fabric: 1}
	}
}

const (
	gC, gD = "10.0.0.3", "10.0.0.4"
	qA     = "10.0.4.1"
)

// msFirst are the gateways that forward when all is well.
func msFirst(kind string) []string {
	if kind == "dci" {
		return []string{gA, gC}
	}
	return []string{gA}
}

// bootHome makes the instance of a router's own fabric, and with it that of the other one.
func (n *msRouter) bootHome(stub func() *mhBridge, quiet func(e *EVPN)) {
	// with marked sessions all leaves import by the number of the VNI, whatever the rest
	rt, far := fmt.Sprintf("65000:%d", 7+n.mode.fabric), "65000:10100"
	if n.mode.ext || n.net.nodes[gA].mode.ext {
		rt = far
	}
	vc := EVPNVNIConf{VNI: n.mode.home, RD: n.name + ":2", RouteTarget: rt, Ports: []IfaceRef{{Name: msAC}}}
	if n.mode.vni {
		vc.Stitch = &EVPNStitch{VNI: mhVNI, RD: n.name + ":1", ImportRT: []string{far}, ExportRT: []string{far}}
		if n.mode.home == mhVNI {
			vc.Stitch.Dev = 0xffffff
		}
	}
	e, err := newEVPN(&EVPNConfig{VTEP: n.name, VNIs: []EVPNVNIConf{vc}}, n.bgp, n.a, &msH{stub(), n})
	if err != nil {
		n.net.t.Fatal(err)
	}
	quiet(e)
	n.m = e
	if n.mode.vni {
		n.x = e.far
		quiet(n.x)
		n.x.ms.sessions = func() (bool, bool) { return n.rr != [3]bool{}, len(n.waiting) == 0 }
		n.bgp.sites.external.Store(n.mode.ext)
		n.bgp.takeSites(true)
		e.SetGateways([]gwPlan{{VNI: n.mode.home, BD: msBD, ACs: []string{msAC}, Far: mhVNI}}, n.mode.site)
	}
}

func (n *msRouter) startHome() {
	if n.x == nil {
		n.hup = true
		v := msVNI(n.m)
		n.bgp.SetLocal(n.m.imetNLRI(v), n.m.attrs(v, true), nil)
		return
	}
	n.m.ms.start()
	n.x.ms.start()
}

// ---------------------------------------------------------------- the configuration

const sitesConfigText = `hostname gw1
!
router bgp 65000
 bgp router-id 10.0.0.1
 neighbor 10.0.0.9 remote-as 65000
 neighbor 192.0.2.9 remote-as 65100
 address-family l2vpn evpn
  neighbor 10.0.0.9 activate
  neighbor 192.0.2.9 activate
!
l2vpn evpn
 vtep source 10.0.0.1
 vni 10100
  route-target both 65000:10100
  route-target import 65100:20100 stitching
  route-target export 65100:20100 stitching
  stitching vni 20100
!
bridge-domain 10
 member eth1
 member vni 10100
!
evpn multisite border-gateway 100
`

func TestSitesConfig(t *testing.T) {
	c := mustParse(t, sitesConfigText)
	text := renderIOS(c)
	wantLines(t, text, "  route-target both 65000:10100", "  route-target import 65100:20100 stitching", "  route-target export 65100:20100 stitching", "  stitching vni 20100")
	if again := renderIOS(mustParse(t, text)); again != text {
		t.Fatalf("not the same after loading:\n%s\n---\n%s", text, again)
	}
	both := strings.Replace(strings.Replace(sitesConfigText, "route-target import 65100:20100 stitching\n", "route-target both 65100:20100 stitching\n", 1), "  route-target export 65100:20100 stitching\n", "", 1)
	if got := renderIOS(mustParse(t, both)); got != text {
		t.Fatalf("both is import and export:\n%s", got)
	}
	ps := planGateways(c)
	if len(ps) != 1 || ps[0].VNI != 10100 || ps[0].Far != 20100 {
		t.Fatalf("plan %+v", ps)
	}
	if f := farPlans(ps); len(f) != 1 || f[0].VNI != 20100 || f[0].Home != 10100 || f[0].BD != 10 {
		t.Fatalf("plan of the other fabric %+v", f)
	}
	s := c.evpnVNIs()[0].Stitch
	if s == nil || s.VNI != 20100 || s.RD != "10.0.0.1:20100" || s.Dev != 0 {
		t.Fatalf("resolved %+v", s)
	}
	if x := c.EVPN.VNIs[0].Stitch; x.RD != "" {
		t.Fatal("the configuration itself was changed")
	}

	// one number in both: a device of another number, and another route distinguisher
	c = mustParse(t, strings.Replace(sitesConfigText, "  stitching vni 20100\n", "", 1)+"vrf definition red\n rd 65000:1\n vni 16777215\n")
	if s = c.evpnVNIs()[0].Stitch; s == nil || s.VNI != 10100 || s.Dev != 16777214 || s.RD != "10.0.0.1:65535" {
		t.Fatalf("resolved %+v", s)
	}
	if d := evpnBaseOf(c).Devs; !slices.Equal(d, []uint32{16777214}) {
		t.Fatalf("the unit does not know the device: %v", d)
	}
	if ok, why := vppEVPN(c); ok {
		t.Fatal(why)
	}
	for _, bad := range []string{"  stitching vni 16777216\n", "  stitching rd x\n", "  route-target import x stitching\n"} {
		if _, err := parseIOS(strings.Replace(sitesConfigText, "  stitching vni 20100\n", bad, 1)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// What does not fit is not an error: lines are typed one by one, in any order.
func TestSitesIdle(t *testing.T) {
	for _, x := range []struct{ cut, put, want string }{
		{" member vni 10100\n", "", "not a member of a bridge-domain"},
		{"bridge-domain 10\n member eth1\n member vni 10100\n", "l2vpn vfi context V\n vpn id 9\n!\nbridge-domain 10\n member eth1\n member vni 10100\n member vfi V\n", "has vfi V too"},
		{" member vni 10100\n", " member vni 10100\n member evpn-instance 7\n!\nl2vpn evpn instance 7 vlan-based\n route-target both 65000:7\n", "has evpn-instance 7 too"},
		{"  route-target import 65100:20100 stitching\n", "", "no \"route-target import ... stitching\""},
		{"  route-target export 65100:20100 stitching\n", "", "no \"route-target export ... stitching\""},
		{" vtep source 10.0.0.1\n", "", "no vtep source"},
		{"  stitching vni 20100\n", "  stitching vni 20100\n vni 20100\n", "vni 20100 is a VNI of this fabric"},
		{"hostname gw1\n", "vrf definition red\n rd 65000:1\n vni 20100\n", "the L3VNI of vrf red"},
		{"hostname gw1\n", "vrf definition red\n rd 65000:1\n vni 5000\n vni 20100 fabric-external\n", "the fabric-external L3VNI of vrf red"},
		{"  route-target import 65100:20100 stitching\n  route-target export 65100:20100 stitching\n  stitching vni 20100\n", "  route-target both 65000:10100 stitching\n", "nothing tells their routes apart"},
	} {
		if !strings.Contains(sitesConfigText, x.cut) {
			t.Fatal(x.cut)
		}
		c, err := parseIOS(strings.Replace(sitesConfigText, x.cut, x.put, 1))
		if err != nil {
			t.Errorf("%q for %q: %v", x.put, x.cut, err)
			continue
		}
		st := multisiteStatus(nil, c)
		if len(st.Idle) == 0 || !strings.Contains(st.Idle[0].Why, x.want) {
			t.Errorf("%q for %q: %+v, want %q", x.put, x.cut, st.Idle, x.want)
		}
		for _, p := range planGateways(c) {
			if p.Far != 0 {
				t.Errorf("%q: runs all the same", x.want)
			}
		}
		if s := c.evpnVNIs()[0].Stitch; s != nil {
			t.Errorf("%q: the engine would run %+v", x.want, s)
		}
	}
	// marked neighbors tell the fabrics apart
	c := mustParse(t, strings.Replace(strings.Replace(sitesConfigText,
		"  route-target import 65100:20100 stitching\n  route-target export 65100:20100 stitching\n  stitching vni 20100\n", "  route-target both 65000:10100 stitching\n", 1),
		"  neighbor 192.0.2.9 activate\n", "  neighbor 192.0.2.9 activate\n  neighbor 192.0.2.9 peer-type fabric-external\n", 1))
	if st := multisiteStatus(nil, c); len(st.Idle) != 0 || c.evpnVNIs()[0].Stitch == nil {
		t.Errorf("idle with a marked neighbor: %+v", st.Idle)
	}
}

func TestSitesRules(t *testing.T) {
	got := farRules([]farSources{{VNI: 10100, Dev: 16777215, Home: []netip.Addr{ip("10.0.2.1")}, Far: []netip.Addr{ip("10.0.1.1"), ip("10.0.1.2")}}}, false)
	wantLines(t, got, "delete table ip6 bgprouter_evpnfar", "		elements = { 10.0.1.1, 10.0.1.2 }",
		"		udp dport 4789 @th,96,24 10100 ip saddr @far10100 udp checksum set 0 @th,96,24 set 16777215 accept",
		"		udp dport 4789 @th,96,24 10100 ip saddr != @home10100 drop")
	if !strings.Contains(farRules([]farSources{{VNI: 1, Dev: 2}}, true), "type ipv6_addr") {
		t.Error("IPv6")
	}
}

// Which layer 2 routes go to which neighbor.
func TestSitesNeighbors(t *testing.T) {
	b := &BGP{}
	path := func(site uint8) *bgpPath {
		n, _ := (&evpnRoute{Type: evpnIMET, RD: rdIP(ip("10.0.0.1"), 1), IP: ip("10.0.0.1")}).nlri()
		return &bgpPath{NLRI: n, Attrs: &pathAttrs{site: site}}
	}
	for _, x := range []struct {
		marked bool // any neighbor is
		site   uint8
		to     bool // this one is
		want   bool
	}{
		{false, siteHome, false, true}, {false, siteFar, false, true}, {false, siteBoth, false, true},
		{true, siteHome, false, true}, {true, siteFar, false, false}, {true, siteBoth, false, true},
		{true, siteHome, true, false}, {true, siteFar, true, true}, {true, siteBoth, true, true},
	} {
		b.sites.external.Store(x.marked)
		if got := b.evpnSends(msSession(x.to), path(x.site)); got != x.want {
			t.Errorf("%+v: sent %v", x, got)
		}
	}
	if b.siteTakes(path(0).NLRI) {
		t.Error("layer 2 routes of another fabric are taken without a VNI for them")
	}
}

// What another gateway of the site says about a host of the other fabric is not a place where
// the host is. Such a route can only be there while the role changes hands, or while the
// gateways do not hear each other.
func TestSitesEcho(t *testing.T) {
	w := newMSNet(t, 1, msModes("vxlan"))
	defer w.close()
	w.place()
	w.deliverAll()
	w.pass(20 * time.Second)
	w.announce()
	w.pass(4 * time.Second)
	found := 0
	for _, name := range w.names {
		for _, e := range w.nodes[name].engines() {
			for _, g := range e.gateways() {
				if !g.stitched() || !g.joint() {
					continue
				}
				found++
				const mac = "02:00:00:00:77:01"
				r := &evpnProg{vni: g.mv.vni, kind: evpnMACIP, vtep: ip("10.0.9.9"), site: g.x.ms.site}
				g.mv.routes[mac] = map[nlri]*evpnProg{{EVPN: "x"}: r}
				if g.m.bestRoute(g.mv, mac) != nil {
					t.Errorf("%s: takes the word of a gateway of its own site", name)
				}
				if r.site++; g.m.bestRoute(g.mv, mac) != r {
					t.Errorf("%s: a gateway of another site is a VTEP like others", name)
				}
				delete(g.mv.routes, mac)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d gateways join the fabrics", found)
	}
}

type releaseDP struct {
	evpnDataplane
	got []string
}

func (d *releaseDP) ReleaseBridge(v *evpnVNI) error {
	d.got = append(d.got, v.bridge)
	return nil
}

// VPP makes interfaces with the names of the VNIs' bridges. A VNI in a bridge domain runs in
// that one's bridge, but the interface "brN" of the configuration had a bridge of its own.
func TestSitesBridgesForVPP(t *testing.T) {
	d := &releaseDP{}
	e := &EVPN{mu: &sync.Mutex{}, dp: d, vnis: map[uint32]*evpnVNI{
		10100: {vni: 10100, bridge: l2BridgeName(10)},
		10200: {vni: 10200, bridge: "lan"},
	}}
	e.releaseBridges([]EVPNVNIConf{{VNI: 10100}, {VNI: 10200, Bridge: "lan"}})
	if !slices.Equal(d.got, []string{"br10100", "lan"}) {
		t.Errorf("released %v", d.got)
	}
}
