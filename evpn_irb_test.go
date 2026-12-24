package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- configuration

const irbTestConfig = `hostname leaf1
router-id 10.0.0.1
fabric forwarding anycast-gateway-mac 0200.5e00.0001
vrf definition red
 vni 5000
interface br10100
 vrf forwarding red
 ip address 192.168.100.1 255.255.255.0
 ipv6 address 2001:db8:100::1/64
 fabric forwarding mode anycast-gateway
interface br10200
 vrf forwarding red
 ip address 192.168.200.1 255.255.255.0
router bgp 65000
 neighbor 10.99.0.1 remote-as 65000
 address-family l2vpn evpn
  neighbor 10.99.0.1 activate
l2vpn evpn
 vtep source 10.0.0.1
 vni 10100
  suppress-arp
  member interface eth1
 vni 10200
  rd 65000:77
  ip local-learning enable
  advertise-svi-ip
  default-gateway advertise
  member interface eth2
 vni 10300
  member interface eth3
end
`

func TestIOSEVPNGateways(t *testing.T) {
	c, err := parseIOS(irbTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, "fabric forwarding anycast-gateway-mac 0200.5e00.0001", " fabric forwarding mode anycast-gateway", " rd 65000:77",
		" ip local-learning enable", " suppress-arp", " advertise-svi-ip", " default-gateway advertise")
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := mhJSON(c), mhJSON(d); a != b {
		t.Errorf("round trip:\n%s\n%s", a, b)
	}
	p := planIRB(c)
	a, b, l2 := p.VNIs[10100], p.VNIs[10200], p.VNIs[10300]
	if !a.Gateway || !a.Learn || !a.Neigh || !a.Suppress || a.VRF != "red" || a.L3VNI != 5000 || len(a.L3RT) != 1 || p.MAC != "02:00:5e:00:00:01" {
		t.Errorf("anycast VNI %+v", a)
	}
	if b.Gateway || !b.Learn || !b.SVI || !b.DefGW || b.Suppress {
		t.Errorf("VNI with a gateway of its own %+v", b)
	}
	if l2.Learn || l2.Neigh || l2.Gateway {
		t.Errorf("a VNI without any of it %+v", l2)
	}
	if len(p.Idle) != 0 {
		t.Errorf("idle %+v", p.Idle)
	}
	if !c.vrfHostRoutes("red") {
		t.Error("the VRF does not take host routes")
	}
	if w := wantSVIs(c); len(w) != 2 || w[0] != (sviWant{10100, "br10100", true}) || w[1] != (sviWant{10200, "br10200", false}) {
		t.Errorf("bridges %+v", w)
	}
	if w := wantLinks(c)["br10100"]; w.MAC != "02:00:5e:00:00:01" || !w.Gateway {
		t.Errorf("link %+v", w)
	}
	if e, err := newEVPN(c.EVPN, &BGP{cfg: c.BGP}, c.routerID, newFakeDP()); err != nil || e.vnis[10200].rd.String() != "65000:77" {
		t.Errorf("rd: %v", err)
	}
	// these settings change in place
	c2, _ := parseIOS(strings.Replace(irbTestConfig, "  suppress-arp\n", "", 1))
	if !jsonEqual(evpnBaseOf(c), evpnBaseOf(c2)) {
		t.Error("suppression restarts the EVPN instance")
	}
}

// What does not fit together is idle with a reason, never an error.
func TestEVPNGatewayIdle(t *testing.T) {
	for name, x := range map[string]struct{ old, new, why string }{
		"no MAC":      {"fabric forwarding anycast-gateway-mac 0200.5e00.0001\n", "", "no gateway MAC"},
		"not a VNI":   {" vni 10100\n  suppress-arp\n  member interface eth1\n", "", "not the bridge of a VNI"},
		"vrrp":        {" fabric forwarding mode anycast-gateway\n", " fabric forwarding mode anycast-gateway\n vrrp 1 address-family ipv4\n  address 192.168.100.254 primary\n", "vrrp on an anycast gateway"},
		"mac-address": {" fabric forwarding mode anycast-gateway\n", " fabric forwarding mode anycast-gateway\n mac-address 0200.0000.0009\n", "the anycast gateway MAC is used"},
		"svi":         {"  suppress-arp\n", "  advertise-svi-ip\n", "not advertised"},
		"no address":  {"  suppress-arp\n  member interface eth1\n vni 10200", "  suppress-arp\n vni 10400\n  advertise-svi-ip\n vni 10200", "has no address"},
	} {
		c, err := parseIOS(strings.Replace(irbTestConfig, x.old, x.new, 1))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p := planIRB(c); len(p.Idle) != 1 || !strings.Contains(p.Idle[0].Why, x.why) {
			t.Errorf("%s: %+v", name, p.Idle)
		}
	}
	for name, x := range map[string][2]string{
		"group MAC": {"0200.5e00.0001", "0100.5e00.0001"},
		"rd":        {"rd 65000:77", "rd x"},
	} {
		if _, err := parseIOS(strings.Replace(irbTestConfig, x[0], x[1], 1)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestVPPEVPNGatewayReason(t *testing.T) {
	base := "router-id 10.0.0.1\ndataplane vpp\n port vpp1 af-packet eth9\n port vpp2 af-packet eth8\ninterface vpp1\n ip address 10.0.0.1/24\n" +
		"router bgp 65000\nl2vpn evpn\n vtep source 10.0.0.1\n vni 10100\n  member interface vpp2\n"
	for _, x := range []struct {
		add string
		on  bool
	}{{"", true}, {"  suppress-arp\n", false}, {"  ip local-learning enable\n", false},
		{"fabric forwarding anycast-gateway-mac 0200.5e00.0001\n", true},
		{"fabric forwarding anycast-gateway-mac 0200.5e00.0001\ninterface br10100\n fabric forwarding mode anycast-gateway\n", false},
		{"vrf definition red\n vni 5000\n evpn host-routes\n", false}} {
		c, err := parseIOS(base + x.add + "end\n")
		if err != nil {
			t.Fatal(err)
		}
		on, why := vppEVPN(c)
		if on != x.on || !on && !strings.Contains(why, "neighbour table") {
			t.Errorf("%q: %v (%s)", x.add, on, why)
		}
	}
}

// The link keeper gives the bridge the fabric's MAC and the link-local address made from
// it, and takes both back.
func TestLinkKeeperAnycastGateway(t *testing.T) {
	f := newFakeLinks()
	k := newLinkKeeper(f)
	const gw = "02:00:5e:00:00:01"
	k.set(map[string]linkWant{"eth1": {MAC: gw, Gateway: true}}, nil, nil)
	k.apply()
	k.apply()
	if got := f.take(); !slices.Equal(got, []string{"eth1 mac " + gw, "eth1 link-local of 52:54:00:00:00:01 to " + gw}) {
		t.Errorf("on: %q", got)
	}
	k.set(nil, nil, nil)
	k.apply()
	if got := f.take(); !slices.Equal(got, []string{"eth1 mac 52:54:00:00:00:01", "eth1 link-local of " + gw + " to 52:54:00:00:00:01"}) {
		t.Errorf("off: %q", got)
	}
}

// ---------------------------------------------------------------- packets

func hostARP(op byte, src, sip, tip string) []byte {
	b := append(append(hwaddr("ff:ff:ff:ff:ff:ff"), hwaddr(src)...), 8, 6, 0, 1, 8, 0, 6, 4, 0, op)
	b = append(append(b, hwaddr(src)...), ip(sip).AsSlice()...)
	return append(append(b, make([]byte, 6)...), ip(tip).AsSlice()...)
}

func ndFrame(typ byte, src, from, target string, opts ...byte) []byte {
	b := append(append(hwaddr("33:33:00:00:00:01"), hwaddr(src)...), 0x86, 0xdd, 0x60, 0, 0, 0, 0, byte(24+len(opts)), 58, 255)
	b = append(append(b, ip(from).AsSlice()...), ip("ff02::1").AsSlice()...)
	b = append(b, typ, 0, 0, 0, 0x80, 0, 0, 0)
	return append(append(b, ip(target).AsSlice()...), opts...)
}

func TestEVPNParseARP(t *testing.T) {
	const m, o = "02:00:00:00:00:01", "02:00:00:00:00:02"
	opt := func(typ byte) []byte { return append([]byte{typ, 1}, hwaddr(o)...) }
	hop := ndFrame(136, m, "fe80::1", "2001:db8::5")
	hop[21] = 64
	for _, x := range []struct {
		name string
		b    []byte
		want string
	}{
		{"request", hostARP(1, m, "10.0.0.5", "10.0.0.1"), "10.0.0.5 " + m},
		{"reply", hostARP(2, m, "10.0.0.5", "10.0.0.1"), "10.0.0.5 " + m},
		{"announcement", hostARP(1, m, "10.0.0.5", "10.0.0.5"), "10.0.0.5 " + m},
		{"probe for a duplicate", hostARP(1, m, "0.0.0.0", "10.0.0.5"), ""},
		{"group sender", hostARP(1, "03:00:00:00:00:01", "10.0.0.5", "10.0.0.1"), ""},
		{"solicitation", ndFrame(135, m, "2001:db8::5", "2001:db8::1"), "2001:db8::5 " + m},
		{"solicitation with an option", ndFrame(135, m, "2001:db8::5", "2001:db8::1", opt(1)...), "2001:db8::5 " + o},
		{"duplicate address detection", ndFrame(135, m, "::", "2001:db8::5"), ""},
		{"advertisement", ndFrame(136, m, "fe80::1", "2001:db8::5", opt(2)...), "2001:db8::5 " + o + " router"},
		{"from beyond a router", hop, ""},
		{"RARP", append(append(hwaddr("ff:ff:ff:ff:ff:ff"), hwaddr(m)...), 0x80, 0x35), "invalid IP " + m},
		{"IPv4", append(append(hwaddr(o), hwaddr(m)...), 8, 0, 0x45), ""},
	} {
		h, ok := parseARP(x.b)
		got := ""
		if ok {
			got = fmt.Sprint(h.IP, " ", h.MAC)
			if h.Router {
				got += " router"
			}
		}
		if got != x.want {
			t.Errorf("%s: %q, want %q", x.name, got, x.want)
		}
		if want := x.name != "IPv4"; cbpfAccepts(t, arpFilter(), x.b) != want {
			t.Errorf("%s: the socket filter says %v", x.name, !want)
		}
		for i := range x.b {
			parseARP(x.b[:i])
		}
	}
	rnd := rand.New(rand.NewSource(3))
	for i := 0; i < 50000; i++ {
		b := ndFrame(135+byte(i%2), m, "2001:db8::5", "2001:db8::1", make([]byte, rnd.Intn(40))...)
		for j := 0; j < 6; j++ {
			b[12+rnd.Intn(len(b)-12)] = byte(rnd.Intn(256))
		}
		parseARP(b[:rnd.Intn(len(b)+1)])
	}
}

// cbpfAccepts runs the few classic BPF instructions arpFilter uses.
func cbpfAccepts(t *testing.T, prog [][4]uint32, b []byte) bool {
	t.Helper()
	acc := uint32(0)
	for pc := 0; pc < len(prog); pc++ {
		op, jt, jf, k := prog[pc][0], int(prog[pc][1]), int(prog[pc][2]), prog[pc][3]
		jump := func(c bool) {
			if c {
				pc += jt
			} else {
				pc += jf
			}
		}
		switch op {
		case 0x28:
			if int(k)+2 > len(b) {
				return false
			}
			acc = uint32(b[k])<<8 | uint32(b[k+1])
		case 0x30:
			if int(k) >= len(b) {
				return false
			}
			acc = uint32(b[k])
		case 0x15:
			jump(acc == k)
		case 0x35:
			jump(acc >= k)
		case 0x25:
			jump(acc > k)
		case 0x06:
			return k != 0
		default:
			t.Fatalf("instruction %#x", op)
		}
	}
	t.Fatal("ran off the end")
	return false
}

func TestEVPNGatewayFilter(t *testing.T) {
	gw, host := "02:00:5e:00:00:01", "02:00:00:00:00:01"
	addrs := []netip.Addr{ip("10.0.0.1"), ip("192.168.200.1"), ip("2001:db8::1"), ip("fe80::5eff:fe00:1")}
	a, err := gwFilterProgram(hwaddr(gw), addrs)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.validate(); err != nil {
		t.Fatal(err)
	}
	code, err := a.assemble()
	if err != nil {
		t.Fatal(err)
	}
	to := func(mac string, b []byte) []byte { b = bytes.Clone(b); copy(b, hwaddr(mac)); return b }
	ipFrame := append(append(make([]byte, 12), 0x08, 0x00, 0x45), make([]byte, 60)...)
	for _, x := range []struct {
		name string
		b    []byte
		pass bool
	}{
		{"host asks for the gateway", hostARP(1, host, "10.0.0.5", "10.0.0.1"), false},
		{"host asks for the second gateway", hostARP(1, host, "10.0.0.5", "192.168.200.1"), false},
		{"gateway answers", hostARP(2, gw, "10.0.0.1", "10.0.0.5"), false},
		{"gateway announces itself", hostARP(1, gw, "10.0.0.1", "10.0.0.1"), false},
		{"gateway asks for a host", hostARP(1, gw, "10.0.0.1", "10.0.0.5"), true},
		{"host asks for a host", hostARP(1, host, "10.0.0.5", "10.0.0.6"), true},
		{"host answers a host", hostARP(2, host, "10.0.0.5", "10.0.0.6"), true},
		{"solicitation for the gateway", ndFrame(135, host, "2001:db8::5", "2001:db8::1"), false},
		{"solicitation for its link-local address", ndFrame(135, host, "fe80::5", "fe80::5eff:fe00:1"), false},
		{"advertisement of the gateway", ndFrame(136, gw, "2001:db8::1", "2001:db8::1"), false},
		{"gateway solicits a host", ndFrame(135, gw, "2001:db8::1", "2001:db8::5"), true},
		{"advertisement of a host", ndFrame(136, host, "2001:db8::5", "2001:db8::5"), true},
		{"router advertisement of the gateway", ndFrame(134, gw, "fe80::5eff:fe00:1", "::"), false},
		{"router advertisement of another router", ndFrame(134, host, "fe80::9", "::"), true},
		{"echo request to the gateway", to(gw, ndFrame(128, host, "2001:db8::5", "2001:db8::1")), false},
		{"echo request to a host", to(host, ndFrame(128, host, "2001:db8::5", "2001:db8::6")), true},
		{"IPv4 packet to be routed", to(gw, ipFrame), false},
		{"IPv4 packet to a host", to(host, ipFrame), true},
		{"a host answers the gateway of another VTEP", to(gw, hostARP(2, host, "10.0.0.5", "10.0.0.6")), true},
		{"the same for IPv6", to(gw, ndFrame(136, host, "2001:db8::5", "2001:db8::5")), true},
		{"short frame", hostARP(1, host, "10.0.0.5", "10.0.0.1")[:30], true},
	} {
		res, err := (&bpfVM{}).runProg(code, vmRun{frame: x.b, tc: true})
		if err != nil {
			t.Fatalf("%s: %v", x.name, err)
		}
		want := int64(tcActShot)
		if x.pass {
			want = tcActUnspec // the port's other classifiers come next
		}
		if int64(int32(res.verdict)) != want {
			t.Errorf("%s: verdict %d", x.name, res.verdict)
		}
	}
	many := make([]netip.Addr, gwMaxAddrs)
	for i := range many {
		many[i] = netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i+1))
	}
	if a, err = gwFilterProgram(hwaddr(gw), many); err != nil || len(a.insns) > 4096 {
		t.Errorf("%d instructions, %v", len(a.insns), err)
	}
	if _, err = gwFilterProgram(hwaddr(gw), append(many, ip("10.0.0.1"))); err == nil {
		t.Error("no limit")
	}
}

// ---------------------------------------------------------------- several VTEPs

func (d *mhBridge) nt() map[netip.Addr]hostNeigh {
	if d.neigh == nil {
		d.neigh = map[netip.Addr]hostNeigh{}
	}
	return d.neigh
}
func (d *mhBridge) Gateway(_ *evpnVNI, m net.HardwareAddr, as []netip.Addr) error {
	d.gateway = as
	return nil
}
func (d *mhBridge) Suppress(_ *evpnVNI, on bool) error { d.suppress = on; return nil }
func (d *mhBridge) Hosts() (map[int][]hostNeigh, error) {
	var out []hostNeigh
	for a, n := range d.nt() {
		if d.asked[a] { // a host that is not here does not answer
			delete(d.asked, a)
			if _, ok := d.table[mhVNI][n.MAC]; !ok || d.silent[a] {
				delete(d.neigh, a)
				continue
			}
			n.Probe = false
			d.neigh[a] = n
		}
		out = append(out, n)
	}
	return map[int][]hostNeigh{0: out}, nil
}
func (d *mhBridge) AddHost(_ *evpnVNI, a netip.Addr, m net.HardwareAddr, r bool) error {
	delete(d.asked, a)
	d.nt()[a] = hostNeigh{IP: a, MAC: m.String(), Router: r, Ext: true}
	return nil
}
func (d *mhBridge) DelHost(_ *evpnVNI, a netip.Addr) error { delete(d.nt(), a); return nil }
func (d *mhBridge) LearnHost(_ *evpnVNI, a netip.Addr, m net.HardwareAddr, r bool) error {
	d.nt()[a] = hostNeigh{IP: a, MAC: m.String(), Router: r}
	return nil
}
func (d *mhBridge) ProbeHost(_ *evpnVNI, a netip.Addr, m net.HardwareAddr, r bool) error {
	if d.asked == nil {
		d.asked = map[netip.Addr]bool{}
	}
	d.asked[a] = true
	d.probes++
	d.nt()[a] = hostNeigh{IP: a, MAC: m.String(), Router: r, Probe: true}
	return nil
}
func (d *mhBridge) Listen(*evpnVNI, func(arpHeard)) func() { return func() {} }
func (d *mhBridge) SVIMAC(*evpnVNI) (net.HardwareAddr, error) {
	return hwaddr("02:00:00:00:ff:01"), nil
}

const (
	irbHost  = "192.168.100.10"
	irbHost6 = "2001:db8:100::10"
)

func irbTestPlan() irbPlan {
	rt, _ := parseRouteTarget("65000:5000")
	return irbPlan{MAC: "02:00:5e:00:00:01", VNIs: map[uint32]irbVNI{mhVNI: {Bridge: "br10100", Gateway: true, VRF: "red", L3VNI: 5000, L3RT: []uint64{rt}, Learn: true, Neigh: true,
		Addrs: []netip.Prefix{pfx("192.168.100.1/24"), pfx("2001:db8:100::1/64")}}}}
}

func newIRBRig(t *testing.T, on map[string]mhSegPlan) *mhRig {
	r := newMHRig(t, []string{vA, vB, vC}, on)
	for _, n := range r.nodes {
		n.e.SetIRB(irbTestPlan())
		n.e.irb.start()
	}
	r.sync()
	return r
}

// speak is an ARP or ND message of a host arriving on a port.
func (r *mhRig) speak(vtep, port, mac, a string) {
	r.hear(vtep, port, mac)
	r.nodes[vtep].e.irb.hear(mhVNI, arpHeard{IP: ip(a), MAC: hwaddr(mac)})
	r.poll(2 * time.Second)
}

// host is what a VTEP says about an address: its neighbour entry and who it is behind.
func (r *mhRig) host(vtep, a string) string {
	n := r.nodes[vtep]
	v := n.e.vnis[mhVNI]
	e, ok := n.dp.nt()[ip(a)]
	h := v.hosts[ip(a)]
	switch {
	case h != nil && h.active:
		if !ok || e.Ext || e.MAC != h.mac {
			return fmt.Sprintf("local %s, but the entry is %+v", h.mac, e)
		}
		return "local " + h.mac
	case h != nil && h.asking:
		return "asking " + h.mac
	case h != nil:
		if !ok || !e.Ext || e.MAC != h.mac {
			return fmt.Sprintf("proxy %s, but the entry is %+v", h.mac, e)
		}
		return "proxy " + h.mac
	case ok && e.Ext:
		return "remote " + e.MAC
	case ok && v.local[e.MAC] != nil:
		return "kernel " + e.MAC
	}
	// an entry of the kernel's own for a MAC that has left is checked when it is used
	return ""
}

func (r *mhRig) wantHost(step, a string, want map[string]string) {
	r.t.Helper()
	for v, w := range want {
		if got := r.host(v, a); got != w {
			r.t.Errorf("%s: on %s %s is %q, want %q", step, v, a, got, w)
		}
	}
}

func TestEVPNHostRoutes(t *testing.T) {
	r := newIRBRig(t, nil)
	if g := r.nodes[vA].dp.gateway; len(g) != 3 || g[2] != ip("fe80::5eff:fe00:1") {
		t.Errorf("filter for %v", g)
	}
	r.speak(vA, "s1", mhHost, irbHost)
	r.speak(vA, "s1", mhHost, irbHost6)
	for _, a := range []string{irbHost, irbHost6} {
		r.wantHost("learned", a, map[string]string{vA: "local " + mhHost, vB: "remote " + mhHost, vC: "remote " + mhHost})
	}
	e := r.nodes[vA].e
	h := e.vnis[mhVNI].hosts[ip(irbHost)]
	d := e.bgp.dests[h.n]
	er, err := evpnFromKey(h.n.EVPN, d.best.extra)
	if err != nil || !slices.Equal(er.Labels, []uint32{mhVNI, 5000}) || er.IP != ip(irbHost) {
		t.Errorf("route %v %v (%v)", er, er.Labels, err)
	}
	if a := d.best.Attrs; !hasRT(a, "65000:10100") || !hasRT(a, "65000:5000") || routerMACOf(a).String() != routerMAC(ip(vA)).String() || a.NextHop != ip(vA) {
		t.Errorf("attributes %+v", a)
	}
	// an address outside the subnet, the gateway's own, one of a MAC that is elsewhere
	r.speak(vA, "s1", mhHost, "172.16.0.9")
	r.speak(vA, "s1", mhHost, "192.168.100.1")
	r.nodes[vB].e.irb.hear(mhVNI, arpHeard{IP: ip("192.168.100.77"), MAC: hwaddr(mhHost)})
	r.poll(2 * time.Second)
	for _, a := range []string{"172.16.0.9", "192.168.100.1", "192.168.100.77"} {
		r.wantHost("not a host", a, map[string]string{vA: "", vB: "", vC: ""})
	}
	// link-local: neighbours need it, routing does not
	r.speak(vA, "s1", mhHost, "fe80::10")
	r.wantHost("link-local", "fe80::10", map[string]string{vA: "local " + mhHost, vB: "remote " + mhHost})
	h = e.vnis[mhVNI].hosts[ip("fe80::10")]
	if er, _ = evpnFromKey(h.n.EVPN, e.bgp.dests[h.n].best.extra); len(er.Labels) != 1 || routerMACOf(e.bgp.dests[h.n].best.Attrs) != nil {
		t.Errorf("a link-local address with an L3VNI: %v", er.Labels)
	}

	// the kernel asked in vain
	delete(r.nodes[vA].dp.neigh, ip(irbHost))
	r.poll(2 * time.Second)
	r.wantHost("no answer", irbHost, map[string]string{vA: "", vB: "", vC: ""})
	r.wantHost("no answer for the other address", irbHost6, map[string]string{vA: "local " + mhHost, vB: "remote " + mhHost})
	// the MAC ages out: all its addresses go
	r.age(vA, mhHost)
	delete(r.nodes[vA].dp.neigh, ip("fe80::10"))
	r.poll(2 * time.Second)
	if h := e.vnis[mhVNI].hosts; len(h) != 0 || len(r.nodes[vB].dp.neigh) != 0 {
		t.Errorf("left: %v, %v", h, r.nodes[vB].dp.neigh)
	}
	for v, n := range r.nodes {
		if m := n.e.vnis[mhVNI].macIPs; v != vA && len(m) != 0 {
			t.Errorf("%s: index %v", v, m)
		}
	}
}

// The old configuration: received addresses change nothing.
func TestEVPNHostRoutesOff(t *testing.T) {
	r := newIRBRig(t, nil)
	r.nodes[vC].e.SetIRB(irbPlan{})
	r.speak(vA, "s1", mhHost, irbHost)
	r.wantHost("off", irbHost, map[string]string{vB: "remote " + mhHost, vC: ""})
	r.want("off", map[string]string{vC: vA})
	// turned on and off in place
	r.nodes[vC].e.SetIRB(irbTestPlan())
	r.wantHost("on", irbHost, map[string]string{vC: "remote " + mhHost})
	r.nodes[vC].e.SetIRB(irbPlan{})
	r.wantHost("off again", irbHost, map[string]string{vC: ""})
	r.nodes[vA].e.SetIRB(irbPlan{})
	r.sync()
	r.wantHost("no longer learned", irbHost, map[string]string{vB: ""})
	for n := range r.nodes[vA].e.bgp.dests {
		if n.Fam == famEVPN && n.EVPN[0] == evpnMACIP && len(n.EVPN) > 20 {
			t.Errorf("still advertised: %s", n)
		}
	}
}

func TestEVPNHostMobility(t *testing.T) {
	r := newIRBRig(t, nil)
	r.speak(vA, "s1", mhHost, irbHost)
	r.speak(vA, "s1", mhHost, irbHost6)
	hosts := r.nodes[vC].e.irb.local
	// it speaks from C, only IPv4: the other address follows, after a question to the host
	r.speak(vC, "s1", mhHost, irbHost)
	for _, a := range []string{irbHost, irbHost6} {
		r.wantHost("moved", a, map[string]string{vA: "remote " + mhHost, vB: "remote " + mhHost, vC: "local " + mhHost})
	}
	if r.nodes[vC].dp.probes == 0 {
		t.Error("the other address was not verified")
	}
	if !hosts.has("red", ip(irbHost)) || r.nodes[vA].e.irb.local.has("red", ip(irbHost)) {
		t.Error("the VRFs do not know who is here")
	}
	if s := r.nodes[vB].e.bestHost(r.nodes[vB].e.vnis[mhVNI], ip(irbHost)).seq; s != 1 {
		t.Errorf("sequence %d", s)
	}
	// it moves without a word about its addresses (a frame, or a RARP of the hypervisor)
	r.hear(vA, "s1", mhHost)
	r.poll(2 * time.Second)
	r.wantHost("moved back", irbHost, map[string]string{vA: "local " + mhHost, vB: "remote " + mhHost, vC: "remote " + mhHost})
	// an address that no longer answers there
	r.nodes[vC].dp.silent = map[netip.Addr]bool{ip(irbHost6): true}
	r.hear(vC, "s1", mhHost)
	r.poll(4 * time.Second)
	r.wantHost("given up", irbHost6, map[string]string{vA: "", vB: "", vC: ""})
	r.wantHost("kept", irbHost, map[string]string{vA: "remote " + mhHost, vC: "local " + mhHost})
}

// The address moves to another MAC (a new machine, a failover), on the VTEP with the
// higher address, which would lose with equal numbers.
func TestEVPNHostNewMAC(t *testing.T) {
	const other = "02:00:00:00:00:bb"
	r := newIRBRig(t, nil)
	r.speak(vA, "s1", mhHost, irbHost)
	r.speak(vC, "s1", other, irbHost)
	r.wantHost("other MAC", irbHost, map[string]string{vA: "remote " + other, vB: "remote " + other, vC: "local " + other})
	// on one VTEP
	r.speak(vC, "s1", mhHost, irbHost)
	r.wantHost("and back, same VTEP", irbHost, map[string]string{vA: "remote " + mhHost, vB: "remote " + mhHost, vC: "local " + mhHost})
}

func TestEVPNHostDuplicate(t *testing.T) {
	const other = "02:00:00:00:00:bb"
	r := newIRBRig(t, nil)
	for i := 0; i < 20; i++ {
		r.speak(vA, "s1", mhHost, irbHost)
		r.speak(vB, "s1", other, irbHost)
	}
	frozen := func() (n int) {
		for _, x := range r.nodes {
			for _, d := range x.e.IRBStatus().VNIs[0].Duplicates {
				if d.Address == irbHost && d.Frozen > 0 {
					n++
				}
			}
		}
		return n
	}
	if frozen() == 0 {
		t.Fatal("two hosts with one address were followed forever")
	}
	if a, b := r.host(vA, irbHost), r.host(vB, irbHost); strings.HasPrefix(a, "local") == strings.HasPrefix(b, "local") {
		t.Errorf("the VTEPs disagree: %q and %q", a, b)
	}
	for _, x := range r.nodes {
		x.e.ClearDuplicates(mhVNI, irbHost)
	}
	if frozen() != 0 {
		t.Error("not cleared")
	}
	r.sync()
	r.speak(vA, "s1", mhHost, irbHost)
	r.wantHost("cleared", irbHost, map[string]string{vA: "local " + mhHost, vB: "remote " + mhHost})
}

func TestEVPNHostOnSegment(t *testing.T) {
	r := newIRBRig(t, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	r.speak(vA, "po1", mhHost, irbHost)
	r.wantHost("learned", irbHost, map[string]string{vA: "local " + mhHost, vB: "proxy " + mhHost, vC: "remote " + mhHost})
	if n := len(r.nodes[vC].e.vnis[mhVNI].hroutes[ip(irbHost)]); n != 2 {
		t.Errorf("%d routes for the host, want one from each VTEP of the segment", n)
	}
	if !r.nodes[vB].e.irb.local.has("red", ip(irbHost)) {
		t.Error("B would send packets for the host to A")
	}
	// A's link fails: B asks the host itself
	r.poll(4 * time.Second)
	r.hear(vB, "po1", mhHost)
	r.link(vA, "po1", false)
	r.poll(4 * time.Second)
	r.wantHost("link down", irbHost, map[string]string{vA: "remote " + mhHost, vB: "local " + mhHost, vC: "remote " + mhHost})
	r.link(vA, "po1", true)
	r.poll(2 * time.Second)
	r.wantHost("link back", irbHost, map[string]string{vA: "proxy " + mhHost, vB: "local " + mhHost})
	// B's kernel gets no answer, because the host's hash sends it to A: A asks as well
	r.nodes[vB].dp.silent = map[netip.Addr]bool{ip(irbHost): true}
	delete(r.nodes[vB].dp.neigh, ip(irbHost))
	r.poll(6 * time.Second)
	r.wantHost("answers to A", irbHost, map[string]string{vA: "local " + mhHost, vB: "proxy " + mhHost, vC: "remote " + mhHost})
	// nobody gets an answer: the address goes everywhere, and no VTEP keeps it alive for
	// the other
	r.nodes[vA].dp.silent = r.nodes[vB].dp.silent
	delete(r.nodes[vA].dp.neigh, ip(irbHost))
	r.poll(6 * time.Second)
	r.wantHost("silent", irbHost, map[string]string{vA: "", vB: "", vC: ""})
}

func TestEVPNSVIRoutes(t *testing.T) {
	r := newIRBRig(t, nil)
	p := irbTestPlan()
	v := p.VNIs[mhVNI]
	v.Gateway, v.DefGW = false, true
	p.VNIs[mhVNI] = v
	r.nodes[vA].e.SetIRB(p)
	r.nodes[vB].e.SetIRB(irbPlan{VNIs: map[uint32]irbVNI{mhVNI: {Learn: true, Neigh: true, Suppress: true}}})
	r.sync()
	const gw = "192.168.100.1"
	if g := r.host(vB, gw); g != "remote 02:00:00:00:ff:01" || !r.nodes[vB].dp.suppress {
		t.Errorf("gateway on a VTEP that bridges: %q", g)
	}
	// C has the anycast gateway: its own address does not lead elsewhere
	if g := r.host(vC, gw); g != "" {
		t.Errorf("on the anycast gateway: %q", g)
	}
	// a host that takes the gateway's address is not believed
	r.speak(vB, "s1", mhHost, gw)
	r.wantHost("forged", gw, map[string]string{vB: "remote 02:00:00:00:ff:01"})
	v.DefGW = false
	p.VNIs[mhVNI] = v
	r.nodes[vA].e.SetIRB(p)
	r.sync()
	if g := r.host(vB, gw); g != "" {
		t.Errorf("no longer advertised: %q", g)
	}
}

// Hosts that move, speak and fall silent at random: afterwards all VTEPs agree, and what
// each has in its kernel is what the routes say.
func TestEVPNHostsAnyOrder(t *testing.T) {
	for seed := int64(1); seed <= 60; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		r := newIRBRig(t, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
		vteps := []string{vA, vB, vC}
		at := map[string]string{}
		for i := 0; i < 40; i++ {
			mac := fmt.Sprintf("02:00:00:00:01:%02x", rnd.Intn(4))
			a := fmt.Sprintf("192.168.100.%d", 10+rnd.Intn(4))
			v := vteps[rnd.Intn(3)]
			port := []string{"po1", "s1"}[rnd.Intn(2)]
			if v == vC {
				port = "s1"
			}
			switch rnd.Intn(6) {
			case 0:
				r.hear(v, port, mac)
				at[mac] = v
			case 1:
				r.age(v, mac)
			case 2:
				r.link(v, "po1", rnd.Intn(2) == 0)
			default:
				if port == "po1" && !r.nodes[v].up["po1"] {
					continue
				}
				r.speak(v, port, mac, a)
				at[mac] = v
			}
			if rnd.Intn(2) == 0 {
				r.poll(2 * time.Second)
			}
		}
		for _, v := range vteps {
			r.link(v, "po1", true)
		}
		r.poll(400 * time.Second)
		for i := 0; i < 4; i++ {
			a := fmt.Sprintf("192.168.100.%d", 10+i)
			macs := map[string]bool{}
			var all []string
			for _, v := range vteps {
				s := r.host(v, a)
				all = append(all, v+" "+s)
				_, m, _ := strings.Cut(s, " ")
				macs[m] = true
			}
			if len(macs) != 1 || strings.Contains(strings.Join(all, ";"), "but") {
				t.Fatalf("seed %d: %s: %q", seed, a, all)
			}
		}
	}
}

func TestCLIEVPNGateways(t *testing.T) {
	r := newIRBRig(t, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	r.speak(vA, "po1", mhHost, irbHost)
	node := vA
	cleared := ""
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/evpn/irb", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(r.nodes[node].e.IRBStatus()) })
	mux.HandleFunc("POST /api/evpn/duplicates/clear", func(w http.ResponseWriter, q *http.Request) {
		cleared = q.URL.Query().Encode()
		json.NewEncoder(w).Encode(map[string]int{"cleared": 1})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	wantLines(t, cliRun(t, c, out, "show fabric forwarding anycast-gateway"), "Anycast gateway MAC: 0200.5e00.0001", "br10100", "5000", "192.168.100.1/24, 2001:db8:100::1/64")
	wantLines(t, cliRun(t, c, out, "show evpn arp-cache"), irbHost, mhHost, "local", "po1 (03:44:38:39:ff:ff:01:00:00:01)")
	wantLines(t, cliRun(t, c, out, "show evpn arp-cache vni 7"), "VNI 7 is not configured")
	node = vB
	wantLines(t, cliRun(t, c, out, "show evpn arp-cache vni 10100"), "proxy")
	node = vC
	wantLines(t, cliRun(t, c, out, "show evpn arp-cache vni all"), "remote")
	wantLines(t, cliRun(t, c, out, "show evpn duplicate"), "No address has moved")
	r.speak(vC, "s1", mhHost, irbHost)
	wantLines(t, cliRun(t, c, out, "show evpn duplicate"), mhHost, "followed")
	wantLines(t, cliRun(t, c, out, "clear evpn dup-addr vni 10100 mac 0200.0000.00aa"), "1 duplicate")
	if cleared != "address=02%3A00%3A00%3A00%3A00%3Aaa&vni=10100" {
		t.Errorf("asked for %s", cleared)
	}
	cliRun(t, c, out, "clear evpn dup-addr vni 10100 ip 2001:db8::1")
	if cleared != "address=2001%3Adb8%3A%3A1&vni=10100" {
		t.Errorf("asked for %s", cleared)
	}
	cliRun(t, c, out, "clear evpn dup-addr vni all")
	if cleared != "vni=0" {
		t.Errorf("asked for %s", cleared)
	}
}

// ---------------------------------------------------------------- VRFs

func TestVRFEVPNHostRoutes(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", VNI: 5000}, &PolicyConfig{})
	local := newLocalHosts()
	r.m.followHosts(local)
	r.v.hostRoutes = true
	esi := mhTestESI
	add := func(vtep string, seq, l3 uint32, seg esiID, a string) nlri {
		n, extra := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip(vtep), 100), ESI: seg, MAC: hwaddr(mhHost), IP: ip(a), Labels: []uint32{10100, l3}}).nlri()
		at := peAttrs("65000:10100", "65000:5000")
		at.NextHop = ip(vtep)
		at.ExtCommunities = append(at.ExtCommunities, routerMACComm(routerMAC(ip(vtep))), macMobilityEC(seq, false))
		r.global.addPath(r.pe, n, at, extra)
		r.m.drain()
		return n
	}
	via := func(a string) string {
		p := netip.PrefixFrom(ip(a), ip(a).BitLen())
		for _, x := range r.v.mrib.Selected() {
			if x.Prefix == p {
				out := []string{}
				for _, h := range x.paths() {
					out = append(out, h.Addr.String())
				}
				if x.Encap != "vxlan" || !x.Onlink || x.Ifindex != 7 {
					t.Errorf("route %+v", x)
				}
				return strings.Join(out, "+")
			}
		}
		return ""
	}
	want := func(step, a, w string) {
		t.Helper()
		if got := via(a); got != w {
			t.Errorf("%s: %s via %q, want %q", step, a, got, w)
		}
	}
	n1 := add("10.255.0.2", 0, 5000, esiID{}, irbHost)
	add("10.255.0.2", 0, 5000, esiID{}, irbHost6)
	want("learned", irbHost, "10.255.0.2")
	want("learned", irbHost6, "10.255.0.2")
	add("10.255.0.2", 0, 6000, esiID{}, "192.168.100.66")
	want("another L3VNI", "192.168.100.66", "")
	// the host moves: the route of before is still there
	add("10.255.0.3", 1, 5000, esiID{}, irbHost)
	want("moved", irbHost, "10.255.0.3")
	r.global.withdrawPath(r.pe, n1)
	r.m.drain()
	want("withdrawn", irbHost, "10.255.0.3")
	// it comes here, and leaves again
	local.set("red", ip(irbHost), true)
	r.m.drain()
	want("here", irbHost, "")
	local.set("red", ip(irbHost), false)
	r.m.drain()
	want("gone", irbHost, "10.255.0.3")
	// two VTEPs of a segment share the traffic, without maximum-paths
	add("10.255.0.4", 0, 5000, esi, "192.168.100.20")
	n5 := add("10.255.0.5", 0, 5000, esi, "192.168.100.20")
	want("segment", "192.168.100.20", "10.255.0.4+10.255.0.5")
	r.global.withdrawPath(r.pe, n5)
	r.m.drain()
	want("one VTEP left", "192.168.100.20", "10.255.0.4")
	// off again
	r.m.mu.Lock()
	r.v.hostRoutes = false
	r.m.mu.Unlock()
	r.m.releak()
	r.m.drain()
	want("off", irbHost, "")
	if len(r.m.rmacRef) != 0 {
		t.Errorf("router MACs left: %v", r.m.rmacRef)
	}
}

// The example of docs/evpn-irb.md and the lab's routers have everything in effect.
func TestEVPNGatewayExamples(t *testing.T) {
	texts := map[string]string{}
	doc, err := os.ReadFile("docs/evpn-irb.md")
	if err != nil && !os.IsNotExist(err) { // docs/ is not part of the Docker image build
		t.Fatal(err)
	}
	if err == nil {
		_, example, _ := strings.Cut(string(doc), "```\n")
		example, _, _ = strings.Cut(example, "```")
		example = regexp.MustCompile(` +! .*`).ReplaceAllString(example, "") // remarks
		texts["documentation"] = "router-id 10.0.0.1\n" + strings.Replace(example, "router bgp 65001\n", "router bgp 65001\n neighbor 10.0.0.100 remote-as 65100\n", 1) + "end\n"
	}
	for _, f := range []string{"v1", "v2"} {
		b, err := os.ReadFile("lab/evpnirb/" + f + ".conf")
		if err != nil {
			t.Fatal(err)
		}
		texts[f] = string(b)
	}
	for name, text := range texts {
		c, err := parseIOS(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p := planIRB(c); len(p.Idle) != 0 || !p.VNIs[10100].Gateway || p.VNIs[10100].L3VNI != 5000 {
			t.Errorf("%s: %+v", name, p)
		}
	}
}
