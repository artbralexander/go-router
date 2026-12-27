package main

import (
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const evSRv6Config = `hostname pe1
router-id 10.0.0.1
fabric forwarding anycast-gateway-mac 0200.5e00.0001
vrf definition red
 rd 65000:1
 route-target both 65000:100
!
interface eth1
 ipv6 address 2001:db8:1::1/64
 segment-routing srv6
!
interface Loopback0
 ip address 10.0.0.1 255.255.255.255
 ipv6 address 2001:db8:ffff::1/128
!
interface BDI10
 vrf forwarding red
 ip address 192.168.10.1 255.255.255.0
 fabric forwarding mode anycast-gateway
!
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::1
 locators
  locator MAIN
   prefix fc00:0:1::/48 block-len 32 node-len 16
!
router bgp 65000
 neighbor 2001:db8:ffff::2 remote-as 65000
 address-family l2vpn evpn
  neighbor 2001:db8:ffff::2 activate
  neighbor 2001:db8:ffff::2 encapsulation-type srv6
 exit-address-family
 address-family ipv4 vrf red
  advertise l2vpn evpn
  redistribute connected
  segment-routing srv6 locator MAIN
 exit-address-family
!
l2vpn evpn instance 10 vlan-based
 encapsulation srv6
 segment-routing srv6 locator MAIN
!
l2vpn evpn instance 30 point-to-point
 encapsulation srv6
 segment-routing srv6 locator MAIN
 vpws context SOLO
  service target 2 source 1
  member eth4
!
bridge-domain 10
 member eth3
 member evpn-instance 10
!
end
`

func TestEVPNSRv6Config(t *testing.T) {
	c, err := parseIOS(evSRv6Config)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, "l2vpn evpn instance 10 vlan-based", " encapsulation srv6", " segment-routing srv6 locator MAIN", "  neighbor 2001:db8:ffff::2 encapsulation-type srv6")
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if again := renderIOS(d); again != text {
		t.Errorf("round trip:\n%s\n%s", text, again)
	}
	p, idle := planEVPNMPLS(c)
	if p == nil || len(idle) != 0 || !p.SRv6 || p.PE != ip("2001:db8:ffff::1") || p.ID != ip("10.0.0.1") || len(p.EVIs) != 1 || len(p.Wires) != 1 {
		t.Fatalf("plan %+v, idle %v", p, idle)
	}
	if x := p.EVIs[0]; x.Loc != "MAIN" || x.RD.String() != "10.0.0.1:10" || p.Wires[0].Loc != "MAIN" {
		t.Errorf("%+v %+v", x, p.Wires[0])
	}
	if i := planIRBMPLS(c); len(i.Idle) != 0 || i.VNIs[10].L3Label == 0 {
		t.Errorf("gateway %+v", i)
	}
	if core := c.evpnMPLSCore(); len(core) != 0 {
		t.Errorf("labelled interfaces %v", core)
	}
}

func TestEVPNSRv6Idle(t *testing.T) {
	const evi = "l2vpn evpn instance 10 vlan-based\n encapsulation srv6\n segment-routing srv6 locator MAIN\n"
	for name, x := range map[string]struct{ old, new, why string }{
		"no locator":      {evi, "l2vpn evpn instance 10 vlan-based\n encapsulation srv6\n", "no locator"},
		"another locator": {evi, "l2vpn evpn instance 10 vlan-based\n encapsulation srv6\n segment-routing srv6 locator NONE\n", "locator NONE is not defined"},
		"no domain":       {" segment-routing srv6\n!\ninterface Loopback0", "!\ninterface Loopback0", "no interface is in the SR domain"},
		"joined to VXLAN": {"bridge-domain 10\n", "l2vpn evpn\n vtep source 10.0.0.1\n vni 10100\nbridge-domain 10\n member vni 10100\n", "vni 10100: an instance over SRv6 is not joined"},
		"joined to VPLS":  {"bridge-domain 10\n", "l2vpn vfi context SITES\n vpn id 30\nbridge-domain 10\n member vfi SITES\n", "vfi SITES: an instance over SRv6 is not joined"},
		"MPLS second":     {"l2vpn evpn instance 10 vlan", "l2vpn evpn instance 20 vlan-based\n encapsulation mpls\nbridge-domain 20\n member evpn-instance 20\nl2vpn evpn instance 10 vlan", "instance 10 decides: srv6"},
		"MPLS first":      {"l2vpn evpn instance 10 vlan", "l2vpn evpn instance 5 vlan-based\nbridge-domain 5\n member evpn-instance 5\nl2vpn evpn instance 10 vlan", "instance 5 decides: mpls"},
	} {
		text := strings.Replace(evSRv6Config, x.old, x.new, 1)
		if text == evSRv6Config {
			t.Fatalf("%s: the test is out of date", name)
		}
		c, err := parseIOS(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, idle := planEVPNMPLS(c); !slices.ContainsFunc(idle, func(i evIdle) bool { return strings.Contains(i.Why, x.why) }) {
			t.Errorf("%s: %+v", name, idle)
		}
	}
	// a VRF without a SID cannot route between the PEs, the instance still runs
	c, err := parseIOS(strings.Replace(evSRv6Config, "  redistribute connected\n  segment-routing srv6 locator MAIN\n", "  redistribute connected\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if p := planIRBMPLS(c); len(p.Idle) != 1 || !strings.Contains(p.Idle[0].Why, "vrf red has no locator") {
		t.Errorf("%+v", p)
	}
	if p, idle := planEVPNMPLS(c); p == nil || len(idle) != 0 {
		t.Errorf("%+v", idle)
	}
	if _, err := parseIOS(strings.Replace(evSRv6Config, " encapsulation srv6\n", " encapsulation vxlan\n", 1)); err == nil {
		t.Error("an encapsulation that does not exist")
	}
}

func TestCLIE2EEVPNSRv6(t *testing.T) {
	e := newE2ERig(t, "router-id 10.0.0.1\nrouter bgp 65000\n neighbor 2001:db8::2 remote-as 65000\nend\n")
	e.mustApply(t, "l2vpn evpn instance 10 vlan-based", "encapsulation srv6", "segment-routing srv6 locator MAIN", "end")
	if in := e.r.config().EVPN.instance(10); in.Encapsulation != "srv6" || in.Locator != "MAIN" {
		t.Errorf("%+v", in)
	}
	e.mustApply(t, "l2vpn evpn instance 10 vlan-based", "encapsulation mpls", "no segment-routing srv6 locator MAIN", "end")
	if in := e.r.config().EVPN.instance(10); in.Encapsulation != "mpls" || in.Locator != "" {
		t.Errorf("%+v", in)
	}
}

func TestVPPEVPNSRv6Reasons(t *testing.T) {
	text := strings.Replace(evSRv6Config, "router-id 10.0.0.1\n", "router-id 10.0.0.1\ndataplane vpp\n port vpp1 af-packet eth9\n port vpp3 af-packet eth8\n port vpp4 af-packet eth7\n port vpp5 af-packet eth6\n", 1)
	c, err := parseIOS(strings.NewReplacer("eth1\n", "vpp1\n", "member eth3", "member vpp3", "member eth4", "member vpp4").Replace(text))
	if err != nil {
		t.Fatal(err)
	}
	m := vppPortModes(c)
	if m["vpp1"] == "" || !strings.Contains(m["vpp3"], "SRv6") || !strings.Contains(m["vpp4"], "SRv6") || m["vpp5"] != "" {
		t.Errorf("port modes %q", m)
	}
}

func TestCLIShowEVPNSRv6(t *testing.T) {
	r := newEVRigOver(t, true, []string{vA, vB}, nil)
	r.hear(vB, "s1", "02:00:00:00:00:bb")
	r.poll(2e9)
	c, _ := parseIOS("router-id 10.0.0.1\nend\n")
	cli, out := newStatusCLI(t, map[string]any{"/api/evpn/mpls": evpnMPLSStatus(r.nodes[vA].e, c)})
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn summary"), "L2VPN EVPN over SRv6", "PE address: 2001:db8::1", "MAC addresses: 0 local, 1 remote")
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn evi"), "Unicast SID", "fc00:0:1:")
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn evi 10100 detail"), "Encapsulation:     srv6", "PE 2001:db8::2: flood SID fc00:0:2:", "Per-EVI SID:")
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn mac"), "02:00:00:00:00:bb", "SID(s)", "fc00:0:2:")
}

// ---------------------------------------------------------------- the runtime's part

func TestSRv6L2(t *testing.T) {
	s, f := testSRv6(t, srv6TestWant())
	l := []srv6L2{
		{Loc: "A", Owner: "evi 10", Behavior: sidEndDT2U, Iface: "l2ev10o"},
		{Loc: "A", Owner: "evi 10 flood", Behavior: sidEndDT2M, Iface: "l2eb10o", ArgLen: 16},
		{Loc: "A", Owner: "evi 10 flood", Behavior: sidEndDT2M, Iface: "l2es10o", ArgLen: 16, Arg: 3},
		{Loc: "U", Owner: "evi 30 1", Behavior: sidEndDX2, Iface: "l2ew1o"},
	}
	s.setL2("evpn", l)
	s.sync()
	for _, x := range s.state().SIDs {
		if strings.HasPrefix(x.Iface, "l2") && (x.Installed || !strings.Contains(x.Why, "does not exist")) {
			t.Errorf("a SID without its device: %+v", x)
		}
	}
	for i, n := range []string{"l2ev10o", "l2eb10o", "l2es10o", "l2ew1o"} {
		f.links[n] = srv6Link{Index: 40 + i, MTU: 1500, Up: i != 3} // a service whose port is down keeps its SID
	}
	s.sync()
	by := map[string]srv6SID{}
	for _, x := range s.state().SIDs {
		if x.Iface != "" && strings.HasPrefix(x.Iface, "l2") {
			by[x.Iface] = x
			if r := f.routes[x.Match]; !x.Installed || r.Act != (srv6Action{Action: seg6ActEndDX2, OutIf: f.links[x.Iface].Index}) || r.Oif != 20 {
				t.Errorf("%s: %+v, route %+v", x.Iface, x, r)
			}
		}
	}
	if len(by) != 4 {
		t.Fatalf("SIDs %+v", by)
	}
	bum, es := by["l2eb10o"], by["l2es10o"]
	if es.SID != sidPutBits(bum.SID, 64, 16, 3) || es.Match.Bits() != 128 || by["l2ew1o"].Behavior != sidUDX2 {
		t.Errorf("flood %+v\nsegment %+v\nservice %+v", bum, es, by["l2ew1o"])
	}
	if svc := bum.service(); svc.Arg != 16 || svc.Block != 24 || svc.Node != 24 || svc.Func != 16 {
		t.Errorf("service %+v", svc)
	}
	was := by["l2ev10o"].SID
	s.setL2("evpn", nil)
	s.sync()
	for p, r := range f.routes {
		if r.Act.Action == seg6ActEndDX2 {
			t.Errorf("left %s", p)
		}
	}
	s.setL2("evpn", l[:1])
	s.sync()
	for _, x := range s.state().SIDs {
		if x.Iface == "l2ev10o" && x.SID != was {
			t.Errorf("the SID was %s and is %s", was, x.SID)
		}
	}
	// "encap seg6local action End.DX2 oif 7", linux/seg6_local.h
	cnt := "2800" + "0a80" + "0c000200" + "0000000000000000" + "0c000300" + "0000000000000000" + "0c000400" + "0000000000000000"
	if g := hex.EncodeToString(seg6LocalEncap(srv6Action{Action: seg6ActEndDX2, OutIf: 7})); g != "0800"+"0100"+"04000000"+"0800"+"0700"+"07000000"+cnt {
		t.Errorf("End.DX2: %s", g)
	}
}

// ---------------------------------------------------------------- routes of VRFs

func TestEVPNSRv6VRFRoutes(t *testing.T) {
	r := newSRv6Rig(t)
	r.v.cfg.BGP = &VRFBGPConfig{AFOptions: map[string]BGPAFOptions{"ipv4": {AdvertiseEVPN: true}}}
	r.m.releak()
	over := func(on bool) { r.pe.peer.cfg.setAFOptions("evpn", func(o *NeighborAFOptions) { o.SRv6 = on }) }
	over(true)
	p := pfx("192.168.1.0/24")
	r.v.bgp.addPath(r.ce, prefixNLRI(p), ceAttrs(), nil)
	r.m.drain()
	n, _ := (&evpnRoute{Type: evpnIPPrefix, RD: r.v.p.rd, Prefix: p}).nlri()
	d := r.global.dests[n]
	if d == nil || d.best == nil {
		t.Fatal("no type 5 route")
	}
	label := func(a *pathAttrs) uint32 {
		x, err := evpnFromKey(n.EVPN, evpnOutExtra(a, d.best))
		if err != nil {
			t.Fatal(err)
		}
		return x.label()
	}
	a := r.global.exportAttrs(r.pe, d.best)
	if a == nil || a.NextHop != ip("2001:db8:ffff::1") || label(a) != evImplicitNull {
		t.Fatalf("sent %+v", a)
	}
	if s, ok := a.srv6L3(); !ok || s.SID != ip("fc00:0:1:40::") || s.TransLen != 0 || s.Behavior != sidEndDT46 {
		t.Errorf("service %+v", s)
	}
	over(false) // the label for a neighbor without the option, and never the SID
	if a = r.global.exportAttrs(r.pe, d.best); a == nil || len(a.PrefixSID) != 0 || a.NextHop != ip("10.0.1.1") || label(a) != r.v.p.label<<4 {
		t.Errorf("MPLS neighbor: %+v", a)
	}
	over(true)

	rd, _ := parseRD("65000:2")
	recv := func(prefix string, field uint32, s srv6Service) *Route {
		m, extra := (&evpnRoute{Type: evpnIPPrefix, RD: rd, Prefix: pfx(prefix), Labels: []uint32{field}}).nlri()
		at := peAttrs("65000:100")
		at.NextHop, at.PrefixSID = ip("2001:db8:ffff::2"), encodeSRv6L3(s)
		r.global.addPath(r.pe, m, at, extra)
		r.m.drain()
		return r.selected(prefix)
	}
	good := srv6Service{SID: ip("fc00:0:2:40::"), Behavior: sidEndDT4, Block: 32, Node: 16, Func: 16}
	if x := recv("10.8.0.0/24", evImplicitNull, good); x == nil || x.Encap != "srv6" || x.SID != good.SID || len(x.Labels) != 0 {
		t.Fatalf("imported %+v", x)
	}
	trans := good
	trans.SID, trans.TransLen, trans.TransOff = ip("fc00:0:2::"), 16, 48
	if x := recv("10.8.0.0/24", 0x004100, trans); x == nil || x.SID != ip("fc00:0:2:41::") {
		t.Errorf("transposed: %+v", x)
	}
	bad := good
	bad.Behavior = sidEndDT6
	if x := recv("10.8.0.0/24", evImplicitNull, bad); x != nil {
		t.Errorf("End.DT6 for IPv4: %+v", x)
	}
	bad = good
	bad.SID = ip("ff02::1")
	if x := recv("10.8.0.0/24", 3001<<4, bad); x != nil {
		t.Errorf("no SID, and a label that must not be used: %+v", x)
	}
	over(false)
	if x := recv("10.8.0.0/24", evImplicitNull, good); x != nil {
		t.Errorf("from a neighbor without encapsulation-type srv6: %+v", x)
	}

	// from other ASes only if asked for, with either service
	other := &session{peer: &Peer{cfg: NeighborConfig{RemoteAS: 65009}}}
	for _, typ := range []byte{psidL2Service, psidL3Service} {
		at := &pathAttrs{PrefixSID: encodeSRv6(typ, good)}
		other.peer.cfg.AFOptions = nil
		if srv6Accept(other, n, at) {
			t.Errorf("service %d from another AS, unasked", typ)
		}
		other.peer.cfg.setAFOptions("evpn", func(o *NeighborAFOptions) { o.SRv6 = true })
		if !srv6Accept(other, n, at) {
			t.Errorf("service %d refused though configured", typ)
		}
	}
	// a route of an instance goes to nobody who would read its SID as a label
	l2 := &bgpPath{NLRI: n, Attrs: &pathAttrs{PrefixSID: encodeSRv6(psidL2Service, good)}}
	for _, on := range []bool{true, false} {
		over(on)
		if r.global.srv6Out(r.pe, l2, l2.Attrs.clone()) != on {
			t.Errorf("encapsulation-type srv6 %v", on)
		}
	}
}

// The configurations that the lab writes have no line that would be idle.
func TestEVPNSRv6LabConfigs(t *testing.T) {
	pes := map[string]netip.Addr{}
	for n, c := range labScriptConfigs(t, "lab/srv6/evpn.sh", "start_go() {", "r1", "r2", "r3", "p") {
		p, idle := planEVPNMPLS(c)
		if len(idle) != 0 || (p == nil) != (n == "p") {
			t.Errorf("%s: idle %v", n, idle)
		}
		if p != nil {
			pes[n] = p.PE
			if i := planIRBMPLS(c); len(i.Idle) != 0 {
				t.Errorf("%s: %+v", n, i.Idle)
			}
		}
	}
	if len(pes) != 3 {
		t.Errorf("PEs %v", pes)
	}
}

// labScriptConfigs runs the part of a lab script that writes the routers' configurations,
// from its function common to the line that starts with end, and reads them.
func labScriptConfigs(t *testing.T, script, end string, routers ...string) map[string]*Config {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	b, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i, j := strings.Index(s, "common() {"), strings.Index(s, end)
	if i < 0 || j < i {
		t.Fatal("the lab has another shape")
	}
	dir := t.TempDir()
	cmd := exec.Command(bash, "-c", strings.ReplaceAll(s[i:j], "/etc/go/", "$OUT/"))
	cmd.Env = append(os.Environ(), "OUT="+strings.ReplaceAll(dir, "\\", "/"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	out := map[string]*Config{}
	for _, n := range routers {
		text, err := os.ReadFile(dir + "/" + n + ".cfg")
		if err != nil {
			t.Fatal(err)
		}
		if out[n], err = parseIOS(string(text)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	return out
}
