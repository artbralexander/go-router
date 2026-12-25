package main

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// evpnVPPConfig: EVPN with its VTEP on VPP port vpp1, access port vpp2 in VNI
// 10100, and VRF red with L3VNI 5000.
func evpnVPPConfig(t *testing.T) *Config {
	t.Helper()
	c, err := parseIOS(`hostname r
router-id 10.255.0.1
vrf definition red
 vni 5000
 route-target both 65000:5000
!
dataplane vpp
 port vpp1 af-packet veth1
 port vpp2 af-packet veth2
 port vpp3 af-packet veth3
!
interface vpp1
 ip address 10.91.6.1/24
!
interface vpp3
 vrf forwarding red
 ip address 10.93.0.1/24
!
router bgp 65001
 neighbor 10.91.6.10 remote-as 65002
 address-family l2vpn evpn
  neighbor 10.91.6.10 activate
 exit-address-family
!
l2vpn evpn
 vtep source 10.91.6.1
 vni 10100
  route-target both 65000:10100
  member interface vpp2
!
end
`)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func withSegment(c *Config) {
	c.L2 = &L2Config{Ports: []L2Port{{Name: "po1", EthernetSegment: 1}}}
	c.EVPN.Segments = []EVPNSegment{{ID: 1, SystemMAC: "02:00:00:00:0a:01"}}
}

// The VNIs' devices survive a restart of EVPN, but not its move between VPP and the
// kernel, where another device needs their name.
func TestVPPEVPNKeep(t *testing.T) {
	inVPP, inKernel := evpnVPPConfig(t), evpnVPPConfig(t)
	withSegment(inKernel)
	for _, x := range []struct {
		from bool
		to   *Config
		want []uint32
	}{{true, inVPP, []uint32{10100}}, {false, inKernel, []uint32{10100}}, {true, inKernel, nil}, {false, inVPP, nil}, {true, nil, nil}} {
		if got := evpnKeep(x.from, x.to); !slices.Equal(got, x.want) {
			t.Errorf("from VPP %v: kept %v, want %v", x.from, got, x.want)
		}
	}
}

func TestVPPEVPNModes(t *testing.T) {
	c := evpnVPPConfig(t)
	if on, why := vppEVPN(c); !on {
		t.Fatalf("EVPN not in VPP: %s", why)
	}
	if m := vppPortModes(c); m["vpp2"] != "" {
		t.Errorf("access port in kernel mode: %q", m["vpp2"])
	}
	if p := vppPlugins(c); !slices.Contains(p, "vxlan") {
		t.Errorf("plugins %v without vxlan", p)
	}
	ifs := vppIfWants(c, func(string) uint32 { return 1001 })
	if ifs["vpp2"].Bridge != 10100 || ifs["vpp1"].Bridge != 0 || ifs["vpp3"].Table != 1001 {
		t.Errorf("port wants %+v", ifs)
	}
	if _, ok := ifs["br10100"]; !ok {
		t.Error("no want for the BVI's mirror br10100")
	}
	// the fallbacks: each names why EVPN stays in the kernel
	for _, tc := range []struct {
		name, why string
		edit      func(c *Config)
	}{
		{"VTEP on a kernel interface", "VTEP 10.255.0.9 is not an address of a VPP-forwarded port",
			func(c *Config) { c.EVPN.VTEP = "10.255.0.9" }},
		{"access port not in VPP", "VNI 10100 access port h1 is not a VPP port",
			func(c *Config) { c.EVPN.VNIs[0].Ports = []IfaceRef{{Name: "h1"}} }},
		{"access port in kernel mode", "VNI 10100 access port vpp2: PIM (multicast forwarding)",
			func(c *Config) { c.PIM = &PIMConfig{Interfaces: []PIMIfaceConf{{Name: "vpp2"}}} }},
		{"VTEP port in kernel mode", "VTEP 10.91.6.1 is not an address of a VPP-forwarded port",
			func(c *Config) { c.PIM = &PIMConfig{Interfaces: []PIMIfaceConf{{Name: "vpp1"}}} }},
		{"an Ethernet segment", "Ethernet segments (EVPN multihoming) need the kernel's bridge and bonding", withSegment},
	} {
		c := evpnVPPConfig(t)
		tc.edit(c)
		on, why := vppEVPN(c)
		if on || why != tc.why {
			t.Errorf("%s: on %v, %q", tc.name, on, why)
		}
		if slices.Contains(vppPlugins(c), "vxlan") {
			t.Errorf("%s: vxlan plugin loaded", tc.name)
		}
		if m := vppPortModes(c)["vpp2"]; tc.name != "access port not in VPP" && !strings.Contains(m, "EVPN in the kernel: ") && !strings.Contains(m, "PIM") {
			t.Errorf("%s: access port mode %q", tc.name, m)
		}
	}
	c = evpnVPPConfig(t)
	c.EVPN.VTEP = "10.255.0.9"
	if m := vppPortModes(c)["vpp2"]; m != "EVPN VNI 10100 access port (EVPN in the kernel: VTEP 10.255.0.9 is not an address of a VPP-forwarded port)" {
		t.Errorf("fallback reason %q", m)
	}
	// without VPP nothing changes
	c.VPP = nil
	if on, why := vppEVPN(c); on || why != "" {
		t.Errorf("no VPP: %v %q", on, why)
	}
}

// evpnRig: VPP with EVPN on, eth1 (sw 1) the uplink, eth2 (sw 2) VNI 10100's
// access port.
func evpnRig(t *testing.T) (*vppDP, *fakeVPP) {
	d, f, _ := vppRig(t)
	d.setEVPN(true)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}}, "eth2": {Bridge: 10100}})
	return d, f
}

var (
	vtepA = netip.MustParseAddr("10.0.0.2")
	vtepB = netip.MustParseAddr("10.0.0.3")
	src   = netip.MustParseAddr("10.0.0.1")
)

func (f *fakeVPP) vxlanSw(dst netip.Addr, vni uint32) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	for sw, k := range f.vxlans {
		from := src
		if dst.Is6() {
			from = ip(v6A)
		}
		if k == fmt.Sprintf("%s>%s vni %d", from, dst, vni) {
			return sw
		}
	}
	return 0
}

func (f *fakeVPP) bviOf(bd uint32) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	for sw, m := range f.members[bd] {
		if m == "bvi" {
			return sw
		}
	}
	return 0
}

// An L2 VNI: domain, BVI and mirror, access port, a tunnel per remote VTEP
// (type 3 and type 2), static MACs, learned MACs read back, removal, and
// everything again after VPP restarts.
func TestVPPEVPNL2(t *testing.T) {
	d, f := evpnRig(t)
	added := make(chan string, 4)
	d.mirrorAdded = func(name string) { added <- name }
	// the access port waits for its domain and blocks nothing
	d.sync()
	if f.bdOf(2) != 0 {
		t.Fatal("port joined a domain that does not exist")
	}
	mac := [6]byte{2, 1, 0, 0, 0, 1}
	v := &evpnVNI{vni: 10100, bridge: "br10100"}
	dp := &vppEVPNDataplane{d: d, mac: mac}
	if err := dp.EnsureVNI(v, src); err != nil {
		t.Fatal(err)
	}
	d.sync()
	check := func(f *fakeVPP, when string) {
		t.Helper()
		if f.bds[10100] != "l2" {
			t.Fatalf("%s: domain %q", when, f.bds[10100])
		}
		bvi := f.bviOf(10100)
		if bvi == 0 || !slices.Equal(f.bvis[bvi], mac[:]) || f.mirrors[bvi] != "br10100" || !f.up[bvi] {
			t.Errorf("%s: bvi %d mac %v mirror %q", when, bvi, f.bvis[bvi], f.mirrors[bvi])
		}
		if f.members[10100][2] != "shg 0" || !f.up[2] || len(f.addrs[2]) != 0 {
			t.Errorf("%s: access port %q", when, f.members[10100][2])
		}
	}
	check(f, "created")
	select {
	case n := <-added:
		if n != "br10100" {
			t.Errorf("mirror added: %q", n)
		}
	case <-time.After(5 * time.Second):
		t.Error("the BVI's new mirror was not reported, so it would get no addresses")
	}
	if st := d.Status(); st.Ports["br10100"] == 0 || st.Doors[0] != "eth1" {
		t.Errorf("the BVI's mirror is a port, not a door: %+v %+v", st.Ports, st.Doors)
	}
	// type 3 from two VTEPs: a tunnel each, flooding, split horizon, no learning
	_ = dp.AddFlood(v, vtepA)
	_ = dp.AddFlood(v, vtepB)
	remote := net.HardwareAddr{2, 0x22, 0, 0, 0, 2}
	_ = dp.AddRemoteMAC(v, remote, vtepA)
	d.sync()
	a, b := f.vxlanSw(vtepA, 10100), f.vxlanSw(vtepB, 10100)
	if a == 0 || b == 0 || f.members[10100][a] != "shg 1" || f.members[10100][b] != "shg 1" || !f.noLearn[a] || !f.up[b] {
		t.Fatalf("tunnels %d %d: %v learn-off %v", a, b, f.members[10100], f.noLearn)
	}
	if f.l2fib["10100 02:22:00:00:00:02"] != a {
		t.Errorf("remote MAC %v", f.l2fib)
	}
	// a MAC move: the entry follows; a VTEP that only sent type 2 keeps its tunnel
	_ = dp.AddRemoteMAC(v, remote, vtepB)
	_ = dp.DelRemoteMAC(v, remote, vtepA) // the old route's withdrawal comes late
	_ = dp.DelFlood(v, vtepB)
	d.sync()
	if f.l2fib["10100 02:22:00:00:00:02"] != b || f.vxlanSw(vtepB, 10100) == 0 {
		t.Errorf("after the move: %v, tunnel B %d", f.l2fib, f.vxlanSw(vtepB, 10100))
	}
	_ = dp.DelRemoteMAC(v, remote, vtepB)
	d.sync()
	if f.vxlanSw(vtepB, 10100) != 0 || len(f.l2fib) != 0 {
		t.Errorf("tunnel B or its MAC stayed: %v %v", f.vxlans, f.l2fib)
	}
	// learned MACs: only those of access ports
	f.learned = []vppL2FIBEntry{
		{BD: 10100, MAC: [6]byte{2, 0x11, 0, 0, 0, 1}, SwIf: 2},
		{BD: 10100, MAC: [6]byte{2, 0x33, 0, 0, 0, 3}, SwIf: a},              // through a tunnel
		{BD: 10100, MAC: mac, SwIf: f.bviOf(10100), Static: true, BVI: true}, // the BVI
		{BD: 5000, MAC: [6]byte{2, 0x44, 0, 0, 0, 4}, SwIf: 2},
	}
	got, err := dp.LocalMACs(v)
	if err != nil || len(got) != 1 || got[0].String() != "02:11:00:00:00:01" {
		t.Errorf("local MACs %v %v", got, err)
	}
	// VPP restarts: everything comes back from the wanted state
	_ = dp.AddRemoteMAC(v, remote, vtepA)
	d.sync()
	d.disconnect()
	f2 := newFakeVPP(vppLCPPair{Phy: 1, Host: 11, HostName: "eth1"}, vppLCPPair{Phy: 2, Host: 12, HostName: "eth2"})
	if err := d.connect(f2); err != nil {
		t.Fatal(err)
	}
	d.sync()
	check(f2, "after a restart")
	if a2 := f2.vxlanSw(vtepA, 10100); a2 == 0 || f2.l2fib["10100 02:22:00:00:00:02"] != a2 || f2.members[10100][a2] != "shg 1" {
		t.Errorf("after a restart: tunnels %v, MACs %v", f2.vxlans, f2.l2fib)
	}
	// the VNI goes: the port leaves, then the domain, its BVI and tunnels
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}}, "eth2": {}})
	if err := dp.DeleteVNI(v); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if len(f2.bds) != 0 || len(f2.bvis) != 0 || len(f2.vxlans) != 0 || len(f2.l2fib) != 0 || f2.bdOf(2) != 0 {
		t.Errorf("left behind: bds %v bvis %v vxlans %v macs %v", f2.bds, f2.bvis, f2.vxlans, f2.l2fib)
	}
	if _, ok := f2.ip6In[2]; !ok {
		t.Errorf("eth2 not back to layer 3")
	}
	if st := d.Status(); st.Ports["br10100"] != 0 {
		t.Errorf("the mirror stayed a port: %v", st.Ports)
	}
}

// The VNI goes while its access port is still configured for it (EVPN
// stops): the port leaves the domain so that it can be deleted.
func TestVPPEVPNRemovedUnderPort(t *testing.T) {
	d, f := evpnRig(t)
	v := &evpnVNI{vni: 10100, bridge: "br10100"}
	dp := &vppEVPNDataplane{d: d}
	if err := dp.EnsureVNI(v, src); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if f.bdOf(2) != 10100 {
		t.Fatal("port not in the domain")
	}
	if err := dp.DeleteVNI(v); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if len(f.bds) != 0 || f.bdOf(2) != 0 {
		t.Errorf("domain %v, port in %d", f.bds, f.bdOf(2))
	}
}

// fakeVRFDP is the kernel side of the VRF dataplane.
type fakeVRFDP struct{ calls []string }

func (x *fakeVRFDP) EnsureVRF(string, uint32) (int, error) { return 1, nil }
func (x *fakeVRFDP) DeleteVRF(string) error                { return nil }
func (x *fakeVRFDP) Enslave(string, int, bool) error       { return nil }
func (x *fakeVRFDP) EnsureL3VNI(_ int, table, vni uint32, _ netip.Addr, _ net.HardwareAddr) (int, int, error) {
	x.calls = append(x.calls, fmt.Sprintf("l3vni %d table %d", vni, table))
	return 50, 51, nil
}
func (x *fakeVRFDP) DeleteL3VNI(vni uint32) error {
	x.calls = append(x.calls, fmt.Sprintf("del l3vni %d", vni))
	return nil
}
func (x *fakeVRFDP) AddRMAC(_, _ int, vtep netip.Addr, mac net.HardwareAddr) error {
	x.calls = append(x.calls, fmt.Sprintf("rmac %s %s", vtep, mac))
	return nil
}
func (x *fakeVRFDP) DelRMAC(_, _ int, vtep netip.Addr, mac net.HardwareAddr) error {
	x.calls = append(x.calls, fmt.Sprintf("del rmac %s %s", vtep, mac))
	return nil
}

// An L3VNI: the BVI with the router MAC in the VRF's table, a tunnel per
// remote router with its MAC and neighbours, type-5 routes through the BVI,
// the kernel kept in step, a restart, and removal.
func TestVPPEVPNType5(t *testing.T) {
	d, f := evpnRig(t)
	kernel := &fakeVRFDP{}
	x := &vppVRFDataplane{vrfDataplane: kernel, d: d, vnis: map[int]uint32{}}
	rmac := net.HardwareAddr{2, 0, 10, 255, 0, 1}
	br, vx, err := x.EnsureL3VNI(7, 1001, 5000, src, rmac)
	if err != nil || br != 50 || vx != 51 {
		t.Fatalf("ensure: %d %d %v", br, vx, err)
	}
	far := net.HardwareAddr{2, 0, 10, 255, 0, 9}
	if err := x.AddRMAC(br, vx, vtepA, far); err != nil {
		t.Fatal(err)
	}
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d, table: 1001}
	r4 := &Route{Prefix: netip.MustParsePrefix("10.50.0.0/24"), NextHop: vtepA, Proto: "bgp", Encap: "vxlan", VNI: 5000, Ifindex: 50, Onlink: true}
	r6 := &Route{Prefix: netip.MustParsePrefix("2001:db8:50::/64"), NextHop: vtepA, Proto: "bgp", Encap: "vxlan", VNI: 5000, Ifindex: 50, Onlink: true}
	_ = tee.Replace(r4)
	_ = tee.Replace(r6)
	d.sync()
	check := func(f *fakeVPP, when string) {
		t.Helper()
		bvi := f.bviOf(5000)
		if f.bds[5000] != "l3" || bvi == 0 || !slices.Equal(f.bvis[bvi], rmac) || f.tables[bvi] != 1001 || !f.ip4On[bvi] || f.ip6In[bvi] != 1001 || !f.up[bvi] {
			t.Fatalf("%s: domain %q bvi %d table %d ip4 %v", when, f.bds[5000], bvi, f.tables[bvi], f.ip4On[bvi])
		}
		if f.mirrors[bvi] != "" {
			t.Errorf("%s: an L3VNI's BVI got a mirror", when)
		}
		tun := f.vxlanSw(vtepA, 5000)
		if tun == 0 || f.members[5000][tun] != "shg 1" || f.l2fib["5000 02:00:0a:ff:00:09"] != tun {
			t.Errorf("%s: tunnel %d, members %v, MACs %v", when, tun, f.members[5000], f.l2fib)
		}
		for _, ip := range []string{"10.0.0.2", "::ffff:10.0.0.2"} {
			if !f.neigh[fmt.Sprintf("%d %s %s", bvi, ip, far)] {
				t.Errorf("%s: no neighbour %s: %v", when, ip, f.neigh)
			}
		}
		g4, g6 := f.route(1001, "10.50.0.0/24"), f.route(1001, "2001:db8:50::/64")
		if g4 == nil || len(g4.Paths) != 1 || g4.Paths[0].SwIfIndex != bvi || g4.Paths[0].NextHop != vtepA {
			t.Errorf("%s: IPv4 type-5 route %+v", when, g4)
		}
		if g6 == nil || g6.Paths[0].SwIfIndex != bvi || g6.Paths[0].NextHop != netip.MustParseAddr("::ffff:10.0.0.2") || g6.Paths[0].Proto != vppNHIP6 {
			t.Errorf("%s: IPv6 type-5 route %+v", when, g6)
		}
	}
	check(f, "created")
	if want := []string{"l3vni 5000 table 1001", "rmac 10.0.0.2 02:00:0a:ff:00:09"}; !reflect.DeepEqual(kernel.calls, want) {
		t.Errorf("kernel calls %v", kernel.calls)
	}
	// VPP restarts
	d.disconnect()
	f2 := newFakeVPP(vppLCPPair{Phy: 1, Host: 11, HostName: "eth1"}, vppLCPPair{Phy: 2, Host: 12, HostName: "eth2"})
	if err := d.connect(f2); err != nil {
		t.Fatal(err)
	}
	d.sync()
	check(f2, "after a restart")
	// with EVPN off, type-5 routes go to the kernel, which has the L3VNI
	d.setEVPN(false)
	d.sync()
	if g := f2.route(1001, "10.50.0.0/24"); g != nil && g.Paths[0].SwIfIndex == f2.bviOf(5000) && f2.bviOf(5000) != 0 {
		t.Errorf("EVPN off, still through the BVI: %+v", g)
	}
	if len(f2.bds) != 0 || len(f2.vxlans) != 0 {
		t.Errorf("EVPN off, VPP keeps %v %v", f2.bds, f2.vxlans)
	}
	d.setEVPN(true)
	d.sync()
	check(f2, "on again")
	// the remote router goes, then the L3VNI
	if err := x.DelRMAC(br, vx, vtepA, far); err != nil {
		t.Fatal(err)
	}
	d.sync()
	bvi := f2.bviOf(5000)
	for k := range f2.neigh {
		if strings.HasPrefix(k, fmt.Sprintf("%d ", bvi)) {
			t.Errorf("neighbour %s stayed", k)
		}
	}
	if len(f2.vxlans) != 0 || len(f2.l2fib) != 0 {
		t.Errorf("remote router stayed: %v %v", f2.vxlans, f2.l2fib)
	}
	_ = tee.Delete(r4)
	_ = tee.Delete(r6)
	if err := x.DeleteL3VNI(5000); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if len(f2.bds) != 0 || len(f2.bvis) != 0 {
		t.Errorf("L3VNI stayed: %v %v", f2.bds, f2.bvis)
	}
	if kernel.calls[len(kernel.calls)-1] != "del l3vni 5000" {
		t.Errorf("kernel calls %v", kernel.calls)
	}
}

// A step VPP refuses stops that VNI only, and is reported.
func TestVPPEVPNFailure(t *testing.T) {
	d, f := evpnRig(t)
	f.fail["bvi add 10100"] = vppErrno(-1)
	dp := &vppEVPNDataplane{d: d}
	err := dp.EnsureVNI(&evpnVNI{vni: 10100, bridge: "br10100"}, src)
	if err == nil || !strings.Contains(err.Error(), "vni 10100: bvi") {
		t.Errorf("error %v", err)
	}
	x := &vppVRFDataplane{vrfDataplane: &fakeVRFDP{}, d: d, vnis: map[int]uint32{}}
	if _, _, err := x.EnsureL3VNI(7, 1001, 5000, src, net.HardwareAddr{2, 0, 0, 0, 0, 1}); err != nil {
		t.Errorf("another VNI: %v", err)
	}
	st := d.Status()
	if len(st.EVPN) != 2 || !strings.HasPrefix(st.EVPN[1].State, "failed: bvi") || st.EVPN[0].State != "ready" {
		t.Errorf("status %+v", st.EVPN)
	}
}

func TestVPPEVPNShowDataplane(t *testing.T) {
	var b strings.Builder
	c := &cliCtx{out: &b}
	st := VPPStatus{EVPNInVPP: true, EVPN: []VPPEVPNStatus{
		{VNI: 5000, L3: true, Table: 1001, State: "ready", BVI: 7, Tunnels: []string{"10.0.0.2 sw_if_index 9"}, MACs: 1},
		{VNI: 10100, Mirror: "br10100", State: "ready", BVI: 8, Tunnels: []string{"a", "b"}, Floods: 2, MACs: 3},
	}}
	if err := c.showDataplaneEVPN(st); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EVPN: VPP",
		"5000   L3    1001   sw_if_index 7          ready  1             0      1",
		"10100  L2    -      br10100 sw_if_index 8  ready  2             2      3"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
	b.Reset()
	_ = c.showDataplaneEVPN(VPPStatus{EVPNKernel: "VTEP 10.255.0.9 is not an address of a VPP-forwarded port"})
	if !strings.Contains(b.String(), "EVPN: kernel (VTEP 10.255.0.9 is not an address of a VPP-forwarded port)") {
		t.Errorf("fallback: %s", b.String())
	}
}

// Static MACs of access ports (evpn_mobility.go): written once the port is in the domain,
// again after VPP restarts, and gone with the port.
func TestVPPEVPNStaticMAC(t *testing.T) {
	d, f := evpnRig(t)
	d.mirrorAdded = func(string) {}
	v := &evpnVNI{vni: 10100, bridge: "br10100"}
	dp := &vppEVPNDataplane{d: d, mac: [6]byte{2, 1, 0, 0, 0, 1}}
	if _, up := dp.AccessPort(v, "eth2"); up {
		t.Error("up before the domain exists")
	}
	if err := dp.EnsureVNI(v, src); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if sw, up := dp.AccessPort(v, "eth2"); !up || sw != 2 {
		t.Errorf("eth2: %d %v", sw, up)
	}
	if _, up := dp.AccessPort(v, "eth1"); up {
		t.Error("eth1 is not in the VNI")
	}
	const key = "10100 02:22:00:00:00:02"
	mac := net.HardwareAddr{2, 0x22, 0, 0, 0, 2}
	_ = dp.AddStaticMAC(v, "eth2", mac)
	d.sync()
	if f.l2fib[key] != 2 {
		t.Fatalf("not written: %v", f.l2fib)
	}
	// it is at another VTEP now, and comes back
	_ = dp.DelStaticMAC(v, "eth2", mac)
	_ = dp.AddRemoteMAC(v, mac, vtepA)
	d.sync()
	if a := f.vxlanSw(vtepA, 10100); a == 0 || f.l2fib[key] != a {
		t.Errorf("at another VTEP: %v", f.l2fib)
	}
	_ = dp.DelRemoteMAC(v, mac, vtepA)
	_ = dp.AddStaticMAC(v, "eth2", mac)
	d.sync()
	if f.l2fib[key] != 2 {
		t.Errorf("back: %v", f.l2fib)
	}
	d.disconnect()
	f2 := newFakeVPP(vppLCPPair{Phy: 1, Host: 11, HostName: "eth1"}, vppLCPPair{Phy: 2, Host: 12, HostName: "eth2"})
	if err := d.connect(f2); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if f2.l2fib[key] != 2 {
		t.Errorf("after a restart: %v", f2.l2fib)
	}
	_ = dp.DelStaticMAC(v, "eth2", mac)
	d.sync()
	if len(f2.l2fib) != 0 {
		t.Errorf("left behind: %v", f2.l2fib)
	}
}
