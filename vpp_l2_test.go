package main

import (
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const vppL2Head = "router-id 10.0.0.1\ndataplane vpp\n port vpp1 af-packet eth9\n port vpp2 af-packet eth8\n port vpp3 af-packet eth7\n port vpp4 af-packet eth6\n" +
	"interface vpp1\n ip address 10.0.0.1/24\n mpls ip\nmpls forwarding backend vpp\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65000\n" +
	" address-family l2vpn evpn\n  neighbor 10.0.0.2 activate\n"

func vppL2Conf(t *testing.T, more string) *Config {
	t.Helper()
	c, err := parseIOS(vppL2Head + more + "end\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, more)
	}
	return c
}

// Which service runs where, port by port.
func TestVPPL2Homes(t *testing.T) {
	evi := "l2vpn evpn instance 5 vlan-based\n%sbridge-domain 5\n member vpp2\n member evpn-instance 5\n"
	wire := "l2vpn evpn instance 6 point-to-point\n%s vpws context A\n  service target 2 source 1\n  member vpp3\n"
	for _, tc := range []struct {
		name, conf string
		modes      map[string]string // port -> part of the reason; "": VPP
		access     map[string]uint32
	}{
		{"instance", fmt.Sprintf(evi, ""), map[string]string{"vpp1": "", "vpp2": ""}, map[string]uint32{"vpp2": vppL2BDBase + 5}},
		{"instance with control word", fmt.Sprintf(evi, " control-word\n"), map[string]string{"vpp1": "", "vpp2": "control word"}, nil},
		{"wire beside it", fmt.Sprintf(evi, " control-word\n") + fmt.Sprintf(wire, ""), map[string]string{"vpp1": "", "vpp2": "control word", "vpp3": ""},
			map[string]uint32{"vpp3": vppL2WireBase + 2}},
		{"wire with control word", fmt.Sprintf(wire, " control-word\n"), map[string]string{"vpp1": "", "vpp3": "control word"}, nil},
		{"interface", fmt.Sprintf(evi, "") + "interface BDI5\n ip address 192.0.2.1/24\n", map[string]string{"vpp1": "", "vpp2": ""}, map[string]uint32{"vpp2": vppL2BDBase + 5}},
		{"interface with vrrp", fmt.Sprintf(evi, "") + "interface BDI5\n ip address 192.0.2.1/24\n vrrp 1 address-family ipv4\n  address 192.0.2.9 primary\n", map[string]string{"vpp1": "", "vpp2": "VRRP"}, nil},
		{"subinterface", "interface vpp2.10\n encapsulation dot1q 10\nxconnect-none\n", nil, nil},
		{"xconnect", "interface vpp4\n xconnect 10.0.0.2 7 encapsulation mpls\n", map[string]string{"vpp1": "", "vpp4": ""}, map[string]uint32{"vpp4": vppL2WireBase + 3}},
		{"instance and vni", fmt.Sprintf(evi, "") + " member vni 10100\nl2vpn evpn\n vtep source 10.0.0.1\n vni 10100\n" + fmt.Sprintf(wire, ""),
			map[string]string{"vpp1": "", "vpp2": "vni 10100 is bridged with the other members", "vpp3": ""}, map[string]uint32{"vpp3": vppL2WireBase + 2}},
		{"instance and pseudowires", "l2vpn vfi context V\n vpn id 5\n member 10.0.0.2 encapsulation mpls\n" + fmt.Sprintf(evi, "") + " member vfi V\n",
			map[string]string{"vpp1": "", "vpp2": "RFC 8560"}, nil},
		{"kernel backend", "mpls forwarding backend linux\n" + fmt.Sprintf(evi, ""), map[string]string{"vpp1": "backend linux", "vpp2": "backend linux"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.modes == nil {
				tc.conf = "interface vpp2.10\n encapsulation dot1q 10\n xconnect 10.0.0.2 7 encapsulation mpls\n"
				tc.modes = map[string]string{"vpp1": "", "vpp2": "VLAN subinterface vpp2.10"}
			}
			c := vppL2Conf(t, tc.conf)
			m := vppPortModes(c)
			for p, why := range tc.modes {
				if (m[p] == "") != (why == "") || !strings.Contains(m[p], why) {
					t.Errorf("%s: %q, want %q", p, m[p], why)
				}
			}
			if got := vppL2Access(c); len(got)+len(tc.access) > 0 && !reflect.DeepEqual(got, tc.access) {
				t.Errorf("access %v, want %v", got, tc.access)
			}
			ifs := vppIfWants(c, func(string) uint32 { return 0 })
			for p, bd := range tc.access {
				if ifs[p].Bridge != bd || ifs[p].Kernel != "" {
					t.Errorf("%s wanted as %+v", p, ifs[p])
				}
			}
			if svis := wantSVIs(c); strings.HasPrefix(tc.name, "interface") && (len(svis) == 0) != (tc.modes["vpp2"] == "") {
				t.Errorf("bridges made in the kernel: %v", svis)
			}
		})
	}
}

// A running plan says where each service is, and a change of it is a change of the plan.
func TestVPPL2RunPlan(t *testing.T) {
	conf := "l2vpn evpn instance 5 vlan-based\n%sbridge-domain 5\n member vpp2\n member evpn-instance 5\n"
	a, b := runPlanEVPNMPLS(vppL2Conf(t, fmt.Sprintf(conf, ""))), runPlanEVPNMPLS(vppL2Conf(t, fmt.Sprintf(conf, " control-word\n")))
	if !a.EVIs[0].VPP || b.EVIs[0].VPP {
		t.Errorf("in VPP: %v %v", a.EVIs[0].VPP, b.EVIs[0].VPP)
	}
}

// ---------------------------------------------------------------- the writer

// vppL2Rig is a PE: vpp1 (sw 1) toward the core, vpp2 and vpp3 attachment circuits.
type vppL2Rig struct {
	t  *testing.T
	d  *vppDP
	f  *fakeVPP
	k  *evFakeL2
	s  *splitL2DP
	ac map[string]vppIfWant
}

// evFakeL2 is a kernel that can do both.
type evFakeL2 struct {
	*fakeL2DP
	*evFake
}

func (x evFakeL2) SetCore(i []string) error                                { return x.fakeL2DP.SetCore(i) }
func (x evFakeL2) SetPW(p l2PWPlan) error                                  { return x.fakeL2DP.SetPW(p) }
func (x evFakeL2) DelPW(n string) error                                    { return x.fakeL2DP.DelPW(n) }
func (x evFakeL2) SetBridge(b l2BridgePlan) error                          { return x.fakeL2DP.SetBridge(b) }
func (x evFakeL2) DelBridge(id int) error                                  { return x.fakeL2DP.DelBridge(id) }
func (x evFakeL2) SetXconnect(a, p string) error                           { return x.fakeL2DP.SetXconnect(a, p) }
func (x evFakeL2) DelXconnect(a string) error                              { return x.fakeL2DP.DelXconnect(a) }
func (x evFakeL2) Counters(n string) (l2PWCounters, bool)                  { return x.fakeL2DP.Counters(n) }
func (x evFakeL2) ACUp(n string) bool                                      { return x.fakeL2DP.ACUp(n) }
func (x evFakeL2) ACIndex(n string) int                                    { return x.fakeL2DP.ACIndex(n) }
func (x evFakeL2) Close()                                                  { x.fakeL2DP.Close() }
func (x evFakeL2) SetLease(time.Time) error                                { return nil }
func (x evFakeL2) SplitDrops(string) uint64                                { return 0 }
func (x evFakeL2) SetGateway(uint32, net.HardwareAddr, []netip.Addr) error { return nil }

func l2Pairs() []vppLCPPair {
	return []vppLCPPair{{Phy: 1, Host: 11, HostName: "vpp1"}, {Phy: 2, Host: 12, HostName: "vpp2"}, {Phy: 3, Host: 13, HostName: "vpp3"}}
}

func newVPPL2Rig(t *testing.T) *vppL2Rig {
	d := newVPPDP()
	names := map[int]string{1: "vpp1", 2: "vpp2", 3: "vpp3"}
	d.ifName = func(i int) (string, error) {
		if n := names[i]; n != "" {
			return n, nil
		}
		return "", fmt.Errorf("no interface %d", i)
	}
	d.macOf = func(string) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, 1} }
	d.configure([]string{"vpp1", "vpp2", "vpp3"})
	r := &vppL2Rig{t: t, d: d, f: newFakeVPP(l2Pairs()...), k: &evFakeL2{newFakeL2DP(), newEVFake()}}
	r.ac = map[string]vppIfWant{"vpp1": {Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}}, "vpp2": {}, "vpp3": {}}
	r.ifs()
	r.s = newSplitL2DP(r.k, d, func() [6]byte { return [6]byte{2, 1, 0, 0, 0, 1} })
	if err := d.connect(r.f); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.disconnect)
	return r
}

// kernelCore: the writer's goroutine may be setting it again
func (r *vppL2Rig) kernelCore() []string {
	r.k.fakeL2DP.mu.Lock()
	defer r.k.fakeL2DP.mu.Unlock()
	return r.k.fakeL2DP.core
}

func (r *vppL2Rig) ifs() {
	m := map[string]vppIfWant{}
	for n, w := range r.ac {
		m[n] = w
	}
	r.d.setIfaces(m)
}

func (r *vppL2Rig) ok(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

// settled waits for the writer, and no write may have failed.
func (r *vppL2Rig) settled() {
	r.t.Helper()
	r.d.sync()
	r.d.mu.Lock()
	defer r.d.mu.Unlock()
	if len(r.d.l2.errs) > 0 || r.d.writeErrs > 0 {
		r.t.Fatalf("errors %v, last %s", r.d.l2.errs, r.d.lastErr)
	}
}

func (r *vppL2Rig) tunnel(tag string) (uint32, *fakeMPLSTunnel) {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	for sw, t := range r.f.mtuns {
		if t.tag == tag {
			return sw, t
		}
	}
	return 0, nil
}

func txVia(nh string, labels ...uint32) pwTxValue {
	return pwTxValue{OutIf: 1, NextHop: netip.MustParseAddr(nh), Labels: labels}
}

// instance 5 as the engine sets it up, with two PEs and a MAC behind the first
func (r *vppL2Rig) instance(vpp, routed bool) {
	r.t.Helper()
	r.ok(r.s.SetCore([]string{"vpp1"}))
	r.ok(r.s.SetBridge(l2BridgePlan{VPP: vpp, ID: 5, Interfaces: []string{"vpp2"}, Aging: 300, Routed: routed}))
	r.ok(r.s.SetPW(l2PWPlan{VPP: vpp, Name: evMainName(5), EV: evMain, EVI: 5, Bridge: 5, Up: true, RxLabel: 1001}))
	r.ok(r.s.SetPW(l2PWPlan{VPP: vpp, Name: evFloodName(5), EV: evFlood, EVI: 5, Bridge: 5, Up: true, RxLabel: 1002}))
	r.ok(r.s.SetPW(l2PWPlan{VPP: vpp, Name: "l2et0", EV: evFloodTx, EVI: 5, Bridge: 5, Up: true, Tx: txVia("10.0.0.2", 77, 202)}))
	r.ok(r.s.SetPW(l2PWPlan{VPP: vpp, Name: "l2et1", EV: evFloodTx, EVI: 5, Bridge: 5, Up: true, Tx: txVia("10.0.0.3", 302)}))
	x := txVia("10.0.0.2", 77, 201)
	r.ok(r.s.SetNexthop(1, &x))
	r.ok(r.s.SetMAC(5, net.HardwareAddr{2, 0, 0, 0, 0, 0xb}, 1))
}

func TestVPPL2Instance(t *testing.T) {
	r := newVPPL2Rig(t)
	const bd = vppL2BDBase + 5
	r.ac["vpp2"] = vppIfWant{Bridge: bd}
	r.ifs()
	r.instance(true, true)
	r.settled()
	check := func(when string) {
		t.Helper()
		f := r.f
		main, mt := r.tunnel(evMainName(5))
		flood, _ := r.tunnel(evFloodName(5))
		pe1, p1 := r.tunnel("l2et0")
		nh, nt := r.tunnel("nh1")
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.bds[bd] != "mpls learn 1 age 5" || f.members[bd][2] != "shg 0" {
			t.Fatalf("%s: domain %q members %v", when, f.bds[bd], f.members[bd])
		}
		for _, sw := range []uint32{main, flood, pe1} {
			if f.members[bd][sw] != "shg 1" || !f.noLearn[sw] || f.up[sw] != (sw == pe1) {
				t.Errorf("%s: interface %d: %q, learning off %v, up %v", when, sw, f.members[bd][sw], f.noLearn[sw], f.up[sw])
			}
		}
		if mt.paths[0].Type != vppPathDrop || !slices.Equal(p1.paths[0].Labels, []uint32{77, 202}) || p1.paths[0].SwIfIndex != 1 || len(p1.paths) != 1 {
			t.Errorf("%s: paths %+v, %+v", when, mt.paths, p1.paths)
		}
		for l, sw := range map[string]uint32{"1001/true": main, "1002/true": flood} {
			if e := f.mpls[l]; e == nil || e.EOSProto != vppNHEthernet || e.Paths[0].Type != vppPathIfRx || e.Paths[0].SwIfIndex != sw || e.Paths[0].Flags != 0 {
				t.Errorf("%s: label %s: %+v", when, l, e)
			}
		}
		if f.l2fib[fmt.Sprintf("%d 02:00:00:00:00:0b", bd)] != nh || !slices.Equal(nt.paths[0].Labels, []uint32{77, 201}) || f.members[bd][nh] != "" || f.members[vppL2Parking][nh] == "" || !f.up[nh] {
			t.Errorf("%s: MACs %v, tunnel %d %+v", when, f.l2fib, nh, nt)
		}
		if !f.mplsOn[1] || f.mplsOn[2] {
			t.Errorf("%s: mpls on %v", when, f.mplsOn)
		}
	}
	check("created")
	if len(r.k.fakeL2DP.pws)+len(r.k.fakeL2DP.bridges) != 0 || len(r.kernelCore()) != 0 {
		t.Errorf("the kernel has %v %v core %v", r.k.fakeL2DP.pws, r.k.fakeL2DP.bridges, r.kernelCore())
	}
	if st := r.d.Status(); st.L2 == nil || st.L2.Tunnels != 5 || st.L2.Labels != 2 || st.L2.MACs != 1 || st.Ports["l2bd5"] == 0 {
		t.Errorf("status %+v %v", st.L2, st.Ports)
	}

	// another transport: the new path is there before the old one goes
	r.f.take()
	r.ok(r.s.SetPW(l2PWPlan{VPP: true, Name: "l2et0", EV: evFloodTx, EVI: 5, Bridge: 5, Up: true, Tx: txVia("10.0.0.9", 202)}))
	r.settled()
	if o := strings.Join(r.f.take(), ","); !strings.Contains(o, "path add l2et0,mpls tunnel path del l2et0") {
		t.Errorf("operations %s", o)
	}
	r.ok(r.s.SetPW(l2PWPlan{VPP: true, Name: "l2et0", EV: evFloodTx, EVI: 5, Bridge: 5, Up: true, Tx: txVia("10.0.0.2", 77, 202)}))

	// a MAC to several PEs: one tunnel with both paths; the old one goes after it
	y := txVia("10.0.0.3", 301)
	r.ok(r.s.SetNexthop(2, &y))
	r.ok(r.s.SetNHGroup(mhGroupBase, []uint32{1, 2}))
	r.ok(r.s.SetMAC(5, net.HardwareAddr{2, 0, 0, 0, 0, 0xb}, mhGroupBase))
	r.settled()
	if _, g := r.tunnel(vppL2NHPort(mhGroupBase)); g == nil || len(g.paths) != 2 {
		t.Errorf("group tunnel %+v", g)
	}
	if sw, _ := r.tunnel("nh1"); sw != 0 {
		t.Error("the tunnel of a next hop without a MAC stayed")
	}
	r.ok(r.s.SetNHGroup(mhGroupBase, []uint32{}))
	r.settled()
	if _, g := r.tunnel(vppL2NHPort(mhGroupBase)); g == nil || len(g.paths) != 1 || g.paths[0].Type != vppPathDrop {
		t.Errorf("empty group %+v", g)
	}
	r.ok(r.s.SetMAC(5, net.HardwareAddr{2, 0, 0, 0, 0, 0xb}, 1))
	r.settled()
	check("after changes")

	// the host comes to vpp2: VPP learns it there, and the removal of the old entry
	// leaves that alone
	mac := [6]byte{2, 0, 0, 0, 0, 0xb}
	r.f.mu.Lock()
	r.f.l2fib[fmt.Sprintf("%d %s", bd, net.HardwareAddr(mac[:]))] = 2
	r.f.mu.Unlock()
	v := newEVPNVNI(5)
	v.mpls = &evInst{plan: evInstPlan{Bridge: 5, VPP: true}}
	fdb, err := (vppEVI{r.d}).localFDB(v)
	if err != nil || len(fdb) != 1 || fdb[0].Port != "vpp2" {
		t.Errorf("local MACs %+v %v", fdb, err)
	}
	r.ok(r.s.DelMAC(5, mac[:]))
	r.settled()
	r.f.mu.Lock()
	if len(r.f.l2fib) != 1 {
		t.Errorf("the local entry went: %v", r.f.l2fib)
	}
	delete(r.f.l2fib, fmt.Sprintf("%d %s", bd, net.HardwareAddr(mac[:])))
	r.f.mu.Unlock()
	r.ok(r.s.SetMAC(5, mac[:], 1))
	r.settled()

	// hosts behind other PEs are neighbours of the BVI
	host := netip.MustParseAddr("192.0.2.7")
	r.d.l2SetHost(bd, host, net.HardwareAddr{2, 0, 0, 0, 0, 0xb})
	r.d.sync()
	if n := fmt.Sprintf("%d 192.0.2.7 02:00:00:00:00:0b", r.f.bviOf(bd)); !r.f.neigh[n] {
		t.Errorf("neighbours %v, want %s", r.f.neigh, n)
	}

	// VPP restarts with nothing
	r.d.disconnect()
	if fdb, err := (vppEVI{r.d}).localFDB(v); err != nil || len(fdb) != 0 {
		t.Errorf("without VPP: %v %v", fdb, err)
	}
	r.f = newFakeVPP(l2Pairs()...)
	r.ok(r.d.connect(r.f))
	r.settled()
	check("after a restart")

	for _, n := range []string{"l2et1", "l2et0", evFloodName(5), evMainName(5)} {
		r.ok(r.s.DelPW(n))
	}
	r.ok(r.s.DelMAC(5, mac[:])) // late: its instance has gone
	r.s.Close()
	r.d.sync()
	r.empty("closed")
}

func (r *vppL2Rig) empty(when string) {
	r.t.Helper()
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	if len(r.f.mtuns)+len(r.f.bds)+len(r.f.l2fib)+len(r.f.mpls)+len(r.f.bvis) != 0 || r.f.mplsOn[1] {
		r.t.Errorf("%s, left in VPP: tunnels %v domains %v MACs %v labels %v bvis %v mpls %v", when, r.f.mtuns, r.f.bds, r.f.l2fib, r.f.mpls, r.f.bvis, r.f.mplsOn)
	}
}

// A service in the kernel beside one in VPP: VPP hands its label over through the door,
// where the kernel's program is, and services move both ways.
func TestVPPL2KernelBeside(t *testing.T) {
	r := newVPPL2Rig(t)
	r.ok(r.s.SetCore([]string{"vpp1"}))
	wire := func(vpp bool, name, ac string, label uint32) {
		t.Helper()
		w := vppIfWant{Kernel: "control word"}
		if vpp {
			w = vppIfWant{Bridge: r.d.l2Wire(ac)}
		}
		r.ac[ac] = w
		r.ifs()
		r.ok(r.s.SetPW(l2PWPlan{VPP: vpp, Name: name, MTU: 1500, Up: true, RxLabel: label, Rx: pwRxValue{CW: !vpp}, Tx: txVia("10.0.0.2", 77, label+1000)}))
		r.ok(r.s.SetXconnect(ac, name))
		r.d.sync()
	}
	wire(true, "l2pw0", "vpp2", 1001)
	if len(r.kernelCore()) != 0 {
		t.Errorf("kernel core %v without a service there", r.kernelCore())
	}
	wire(false, "l2pw1", "vpp3", 1002)
	r.settled()
	sw, _ := r.tunnel("l2pw0")
	if bd := r.f.bdOf(sw); bd != vppL2WireBase+1 || r.f.bds[bd] != "mpls learn 0 age 0" || r.f.members[bd][2] != "shg 0" || r.f.members[bd][sw] != "shg 0" || !r.f.up[sw] {
		t.Errorf("point-to-point domain %d: %v", bd, r.f.members)
	}
	for _, k := range []string{"1002/true", "1002/false"} {
		e := r.f.mpls[k]
		if e == nil || e.Paths[0].SwIfIndex != 11 || !slices.Equal(e.Paths[0].Labels, []uint32{1002}) {
			t.Errorf("label %s goes to %+v, want the door's tap", k, e)
		}
	}
	if !slices.Equal(r.kernelCore(), []string{"vpp1"}) || r.k.fakeL2DP.xc["vpp3"] != "l2pw1" || r.f.xc[3] != 13 {
		t.Errorf("kernel: core %v xc %v, cross-connect %v", r.kernelCore(), r.k.fakeL2DP.xc, r.f.xc)
	}
	// they change places
	wire(false, "l2pw0", "vpp2", 1001)
	wire(true, "l2pw1", "vpp3", 1002)
	r.settled()
	if _, ok := r.k.fakeL2DP.pws["l2pw1"]; ok || r.k.fakeL2DP.xc["vpp3"] != "" || r.k.fakeL2DP.xc["vpp2"] != "l2pw0" {
		t.Errorf("kernel has %v %v", r.k.fakeL2DP.pws, r.k.fakeL2DP.xc)
	}
	sw, _ = r.tunnel("l2pw1")
	if e := r.f.mpls["1002/true"]; e == nil || e.Paths[0].Type != vppPathIfRx || e.Paths[0].SwIfIndex != sw || r.f.mpls["1002/false"] != nil || r.f.mpls["1001/false"] == nil {
		t.Errorf("labels %+v", r.f.mpls)
	}
	if len(r.f.xc) != 2 || r.f.xc[2] != 12 {
		t.Errorf("cross-connects %v: only vpp2 is in kernel mode", r.f.xc)
	}
	// nothing in the kernel any more: its program comes off
	wire(true, "l2pw0", "vpp2", 1001)
	r.settled()
	if len(r.kernelCore()) != 0 || r.f.mpls["1001/false"] != nil {
		t.Errorf("kernel core %v labels %v", r.kernelCore(), r.f.mpls)
	}
	r.s.Close()
	r.ac["vpp2"], r.ac["vpp3"] = vppIfWant{}, vppIfWant{}
	r.ifs()
	r.settled()
	r.empty("closed")
}

// The core moves into the kernel under a running service: VPP cannot send, says so, and
// recovers.
func TestVPPL2PathInKernelMode(t *testing.T) {
	r := newVPPL2Rig(t)
	r.ac["vpp2"] = vppIfWant{Bridge: r.d.l2Wire("vpp2")}
	r.ifs()
	r.ok(r.s.SetCore([]string{"vpp1"}))
	p := l2PWPlan{VPP: true, Name: "l2pw0", Up: true, RxLabel: 1001, Tx: txVia("10.0.0.2", 2001)}
	r.ok(r.s.SetPW(p))
	r.ok(r.s.SetXconnect("vpp2", "l2pw0"))
	r.settled()
	r.ac["vpp1"] = vppIfWant{Kernel: "NAT"}
	r.ifs()
	err := r.s.SetPW(p)
	if err == nil || !strings.Contains(err.Error(), "vpp1") || !strings.Contains(err.Error(), "NAT") {
		t.Errorf("error %v", err)
	}
	r.d.sync()
	if _, x := r.tunnel("l2pw0"); len(x.paths) != 1 || x.paths[0].Type != vppPathDrop {
		t.Errorf("paths %+v", x.paths)
	}
	r.ac["vpp1"] = vppIfWant{}
	r.ifs()
	r.ok(r.s.SetPW(p))
	r.d.sync()
	if _, x := r.tunnel("l2pw0"); len(x.paths) != 1 || x.paths[0].Type != vppPathNormal {
		t.Errorf("paths %+v", x.paths)
	}
}

// What VPP refuses is reported, tried again when it is set again, and not in a loop.
func TestVPPL2Refused(t *testing.T) {
	r := newVPPL2Rig(t)
	r.f.mu.Lock()
	r.f.fail["mpls tunnel add l2pw0"] = vppErrno(-12)
	r.f.mu.Unlock()
	p := l2PWPlan{VPP: true, Name: "l2pw0", Up: true, RxLabel: 1001, Tx: txVia("10.0.0.2", 2001)}
	if err := r.s.SetPW(p); err == nil {
		t.Error("no error")
	}
	r.d.sync()
	n := 0
	for _, o := range r.f.take() {
		if strings.HasPrefix(o, "mpls tunnel add") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d attempts", n)
	}
	r.f.mu.Lock()
	clear(r.f.fail)
	r.f.mu.Unlock()
	r.ok(r.s.SetPW(p))
	r.d.sync()
	if sw, _ := r.tunnel("l2pw0"); sw == 0 || r.f.mpls["1001/true"] == nil {
		t.Error("not there after another try")
	}
}

// Random changes, with VPP restarting in between: VPP never refuses an operation (the
// fake refuses to delete what is in use), and what it has in the end depends on the last
// state only.
func TestVPPL2Random(t *testing.T) {
	for seed := range int64(25) {
		rnd := rand.New(rand.NewSource(seed))
		r := newVPPL2Rig(t)
		r.ac["vpp2"] = vppIfWant{Bridge: vppL2BDBase + 5}
		r.ifs()
		r.instance(true, seed%2 == 0)
		for range 120 {
			mac := net.HardwareAddr{2, 0, 0, 0, 0, byte(rnd.Intn(5))}
			id := uint32(rnd.Intn(3) + 1)
			switch rnd.Intn(9) {
			case 0, 1:
				r.ok(r.s.SetMAC(5, mac, id))
			case 2:
				r.ok(r.s.DelMAC(5, mac))
			case 3:
				x := txVia("10.0.0.2", uint32(rnd.Intn(3)+16), 200+id)
				r.ok(r.s.SetNexthop(id, &x))
			case 4:
				r.ok(r.s.SetNexthop(id, nil))
			case 5:
				r.ok(r.s.SetNHGroup(mhGroupBase, []uint32{1, 2, 3}[:rnd.Intn(4)]))
				r.ok(r.s.SetMAC(5, mac, mhGroupBase))
			case 6:
				r.ok(r.s.SetPW(l2PWPlan{VPP: true, Name: "l2et0", EV: evFloodTx, EVI: 5, Bridge: 5, Up: rnd.Intn(2) == 0, Tx: txVia("10.0.0.2", 202+uint32(rnd.Intn(2)))}))
			case 7:
				if rnd.Intn(4) == 0 {
					r.settled()
					r.d.disconnect()
					r.f = newFakeVPP(l2Pairs()...)
					r.ok(r.d.connect(r.f))
				}
			case 8:
				r.ok(r.s.DelPW("l2et1"))
			}
		}
		r.settled()
		r.f.mu.Lock()
		if len(r.f.l2fib) != len(r.d.l2.macs) {
			t.Errorf("seed %d: MACs %v, want %v", seed, r.f.l2fib, r.d.l2.macs)
		}
		for k, id := range r.d.l2.macs {
			sw := r.f.l2fib[k.String()]
			if x := r.f.mtuns[sw]; x == nil || x.tag != vppL2NHPort(id) || !slices.EqualFunc(x.paths, r.d.l2Paths(r.d.l2.ports[x.tag]), vppL2PathEqual) && len(x.paths) != len(r.d.l2Paths(r.d.l2.ports[x.tag])) {
				t.Errorf("seed %d: MAC %s is at %+v, want next hop %d", seed, k, x, id)
			}
		}
		r.f.mu.Unlock()
		r.s.Close()
		r.d.sync()
		r.settled()
		r.empty(fmt.Sprint("seed ", seed))
		r.d.disconnect()
	}
}

// ---------------------------------------------------------------- engines

// The control word: VPP cannot add one, so a PE that asks for it is down, with what to do.
func TestVPPEVPNPeerWantsControlWord(t *testing.T) {
	r := newEVRig(t, []string{vA, vB}, map[string]mhSegPlan{})
	m := r.nodes[vA].e.mpls
	e := r.nodes[vA].e
	e.mu.Lock()
	defer e.mu.Unlock()
	pe := netip.MustParseAddr(vB)
	for _, v := range e.vnis {
		for _, i := range v.mpls.imets {
			i.cw = true
		}
		m.syncPE(v, pe)
		if tx := v.mpls.tx[pe]; tx == nil || !tx.up {
			t.Fatalf("in the kernel: %+v", tx)
		}
		v.mpls.plan.VPP = true
		m.syncPE(v, pe)
		if tx := v.mpls.tx[pe]; tx.up || !strings.Contains(tx.why, "control-word") {
			t.Errorf("in VPP: %+v", tx)
		}
	}
}

// LDP: a pseudowire in VPP does not ask for a control word.
func TestVPPL2VPNExcludesControlWord(t *testing.T) {
	c := vppL2Conf(t, "interface vpp4\n xconnect 10.0.0.2 7 encapsulation mpls\ninterface vpp3\n xconnect 10.0.0.2 8 encapsulation mpls pw-class cw\npseudowire-class cw\n encapsulation mpls\n control-word\n")
	l := newL2VPN(c, nil, nil, nil, newFakeL2DP(), slog.Default())
	l.mu.Lock()
	defer l.mu.Unlock()
	want, _ := l.want(nil)
	a, b := want["xc:vpp4"], want["xc:vpp3"]
	if !a.vpp || a.spec.CW != pwCWExclude || b.vpp || b.spec.CW != pwCWInclude {
		t.Errorf("vpp4 %v %v, vpp3 %v %v", a.vpp, a.spec.CW, b.vpp, b.spec.CW)
	}
	if !l.planPW(a).VPP || planEqual(l.planPW(a), l2PWPlan{Name: a.Name}) {
		t.Error("the plan does not say where")
	}
}

func TestVPPL2Heard(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.7")
	n := vppNeigh{Age: 0.5, MAC: [6]byte{2, 0, 0, 0, 0, 7}, IP: a}
	old, st := n, n
	old.Age, st.Static = 60, true
	if h := vppHeard([]vppNeigh{old, st, n, {Age: 0.1, IP: a}}); len(h) != 1 || h[0].IP != a || h[0].MAC.String() != "02:00:00:00:00:07" {
		t.Errorf("heard %+v", h)
	}
}

func TestVPPL2Counters(t *testing.T) {
	ifs := "              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     Counter          Count     \n" +
		"mpls-tunnel0                      4     down         9000/0/0/0     rx packets                     7\n" +
		"                                                                    rx bytes                     700\n" +
		"mpls-tunnel1                      5      up          9000/0/0/0     drops                          3\n"
	d := newVPPDP()
	reads := 0
	d.l2.cli = func(string) (string, error) { reads++; return ifs, nil }
	d.l2.st["l2ev5"], d.l2.st["l2et0"] = &vppL2PortState{sw: 4}, &vppL2PortState{sw: 5}
	if c := d.l2Count("l2ev5"); c.RxPackets != 7 || c.RxBytes != 700 || !c.NoTx || c.sent(c.TxPackets) != "(not counted by VPP)" {
		t.Errorf("%+v", c)
	}
	if c := d.l2Count("l2et0"); c.TxDropped != 3 || reads != 1 {
		t.Errorf("%+v, %d reads within a second", c, reads)
	}
}

// The interface of a bridge-domain in VPP is there only once VPP has made it: the start
// does not fail over it, and it gets its VRF and address when it appears.
func TestVPPL2InterfaceComesLater(t *testing.T) {
	c := vppL2Conf(t, "vrf definition red\nl2vpn evpn instance 5 vlan-based\nbridge-domain 5\n member vpp2\n member evpn-instance 5\n"+
		"interface BDI5\n vrf forwarding red\n ip address 192.0.2.1/24\n")
	f := &fakeMember{names: map[int]string{7: "red"}, masters: map[string]string{"vpp1": ""}}
	r := memberRouter(f)
	if err := r.applyIfaces(c); err != nil {
		t.Fatal(err)
	}
	if got := f.take(); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "l2bd5") }) {
		t.Errorf("did %q without the interface", got)
	}
	f.masters["l2bd5"] = ""
	if err := r.applyIfaces(c); err != nil {
		t.Fatal(err)
	}
	if got, want := f.take(), []string{"l2bd5 into [red] up", "l2bd5 add 192.0.2.1/24"}; !reflect.DeepEqual(got, want) {
		t.Errorf("did %q, want %q", got, want)
	}
}

// Every way from one set of paths to another goes past what crashes VPP: a path the tunnel
// has already, no path at all, and more than the first of several paths taken away.
func TestVPPL2PathSteps(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	set := func() (out []vppPath) {
		for i := range byte(3) {
			if rnd.Intn(2) == 0 {
				out = append(out, vppPath{SwIfIndex: 1, Proto: vppNHIP4, NextHop: netip.AddrFrom4([4]byte{10, 0, 0, i + 1}), Labels: []uint32{uint32(16 + rnd.Intn(2))}})
			}
		}
		if len(out) == 0 {
			out = []vppPath{vppL2NoPath()}
		}
		return out
	}
	for range 2000 {
		have, want := set(), set()
		now := slices.Clone(have)
		for _, s := range vppL2PathSteps(have, want) {
			i := slices.IndexFunc(now, func(p vppPath) bool { return vppL2PathSame(p, s.Path) })
			switch {
			case s.Add && i >= 0:
				t.Fatalf("%v to %v: %v added twice", have, want, s.Path)
			case s.Add:
				now = append(now, s.Path)
			case i < 0 || !vppL2PathEqual(now[i], s.Path):
				t.Fatalf("%v to %v: %v is not there to remove", have, want, s.Path)
			default:
				now = slices.Delete(now, i, i+1)
			}
			if len(now) == 0 {
				t.Fatalf("%v to %v: VPP deletes the tunnel", have, want)
			}
		}
		if len(now) != len(want) || slices.ContainsFunc(want, func(p vppPath) bool {
			return !slices.ContainsFunc(now, func(o vppPath) bool { return vppL2PathEqual(o, p) })
		}) {
			t.Fatalf("%v to %v: ends with %v", have, want, now)
		}
	}
	if vppL2NoPath().Weight == (vppPath{}).Weight || vppL2NoPath().Weight == 1 {
		t.Error("the path of a tunnel without one has the weight of the real paths")
	}
}

// A PE that gives a service other labels behind the same next hop, and two PEs behind one.
func TestVPPL2OtherLabels(t *testing.T) {
	r := newVPPL2Rig(t)
	r.instance(true, false)
	r.ok(r.s.SetPW(l2PWPlan{VPP: true, Name: "l2et0", EV: evFloodTx, EVI: 5, Bridge: 5, Up: true, Tx: txVia("10.0.0.2", 88, 203)}))
	r.settled()
	if _, tn := r.tunnel("l2et0"); len(tn.paths) != 1 || !slices.Equal(tn.paths[0].Labels, []uint32{88, 203}) {
		t.Errorf("tunnel %+v", tn)
	}
}

func TestVPPL2KernelKeepsMAC(t *testing.T) {
	r := newVPPL2Rig(t)
	r.instance(true, true)
	r.settled()
	r.ok(r.s.SetBridge(l2BridgePlan{ID: 5, Routed: true, Interfaces: []string{"eth2"}}))
	if b := r.k.fakeL2DP.bridges[5]; b.MAC == [6]byte{} || b.MAC != r.s.mac() {
		t.Errorf("the kernel's bridge gets %v", b.MAC)
	}
}

// L2TPv3 stays in the kernel, and only its own ports: the MPLS core and the services beside
// it are VPP's.
func TestVPPL2TPv3StaysInTheKernel(t *testing.T) {
	const l2tp = "pseudowire-class L3\n encapsulation l2tpv3\n ip local interface vpp1\n" +
		"interface vpp2\n xconnect 10.0.0.9 60 encapsulation l2tpv3 pw-class L3\n"
	c := vppL2Conf(t, l2tp+"interface vpp3\n xconnect 10.0.0.2 70 encapsulation mpls\n")
	m := vppPortModes(c)
	if want := "L2VPN attachment circuit (" + vppNoL2TP + ")"; m["vpp2"] != want || m["vpp1"] != "" || m["vpp3"] != "" {
		t.Errorf("modes %q", m)
	}
	if h := c.vppL2Homes(); h.ac("vpp2") || !h.ac("vpp3") {
		t.Errorf("homes %+v", h)
	}
	c = mustParse(t, "router-id 10.0.0.1\ndataplane vpp\n port vpp1 af-packet eth9\n port vpp2 af-packet eth8\ninterface vpp1\n ip address 10.0.0.1/24\n"+l2tp)
	if m := vppPortModes(c); m["vpp1"] != "" || !strings.Contains(m["vpp2"], vppNoL2TP) {
		t.Errorf("without MPLS: %q", m)
	}
}
