package main

import (
	"bytes"
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

const evTestEVI = 11

// evTestWire is a service of instance 11 at a PE.
func evTestWire(pe, name string, src, dst uint32, ac string) evWirePlan {
	rt := []uint64{routeTarget(65000, evTestEVI)}
	return evWirePlan{ID: evWireBase + src, EVI: evTestEVI, Name: name, RD: rdIP(ip(pe), evTestEVI), Imp: rt, Exp: rt, Source: src, Target: dst, AC: ac, MTU: 1500}
}

// evWireSeg puts a service on the segment of the tests.
func evWireSeg(s mhSegPlan, single bool, w evWirePlan) mhPlan {
	p := evTestMH(s, true)
	p.Segs[0].Single = single
	p.Segs[0].Access[w.ID] = w.AC
	p.Segs[0].Tags = map[uint32]uint32{w.ID: w.Source}
	return p
}

func (r *evRig) wires(pe string, mh mhPlan, ws ...evWirePlan) {
	p := r.plan(pe, mhVNI)
	p.Wires = slices.Clone(ws)
	if r.sr != nil {
		for i := range p.Wires {
			p.Wires[i].Loc = "MAIN"
		}
	}
	r.nodes[pe].e.SetPlan(p, mh)
	r.nodes[pe].seen = map[string]map[nlri]string{} // ReplayEVPN
}

// far is where frames that enter an interface of a service come out.
func (r *evRig) far(pe, ac string) []string {
	d := r.ev[pe]
	p := d.pws[d.xcs[ac]]
	out := []string{}
	if !p.Up || d.acDown[ac] {
		return out
	}
	for _, id := range p.NHs {
		to, pw := r.arrive(*d.nhs[id])
		for ac, dev := range r.ev[to].xcs {
			if dev == pw.Name {
				if pw.Up {
					out = append(out, to+" "+ac)
				} else {
					out = append(out, to+" dropped")
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func (r *evRig) wantFar(step, pe, ac string, want ...string) {
	r.t.Helper()
	if got := r.far(pe, ac); !slices.Equal(got, want) {
		r.t.Errorf("%s: from %s %s to %q, want %q", step, pe, ac, got, want)
	}
}

func (r *evRig) wireWhy(pe string, id uint32) string {
	w := r.nodes[pe].e.mpls.wires[id]
	return w.why
}

func TestEVPNVPWSBasic(t *testing.T) {
	r := newEVRig(t, []string{vA, vB, vC}, nil)
	r.push[vB] = []uint32{70, 71}
	for _, n := range r.nodes {
		n.e.mpls.flush()
	}
	none := evTestMH(mhSegPlan{}, false)
	a, b := evTestWire(vA, "x", 100, 200, "w1"), evTestWire(vB, "y", 200, 100, "w2")
	r.wires(vA, none, a)
	r.sync()
	r.wantFar("one end", vA, "w1")
	if w := r.wireWhy(vA, a.ID); w != "no PE advertises service 200" {
		t.Error(w)
	}
	r.wires(vB, none, b)
	r.sync()
	r.wantFar("both ends", vA, "w1", vB+" w2")
	r.wantFar("both ends", vB, "w2", vA+" w1")

	// a control word one end asks for: arrive compares
	b.CW = true
	r.wires(vB, none, b)
	r.sync()
	r.wantFar("control word", vA, "w1", vB+" w2")
	r.wantFar("control word", vB, "w2", vA+" w1")

	// the interface goes down: the other end hears of it
	r.ev[vB].acDown = map[string]bool{"w2": true}
	r.nodes[vB].e.mpls.tick()
	r.sync()
	r.wantFar("interface down", vA, "w1")
	r.ev[vB].acDown = nil
	r.nodes[vB].e.mpls.tick()
	r.sync()
	r.wantFar("interface up", vA, "w1", vB+" w2")

	// deleted and made again before anybody saw it down: another device to connect
	r.ev[vB].acIdx = 7
	delete(r.ev[vB].xcs, "w2")
	r.nodes[vB].e.mpls.tick()
	r.sync()
	r.wantFar("interface made again", vA, "w1", vB+" w2")
	if r.ev[vB].xcs["w2"] == "" {
		t.Error("the new device of the interface is not connected")
	}

	b.MTU = 9000
	r.wires(vB, none, b)
	r.sync()
	r.wantFar("mtu", vA, "w1")
	if w := r.wireWhy(vA, a.ID); !strings.HasPrefix(w, "MTU mismatch: local 1500, 10.0.0.2 has 9000") {
		t.Error(w)
	}
	b.MTU = 1500
	r.lost[vB] = true
	r.wires(vB, none, b)
	r.sync()
	r.nodes[vA].e.mpls.flush()
	r.wantFar("no path", vA, "w1")
	if w := r.wireWhy(vA, a.ID); w != vB+": no labelled path to the PE" {
		t.Error(w)
	}
	r.lost[vB] = false
	r.nodes[vA].e.mpls.flush()
	r.wantFar("path again", vA, "w1", vB+" w2")

	// a route reflector that clears the label (FRR before 10.3)
	m := r.nodes[vA].e.mpls
	good := maps.Clone(m.wireRoutes)
	for n, x := range good {
		x.label = 0
		m.wireRoutes[n] = x
	}
	m.syncWires()
	r.wantFar("no label", vA, "w1")
	if w := r.wireWhy(vA, a.ID); w != "the route of 10.0.0.2 has no label (label 0): check the route reflector" {
		t.Error(w)
	}
	m.wireRoutes = good
	m.syncWires()
	r.wantFar("a label again", vA, "w1", vB+" w2")

	// another service comes, and the first does not notice
	n := r.ev[vA].pws[r.ev[vA].xcs["w1"]].RxLabel
	r.wires(vA, none, evTestWire(vA, "z", 101, 201, "w9"), a)
	r.sync()
	if r.ev[vA].pws[r.ev[vA].xcs["w1"]].RxLabel != n {
		t.Error("the first service started again")
	}
	// nothing of it reaches the bridge domains, or the other way round
	r.wantFlood("bridge", vC, "s1", vA+" po1", vA+" s1", vB+" po1", vB+" s1", vC+" po1")
	writes := r.ev[vA].writes
	r.nodes[vA].e.mpls.flush()
	r.nodes[vA].e.mh.run()
	if r.ev[vA].writes != writes {
		t.Error("nothing changed, and the dataplane is written")
	}

	r.wires(vB, none)
	r.sync()
	r.wantFar("removed", vA, "w1")
	for _, pe := range []string{vA, vB} {
		r.nodes[pe].e.Withdraw(nil)
		if d := r.ev[pe]; len(d.pws)+len(d.nhs)+len(d.xcs) != 0 || len(r.labels[pe].Held(labelOwnerEVPN)) != 0 {
			t.Errorf("%s left %v %v %v", pe, d.pws, d.nhs, d.xcs)
		}
	}
}

func TestEVPNVPWSAllActive(t *testing.T) { evTestWireAllActive(t, false) }

func evTestWireAllActive(t *testing.T, srv6 bool) {
	r := newEVRigOver(t, srv6, []string{vA, vB, vC}, nil)
	for _, pe := range []string{vA, vB} {
		w := evTestWire(pe, "x", 100, 200, "po1.7")
		r.wires(pe, evWireSeg(prefSeg(100), false, w), w)
	}
	c := evTestWire(vC, "y", 200, 100, "w2")
	r.wires(vC, evTestMH(mhSegPlan{}, false), c)
	r.sync()
	r.poll(4 * time.Second)
	r.wantFar("all-active", vC, "w2", vA+" po1.7", vB+" po1.7")
	r.wantFar("all-active", vA, "po1.7", vC+" w2")
	r.wantFar("all-active", vB, "po1.7", vC+" w2")
	r.link(vA, "po1", false)
	r.wantFar("A's link down", vC, "w2", vB+" po1.7")
	r.link(vA, "po1", true)
	r.poll(4 * time.Second)
	r.wantFar("A's link up", vC, "w2", vA+" po1.7", vB+" po1.7")
	// only the route of the whole segment is withdrawn
	m := r.nodes[vC].e
	for n, x := range m.mh.routes {
		if x.vni == 0 && x.typ == evpnEthAD && x.vtep == r.addr(vB) {
			m.process(evpnEvent{n, nil})
		}
	}
	m.mh.run()
	r.wantFar("B's route per segment withdrawn", vC, "w2", vA+" po1.7")
}

func TestEVPNVPWSSingleActive(t *testing.T) { evTestWireSingleActive(t, false) }

func evTestWireSingleActive(t *testing.T, srv6 bool) {
	r := newEVRigOver(t, srv6, []string{vA, vB, vC}, nil)
	pes := []string{vA, vB}
	for i, pe := range pes {
		w := evTestWire(pe, "x", 100, 200, "po1")
		r.wires(pe, evWireSeg(prefSeg(uint16(200-100*i)), true, w), w)
	}
	c := evTestWire(vC, "y", 200, 100, "w2")
	r.wires(vC, evTestMH(mhSegPlan{}, false), c)
	r.sync()
	r.poll(4 * time.Second)
	flags := func(pe string) uint16 {
		for _, x := range r.nodes[vC].e.mpls.wireRoutes {
			if x.pe == r.addr(pe) {
				return x.flags
			}
		}
		return 99
	}
	if flags(vA) != l2AttrP || flags(vB) != l2AttrB {
		t.Errorf("flags A %d, B %d", flags(vA), flags(vB))
	}
	r.wantFar("A is primary", vC, "w2", vA+" po1")
	r.wantFar("A is primary", vA, "po1", vC+" w2")
	r.wantFar("B is standby", vB, "po1")
	st := r.nodes[vB].e.MPLSStatus()
	if s := st.Instances[len(st.Instances)-1].Services[0]; s.Role != "backup" || s.Reason != "standby: "+r.addr(vA).String()+" is the designated forwarder" {
		t.Errorf("%+v", s)
	}
	r.link(vA, "po1", false)
	r.poll(4 * time.Second)
	r.wantFar("A's link down", vC, "w2", vB+" po1")
	r.wantFar("A's link down", vB, "po1", vC+" w2")
	r.link(vA, "po1", true)
	r.poll(4 * time.Second)
	r.wantFar("A again", vC, "w2", vA+" po1")
	r.wantFar("A again", vB, "po1")
	r.off[vA] = true
	r.sync()
	r.poll(4 * time.Second)
	r.wantFar("A lost", vC, "w2", vB+" po1")

	// the last PE that says it is primary counts
	m := r.nodes[vC].e.mpls
	esi := esiID(mhTestESI)
	base := wireRoute{esi: esi, tag: 100, label: 500, flags: l2AttrP, mtu: 1500, rts: c.Imp}
	x, y := base, base
	x.pe, x.seq, y.pe, y.seq = r.addr(vB), 5, r.addr("10.0.0.9"), 9
	m.wireRoutes = map[nlri]wireRoute{{Fam: famEVPN, EVPN: "x"}: x, {Fam: famEVPN, EVPN: "y"}: y}
	idx := map[nlri]bool{}
	for i, pe := range []string{vB, "10.0.0.9"} {
		n := nlri{Fam: famEVPN, EVPN: fmt.Sprint(i)}
		m.e.mh.routes[n] = mhRoute{typ: evpnEthAD, esi: esi, vtep: r.addr(pe), single: true}
		idx[n] = true
	}
	m.e.mh.index[esi] = idx
	if l, why := m.pickWire(m.wires[c.ID]); len(l) != 1 || l[0].pe != r.addr("10.0.0.9") {
		t.Errorf("%v %s", l, why)
	}
}

// Whatever happens in whatever order, the end is that of a fresh start.
func TestEVPNVPWSAnyOrder(t *testing.T) { evTestWireAnyOrder(t, false) }

func evTestWireAnyOrder(t *testing.T, srv6 bool) {
	for seed := range int64(30) {
		rnd := rand.New(rand.NewSource(seed))
		r := newEVRigOver(t, srv6, []string{vA, vB, vC}, nil)
		single := seed%2 == 0
		on := map[string]bool{}
		plan := func(pe string) {
			var ws []evWirePlan
			mh := evTestMH(mhSegPlan{}, false)
			if on[pe] {
				w := evTestWire(pe, "x", 100, 200, "po1")
				if pe == vC {
					w = evTestWire(pe, "x", 200, 100, "s1")
				} else {
					mh = evWireSeg(prefSeg(map[string]uint16{vA: 200, vB: 100}[pe]), single, w)
				}
				ws = []evWirePlan{w}
			}
			r.wires(pe, mh, ws...)
		}
		for range 25 {
			pe := []string{vA, vB, vC}[rnd.Intn(3)]
			switch rnd.Intn(5) {
			case 0, 1:
				on[pe] = !on[pe]
				plan(pe)
			case 2:
				up := r.nodes[pe].up
				up["po1"] = !up["po1"]
				r.nodes[pe].e.mh.run()
			case 3:
				r.off[pe] = !r.off[pe]
			case 4:
				r.lost[pe] = !r.lost[pe]
				for _, n := range r.nodes {
					n.e.mpls.flush()
				}
			}
			if rnd.Intn(2) == 0 {
				r.sync()
			}
			r.clock = r.clock.Add(time.Second)
		}
		clear(r.off)
		clear(r.lost)
		for _, pe := range []string{vA, vB, vC} {
			on[pe], r.nodes[pe].up["po1"] = true, true
			plan(pe)
			r.nodes[pe].e.mpls.flush()
		}
		r.sync()
		r.poll(6 * time.Second)
		r.poll(6 * time.Second)
		if single {
			r.wantFar(fmt.Sprint("seed ", seed), vC, "s1", vA+" po1")
			r.wantFar(fmt.Sprint("seed ", seed), vB, "po1")
		} else {
			r.wantFar(fmt.Sprint("seed ", seed), vC, "s1", vA+" po1", vB+" po1")
			r.wantFar(fmt.Sprint("seed ", seed), vB, "po1", vC+" s1")
		}
		r.wantFar(fmt.Sprint("seed ", seed), vA, "po1", vC+" s1")
		for pe, d := range r.ev {
			if n := len(d.nhs); n > 2 {
				t.Errorf("seed %d: %s has %d next hops", seed, pe, n)
			}
		}
		if t.Failed() {
			for _, x := range r.nodes[vC].e.mpls.wireRoutes {
				t.Logf("C knows %+v", x)
			}
			for _, x := range r.nodes[vC].e.mh.routes {
				t.Logf("C knows of segments %+v", x)
			}
			for pe, n := range r.nodes {
				for _, w := range n.e.mpls.wires {
					t.Logf("%s: %v %s, keys %v", pe, w.up, w.why, w.keys)
				}
			}
			return
		}
	}
}

func TestEVPNVPWSProgram(t *testing.T) {
	code := assemblePW(t, evWireProgram(6, 7))
	vm := evTestVM()
	frame := pwRandomFrame(rand.New(rand.NewSource(14)), 120)
	a, b := evTestTx(false, 40, 500), evTestTx(true, 600)
	vm.maps[7].hash[string(evU32(1))], vm.maps[7].hash[string(evU32(2))] = a.bytes(), b.bytes()
	for i := range uint32(evBuckets) {
		vm.maps[6].hash[string(evPairKey(pwTestVeth, i))] = evU32(1 + i%2)
	}
	for h := range uint32(32) {
		res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: pwTestVeth, hash: h})
		if err != nil || res.verdict != tcActRedirect || !bytes.Equal(res.frame, pwRefEncap(frame, nil, []*pwTxValue{a, b}[h%2])) {
			t.Fatalf("hash %d: %v, verdict %d", h, err, res.verdict)
		}
	}
	for name, ifi := range map[string]int{"another device": 33, "no next hop": pwTestVeth} {
		if name == "no next hop" {
			clear(vm.maps[7].hash)
		}
		if res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: ifi}); err != nil || res.verdict != tcActShot {
			t.Errorf("%s: %v, verdict %d", name, err, res.verdict)
		}
	}
}

const evWireConfig = `router-id 10.0.0.1
interface eth2
 channel-group 1 mode active
interface po1
 evpn ethernet-segment 1
interface po1.20
 encapsulation dot1q 20
interface eth4
 mtu 9000
router bgp 65000
 neighbor 10.0.0.9 remote-as 65000
 address-family l2vpn evpn
  neighbor 10.0.0.9 activate
l2vpn evpn ethernet-segment 1
 identifier type 3 system-mac 0200.0000.ee01
 redundancy single-active
l2vpn evpn instance 11 point-to-point
 encapsulation mpls
 route-target both 65000:7
 control-word
 vpws context A
  service target 200 source 100
  member eth4
 vpws context B
  service target 201 source 101
  member po1.20
 vpws context C
  shutdown
end
`

func TestIOSEVPNVPWS(t *testing.T) {
	c, err := parseIOS(evWireConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, "l2vpn evpn instance 11 point-to-point", " vpws context A", "  service target 200 source 100", "  member eth4", " vpws context C", "  shutdown", " redundancy single-active")
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if again := renderIOS(d); again != text {
		t.Errorf("round trip:\n%s\n%s", text, again)
	}
	p, idle := planEVPNMPLS(c)
	if p == nil || len(p.Wires) != 2 || len(idle) != 1 || idle[0].Service != "C" || idle[0].Why != "shutdown" {
		t.Fatalf("%+v %v", p, idle)
	}
	a, b := p.Wires[0], p.Wires[1]
	if a.MTU != 9000 || a.Source != 100 || a.Target != 200 || !a.CW || a.RD.String() != "10.0.0.1:11" || a.Imp[0] != routeTarget(65000, 7) || a.ID == b.ID || a.ID < evWireBase {
		t.Errorf("%+v", a)
	}
	s := planMHMPLS(c).Segs
	if len(s) != 1 || !maps.Equal(s[0].Access, map[uint32]string{b.ID: "po1.20"}) || s[0].Tags[b.ID] != 101 || !s[0].Single || s[0].LACPMAC != "" {
		t.Errorf("%+v", s)
	}
	if got := c.evpnMPLSPorts(); !slices.Equal(got, []string{"eth4", "po1.20"}) {
		t.Error(got)
	}
	if _, err := parseIOS(strings.Replace(evWireConfig, "end\n", "bridge-domain 5\n member po1.30\n member evpn-instance 12\nend\n", 1)); err != nil {
		t.Errorf("a bridge domain on a single-active segment: %v", err)
	}
	for name, x := range map[string]struct{ old, new, err string }{
		"port twice":    {"member po1.20", "member eth4", "eth4 is used by"},
		"source twice":  {"source 101", "source 100", "has the source 100 already"},
		"bridge domain": {"end\n", "bridge-domain 5\n member eth4\nend\n", "eth4 is used by bridge-domain 5"},
		"xconnect":      {" mtu 9000\n", " mtu 9000\n xconnect 10.0.0.7 5 encapsulation mpls\n", "used by an xconnect"},
		"kind":          {"end\n", "l2vpn evpn instance 11 vlan-based\nend\n", "instance 11 is point-to-point"},
		"vlan-based":    {"instance 11 point-to-point", "instance 11 vlan-based", "needs a point-to-point instance"},
		"switch port":   {" mtu 9000\n", " switchport mode access\n", "eth4 is also a switch port"},
	} {
		text := strings.Replace(evWireConfig, x.old, x.new, 1)
		if text == evWireConfig {
			t.Fatalf("%s: the test is out of date", name)
		}
		if _, err := parseIOS(text); err == nil || !strings.Contains(err.Error(), x.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCLIE2EEVPNVPWS(t *testing.T) {
	e := newE2ERig(t, "router-id 10.0.0.1\nrouter bgp 65000\nend\n")
	e.mustApply(t, "l2vpn evpn instance 11 point-to-point", "vpws context A", "member eth4", "service target 200 source 100", "exit", "rd 65000:3", "end")
	svc := func() EVPNService { return e.r.config().EVPN.instance(11).Services[0] }
	if s := svc(); s != (EVPNService{Name: "A", Source: 100, Target: 200, Interface: "eth4"}) || e.r.config().EVPN.instance(11).RD != "65000:3" {
		t.Fatalf("%+v", s)
	}
	e.mustApply(t, "l2vpn evpn instance 11 point-to-point", "vpws context A", "service target 7 source 8", "member eth5", "shutdown", "end")
	if s := svc(); s != (EVPNService{Name: "A", Source: 8, Target: 7, Interface: "eth5", Shutdown: true}) {
		t.Fatalf("%+v", s)
	}
	e.mustApply(t, "l2vpn evpn instance 11 point-to-point", "vpws context A", "no shutdown", "no member eth5", "end")
	if s := svc(); s != (EVPNService{Name: "A", Source: 8, Target: 7}) {
		t.Fatalf("%+v", s)
	}
	e.mustApply(t, "l2vpn evpn instance 11 point-to-point", "no vpws context A", "end")
	if n := len(e.r.config().EVPN.instance(11).Services); n != 0 {
		t.Fatalf("%d services", n)
	}
	e.mustApply(t, "no l2vpn evpn instance 11", "end")
}

func TestCLIShowEVPNVPWS(t *testing.T) {
	r := newEVRig(t, []string{vA, vB}, nil)
	none := evTestMH(mhSegPlan{}, false)
	r.push[vB] = []uint32{77}
	r.wires(vA, none, evTestWire(vA, "x", 100, 200, "w1"), evTestWire(vA, "z", 101, 201, "w3"))
	r.wires(vB, none, evTestWire(vB, "y", 200, 100, "w2"))
	r.sync()
	c, err := parseIOS("router-id 10.0.0.1\nrouter bgp 65000\nl2vpn evpn instance 11 point-to-point\n vpws context q\nl2vpn evpn instance 12 point-to-point\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	cli, out := newStatusCLI(t, map[string]any{"/api/evpn/mpls": evpnMPLSStatus(r.nodes[vA].e, c)})
	got := cliRun(t, cli, out, "show l2vpn evpn vc")
	wantLines(t, got, "11   x", vB, "Service z of instance 11 is down: no PE advertises service 201", "Service q of instance 11 is down: no service target and source")
	got = cliRun(t, cli, out, "show l2vpn evpn evi 11 detail")
	label := r.nodes[vB].e.mpls.wires[evWireBase+200].label
	wantLines(t, got, "(Point to Point)", "Service x: up", "Interface w1, service target 200 source 100", fmt.Sprintf("PE %s, labels 77/%d", vB, label))
	wantLines(t, cliRun(t, cli, out, "show l2vpn evpn evi"), "11", "services", "EVPN instance 12 is idle: no vpws context")
}
