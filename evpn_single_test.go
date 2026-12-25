package main

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// forwarding lists the VTEPs whose port is up and not blocked.
func (r *mhRig) forwarding() (out []string) {
	for _, a := range []string{vA, vB, vC} {
		if n := r.nodes[a]; n != nil && n.up["po1"] && !n.held(a) && !n.dp.blocked["po1"] && len(n.e.mh.segs) > 0 && !n.dp.dead && (n.dp.lease.IsZero() || r.clock.Before(n.dp.lease)) {
			out = append(out, a)
		}
	}
	return out
}

// pass lets time go by in small steps. No step, nor the moment before the VTEPs have told
// each other, may have two forwarders: the site would be a loop.
func (r *mhRig) pass(d time.Duration) {
	r.t.Helper()
	check := func() {
		r.t.Helper()
		if f := r.forwarding(); len(f) > 1 {
			for _, v := range f {
				s := r.nodes[v].e.mh.segs[0]
				r.t.Logf("%s at %v: up since %v, alg %d pref %d nonrev %v ac %v wait %d, counts %v, %+v", v, r.clock, s.since, s.Alg, s.Pref, s.NonRev, s.AC, s.Wait, s.met, s.df)
			}
			r.t.Fatalf("two VTEPs forward for a single-active segment: %v", f)
		}
	}
	check()
	for ; d > 0; d -= 50 * time.Millisecond {
		r.clock = r.clock.Add(50 * time.Millisecond)
		for _, n := range r.nodes {
			if !n.frozen {
				n.e.mh.run()
			}
		}
		check()
		r.sync()
		check()
		if r.clock.UnixMilli()%2000 == 0 {
			for _, n := range r.nodes {
				if n.frozen {
					continue
				}
				n.e.pollLocal()
			}
			r.sync()
		}
	}
}

func oneSeg(p uint16) mhSegPlan { return mhSegPlan{Alg: dfAlgPref, Pref: p, Single: true, Wait: 3} }

func (r *mhRig) wantForwarder(step string, v ...string) {
	r.t.Helper()
	if f := r.forwarding(); !slices.Equal(f, v) {
		r.t.Errorf("%s: %v forward, want %v", step, f, v)
	}
}

func TestEVPNSingleActive(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: oneSeg(100), vB: oneSeg(200)})
	r.wantForwarder("start")
	r.pass(2900 * time.Millisecond)
	r.wantForwarder("before the wait is over")
	r.pass(600 * time.Millisecond)
	r.wantForwarder("after it", vB)
	if len(r.nodes[vA].dp.filter)+len(r.nodes[vB].dp.filter) != 0 {
		t.Error("the filter of all-active segments is on the port")
	}
	r.hear(vB, "po1", mhHost)
	r.pass(2 * time.Second)
	// the VTEP that does not forward reaches the host through the other one, like all
	r.want("learned", map[string]string{vA: vB, vB: "po1", vC: vB})
	if n := len(r.nodes[vC].e.vnis[mhVNI].routes[mhHost]); n != 1 {
		t.Errorf("%d MAC routes, want that of the forwarder alone", n)
	}
	evi := func(v string) (n int) {
		for _, x := range r.nodes[vC].e.mh.routes {
			if x.typ == evpnEthAD && x.vni != 0 && x.vtep == ip(v) {
				n++
			}
		}
		return n
	}
	if evi(vA) != 0 || evi(vB) != 1 {
		t.Errorf("Ethernet A-D routes of the VNI: %d and %d", evi(vA), evi(vB))
	}
	st := r.nodes[vA].e.MHStatus().Segments[0]
	if !st.Single || !st.VNIs[0].Blocked || st.VNIs[0].Winner != vB || st.Warning != "" {
		t.Errorf("status %+v", st)
	}

	// the forwarder's link fails: nobody to wait for
	r.nodes[vA].dp.announced = nil
	r.hear(vC, "s1", "02:00:00:00:00:cc")
	r.pass(2 * time.Second)
	r.link(vB, "po1", false)
	r.wantForwarder("link down, for a moment")
	r.pass(mhLostMargin)
	r.wantForwarder("link down", vA)
	r.want("link down", map[string]string{vA: "po1 (synced)", vB: vA, vC: vA})
	if a := r.nodes[vA].dp.announced; !slices.Equal(a, []string{"po1 02:00:00:00:00:cc"}) {
		t.Errorf("announced to the site: %v", a)
	}
	r.pass(4 * time.Second)

	// it comes back, with the higher preference: the other one stops first
	r.link(vB, "po1", true)
	r.wantForwarder("link back", vA)
	r.pass(2900 * time.Millisecond)
	r.wantForwarder("still waiting", vA)
	r.pass(150 * time.Millisecond)
	r.wantForwarder("given up")
	r.pass(300 * time.Millisecond)
	r.wantForwarder("taken over", vB)
	r.want("taken over", map[string]string{vA: vB, vB: "po1 (synced)", vC: vB})
	// a VTEP disappears with its session
	r.off[vB] = true
	delete(r.nodes[vB].up, "po1")
	r.sync()
	r.pass(mhLostMargin)
	r.wantForwarder("session lost", vA)
	r.want("session lost", map[string]string{vA: "po1 (synced)", vC: vA})
}

// VTEPs whose routes are withdrawn in another order lose nothing.
func TestEVPNSingleActiveKeepsMACs(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: oneSeg(100), vB: oneSeg(200)})
	r.pass(4 * time.Second)
	r.hear(vB, "po1", mhHost)
	r.pass(2 * time.Second)
	a, seen := r.nodes[vA].e, r.nodes[vA].seen[vB]
	for _, typ := range []uint8{evpnMACIP, evpnIMET, evpnEthAD, evpnES} {
		for n := range seen {
			if n.EVPN[0] == typ {
				a.process(evpnEvent{n, nil})
			}
		}
	}
	a.mh.run()
	r.clock = r.clock.Add(mhLostMargin)
	a.mh.run()
	r.want("VTEP lost", map[string]string{vA: "po1 (synced)"})
	// a MAC that was withdrawn long before is not brought back
	if a.vnis[mhVNI].lately != nil && len(a.vnis[mhVNI].lately) != 0 {
		t.Errorf("remembered after the change: %v", a.vnis[mhVNI].lately)
	}
}

// With two backups the MACs of a lost forwarder are flooded until the new one is known
// (RFC 7432 section 14.1.1); with one they go there at once.
func TestEVPNSingleActiveBackupPath(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, nil)
	m := r.nodes[vC].e.mh
	esi, v := mhTestESI, r.nodes[vC].e.vnis[mhVNI]
	p := &evpnProg{vni: mhVNI, esi: esi, vtep: ip(vA), mac: mhHost}
	for _, x := range []struct {
		vteps string
		want  evpnFDB
		ok    bool
	}{
		{vA + " " + vB, evpnFDB{kind: fdbVTEP, vtep: ip(vA)}, true},
		{vB, evpnFDB{kind: fdbVTEP, vtep: ip(vB)}, true},
		{vB + " 10.0.0.9", evpnFDB{}, false},
	} {
		g := &mhGroup{id: 1, single: true, set: true}
		for _, a := range strings.Fields(x.vteps) {
			g.vteps = append(g.vteps, ip(a))
		}
		m.groups[mhKey{esi, mhVNI}] = g
		if ok := m.usable(v, p); ok != x.ok {
			t.Errorf("%s: usable %v", x.vteps, ok)
		} else if ok && m.segmentFDB(v, mhHost, p) != x.want {
			t.Errorf("%s: %+v", x.vteps, m.segmentFDB(v, mhHost, p))
		}
	}
	delete(m.groups, mhKey{esi, mhVNI})
}

// Links fail and return, preferences change: there is never more than one forwarder, and
// in the end always one if a link is up.
func TestEVPNSingleActiveRandom(t *testing.T) {
	rnd := rand.New(rand.NewSource(4))
	vs := []string{vA, vB, vC}
	for round := 0; round < 100; round++ {
		on := map[string]mhSegPlan{}
		alg := []uint8{dfAlgModulo, dfAlgHRW, dfAlgPref, dfAlgLowest}[round%4]
		wait := rnd.Intn(4) // the same on all: a VTEP counts on the others to have stopped after it
		for _, v := range vs {
			s := oneSeg(uint16(rnd.Intn(3)))
			s.Alg, s.NonRev, s.AC, s.Wait = alg, round%3 == 0, round%5 == 0, wait
			on[v] = s
		}
		r := newMHRig(t, vs, on)
		for i := 0; i < 15; i++ {
			v := vs[rnd.Intn(3)]
			n := r.nodes[v]
			if rnd.Intn(4) == 0 {
				p := n.e.mh.plan
				p.Segs = slices.Clone(p.Segs)
				p.Segs[0].Pref = uint16(rnd.Intn(3))
				n.e.SetMH(p)
				r.sync()
			} else {
				r.link(v, "po1", !n.up["po1"])
			}
			r.pass(time.Duration(rnd.Intn(100)) * 50 * time.Millisecond)
		}
		r.pass(8 * time.Second)
		up := 0
		for _, v := range vs {
			up += int(b2i(r.nodes[v].up["po1"]))
		}
		if f := r.forwarding(); len(f) != min(up, 1) {
			t.Fatalf("round %d: %d links up, %v forward", round, up, f)
		}
	}
}

// The same over MPLS, with a bridge domain.
func TestEVPNMPLSSingleActive(t *testing.T) {
	r := newEVRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: oneSeg(100), vB: oneSeg(200)})
	r.pass(4 * time.Second)
	r.wantForwarder("start", vB)
	if f := r.flooded(vC, "s1"); !slices.Equal(f, []string{vA + " s1", vB + " po1", vB + " s1", vC + " po1"}) {
		t.Errorf("a broadcast reaches %v", f)
	}
	r.hear(vB, "po1", mhHost)
	r.pass(2 * time.Second)
	for _, v := range []string{vA, vC} {
		if got := r.reached(v, mhHost); !slices.Equal(got, []string{vB + " po1"}) {
			t.Errorf("from %s the host is at %v", v, got)
		}
	}
	r.link(vB, "po1", false)
	r.wantForwarder("link down, for a moment")
	r.pass(mhLostMargin)
	r.wantForwarder("link down", vA)
	r.pass(2 * time.Second)
	for _, v := range []string{vB, vC} {
		if got := r.reached(v, mhHost); !slices.Equal(got, []string{vA + " po1"}) {
			t.Errorf("link down: from %s the host is at %v", v, got)
		}
	}
	r.link(vB, "po1", true)
	r.pass(4 * time.Second)
	r.wantForwarder("link back", vB)
}

func TestSingleActiveProgram(t *testing.T) {
	for _, x := range []struct {
		pass []uint16
		vlan int // -1: no tag
		want bool
	}{{nil, -1, false}, {nil, 200, false}, {[]uint16{200, 300}, -1, false}, {[]uint16{200, 300}, 200, true}, {[]uint16{200, 300}, 300, true}, {[]uint16{200, 300}, 100, false}} {
		code, err := saProgram(x.pass).assemble()
		if err != nil {
			t.Fatal(err)
		}
		run := vmRun{frame: make([]byte, 64), tc: true, ifindex: 5}
		if x.vlan >= 0 {
			run.vlanPresent, run.vlanTCI = true, uint16(x.vlan)|5<<13 // the priority does not count
		}
		res, err := (&bpfVM{}).runProg(code, run)
		if err != nil {
			t.Fatal(err)
		}
		if (int32(res.verdict) == tcActUnspec) != x.want {
			t.Errorf("tags %v, frame with %d: verdict %d", x.pass, x.vlan, res.verdict)
		}
	}
	f := macMoveFrame(hwaddr(mhHost))
	if len(f) != 60 || f[12] != 0x80 || f[13] != 0x35 || !slices.Equal(f[6:12], []byte(hwaddr(mhHost))) || !slices.Equal(f[22:28], f[6:12]) {
		t.Errorf("frame %x", f)
	}
}
