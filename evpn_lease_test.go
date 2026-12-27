package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// gateLease is the lease map of a gate that is open until then.
func gateLease(until uint64) *vmMap {
	m := newVMHash(4, evGateLeaseV)
	m.hash[string(nlU32(0))] = binary.NativeEndian.AppendUint64(nil, until)
	return m
}

func TestEVPNLeaseProgram(t *testing.T) {
	code, err := saOpenProgram([]uint16{30}, 1, 2).assemble()
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	for _, x := range []struct {
		name  string
		now   uint64
		alive bool
		tag   uint16
		want  int32
	}{
		{"open", 99, true, 0, tcActUnspec},
		{"the time is over", 100, true, 0, tcActShot},
		{"the process is gone", 0, false, 0, tcActShot},
		{"a tag of a subinterface, without a daemon", 100, false, 30, tcActUnspec},
		{"another tag", 100, false, 31, tcActShot},
	} {
		vm := &bpfVM{maps: map[int]*vmMap{1: gateLease(100)}, progs: map[int]bool{2: x.alive}, now: x.now}
		res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: 4, vlanPresent: x.tag != 0, vlanTCI: x.tag})
		if err != nil || int32(res.verdict) != x.want {
			t.Errorf("%s: verdict %d, %v", x.name, int32(res.verdict), err)
		}
	}
}

func TestEVPNLeaseEnd(t *testing.T) {
	at := time.Unix(1700000000, 0)
	for _, x := range []struct{ wait, every, want time.Duration }{
		{90 * time.Second, 30 * time.Second, 85500 * time.Millisecond},
		{900 * time.Millisecond, 300 * time.Millisecond, 855 * time.Millisecond},
		// messages nearly as rare as the neighbor allows: a healthy daemon must not run out
		{90 * time.Second, 89 * time.Second, 89500 * time.Millisecond},
		{10 * time.Second, 20 * time.Second, 10 * time.Second},
	} {
		if d := (leaseLast{at, x.wait, x.every, ""}).end().Sub(at); d != x.want {
			t.Errorf("wait %v, a message every %v: ends after %v, want %v", x.wait, x.every, d, x.want)
		}
	}
}

// The first neighbor to give up counts, and a protocol that hangs does not hold the gate
// open: its last answer stays.
func TestEVPNLeaseWatch(t *testing.T) {
	now := time.Now()
	b, se, _ := policyBGP(t, nil, NeighborConfig{})
	b.peers = map[netip.Addr]*Peer{se.peer.addr: se.peer}
	w := &leaseWatch{r: &Router{bgp: b, bfd: newBFD(&BFDConfig{}), ospf: &OSPF{cfg: &OSPFConfig{HelloInterval: 10, DeadInterval: 40}}}}
	for _, p := range b.peers {
		p.est = nil
	}
	if e := w.end(now); e.t.Sub(now) != leaseMax {
		t.Errorf("no neighbors: %v (%s)", e.t.Sub(now), e.why)
	}
	for _, p := range b.peers {
		s := &session{peer: p, hold: 90 * time.Second, families: map[afiSafi]bool{famEVPN: true}}
		s.sent.set(now.Add(-10 * time.Second))
		p.est = s
		break
	}
	near := func(want time.Duration, why string) {
		t.Helper()
		if e := w.end(now); (e.t.Sub(now) - want).Abs() > time.Millisecond {
			t.Errorf("%s: ends in %v (%s), want %v", why, e.t.Sub(now), e.why, want)
		}
	}
	near(75500*time.Millisecond, "BGP")
	o := w.r.ospf
	i := &ospfIface{helloAt: now.Add(4 * time.Second), nbrs: map[netip.Addr]*ospfNbr{ip("192.0.2.9"): {}}}
	i.ifc = &ifaceInfo{Name: "eth0"}
	o.ifaces = append(o.ifaces, i)
	near(32*time.Second, "OSPF")
	o.mu.Lock()
	i.helloAt = now.Add(time.Hour)
	near(32*time.Second, "OSPF is busy")
	o.mu.Unlock()
	i.helloAt = now.Add(4 * time.Second)
	f := &bfdSession{state: bfdUp, mult: 3, opTx: 300000, advTx: 300000, remoteMinRx: 50000, sentAt: now.Add(-100 * time.Millisecond)}
	w.r.bfd.sessions = map[bfdKey]*bfdSession{{}: f}
	near(755*time.Millisecond, "BFD")
	f.state = bfdDown
	near(32*time.Second, "BFD is down")
}

// crash ends the process of a VTEP: the others lose its session at once, its gate is shut
// a moment later.
func (r *mhRig) crash(v string) {
	r.t.Helper()
	n := r.nodes[v]
	n.frozen, r.off[v] = true, true
	r.sync()
	r.clock = r.clock.Add(mhLostMargin / 2)
	for _, o := range r.nodes {
		if !o.frozen {
			o.e.mh.run()
		}
	}
	if f := r.forwarding(); !slices.Equal(f, []string{v}) {
		r.t.Fatalf("%v forward before the kernel has shut the gate of %s", f, v)
	}
	n.dp.dead = true
}

func TestEVPNSingleActiveCrash(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: oneSeg(100), vB: oneSeg(200)})
	r.pass(4 * time.Second)
	r.wantForwarder("start", vB)
	r.crash(vB)
	r.pass(mhLostMargin)
	r.wantForwarder("the daemon was killed", vA)
	r.pass(time.Minute)
	r.wantForwarder("and stays away", vA)
}

// freeze a forwarder whose neighbors notice after hold, and let it go on after stop.
func TestEVPNSingleActiveFrozen(t *testing.T) {
	for _, c := range []struct {
		name       string
		hold, stop time.Duration
		lapse      bool
		bgpFirst   bool // BGP sees that its session is gone before the lease is looked at
	}{
		{"shorter than the hold time", 9 * time.Second, 5 * time.Second, false, false},
		{"longer", 9 * time.Second, 40 * time.Second, true, false},
		{"BFD", 900 * time.Millisecond, 2 * time.Second, true, false},
		{"BFD, and BGP drops the routes first", 900 * time.Millisecond, 2 * time.Second, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: oneSeg(100), vB: oneSeg(200)})
			b := r.nodes[vB]
			sent, session := r.clock, true
			b.e.mh.watch = func(time.Time) leaseEnd { return leaseEnd{sent.Add(c.hold * 19 / 20), "test"} }
			b.e.mh.speaks = func(time.Time) bool { return session }
			steps := func(d time.Duration) {
				t.Helper()
				for ; d > 0; d -= 50 * time.Millisecond {
					if !b.frozen {
						sent = r.clock
						b.e.mh.renew(r.clock)
					}
					r.pass(50 * time.Millisecond)
				}
			}
			steps(4 * time.Second)
			r.wantForwarder("start", vB)
			b.frozen = true
			steps(min(c.hold, c.stop) - 50*time.Millisecond)
			if !c.lapse {
				b.frozen = false
				steps(10 * time.Second)
				r.wantForwarder("nobody noticed", vB)
				return
			}
			steps(50 * time.Millisecond)
			r.off[vB], session = true, false // the neighbors give it up
			r.sync()
			steps(mhLostMargin + 50*time.Millisecond)
			r.wantForwarder("taken over", vA)
			steps(c.stop - c.hold)
			// it runs again, with the routes of before; its sessions come back later
			b.frozen = false
			if c.bgpFirst {
				r.sync()
				if _, others := b.e.mh.peersOf(mhTestESI); len(others) != 0 {
					t.Fatal("the routes of the others are still there")
				}
			}
			steps(5 * time.Second)
			r.wantForwarder("it runs again without sessions", vA)
			r.off[vB], session = false, true
			r.sync()
			steps(8 * time.Second)
			r.wantForwarder("it is known again", vB)
			if !b.e.mh.segs[0].doubt.lim.IsZero() {
				t.Error("still in doubt")
			}
		})
	}
}

// A session that is established has not delivered anything yet: after a restart it can come up
// over the routes that the kernel still has, while the neighbor cannot answer any more.
func TestEVPNSpeaks(t *testing.T) {
	b, se, _ := policyBGP(t, nil, NeighborConfig{})
	b.peers = map[netip.Addr]*Peer{se.peer.addr: se.peer}
	s := &session{peer: se.peer, hold: 90 * time.Second, families: map[afiSafi]bool{famEVPN: true}, grPeer: true, grRecv: &bgpOpenMsg{}}
	want := func(step string, want bool) {
		t.Helper()
		if got := b.speaksEVPN(); got != want {
			t.Errorf("%s: %v, want %v", step, got, want)
		}
	}
	se.peer.est = nil
	want("no session", false)
	se.peer.est = s
	want("established", false)
	s.heard.any.Store(true)
	want("a message, no End-of-RIB", false)
	s.grRecv.GRRestarted = true
	want("the neighbor is restarting too and holds it back", true)
	s.grRecv.GRRestarted = false
	b.mu.Lock()
	b.grEOR(s, famIPv4)
	b.mu.Unlock()
	want("End-of-RIB of another family", false)
	b.mu.Lock()
	b.grEOR(s, famEVPN)
	b.mu.Unlock()
	want("End-of-RIB", true)
	se.peer.est = &session{peer: se.peer, families: map[afiSafi]bool{famIPv4: true}}
	want("no EVPN on it", false)

	// the others need a way back to this router
	now := time.Now()
	o := &OSPF{cfg: &OSPFConfig{}}
	r := &Router{bgp: b, ospf: o}
	se.peer.est = s
	n := &ospfNbr{state: nbrFull, last: now.Add(-time.Second)}
	conf := &Config{OSPF: &OSPFConfig{}}
	speaks := r.speaksVXLAN(conf)
	igp := func(step string, want bool) {
		t.Helper()
		if got := speaks(now); got != want {
			t.Errorf("%s: %v, want %v", step, got, want)
		}
	}
	r.ospf = nil
	igp("OSPF is configured, its unit has not started", false)
	r.ospf = o
	igp("OSPF does not run yet", false)
	o.ctx, o.asking = context.Background(), true
	igp("the kernel has not told of its interfaces", false)
	o.asking = false
	igp("OSPF without interfaces", true)
	r.ospf = nil
	igp("OSPF was removed", true)
	r.ospf = o
	o.ifaces = []*ospfIface{{passive: true}}
	igp("a passive interface only", true)
	i := &ospfIface{nbrs: map[netip.Addr]*ospfNbr{}}
	o.ifaces = append(o.ifaces, i)
	igp("no neighbor", false)
	i.nbrs[ip("192.0.2.9")] = n
	igp("a neighbor from before the daemon stood still", false)
	n.last = now.Add(time.Second)
	igp("its next hello", true)
	n.state = nbrLoading
	igp("still loading", false)
	o.mu.Lock()
	n.state = nbrFull
	igp("busy", false)
	o.mu.Unlock()
	igp("full", true)
	n.state = nbrLoading
	r.isis = &ISIS{circuits: []*isisCircuit{{adjs: []*isisAdj{{state: adjUp, last: now.Add(time.Second)}}}}}
	igp("IS-IS has a neighbor", true)
}

// Two VTEPs that stood still together, as on one hypervisor, serve the site again soon.
func TestEVPNBothFrozen(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: oneSeg(100), vB: oneSeg(200)})
	r.pass(4 * time.Second)
	for _, n := range r.nodes {
		n.e.mh.watch = func(now time.Time) leaseEnd { return leaseEnd{now.Add(855 * time.Millisecond), "test"} }
		n.e.mh.speaks = func(time.Time) bool { return true }
		n.e.mh.renew(r.clock)
	}
	r.clock = r.clock.Add(5 * time.Second)
	r.wantForwarder("both stood still")
	for i := 0; i < 160; i++ {
		for _, n := range r.nodes {
			n.e.mh.renew(r.clock)
		}
		r.pass(50 * time.Millisecond)
	}
	r.wantForwarder("eight seconds later", vB)
}

// An all-active segment's forwarder that stood still leaves the broadcasts to the others.
func TestEVPNAllActiveFrozen(t *testing.T) {
	seg := func(p uint16) mhSegPlan { return mhSegPlan{Alg: dfAlgPref, Pref: p, Wait: 3} }
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: seg(100), vB: seg(200)})
	b := r.nodes[vB]
	df := func() bool { return b.e.mh.segs[0].df[mhVNI].DF }
	for i := 0; i < 80; i++ {
		r.pass0(50 * time.Millisecond)
	}
	if !df() {
		t.Fatal("the forwarder is not elected")
	}
	b.e.mh.watch = func(now time.Time) leaseEnd { return leaseEnd{now.Add(time.Second), "test"} }
	session := true
	b.e.mh.speaks = func(time.Time) bool { return session }
	b.e.mh.renew(r.clock)
	r.clock = r.clock.Add(3 * time.Second)
	b.e.mh.renew(r.clock)
	if df() {
		t.Error("it is the forwarder again at once")
	}
	held := func(step string, want bool) {
		t.Helper()
		if on, known := b.dp.links["m-"+vB]; known && on == want || !known && want {
			t.Errorf("%s: the server's link is up: %v", step, on)
		}
	}
	held("just now", true)
	session = false // the neighbors have given it up
	for i := 0; i < 200; i++ {
		b.e.mh.renew(r.clock)
		r.pass0(50 * time.Millisecond)
	}
	held("ten seconds without BGP", true)
	session = true
	for i := 0; i < 20; i++ {
		b.e.mh.renew(r.clock)
		r.pass0(50 * time.Millisecond)
	}
	held("BGP is up, its routes may be missing", true)
	for i := 0; i < 100; i++ {
		b.e.mh.renew(r.clock)
		r.pass0(50 * time.Millisecond)
	}
	held("BGP has been up for the wait time", false)
	if !df() {
		t.Error("and never again")
	}
}

// A VTEP that takes the role over from one that runs lets it stop first, so that no
// broadcast reaches the server twice. One whose forwarder is gone need not wait.
func TestEVPNAllActiveHandover(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	r.pass0(time.Second)
	r.link(vB, "po1", false)
	if d := r.dfNow(); !slices.Equal(d, []string{vA}) {
		t.Fatalf("the forwarder's link is down: DF %v", d)
	}
	b := r.nodes[vB]
	b.up["po1"] = true
	b.e.mh.run() // its routes are not with the other yet
	if d := r.dfNow(); !slices.Equal(d, []string{vA}) {
		t.Errorf("DF %v before the other has heard of it", d)
	}
	r.sync()
	if d := r.dfNow(); len(d) != 0 {
		t.Errorf("DF %v while the role changes hands", d)
	}
	if d := r.df(); !slices.Equal(d, []string{vB}) {
		t.Errorf("DF %v afterwards", d)
	}
}

// pass0 is pass for all-active segments, where every VTEP's port is open.
func (r *mhRig) pass0(d time.Duration) {
	r.clock = r.clock.Add(d)
	for _, n := range r.nodes {
		n.e.mh.run()
	}
	r.sync()
}

// The kernel of a VTEP whose daemon died goes on sending the server's broadcasts through
// the tunnels: the other VTEP must not give them back to the server. If only its link
// went, the frames are those of other hosts, which the server has not seen.
func TestEVPNSplitHorizonAfterCrash(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	for _, n := range r.nodes { // their routes for flooding, as the daemon has them
		v := n.e.vnis[mhVNI]
		n.e.bgp.SetLocal(n.e.imetNLRI(v), n.e.attrs(v, true), nil)
	}
	r.sync()
	kept := func(step string, want bool) {
		t.Helper()
		d := r.nodes[vA].dp
		mk := d.marks[ip(vB)]
		if got := mk != 0 && slices.Contains(d.filter["po1"].Peers, mk); got != want {
			t.Errorf("%s: frames from %s kept off the segment: %v, want %v", step, vB, got, want)
		}
	}
	kept("both", true)
	r.link(vB, "po1", false)
	kept("its link is down", false)
	r.link(vB, "po1", true)
	kept("and up", true)
	r.off[vB], r.nodes[vB].frozen = true, true
	r.sync()
	kept("its daemon died", true)
	r.clock = r.clock.Add(time.Hour)
	r.nodes[vA].e.mh.dirty[mhTestESI] = true
	r.nodes[vA].e.mh.run()
	kept("an hour later", true)
	// a new daemon holds the link down for its start-up delay
	r.nodes[vB].frozen, r.nodes[vB].up["po1"] = false, false
	r.link(vB, "po1", false)
	r.off[vB] = false
	r.sync()
	kept("it is back without the segment", false)
	r.link(vB, "po1", true)
	kept("and with it", true)
	if len(r.nodes[vA].e.mh.segs[0].gone) != 0 {
		t.Error("it is still noted as gone")
	}
}

// A VTEP whose start-up delay ends before its BGP session is up must not believe that it is
// alone. Without any session it serves its site after a while.
func TestEVPNSingleActiveStartBeforeBGP(t *testing.T) {
	for _, comes := range []bool{true, false} {
		r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: oneSeg(100)})
		r.pass(4 * time.Second)
		r.wantForwarder("alone", vA)
		b := r.nodes[vB].e
		r.off[vB] = true
		b.mh.member.until = r.clock.Add(5 * time.Second)
		s := oneSeg(200)
		s.ID, s.ESI, s.Port, s.Members, s.Access = 1, mhTestESI, "po1", []string{"m-" + vB}, map[uint32]string{mhVNI: "po1"}
		p := mhPlan{Segs: []mhSegPlan{s}, Delay: 5, Aging: 300}
		b.mh.plan.Delay = 5
		b.mh.setPlan(p)
		b.mh.joinAfterBGP(b.mh.member.until)
		b.mh.run() // as at a start: before anything is forwarded
		if !r.nodes[vB].held(vB) {
			t.Fatal("the server's link is up during the start-up delay")
		}
		if comes {
			r.pass(20 * time.Second) // four times the delay
			r.wantForwarder("the new one has no BGP session", vA)
			r.off[vB] = false
			r.pass(2 * time.Second)
			r.wantForwarder("it has just come up", vA)
			r.pass(8 * time.Second)
			r.wantForwarder("it has heard of the other", vB)
			continue
		}
		r.crash(vA)
		r.nodes[vA].dp.dead = true
		r.pass(80 * time.Second)
		r.wantForwarder("nobody else, and no BGP", vB)
	}
}

// A start so slow that the start-up delay is over before the segments are looked at for the
// first time: BGP has only just begun all the same.
func TestEVPNSlowStart(t *testing.T) {
	for _, one := range []bool{true, false} {
		r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: {Alg: dfAlgPref, Pref: 100, Single: one, Wait: 3}})
		r.pass0(4 * time.Second)
		b := r.nodes[vB].e
		r.off[vB] = true
		s := mhSegPlan{ID: 1, ESI: mhTestESI, Port: "po1", Members: []string{"m-" + vB}, Alg: dfAlgPref, Pref: 200, Single: one, Wait: 3,
			Access: map[uint32]string{mhVNI: "po1"}}
		b.mh.member, b.mh.starting = &mhLinkState{}, true
		b.now = func() time.Time { return r.clock.Add(time.Since(time.Unix(1700000000, 0)) + time.Hour) } // the delay is over
		b.mh.plan.Delay = 5
		b.mh.setPlan(mhPlan{Segs: []mhSegPlan{s}, Delay: 5, Aging: 300})
		b.mh.run()
		if !r.nodes[vB].held(vB) {
			t.Fatal("the server's link is up, and no BGP session is")
		}
		for i := 0; i < 20; i++ {
			r.pass0(time.Second)
		}
		if !r.nodes[vB].held(vB) {
			t.Error("20 s later there is still no session, but the link is up")
		}
		r.off[vB] = false
		for i := 0; i < 8; i++ {
			r.pass0(time.Second)
		}
		if r.nodes[vB].held(vB) || !b.mh.segs[0].df[mhVNI].DF {
			t.Errorf("the session is there, held %v, %+v", r.nodes[vB].held(vB), b.mh.segs[0].df)
		}
	}
	// the layer 2 unit, which runs first, leaves the links alone too
	c := &Config{EVPN: &EVPNConfig{Segments: []EVPNSegment{{ID: 1, SystemMAC: "44:38:39:ff:ff:01"}}},
		L2: &L2Config{Ports: []L2Port{{Name: "po1", EthernetSegment: 1}}}}
	l := &mhLinkState{}
	plan := func(*Config) mhPlan {
		return mhPlan{Delay: 1, Segs: []mhSegPlan{{Members: []string{"eth1"}}}}
	}
	was := mhProcStart
	defer func() { mhProcStart = was; routerStarting.Store(false) }()
	mhProcStart = time.Now().Add(-time.Minute)
	if c.hasSegments() {
		if h := l.heldFor(c, plan); len(h) != 0 {
			t.Errorf("held long after the start: %v", h)
		}
		routerStarting.Store(true)
		if h := l.heldFor(c, plan); !h["eth1"] {
			t.Error("not held while the router starts")
		}
	} else {
		t.Error("no segments")
	}
}

// The forwarder is busy and hears late of the VTEP that takes over: both count from what
// they know, and the new one must not open before the other says that it has stopped.
func TestEVPNHandoverToldLate(t *testing.T) {
	for _, one := range []bool{true, false} {
		r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{
			vA: {Alg: dfAlgPref, Pref: 100, Single: one, Wait: 3}, vB: {Alg: dfAlgPref, Pref: 200, Single: one, Wait: 3}})
		r.link(vB, "po1", false)
		both := func(d time.Duration) {
			t.Helper()
			for ; d > 0; d -= 20 * time.Millisecond {
				r.clock = r.clock.Add(20 * time.Millisecond)
				n := 0
				for _, v := range r.nodes {
					if !v.frozen {
						v.e.mh.run()
					}
					if len(v.e.mh.segs) > 0 && v.e.mh.segs[0].df[mhVNI].DF {
						n++
					}
				}
				if n > 1 {
					t.Fatalf("single-active %v: two designated forwarders", one)
				}
				r.sync()
			}
		}
		both(8 * time.Second)
		r.nodes[vA].frozen = true // busy with something else
		r.link(vB, "po1", true)
		both(500 * time.Millisecond)
		r.nodes[vA].frozen = false
		r.sync()
		both(6 * time.Second)
		if !r.nodes[vB].e.mh.segs[0].df[mhVNI].DF {
			t.Errorf("single-active %v: the new VTEP did not take over: %+v", one, r.nodes[vB].e.mh.segs[0].df)
		}
	}
}

// A forwarder that never stops saying so does not keep the role from the others for ever.
func TestEVPNHandoverLimit(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	r.link(vB, "po1", false)
	r.pass0(mhGainMargin)
	r.nodes[vA].frozen = true
	r.link(vB, "po1", true)
	r.pass0(mhGainMargin + 100*time.Millisecond)
	if d := r.nodes[vB].e.mh.segs[0].df[mhVNI]; d.DF {
		t.Error("the other one still says that it forwards")
	}
	r.pass0(mhClaimMax)
	if d := r.nodes[vB].e.mh.segs[0].df[mhVNI]; !d.DF {
		t.Errorf("after the limit: %+v", d)
	}
}
