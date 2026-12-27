package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// evFake is a fake dataplane that knows what its devices and maps would do with a frame,
// and panics where the kernel's would be left inconsistent.
type evFake struct {
	core     []string
	bridges  map[int]l2BridgePlan
	pws      map[string]l2PWPlan
	nhs      map[uint32]*pwTxValue
	groups   map[uint32][]uint32
	macs     map[uint32]map[string]uint32
	segs     map[string]evESPort
	table    map[uint32]map[string]localMAC // shared with mhBridge
	writes   int
	closed   bool
	fail     map[string]bool
	failures int
	xcs      map[string]string
	acDown   map[string]bool
	acIdx    int
	near     []evNear
}

func newEVFake() *evFake {
	return &evFake{bridges: map[int]l2BridgePlan{}, pws: map[string]l2PWPlan{}, nhs: map[uint32]*pwTxValue{}, groups: map[uint32][]uint32{},
		macs: map[uint32]map[string]uint32{}, segs: map[string]evESPort{}, fail: map[string]bool{}}
}

func (d *evFake) try(what string) error {
	d.writes++
	if d.fail[what] {
		d.failures++
		return fmt.Errorf("%s: refused", what)
	}
	return nil
}

func (d *evFake) SetCore(ifaces []string) error {
	d.core = slices.Clone(ifaces)
	return d.try("core")
}
func (d *evFake) SetBridge(b l2BridgePlan) error { d.bridges[b.ID] = b; return d.try("bridge") }
func (d *evFake) DelBridge(id int) error {
	for n, p := range d.pws {
		if p.Bridge == id {
			panic("bridge removed before " + n)
		}
	}
	delete(d.bridges, id)
	return nil
}
func (d *evFake) SetPW(p l2PWPlan) error {
	if _, ok := d.bridges[p.Bridge]; !ok && p.EV != evWirePort {
		panic(p.Name + " has no bridge")
	}
	for n, o := range d.pws {
		if n != p.Name && o.RxLabel != 0 && o.RxLabel == p.RxLabel && o.RxESI == p.RxESI {
			panic(fmt.Sprintf("%s and %s have the labels %d/%d", n, p.Name, p.RxLabel, p.RxESI))
		}
	}
	d.pws[p.Name] = p
	return d.try(p.Name)
}
func (d *evFake) DelPW(name string) error {
	delete(d.pws, name)
	return nil
}
func (d *evFake) Counters(n string) (l2PWCounters, bool) {
	_, ok := d.pws[n]
	return l2PWCounters{TxPackets: 1, RxPackets: 2}, ok
}
func (d *evFake) NexthopCounters(uint32) l2PWCounters { return l2PWCounters{TxPackets: 10} }
func (d *evFake) SetNexthop(id uint32, v *pwTxValue) error {
	if v == nil {
		delete(d.nhs, id)
	} else {
		d.nhs[id] = v
	}
	return d.try("nh")
}
func (d *evFake) SetNHGroup(id uint32, members []uint32) error {
	if members == nil {
		for evi, ms := range d.macs {
			for m, x := range ms {
				if x == id {
					panic(fmt.Sprintf("group %d deleted while %d %s uses it", id, evi, m))
				}
			}
		}
		delete(d.groups, id)
	} else {
		d.groups[id] = slices.Clone(members)
	}
	return d.try("group")
}
func (d *evFake) SetMAC(evi uint32, mac []byte, id uint32) error {
	if d.macs[evi] == nil {
		d.macs[evi] = map[string]uint32{}
	}
	m := hwText(mac)
	delete(d.table[evi], m) // the bridge has one entry for an address
	d.macs[evi][m] = id
	return d.try("mac")
}
func (d *evFake) DelMAC(evi uint32, mac []byte) error {
	delete(d.macs[evi], hwText(mac))
	return nil
}
func (d *evFake) SetLease(time.Time) error { return nil }
func (d *evFake) SetSegments(ports []evESPort) error {
	d.segs = map[string]evESPort{}
	for _, p := range ports {
		if _, ok := d.pws[strings.TrimSuffix(p.Block, "i")]; !ok {
			panic("segment of " + p.Port + " without its device " + p.Block)
		}
		d.segs[p.Port] = p
	}
	return d.try("segments")
}
func (d *evFake) SetXconnect(ac, pw string) error {
	if p, ok := d.pws[pw]; !ok || p.EV != evWirePort {
		panic("interface " + ac + " joined to " + pw)
	}
	if d.xcs == nil {
		d.xcs = map[string]string{}
	}
	d.xcs[ac] = pw
	return d.try("xconnect")
}
func (d *evFake) DelXconnect(ac string) error { delete(d.xcs, ac); return nil }
func (d *evFake) ACUp(ac string) bool         { return !d.acDown[ac] }
func (d *evFake) ACIndex(string) int          { return d.acIdx }
func (d *evFake) KeepNeighbors(l []evNear)    { d.near = slices.Clone(l) }
func (d *evFake) Close()                      { d.closed = true }

func hwText(m []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// evRig is a set of PEs over MPLS: mhRig with other engines. The instance has the
// number mhVNI, and ports po1 and s1 in bridge domain 10.
type evRig struct {
	*mhRig
	ev     map[string]*evFake
	bgp    map[string]*BGP
	labels map[string]*labelSpace
	push   map[string][]uint32  // transport labels toward a PE
	lost   map[string]bool      // PEs without a labelled path
	sr     map[string]*srv6Node // over SRv6 (evpn_srv6_test.go)
}

func evTestPlan(pe string, evis ...int) *evMPLSPlan {
	p := &evMPLSPlan{PE: ip(pe), ID: ip(pe), ASN: 65000}
	for i, id := range evis {
		x := evInstPlan{ID: uint32(id), RD: rdIP(ip(pe), uint16(id)), Imp: []uint64{routeTarget(65000, uint32(id))}, Exp: []uint64{routeTarget(65000, uint32(id))},
			Bridge: 10 + 10*i, ACs: []string{"po1", "s1"}, Aging: 300, MTU: 1500}
		if i > 0 {
			x.ACs = []string{fmt.Sprintf("po1.%d", x.Bridge), fmt.Sprintf("s1.%d", x.Bridge)}
		}
		p.EVIs = append(p.EVIs, x)
	}
	return p
}

func evTestMH(s mhSegPlan, on bool, evis ...int) mhPlan {
	p := mhPlan{Hold: 1080, Aging: 300}
	if on {
		s.ID, s.ESI, s.Port, s.Members = 1, mhTestESI, "po1", []string{"m1"}
		s.Access = map[uint32]string{}
		for i, id := range evis {
			s.Access[uint32(id)] = "po1"
			if i > 0 {
				s.Access[uint32(id)] = fmt.Sprintf("po1.%d", 10+10*i)
			}
		}
		p.Segs = []mhSegPlan{s}
	}
	return p
}

func newEVRig(t *testing.T, pes []string, on map[string]mhSegPlan, evis ...int) *evRig {
	return newEVRigOver(t, false, pes, on, evis...)
}

func newEVRigOver(t *testing.T, srv6 bool, pes []string, on map[string]mhSegPlan, evis ...int) *evRig {
	if len(evis) == 0 {
		evis = []int{mhVNI}
	}
	r := &evRig{mhRig: &mhRig{t: t, clock: time.Unix(1700000000, 0), nodes: map[string]*mhNode{}, off: map[string]bool{}},
		ev: map[string]*evFake{}, bgp: map[string]*BGP{}, labels: map[string]*labelSpace{}, push: map[string][]uint32{}, lost: map[string]bool{}}
	if srv6 {
		r.overSRv6()
	}
	now := func() time.Time { return r.clock }
	for i, a := range pes {
		b, _, _ := policyBGP(t, nil, NeighborConfig{})
		n := &mhNode{up: map[string]bool{"po1": true, "s1": true}, seen: map[string]map[nlri]string{}}
		n.dp = &mhBridge{fakeDP: newFakeDP(), table: map[uint32]map[string]localMAC{}, born: map[string]time.Time{}, groups: map[uint32][]netip.Addr{},
			byNH: map[string]uint32{}, known: map[string]bool{}, links: map[string]bool{}, now: now}
		for _, id := range evis {
			n.dp.table[uint32(id)] = map[string]localMAC{}
		}
		ev := newEVFake()
		ev.table = n.dp.table
		ls := newLabelSpace()
		for j := 0; j < 100*i; j++ { // the PEs' numbers differ
			ls.Alloc("other")
		}
		e := newEVPNMPLS(r.plan(a, evis...), b, n.dp, ev, ls.For(labelOwnerEVPN))
		e.log, e.now = discardLogger(), now
		e.mpls.transport = func(pe netip.Addr) []PathNH {
			if r.lost[pe.String()] {
				return nil
			}
			return []PathNH{{Addr: pe, Ifindex: 2, Labels: r.push[pe.String()]}}
		}
		e.mpls.core = func() []string { return []string{"core0"} }
		if srv6 {
			r.addSRv6(a, i, e, ev)
		}
		e.mh.member = &mhLinkState{}
		e.mh.linkUp = func(name string) bool { return n.up[name] }
		e.mh.lacpUp = func([]string) bool { return true }
		n.e = e
		s, has := on[a]
		e.mh.setPlan(evTestMH(s, has, evis...))
		for _, v := range e.sortedVNIs() {
			e.mpls.start(v)
		}
		e.mpls.tick()
		e.mh.start()
		t.Cleanup(func() {
			if e.mh.timer != nil {
				e.mh.timer.Stop()
			}
		})
		r.nodes[a], r.ev[a], r.bgp[a], r.labels[a] = n, ev, b, ls
	}
	r.sync()
	return r
}

// arrive is where a labelled frame comes out at a PE.
func (r *evRig) arrive(tx pwTxValue) (pe string, pw l2PWPlan) {
	if r.sr != nil {
		return r.arriveSID(tx)
	}
	pe = tx.NextHop.String()
	ls := tx.Labels
	push := r.push[pe]
	if len(ls) < len(push) || !slices.Equal(ls[:len(push)], push) {
		r.t.Fatalf("labels %v toward %s, whose transport is %v", ls, pe, push)
	}
	ls = append(slices.Clone(ls[len(push):]), 0)
	for _, p := range r.ev[pe].pws {
		if p.RxLabel == ls[0] && p.RxESI == ls[1] {
			if p.Rx.CW != tx.CW {
				r.t.Errorf("control word: sent %v, %s of %s wants %v", tx.CW, p.Name, pe, p.Rx.CW)
			}
			return pe, p
		}
	}
	r.t.Errorf("%s does not know the labels %v", pe, ls)
	return pe, l2PWPlan{}
}

// flooded is every port that a broadcast received on a port is sent out of.
func (r *evRig) flooded(pe, port string) []string {
	var out []string
	d := r.ev[pe]
	bridge := func(port string) int {
		for id, b := range d.bridges {
			if slices.Contains(b.Interfaces, port) {
				return id
			}
		}
		return -1
	}(port)
	deliver := func(pe string, bridge int, from string) {
		d := r.ev[pe]
		for _, ac := range d.bridges[bridge].Interfaces {
			s, seg := d.segs[ac]
			if ac == from || seg && (!s.Flood || s.Block == from) {
				continue
			}
			out = append(out, pe+" "+ac)
		}
	}
	deliver(pe, bridge, port)
	for _, p := range d.pws {
		if p.EV != evFloodTx || p.Bridge != bridge || !p.Up {
			continue
		}
		tx := p.Tx
		if s, seg := d.segs[port]; seg {
			if x, ok := p.ESITx[s.Source]; ok {
				tx = x
			}
		}
		if to, pw := r.arrive(tx); pw.Name != "" {
			deliver(to, pw.Bridge, pw.Name+"i")
		}
	}
	slices.Sort(out)
	return out
}

// reached is where a unicast frame for a MAC goes from a PE.
func (r *evRig) reached(pe, mac string) []string {
	const evi = mhVNI
	if l, ok := r.nodes[pe].dp.table[evi][mac]; ok {
		return []string{pe + " " + l.Port}
	}
	d := r.ev[pe]
	id, ok := d.macs[evi][mac]
	if !ok {
		return nil
	}
	ids := []uint32{id}
	if id >= mhGroupBase {
		ids = d.groups[id]
	}
	out := []string{}
	for _, id := range ids {
		v := d.nhs[id]
		if v == nil {
			continue
		}
		to, pw := r.arrive(*v)
		if pw.EV != evMain {
			r.t.Errorf("known unicast arrives on %s", pw.Name)
		}
		if l, ok := r.nodes[to].dp.table[evi][mac]; ok {
			out = append(out, to+" "+l.Port)
		} else {
			out = append(out, to+" flood")
		}
	}
	slices.Sort(out)
	return out
}

func (r *evRig) wantAt(step, pe string, want ...string) {
	r.t.Helper()
	if got := r.reached(pe, mhHost); !slices.Equal(got, want) {
		r.t.Errorf("%s: from %s the host is at %q, want %q", step, pe, got, want)
	}
}

func (r *evRig) wantFlood(step, pe, port string, want ...string) {
	r.t.Helper()
	if got := r.flooded(pe, port); !slices.Equal(got, want) {
		r.t.Errorf("%s: a broadcast from %s %s goes to %q, want %q", step, pe, port, got, want)
	}
}

func TestEVPNMPLSBasic(t *testing.T) {
	r := newEVRig(t, []string{vA, vB, vC}, nil)
	r.wantFlood("start", vA, "s1", vA+" po1", vB+" po1", vB+" s1", vC+" po1", vC+" s1")
	r.hear(vA, "s1", mhHost)
	r.poll(2 * time.Second)
	r.wantAt("learned", vB, vA+" s1")
	r.wantAt("learned", vC, vA+" s1")
	if c := r.ev[vA].core; !slices.Equal(c, []string{"core0"}) {
		t.Errorf("core %v", c)
	}

	// the path to A changes: labels, then none at all, then back
	r.push[vA] = []uint32{3001, 3002}
	r.nodes[vB].e.mpls.flush()
	r.nodes[vC].e.mpls.flush()
	r.wantAt("over a label switched path", vB, vA+" s1")
	r.wantFlood("over a label switched path", vB, "s1", vA+" po1", vA+" s1", vB+" po1", vC+" po1", vC+" s1")
	r.push[vA] = []uint32{1, 2, 3}
	r.nodes[vB].e.mpls.flush()
	if st := r.nodes[vB].e.MPLSStatus(); !strings.Contains(st.Instances[0].Peers[0].Reason, "3 labels") || st.Instances[0].Peers[0].Up {
		t.Errorf("a path with too many labels: %+v", st.Instances[0].Peers)
	}
	r.push[vA] = nil
	r.lost[vA] = true
	r.nodes[vB].e.mpls.flush()
	r.wantAt("no path", vB)
	r.wantFlood("no path", vB, "s1", vB+" po1", vC+" po1", vC+" s1")
	r.lost[vA] = false
	r.nodes[vB].e.mpls.flush()
	r.wantAt("path again", vB, vA+" s1")
	n := r.ev[vB].writes
	r.nodes[vB].e.mpls.flush()
	if r.ev[vB].writes != n {
		t.Errorf("an unchanged routing table writes %d times", r.ev[vB].writes-n)
	}

	// the host moves
	r.age(vA, mhHost)
	r.hear(vC, "po1", mhHost)
	r.poll(4 * time.Second)
	r.wantAt("moved", vA, vC+" po1")
	r.wantAt("moved", vB, vC+" po1")

	// C goes away
	r.off[vC] = true
	r.sync()
	r.wantAt("C lost", vA)
	r.wantFlood("C lost", vA, "s1", vA+" po1", vB+" po1", vB+" s1")
	if len(r.ev[vA].nhs) != 0 {
		t.Errorf("next hops left: %v", r.ev[vA].nhs)
	}
}

func TestEVPNMPLSControlWord(t *testing.T) {
	r := newEVRig(t, []string{vA, vB}, nil)
	r.hear(vA, "s1", mhHost)
	r.hear(vB, "s1", "02:00:00:00:00:bb")
	r.poll(2 * time.Second)
	p := evTestPlan(vA, mhVNI)
	p.EVIs[0].CW = true
	r.nodes[vA].e.SetPlan(p, evTestMH(mhSegPlan{}, false))
	r.nodes[vA].seen = map[string]map[nlri]string{} // ReplayEVPN
	r.sync()
	r.poll(2 * time.Second)
	if r.ev[vA].pws[evMainName(mhVNI)].Rx.CW != true {
		t.Fatal("A does not take a control word")
	}
	// arrive checks that B sends what A wants, and A what B wants
	r.wantAt("control word", vB, vA+" s1")
	r.wantFlood("control word", vB, "s1", vA+" po1", vA+" s1", vB+" po1")
	r.wantFlood("control word", vA, "s1", vA+" po1", vB+" po1", vB+" s1")
}

func TestEVPNMPLSRouteTargets(t *testing.T) {
	r := newEVRig(t, []string{vA, vB}, nil, mhVNI, 20)
	r.hear(vA, "s1", mhHost)
	r.poll(2 * time.Second)
	if m := r.ev[vB].macs[20]; len(m) != 0 {
		t.Errorf("instance 20 has MACs of the other: %v", m)
	}
	// B's instance 20 also imports the target of 10100: the route is in both
	p := evTestPlan(vB, mhVNI, 20)
	p.EVIs[1].Imp = append(p.EVIs[1].Imp, routeTarget(65000, mhVNI))
	e := r.nodes[vB].e
	before := r.ev[vB].macs[mhVNI][mhHost]
	e.SetPlan(p, evTestMH(mhSegPlan{}, false))
	r.nodes[vB].seen = map[string]map[nlri]string{} // ReplayEVPN
	r.sync()
	if r.ev[vB].macs[20][mhHost] == 0 || r.ev[vB].macs[mhVNI][mhHost] != before {
		t.Errorf("after the import: %v", r.ev[vB].macs)
	}
	// and out again
	e.SetPlan(evTestPlan(vB, mhVNI, 20), evTestMH(mhSegPlan{}, false))
	r.nodes[vB].seen = map[string]map[nlri]string{}
	r.sync()
	if len(r.ev[vB].macs[20]) != 0 || r.ev[vB].macs[mhVNI][mhHost] != before {
		t.Errorf("after the import is gone: %v", r.ev[vB].macs)
	}
}

func TestEVPNMPLSRoutesNotForUs(t *testing.T) {
	r := newEVRig(t, []string{vA}, nil)
	e := r.nodes[vA].e
	rt := routeTarget(65000, mhVNI)
	for name, x := range map[string]struct {
		label uint32
		ecs   []uint64
		nh    string
		want  bool
	}{
		"MPLS":              {500 << 4, []uint64{rt}, vB, true},
		"MPLS community":    {500 << 4, []uint64{rt, uint64(ecEncapsulation)<<48 | tunnelEncapMPLS}, vB, true},
		"VXLAN":             {500 << 4, []uint64{rt, encapVXLAN()}, vB, false},
		"another target":    {500 << 4, []uint64{rt + 1}, vB, false},
		"no label":          {0, []uint64{rt}, vB, false},
		"implicit null":     {3 << 4, []uint64{rt}, vB, false},
		"our own next hop":  {500 << 4, []uint64{rt}, vA, false},
		"an IPv6 next hop":  {500 << 4, []uint64{rt}, "2001:db8::1", false},
		"IPv4 mapped in v6": {500 << 4, []uint64{rt}, "::ffff:10.0.0.2", true},
	} {
		n, extra := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip(vB), 9), MAC: hwaddr(mhHost), Labels: []uint32{x.label}}).nlri()
		e.process(evpnEvent{n, &bgpPath{src: &session{}, Attrs: &pathAttrs{NextHop: ip(x.nh), ExtCommunities: x.ecs}, extra: extra}})
		if got := r.ev[vA].macs[mhVNI][mhHost] != 0; got != x.want {
			t.Errorf("%s: installed %v", name, got)
		}
		e.process(evpnEvent{n, nil})
		if len(r.ev[vA].macs[mhVNI]) != 0 || len(r.ev[vA].nhs) != 0 {
			t.Errorf("%s: left %v %v", name, r.ev[vA].macs, r.ev[vA].nhs)
		}
	}
}

func TestEVPNMPLSMultihoming(t *testing.T) { evTestMultihoming(t, false) }

func evTestMultihoming(t *testing.T, srv6 bool) {
	r := newEVRigOver(t, srv6, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)}, mhVNI, 20)
	// B is the designated forwarder: one copy reaches the site, whoever sends
	r.wantFlood("from C", vC, "s1", vA+" s1", vB+" po1", vB+" s1", vC+" po1")
	r.wantFlood("from a single-homed port of A", vA, "s1", vB+" po1", vB+" s1", vC+" po1", vC+" s1")
	// and nothing comes back to the segment it is from
	r.wantFlood("from the segment on A", vA, "po1", vA+" s1", vB+" s1", vC+" po1", vC+" s1")
	r.wantFlood("from the segment on B", vB, "po1", vA+" s1", vB+" s1", vC+" po1", vC+" s1")
	r.wantFlood("from the segment on A, instance 20", vA, "po1.20", vA+" s1.20", vB+" s1.20", vC+" po1.20", vC+" s1.20")

	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	r.wantAt("aliasing", vC, vA+" po1", vB+" po1")
	r.wantAt("synchronized", vB, vB+" po1")

	// the link of A fails: C uses B alone, A goes over B
	r.link(vA, "po1", false)
	r.wantAt("A lost its link", vC, vB+" po1")
	r.wantAt("A lost its link", vA, vB+" po1")
	r.wantFlood("A lost its link", vC, "s1", vA+" s1", vB+" po1", vB+" s1", vC+" po1")
	r.link(vA, "po1", true)
	r.hear(vA, "po1", mhHost)
	r.poll(4 * time.Second)
	r.wantAt("A's link is back", vC, vA+" po1", vB+" po1")

	// the path to B fails without BGP noticing
	r.lost[vB] = true
	r.nodes[vC].e.mpls.flush()
	r.wantAt("no path to B", vC, vA+" po1")
	r.lost[vB] = false
	r.nodes[vC].e.mpls.flush()
	r.wantAt("path to B again", vC, vA+" po1", vB+" po1")

	// no path to either for a moment, as between a link's failure and the IGP's answer:
	// nothing is forgotten, nobody is told, no election starts
	state := func() string {
		var df []bool
		for _, s := range r.nodes[vC].e.mh.segs {
			df = append(df, s.df[mhVNI].DF)
		}
		return fmt.Sprint(r.ev[vC].macs, df, r.nodes[vC].dp.table, r.bgp[vC].RIBStatus())
	}
	was := state()
	for _, lost := range []bool{true, false} {
		r.lost[vA], r.lost[vB] = lost, lost
		r.nodes[vC].e.mpls.flush()
		if s := state(); s != was {
			t.Errorf("paths lost %v:\n%s\nwas\n%s", lost, s, was)
		}
	}
	r.wantAt("both paths again", vC, vA+" po1", vB+" po1")

	// B stops: A forwards
	r.off[vB] = true
	r.sync()
	r.wantAt("B lost", vC, vA+" po1")
	r.wantFlood("B lost", vC, "s1", vA+" po1", vA+" s1", vC+" po1")

	st := r.nodes[vA].e.MPLSStatus()
	if len(st.ESILabels) != int(b2i(!srv6)) || len(st.Segments.Segments) != 1 || !st.Segments.Segments[0].VNIs[0].DF {
		t.Errorf("status %+v", st)
	}
}

// Leaving the segment and instances, in place, leaves nothing behind.
func TestEVPNMPLSSetPlanAndStop(t *testing.T) { evTestPlanAndStop(t, false) }

func evTestPlanAndStop(t *testing.T, srv6 bool) {
	r := newEVRigOver(t, srv6, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)}, mhVNI, 20)
	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	a, d := r.nodes[vA].e, r.ev[vA]
	uni := d.pws[evMainName(mhVNI)].RxLabel

	a.SetPlan(r.plan(vA, mhVNI), evTestMH(prefSeg(100), true, mhVNI))
	r.sync()
	if d.pws[evMainName(20)].Name != "" || d.pws[evMainName(mhVNI)].RxLabel != uni {
		t.Errorf("devices %v", slices.Sorted(maps.Keys(d.pws)))
	}
	r.wantFlood("without instance 20", vC, "s1.20", vB+" po1.20", vB+" s1.20", vC+" po1.20")
	r.wantAt("without instance 20", vC, vA+" po1", vB+" po1")

	a.SetPlan(r.plan(vA, mhVNI), evTestMH(prefSeg(100), false, mhVNI))
	r.sync()
	r.poll(2 * time.Second)
	if len(d.segs) != 0 || len(a.mpls.esi) != 0 {
		t.Errorf("segments left: %v %v", d.segs, a.mpls.esi)
	}
	for n := range d.pws {
		if strings.HasPrefix(n, "l2es") {
			t.Errorf("%s left", n)
		}
	}
	r.wantFlood("A is not in the segment", vC, "s1", vA+" po1", vA+" s1", vB+" po1", vB+" s1", vC+" po1")

	a.SetPlan(r.plan(vA, 20, mhVNI), evTestMH(mhSegPlan{}, false))
	r.nodes[vA].seen = map[string]map[nlri]string{}
	r.sync()

	for _, pe := range []string{vA, vB, vC} {
		r.nodes[pe].e.Withdraw(nil)
		d := r.ev[pe]
		if len(d.pws)+len(d.bridges)+len(d.nhs)+len(d.groups) != 0 || !d.closed {
			t.Errorf("%s left %v %v %v %v", pe, d.pws, d.bridges, d.nhs, d.groups)
		}
		for _, m := range d.macs {
			if len(m) != 0 {
				t.Errorf("%s left MACs %v", pe, m)
			}
		}
		if n := len(r.labels[pe].Held(labelOwnerEVPN)); n != 0 {
			t.Errorf("%s holds %d labels", pe, n)
		}
	}
}

// What fails is tried again.
func TestEVPNMPLSRetry(t *testing.T) {
	r := newEVRig(t, []string{vA, vB}, nil)
	e, d := r.nodes[vA].e, r.ev[vA]
	d.fail["bridge"], d.fail["core"], d.fail["l2et0"] = true, true, true
	p := evTestPlan(vA, mhVNI)
	p.EVIs[0].ACs = []string{"po1", "s1", "s2"}
	e.SetPlan(p, evTestMH(mhSegPlan{}, false))
	e.mpls.transport = func(pe netip.Addr) []PathNH { return []PathNH{{Addr: pe, Ifindex: 3}} }
	e.mpls.coreSet = nil
	e.mpls.tick()
	if st := e.MPLSStatus(); len(st.Errors) != 3 {
		t.Fatalf("errors %v", st.Errors)
	}
	clear(d.fail)
	e.mpls.tick()
	if st := e.MPLSStatus(); len(st.Errors) != 0 {
		t.Errorf("errors %v", st.Errors)
	}
	n := d.writes
	e.mpls.tick()
	if d.writes > n+1 { // SetSegments has its own memory
		t.Errorf("%d writes when nothing changed", d.writes-n)
	}
}

func TestEVPNMPLSCommunities(t *testing.T) {
	if c := l2AttrEC(l2AttrC, 1500); c != 0x0604000405dc0000 {
		t.Errorf("layer 2 attributes %016x", c)
	}
	if f, mtu, ok := l2AttrFromEC([]uint64{routeTarget(1, 1), l2AttrEC(6, 9000)}); f != 6 || mtu != 9000 || !ok {
		t.Errorf("%d %d %v", f, mtu, ok)
	}
	if _, _, ok := l2AttrFromEC(nil); ok {
		t.Error("attributes out of nothing")
	}
	r := newEVRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: prefSeg(1), vB: prefSeg(2)})
	found := false
	for n, d := range r.bgp[vA].dests {
		if n.Fam != famEVPN || d.best == nil {
			continue
		}
		rt, err := evpnFromKey(n.EVPN, d.best.extra)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(d.best.Attrs.ExtCommunities, func(c uint64) bool { return uint16(c>>48) == ecEncapsulation }) {
			t.Errorf("%s has an encapsulation community", rt)
		}
		if rt.Type == evpnEthAD && rt.EthTag == ethTagES {
			found = true
			if l := esiLabelFromEC(d.best.Attrs.ExtCommunities); l == 0 || l != r.nodes[vA].e.mpls.esi[mhTestESI] {
				t.Errorf("ESI label %d", l)
			}
			if rt.label() != 0 {
				t.Errorf("the A-D route per segment has label %d (RFC 7432 section 8.2.1: 0)", rt.label())
			}
		}
	}
	if !found {
		t.Error("no Ethernet A-D route per segment")
	}
}

// Over MPLS a PE takes no role from another one while it has no labelled path to the PEs that
// need it, but not for ever.
func TestEVPNMPLSNoPathNoRole(t *testing.T) {
	for _, comes := range []bool{true, false} {
		r := newEVRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: oneSeg(100), vB: oneSeg(200)})
		r.nodes[vB].e.mh.speaks = func(time.Time) bool { return true }
		r.link(vB, "po1", false)
		r.pass(5 * time.Second)
		r.wantForwarder("alone", vA)
		r.lost[vC] = true
		r.link(vB, "po1", true)
		r.pass(20 * time.Second)
		r.wantForwarder("the new one has no path", vA)
		if comes {
			delete(r.lost, vC)
			r.pass(8 * time.Second)
			r.wantForwarder("it has one", vB)
			continue
		}
		r.pass(50 * time.Second)
		r.wantForwarder("the limit", vB)
	}
	// nobody else serves the segment: nothing to wait for
	r := newEVRig(t, []string{vA, vC}, map[string]mhSegPlan{vA: oneSeg(100)})
	r.link(vA, "po1", false)
	r.lost[vC] = true
	r.link(vA, "po1", true)
	r.pass(4 * time.Second)
	r.wantForwarder("the only one", vA)
}
