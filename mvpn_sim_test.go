package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// Several PEs of one VPN in memory: each has a real BGP table, multicast VPN and PIM trees,
// a fake kernel, and one site. BGP's routes travel one by one, in any order between PEs.

const (
	mvSimTable = 1001
	mvSimSite  = 10 // ifindex of the site's interface
	mvSimCore  = 100
)

type mvSim struct {
	t      *testing.T
	v6     bool
	pes    []*mvSimPE
	labels map[mvCopyKey]*mvSimPE
	now    time.Time
	worst  int // copies of one packet at one receiver
}

type mvSimPE struct {
	sim   *mvSim
	addr  netip.Addr
	b     *BGP
	m     *mvpn
	p     *PIM
	mr    *fakeMR
	dp    *mvFake
	site  *pimIface
	local map[netip.Prefix]bool          // the site reaches these
	from  map[*mvSimPE]*session          // sessions to the others
	has   map[*mvSimPE]map[nlri]*bgpPath // what they sent, as it arrived
	down  map[netip.Addr]bool            // no path to these PEs
}

// mvFake is the kernel's part: labels, filters and send lists.
type mvFake struct {
	labels map[uint32][2]uint32
	copies map[uint32]pwTxValue
	send   map[sgKey][]uint32
	take   map[sgKey]mvTake
	wrong  map[sgKey]uint64
	dev    int
}

func (d *mvFake) SetCore([]string) error        { return nil }
func (d *mvFake) SetVRF(mvDevPlan) (int, error) { d.dev = mvSimCore; return d.dev, nil }
func (d *mvFake) VRFReady(mvDevPlan) bool       { return d.dev != 0 }
func (d *mvFake) DelVRF(uint32) error           { d.dev = 0; return nil }
func (d *mvFake) SetLabel(l, table, from uint32) error {
	d.labels[l] = [2]uint32{table, from}
	return nil
}
func (d *mvFake) DelLabel(l uint32)                     { delete(d.labels, l) }
func (d *mvFake) LabelCounters(uint32) (c l2PWCounters) { return c }
func (d *mvFake) SetCopy(id uint32, v *pwTxValue) error {
	if v == nil {
		delete(d.copies, id)
	} else {
		d.copies[id] = *v
	}
	return nil
}
func (d *mvFake) CopyCounters(uint32) (c l2PWCounters) { return c }
func (d *mvFake) SetSend(_ uint32, k sgKey, c []uint32) error {
	if c == nil {
		delete(d.send, k)
		return nil
	}
	for _, id := range c {
		if _, ok := d.copies[id]; !ok {
			_ = id // the program counts it as dropped
		}
	}
	d.send[k] = c
	return nil
}
func (d *mvFake) SetTake(_ uint32, k sgKey, t *mvTake) error {
	if t == nil {
		delete(d.take, k)
	} else {
		d.take[k] = *t
	}
	return nil
}
func (d *mvFake) FlowCounters(_ uint32, k sgKey) mvFlowCounters {
	return mvFlowCounters{WrongPE: d.wrong[k]}
}
func (d *mvFake) Unjoined(uint32) uint64 { return 0 }
func (d *mvFake) CloseMVPN()             {}

func newMVSim(t *testing.T, n int, v6 bool) *mvSim {
	t.Helper()
	s := &mvSim{t: t, v6: v6, now: time.Now()}
	imp, _ := parseRouteTarget("65000:100")
	for i := range n {
		pe := &mvSimPE{sim: s, addr: ip(fmt.Sprintf("10.0.0.%d", i+1)), local: map[netip.Prefix]bool{}, from: map[*mvSimPE]*session{},
			has: map[*mvSimPE]map[nlri]*bgpPath{}, down: map[netip.Addr]bool{},
			dp: &mvFake{labels: map[uint32][2]uint32{}, copies: map[uint32]pwTxValue{}, send: map[sgKey][]uint32{}, take: map[sgKey]mvTake{}, wrong: map[sgKey]uint64{}}}
		pe.b, _, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{})
		rd, _ := parseRD(fmt.Sprintf("65000:%d", i+1))
		plan := &mvPlan{PE: pe.addr, ASN: 65000, VRFs: []mvVRFPlan{{Name: "RED", Num: uint16(i + 1), Table: mvSimTable, RD: rd, Imp: []uint64{imp}, Exp: []uint64{imp}}}}
		plan.VRFs[0].Fam[b2i(v6)] = &mvFamPlan{Joins: 1000, Sources: 1000}
		pe.m = newMVPN(plan, pe.b, pe.dp, newLabelSpace().For(labelOwnerMVPN))
		pe.m.log = discardLogger()
		pe.m.transport = func(a netip.Addr) []PathNH {
			if pe.down[a] {
				return nil
			}
			return []PathNH{{Addr: a, Ifindex: 2, Labels: []uint32{16}}}
		}
		pe.newPIM()
		pe.m.pims = func() map[string]*PIM { return map[string]*PIM{pimKey(v6, "RED"): pe.p} }
		pe.m.attach()
		s.pes = append(s.pes, pe)
	}
	for _, x := range s.pes {
		for _, y := range s.pes {
			if x != y {
				x.has[y] = map[nlri]*bgpPath{}
				x.from[y] = &session{peer: &Peer{addr: y.addr, ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}, local4: x.addr, families: map[afiSafi]bool{}, adjOut: map[nlri]struct{}{}}
			}
		}
	}
	return s
}

// newPIM is an instance whose loop does not run: the simulation settles it.
func (pe *mvSimPE) newPIM() {
	p, err := newPIMAF(pe.sim.v6, &PIMConfig{}, pe.addr, nil)
	if err != nil {
		pe.sim.t.Fatal(err)
	}
	p.log = discardLogger()
	pe.mr = &fakeMR{vifs: map[int]*ifaceInfo{}, regVif: -1, mfc: map[sgKey]mfcEntry{}, pkts: map[sgKey]uint64{}, ev: make(chan mrEvent, 16)}
	p.mr = pe.mr
	a := ip("192.168.0.1")
	if pe.sim.v6 {
		a = ip("fe80::1")
	}
	pe.site = &pimIface{ifc: &ifaceInfo{Name: "site", Index: mvSimSite, Addr: a}, nbrs: map[netip.Addr]*pimNbr{}, dr: a, igmp: newIGMPIface(PIMIfaceConf{})}
	p.ifaces, p.byName["site"], p.byVif[0] = []*pimIface{pe.site}, pe.site, pe.site
	p.lookup = func(x netip.Addr) (Route, bool) {
		for pf := range pe.local {
			if pf.Contains(x) {
				return Route{Prefix: pf, NextHop: ip("192.168.0.2"), Ifindex: mvSimSite, Proto: "bgp", Distance: 20}, true
			}
		}
		for n, d := range pe.b.dests {
			if isVPN(n.Fam) && n.Prefix.Contains(x) && d.best != nil && d.best.src != nil && !pe.down[d.best.Attrs.NextHop] {
				return Route{Prefix: n.Prefix, NextHop: d.best.Attrs.NextHop, Encap: "mpls", Proto: "bgp", Distance: 200}, true
			}
		}
		return Route{}, false
	}
	pe.p = p
}

// reach makes a prefix a part of the PE's site, or takes it away.
func (pe *mvSimPE) reach(p netip.Prefix, on bool) {
	fam := famVPNv4
	if pe.sim.v6 {
		fam = famVPNv6
	}
	v := &pe.m.plan.VRFs[0]
	n := nlri{Fam: fam, RD: v.RD, Prefix: p}
	if on {
		pe.local[p] = true
		pe.b.SetLocal(n, &pathAttrs{Origin: originIGP, NextHop: pe.addr, ExtCommunities: []uint64{v.Exp[0], mvImportEC(pe.addr, v.Num), mvSourceASEC(65000)}}, mplsLabelField(1000, true))
	} else {
		delete(pe.local, p)
		pe.b.RemoveLocal(n)
	}
	pe.settle()
}

func (pe *mvSimPE) settle() {
	pe.p.mu.Lock()
	pe.p.settle()
	pe.p.mu.Unlock()
}

func (pe *mvSimPE) member(k sgKey, on bool) {
	pe.site.members = slices.DeleteFunc(pe.site.members, func(x sgKey) bool { return x == k })
	if on {
		pe.site.members = append(pe.site.members, k)
	}
	pe.settle()
}

type mvSimMsg struct {
	n    nlri
	path *bgpPath
}

// pending are the routes of y that x does not have as they are now.
func (pe *mvSimPE) pending(y *mvSimPE) (out []mvSimMsg) {
	if pe.down[y.addr] {
		return nil // the session rests
	}
	has := pe.has[y]
	for n, d := range y.b.dests {
		if d.best != nil && d.best.src == nil && has[n] != d.best {
			out = append(out, mvSimMsg{n, d.best})
		}
	}
	for n := range has {
		if d := y.b.dests[n]; d == nil || d.best == nil || d.best.src != nil {
			out = append(out, mvSimMsg{n, nil})
		}
	}
	slices.SortFunc(out, func(a, b mvSimMsg) int {
		if nlriLess(a.n, b.n) {
			return -1
		}
		return 1
	})
	return out
}

func (pe *mvSimPE) deliver(y *mvSimPE, m mvSimMsg) {
	pe.b.mu.Lock()
	defer pe.b.mu.Unlock()
	if m.path == nil {
		delete(pe.has[y], m.n)
		pe.b.withdrawPath(pe.from[y], m.n)
		return
	}
	pe.has[y][m.n] = m.path
	pe.b.addPath(pe.from[y], m.n, m.path.Attrs.clone(), m.path.extra)
}

// packet sends one packet of a flow from every site that has its source, and returns how
// many copies each PE's receivers got.
func (s *mvSim) packet(k sgKey) map[*mvSimPE]int {
	got := map[*mvSimPE]int{}
	var arrive func(pe *mvSimPE, core bool, hops int)
	arrive = func(pe *mvSimPE, core bool, hops int) {
		if hops > 3 {
			s.t.Fatalf("(%s, %s) loops", k.S, k.G)
		}
		vif := 0
		if core {
			if pe.p.core == nil {
				return
			}
			vif = pe.p.core.vif
		}
		e, ok := pe.mr.mfc[k]
		if !ok || e.iif != vif {
			return
		}
		for _, o := range e.oifs {
			if o == 0 {
				got[pe]++
				continue
			}
			if core {
				s.t.Fatalf("PE %s sends (%s, %s) back into the core", pe.addr, k.S, k.G)
			}
			for _, id := range pe.dp.send[k] {
				c, ok := pe.dp.copies[id]
				if !ok {
					continue
				}
				i := slices.IndexFunc(s.pes, func(x *mvSimPE) bool { return x.addr == c.NextHop })
				to := s.pes[i]
				l, ok := to.dp.labels[c.Labels[len(c.Labels)-1]]
				t, joined := to.dp.take[k]
				if !ok || l[0] != mvSimTable || !joined {
					continue
				}
				if l[1] != t.From && (t.From2 == 0 || l[1] != t.From2) {
					to.dp.wrong[k]++
					continue
				}
				arrive(to, true, hops+1)
			}
		}
	}
	for _, pe := range s.pes {
		for p := range pe.local {
			if p.Contains(k.S) {
				arrive(pe, false, 0)
				break
			}
		}
	}
	for _, n := range got {
		s.worst = max(s.worst, n)
	}
	return got
}

// quiet delivers everything and lets time pass until nothing changes.
func (s *mvSim) quiet() {
	for round := 0; ; round++ {
		busy := false
		for _, x := range s.pes {
			for _, y := range s.pes {
				if x != y {
					for _, m := range x.pending(y) {
						x.deliver(y, m)
						busy = true
					}
				}
			}
			x.settle()
			busy = x.m.pass(s.now) || busy
		}
		s.now = s.now.Add(time.Second)
		if !busy && round > 70 {
			return
		}
		if round > 400 {
			s.t.Fatal("the PEs do not come to rest")
		}
	}
}

func (s *mvSim) flow(i int) (sgKey, netip.Prefix) {
	if s.v6 {
		return sgKey{ip(fmt.Sprintf("2001:db8:%d::10", i)), ip(fmt.Sprintf("ff3e::%d", i+1))}, pfx(fmt.Sprintf("2001:db8:%d::/48", i))
	}
	return sgKey{ip(fmt.Sprintf("172.16.%d.10", i)), ip(fmt.Sprintf("232.1.1.%d", i+1))}, pfx(fmt.Sprintf("172.16.%d.0/24", i))
}

func TestMVPNFlow(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		s := newMVSim(t, 4, v6)
		k, p := s.flow(0)
		s.pes[0].reach(p, true)
		s.pes[1].member(k, true)
		s.pes[2].member(k, true)
		s.quiet()
		got := s.packet(k)
		if got[s.pes[1]] != 1 || got[s.pes[2]] != 1 || len(got) != 2 {
			t.Fatalf("copies %v", got)
		}
		if c := s.pes[0].dp.send[k]; len(c) != 2 { // the PE without a receiver gets nothing
			t.Errorf("sent to %d PEs", len(c))
		}
		// one more PE has the source: everybody goes to the higher address, without a loss
		// once its packets come
		s.pes[3].reach(p, true)
		s.quiet()
		for _, x := range s.pes[1:3] {
			if f := x.m.vrfs["RED"].fam[b2i(v6)].flows[k]; f.from.PE != s.pes[3].addr {
				t.Errorf("PE %s takes the flow from %s", x.addr, f.from.PE)
			}
		}
		if len(s.pes[0].dp.send) != 0 {
			t.Errorf("the PE left behind still sends")
		}
		if got = s.packet(k); got[s.pes[1]] != 1 || got[s.pes[2]] != 1 {
			t.Errorf("after the move: %v", got)
		}
		for _, x := range s.pes {
			x.member(k, false)
		}
		s.quiet()
		s.quiet()
		for _, x := range s.pes {
			for n, d := range x.b.dests {
				if isMVPN(n.Fam) && n.EVPN[0] != mvIntraASI && d.best != nil {
					t.Errorf("PE %s still has %s", x.addr, n)
				}
			}
			if len(x.dp.send)+len(x.dp.take)+len(x.dp.copies) != 0 || len(x.dp.labels) != 1 {
				t.Errorf("PE %s: left in the kernel: %+v", x.addr, x.dp)
			}
			x.m.Stop()
			if len(x.dp.labels) != 0 || x.p.core != nil {
				t.Errorf("PE %s: left after the stop: %v", x.addr, x.dp.labels)
			}
		}
	}
}

// While a flow moves, both PEs send. The receivers get what one of them sends, and lose
// nothing as long as the old one goes on.
func TestMVPNMoveWithoutLoss(t *testing.T) {
	s := newMVSim(t, 3, false)
	k, p := s.flow(0)
	s.pes[0].reach(p, true)
	s.pes[1].member(k, true)
	s.quiet()
	s.pes[2].reach(p, true)
	for step := 0; step < 100; step++ {
		for _, x := range s.pes {
			for _, y := range s.pes {
				if x != y {
					if l := x.pending(y); len(l) > 0 {
						x.deliver(y, l[0])
					}
				}
			}
			x.settle()
			x.m.pass(s.now)
			if got := s.packet(k); got[s.pes[1]] != 1 {
				t.Fatalf("step %d: %d copies", step, got[s.pes[1]])
			}
		}
		s.now = s.now.Add(50 * time.Millisecond)
	}
	if f := s.pes[1].m.vrfs["RED"].fam[0].flows[k]; f.from.PE != s.pes[2].addr {
		t.Errorf("still from %s", f.from.PE)
	}
}

// Random changes of sources, receivers and paths, with BGP's routes arriving in any order:
// no packet ever loops, goes back into the core or arrives twice; at rest every receiver
// that can be reached gets one copy.
func TestMVPNRandom(t *testing.T) {
	seeds, steps := 12, 150
	first := int64(1)
	if os.Getenv("LAB_FULL") != "" {
		seeds, steps = 100, 400
	}
	if v, err := strconv.Atoi(os.Getenv("MVPN_SEED")); err == nil {
		first, seeds = int64(v), 1
	}
	for seed := first; seed < first+int64(seeds); seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			r := rand.New(rand.NewSource(seed))
			s := newMVSim(t, 5, seed%2 == 0)
			const flows = 4
			pick := func() *mvSimPE { return s.pes[r.Intn(len(s.pes))] }
			for range 4 {
				for range steps {
					x, y := pick(), pick()
					k, p := s.flow(r.Intn(flows))
					switch r.Intn(12) {
					case 0:
						x.member(k, true)
					case 1:
						x.member(k, false)
					case 2:
						x.reach(p, true)
					case 3:
						x.reach(p, false)
					case 4:
						if x != y {
							x.down[y.addr] = r.Intn(3) == 0
							y.down[x.addr] = x.down[y.addr]
						}
					case 5, 6:
						x.m.pass(s.now)
					default:
						if x != y {
							if l := x.pending(y); len(l) > 0 {
								x.deliver(y, l[r.Intn(len(l))])
								x.settle()
							}
						}
					}
					s.now = s.now.Add(time.Duration(r.Intn(400)) * time.Millisecond)
					s.packet(k)
				}
				for _, x := range s.pes {
					clear(x.down)
				}
				s.quiet()
				for i := range flows {
					k, p := s.flow(i)
					somewhere := slices.ContainsFunc(s.pes, func(x *mvSimPE) bool { return x.local[p] })
					got := s.packet(k)
					for _, x := range s.pes {
						want := 0
						// a site that has the source itself gets it inside the site
						if slices.Contains(x.site.members, k) && somewhere && !x.local[p] {
							want = 1
						}
						if got[x] != want {
							t.Fatalf("flow %d, PE %s: %d copies, want %d", i, x.addr, got[x], want)
						}
					}
				}
			}
			if s.worst > 1 {
				t.Errorf("a receiver got %d copies of a packet", s.worst)
			}
		})
	}
}

// What a customer can put into the core's BGP has bounds.
func TestMVPNLimitsAndDamping(t *testing.T) {
	s := newMVSim(t, 2, false)
	pe := s.pes[1]
	pe.m.plan.VRFs[0].Fam[0].Joins = 20
	_, p := s.flow(0)
	s.pes[0].reach(p, true)
	own := func(typ byte) (n int) {
		for x, d := range pe.b.dests {
			if isMVPN(x.Fam) && x.EVPN[0] == typ && d.best != nil && d.best.src == nil {
				n++
			}
		}
		return n
	}
	key := func(i int) sgKey {
		return sgKey{ip("172.16.0.10"), netip.AddrFrom4([4]byte{232, 2, byte(i >> 8), byte(i)})}
	}
	for i := range 50 {
		pe.member(key(i), true)
	}
	s.quiet()
	if n := own(mvSourceC); n != 20 {
		t.Errorf("%d joins with a limit of 20", n)
	}
	before := pe.m.vrfs["RED"].fam[0].flows
	kept := map[sgKey]bool{}
	for k := range before {
		kept[k] = true
	}
	pe.member(sgKey{ip("172.16.0.10"), ip("232.0.0.1")}, true) // sorts first, comes last
	s.quiet()
	for k := range pe.m.vrfs["RED"].fam[0].flows {
		if !kept[k] {
			t.Errorf("%v took the place of a flow that was there", k)
		}
	}
	if st := pe.m.Status(); len(st.VRFs[0].Notes) == 0 {
		t.Error("the limit is not shown")
	}

	// a burst goes out over time
	pe.m.plan.VRFs[0].Fam[0].Joins = 3000
	for i := range 2000 {
		pe.site.members = append(pe.site.members, key(i+100))
	}
	pe.settle()
	pe.m.pass(s.now)
	pe.m.pass(s.now)
	if n := own(mvSourceC); n > mvBurst+20 {
		t.Errorf("%d joins at once", n)
	}
	pe.site.members = nil
	pe.settle()
	s.quiet()

	// a flow that comes and goes stops costing updates
	k := key(1)
	updates := 0
	was := own(mvSourceC) > 0
	for i := range 200 {
		pe.member(k, i%2 == 0)
		pe.m.pass(s.now)
		pe.m.pass(s.now) // PIM's answer
		s.now = s.now.Add(100 * time.Millisecond)
		if is := own(mvSourceC) > 0; is != was {
			updates, was = updates+1, is
		}
	}
	if updates > 12 {
		t.Errorf("%d updates for 200 changes in 20 seconds", updates)
	}
	pe.member(k, false)
	s.quiet()
	if own(mvSourceC) != 0 {
		t.Error("the join stays for good")
	}
}

// A source that a PE knows as rendezvous point is announced, and joined by the PEs that
// have receivers for any source of the group.
func TestMVPNActiveSources(t *testing.T) {
	s := newMVSim(t, 3, false)
	_, p := s.flow(0)
	k := sgKey{ip("172.16.0.10"), ip("239.1.1.1")}
	rp := []PIMRPConf{{Address: "10.9.9.9"}}
	for i, pe := range s.pes {
		pe.p.setConfig(&PIMConfig{RPs: rp})
		if i != 1 {
			pe.p.own = map[netip.Addr]bool{ip("10.9.9.9"): true} // anycast rendezvous point
		}
	}
	src, noRP, dst := s.pes[0], s.pes[1], s.pes[2]
	src.reach(p, true)
	src.p.getSG(k.S, k.G).regSeen = time.Now()
	dst.member(sgKey{G: k.G}, true)
	noRP.member(sgKey{G: k.G}, true)
	s.quiet()
	if !dst.p.sgs[k].spt {
		t.Error("the source is not joined")
	}
	for _, pe := range []*mvSimPE{dst, noRP} {
		if f := pe.m.vrfs["RED"].fam[0].flows[k]; f == nil || f.from.PE != src.addr {
			t.Errorf("PE %s: flow %+v", pe.addr, f)
		}
	}
	if !noRP.m.vrfs["RED"].fam[0].noRP || dst.m.vrfs["RED"].fam[0].noRP {
		t.Error("the note about a missing rendezvous point is on the wrong PE")
	}
}
