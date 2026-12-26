package main

import (
	"cmp"
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// mcRig is a set of VTEPs with hosts. The VTEPs' engines run on the rig's clock, their
// routes go through the wire encoding (mhRig), the hosts speak IGMPv3 or MLDv2, answer
// queries, and each frame of a segment's host takes one of its links.
type mcRig struct {
	*mhRig
	t     *testing.T
	rnd   *rand.Rand
	dps   map[string]*mcFake
	hosts []*mcHost
	plan  mcVNIPlan
	dead  map[string]bool // their daemons
	step  time.Duration   // of run; 0 is a second
	think time.Duration   // how long hosts take to answer a query
	later []mcAnswer
}

// mcAnswer is a query that a host has not answered yet.
type mcAnswer struct {
	at time.Time
	h  *mcHost
	q  *igmpMsg
}

type mcHost struct {
	name   string
	at     []string // "vtep/port"
	want   map[netip.Addr]mcSet
	v2     bool
	silent bool
}

// mcFake is the dataplane: what McApply said, and a kernel's bridge that knows perfectly
// what the hosts on its ordinary ports want.
type mcFake struct {
	*mhBridge
	r     *mcRig
	vtep  string
	st    map[uint32]mcState
	heard map[uint32]func(string, mcHeard)
	fail  error
	stall chan struct{}
	lease time.Time
}

func (d *mcFake) McListen(v mcDev, h func(string, mcHeard)) func() {
	d.heard[v.VNI] = h
	return func() {}
}
func (d *mcFake) McSend(v mcDev, port string, dst netip.Addr, b []byte) error {
	if h, ok := mcParseFrame(mcFrame(hwaddr("02:00:00:00:00:01"), dst, b)); ok && h.Msg.Type == igmpQuery {
		for _, x := range d.r.hosts {
			if slices.Contains(x.at, d.vtep+"/"+port) {
				if d.r.think > 0 {
					d.r.later = append(d.r.later, mcAnswer{d.r.clock.Add(d.r.think), x, h.Msg})
					continue
				}
				d.r.answer(x, h.Msg)
			}
		}
	}
	return nil
}
func (d *mcFake) McApply(st mcState) error {
	if d.stall != nil {
		<-d.stall
	}
	if d.fail != nil {
		return d.fail
	}
	d.st[st.VNI] = st
	return nil
}
func (d *mcFake) McLease(t time.Time) error { d.lease = t; return nil }
func (d *mcFake) McStop()                   {}

func newMcRig(t *testing.T, seed int64) *mcRig {
	r := &mcRig{t: t, rnd: rand.New(rand.NewSource(seed)), dps: map[string]*mcFake{}, plan: mcVNIPlan{Delay: mcDelayDef, Limit: 1000}, dead: map[string]bool{}}
	r.mhRig = newMHRig(t, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}, map[string]mhSegPlan{"10.0.0.1": {}, "10.0.0.2": {}})
	for a, n := range r.nodes {
		d := &mcFake{mhBridge: n.dp, r: r, vtep: a, st: map[uint32]mcState{}, heard: map[uint32]func(string, mcHeard){}}
		r.dps[a] = d
		x := n.e.mcast
		x.dp, x.log, x.writer.wait = d, discardLogger(), time.Second
		if a != "10.0.0.4" { // the last one does not support it
			x.plan = mcPlan{mhVNI: r.plan}
		}
		n.e.imets()
	}
	return r
}

// run lets time pass.
func (r *mcRig) run(d time.Duration) {
	step := cmp.Or(r.step, time.Second)
	for ; d > 0; d -= step {
		r.clock = r.clock.Add(step)
		r.later = slices.DeleteFunc(r.later, func(a mcAnswer) bool {
			if r.clock.Before(a.at) {
				return false
			}
			r.answer(a.h, a.q)
			return true
		})
		for i := 0; i < 5; i++ { // messages within the second
			for a, n := range r.nodes {
				if r.dead[a] {
					continue
				}
				n.e.mh.run()
				n.e.mcast.once()
				select {
				case <-n.e.mcast.imet:
					n.e.imets()
				default:
				}
			}
			r.sync()
		}
	}
}

func (r *mcRig) links(h *mcHost) (up []string) {
	for _, l := range h.at {
		a, p, _ := strings.Cut(l, "/")
		if r.nodes[a].up[p] && !(p == "po1" && r.nodes[a].held(a)) {
			up = append(up, l)
		}
	}
	return up
}

func (r *mcRig) say(h *mcHost, recs ...igmpRecord) {
	up := r.links(h)
	if len(up) == 0 || len(recs) == 0 {
		return
	}
	a, p, _ := strings.Cut(up[r.rnd.Intn(len(up))], "/")
	f := r.dps[a].heard[mhVNI]
	if f == nil || r.dead[a] {
		return
	}
	for _, rec := range recs {
		m := mcHeard{Src: ip("198.51.100.1"), Msg: &igmpMsg{Type: igmpReportV3, Records: []igmpRecord{rec}}}
		if rec.Group.Is6() {
			m.V6, m.Src = true, ip("fe80::1")
		} else if h.v2 {
			m.Msg = &igmpMsg{Type: igmpReportV2, Group: rec.Group}
			if rec.Type == igmpToInclude {
				m.Msg.Type = igmpLeave
			}
		}
		f(p, m)
	}
}

func mcRecord(g netip.Addr, s mcSet, change bool) igmpRecord {
	rec := igmpRecord{Type: igmpIsInclude, Group: g, Sources: slices.Collect(maps.Keys(s.in))}
	if s.star != 0 {
		rec.Type, rec.Sources = igmpIsExclude, slices.Collect(maps.Keys(s.ex))
	}
	if change {
		rec.Type += 2
	}
	return rec
}

func (r *mcRig) answer(h *mcHost, q *igmpMsg) {
	v6 := q.Group.Is6()
	for g, s := range h.want {
		if g.Is6() == v6 && (q.Group.IsUnspecified() || q.Group == g) {
			r.say(h, mcRecord(g, s, false))
		}
	}
}

func (r *mcRig) join(h *mcHost, g string, s mcSet) {
	a := ip(g)
	if s.empty() {
		delete(h.want, a)
	} else {
		h.want[a] = s
	}
	r.say(h, mcRecord(a, s, true))
}

func anySource() mcSet { return mcSet{star: mcV3 | mcExclude} }
func from(srcs ...string) mcSet {
	s := mcSet{in: map[netip.Addr]bool{}}
	for _, a := range srcs {
		s.in[ip(a)] = true
	}
	return s
}
func allBut(srcs ...string) mcSet {
	s := anySource()
	s.ex = map[netip.Addr]bool{}
	for _, a := range srcs {
		s.ex[ip(a)] = true
	}
	return s
}

// ports is what a bridge does with a frame of (src, g): from is the port it came in on, or
// "vxlan" with the VTEP that sent it.
func (r *mcRig) deliver(vtep, from, sender string, src, g netip.Addr, got map[string]int) {
	st := r.dps[vtep].st[mhVNI]
	for _, h := range r.hosts {
		for _, l := range r.links(h) {
			a, p, _ := strings.Cut(l, "/")
			if a != vtep || p == from {
				continue
			}
			if p == "po1" {
				// a segment's port: the designated forwarder, and local bias
				f, on := r.dps[vtep].filter[p]
				if on && from == "vxlan" && (!f.DF || slices.Contains(f.Peers, r.dps[vtep].marks[ip(sender)])) {
					continue
				}
				if keys, on := st.Joined[p]; on && st.Snoop && !slices.Contains(st.All, p) && !r.dead[vtep] &&
					!slices.Contains(keys, mcKey{Grp: g}) && !slices.Contains(keys, mcKey{g, src}) {
					continue
				}
			}
			got[h.name]++
		}
	}
}

// send is a packet from a host; it returns how often each host got it, and the VTEPs that
// did without need.
func (r *mcRig) send(vtep, port string, src, g netip.Addr) (got map[string]int, to []string) {
	got = map[string]int{}
	r.deliver(vtep, port, "", src, g, got)
	st := r.dps[vtep].st[mhVNI]
	if !st.Selective || r.dead[vtep] {
		for a := range r.nodes {
			if a != vtep && !r.off[a] && r.nodes[vtep].e.vnis[mhVNI].floods[ip(a)] > 0 {
				to = append(to, a)
			}
		}
	} else {
		l, ok := st.Entries[mcKey{g, src}]
		if !ok {
			if l, ok = st.Entries[mcKey{Grp: g}]; !ok {
				l = st.Rest[mcFam(g)]
			}
		}
		for _, a := range l {
			to = append(to, a.String())
		}
	}
	slices.Sort(to)
	for _, a := range to {
		r.deliver(a, "vxlan", vtep, src, g, got)
	}
	return got, to
}

func (r *mcRig) check(when string, exact bool) {
	r.t.Helper()
	if more := r.excess(when); exact && more != "" {
		r.t.Fatal(more)
	}
}

// excess fails when a host lacks a packet or gets one twice, and returns the first case of a
// VTEP that gets a group without need.
func (r *mcRig) excess(when string) (more string) {
	r.t.Helper()
	type origin struct{ vtep, port string }
	for _, o := range []origin{{"10.0.0.1", "s1"}, {"10.0.0.2", "po1"}, {"10.0.0.3", "s1"}, {"10.0.0.4", "s1"}} {
		if !r.nodes[o.vtep].up[o.port] || r.off[o.vtep] {
			continue
		}
		for _, g := range mcTestGroups {
			for _, src := range []string{"198.51.100.1", "198.51.100.2", "2001:db8::1"} {
				s := ip(src)
				if s.Is4() != g.Is4() {
					continue
				}
				got, to := r.send(o.vtep, o.port, s, g)
				need := map[string]bool{"10.0.0.4": true}
				for _, h := range r.hosts {
					up := r.links(h)
					if len(up) == 0 {
						continue
					}
					if slices.Contains(h.at, o.vtep+"/"+o.port) { // the sender's own port
						if h.want[g].wants(s) { // its segment asks the VTEPs all the same
							for _, l := range up {
								a, _, _ := strings.Cut(l, "/")
								need[a] = true
							}
						}
						continue
					}
					up = slices.DeleteFunc(slices.Clone(up), func(l string) bool { a, _, _ := strings.Cut(l, "/"); return r.off[a] })
					if len(up) == 0 {
						continue
					}
					wants := h.want[g].wants(s)
					if n := got[h.name]; n > 1 || wants && n != 1 {
						r.t.Fatalf("%s: (%s,%s) from %s/%s: %s got it %d times, to %v; hosts %s\nstate %+v", when, src, g, o.vtep, o.port, h.name, n, to, r.describe(), r.dps[o.vtep].st[mhVNI])
					}
					if wants {
						for _, l := range up {
							a, _, _ := strings.Cut(l, "/")
							need[a] = true
						}
					}
				}
				for _, a := range to {
					if more == "" && !need[a] && o.vtep != "10.0.0.4" {
						more = fmt.Sprintf("%s: (%s,%s) from %s goes to %s, where nobody wants it; hosts %s\n%s", when, src, g, o.vtep, a, r.describe(), r.dump(a))
					}
				}
			}
		}
	}
	return more
}

// dump is what a VTEP knows.
func (r *mcRig) dump(a string) string {
	v := r.nodes[a].e.mcast.vnis[mhVNI]
	if v == nil {
		return "off"
	}
	s := ""
	for n, p := range v.ports {
		s += fmt.Sprintf("port %q seg %v groups", n, v.segs[n])
		for g, x := range p.groups {
			s += fmt.Sprintf(" %v%+v", g, x.wants(g, r.clock))
		}
		s += fmt.Sprintf(" leaves %v linger %v synced %v\n", p.leaves, p.linger, v.syncedAll(p))
	}
	for n := range v.sent {
		s += n.String() + "\n"
	}
	return s
}

func (r *mcRig) describe() string {
	s := ""
	for _, h := range r.hosts {
		s += fmt.Sprintf("%s%v %v; ", h.name, h.at, h.want)
	}
	return s
}

var mcTestGroups = []netip.Addr{ip("239.1.1.1"), ip("232.1.1.2"), ip("ff0e::1")}

func (r *mcRig) addHosts() {
	seg := []string{"10.0.0.1/po1", "10.0.0.2/po1"}
	for _, h := range []*mcHost{
		{name: "both", at: seg}, {name: "both2", at: seg}, {name: "one", at: []string{"10.0.0.1/s1"}}, {name: "two", at: []string{"10.0.0.2/s1"}, v2: false},
		{name: "three", at: []string{"10.0.0.3/s1"}}, {name: "four", at: []string{"10.0.0.4/s1"}}} {
		h.want = map[netip.Addr]mcSet{}
		r.hosts = append(r.hosts, h)
	}
}

func (r *mcRig) host(name string) *mcHost {
	return r.hosts[slices.IndexFunc(r.hosts, func(h *mcHost) bool { return h.name == name })]
}

func TestMcastSelective(t *testing.T) {
	r := newMcRig(t, 1)
	r.addHosts()
	three, both := r.host("three"), r.host("both")
	r.run(2 * time.Second)
	r.join(three, "239.1.1.1", anySource())
	r.check("while learning", false)
	if r.dps["10.0.0.1"].st[mhVNI].Selective {
		t.Fatal("selective before the others can know of the hosts")
	}
	r.run(40 * time.Second)
	if !r.dps["10.0.0.1"].st[mhVNI].Selective {
		t.Fatal("not selective")
	}
	r.check("one receiver", true)
	r.join(both, "239.1.1.1", allBut("198.51.100.1"))
	r.run(2 * time.Second)
	r.check("a source is excluded", true)
	r.join(both, "232.1.1.2", from("198.51.100.2"))
	r.join(three, "ff0e::1", anySource())
	r.run(2 * time.Second)
	r.check("one source, and ipv6", true)
	r.join(three, "239.1.1.1", mcSet{})
	r.check("just after a leave", false)
	r.run(6 * time.Second)
	r.check("after a leave", true)
	r.join(both, "239.1.1.1", mcSet{})
	r.run(8 * time.Second)
	r.check("after a leave on the segment", true)
	r.run(600 * time.Second)
	r.check("later", true)
	for a := range r.nodes {
		for n := range r.nodes[a].e.bgp.dests {
			if len(n.EVPN) > 0 && n.EVPN[0] == evpnLeaveSync {
				t.Error("a leave is still announced")
			}
		}
	}
}

func TestMcastRandom(t *testing.T) {
	sets := []func() mcSet{func() mcSet { return mcSet{} }, func() mcSet { return mcSet{} }, anySource,
		func() mcSet { return from("198.51.100.1") }, func() mcSet { return from("198.51.100.1", "198.51.100.2") }, func() mcSet { return allBut("198.51.100.2") }}
	seeds := int64(20)
	if os.Getenv("LAB_FULL") != "" {
		seeds = 200
	}
	for seed := int64(1); seed <= seeds; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := newMcRig(t, seed)
			r.addHosts()
			r.host("three").v2 = seed%3 == 0
			r.run(45 * time.Second)
			for step := range 60 {
				what := ""
				switch k := r.rnd.Intn(12); {
				case k < 9:
					h := r.hosts[r.rnd.Intn(len(r.hosts))]
					g := mcTestGroups[r.rnd.Intn(len(mcTestGroups))]
					s := sets[r.rnd.Intn(len(sets))]()
					if (g.Is6() || h.v2) && !s.empty() {
						s = anySource()
					}
					r.join(h, g.String(), s)
					what = fmt.Sprint(h.name, " wants ", s, " of ", g)
				default:
					a := []string{"10.0.0.1", "10.0.0.2"}[r.rnd.Intn(2)]
					b := map[string]string{"10.0.0.1": "10.0.0.2", "10.0.0.2": "10.0.0.1"}[a]
					up := !r.nodes[a].up["po1"]
					if !up && !r.nodes[b].up["po1"] {
						continue
					}
					r.link(a, "po1", up)
					what = fmt.Sprint("link of ", a, " up: ", up)
				}
				if r.rnd.Intn(3) > 0 { // sometimes several at once
					r.run(20 * time.Second)
					what = fmt.Sprint("step ", step, " ", what)
					if r.excess(what) != "" {
						// a source that a host excludes in answer to a query goes on for the
						// membership time (RFC 3376 section 6.4.1), and no longer
						r.run(mcMembership + mcQueryEvery + 20*time.Second)
						r.check(what, true)
					}
				}
			}
		})
	}
}

// A VTEP of the segment fails: its hosts are asked at the other one, before what it had
// announced is forgotten.
func TestMcastSegmentVTEPFails(t *testing.T) {
	for _, dead := range []string{"10.0.0.1", "10.0.0.2"} {
		r := newMcRig(t, 3)
		r.addHosts()
		r.run(45 * time.Second)
		for _, g := range mcTestGroups {
			r.join(r.host("both"), g.String(), anySource())
		}
		r.run(5 * time.Second)
		r.check("before", true)
		r.off[dead], r.dead[dead] = true, true
		r.nodes[dead].up["po1"] = false
		r.sync()
		for i := range 30 {
			r.run(time.Second)
			r.check(fmt.Sprint(i, " s after the failure of ", dead), false)
		}
	}
}

// A host that leaves and joins again, and then the VTEP that heard it fails: the withdrawal of
// its join is not the end of that leave.
func TestMcastRejoinThenVTEPFails(t *testing.T) {
	for _, dead := range []string{"10.0.0.1", "10.0.0.2"} {
		for seed := int64(1); seed <= 12; seed++ {
			r := newMcRig(t, seed)
			r.addHosts()
			r.join(r.host("both"), "239.1.1.1", anySource())
			r.run(45 * time.Second)
			r.join(r.host("both"), "239.1.1.1", mcSet{})
			r.run(4 * time.Second)
			r.join(r.host("both"), "239.1.1.1", anySource())
			r.run(time.Duration(seed%4+1) * time.Second)
			r.check("joined again", false)
			r.step, r.think = 100*time.Millisecond, 2*time.Second
			r.off[dead], r.dead[dead] = true, true
			r.nodes[dead].up["po1"] = false
			r.sync()
			for i := range 100 {
				r.run(100 * time.Millisecond)
				r.check(fmt.Sprintf("seed %d, %d00 ms after the failure of %s", seed, i+1, dead), false)
			}
		}
	}
}

// The other VTEP of a segment does not have the feature, so it tells nobody what its hosts
// want; when it fails, they have not answered here yet.
func TestMcastOffThenVTEPFails(t *testing.T) {
	for _, off := range []string{"10.0.0.1", "10.0.0.2"} {
		for seed := int64(1); seed <= 12; seed++ {
			r := newMcRig(t, seed)
			r.addHosts()
			r.run(45 * time.Second)
			r.nodes[off].e.SetMcast(mcPlan{})
			r.run(20 * time.Second)
			r.join(r.host("both"), "239.1.1.1", anySource())
			r.run(time.Duration(seed%4+1) * 5 * time.Second)
			r.check("joined", false)
			r.step, r.think = 100*time.Millisecond, 2*time.Second
			r.off[off], r.dead[off] = true, true
			r.nodes[off].up["po1"] = false
			r.sync()
			for i := range 150 {
				r.run(100 * time.Millisecond)
				r.check(fmt.Sprintf("seed %d, %d00 ms after the failure of %s", seed, i+1, off), false)
			}
			r.run(15 * time.Second)
			r.check("later", true)
		}
	}
}

func TestMcastOnOff(t *testing.T) {
	for _, vtep := range []string{"10.0.0.3", "10.0.0.1", "10.0.0.2"} {
		for seed := int64(1); seed <= 4; seed++ { // which link of the segment carries a report
			testMcastOnOff(t, vtep, seed)
		}
	}
}

func testMcastOnOff(t *testing.T, vtep string, seed int64) {
	r := newMcRig(t, seed)
	r.addHosts()
	for _, h := range r.hosts {
		r.join(h, "239.1.1.1", anySource())
	}
	r.run(45 * time.Second)
	r.check("on", true)
	c := r.nodes[vtep].e
	c.SetMcast(mcPlan{})
	for i := range 20 {
		r.run(time.Second)
		r.check(fmt.Sprint(i, " s after it was turned off at ", vtep), false)
	}
	r.join(r.host("both"), "232.1.1.2", anySource()) // perhaps to the one that tells nobody
	r.join(r.host("both2"), "239.1.1.1", mcSet{})
	r.run(20 * time.Second)
	r.check("a join while it is off", false)
	if st := r.dps[vtep].st[mhVNI]; st.On {
		t.Error("the dataplane still has it")
	}
	for n := range c.bgp.dests {
		if len(n.EVPN) > 0 && isMcastRoute(n.EVPN[0]) && n.EVPN[0] == evpnSMET {
			if d := c.bgp.dests[n]; d.best != nil && d.best.src == nil {
				t.Error("a route is left")
			}
		}
	}
	for a := range r.nodes {
		delete(r.nodes[vtep].seen, a) // the instance asks for the routes again
	}
	c.SetMcast(mcPlan{mhVNI: r.plan})
	for i := range 60 {
		r.run(time.Second)
		r.check(fmt.Sprint(i, " s after it was turned on again"), i > 50)
	}
}

func TestMcastLimitsAndErrors(t *testing.T) {
	r := newMcRig(t, 5)
	r.addHosts()
	three := r.host("three")
	x := r.nodes["10.0.0.3"].e.mcast
	r.plan.Limit = 10
	x.plan = mcPlan{mhVNI: r.plan}
	r.run(45 * time.Second)
	for i := range 20 {
		r.join(three, fmt.Sprintf("239.2.0.%d", i+1), anySource())
	}
	r.join(three, "239.1.1.1", anySource())
	r.run(3 * time.Second)
	r.check("more groups than the limit", false)
	many := anySource()
	for i := range 21 {
		r.join(three, fmt.Sprintf("239.2.0.%d", i), mcSet{})
	}
	r.run(10 * time.Second)
	r.check("fewer again", false)
	if x.vnis[mhVNI].ports["s1"].over {
		t.Error("the port still gets every group")
	}
	// too many sources
	many = mcSet{in: map[netip.Addr]bool{}}
	for i := range mcMaxSources + 1 {
		many.in[netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})] = true
	}
	r.join(three, "239.1.1.1", many)
	r.run(3 * time.Second)
	r.check("many sources", false)

	// a dataplane that refuses: again later
	a := r.dps["10.0.0.1"]
	a.fail = errNotLinuxTest
	r.join(three, "232.1.1.2", anySource())
	r.run(2 * time.Second)
	if st := r.nodes["10.0.0.1"].e.mcast.vnis[mhVNI]; st.err == "" {
		t.Error("the refusal is not known")
	}
	a.fail = nil
	r.run(12 * time.Second)
	r.check("after the refusal", false)
	if st := r.nodes["10.0.0.1"].e.mcast.vnis[mhVNI]; st.err != "" {
		t.Error(st.err)
	}
}

// Without the feature, the ports of segments are the only thing that is set.
func TestMcastOffSegments(t *testing.T) {
	r := newMcRig(t, 6)
	r.addHosts()
	for a := range r.nodes {
		r.nodes[a].e.mcast.plan = mcPlan{}
	}
	r.run(3 * time.Second)
	for a, want := range map[string][]string{"10.0.0.1": {"po1"}, "10.0.0.3": nil} {
		if st, ok := r.dps[a].st[mhVNI]; !ok || st.On || !slices.Equal(st.Segs, want) {
			t.Errorf("%s: %+v", a, st)
		}
	}
	d := r.dps["10.0.0.1"]
	delete(d.st, mhVNI)
	r.run(30 * time.Second)
	if _, ok := d.st[mhVNI]; ok {
		t.Error("set again without a change")
	}
	r.link("10.0.0.1", "po1", false)
	r.link("10.0.0.1", "po1", true)
	r.run(10 * time.Second)
	d.fail = errNotLinuxTest
	r.link("10.0.0.1", "po1", false)
	r.run(2 * time.Second)
	d.fail = nil
	delete(d.st, mhVNI)
	r.run(12 * time.Second)
	if _, ok := d.st[mhVNI]; !ok {
		t.Error("not tried again")
	}
}

// A daemon that stood still floods until it knows the present.
func TestMcastLease(t *testing.T) {
	r := newMcRig(t, 6)
	r.addHosts()
	r.run(45 * time.Second)
	d := r.dps["10.0.0.1"]
	if left := d.lease.Sub(r.clock); left < mcLeaseFor-2*time.Second || left > mcLeaseFor {
		t.Fatalf("lease for %v", left)
	}
	old := d.lease
	r.dead["10.0.0.1"] = true
	r.run(30 * time.Second)
	r.dead["10.0.0.1"] = false
	r.run(2 * time.Second)
	if d.lease != old {
		t.Error("the lease was renewed at once")
	}
	r.run(6 * time.Second)
	if !d.lease.After(r.clock) || !d.st[mhVNI].Selective {
		t.Error("not selective again")
	}
}

// The kernel does not answer: hosts are still heard, routes still go out.
func TestMcastStuckKernel(t *testing.T) {
	r := newMcRig(t, 7)
	r.addHosts()
	r.run(45 * time.Second)
	x := r.nodes["10.0.0.3"].e.mcast
	x.writer.wait = 0
	d := r.dps["10.0.0.3"]
	d.stall = make(chan struct{})
	start := time.Now()
	r.join(r.host("four"), "239.1.1.1", anySource())
	for i := range 20 {
		r.join(r.host("three"), "239.1.1.1", []mcSet{anySource(), allBut("198.51.100.1")}[i%2])
		r.run(time.Second)
	}
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("the engine waited for the kernel: %v", took)
	}
	if !r.nodes["10.0.0.1"].e.mcast.vnis[mhVNI].dirty && len(r.nodes["10.0.0.1"].e.mcast.vnis[mhVNI].smets) == 0 {
		t.Error("the group was not announced")
	}
	close(d.stall)
	x.writer.flush()
}

// A router behind a port gets every group, and is told what the others want.
func TestMcastRouter(t *testing.T) {
	r := newMcRig(t, 8)
	r.addHosts()
	r.run(45 * time.Second)
	r.join(r.host("three"), "239.1.1.1", from("198.51.100.1"))
	r.run(time.Second)
	var told []*igmpMsg
	x := r.nodes["10.0.0.1"].e.mcast
	x.toRouter = func(_ string, v6 bool, b []byte) {
		if m, err := parseIGMP(b); err == nil && !v6 {
			told = append(told, m)
		}
	}
	x.hear(mhVNI, "", mcHeard{Src: ip("198.51.100.254"), PIM: true})
	r.run(2 * time.Second)
	if len(told) == 0 || told[0].Records[0].Group != ip("239.1.1.1") || !slices.Equal(told[0].Records[0].Sources, []netip.Addr{ip("198.51.100.1")}) {
		t.Fatalf("the router was told %+v", told)
	}
	if _, to := r.send("10.0.0.3", "s1", ip("198.51.100.7"), ip("239.7.7.7")); !slices.Equal(to, []string{"10.0.0.1", "10.0.0.4"}) {
		t.Errorf("a group nobody reported goes to %v, want the router", to)
	}
	told = nil
	r.join(r.host("three"), "239.1.1.1", mcSet{})
	r.run(6 * time.Second)
	if len(told) == 0 || told[len(told)-1].Records[0].Type != igmpToInclude || len(told[len(told)-1].Records[0].Sources) != 0 {
		t.Errorf("the router was not told of the end: %+v", told)
	}
	r.run(mcRouterAge)
	if _, to := r.send("10.0.0.3", "s1", ip("198.51.100.7"), ip("239.7.7.7")); !slices.Equal(to, []string{"10.0.0.4"}) {
		t.Errorf("without the router it goes to %v", to)
	}
}
