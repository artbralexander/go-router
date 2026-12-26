package main

import (
	"container/heap"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// ptpSim joins clocks into a network in simulated time: oscillators that run fast or slow,
// links with a delay per direction, jitter and queues, masters that lie.
type ptpSim struct {
	t     *testing.T
	at    int64 // true time, ns
	q     ptpSimQueue
	n     int
	rnd   *rand.Rand
	nodes []*ptpSimNode
	segs  []*ptpSimSeg
}

type ptpSimEvent struct {
	at int64
	n  int
	f  func()
}

type ptpSimQueue []ptpSimEvent

func (q ptpSimQueue) Len() int { return len(q) }
func (q ptpSimQueue) Less(i, j int) bool {
	return q[i].at < q[j].at || q[i].at == q[j].at && q[i].n < q[j].n
}
func (q ptpSimQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *ptpSimQueue) Push(x any)   { *q = append(*q, x.(ptpSimEvent)) }
func (q *ptpSimQueue) Pop() any     { o := *q; x := o[len(o)-1]; *q = o[:len(o)-1]; return x }

const ptpSimEpoch = int64(1_800_000_000) * 1e9 // some day in 2027

func newPTPSim(t *testing.T) *ptpSim {
	return &ptpSim{t: t, at: ptpSimEpoch, rnd: rand.New(rand.NewPCG(1, 2))}
}

func (s *ptpSim) after(d int64, f func()) {
	s.n++
	heap.Push(&s.q, ptpSimEvent{s.at + max(d, 0), s.n, f})
}

func (s *ptpSim) now() time.Time { return time.Unix(0, s.at) }

func (s *ptpSim) run(d time.Duration) {
	end := s.at + int64(d)
	for len(s.q) > 0 && s.q[0].at <= end {
		x := heap.Pop(&s.q).(ptpSimEvent)
		s.at = x.at
		x.f()
	}
	s.at = end
}

// ptpSimClock is an oscillator that is osc ppb too fast.
type ptpSimClock struct {
	s         *ptpSim
	phase     float64 // ns away from the true time at last
	last      int64
	osc, freq float64
	steps     int
	worst     float64 // the largest rate that was set
	fail      bool
}

func (c *ptpSimClock) off() float64 {
	c.phase += float64(c.s.at-c.last) * (c.osc + c.freq) / 1e9
	c.last = c.s.at
	return c.phase
}
func (c *ptpSimClock) read() int64 { return c.s.at + int64(c.off()) }
func (c *ptpSimClock) Step(d float64) error {
	if c.fail {
		return fmt.Errorf("not permitted")
	}
	c.off()
	c.phase += d
	c.steps++
	return nil
}
func (c *ptpSimClock) Freq(p float64) error {
	if c.fail {
		return fmt.Errorf("not permitted")
	}
	c.off()
	c.freq = p
	c.worst = max(c.worst, math.Abs(p))
	return nil
}
func (c *ptpSimClock) MaxPPB() float64 { return 1e6 }

type ptpSimNode struct {
	s     *ptpSim
	name  string
	e     *ptpEngine
	clk   *ptpSimClock
	tb    *ptpTimebase
	links []*ptpSimSeg
	down  bool
	onOne bool // sends one-step Syncs, as some hardware does
	addr  netip.Addr
	timer int
}

type ptpSimSeg struct {
	members []*ptpSimNode
	ports   []int
	delay   int64
	extra   map[*ptpSimNode]int64 // asymmetry: more delay for what this node sends
	jitter  float64               // ns, exponentially distributed
	cut     bool
	spike   int64 // the next message is held up for so long
	log     func(m *ptpMsg, from *ptpSimNode)
}

func ptpSimPort(role ptpRole) ptpPortCfg {
	return ptpPortCfg{Role: role, LocalPrio: 128, Announce: 1, Timeout: 3}
}

func ptpSimCfg() ptpClockCfg {
	return ptpClockCfg{Priority1: 128, Priority2: 128, LocalPrio: 128, UTC: 37, Persist: 300 * time.Second}
}

func (s *ptpSim) node(name string, cfg ptpClockCfg, class ptpServoClass, utc bool, ports ...ptpPortCfg) *ptpSimNode {
	n := &ptpSimNode{s: s, name: name, clk: &ptpSimClock{s: s, last: s.at}, addr: netip.AddrFrom4([4]byte{10, 0, 0, byte(len(s.nodes) + 1)})}
	if utc { // the system clock: 37 s behind PTP time
		n.clk.phase = -37e9
	}
	n.tb = &ptpTimebase{Name: name, UTC: utc, Disc: newPTPDisc(n.clk, class)}
	n.e = newPTPEngine(ptpClockID{2, 0, 0, 0xff, 0xfe, 0, 0, byte(len(s.nodes) + 1)}, cfg, n)
	n.e.rnd = s.rnd.Float64
	n.links = make([]*ptpSimSeg, len(ports))
	for i, p := range ports {
		n.e.addPort(fmt.Sprint("p", i+1), p, n.tb)
	}
	s.nodes = append(s.nodes, n)
	return n
}

// link joins ports, given as node and port number from 0.
func (s *ptpSim) link(delay time.Duration, jitter float64, np ...any) *ptpSimSeg {
	g := &ptpSimSeg{delay: int64(delay), jitter: jitter, extra: map[*ptpSimNode]int64{}}
	for i := 0; i < len(np); i += 2 {
		n, p := np[i].(*ptpSimNode), np[i+1].(int)
		g.members, g.ports = append(g.members, n), append(g.ports, p)
		n.links[p] = g
	}
	s.segs = append(s.segs, g)
	return g
}

func (s *ptpSim) start() {
	for _, n := range s.nodes {
		for i := range n.e.ports {
			n.e.setUp(i, true, n.tb, s.now())
		}
		n.tick()
	}
}

func (n *ptpSimNode) tick() {
	n.timer++
	if n.down {
		return
	}
	id, d := n.timer, n.e.tick(n.s.now()).Sub(n.s.now())
	n.s.after(int64(d), func() {
		if id == n.timer {
			n.tick()
		}
	})
}

func (n *ptpSimNode) send(port int, m *ptpMsg, to netip.Addr) {
	s, g := n.s, n.links[port]
	if g == nil || n.down {
		return
	}
	s.after(20_000+s.rnd.Int64N(30_000), func() { // the message leaves
		raw := n.clk.read()
		if m.Type == ptpSync && n.onOne {
			m.Flags &^= ptpFlagTwoStep
			m.Time = n.e.ptp(n.e.ports[port], raw)
		} else if ptpIsEvent(m.Type) {
			s.after(5_000+s.rnd.Int64N(20_000), func() {
				if !n.down {
					n.e.sent(port, m.Type, m.Seq, to, raw, s.now())
					n.tick()
				}
			})
		}
		if g.log != nil {
			g.log(m, n)
		}
		if g.cut {
			return
		}
		b := m.pack()
		if len(b) < 44 {
			s.t.Errorf("%s sends %d octets", ptpTypeNames[m.Type], len(b))
		}
		hold := g.spike
		g.spike = 0
		for i, r := range g.members {
			if r == n || to.IsValid() && r.addr != to {
				continue
			}
			d := g.delay + g.extra[n] + hold + int64(s.rnd.ExpFloat64()*g.jitter)
			s.after(d, func() {
				if raw := r.clk.read(); !r.down {
					r.e.input(g.ports[i], b, raw, true, n.addr, s.now())
					r.tick()
				}
			})
		}
	})
}

// between is how far two clocks are apart, in ns of PTP time.
func ptpBetween(a, b *ptpSimNode) float64 {
	t := func(n *ptpSimNode) float64 {
		if n.tb.UTC {
			return n.clk.off() + float64(n.e.utc)*1e9
		}
		return n.clk.off()
	}
	return t(a) - t(b)
}

func (s *ptpSim) near(what string, a, b *ptpSimNode, limit float64) {
	s.t.Helper()
	if d := ptpBetween(a, b); math.Abs(d) > limit {
		s.t.Errorf("%s: %s is %s from %s, want at most %s (state %s %s, freq %.0f ppb)", what, a.name, ptpDuration(d), b.name, ptpDuration(limit),
			a.tb.Disc.state, a.tb.Disc.why, a.clk.freq)
	}
}

func (n *ptpSimNode) states() string {
	var o []string
	for _, p := range n.e.ports {
		o = append(o, p.state.String())
	}
	return strings.Join(o, " ")
}

func (s *ptpSim) want(n *ptpSimNode, states string) {
	s.t.Helper()
	if got := n.states(); got != states {
		s.t.Errorf("%s: ports %s, want %s", n.name, got, states)
	}
}

func ptpGood(pri uint8) ptpClockCfg { c := ptpSimCfg(); c.Priority1 = pri; return c }

func TestPTPSimLocks(t *testing.T) {
	for _, c := range []struct {
		name   string
		class  ptpServoClass
		utc    bool
		p2p    bool
		one    bool
		sync   int8
		jitter float64
		limit  float64
	}{
		{"hardware", ptpServoHW, false, false, false, 0, 20, 200},
		{"hardware-16-a-second", ptpServoHW, false, false, false, -4, 20, 100},
		{"hardware-p2p", ptpServoHW, false, true, false, -3, 20, 100},
		{"one-step", ptpServoHW, false, false, true, 0, 20, 200},
		{"software", ptpServoSW, true, false, false, 0, 30_000, 100_000},
		{"software-p2p-one-step", ptpServoSW, true, true, true, 0, 30_000, 100_000},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newPTPSim(t)
			pc := ptpSimPort(ptpDynamic)
			pc.P2P, pc.Sync, pc.DelayReq = c.p2p, c.sync, c.sync
			m, sl := s.node("master", ptpGood(10), c.class, c.utc, pc), s.node("slave", ptpGood(128), c.class, c.utc, pc)
			m.onOne = c.one
			m.clk.osc, sl.clk.osc = 5_000, -40_000 // 45 ppm apart
			sl.clk.phase += 3.2e9
			s.link(5*time.Microsecond, c.jitter, m, 0, sl, 0)
			s.start()
			s.run(5 * time.Minute)
			s.want(m, "Master")
			s.want(sl, "Slave")
			for range 20 {
				s.run(3 * time.Second)
				s.near("locked", sl, m, c.limit)
			}
			if sl.clk.steps != 1 {
				t.Errorf("%d steps", sl.clk.steps)
			}
			if d := sl.e.ports[0].delay; math.Abs(d-5000) > 5*c.jitter+100 {
				t.Errorf("delay %.0f ns", d)
			}
		})
	}
}

// A path that is longer one way shifts the time by half of it; delay-asymmetry takes it out.
func TestPTPSimAsymmetry(t *testing.T) {
	for _, set := range []float64{0, 1000} {
		s := newPTPSim(t)
		pc := ptpSimPort(ptpDynamic)
		m := s.node("master", ptpGood(10), ptpServoHW, false, pc)
		pc.Asymmetry = set
		sl := s.node("slave", ptpGood(128), ptpServoHW, false, pc)
		s.link(5*time.Microsecond, 1, m, 0, sl, 0).extra[m] = 2000
		s.start()
		s.run(3 * time.Minute)
		if d := ptpBetween(sl, m); math.Abs(d-(set-1000)) > 60 {
			t.Errorf("asymmetry %v: %f ns", set, d)
		}
	}
}

// Four clocks on a LAN: the best is the master; when it goes the next one, and back.
func TestPTPSimElection(t *testing.T) {
	s := newPTPSim(t)
	var n []*ptpSimNode
	var np []any
	for i, pri := range []uint8{128, 20, 128, 10} {
		n = append(n, s.node(fmt.Sprint("n", i+1), ptpGood(pri), ptpServoHW, false, ptpSimPort(ptpDynamic)))
		n[i].clk.osc = float64(i * 7000)
		np = append(np, n[i], 0)
	}
	s.link(2*time.Microsecond, 10, np...)
	s.start()
	s.run(2 * time.Minute)
	s.want(n[3], "Master")
	for _, x := range n[:3] {
		s.want(x, "Slave")
		s.near("n4 leads", x, n[3], 300)
	}
	n[3].down = true
	s.run(2 * time.Minute)
	s.want(n[1], "Master")
	s.want(n[0], "Slave")
	s.near("n2 leads", n[0], n[1], 300)
	s.near("the others go on from the time they had", n[1], n[3], 3e6)
	n[3].down = false
	n[3].tick()
	s.run(2 * time.Minute)
	s.want(n[3], "Master")
	s.want(n[1], "Slave")
	s.near("n4 is back", n[1], n[3], 300)
	for _, x := range n[:3] {
		if x.clk.steps > 1 {
			t.Errorf("%s: %d steps", x.name, x.clk.steps)
		}
	}
}

// A chain of boundary clocks, and a ring of them: no loop, everybody has the time.
func TestPTPSimBoundary(t *testing.T) {
	for _, telecom := range []bool{false, true} {
		t.Run(fmt.Sprint("telecom=", telecom), func(t *testing.T) {
			s := newPTPSim(t)
			dyn := ptpSimPort(ptpDynamic)
			if telecom {
				dyn.Telecom, dyn.Announce, dyn.Sync, dyn.DelayReq = true, -3, -4, -4
			}
			gm := s.node("gm", ptpGood(10), ptpServoHW, false, dyn)
			if telecom {
				gm.e.cfg.LocalPrio = 1
			}
			var b []*ptpSimNode
			for i := range 4 {
				b = append(b, s.node(fmt.Sprint("b", i+1), ptpGood(128), ptpServoHW, false, dyn, dyn, dyn))
				b[i].clk.osc, b[i].clk.phase = float64(i*9000-15000), float64(i)*7e8
			}
			slave := s.node("slave", ptpGood(255), ptpServoHW, false, ptpSimPort(ptpSlaveOnly))
			slave.e.ports[0].Telecom, slave.e.ports[0].Announce = telecom, dyn.Announce
			s.link(time.Microsecond, 5, gm, 0, b[0], 2)
			ring := s.link(time.Microsecond, 5, b[0], 0, b[1], 1)
			s.link(time.Microsecond, 5, b[1], 0, b[2], 1)
			s.link(time.Microsecond, 5, b[2], 0, b[3], 1)
			s.link(time.Microsecond, 5, b[3], 0, b[0], 1)
			s.link(time.Microsecond, 5, b[2], 2, slave, 0)
			s.start()
			check := func(what string, n ...*ptpSimNode) {
				t.Helper()
				passive := 0
				for _, x := range n {
					s.near(what, x, gm, 1000)
					if x.e.parent == nil || x.e.parent.ds.GM != gm.e.id {
						t.Errorf("%s: %s does not follow the grandmaster (%s)", what, x.name, x.states())
					}
					passive += strings.Count(x.states(), "Passive")
				}
				if passive != 1 && !ring.cut {
					t.Errorf("%s: %d passive ports in the ring", what, passive)
				}
			}
			s.run(6 * time.Minute)
			check("ring", append(b, slave)...)
			steps := map[*ptpSimNode]int{}
			for _, x := range append(b, slave) {
				if steps[x] = x.clk.steps; x.clk.steps > 2 { // a neighbor that starts up, then the grandmaster
					t.Errorf("%s: %d steps", x.name, x.clk.steps)
				}
			}
			ring.cut = true
			s.run(4 * time.Minute)
			check("ring is cut", append(b, slave)...)
			ring.cut = false
			s.run(4 * time.Minute)
			check("ring again", append(b, slave)...)
			for _, x := range append(b, slave) {
				if x.clk.steps != steps[x] {
					t.Errorf("%s: stepped again", x.name)
				}
			}
		})
	}
}

// ptpSimPair is a locked slave, and a second master that would take over from the first.
func ptpSimPair(t *testing.T) (s *ptpSim, m, m2, sl *ptpSimNode) {
	s = newPTPSim(t)
	m, m2 = s.node("master", ptpGood(10), ptpServoHW, false, ptpSimPort(ptpMasterOnly)), s.node("second", ptpGood(20), ptpServoHW, false, ptpSimPort(ptpMasterOnly))
	sl = s.node("slave", ptpGood(128), ptpServoHW, false, ptpSimPort(ptpSlaveOnly))
	m.clk.osc, sl.clk.osc = 1000, -20_000
	s.link(5*time.Microsecond, 20, m, 0, m2, 0, sl, 0)
	return s, m, m2, sl
}

// The master's time jumps, forward or back in time: the slave keeps its own, slowly drifting
// time, says so, and takes the new one only when the operator accepts it.
func TestPTPSimMasterJumps(t *testing.T) {
	for _, jump := range []float64{5e9, -5e9, -3600e9, 86400e9} {
		t.Run(ptpDuration(jump), func(t *testing.T) {
			s, m, m2, sl := ptpSimPair(t)
			m2.down = true
			s.start()
			s.run(3 * time.Minute)
			s.near("before", sl, m, 300)
			steps := sl.clk.steps
			m.clk.phase += jump
			s.run(10 * time.Minute)
			if d := ptpBetween(sl, m) + jump; math.Abs(d) > 1e6 {
				t.Errorf("it moved by %s", ptpDuration(d))
			}
			d := sl.tb.Disc
			if d.state != ptpHoldover || !strings.Contains(d.why, "not followed") || d.Refused != 1 || sl.clk.steps != steps {
				t.Errorf("state %s, %q, refused %d, steps %d", d.state, d.why, d.Refused, sl.clk.steps)
			}
			if jump == 5e9 { // it comes back by itself
				m.clk.phase -= jump
			} else {
				d.force = true
			}
			s.run(3 * time.Minute)
			s.near("after", sl, m, 300)
			if want := steps + map[bool]int{true: 0, false: 1}[jump == 5e9]; sl.clk.steps != want || d.force || d.state != ptpLocked {
				t.Errorf("%d steps, want %d; force %v, state %s", sl.clk.steps, want, d.force, d.state)
			}
		})
	}
}

// Two masters that disagree by seconds: whichever is chosen first stays the time; the other
// one's is refused, also when the choice goes back and forth.
func TestPTPSimMastersDisagree(t *testing.T) {
	s, m, m2, sl := ptpSimPair(t)
	m.e.cfg.Class, m2.e.cfg.Class = 6, 6
	m2.clk.phase = 5e9
	s.start()
	s.run(3 * time.Minute)
	s.near("the better one", sl, m, 300)
	for i := range 4 {
		m.down = i%2 == 0
		if !m.down {
			m.tick()
		}
		s.run(2 * time.Minute)
		s.near(fmt.Sprint("round ", i), sl, m, 1e6)
	}
	if sl.clk.steps != 1 {
		t.Errorf("%d steps", sl.clk.steps)
	}
	if sl.tb.Disc.state != ptpLocked {
		t.Errorf("not locked to the first one again: %s %s", sl.tb.Disc.state, sl.tb.Disc.why)
	}
}

// A clock that started with a master nobody has set takes the time of a real one, once.
func TestPTPSimRealMasterComesLater(t *testing.T) {
	s, m, m2, sl := ptpSimPair(t)
	m.e.cfg.Class, m.down, m2.clk.phase = 6, true, 5e9
	s.start()
	s.run(20 * time.Minute)
	s.near("the free running one", sl, m2, 300)
	m.down = false
	m.tick()
	s.run(3 * time.Minute)
	s.near("the real one", sl, m, 300)
	m.down = true // the other one's time does not come back
	s.run(5 * time.Minute)
	s.near("alone", sl, m, 1e6)
	if sl.clk.steps != 2 {
		t.Errorf("%d steps", sl.clk.steps)
	}
}

// A small jump is slewed, never faster than the limit; a single held up message is ignored.
func TestPTPSimSlewAndSpike(t *testing.T) {
	s, m, _, sl := ptpSimPair(t)
	s.start()
	s.run(3 * time.Minute)
	g := s.segs[0]
	for range 5 {
		g.spike = 300_000 // 300 us in a queue
		s.run(5 * time.Second)
		s.near("spike", sl, m, 5000)
	}
	sl.clk.worst = 0
	m.clk.phase += 50e6
	s.run(20 * time.Second)
	if d := ptpBetween(sl, m); d > -30e6 {
		t.Errorf("50 ms corrected to %s in 20 s", ptpDuration(d))
	}
	s.run(5 * time.Minute)
	s.near("after 50 ms", sl, m, 300)
	if sl.clk.worst > ptpSlewMax || sl.clk.steps != 1 {
		t.Errorf("rate %f ppb, steps %d", sl.clk.worst, sl.clk.steps)
	}
}

// The master is gone, or sends Announce but no Sync: the frequency is kept, and after the
// persist time the clock is nobody's any more.
func TestPTPSimMasterLost(t *testing.T) {
	s, m, m2, sl := ptpSimPair(t)
	m2.down = true
	s.start()
	s.run(5 * time.Minute)
	m.down = true
	s.run(2 * time.Minute)
	if st := sl.tb.Disc.state; st != ptpHoldover {
		t.Errorf("state %s", st)
	}
	s.near("two minutes later", sl, m, 50_000)
	s.run(5 * time.Minute)
	if st := sl.tb.Disc.state; st != ptpFree {
		t.Errorf("state %s", st)
	}
	m.down = false
	m.tick()
	s.run(3 * time.Minute)
	s.near("back", sl, m, 300)
	if sl.clk.steps != 1 {
		t.Errorf("%d steps", sl.clk.steps)
	}
	m.e.mu.Lock()
	m.e.ports[0].Sync = 7 // one in 128 seconds
	m.e.ports[0].nextSync = s.now().Add(time.Hour)
	m.e.mu.Unlock()
	s.run(90 * time.Second) // the last Follow_Up may have told the new interval already
	if d := sl.tb.Disc; d.state != ptpHoldover || !strings.Contains(d.why, "no Sync") {
		t.Errorf("no Sync: %s %q", d.state, d.why)
	}
}

// The step rests on all samples since the master was heard, not on the last one: packets that were
// held up do not decide it.
func TestPTPLine(t *testing.T) {
	var p [][2]float64
	for i := range 40 {
		x := float64(i) / 8
		p = append(p, [2]float64{x, 5e9 + 40_000*x + float64(i%3)*1000})
	}
	for _, i := range []int{0, 7, 19, 38, 39} {
		p[i][1] += 30e6
	}
	slope, last, spread := ptpLine(p)
	if end := 5e9 + 40_000*39.0/8; math.Abs(slope-40_000) > 1500 || math.Abs(last-end) > 5000 || spread < 1e6 {
		t.Errorf("slope %.0f, last %.0f (want %.0f), spread %.0f", slope, last, end, spread)
	}
	many := make([][2]float64, 5000)
	for i := range many {
		many[i] = [2]float64{float64(i), 7 * float64(i)}
	}
	if slope, last, spread := ptpLine(many); slope != 7 || last != 7*4999 || spread != 0 {
		t.Error(slope, last, spread)
	}
	if slope, last, _ := ptpLine([][2]float64{{0, 3}}); slope != 0 || last != 3 {
		t.Error(slope, last)
	}
}

// With noisy time stamps the frequency of the moment is worth little: a clock on its own runs at
// the mean of the last minutes.
func TestPTPSimNoisyHoldover(t *testing.T) {
	for seed := range uint64(8) {
		s := newPTPSim(t)
		s.rnd = rand.New(rand.NewPCG(seed, 7))
		pc := ptpSimPort(ptpDynamic)
		pc.Sync, pc.DelayReq = -3, -3
		m, sl := s.node("master", ptpGood(10), ptpServoSW, true, pc), s.node("slave", ptpGood(128), ptpServoSW, true, pc)
		m.clk.osc, sl.clk.osc = 5_000, -40_000
		sl.clk.phase += 3.2e9
		g := s.link(50*time.Microsecond, 300_000, m, 0, sl, 0)
		s.start()
		for range 96 { // a packet is held up for long now and then
			s.run(5 * time.Second)
			g.spike = 30e6
		}
		s.near(fmt.Sprint("seed ", seed, ": noisy"), sl, m, 1_000_000)
		moment := sl.tb.Disc.base
		m.down = true
		s.run(20 * time.Second)
		was := ptpBetween(sl, m)
		s.run(time.Minute)
		if d := math.Abs(ptpBetween(sl, m) - was); d > 300_000 {
			t.Errorf("seed %d: %s after a minute alone (%.0f ppb, before %.0f, right is 45000)", seed, ptpDuration(d), sl.clk.freq, moment)
		}
		m.down = false
		m.tick()
		s.run(20 * time.Second)
		s.near(fmt.Sprint("seed ", seed, ": the master is back"), sl, m, 1_000_000)
	}
}

// A clock that must not be changed is measured, and a boundary clock with such a clock never
// claims its master's time.
func TestPTPSimMeasuresOnly(t *testing.T) {
	s := newPTPSim(t)
	m := s.node("master", ptpGood(10), ptpServoSW, true, ptpSimPort(ptpDynamic))
	b := s.node("boundary", ptpGood(128), ptpServoSW, true, ptpSimPort(ptpSlaveOnly), ptpSimPort(ptpMasterOnly))
	b.clk.phase += 2e6
	allowed := false
	b.tb.Disc.allow = func(float64, time.Duration) string {
		if allowed {
			return ""
		}
		return "clock protocol ptp is not configured"
	}
	s.link(5*time.Microsecond, 100, m, 0, b, 0)
	var last *ptpMsg
	down := s.link(5*time.Microsecond, 100, b, 1)
	down.log = func(m *ptpMsg, _ *ptpSimNode) {
		if m.Type == ptpAnnounce {
			last = m
		}
	}
	s.start()
	s.run(2 * time.Minute)
	d := b.tb.Disc
	if d.state != ptpMeasuring || math.Abs(d.offset-2e6) > 5000 || b.clk.steps != 0 || b.clk.freq != 0 {
		t.Errorf("%s offset %f, steps %d freq %f", d.state, d.offset, b.clk.steps, b.clk.freq)
	}
	if last == nil || last.GM != b.e.id || last.StepsRemoved != 0 || last.Quality.Class != ptpClassOwn {
		t.Errorf("announces %+v", last)
	}
	allowed = true
	s.run(5 * time.Minute)
	s.near("allowed", b, m, 50_000)
	if last.GM != m.e.id || last.StepsRemoved != 1 || last.Priority1 != 10 || last.UTCOffset != 37 {
		t.Errorf("announces %+v", last)
	}
	b.clk.fail = true
	s.run(10 * time.Second)
	if d.err == "" {
		t.Error("a clock that cannot be set is not reported")
	}
}

// Unicast: only configured addresses are heard and answered.
func TestPTPSimUnicast(t *testing.T) {
	s := newPTPSim(t)
	mc, sc := ptpSimPort(ptpMasterOnly), ptpSimPort(ptpSlaveOnly)
	mc.Unicast, sc.Unicast = true, true
	m, m2 := s.node("m1", ptpGood(10), ptpServoHW, false, mc), s.node("m2", ptpGood(5), ptpServoHW, false, mc)
	sl, stranger := s.node("slave", ptpGood(128), ptpServoHW, false, sc), s.node("stranger", ptpGood(128), ptpServoHW, false, sc)
	for _, x := range []*ptpSimNode{m, m2} {
		x.e.ports[0].Dests = []netip.Addr{sl.addr}
		stranger.e.ports[0].Sources = append(stranger.e.ports[0].Sources, ptpSource{Addr: x.addr})
	}
	sl.e.ports[0].Sources = []ptpSource{{m.addr, 2}, {m2.addr, 0}}
	g := s.link(5*time.Microsecond, 10, m, 0, m2, 0, sl, 0, stranger, 0)
	g.log = func(x *ptpMsg, from *ptpSimNode) {
		if x.Flags&ptpFlagUnicast == 0 {
			t.Errorf("%s sends a multicast %s", from.name, ptpTypeNames[x.Type])
		}
	}
	s.start()
	s.run(3 * time.Minute)
	if sl.e.parent == nil || sl.e.parent.from != m.addr {
		t.Fatal("the source with the higher priority is not the parent")
	}
	s.near("unicast", sl, m, 300)
	if len(stranger.e.ports[0].foreign) != 0 || stranger.clk.steps != 0 {
		t.Error("a slave that is no destination was served")
	}
	m.down = true
	s.run(3 * time.Minute)
	if sl.e.parent == nil || sl.e.parent.from != m2.addr {
		t.Error("the other source did not take over")
	}
}

// A clock with two answering neighbors has no peer delay: nothing is steered by a guess.
func TestPTPSimTwoPeers(t *testing.T) {
	s := newPTPSim(t)
	pc := ptpSimPort(ptpDynamic)
	pc.P2P = true
	m, x, sl := s.node("m", ptpGood(10), ptpServoHW, false, pc), s.node("x", ptpGood(200), ptpServoHW, false, pc), s.node("s", ptpGood(128), ptpServoHW, false, pc)
	s.link(5*time.Microsecond, 10, m, 0, x, 0, sl, 0)
	s.start()
	s.run(2 * time.Minute)
	p := sl.e.ports[0]
	if p.peers.IsZero() || len(p.delays) != 0 || sl.clk.steps != 0 {
		t.Errorf("delays %v, steps %d", p.delays, sl.clk.steps)
	}
	x.down = true
	s.run(3 * time.Minute)
	s.near("one neighbor", sl, m, 300)
}

// Whatever messages arrive, the engine neither fails nor grows, and a flood of clocks does not
// push out the master in use.
func TestPTPSimFlood(t *testing.T) {
	s, m, m2, sl := ptpSimPair(t)
	m2.down = true
	s.start()
	s.run(3 * time.Minute)
	port := sl.e.ports[0]
	types := []uint8{ptpSync, ptpDelayReq, ptpPdelayReq, ptpPdelayResp, ptpFollowUp, ptpDelayResp, ptpPdelayRespFU, ptpAnnounce, ptpSignaling, ptpManagement}
	for i := range 20_000 {
		x := &ptpMsg{Type: types[s.rnd.IntN(len(types))], Flags: uint16(s.rnd.Uint32()), Seq: uint16(s.rnd.Uint32()), Interval: int8(s.rnd.Uint32()),
			Correction: s.rnd.Int64(), Time: s.rnd.Int64N(ptpMaxSeconds * 1e9), Priority1: uint8(s.rnd.IntN(200) + 20), Quality: ptpQuality{uint8(s.rnd.Uint32()), 0, 0},
			StepsRemoved: uint16(s.rnd.IntN(300)), Req: port.id}
		s.rnd.Uint64()
		x.Source = ptpPortID{ptpClockID{9, byte(i), byte(i >> 8)}, uint16(i)}
		x.GM = x.Source.Clock
		if i%10 == 0 { // answers in the master's name
			x.Source = m.e.ports[0].id
			if x.Type == ptpAnnounce || x.Type == ptpSync || x.Type == ptpFollowUp {
				continue
			}
		}
		b := x.pack()
		if i%7 == 0 {
			b[s.rnd.IntN(len(b))] ^= byte(s.rnd.Uint32())
		}
		sl.e.input(0, b, sl.clk.read(), i%5 != 0, netip.Addr{}, s.now())
		m.e.input(0, b, m.clk.read(), i%5 != 0, netip.Addr{}, s.now())
		if len(port.foreign) > ptpMaxForeign || len(port.tx) > ptpMaxPending || len(m.e.ports[0].tx) > ptpMaxPending {
			t.Fatal("it grows")
		}
		s.run(3 * time.Millisecond)
	}
	if sl.e.parent == nil || sl.e.parent.src != m.e.ports[0].id {
		t.Error("the master was pushed out")
	}
	s.run(time.Minute)
	s.near("after the flood", sl, m, 1000)
	if sl.clk.steps != 1 {
		t.Errorf("%d steps", sl.clk.steps)
	}
}

func TestPTPCompare(t *testing.T) {
	id := func(b byte) ptpPortID { return ptpPortID{ptpClockID{b}, 1} }
	base := ptpDS{GM: ptpClockID{5}, P1: 128, P2: 128, Quality: ptpQuality{6, 0x21, 100}, LocalPrio: 128, Steps: 1, Sender: id(7), Receiver: id(9)}
	mod := func(f func(d *ptpDS)) *ptpDS { d := base; f(&d); return &d }
	for _, c := range []struct {
		name         string
		a, b         *ptpDS
		def, telecom int
	}{
		{"same", mod(func(d *ptpDS) {}), &base, 0, 0},
		{"nothing", &base, nil, -2, -2},
		{"priority1", mod(func(d *ptpDS) { d.P1, d.GM = 1, ptpClockID{99} }), &base, -2, 0},
		{"class before accuracy", mod(func(d *ptpDS) { d.GM, d.Quality = ptpClockID{99}, ptpQuality{5, 0xfe, 0xffff} }), &base, -2, -2},
		{"variance", mod(func(d *ptpDS) { d.GM = ptpClockID{99}; d.Quality.Variance = 101 }), &base, 2, 2},
		{"priority2", mod(func(d *ptpDS) { d.GM = ptpClockID{99}; d.P2 = 1 }), &base, -2, -2},
		{"local priority", mod(func(d *ptpDS) { d.GM = ptpClockID{99}; d.LocalPrio = 1 }), &base, 2, -2},
		{"identity", mod(func(d *ptpDS) { d.GM = ptpClockID{4}; d.Sender = id(6) }), &base, -2, -1},
		{"two steps nearer", mod(func(d *ptpDS) { d.Steps = 3 }), &base, 2, 2},
		{"one step, behind", mod(func(d *ptpDS) { d.Steps = 2; d.Receiver = id(3) }), &base, 2, 2},
		{"one step, beside", mod(func(d *ptpDS) { d.Steps = 2 }), &base, 1, 1},
		{"sender", mod(func(d *ptpDS) { d.Sender = id(8) }), &base, 1, 1},
		{"receiving port", mod(func(d *ptpDS) { d.Receiver.Port = 2 }), &base, 1, 1},
	} {
		for telecom, want := range map[bool]int{false: c.def, true: c.telecom} {
			if got := ptpCompare(c.a, c.b, telecom); got != want && !(c.name == "priority1" && telecom) {
				t.Errorf("%s (telecom %v): %d, want %d", c.name, telecom, got, want)
			}
			if x, y := ptpCompare(c.a, c.b, telecom), ptpCompare(c.b, c.a, telecom); x != -y {
				t.Errorf("%s (telecom %v): not symmetric, %d and %d", c.name, telecom, x, y)
			}
		}
	}
}

func TestPTPMessages(t *testing.T) {
	src := ptpPortID{ptpClockID{0, 0x1b, 0x19, 0xff, 0xfe, 1, 2, 3}, 2}
	for typ := range ptpTypeNames {
		m := &ptpMsg{Type: typ, Version: 2, Minor: 1, Domain: 24, Flags: ptpFlagTwoStep, Correction: -5 << 16, Source: src, Seq: 777, Interval: -4}
		if typ != ptpManagement && typ != ptpSignaling {
			m.Time = 1_800_000_000_123_456_789
		}
		switch typ {
		case ptpDelayResp, ptpPdelayResp, ptpPdelayRespFU, ptpSignaling:
			m.Req = ptpPortID{ptpClockID{1, 2}, 9}
		case ptpAnnounce:
			m.UTCOffset, m.Priority1, m.Quality, m.Priority2, m.GM, m.StepsRemoved, m.TimeSource = 37, 1, ptpQuality{6, 0x21, 0x4e5d}, 2, src.Clock, 3, 0x20
		}
		b := m.pack()
		if typ == ptpManagement {
			b = append(b, 0, 0, 0, 0)
			b[3] += 4
		}
		got, err := parsePTP(append(slices.Clone(b), 0, 0)) // padded, as over IPv6
		if err != nil || *got != *m {
			t.Errorf("%s: %v\n got %+v\nwant %+v", ptpTypeNames[typ], err, got, m)
		}
		for n := range b {
			if _, err := parsePTP(b[:n]); err == nil {
				t.Errorf("%s: %d of %d octets pass", ptpTypeNames[typ], n, len(b))
			}
		}
	}
	// the fields where IEEE 1588 has them
	b := (&ptpMsg{Type: ptpAnnounce, Minor: 1, Domain: 3, Flags: ptpFlagUTCValid | ptpFlagPTPTimescale, Source: src, Seq: 0x0102, Interval: 1, UTCOffset: 37,
		Priority1: 0x11, Quality: ptpQuality{0x22, 0x33, 0x4455}, Priority2: 0x66, GM: src.Clock, StepsRemoved: 0x0102, TimeSource: 0xa0}).pack()
	want := "0b120040030000" + "0c" + "0000000000000000" + "00000000" + "001b19fffe010203" + "0002" + "0102" + "05" + "01" +
		"00000000000000000000" + "0025" + "00" + "11" + "22" + "33" + "4455" + "66" + "001b19fffe010203" + "0102" + "a0"
	if got := fmt.Sprintf("%x", b); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// a TLV is passed over; one that is cut off is not
	x := (&ptpMsg{Type: ptpFollowUp, Source: src, Time: 5}).pack()
	x = append(x, 0, 3, 0, 4, 1, 2, 3, 4)
	x[3] += 8
	if m, err := parsePTP(x); err != nil || m.TLVs != 1 {
		t.Errorf("TLV: %v", err)
	}
	x[len(x)-5] = 6
	if _, err := parsePTP(x); err == nil {
		t.Error("a TLV longer than the message passes")
	}
	if ptpCorrection(1.5) != 98304 || ptpCorrection(1e300) != math.MaxInt64 || ptpCorrNS(-65536) != -1 {
		t.Error("correction")
	}
}

// The clock of a master's card shows 1970 until it is set. That time is not given out, and a slave
// does not take it from a master that does.
func TestPTPSimUnsetClock(t *testing.T) {
	s := newPTPSim(t)
	m := s.node("m", ptpGood(10), ptpServoHW, false, ptpSimPort(ptpMasterOnly))
	sl := s.node("sl", ptpGood(128), ptpServoHW, false, ptpSimPort(ptpSlaveOnly))
	s.link(time.Microsecond, 5, m, 0, sl, 0)
	m.clk.phase, m.tb.Unset = -1.7e18, true
	s.start()
	s.run(time.Minute)
	if n := len(m.e.ports[0].Out); n != 0 || sl.e.parent != nil {
		t.Errorf("the master talks: %v", m.e.ports[0].Out)
	}
	m.tb.Unset = false // like a master that does not care
	s.run(time.Minute)
	if sl.clk.steps != 0 || !strings.Contains(sl.tb.Disc.why, "not a date of today") {
		t.Errorf("%d steps, %q", sl.clk.steps, sl.tb.Disc.why)
	}
	m.clk.phase = 0
	s.run(time.Minute)
	s.near("the master is set", sl, m, 1000)
}
