package main

import (
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// erpsWorld is a network of rings: nodes with one engine per ring they are part of, links
// that fail and come back, and R-APS messages that need time from node to node. The two
// ends of a link see a change at different times.
type erpsWorld struct {
	t     testing.TB
	r     *rand.Rand
	now   time.Time
	links []*erpsLink
	insts []*erpsNode
	wire  []erpsFlight
	e     *erpsEngine
	log   []string
	quiet bool // changes are not looked at
}

type erpsNode struct {
	*erpsInst
	name  string // of the node; a node can be in several rings
	ring  int
	w     *erpsWorld
	link  [2]*erpsLink
	seen  [2]bool // the link state it knows
	when  [2]time.Time
	fwd   [2]bool
	raps  [2]bool
	peers []*erpsNode // the same node in other rings
}

type erpsLink struct {
	end  [2]*erpsNode
	port [2]int
	up   bool
}

type erpsFlight struct {
	at   time.Time
	link *erpsLink
	to   int
	m    rapsMsg
}

type erpsWorldHost struct{ w *erpsWorld }

func (h erpsWorldHost) node(i *erpsInst) *erpsNode {
	for _, n := range h.w.insts {
		if n.erpsInst == i {
			return n
		}
	}
	panic("no node")
}
func (h erpsWorldHost) Send(i *erpsInst, port int, m *rapsMsg) { h.w.send(h.node(i), port, *m) }
func (h erpsWorldHost) Block(i *erpsInst, port int, traffic, raps bool) {
	n := h.node(i)
	n.fwd[port], n.raps[port] = !traffic, !raps
	h.w.look()
}
func (h erpsWorldHost) Flush(i *erpsInst) {
	n := h.node(i)
	for _, o := range n.peers {
		if n.open && !o.open {
			h.w.e.topology(o.erpsInst, h.w.now, true)
		}
	}
}
func (h erpsWorldHost) Changed(i *erpsInst, why string) {
	n := h.node(i)
	h.w.log = append(h.w.log, fmt.Sprintf("%7.3f %s/%d %s: %s", h.w.now.Sub(time.Unix(0, 0)).Seconds(), n.name, n.ring, i.state, why))
}

func newERPSWorld(t testing.TB, seed int64) *erpsWorld {
	w := &erpsWorld{t: t, r: rand.New(rand.NewSource(seed)), now: time.Unix(0, 0)}
	w.e = &erpsEngine{h: erpsWorldHost{w}}
	return w
}

// ring joins the named nodes. The first link of a closed ring is from the last node's port 1 to
// the first one's port 0; an open ring ends at nodes that have only a port 0.
func (w *erpsWorld) ring(id int, open bool, owner int, revert bool, names ...string) {
	var ns []*erpsNode
	for k, name := range names {
		n := &erpsNode{name: name, ring: id, w: w, erpsInst: &erpsInst{key: fmt.Sprint(name, "/", id), open: open, revert: revert,
			guardT: 500 * time.Millisecond, wtrT: 20 * time.Second, node: mac6{2, 0, 0, 0, byte(id), byte(w.r.Intn(200)*16%256 + k)}}}
		n.sides[0].exists = true
		n.sides[1].exists = !open || k > 0 && k < len(names)-1
		n.seen = [2]bool{true, true}
		for _, o := range w.insts {
			if o.name == name {
				o.peers, n.peers = append(o.peers, n), append(n.peers, o)
			}
		}
		ns = append(ns, n)
		w.insts = append(w.insts, n)
	}
	join := func(a, pa, b, pb int) {
		l := &erpsLink{end: [2]*erpsNode{ns[a], ns[b]}, port: [2]int{pa, pb}, up: true}
		ns[a].link[pa], ns[b].link[pb] = l, l
		w.links = append(w.links, l)
	}
	for k := range names {
		next := (k + 1) % len(names)
		if next == 0 && open {
			break
		}
		pa, pb := 1, 0
		if open && k == 0 {
			pa = 0
		}
		join(k, pa, next, pb)
		if k == owner {
			ns[k].owner, ns[k].rpl, ns[next].nbr, ns[next].rpl = true, pa, true, pb
		}
	}
}

func (w *erpsWorld) start() {
	w.quiet = true
	for _, n := range w.insts { // the frames of a port pass only once its engine runs
		w.e.start(n.erpsInst, w.now)
	}
	w.quiet = false
	w.look()
}

func (w *erpsWorld) send(n *erpsNode, port int, m rapsMsg) {
	l := n.link[port]
	if l == nil || !l.up {
		return
	}
	to := 0
	if l.end[0] == n && l.port[0] == port {
		to = 1
	}
	w.wire = append(w.wire, erpsFlight{w.now.Add(time.Duration(1+w.r.Intn(8)) * time.Millisecond), l, to, m})
}

// look fails the test when frames could go round: a link carries them when it works and
// neither end blocks it.
func (w *erpsWorld) look() {
	if w.quiet {
		return
	}
	root := map[string]string{}
	var find func(string) string
	find = func(s string) string {
		if root[s] == "" || root[s] == s {
			return s
		}
		return find(root[s])
	}
	for _, l := range w.links {
		if l.up && l.end[0].fwd[l.port[0]] && l.end[1].fwd[l.port[1]] {
			a, b := find(l.end[0].name), find(l.end[1].name)
			if a == b {
				w.t.Fatalf("a loop at %v:\n%s", w.now.Sub(time.Unix(0, 0)), strings.Join(w.log[max(len(w.log)-60, 0):], "\n"))
			}
			root[a] = b
		}
	}
}

// islands counts the parts of the network, by the links that work or those that forward.
func (w *erpsWorld) islands(forwarding bool) int {
	root := map[string]string{}
	find := func(s string) string {
		for root[s] != s {
			s = root[s]
		}
		return s
	}
	for _, n := range w.insts {
		root[n.name] = n.name
	}
	for _, l := range w.links {
		if l.up && (!forwarding || l.end[0].fwd[l.port[0]] && l.end[1].fwd[l.port[1]]) {
			root[find(l.end[0].name)] = find(l.end[1].name)
		}
	}
	n := 0
	for k, v := range root {
		n += int(b2i(k == v))
	}
	return n
}

func (w *erpsWorld) cut(l *erpsLink, up bool) {
	l.up = up
	for k, n := range l.end {
		n.when[l.port[k]] = w.now.Add(time.Duration(w.r.Intn(60)) * time.Millisecond)
	}
	w.look()
}

func (w *erpsWorld) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(time.Millisecond)
		for _, n := range w.insts {
			for p, l := range n.link {
				if l != nil && n.seen[p] != l.up && !w.now.Before(n.when[p]) {
					n.seen[p] = l.up
					w.e.link(n.erpsInst, p, !l.up, w.now)
				}
			}
			w.e.tick(n.erpsInst, w.now)
		}
		var due []erpsFlight
		w.wire = slices.DeleteFunc(w.wire, func(f erpsFlight) bool {
			if !f.at.After(w.now) {
				due = append(due, f)
				return true
			}
			return false
		})
		for _, f := range due {
			if !f.link.up {
				continue
			}
			n, p := f.link.end[f.to], f.link.port[f.to]
			pass := n.raps[p] && n.raps[1-p] && n.sides[1-p].exists // as the classifier saw the state when it came
			w.e.receive(n.erpsInst, p, &f.m, w.now)
			if pass && f.m.Node != n.node {
				w.send(n, 1-p, f.m)
			}
		}
		if len(w.wire) > 5000 {
			w.t.Fatal("R-APS messages go round")
		}
	}
}

func (w *erpsWorld) states(ring int) string {
	var out []string
	for _, n := range w.insts {
		if n.ring == ring {
			s := n.name + ":" + string(n.state)
			for p := range n.sides {
				if n.sides[p].exists && !n.fwd[p] {
					s += fmt.Sprint(" x", p)
				}
			}
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}

func (w *erpsWorld) at(name string, ring int) *erpsNode {
	for _, n := range w.insts {
		if n.name == name && n.ring == ring {
			return n
		}
	}
	w.t.Fatal("no node ", name)
	return nil
}

func (w *erpsWorld) want(what, states string) {
	w.t.Helper()
	if got := w.states(1); got != states {
		w.t.Fatalf("%s:\n got %s\nwant %s\n%s", what, got, states, strings.Join(w.log, "\n"))
	}
	if a, b := w.islands(true), w.islands(false); a != b {
		w.t.Fatalf("%s: %d parts forward, %d are connected", what, a, b)
	}
}

const erpsNormal = "A:Idle x1, B:Idle x0, C:Idle, D:Idle"

// Whichever node has the highest ID, a ring that starts is whole within six seconds, and one
// that starts with a failure too.
func TestERPSColdStart(t *testing.T) {
	for seed := range int64(40) {
		w := newERPSWorld(t, seed)
		w.ring(1, false, 0, true, "A", "B", "C", "D")
		if seed%2 == 1 {
			w.cut(w.links[2], false)
		}
		w.start()
		w.run(6 * time.Second)
		if seed%2 == 0 {
			w.want(fmt.Sprint("seed ", seed), erpsNormal)
		} else {
			w.want(fmt.Sprint("seed ", seed), "A:Protection, B:Protection, C:Protection x1, D:Protection x0")
		}
		// the owner comes back while a link is down
		if seed%2 == 1 {
			w.quiet = true
			w.e.start(w.at("A", 1).erpsInst, w.now)
			w.quiet = false
			w.look()
			w.run(6 * time.Second)
			w.want(fmt.Sprint("the owner again, seed ", seed), "A:Protection, B:Protection, C:Protection x1, D:Protection x0")
		}
	}
}

// The scenarios of G.8032 appendix III, on a ring of four whose protection link is A-B.
func TestERPSScenarios(t *testing.T) {
	w := newERPSWorld(t, 1)
	w.ring(1, false, 0, true, "A", "B", "C", "D")
	w.start()
	w.run(6 * time.Second)
	w.want("normal", erpsNormal)

	cd := w.links[2]
	w.cut(cd, false)
	w.run(100 * time.Millisecond)
	w.want("a failure is repaired within the detection time and 40 ms", "A:Protection, B:Protection, C:Protection x1, D:Protection x0")
	w.cut(cd, true)
	w.run(2 * time.Second)
	if n := w.islands(true); n != 1 || w.at("A", 1).state != erpsPending {
		t.Fatalf("recovery: %d parts, %s", n, w.states(1))
	}
	w.run(25 * time.Second)
	w.want("back to normal", erpsNormal)

	// a manual switch, a failure that overrides it, and what is left of it
	if err := w.e.command(w.at("C", 1).erpsInst, rapsMS, 0, w.now); err != nil {
		t.Fatal(err)
	}
	w.run(100 * time.Millisecond)
	w.want("manual switch", "A:Manual Switch, B:Manual Switch, C:Manual Switch x0, D:Manual Switch")
	w.cut(cd, false)
	w.run(100 * time.Millisecond)
	w.want("failure during a manual switch", "A:Protection, B:Protection, C:Protection x1, D:Protection x0")
	w.cut(cd, true)
	w.run(30 * time.Second)
	w.want("the manual switch is forgotten", erpsNormal)

	// a forced switch stays through a failure, although this cuts the ring in two
	_ = w.e.command(w.at("C", 1).erpsInst, rapsFS, 0, w.now)
	w.run(time.Second)
	w.want("forced switch", "A:Forced Switch, B:Forced Switch, C:Forced Switch x0, D:Forced Switch")
	w.cut(cd, false)
	w.run(time.Second)
	if n := w.islands(true); n != 2 {
		t.Errorf("a failure during a forced switch: %d parts, %s", n, w.states(1))
	}
	if err := w.e.clear(w.at("C", 1).erpsInst, w.now); err != nil {
		t.Fatal(err)
	}
	w.run(6 * time.Second)
	w.want("the failure counts after the clear", "A:Protection, B:Protection, C:Protection x1, D:Protection x0")
	w.cut(cd, true)
	w.run(30 * time.Second)
	w.want("normal again", erpsNormal)
	if err := w.e.clear(w.at("D", 1).erpsInst, w.now); err == nil {
		t.Error("a clear where there is nothing to clear")
	}

	// the failure of the protection link itself moves no traffic
	before := w.at("D", 1).flushes
	w.cut(w.links[0], false)
	for k, n := range w.links[0].end { // both ends see it at once: otherwise the later one has opened its port
		n.when[w.links[0].port[k]] = w.now
	}
	w.run(time.Second)
	w.want("the protection link failed", "A:Protection x1, B:Protection x0, C:Protection, D:Protection")
	if n := w.at("D", 1).flushes; n != before {
		t.Errorf("%d flushes although nothing moved (DNF)", n-before)
	}
	w.cut(w.links[0], true)
	w.run(30 * time.Second)
	w.want("and is back", erpsNormal)
}

// A node that starts in a ring at rest is a break in it only until the owner answers.
func TestERPSNodeStarts(t *testing.T) {
	for seed := range int64(20) {
		w := newERPSWorld(t, seed)
		w.ring(1, false, 0, true, "A", "B", "C", "D")
		w.start()
		w.run(10*time.Second + time.Duration(w.r.Intn(5000))*time.Millisecond)
		n, d := w.at([]string{"B", "C", "D"}[seed%3], 1), w.at("D", 1).flushes
		w.restart(n)
		w.run(180 * time.Millisecond)
		w.want(fmt.Sprint("seed ", seed), erpsNormal)
		w.run(200 * time.Millisecond)
		if n.name != "D" && w.at("D", 1).flushes == d {
			t.Errorf("seed %d: the others keep their addresses", seed)
		}
	}
}

// A node that starts while the ring waits after a failure next to the owner: whichever has the
// highest ID, the ring is whole again when they have heard each other.
func TestERPSNodeStartsWhileWaiting(t *testing.T) {
	for seed := range int64(40) {
		w := newERPSWorld(t, seed)
		w.ring(1, false, 0, true, "A", "B", "C", "D")
		w.start()
		w.run(10 * time.Second)
		w.cut(w.links[3], false)
		w.run(2 * time.Second)
		w.cut(w.links[3], true)
		w.run(time.Second)
		w.restart(w.at([]string{"B", "C", "D"}[seed%3], 1))
		w.run(6 * time.Second)
		if w.at("A", 1).state != erpsPending || w.islands(true) != 1 {
			t.Errorf("seed %d: %d parts, %s", seed, w.islands(true), w.states(1))
		}
		w.run(20 * time.Second)
		w.want(fmt.Sprint("seed ", seed), erpsNormal)
	}
}

func TestERPSNonRevertive(t *testing.T) {
	w := newERPSWorld(t, 2)
	w.ring(1, false, 0, false, "A", "B", "C", "D")
	w.start()
	w.run(30 * time.Second)
	if w.islands(true) != 1 || w.at("A", 1).state != erpsPending {
		t.Fatalf("start: %s", w.states(1))
	}
	if err := w.e.clear(w.at("A", 1).erpsInst, w.now); err != nil {
		t.Fatal(err)
	}
	w.run(6 * time.Second)
	w.want("cleared", erpsNormal)
	w.cut(w.links[2], false)
	w.run(time.Second)
	w.cut(w.links[2], true)
	w.run(time.Minute)
	if w.islands(true) != 1 || w.at("A", 1).fwd[1] == false {
		t.Fatalf("it went back by itself: %s", w.states(1))
	}
}

func TestERPSHoldOff(t *testing.T) {
	w := newERPSWorld(t, 3)
	w.ring(1, false, 0, true, "A", "B", "C", "D")
	for _, n := range w.insts {
		n.hold = time.Second
	}
	w.start()
	w.run(30 * time.Second)
	w.cut(w.links[2], false)
	w.run(600 * time.Millisecond)
	w.cut(w.links[2], true)
	w.run(2 * time.Second)
	w.want("a failure shorter than the hold-off time", erpsNormal)
	w.cut(w.links[2], false)
	w.run(1200 * time.Millisecond)
	w.want("a longer one", "A:Protection, B:Protection, C:Protection x1, D:Protection x0")
}

func TestERPSTwoOwners(t *testing.T) {
	w := newERPSWorld(t, 4)
	w.ring(1, false, 0, true, "A", "B", "C", "D")
	w.at("C", 1).owner, w.at("C", 1).rpl = true, 1
	w.start()
	w.run(2 * time.Minute) // look() checks that there is no loop
	if w.at("A", 1).other != w.at("C", 1).node && w.at("C", 1).other != w.at("A", 1).node {
		t.Error("nobody notices the second owner")
	}
}

// settled says what is wrong with a network that has come to rest: a ring without a failure
// has one link that does not forward, a ring with failures uses every link that works. Each
// ring counts alone: a sub-ring does not open its protection link to join the parts of a
// ring that is cut in two.
func (w *erpsWorld) settled() string {
	failed, idle := map[int]int{}, map[int]int{}
	for _, l := range w.links {
		ring := l.end[0].ring
		failed[ring] += int(b2i(!l.up))
		idle[ring] += int(b2i(l.up && !(l.end[0].fwd[l.port[0]] && l.end[1].fwd[l.port[1]])))
	}
	for ring, n := range idle {
		if want := int(b2i(failed[ring] == 0)); n != want {
			return fmt.Sprintf("ring %d has %d failed links and %d that do not forward, want %d", ring, failed[ring], n, want)
		}
	}
	return ""
}

// Whatever happens in whatever order, there is never a loop, and in the end every ring is as
// whole as it can be.
func TestERPSRandom(t *testing.T) {
	t.Parallel()
	n := 150
	if testing.Short() {
		n = 20
	}
	if os.Getenv("LAB_FULL") == "1" {
		n = 5000
	}
	for seed := range n {
		w := newERPSWorld(t, int64(seed))
		size := 3 + w.r.Intn(5)
		names := []string{"A", "B", "C", "D", "E", "F", "G"}[:size]
		w.ring(1, false, w.r.Intn(size), w.r.Intn(4) > 0, names...)
		if w.r.Intn(2) == 0 { // a sub-ring between two nodes of the ring
			w.ring(2, true, w.r.Intn(3), true, names[0], "X", "Y", names[1+w.r.Intn(size-1)])
		}
		w.start()
		for range 25 {
			n := w.insts[w.r.Intn(len(w.insts))]
			switch k := w.r.Intn(12); {
			case k < 7:
				l := w.links[w.r.Intn(len(w.links))]
				w.cut(l, !l.up)
			case k == 7:
				_ = w.e.command(n.erpsInst, rapsFS, w.r.Intn(2), w.now)
			case k == 8:
				_ = w.e.command(n.erpsInst, rapsMS, w.r.Intn(2), w.now)
			case k == 9:
				_ = w.e.clear(n.erpsInst, w.now)
			case k == 10: // its daemon starts again: the port that is blocked first is
				for _, o := range w.insts {
					if o.name == n.name {
						w.restart(o)
					}
				}
			}
			w.run([]time.Duration{time.Millisecond, 20 * time.Millisecond, 300 * time.Millisecond, 2 * time.Second, 30 * time.Second}[w.r.Intn(5)])
		}
		for _, l := range w.links {
			if !l.up && w.r.Intn(3) > 0 {
				w.cut(l, true)
			}
		}
		for _, n := range w.insts {
			if n.cmd.kind != 0 {
				_ = w.e.clear(n.erpsInst, w.now)
			}
		}
		w.run(75 * time.Second)
		if what := w.settled(); what != "" {
			t.Fatalf("seed %d: %s: %s | %s\n%s", seed, what, w.states(1), w.states(2), strings.Join(w.log[max(len(w.log)-60, 0):], "\n"))
		}
	}
}

// restart gives an instance to a new engine. What it had blocked stays until the new one
// has blocked something.
func (w *erpsWorld) restart(n *erpsNode) {
	i := n.erpsInst
	failed := [2]bool{!n.seen[0], !n.seen[1]}
	w.quiet = true
	*i = erpsInst{key: i.key, node: i.node, owner: i.owner, nbr: i.nbr, rpl: i.rpl, open: i.open, revert: i.revert, guardT: i.guardT, hold: i.hold, wtrT: i.wtrT,
		sides: [2]erpsSide{{exists: i.sides[0].exists, down: failed[0], failed: failed[0]}, {exists: i.sides[1].exists, down: failed[1], failed: failed[1]}}}
	w.e.start(i, w.now)
	w.quiet = false
	w.look()
}
