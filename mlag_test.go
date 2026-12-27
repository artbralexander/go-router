package main

import (
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Two routers of a vPC domain in simulated time, each with a kernel that is slow, and a
// server with one link per leg to each of them. What frames would do follows from the
// kernels' state alone, so it is also checked while a daemon is dead or frozen.

type vsKernel struct {
	marked, pass map[int]bool
	down         map[int]bool
	gate         map[int]int
	cut          bool
	shut         []string
}

type vsRouter struct {
	name   string
	w      *vsWorld
	c      *vpcCore
	k      vsKernel
	node   uint64
	on     bool // the machine has power
	run    bool // the daemon exists
	frozen bool
	busy   bool // its kernel answers no orders

	// the worker
	want    vpcWants
	stage   int
	at      time.Time
	inbox   []vsMsg // session
	leaving time.Time
	mac     byte
	off     map[int]bool   // the port-channel is shut down in the configuration
	params  map[int]string // a setting that must be alike
	strict  bool
	lost    bool // its track object is down
}

type vsMsg struct {
	at time.Time
	m  vpcMsg
}

type vsWorld struct {
	t       testing.TB
	r       *rand.Rand
	now     time.Time
	a, b    *vsRouter
	link    bool // the peer link's cable
	dead    bool // the peer link has a carrier, but carries nothing
	alive   bool // the keepalive path
	legs    map[string]bool
	lacp    map[string]time.Duration // how long LACP has been able to run on a link
	silent  map[string]time.Duration // how long the partner heard nothing
	sess    bool
	sessAt  time.Time
	hellos  []vsHello
	trace   []string
	loss    float64
	bad     string
	nodes   uint64
	twoFwd  int
	outage  map[int]time.Duration // no path from the server's side, per leg
	verbose bool
}

type vsHello struct {
	at   time.Time
	to   *vsRouter
	path int
	h    vpcHello
}

const vsTick = 10 * time.Millisecond

func vsPlan(prio int) vpcPlan {
	return vpcPlan{Domain: 1, PeerLink: "pl", VLAN: 4094, Interval: time.Second, Timeout: 5 * time.Second, Priority: prio, SystemMAC: "02:76:70:63:00:01",
		Restore: 10 * time.Second, Recover: 10 * time.Second, Reload: 60 * time.Second, Aging: 300 * time.Second, SVIs: []string{"vlan10"}, Suspend: []string{"eth9"},
		Legs: []vpcLeg{{ID: 1, Port: "po1", Members: []string{"eth1"}}, {ID: 2, Port: "po2", Members: []string{"eth2"}}}}
}

func newVSWorld(t testing.TB, seed uint64) *vsWorld {
	w := &vsWorld{t: t, r: rand.New(rand.NewPCG(seed, 1)), now: time.Unix(1e9, 0), link: true, alive: true,
		legs: map[string]bool{}, lacp: map[string]time.Duration{}, silent: map[string]time.Duration{}, outage: map[int]time.Duration{}}
	w.a = &vsRouter{name: "A", w: w, mac: 1}
	w.b = &vsRouter{name: "B", w: w, mac: 2}
	for _, r := range []*vsRouter{w.a, w.b} {
		r.off, r.params = map[int]bool{}, map[int]string{}
		for id := 1; id <= 2; id++ {
			w.legs[r.key(id)] = true
		}
		r.boot()
	}
	return w
}

func (r *vsRouter) key(id int) string { return r.name + strconv.Itoa(id) }
func (r *vsRouter) peer() *vsRouter {
	if r == r.w.a {
		return r.w.b
	}
	return r.w.a
}

// boot is a start of the machine: nothing is attached, and the member links are down.
func (r *vsRouter) boot() {
	r.k = vsKernel{marked: map[int]bool{}, pass: map[int]bool{}, down: map[int]bool{1: true, 2: true}, gate: map[int]int{1: vpcGateOpen, 2: vpcGateOpen}}
	r.on = true
	r.start()
}

func (r *vsRouter) start() {
	w := r.w
	w.nodes++
	r.node, r.run, r.frozen, r.stage, r.inbox = w.nodes, true, false, 0, nil
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.c = newVPCCore(r.plan(), r.node, [6]byte{2, 0, 0, 0, 0, r.mac}, w.now, log)
	r.c.adopt(r.observe(0), w.now)
	r.c.setTrack(r.lost, w.now)
	w.note("%s starts", r.name)
}

func (r *vsRouter) plan() vpcPlan {
	p := vsPlan(100 + int(r.mac))
	p.NoGraceful = r.strict
	for id := 0; id <= 2; id++ {
		p.Check = append(p.Check, vpcParam{"setting", 1, id, "is " + r.params[id]})
	}
	for i := range p.Legs {
		if l := &p.Legs[i]; r.off[l.ID] {
			l.Members, l.Off = nil, l.Members
		}
	}
	return p
}

// shut is "shutdown" and "no shutdown" on a leg's port-channel. The port-channel follows at
// once, the engine and its worker later.
func (r *vsRouter) shut(id int, off bool) {
	if !r.on || !r.run || r.frozen || r.off[id] == off {
		return
	}
	r.off[id] = off
	r.w.note("%s vpc %d shutdown %v", r.name, id, off)
	r.c.configure(r.plan(), r.w.now)
}

// set changes a setting that must be alike on both routers.
func (r *vsRouter) set(id int, v string) {
	if !r.on || !r.run || r.frozen || r.params[id] == v {
		return
	}
	r.params[id] = v
	r.w.note("%s setting of vpc %d is %q", r.name, id, v)
	r.c.configure(r.plan(), r.w.now)
}

// track is a change of the track object of the domain.
func (r *vsRouter) track(down bool) {
	if !r.on || !r.run || r.frozen || r.lost == down {
		return
	}
	r.lost = down
	r.w.note("%s track down %v", r.name, down)
	r.c.setTrack(down, r.w.now)
}

func (r *vsRouter) kill() {
	r.run, r.frozen = false, false
	r.w.hangUp("the daemon died")
	r.w.note("%s: the daemon dies", r.name)
}

func (w *vsWorld) note(f string, a ...any) {
	w.trace = append(w.trace, fmt.Sprintf("%8.2f %s", w.now.Sub(time.Unix(1e9, 0)).Seconds(), fmt.Sprintf(f, a...)))
}

func (w *vsWorld) carrier() bool      { return w.link && w.a.on && w.b.on }
func (w *vsWorld) linkCarries() bool  { return w.carrier() && !w.dead }
func (w *vsWorld) aliveCarries() bool { return w.alive && w.a.on && w.b.on }

func (r *vsRouter) legLink(id int) bool { return r.on && r.w.legs[r.key(id)] && !r.k.down[id] }

func (r *vsRouter) observe(ver uint64) vpcObs {
	o := vpcObs{Applied: ver, At: r.w.now, Link: r.w.carrier(), Cut: r.k.cut, Legs: map[int]vpcObsLeg{}}
	for id := 1; id <= 2; id++ {
		o.Legs[id] = vpcObsLeg{Exists: true, Marked: r.k.marked[id], Pass: r.k.pass[id], Down: r.k.down[id], Carrier: r.legLink(id),
			LACP: r.w.lacp[r.key(id)] >= 2*time.Second, Gate: r.k.gate[id]}
		if r.off[id] { // no member to look at
			o.Legs[id] = vpcObsLeg{Exists: true, Marked: r.k.marked[id], Pass: r.k.pass[id], Down: true, Loose: r.k.gate[id] != vpcGateClosed && !r.k.down[id]}
		}
	}
	return o
}

// work is the worker: it takes the wants, applies them in stages with time in between,
// and reports what it sees after.
func (r *vsRouter) work() {
	w := r.w
	if r.busy || w.now.Before(r.at) {
		return
	}
	next := func(d int) { r.at = w.now.Add(time.Duration(w.r.IntN(d+1)) * time.Millisecond) }
	switch r.stage {
	case 0:
		r.want, r.stage = r.c.wants(), 1
		next(30)
	case 1: // what closes
		for _, l := range r.want.Legs {
			if len(l.Off) > 0 {
				l.Down, l.Gate = true, vpcGateClosed
			}
			r.k.marked[l.ID] = true
			if !l.Pass {
				r.k.pass[l.ID] = false
			}
			if l.Down {
				r.k.down[l.ID] = true
			}
			r.k.gate[l.ID] = min(r.k.gate[l.ID], l.Gate)
		}
		r.k.cut = r.k.cut || r.want.Cut
		r.k.shut = r.want.Shut
		r.stage = 2
		next(20)
	case 2: // what opens
		for _, l := range r.want.Legs {
			if len(l.Off) > 0 {
				l.Down, l.Gate = true, vpcGateClosed
			}
			r.k.down[l.ID] = l.Down
			r.k.gate[l.ID] = l.Gate
			r.k.pass[l.ID] = l.Pass
		}
		r.k.cut = r.want.Cut
		r.stage = 3
		next(10)
	case 3:
		r.c.observed(r.observe(r.want.Ver), w.now)
		r.stage = 0
		next(50)
	}
}

func (w *vsWorld) hangUp(why string) {
	if !w.sess {
		return
	}
	w.sess, w.sessAt = false, w.now.Add(time.Duration(200+w.r.IntN(800))*time.Millisecond)
	for _, r := range []*vsRouter{w.a, w.b} {
		r.inbox = nil
		if r.run && !r.frozen {
			r.c.disconnected(w.now, why)
		}
	}
}

func (w *vsWorld) step() {
	w.now = w.now.Add(vsTick)
	rs := []*vsRouter{w.a, w.b}
	ready := func(r *vsRouter) bool { return r.on && r.run && !r.frozen }
	// ---- LACP on each of the server's links
	for _, r := range rs {
		for id := 1; id <= 2; id++ {
			k := r.key(id)
			switch {
			case !r.legLink(id):
				w.lacp[k], w.silent[k] = 0, 0
			case r.k.gate[id] >= vpcGateJoin && !r.off[id]:
				w.lacp[k], w.silent[k] = w.lacp[k]+vsTick, 0
			default:
				if w.silent[k] += vsTick; w.silent[k] > 3*time.Second {
					w.lacp[k] = -28 * time.Second // both ends send every 30 s only, until the link flaps
				}
			}
		}
	}
	// ---- the session
	if w.sess && (!w.linkCarries() || w.a.on && w.a.run && !w.a.frozen && !w.a.c.inSession() || w.b.on && w.b.run && !w.b.frozen && !w.b.c.inSession()) {
		w.hangUp("broken")
	}
	if !w.sess && w.linkCarries() && ready(w.a) && ready(w.b) && w.now.After(w.sessAt) {
		w.sess = true
		w.a.c.connected(w.now)
		w.b.c.connected(w.now)
	}
	for _, r := range rs {
		if !ready(r) {
			continue
		}
		r.c.tick(w.now)
		for _, h := range r.c.hellos(w.now) {
			up := h.Path == vpcPathLink && w.linkCarries() || h.Path == vpcPathAlive && w.aliveCarries()
			if up && w.r.Float64() >= w.loss {
				w.hellos = append(w.hellos, vsHello{w.now.Add(time.Duration(1+w.r.IntN(20)) * time.Millisecond), r.peer(), h.Path, h.vpcHello})
			}
		}
		if w.sess {
			for _, m := range r.c.messages() {
				at := w.now.Add(time.Duration(1+w.r.IntN(20)) * time.Millisecond)
				if n := len(r.peer().inbox); n > 0 && r.peer().inbox[n-1].at.After(at) {
					at = r.peer().inbox[n-1].at
				}
				r.peer().inbox = append(r.peer().inbox, vsMsg{at, m})
			}
			for len(r.inbox) > 0 && !r.inbox[0].at.After(w.now) {
				m := r.inbox[0].m
				r.inbox = r.inbox[1:]
				r.c.message(m, w.now)
			}
		}
		if r.c.probe(w.now) && r.peer().on && (w.linkCarries() || w.aliveCarries()) {
			r.c.kernelAnswers(w.now)
		}
		r.work()
	}
	keep := w.hellos[:0]
	for _, h := range w.hellos {
		switch {
		case !h.to.on || !h.to.run:
		case h.at.After(w.now) || h.to.frozen:
			keep = append(keep, h)
		default:
			h.to.c.hello(h.path, h.h, w.now)
		}
	}
	w.hellos = keep
	w.check()
}

// uses: the server sends and takes frames on this router's link.
func (r *vsRouter) uses(id int) bool {
	return !r.off[id] && r.legLink(id) && r.k.gate[id] == vpcGateOpen && r.w.lacp[r.key(id)] >= 2*time.Second
}

func (w *vsWorld) check() {
	crosses := w.linkCarries() && !w.a.k.cut && !w.b.k.cut
	for id := 1; id <= 2; id++ {
		for _, r := range []*vsRouter{w.a, w.b} {
			p := r.peer()
			out := crosses && p.uses(id) && p.k.pass[id] // a frame from the peer link leaves by p's leg
			if out && r.uses(id) {
				// the server gets a broadcast of r's hosts twice, and its own back
				w.fail(fmt.Sprintf("vpc %d: both legs forward, and %s lets frames from the peer link out", id, p.name))
			}
		}
		if !w.a.uses(id) && !w.b.uses(id) {
			w.outage[id] += vsTick
		}
	}
}

func (w *vsWorld) fail(s string) {
	if w.bad == "" {
		w.bad = s
		w.note("BAD: %s", s)
	}
}

func (w *vsWorld) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end) && w.bad == ""; {
		w.step()
	}
}

// until runs until ok, and returns how long it took.
func (w *vsWorld) until(d time.Duration, what string, ok func() bool) time.Duration {
	w.t.Helper()
	from := w.now
	for end := w.now.Add(d); !ok(); w.step() {
		if w.bad != "" || w.now.After(end) {
			w.t.Fatalf("not within %v: %s; %s\n%s", d, what, w.bad, w.dump())
		}
	}
	return w.now.Sub(from)
}

func (w *vsWorld) settled() string {
	for _, r := range []*vsRouter{w.a, w.b} {
		for id := 1; id <= 2; id++ {
			if !r.uses(id) {
				return fmt.Sprintf("%s: vpc %d is not in use: %s", r.name, id, r.c.legs[id].why)
			}
		}
		if r.k.cut || len(r.k.shut) > 0 {
			return r.name + ": the peer link is cut, or ports are shut"
		}
		if !r.c.synced {
			return r.name + ": no session"
		}
	}
	if w.a.c.role == w.b.c.role {
		return "both routers have the same role"
	}
	return ""
}

func (w *vsWorld) dump() string {
	var b strings.Builder
	n := max(0, len(w.trace)-60)
	b.WriteString(strings.Join(w.trace[n:], "\n"))
	for _, r := range []*vsRouter{w.a, w.b} {
		fmt.Fprintf(&b, "\n%s on=%v run=%v frozen=%v role=%s %q kernel=%+v", r.name, r.on, r.run, r.frozen, vpcRoleName(r.c.role), r.c.reason, r.k)
		for id := 1; id <= 2; id++ {
			fmt.Fprintf(&b, "\n   vpc %d: %+v", id, *r.c.legs[id])
		}
		for _, e := range r.c.event[max(0, len(r.c.event)-25):] {
			fmt.Fprintf(&b, "\n   %8.2f %s", e.Time.Sub(time.Unix(1e9, 0)).Seconds(), e.Text)
		}
	}
	return b.String()
}

func (w *vsWorld) ok() {
	w.t.Helper()
	if w.bad != "" {
		w.t.Fatalf("%s\n%s", w.bad, w.dump())
	}
}

func vsUp(t testing.TB, seed uint64) *vsWorld {
	w := newVSWorld(t, seed)
	w.until(40*time.Second, "both routers up", func() bool { return w.settled() == "" })
	clear(w.outage)
	return w
}

func TestVPCRandomFailures(t *testing.T) {
	t.Parallel()
	runs, first := 60, uint64(1)
	if os.Getenv("LAB_FULL") != "" {
		runs = 2000
	}
	if s := os.Getenv("VPC_SEED"); s != "" {
		first, runs = uint64(atoi(s)), 1
	}
	for seed := first; seed < first+uint64(runs); seed++ {
		w := newVSWorld(t, seed)
		w.run(time.Duration(w.r.IntN(60)) * time.Second)
		for i := 0; i < 25 && w.bad == ""; i++ {
			w.event()
			w.run(time.Duration(w.r.IntN(1+[]int{300, 3000, 30000}[w.r.IntN(3)])) * time.Millisecond)
		}
		// everything is repaired
		w.link, w.alive, w.dead, w.loss = true, true, false, 0
		for k := range w.legs {
			w.legs[k] = true
		}
		for _, r := range []*vsRouter{w.a, w.b} {
			r.frozen, r.busy = false, false
			if !r.on {
				r.boot()
			} else if !r.run {
				r.start()
			}
			r.shut(1, false)
			r.shut(2, false)
			for i := 0; i <= 2; i++ {
				r.set(i, "")
			}
			r.track(false)
		}
		w.note("everything repaired")
		w.run(60 * time.Second)
		if s := w.settled(); w.bad == "" && s != "" {
			w.bad = "60 s after the last repair: " + s
		}
		if w.bad != "" {
			t.Fatalf("seed %d: %s\n%s", seed, w.bad, w.dump())
		}
	}
}

func (w *vsWorld) event() {
	r := []*vsRouter{w.a, w.b}[w.r.IntN(2)]
	id := 1 + w.r.IntN(2)
	switch w.r.IntN(15) {
	case 0, 1:
		w.link = !w.link
		w.note("peer link %v", w.link)
	case 2:
		w.alive = !w.alive
		w.note("keepalive path %v", w.alive)
	case 3, 4:
		w.legs[r.key(id)] = !w.legs[r.key(id)]
		w.note("%s link of vpc %d %v", r.name, id, w.legs[r.key(id)])
	case 5, 6:
		if r.on && r.run {
			r.frozen = !r.frozen
			w.note("%s frozen %v", r.name, r.frozen)
		}
	case 7, 8:
		switch {
		case !r.on:
		case r.run:
			r.kill()
		default:
			r.start()
		}
	case 9:
		if r.on {
			r.kill()
			r.on = false
			w.note("%s loses power", r.name)
		} else {
			r.boot()
		}
	case 10:
		r.busy = !r.busy
		w.note("%s kernel stuck %v", r.name, r.busy)
	case 12:
		r.shut(id, !r.off[id])
	case 13:
		r.set(w.r.IntN(3), []string{"", "new"}[w.r.IntN(2)])
	case 14:
		r.track(!r.lost)
	case 11:
		if w.r.IntN(2) == 0 {
			w.dead = !w.dead
			w.note("peer link carries nothing: %v", w.dead)
		} else {
			w.loss = []float64{0, 0.2}[w.r.IntN(2)]
		}
	}
}

// The rows of the failure table in docs/vpc.md.
func TestVPCFailures(t *testing.T) {
	t.Parallel()
	open := func(r *vsRouter, id int) func() bool { return func() bool { return r.uses(id) } }
	t.Run("a leg fails and returns", func(t *testing.T) {
		w := vsUp(t, 1)
		w.legs["A1"] = false
		d := w.until(time.Second, "B lets frames from the peer link out", func() bool { return w.b.k.pass[1] })
		t.Logf("the other router took over after %v", d)
		w.run(5 * time.Second)
		w.legs["A1"] = true
		d = w.until(8*time.Second, "A's leg is back", open(w.a, 1))
		t.Logf("the leg is back after %v", d)
		w.ok()
		if w.outage[1] != 0 {
			t.Fatalf("the server had no link for %v", w.outage[1])
		}
	})
	t.Run("the keepalive path fails", func(t *testing.T) {
		w := vsUp(t, 2)
		w.alive = false
		w.run(60 * time.Second)
		w.ok()
		if s := w.settled(); s != "" || w.outage[1] != 0 {
			t.Fatalf("%s, outage %v\n%s", s, w.outage[1], w.dump())
		}
	})
	t.Run("the peer link fails, then the primary", func(t *testing.T) {
		w := vsUp(t, 3)
		pri, sec := w.a, w.b
		if w.a.c.role != vpcRolePrimary {
			t.Fatal("A has the lower priority and is not primary")
		}
		w.link = false
		d := w.until(time.Second, "the secondary leaves", func() bool { return sec.k.down[1] && sec.k.down[2] && len(sec.k.shut) == 2 })
		t.Logf("the secondary's legs were down after %v", d)
		w.run(20 * time.Second)
		if !pri.uses(1) || sec.uses(1) || w.outage[1] != 0 {
			t.Fatal(w.dump())
		}
		pri.kill()
		pri.on = false
		d = w.until(25*time.Second, "the secondary comes back", open(sec, 1))
		t.Logf("auto-recovery took %v", d)
		if len(sec.k.shut) != 0 {
			t.Fatal("its VLAN interfaces are still shut")
		}
		pri.boot()
		w.link = true
		w.until(40*time.Second, "both up again", func() bool { return w.settled() == "" })
		if sec.c.role != vpcRolePrimary {
			t.Fatal("the role was taken back")
		}
	})
	t.Run("both paths fail, both routers live", func(t *testing.T) {
		w := vsUp(t, 4)
		w.link, w.alive = false, false
		w.run(60 * time.Second)
		w.ok()
		if !w.a.uses(1) || !w.b.uses(1) {
			t.Fatal("a router stopped forwarding", w.dump())
		}
		w.link = true
		w.run(100 * time.Millisecond)
		w.alive = true
		w.until(5*time.Second, "together again", func() bool { return w.settled() == "" })
		if w.outage[1] != 0 {
			t.Fatalf("outage %v", w.outage[1])
		}
	})
	t.Run("the other router loses power", func(t *testing.T) {
		w := vsUp(t, 5)
		w.a.kill()
		w.a.on = false
		w.run(120 * time.Second)
		w.ok()
		if w.outage[1] != 0 || !w.b.uses(1) || w.b.c.role != vpcRolePrimary {
			t.Fatal(w.outage[1], w.dump())
		}
		w.a.boot()
		w.until(30*time.Second, "both up", func() bool { return w.settled() == "" })
	})
	t.Run("the daemon dies and returns", func(t *testing.T) {
		w := vsUp(t, 6)
		w.a.kill()
		w.run(30 * time.Second)
		if !w.a.uses(1) || !w.b.uses(1) || !strings.Contains(w.b.c.reason, "its kernel does") {
			t.Fatal(w.dump())
		}
		w.a.start()
		w.until(5*time.Second, "together", func() bool { return w.settled() == "" })
		w.run(20 * time.Second)
		w.ok()
		if s := w.settled(); s != "" || w.outage[1] != 0 {
			t.Fatal(s, w.outage[1])
		}
	})
	t.Run("a leg returns while the other daemon is dead", func(t *testing.T) {
		for _, freeze := range []bool{false, true} {
			w := vsUp(t, 7)
			w.legs["A1"] = false
			w.run(3 * time.Second)
			if freeze {
				w.b.frozen = true
			} else {
				w.b.kill()
			}
			w.run(10 * time.Second)
			w.legs["A1"] = true
			w.run(120 * time.Second)
			w.ok()
			if w.a.uses(1) || w.a.k.gate[1] != vpcGateClosed || !w.b.uses(1) || w.a.c.alone {
				t.Fatal("the leg must stay closed", w.dump())
			}
			if !strings.Contains(w.a.c.legs[1].why, "its kernel does") {
				t.Fatalf("no reason: %q", w.a.c.legs[1].why)
			}
			if freeze {
				w.b.frozen = false
			} else {
				w.b.start()
			}
			d := w.until(20*time.Second, "the leg is back", open(w.a, 1))
			t.Logf("freeze %v: back %v after the daemon", freeze, d)
			w.ok()
		}
	})
	t.Run("both paths fail while the other daemon is frozen and passes for this router", func(t *testing.T) {
		w := vsUp(t, 11)
		w.legs["A1"] = false
		w.until(5*time.Second, "B passes for A", func() bool { return w.b.k.pass[1] })
		w.b.frozen = true // its filter stays as it is, whatever happens to the links
		w.link, w.alive = false, false
		w.legs["A1"] = true
		w.until(60*time.Second, "A carries on alone", open(w.a, 1))
		if !w.a.k.cut {
			t.Fatal("A has not cut the peer link", w.dump())
		}
		w.link = true // and B still passes
		w.run(30 * time.Second)
		w.ok()
		// B hears that A's leg is open, but its kernel takes long to block: the peer link must
		// stay cut until it has
		w.b.frozen, w.b.busy, w.alive = false, true, true
		w.run(8 * time.Second)
		w.ok()
		if !w.a.c.synced || !w.b.k.pass[1] || !w.a.k.cut {
			t.Fatal("not the state this is about", w.dump())
		}
		w.b.busy = false
		w.until(120*time.Second, "both in use again", func() bool { return w.settled() == "" })
		w.ok()
	})
	t.Run("a leg is shut down and used again", func(t *testing.T) {
		w := vsUp(t, 12)
		w.a.shut(1, true)
		w.until(time.Second, "B lets frames from the peer link out", func() bool { return w.b.k.pass[1] })
		w.run(10 * time.Second)
		if !w.a.k.down[1] || w.a.k.gate[1] != vpcGateClosed || w.a.c.legs[1].why != "it is shut down" {
			t.Fatal("the links of a leg that is shut down are not closed", w.dump())
		}
		// nobody says that a leg is closed while a link of it could carry frames
		w.a.k.gate[1], w.a.k.down[1] = vpcGateOpen, false
		w.a.c.legs[1].said = vpcOpen
		w.a.c.observed(w.a.observe(w.a.c.ver), w.now)
		if w.a.c.legs[1].said == vpcClosed {
			t.Fatal("said to be closed while a link is open")
		}
		w.run(time.Second)
		w.a.shut(1, false)
		d := w.until(8*time.Second, "A's leg is back", open(w.a, 1))
		t.Logf("in use again after %v", d)
		w.run(5 * time.Second)
		w.ok()
		if w.outage[1] != 0 {
			t.Fatalf("the server had no link for %v", w.outage[1])
		}
	})
	t.Run("a planned stop", func(t *testing.T) {
		w := vsUp(t, 8)
		if !w.a.c.leave(w.now) {
			t.Fatal("it would stop without telling")
		}
		w.until(time.Second, "the legs are down", func() bool { return w.a.k.down[1] && w.a.c.left() })
		w.run(100 * time.Millisecond)
		w.a.kill()
		w.run(10 * time.Second)
		if !w.b.k.pass[1] || w.outage[1] != 0 {
			t.Fatal(w.dump())
		}
	})
	t.Run("no other router after a start", func(t *testing.T) {
		w := newVSWorld(t, 9)
		w.b.kill()
		w.b.on = false
		w.run(50 * time.Second)
		if w.a.uses(1) {
			t.Fatal("up before the reload delay")
		}
		w.until(30*time.Second, "auto-recovery", open(w.a, 1))
	})
}

func TestVPCMACs(t *testing.T) {
	w := vsUp(t, 11)
	key := func(n byte) vpcMACKey { return vpcMACKey{[6]byte{2, 0, 0, 1, 0, n}, 10} }
	hear := func(r *vsRouter, hs ...vpcHeard) {
		r.c.heard(hs, w.now)
		w.run(100 * time.Millisecond)
	}
	h := func(n byte, port string) vpcHeard { return vpcHeard{vpcMACKey: key(n), Port: port, At: w.now} }
	hear(w.a, h(1, "po1"), h(2, "eth5"), h(3, "pl"))
	if p := w.b.c.places(); p[key(1)] != "po1" || p[key(2)] != "pl" || len(p) != 2 {
		t.Fatal(p)
	}
	// A's leg fails: the server is reached through B, and B keeps its own leg
	w.legs["A1"] = false
	w.run(time.Second)
	hear(w.a, h(2, "eth5"))
	if p := w.a.c.places(); p[key(1)] != "pl" {
		t.Fatal(p)
	}
	if p := w.b.c.places(); p[key(1)] != "po1" {
		t.Fatal("B forgot the server", p)
	}
	w.legs["A1"] = true
	w.run(8 * time.Second)
	// the host moves from A to B
	hear(w.b, h(2, "eth7"))
	if p, q := w.a.c.places(), w.b.c.places(); p[key(2)] != "pl" || q[key(2)] != "" {
		t.Fatal(p, q)
	}
	hear(w.b)
	if p := w.a.c.places(); p[key(2)] != "" {
		t.Fatal("an address nobody hears any more is kept", p)
	}
	// a new session brings everything again, and what is gone is dropped
	hear(w.a, h(1, "po1"), h(4, "eth5"))
	w.a.kill()
	w.a.start()
	w.run(5 * time.Second)
	if p := w.b.c.places(); len(p) != 0 {
		t.Fatal(p)
	}
	hear(w.a, h(1, "po1"))
	if p := w.b.c.places(); p[key(1)] != "po1" || len(p) != 1 {
		t.Fatal(p)
	}
	// without the peer link no address is behind it: the frames are flooded, and a cable
	// through another switch may take them
	hear(w.a, h(1, "po1"), h(5, "eth5"))
	hear(w.b, h(1, "po1"), h(6, "eth7"))
	if p, q := w.a.c.places(), w.b.c.places(); p[key(6)] != "pl" || q[key(5)] != "pl" {
		t.Fatal(p, q)
	}
	w.link = false
	w.run(5 * time.Second)
	hear(w.a, h(5, "eth5"))
	hear(w.b, h(6, "eth7"))
	for _, r := range []*vsRouter{w.a, w.b} {
		for k, port := range r.c.places() {
			if port == "pl" {
				t.Errorf("%s: %s is sent to a peer link that is down", r.name, k.hw())
			}
		}
	}
	w.link = true
	w.run(10 * time.Second)
	hear(w.a, h(5, "eth5"))
	hear(w.b, h(6, "eth7"))
	if p, q := w.a.c.places(), w.b.c.places(); p[key(6)] != "pl" || q[key(5)] != "pl" {
		t.Fatal("the peer link is back", p, q)
	}
}

// When the network behind a leg changes, the bridge forgets what it learned there but keeps
// the entries that the routers wrote for each other. Those must go too, on both routers, and
// what is still heard is told again.
func TestVPCFlush(t *testing.T) {
	w := vsUp(t, 12)
	k := vpcMACKey{[6]byte{2, 0, 0, 1, 0, 1}, 10}
	other := vpcMACKey{[6]byte{2, 0, 0, 1, 0, 2}, 10}
	hear := func(r *vsRouter, hs ...vpcHeard) {
		r.c.heard(hs, w.now)
		w.run(100 * time.Millisecond)
	}
	wrote := w.now // the entry of B, and when the device was last heard with it
	a, b := vpcHeard{vpcMACKey: k, Port: "po1", At: w.now}, vpcHeard{vpcMACKey: k, Port: "po1", At: wrote, Ext: true}
	hear(w.a, a, vpcHeard{vpcMACKey: other, Port: "eth5", At: w.now})
	hear(w.b, b)
	if p := w.b.c.places(); p[k] != "po1" || p[other] != "pl" {
		t.Fatal(p)
	}
	// the leg of A fails, and the switch behind it takes another way to A
	w.legs["A1"] = false
	w.run(time.Second)
	hear(w.a, vpcHeard{vpcMACKey: other, Port: "eth5", At: w.now})
	if p := w.a.c.places(); p[k] != "pl" {
		t.Fatal(p)
	}
	for _, r := range []*vsRouter{w.a, w.b} {
		r.c.flushed("po1", w.now)
		if p := r.c.places(); p[k] != "" {
			t.Errorf("%s still sends to %s", r.name, p[k])
		}
	}
	if p := w.b.c.places(); p[other] != "pl" {
		t.Error("an address that is not behind the leg is forgotten", p)
	}
	hear(w.b, b) // the bridge has spared the entry: that is not hearing it
	hear(w.a, vpcHeard{vpcMACKey: other, Port: "eth5", At: w.now})
	for _, r := range []*vsRouter{w.a, w.b} {
		if p := r.c.places(); p[k] != "" {
			t.Errorf("%s sends to %s again, where nobody was heard", r.name, p[k])
		}
	}
	hear(w.a, vpcHeard{vpcMACKey: k, Port: "eth6", At: w.now}, vpcHeard{vpcMACKey: other, Port: "eth5", At: w.now})
	if p := w.b.c.places(); p[k] != "pl" {
		t.Error("B does not follow", p)
	}
	// a change that moves nothing: the other router has forgotten the address and hears of it again
	w.legs["A1"] = true
	w.run(8 * time.Second)
	hear(w.a, vpcHeard{vpcMACKey: k, Port: "po1", At: w.now})
	for range 2 {
		w.a.c.flushed("po1", w.now)
		w.b.c.flushed("po1", w.now)
		w.run(100 * time.Millisecond)
		hear(w.a, vpcHeard{vpcMACKey: k, Port: "po1", At: w.now})
		if p := w.b.c.places(); p[k] != "po1" {
			t.Fatal("B was not told again", p)
		}
	}
}

func TestVPCHelloCodec(t *testing.T) {
	key := vpcHelloKey("a key of the domain")
	h := vpcHello{Flags: 3, Path: 1, Role: 2, Domain: 10, Priority: 32667, Node: 1 << 60, You: 7, Seq: 9, Ping: 11, Pong: 12, MAC: [6]byte{1, 2, 3, 4, 5, 6}}
	b := h.encode(key)
	if got, err := parseVPCHello(b, key); err != nil || got != h {
		t.Fatal(got, err)
	}
	if _, err := parseVPCHello(b, vpcHelloKey("another key")); err != errVPCKey {
		t.Fatal(err)
	}
	b[4] = 9
	if _, err := parseVPCHello(b, key); err != errVPCVersion {
		t.Fatal(err)
	}
	for _, s := range []string{`{"legs":[{"id":0,"state":"open"}]}`, `{"legs":[{"id":1,"state":"x"}]}`, `{"macs":[{"mac":"01:00:00:00:00:00","vlan":1}]}`, `[`} {
		if _, err := parseVPCMsg([]byte(s)); err == nil {
			t.Fatal("accepted", s)
		}
	}
}

// Old hellos say nothing about now: neither recorded ones of another run nor repeated ones.
func TestVPCHelloReplay(t *testing.T) {
	now := time.Unix(1e9, 0)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := newVPCCore(vsPlan(1), 5, [6]byte{2, 0, 0, 0, 0, 1}, now, log)
	h := vpcHello{Path: vpcPathAlive, Domain: 1, Node: 6, You: 4, Seq: 1, MAC: [6]byte{2, 0, 0, 0, 0, 2}}
	c.hello(vpcPathAlive, h, now)
	if c.met {
		t.Fatal("a hello to another run counts")
	}
	h.You = 5
	c.hello(vpcPathAlive, h, now)
	if !c.alive(vpcPathAlive, now) {
		t.Fatal("a good hello does not count")
	}
	later := now.Add(6 * time.Second)
	for x := now; x.Before(later); x = x.Add(time.Second) {
		c.tick(x)
	}
	c.hello(vpcPathAlive, h, later)
	if c.alive(vpcPathAlive, later) {
		t.Fatal("a repeated hello counts")
	}
}
