package main

import (
	"context"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Two routers of a vPC domain in a network of switches (stp_sim_test.go): each has its own
// engine and its vpcTrees, their messages take their turn among the BPDUs, and the views
// follow the rules of mlag.go.

type pairHalf struct {
	*pairNet
	i    int
	n    *swNode
	t    *vpcTrees
	mk   func() stpPairEngine
	port map[string]bool
}

type pairLeg struct {
	id   int
	port string
	d    *swNode // the switch behind it
	dp   string
	open [2]bool
}

type pairNet struct {
	w       *swNet
	h       [2]*pairHalf
	legs    []*pairLeg
	primary int
	session uint64 // 0: none
	last    uint64
	link    int // the peer link in w.links
	stpLink bool
	dual    bool
	gone    [2]bool // without power
	alone   bool
	sw      bool
	clock   time.Time
}

type pairIO struct{ h *pairHalf }

func (io pairIO) SetState(port string, tree, st int) { io.h.t.setState(port, tree, st) }
func (io pairIO) Flush(port string, tree int)        { io.h.t.flush(port, tree) }
func (io pairIO) Busy(port string, tree int) bool    { return io.h.t.busy(port, tree) }
func (io pairIO) Send(port string, b []byte) {
	if !io.h.t.send(port, vpcBPDU{Data: b}) {
		io.h.n.Send(port, b)
	}
}
func (io pairIO) SendSSTP(port string, tag, vlan int, b []byte) {
	if !io.h.t.send(port, vpcBPDU{SSTP: true, Tag: tag, VLAN: vlan, Data: b}) {
		io.h.n.SendSSTP(port, tag, vlan, b)
	}
}

type pairIO1 struct{ pairIO }

func (io pairIO1) SetState(port string, st int) { io.pairIO.SetState(port, 0, st) }
func (io pairIO1) Flush(port string)            { io.pairIO.Flush(port, 0) }

// pairPorts is the kernel of a half.
type pairPorts struct{ h *pairHalf }

func (p pairPorts) SetState(port string, tree, st int) { p.h.n.SetState(port, tree, st) }
func (p pairPorts) Flush(port string, tree int)        { p.h.n.Flush(port, tree) }
func (p pairPorts) States(x rstpPortInfo) map[int]int {
	if m := p.h.n.states[x.Name]; m != nil {
		return maps.Clone(m)
	}
	return map[int]int{}
}
func (p pairPorts) Configure(_ stpEngine, x rstpPortInfo) {
	p.h.t.dress(&x)
	p.h.n.port(x.Name, x.No, rstpPortConf{stpPairPort: x.Pair})
}
func (p pairPorts) Send(port string, f vpcBPDU) {
	if l := p.h.legOf(port); l != nil && l.open[p.h.i] {
		p.h.w.q = append(p.h.w.q, swFrame{to: swEnd{l.d, l.dp}, sstp: f.SSTP, tag: f.Tag, vlan: f.VLAN, bpdu: slices.Clone(f.Data)})
	}
}

func (p *pairNet) legOf(port string) *pairLeg {
	for _, l := range p.legs {
		if l.port == port {
			return l
		}
	}
	return nil
}

func (h *pairHalf) plan() vpcPlan {
	pl := vpcPlan{PeerLink: "po1", PeerSwitch: h.sw, SystemMAC: "02:76:70:63:00:01", Src: ip(fmt.Sprintf("192.0.2.%d", 1+h.i)), Dst: ip(fmt.Sprintf("192.0.2.%d", 2-h.i))}
	for _, l := range h.legs {
		pl.Legs = append(pl.Legs, vpcLeg{ID: l.id, Port: l.port})
	}
	return pl
}

// boot starts the daemon of a half: a new engine, and the kernel as it is.
func (h *pairHalf) boot() {
	e := h.mk()
	h.n.e = e
	h.n.off = false
	h.t = newVPCTrees(h.plan(), e, swMAC(1+h.i), pairPorts{h}, func(m *vpcSTPMsg) bool {
		s := h.session
		if s == 0 {
			return false
		}
		if err := m.check(); err != nil {
			h.w.t.Error(err)
		}
		c := *m
		c.States = slices.Clone(m.States)
		h.w.q = append(h.w.q, swFrame{do: func() {
			if h.session == s {
				h.h[1-h.i].t.message(&c)
			}
		}})
		return true
	})
	h.t.now = func() time.Time { return h.clock }
	h.n.rx = func(port string, f vpcBPDU) bool { return h.t.received(port, f) }
	h.n.ticked = func() { h.t.tick(h.clock) }
	for port := range h.port {
		if port == "po1" {
			h.t.port(rstpPortInfo{Name: port, No: 1, Up: true, Speed: 1000})
			continue
		}
		h.addPort(port)
	}
	for _, l := range h.legs {
		h.t.port(rstpPortInfo{Name: l.port, No: 100 + l.id, Up: true, Speed: 1000})
	}
}

func (h *pairHalf) addPort(port string) {
	no := 0
	fmt.Sscanf(port, "p%d", &no)
	x := rstpPortInfo{Name: port, No: 10 + no}
	h.t.dress(&x)
	h.n.port(port, x.No, rstpPortConf{})
	if l := h.w.linkOf(swEnd{h.n, port}); l >= 0 {
		h.n.e.LinkChange(port, !h.w.down[l], 1000, true)
	}
}

// views tells both halves how things are.
func (p *pairNet) views() {
	for i, h := range p.h {
		if h.n.off || p.gone[i] {
			continue
		}
		v := vpcSTPView{Run: i == p.primary, Follow: i != p.primary, Session: p.session, LinkUp: p.stpLink, Own: p.dual && i != p.primary, Open: map[string]bool{}, PeerOpen: map[string]bool{}}
		for _, l := range p.legs {
			v.Open[l.port] = l.open[i]
			v.PeerOpen[l.port] = l.open[1-i] && !p.alone
		}
		h.t.update(v)
	}
	for _, l := range p.legs {
		l.d.e.LinkChange(l.dp, l.open[0] || l.open[1], 1000, true)
	}
	p.w.pump()
}

func newPairNet(w *swNet, mk func(h *pairHalf) stpPairEngine) *pairNet {
	p := &pairNet{w: w, clock: time.Unix(1e9, 0), stpLink: true}
	for i := range p.h {
		n := w.node([]string{"A", "B"}[i])
		h := &pairHalf{pairNet: p, i: i, n: n, port: map[string]bool{"po1": true}}
		h.mk = func() stpPairEngine { return mk(h) }
		p.h[i] = h
	}
	a, b := p.h[0].n, p.h[1].n
	a.peers["po1"], b.peers["po1"] = swEnd{b, "po1"}, swEnd{a, "po1"}
	w.links = append(w.links, [2]swEnd{{a, "po1"}, {b, "po1"}})
	return p
}

func (p *pairNet) leg(d *swNode, dp string) {
	l := &pairLeg{id: len(p.legs) + 1, port: fmt.Sprintf("po%d", 11+len(p.legs)), d: d, dp: dp, open: [2]bool{true, true}}
	p.legs = append(p.legs, l)
	d.port(dp, 50+l.id, rstpPortConf{})
	// what the switch sends goes to one of the two
	d.peers[dp] = swEnd{p.h[0].n, l.port}
}

func (p *pairNet) join() {
	p.last++
	p.session = p.last
}

// aim points the switches' sending half at a router whose half of the leg is open.
func (p *pairNet) aim(r *rand.Rand) {
	for _, l := range p.legs {
		i := r.Intn(2)
		if !l.open[i] {
			i = 1 - i
		}
		l.d.peers[l.dp] = swEnd{p.h[i].n, l.port}
	}
}

// check is swNet.check with bundles: the two halves of a leg are one cable while the peer
// link joins the routers, and two otherwise.
func (p *pairNet) check(vlan int, spans bool) error {
	w := p.w
	active, wired := map[string]string{}, map[string]string{}
	find := func(m map[string]string, x string) string {
		for m[x] != "" && m[x] != x {
			x = m[x]
		}
		return x
	}
	join := func(m map[string]string, a, b string) bool {
		a, b = find(m, a), find(m, b)
		m[a] = b
		return a != b
	}
	isGone := func(n *swNode) bool { return n == p.h[0].n && p.gone[0] || n == p.h[1].n && p.gone[1] }
	joined := false
	for i, l := range w.links {
		a, b := l[0], l[1]
		if w.down[i] || isGone(a.n) || isGone(b.n) {
			continue
		}
		join(wired, a.n.name, b.n.name)
		if a.n.state(a.port, vlan) != kForwarding || b.n.state(b.port, vlan) != kForwarding {
			continue
		}
		joined = joined || i == p.link
		if !join(active, a.n.name, b.n.name) {
			return fmt.Errorf("VLAN %d: a loop over %s/%s - %s/%s", vlan, a.n.name, a.port, b.n.name, b.port)
		}
	}
	for _, l := range p.legs {
		done := false
		for i, h := range p.h {
			if !l.open[i] || p.gone[i] {
				continue
			}
			join(wired, l.d.name, h.n.name)
			if l.d.state(l.dp, vlan) != kForwarding || h.n.state(l.port, vlan) != kForwarding {
				continue
			}
			if done && joined {
				continue
			}
			if done && find(active, l.d.name) == find(active, h.n.name) || !join(active, l.d.name, h.n.name) {
				return fmt.Errorf("VLAN %d: a loop through vpc %d, %s", vlan, l.id, h.n.name)
			}
			done = true
		}
	}
	if !spans {
		return nil
	}
	for _, x := range w.names {
		for _, y := range w.names {
			if find(wired, x) == find(wired, y) && find(active, x) != find(active, y) {
				return fmt.Errorf("VLAN %d: %s does not reach %s", vlan, x, y)
			}
		}
	}
	if joined || w.down[p.link] || isGone(p.h[0].n) || isGone(p.h[1].n) || !p.stpLink {
		for _, l := range p.legs { // both halves are in the same state
			a, b := p.h[0].n.state(l.port, vlan), p.h[1].n.state(l.port, vlan)
			if joined && l.open[0] && l.open[1] && a != b {
				return fmt.Errorf("VLAN %d: vpc %d is %s in A and %s in B", vlan, l.id, kstateNames[a], kstateNames[b])
			}
		}
		return nil
	}
	return fmt.Errorf("VLAN %d: the peer link does not forward", vlan)
}

func (p *pairNet) dump() string {
	s := fmt.Sprintf("primary %d session %d link %v dual %v alone %v gone %v\n", p.primary, p.session, p.stpLink, p.dual, p.alone, p.gone)
	for _, l := range p.legs {
		s += fmt.Sprintf("vpc %d %s-%s/%s open %v states %v %v\n", l.id, l.port, l.d.name, l.dp, l.open, p.h[0].n.states[l.port], p.h[1].n.states[l.port])
	}
	return s + p.w.dump()
}

func pairMake(kind string, p *pairNet, r *rand.Rand) func(h *pairHalf) stpPairEngine {
	prio := func() uint16 { return uint16(1+r.Intn(15)) * 4096 }
	own := [2][3]uint16{{prio(), prio(), prio()}, {prio(), prio(), prio()}}
	return func(h *pairHalf) stpPairEngine {
		pr := own[h.i]
		if h.sw {
			pr = own[0]
		}
		switch kind {
		case "rstp":
			return newRSTPBridge(h.n.name, rstpConf{Priority: pr[0]}, swMAC(1+h.i), pairIO1{pairIO{h}})
		case "pvst":
			h.n.tree = func(v int) int { return v }
			c := pvstConf{VLANs: map[int]rstpConf{1: {Priority: pr[0] + 1}, 10: {Priority: pr[1] + 10}, 20: {Priority: pr[2] + 20}}}
			return newPVSTBridge(c, swMAC(1+h.i), pairIO{h})
		}
		c := swRegion("r", pr)
		h.n.tree = func(v int) int { return int(c.VLANs[v]) }
		return newMSTPBridge(h.n.name, c, swMAC(1+h.i), pairIO{h})
	}
}

func pairRandom(t *testing.T, kind string, seed int64, vlans []int) {
	r := rand.New(rand.NewSource(seed))
	w := newSwNet(t)
	var p *pairNet
	var mk func(h *pairHalf) stpPairEngine
	p = newPairNet(w, func(h *pairHalf) stpPairEngine { return mk(h) })
	p.sw = r.Intn(2) == 0
	mk = pairMake(kind, p, r)
	n := 1 + r.Intn(4)
	prio := func() uint16 { return uint16(1+r.Intn(15)) * 4096 }
	for i := range n {
		name := "s" + strconv.Itoa(i)
		switch kind {
		case "rstp":
			w.rstp(name, 10+i, prio())
		case "pvst":
			w.pvst(name, 10+i, map[int]uint16{1: prio(), 10: prio(), 20: prio()})
		default:
			w.mst(name, 10+i, swRegion([]string{"r", "r", "q"}[r.Intn(3)], [3]uint16{prio(), prio(), prio()}))
		}
	}
	ports := map[string]int{}
	port := func(s string) string { ports[s]++; return fmt.Sprintf("p%d", ports[s]) }
	for i := range n {
		if i == 0 || r.Intn(3) > 0 {
			p.leg(w.nodes["s"+strconv.Itoa(i)], "up")
		}
	}
	all := slices.Clone(w.names)
	for k := range r.Intn(2 * (n + 1)) {
		a, b := all[r.Intn(len(all))], all[r.Intn(len(all))]
		if a == b {
			continue
		}
		na, nb := w.nodes[a], w.nodes[b]
		ap, bp := port(a), port(b)
		na.peers[ap], nb.peers[bp] = swEnd{nb, bp}, swEnd{na, ap}
		w.links = append(w.links, [2]swEnd{{na, ap}, {nb, bp}})
		for _, x := range []swEnd{{na, ap}, {nb, bp}} {
			half := false
			for _, h := range p.h {
				if h.n == x.n {
					h.port[x.port] = true
					half = true
				}
			}
			if !half {
				x.n.port(x.port, 10+k, rstpPortConf{})
			}
		}
	}
	for _, h := range p.h {
		h.boot()
	}
	for i := range w.links {
		if i != p.link {
			for _, x := range w.links[i] {
				x.n.e.LinkChange(x.port, true, 1000, true)
			}
		}
	}
	p.primary = r.Intn(2)
	p.join()
	p.aim(r)
	p.views()
	const lasting = 20
	since := map[int]int{}
	fail := func(when string, err error) { t.Fatalf("%s seed %d, %s: %v\n%s", kind, seed, when, err, p.dump()) }
	run := func(secs int, when string) {
		for range secs {
			p.clock = p.clock.Add(time.Second)
			w.run(1, nil)
			for _, v := range vlans {
				if err := p.check(v, false); err == nil {
					since[v] = 0
				} else if since[v]++; since[v] > lasting {
					fail(when, err)
				}
			}
		}
	}
	settled := func(when string) {
		run(130, when)
		for _, v := range vlans {
			if err := p.check(v, true); err != nil {
				fail(when, err)
			}
		}
	}
	settled("start")
	snapshot := func() string {
		s := ""
		for _, n := range w.names {
			s += fmt.Sprint(n, w.nodes[n].states, "\n")
		}
		return s
	}
	for k := range 5 {
		what := ""
		switch ev := r.Intn(6); ev {
		case 0, 1: // a cable, not the peer link
			if len(w.links) < 2 {
				continue
			}
			l := 1 + r.Intn(len(w.links)-1)
			w.set(l, w.down[l])
			what = fmt.Sprintf("cable %d down %v", l, w.down[l])
			settled(fmt.Sprintf("change %d, %s", k, what))
		case 2: // half of a leg
			l, i := p.legs[r.Intn(len(p.legs))], r.Intn(2)
			before := snapshot()
			l.open[i] = false
			if !l.open[1-i] {
				l.open[1-i] = true
			}
			p.aim(r)
			p.views()
			what = fmt.Sprintf("change %d, vpc %d closed in %d", k, l.id, i)
			if now := snapshot(); now != before {
				fail(what, fmt.Errorf("states changed:\n%s%s", before, now))
			}
			settled(what)
			l.open[i] = true
			p.aim(r)
			p.views()
			settled(what + " and open again")
		case 3: // the primary's daemon dies, and comes back
			before := snapshot()
			d := p.h[p.primary]
			d.n.off, p.session = true, 0
			p.views()
			what = fmt.Sprintf("change %d, daemon of %d dead", k, p.primary)
			// A neighbor on a cable that is no leg misses the BPDUs after three hellos and
			// opens its end, as it does with a router that has no vPC domain.
			secs := 60
			for i, l := range w.links {
				if i != p.link && !w.down[i] && (l[0].n == d.n || l[1].n == d.n) {
					secs = 3
				}
			}
			run(secs, what)
			if now := snapshot(); now != before {
				fail(what, fmt.Errorf("states changed:\n%s%s", before, now))
			}
			d.boot()
			p.join()
			p.views()
			settled(what + " and back")
		case 4: // the primary loses power, and comes back as the secondary
			i := p.primary
			p.session, p.gone[i] = 0, true
			for _, l := range p.legs {
				l.open[i] = false
			}
			for k, l := range w.links {
				if (l[0].n == p.h[i].n || l[1].n == p.h[i].n) && k != p.link {
					w.down[k] = true
					for _, x := range l {
						x.n.e.LinkChange(x.port, false, 0, true)
					}
				}
			}
			p.h[i].n.off = true
			p.aim(r)
			p.views()
			run(r.Intn(10), "waiting")
			p.primary, p.alone, p.stpLink = 1-i, true, false
			p.views()
			what = fmt.Sprintf("change %d, %d without power", k, i)
			settled(what)
			p.gone[i], p.alone, p.stpLink = false, false, true
			p.h[i].n.states = map[string]map[int]int{}
			for k, l := range w.links {
				if (l[0].n == p.h[i].n || l[1].n == p.h[i].n) && k != p.link {
					w.down[k] = false
				}
			}
			p.h[i].boot()
			for k, l := range w.links {
				if (l[0].n == p.h[i].n || l[1].n == p.h[i].n) && k != p.link {
					w.set(k, true)
				}
			}
			p.join()
			p.views()
			settled(what + ", back")
			for _, l := range p.legs {
				l.open[i] = true
			}
			p.aim(r)
			p.views()
			settled(what + ", back, vpcs open")
		case 5: // the peer link fails: the secondary closes its legs
			s := 1 - p.primary
			p.session = 0
			for _, l := range p.legs {
				l.open[s] = false
				if !l.open[1-s] {
					l.open[1-s] = true
				}
			}
			p.dual, p.stpLink = true, false
			w.down[p.link] = true
			p.aim(r)
			p.views()
			what = fmt.Sprintf("change %d, peer link lost", k)
			settled(what)
			w.down[p.link] = false
			p.dual, p.stpLink = false, true
			p.join()
			p.views()
			settled(what + ", back")
			for _, l := range p.legs {
				l.open[s] = true
			}
			p.aim(r)
			p.views()
			settled(what + ", back, vpcs open")
		}
	}
}

func TestVPCSpanningTreeRandom(t *testing.T) {
	for kind, vlans := range map[string][]int{"rstp": {1}, "pvst": {1, 10, 20}, "mst": {1, 10, 20}} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			seeds := int64(60)
			if os.Getenv("LAB_FULL") != "" || os.Getenv("STP_SEED") != "" {
				seeds = 1000
			}
			for seed := range seeds {
				if v := os.Getenv("STP_SEED"); v == "" || v == strconv.FormatInt(seed, 10) {
					pairRandom(t, kind, seed, vlans)
				}
			}
		})
	}
}

// peer-switch and system-mac typed on a running router: the spanning tree unit must see a
// change, and the engine must take the bridge ID at once, and give it back.
func TestVPCPeerSwitchLive(t *testing.T) {
	with := func(mode, more string) *Config {
		return mustIOS(t, strings.Replace(vpcTestConfig, "vlan 20\n", "vlan 20\n!\nspanning-tree mode "+mode+"\n", 1)+more)
	}
	for _, mode := range []string{"rstp", "mst", "rapid-pvst"} {
		before := with(mode, "")
		r := newRSTP(before, newFakeVHost("a", 1, []int{1, 10, 20}))
		id := func() string {
			switch e := r.engine().(type) {
			case *rstpBridge:
				return strings.ToLower(e.Status().BridgeID)
			case *mstpBridge:
				return strings.ToLower(e.Status()[0].BridgeID)
			case *pvstBridge:
				return strings.ToLower(e.Status()[0].BridgeID)
			}
			return ""
		}
		r.tick = 10 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { r.Run(ctx); close(done) }()
		rstpWait(t, mode+" running", func() bool { return r.pair() != nil && id() != "" })
		r.pair().update(vpcSTPView{Run: true, Session: 1, LinkUp: true})
		own := id()
		for _, x := range []struct{ more, mac string }{
			{"vpc domain 7\n peer-switch\n", "027670630007"},
			{"vpc domain 7\n peer-switch\n system-mac 0200.5e00.0009\n", "02005e000009"},
			{"", ""},
		} {
			cfg := with(mode, x.more)
			if reflect.DeepEqual(stpSpec(r.config()), stpSpec(cfg)) {
				t.Errorf("%s: %q is no change for the unit", mode, x.more)
			}
			r.reconfigure(ctx, cfg)
			got := id()
			if x.mac == "" && got != own || x.mac != "" && !strings.Contains(got, x.mac) {
				t.Errorf("%s: after %q the bridge is %s, want %s (own %s)", mode, x.more, got, x.mac, own)
			}
		}
		cancel()
		<-done
	}
}

// One router changes its mode before the other: what the other says is about the trees of its
// own mode, and must not close a port here. RSTP has one tree, and the state of an MST instance
// was taken for the port's.
func TestVPCModesDiffer(t *testing.T) {
	r := newRSTP(mustIOS(t, strings.Replace(vpcTestConfig, "vlan 20\n", "vlan 20\n!\nspanning-tree mode rstp\n", 1)), newFakeRHost("a", 1, "po1", "po10"))
	r.tick = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	rstpWait(t, "running", func() bool { return r.pair() != nil })
	p := r.pair()
	p.update(vpcSTPView{Follow: true, Session: 1, LinkUp: true, Open: map[string]bool{"po1": true}, PeerOpen: map[string]bool{"po1": true}})
	state := func() int {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.want["po1"]
	}
	seq := uint32(0)
	say := func(mode string, full bool, st ...vpcTreeState) {
		seq++
		p.message(&vpcSTPMsg{Mode: mode, Full: full, Seq: seq, States: st})
	}
	say("rstp", true, vpcTreeState{1, 0, kForwarding})
	rstpWait(t, "the leg forwards", func() bool { return state() == kForwarding })
	for range 20 { // the order in which trees are looked at is random
		say("mst", true, vpcTreeState{1, 0, kForwarding}, vpcTreeState{1, 1, kBlocking})
		say("rstp", false, vpcTreeState{1, 0, kForwarding}, vpcTreeState{1, 1, kBlocking})
		if state() != kForwarding {
			t.Fatal("a state of an MST instance closed the port")
		}
	}
	say("mst", false, vpcTreeState{1, 0, kBlocking})
	if state() != kForwarding {
		t.Fatal("a state of another mode was taken")
	}
	say("rstp", false, vpcTreeState{1, 0, kBlocking})
	if state() != kBlocking {
		t.Fatal("the primary's state was not taken")
	}
}

type flushOrder struct {
	vpcTreesIO
	did *[]string
}

func (f flushOrder) Flush(port string, _ int) { *f.did = append(*f.did, "flush "+port) }

// The other router is told to flush before this one flushes: what this one hears afterwards
// is told after that, and must not be forgotten there.
func TestVPCFlushOrder(t *testing.T) {
	var did []string
	p := vpcPlan{PeerLink: "pl", SystemMAC: "02:76:70:63:00:01", STP: "rstp", Legs: []vpcLeg{{ID: 1, Port: "po1"}}}
	x := newVPCTrees(p, nil, [6]byte{2}, flushOrder{did: &did}, func(m *vpcSTPMsg) bool {
		did = append(did, fmt.Sprint("tell ", m.Flush))
		return true
	})
	x.legs["po1"].running = true
	x.flush("po1", 0)
	x.flush("eth5", 0)
	if want := []string{"tell [{1 0}]", "flush po1", "flush eth5"}; !slices.Equal(did, want) {
		t.Fatal(did)
	}
}

// A daemon that starts over legs that are still open gives its engine no other port before
// the role is known: the engine opened a second way to the switch behind the leg, for as long
// as it did not know of the peer link and the legs.
func TestVPCRestartWaitsForRole(t *testing.T) {
	cfg := mustIOS(t, strings.Replace(vpcTestConfig, "vlan 20\n", "vlan 20\n!\nspanning-tree mode rstp\n", 1))
	open := map[string]bool{"po1": true}
	for _, x := range []struct {
		name  string
		late  bool
		views []vpcSTPView // the last one ends the wait
		run   bool
	}{
		{"secondary", false, []vpcSTPView{{}, {LinkUp: true, Open: open}, {Follow: true, LinkUp: true, Open: open}}, false},
		{"primary", false, []vpcSTPView{{LinkUp: true, Open: open}, {Run: true, LinkUp: true, Open: open}}, true},
		{"nothing is open", false, []vpcSTPView{{}}, false},
		{"the other router is silent", true, []vpcSTPView{{LinkUp: true, Open: open}}, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			h := newFakeRHost("a", 1, "eth9", "po1", "po10")
			for i := range h.ports {
				h.ports[i].State = "3" // as the last daemon left them
			}
			r := newRSTP(cfg, h)
			r.tick = time.Hour // nothing here waits for the next look
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { r.Run(ctx); close(done) }()
			defer func() { cancel(); <-done }()
			rstpWait(t, "running", func() bool { return r.pair() != nil })
			p := r.pair()
			known := func() (out []string) {
				for _, y := range r.Status().Ports {
					out = append(out, y.Name)
				}
				return out
			}
			if x.late {
				p.mu.Lock()
				p.started = p.started.Add(-2 * vpcRoleWait)
				p.mu.Unlock()
			}
			for i, v := range x.views {
				if i == 0 && len(v.Open) == 0 && len(x.views) > 1 {
					continue // the domain's engine does not run yet
				}
				if !x.late {
					r.sync(ctx, r.engine())
					if got := known(); len(got) != 0 || h.state("eth9") != -1 {
						t.Fatalf("before the role is known the engine has %v, eth9 was set to %d", got, h.state("eth9"))
					}
				}
				p.update(v)
			}
			rstpWait(t, "eth9 in the engine", func() bool { return slices.Contains(known(), "eth9") })
			p.mu.Lock()
			defer p.mu.Unlock()
			if len(x.views[len(x.views)-1].Open) > 0 && !p.linkIn {
				t.Error("the peer link is not in the engine")
			}
			if p.legs["po1"].running != x.run {
				t.Errorf("the engine runs the leg: %v, want %v", !x.run, x.run)
			}
		})
	}
	// without the domain's engine the ports do not wait for ever
	x := &vpcTrees{started: time.Unix(1e9, 0), now: func() time.Time { return time.Unix(1e9, 0).Add(vpcRoleWait) }}
	if x.waits() {
		t.Error("waits for ever")
	}
}
