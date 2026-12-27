package main

import (
	"fmt"
	"maps"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"testing"
)

// A network of switches with different spanning trees, without a kernel: MSTP, Rapid PVST+
// and RSTP engines joined by cables. Frames keep their form (IEEE or SSTP, with or without a
// tag), so each engine sees of another kind what it would see on a wire.

type swEnd struct {
	n    *swNode
	port string
}

type swFrame struct {
	to        swEnd
	sstp      bool
	tag, vlan int
	bpdu      []byte
	do        func() // something else that happens in its turn
}

type swNode struct {
	net     *swNet
	name    string
	e       stpEngine
	tree    func(vlan int) int // the tree of a VLAN; nil: one tree
	carries func(port string, vlan int) bool
	states  map[string]map[int]int
	flushes map[string]map[int]int
	learned map[swTree]bool // stopped forwarding and not flushed since
	peers   map[string]swEnd
	mute    map[string]bool // ports whose frames get lost on the way out
	tx      map[string]int
	rx      func(port string, f vpcBPDU) bool // takes a BPDU before the engine (mlag_stp_test.go)
	ticked  func()
	off     bool // a daemon that does not run
}

type swNet struct {
	t     *testing.T
	nodes map[string]*swNode
	names []string
	links [][2]swEnd
	down  map[int]bool
	q     []swFrame
}

func newSwNet(t *testing.T) *swNet {
	return &swNet{t: t, nodes: map[string]*swNode{}, down: map[int]bool{}}
}

// swIO1 is the way out of an engine with one tree.
type swIO1 struct{ *swNode }

func (io swIO1) SetState(port string, st int) { io.swNode.SetState(port, 0, st) }
func (io swIO1) Flush(port string)            { io.swNode.Flush(port, 0) }

func (n *swNode) Send(port string, bpdu []byte) { n.send(port, swFrame{bpdu: slices.Clone(bpdu)}) }
func (n *swNode) SendSSTP(port string, tag, vlan int, bpdu []byte) {
	n.send(port, swFrame{sstp: true, tag: tag, vlan: vlan, bpdu: slices.Clone(bpdu)})
}

func (n *swNode) send(port string, f swFrame) {
	n.tx[port]++
	if to, ok := n.peers[port]; ok && !n.mute[port] {
		f.to = to
		n.net.q = append(n.net.q, f)
	}
}

func (n *swNode) SetState(port string, tree, st int) {
	if n.states[port] == nil {
		n.states[port] = map[int]int{}
	}
	if n.states[port][tree] == kForwarding && st != kForwarding {
		n.learned[swTree{port, tree}] = true
	}
	n.states[port][tree] = st
}

type swTree struct {
	port string
	tree int
}

// forgets checks that a port which became an alternate or a backup was flushed after it was
// blocked: until then a frame that arrives teaches the bridge an address behind it.
func (n *swNode) forgets() {
	for x := range n.learned {
		if r := n.in(x.tree, x.port).Role; r == "alternate" || r == "backup" {
			n.net.t.Errorf("%s: port %s, tree %d is %s and was not flushed after it was blocked", n.name, x.port, x.tree, r)
		}
		delete(n.learned, x)
	}
}

func (n *swNode) Flush(port string, tree int) {
	delete(n.learned, swTree{port, tree})
	if n.flushes[port] == nil {
		n.flushes[port] = map[int]int{}
	}
	n.flushes[port][tree]++
}

func (w *swNet) node(name string) *swNode {
	n := &swNode{net: w, name: name, states: map[string]map[int]int{}, flushes: map[string]map[int]int{}, learned: map[swTree]bool{}, peers: map[string]swEnd{}, mute: map[string]bool{}, tx: map[string]int{},
		carries: func(string, int) bool { return true }}
	w.nodes[name] = n
	w.names = append(w.names, name)
	return n
}

func swMAC(i int) [6]byte { return [6]byte{2, 0, 0, 0, 0, byte(i)} }

func (w *swNet) mst(name string, mac int, conf mstpConf) *swNode {
	n := w.node(name)
	n.e = newMSTPBridge(name, conf, swMAC(mac), n)
	n.tree = func(v int) int { return int(conf.VLANs[v]) }
	return n
}

func (w *swNet) rstp(name string, mac int, prio uint16) *swNode {
	n := w.node(name)
	n.e = newRSTPBridge(name, rstpConf{Priority: prio}, swMAC(mac), swIO1{n})
	return n
}

func (w *swNet) pvst(name string, mac int, prio map[int]uint16) *swNode {
	n := w.node(name)
	c := pvstConf{VLANs: map[int]rstpConf{}}
	for v, p := range prio {
		c.VLANs[v] = rstpConf{Priority: p + uint16(v)}
	}
	n.e = newPVSTBridge(c, swMAC(mac), n)
	n.tree = func(v int) int { return v }
	return n
}

// port adds a port; conf changes its settings.
func (n *swNode) port(name string, no int, conf rstpPortConf) {
	conf.No = no
	switch e := n.e.(type) {
	case *mstpBridge:
		e.AddPort(name, mstpPortConf{rstpPortConf: conf})
	case *rstpBridge:
		e.AddPort(name, conf)
	case *pvstBridge:
		e.AddPort(name, pvstPortConf{rstpPortConf: conf, Trunk: true, Native: 1, VLANs: slices.Sorted(maps.Keys(e.trees))})
	}
}

// link joins two ports, which are created if they do not exist.
func (w *swNet) link(a, ap, b, bp string) int {
	na, nb := w.nodes[a], w.nodes[b]
	for _, x := range []swEnd{{na, ap}, {nb, bp}} {
		if x.n.states[x.port] == nil {
			x.n.port(x.port, len(x.n.peers)+1, rstpPortConf{})
		}
	}
	na.peers[ap], nb.peers[bp] = swEnd{nb, bp}, swEnd{na, ap}
	w.links = append(w.links, [2]swEnd{{na, ap}, {nb, bp}})
	return len(w.links) - 1
}

func (w *swNet) set(link int, up bool) {
	w.down[link] = !up
	for _, x := range w.links[link] {
		x.n.e.LinkChange(x.port, up, 1000, true)
	}
	w.pump()
}

func (w *swNet) up() {
	for i := range w.links {
		if !w.down[i] {
			w.set(i, true)
		}
	}
}

func (w *swNet) linkOf(e swEnd) int {
	return slices.IndexFunc(w.links, func(l [2]swEnd) bool { return l[0] == e || l[1] == e })
}

func (w *swNet) pump() {
	for i := 0; len(w.q) > 0; i++ {
		if i > 200000 {
			w.t.Fatal("BPDUs without end")
		}
		f := w.q[0]
		w.q = w.q[1:]
		if f.do != nil {
			f.do()
			continue
		}
		if w.down[w.linkOf(f.to)] {
			continue
		}
		if f.to.n.off || f.to.n.rx != nil && f.to.n.rx(f.to.port, vpcBPDU{SSTP: f.sstp, Tag: f.tag, VLAN: f.vlan, Data: f.bpdu}) {
			continue
		}
		p, ok := f.to.n.e.(*pvstBridge)
		switch {
		case !f.sstp:
			f.to.n.e.Receive(f.to.port, f.bpdu)
		case ok:
			p.ReceiveSSTP(f.to.port, f.tag, f.vlan, f.bpdu)
		}
	}
	for _, n := range w.nodes {
		n.forgets()
	}
}

func (w *swNet) run(secs int, each func()) {
	for range secs {
		for _, n := range w.names {
			if w.nodes[n].off {
				continue
			}
			w.nodes[n].e.Tick()
			if f := w.nodes[n].ticked; f != nil {
				f()
			}
			w.pump()
			if each != nil {
				each()
			}
		}
	}
}

func (e swEnd) status(vlan int) stpPortStatus {
	if e.n.tree != nil {
		return e.n.in(e.n.tree(vlan), e.port)
	}
	return e.n.in(0, e.port)
}

func (n *swNode) state(port string, vlan int) int {
	t := 0
	if n.tree != nil {
		t = n.tree(vlan)
	}
	return n.states[port][t]
}

// check walks a VLAN's active topology. It must be free of loops and, with spans, reach
// everything the cables reach.
func (w *swNet) check(vlan int, spans bool) error {
	active, wired := map[string]string{}, map[string]string{}
	var find func(m map[string]string, x string) string
	find = func(m map[string]string, x string) string {
		if m[x] == "" || m[x] == x {
			return x
		}
		return find(m, m[x])
	}
	for i, l := range w.links {
		if w.down[i] {
			continue
		}
		a, b := l[0], l[1]
		ra, rb := find(wired, a.n.name), find(wired, b.n.name)
		if ra != rb {
			wired[ra] = rb
		}
		if a.n.state(a.port, vlan) != kForwarding || b.n.state(b.port, vlan) != kForwarding {
			continue
		}
		ra, rb = find(active, a.n.name), find(active, b.n.name)
		if ra == rb {
			return fmt.Errorf("VLAN %d: a loop over %s/%s - %s/%s", vlan, a.n.name, a.port, b.n.name, b.port)
		}
		active[ra] = rb
	}
	if spans {
		// the two ends agree: one of them is designated
		for i, l := range w.links {
			if a, b := l[0].status(vlan), l[1].status(vlan); !w.down[i] && (a.Role == "designated") == (b.Role == "designated") {
				return fmt.Errorf("VLAN %d: %s/%s is %s, %s/%s is %s", vlan, l[0].n.name, l[0].port, a.Role, l[1].n.name, l[1].port, b.Role)
			}
		}
		for _, x := range w.names {
			for _, y := range w.names {
				if find(wired, x) == find(wired, y) && find(active, x) != find(active, y) {
					return fmt.Errorf("VLAN %d: %s does not reach %s", vlan, x, y)
				}
			}
		}
	}
	return nil
}

func (w *swNet) must(vlans ...int) {
	w.t.Helper()
	for _, v := range vlans {
		if err := w.check(v, true); err != nil {
			w.t.Fatalf("%v\n%s", err, w.dump())
		}
	}
}

func (n *swNode) status() []stpInstanceStatus {
	switch e := n.e.(type) {
	case *mstpBridge:
		return e.Status()
	case *pvstBridge:
		return e.Status()
	case *rstpBridge:
		return []stpInstanceStatus{e.Instance()}
	}
	return nil
}

func (w *swNet) dump() string {
	s := "links:"
	for i, l := range w.links {
		if !w.down[i] {
			s += fmt.Sprintf(" %s/%s-%s/%s", l[0].n.name, l[0].port, l[1].n.name, l[1].port)
		}
	}
	s += "\n"
	for _, n := range w.names {
		for _, i := range w.nodes[n].status() {
			s += fmt.Sprintf("%s %s id %s root %s cost %d via %s%s\n", n, i.Name, i.BridgeID, i.RootID, i.RootCost, i.RootPort, i.MasterPort)
			for _, p := range i.Ports {
				s += fmt.Sprintf("    %s %s %s cost %d %s %s fd %d\n", p.Name, p.Role, p.State, p.Cost, p.Boundary, p.Inconsistent, p.FwdTimer)
			}
		}
	}
	return s
}

func (n *swNode) in(tree int, port string) stpPortStatus {
	for _, i := range n.status() {
		if i.ID != tree {
			continue
		}
		for _, p := range i.Ports {
			if p.Name == port {
				return p
			}
		}
	}
	return stpPortStatus{}
}

// ---------------------------------------------------------------- random networks

func swRegion(name string, prio [3]uint16) mstpConf {
	c := mstpConf{Name: name, Revision: 1, Instances: []mstpInstConf{{0, prio[0]}, {1, prio[1]}, {2, prio[2]}}}
	for v := 10; v < 20; v++ {
		c.VLANs[v] = 1
	}
	for v := 20; v < 30; v++ {
		c.VLANs[v] = 2
	}
	return c
}

// swRandom builds a random network, breaks and repairs links, and checks every VLAN of
// interest: never a loop once it has converged for the first time, and full reach after
// every change.
//
// A loop may be there for a moment: after the loss of the root, old
// information goes around until it is too old, and two bridges can each take the other for
// the way to it while the BPDU that says otherwise waits for the transmit hold count. That
// is a property of the protocol (Elmeleegy, Cox and Ng, "On count-to-infinity induced
// forwarding loops in Ethernet networks", 2006). It ends when
// the information has passed 20 bridges (max age). A port sends six BPDUs at once and then
// one a second (the transmit hold count), so this takes at most about 20 seconds.
func swRandom(t *testing.T, seed int64, make func(w *swNet, r *rand.Rand, i int, name string), vlans []int) {
	const lasting = 20
	r := rand.New(rand.NewSource(seed))
	w := newSwNet(t)
	n := 2 + r.Intn(5)
	name := func(i int) string { return "s" + string(rune('a'+i)) }
	for i := range n {
		make(w, r, i, name(i))
	}
	ports := map[string]int{}
	port := func(s string) string { ports[s]++; return fmt.Sprintf("p%d", ports[s]) }
	for i := 1; i < n; i++ { // connected
		a, b := name(i), name(r.Intn(i))
		w.link(a, port(a), b, port(b))
	}
	for range r.Intn(2 * n) {
		a, b := name(r.Intn(n)), name(r.Intn(n))
		if a != b {
			w.link(a, port(a), b, port(b))
		}
	}
	since := map[int]int{} // checks in a row with a loop
	loops := func(when string) func() {
		return func() {
			for _, v := range vlans {
				err := w.check(v, false)
				if err == nil {
					since[v] = 0
				} else if since[v]++; since[v] > lasting*n {
					t.Fatalf("seed %d, %s: %v\n%s", seed, when, err, w.dump())
				}
			}
		}
	}
	w.up()
	loops("links up")()
	w.run(60, loops("start"))
	spans := func(when string) {
		for _, v := range vlans {
			if err := w.check(v, true); err != nil {
				t.Fatalf("seed %d, %s: %v\n%s", seed, when, err, w.dump())
			}
		}
	}
	spans("start")
	for k := range 4 {
		l := r.Intn(len(w.links))
		w.set(l, w.down[l])
		what := fmt.Sprintf("change %d, link %d down %v", k, l, w.down[l])
		loops(what)()
		// information about a root that is gone may go around until its age of 20 bridges
		w.run(130, loops(what))
		spans(what)
		node := w.nodes[name(r.Intn(n))]
		what = fmt.Sprintf("change %d, %s %s", k, node.name, node.reconfigure(r))
		loops(what)()
		w.run(130, loops(what))
		spans(what)
	}
}

// reconfigure gives a running bridge other priorities, or takes it to another region.
func (n *swNode) reconfigure(r *rand.Rand) string {
	prio := func() uint16 { return uint16(1+r.Intn(15)) * 4096 }
	defer n.net.pump()
	switch e := n.e.(type) {
	case *mstpBridge:
		c := swRegion(e.conf.Name, [3]uint16{prio(), prio(), prio()})
		if r.Intn(2) == 0 {
			c.Name = map[string]string{"r": "q", "q": "r"}[c.Name]
		}
		e.SetConf(c)
		return fmt.Sprintf("in region %s with %v", c.Name, c.Instances)
	case *pvstBridge:
		c := pvstConf{VLANs: map[int]rstpConf{}}
		for _, v := range slices.Sorted(maps.Keys(e.trees)) {
			c.VLANs[v] = rstpConf{Priority: prio() + uint16(v)}
		}
		e.SetConf(c)
	case *rstpBridge:
		e.SetConf(rstpConf{Priority: prio()})
	}
	return "with other priorities"
}

func TestSTPRandomNetworks(t *testing.T) {
	prio := func(r *rand.Rand) uint16 { return uint16(1+r.Intn(15)) * 4096 }
	kinds := map[string]struct {
		make  func(w *swNet, r *rand.Rand, i int, name string)
		vlans []int
	}{
		"one region": {func(w *swNet, r *rand.Rand, i int, name string) {
			w.mst(name, i+1, swRegion("r", [3]uint16{prio(r), prio(r), prio(r)}))
		}, []int{1, 10, 20}},
		"regions": {func(w *swNet, r *rand.Rand, i int, name string) {
			w.mst(name, i+1, swRegion([]string{"r", "q"}[r.Intn(2)], [3]uint16{prio(r), prio(r), prio(r)}))
		}, []int{1, 10, 20}},
		"regions and RSTP": {func(w *swNet, r *rand.Rand, i int, name string) {
			if r.Intn(3) == 0 {
				w.rstp(name, i+1, prio(r))
				return
			}
			w.mst(name, i+1, swRegion([]string{"r", "q"}[r.Intn(2)], [3]uint16{prio(r), prio(r), prio(r)}))
		}, []int{1, 10, 20}},
		"rapid-pvst": {func(w *swNet, r *rand.Rand, i int, name string) {
			w.pvst(name, i+1, map[int]uint16{1: prio(r), 10: prio(r), 20: prio(r)})
		}, []int{1, 10, 20}},
	}
	for kind, k := range kinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			seeds := int64(60)
			if os.Getenv("LAB_FULL") != "" || os.Getenv("STP_SEED") != "" {
				seeds = 400
			}
			for seed := range seeds {
				if v := os.Getenv("STP_SEED"); v != "" && v != strconv.FormatInt(seed, 10) {
					continue // to look at one
				}
				swRandom(t, seed, k.make, k.vlans)
			}
		})
	}
}
