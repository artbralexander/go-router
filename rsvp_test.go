package main

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// teNet is a network of TE managers in simulated time. The links lose, double and reorder
// messages; the topology reaches every router a while after a change, as an IGP does it.
type teNet struct {
	t     *testing.T
	rng   *rand.Rand
	now   time.Time
	nodes map[string]*teTestNode
	links []*teTestLink
	queue []teFlight
	loss  float64
	view  time.Time // when the topology is told next
	watch func()    // after every event
	sent  map[uint8]int
}

type teFlight struct {
	at   time.Time
	to   *teTestNode
	ifn  string
	src  netip.Addr
	ttl  uint8
	data []byte
}

type teTestNode struct {
	net  *teNet
	name string
	rid  netip.Addr
	te   *TE
	lfib *srLFIB
	conf teConf
	dead bool
}

type teTestLink struct {
	ends [2]*teTestNode
	addr [2]netip.Addr
	name [2]string
	cost uint32
	down bool // the routers notice
	cut  bool // they do not
	gone bool // the IGP does
	kbps int
}

func newTENet(t *testing.T, seed uint64) *teNet {
	return &teNet{t: t, rng: rand.New(rand.NewPCG(seed, 9)), now: time.Unix(1700000000, 0), nodes: map[string]*teTestNode{}, sent: map[uint8]int{}}
}

func (n *teNet) node(name string) *teTestNode {
	if x := n.nodes[name]; x != nil {
		return x
	}
	i := len(n.nodes) + 1
	x := &teTestNode{net: n, name: name, rid: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), lfib: &srLFIB{m: map[uint32][]lfibPath{}}}
	x.conf = teConf{RSVP: rsvpConf{Refresh: 30 * time.Second, Misses: 4}, Reopt: time.Hour, Router: x.rid, Paths: map[string][]TEHop{}}
	n.nodes[name] = x
	x.boot()
	return x
}

func (x *teTestNode) boot() {
	n := x.net
	labels := newLabelSpace()
	labels.SetRange(uint32(1000*len(n.nodes)+1000), uint32(1000*len(n.nodes)+1999)) // no label is right by chance
	x.te = newTE(labels, x.lfib)
	x.te.log = discardLogger()
	x.te.eng.log = discardLogger()
	x.te.eng.rnd = n.rng.Float64
	x.te.clock = func() time.Time { return n.now }
	x.te.own = func() []netip.Addr {
		out := []netip.Addr{x.rid}
		for _, l := range n.links {
			for s, e := range l.ends {
				if e == x {
					out = append(out, l.addr[s])
				}
			}
		}
		return out
	}
	x.te.link = func(name string) teLinkState {
		for i, l := range n.links {
			for s, e := range l.ends {
				if e == x && l.name[s] == name {
					return teLinkState{Index: i + 1, Prefix: netip.PrefixFrom(l.addr[s], 24), Up: !l.down, Mbps: 1000}
				}
			}
		}
		if strings.HasPrefix(name, "Tunnel") {
			return teLinkState{Index: 1000 + atoi(name[6:]), Up: true}
		}
		return teLinkState{}
	}
	x.te.send = func(p rsvpPacket) error { n.packet(x, p); return nil }
}

func (n *teNet) link(a, b string, cost uint32, kbps int) *teTestLink {
	x, y := n.node(a), n.node(b)
	i := byte(len(n.links) + 1)
	l := &teTestLink{ends: [2]*teTestNode{x, y}, cost: cost, kbps: kbps, addr: [2]netip.Addr{netip.AddrFrom4([4]byte{10, 0, i, 1}), netip.AddrFrom4([4]byte{10, 0, i, 2})},
		name: [2]string{fmt.Sprintf("to-%s-%d", b, i), fmt.Sprintf("to-%s-%d", a, i)}}
	n.links = append(n.links, l)
	for s, e := range l.ends {
		w := cost
		e.conf.Ifaces = append(e.conf.Ifaces, TEIface{Name: l.name[s], Tunnels: true, RSVP: true, Kbps: kbps, Weight: &w})
	}
	return l
}

// apply gives every router its configuration.
func (n *teNet) apply() {
	for _, x := range n.sorted() {
		x.apply()
	}
}

func (x *teTestNode) apply() {
	c := x.conf
	c.Tunnels = slices.Clone(c.Tunnels)
	x.te.configure(x.net.now, &c)
}

func (n *teNet) sorted() []*teTestNode {
	var out []*teTestNode
	for _, x := range n.nodes {
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b *teTestNode) int { return a.rid.Compare(b.rid) })
	return out
}

func (x *teTestNode) tunnel(id int, tail string, t TETunnel) {
	if len(t.Options) == 0 {
		t.Options = []TEPathOption{{Pref: 10}}
	}
	name := fmt.Sprintf("Tunnel%d", id)
	x.conf.Tunnels = slices.DeleteFunc(x.conf.Tunnels, func(c teTunConf) bool { return c.Name == name })
	x.conf.Tunnels = append(x.conf.Tunnels, teTunConf{Name: name, ID: uint16(id), Tail: x.net.nodes[tail].rid, TETunnel: t})
}

func (n *teNet) endOf(x *teTestNode, ifname string) (*teTestLink, int) {
	for _, l := range n.links {
		for s, e := range l.ends {
			if e == x && l.name[s] == ifname {
				return l, s
			}
		}
	}
	return nil, 0
}

func (n *teNet) packet(from *teTestNode, p rsvpPacket) {
	if ms, err := decodeRSVP(p.Data); err != nil {
		n.t.Fatalf("%s sends a message nobody can read: %v", from.name, err)
	} else {
		n.sent[ms[0].Type]++
	}
	var to *teTestNode
	ifn := ""
	if p.NextHop.IsValid() {
		l, s := n.endOf(from, p.Iface)
		if l == nil || l.addr[1-s] != p.NextHop {
			n.t.Fatalf("%s sends to %s through %s, where nobody has that address", from.name, p.NextHop, p.Iface)
		}
		if l.down || l.cut {
			return
		}
		to, ifn = l.ends[1-s], l.name[1-s]
		if len(p.Labels) > 0 {
			end, last, err := n.walk(to, p.Labels, 0)
			if err != nil {
				return
			}
			to, ifn = end, last
			if ifn == "" {
				ifn = l.name[1-s]
			}
		}
	} else {
		for _, l := range n.links { // some way there
			for s, e := range l.ends {
				if !l.down && !l.cut && slices.Contains(e.te.own(), p.Dst) {
					to, ifn = e, l.name[s]
				}
			}
		}
	}
	if to == nil {
		return
	}
	for copies := 1; copies > 0; copies-- {
		if n.rng.Float64() < n.loss {
			continue
		}
		if n.loss > 0 && n.rng.IntN(10) == 0 {
			copies++
		}
		d := 2 * time.Millisecond
		if n.loss > 0 {
			d += time.Duration(n.rng.IntN(200)) * time.Millisecond
		}
		n.queue = append(n.queue, teFlight{n.now.Add(d), to, ifn, p.Src, p.TTL, p.Data})
	}
}

// walk follows a labelled packet to the router that has to look at what is under the labels.
func (n *teNet) walk(at *teTestNode, labels []uint32, hops int) (*teTestNode, string, error) {
	in := ""
	for len(labels) > 0 {
		if hops++; hops > 30 {
			return nil, "", fmt.Errorf("a loop at %s", at.name)
		}
		ps, ok := at.lfib.get(labels[0])
		if !ok || at.dead {
			return nil, "", fmt.Errorf("%s does not know label %d", at.name, labels[0])
		}
		p := ps[0]
		l := n.links[p.Ifindex-1]
		s := 0
		if l.ends[1] == at {
			s = 1
		}
		if l.ends[s] != at || l.addr[1-s] != p.NextHop {
			return nil, "", fmt.Errorf("%s sends label %d to a next hop that is not there", at.name, labels[0])
		}
		if l.down || l.cut {
			return nil, "", fmt.Errorf("%s sends label %d into a dead link", at.name, labels[0])
		}
		labels = append(slices.Clone(p.Out), labels[1:]...)
		at, in = l.ends[1-s], l.name[1-s]
	}
	return at, in, nil
}

// reach follows a packet of a tunnel and says which routers it passes.
func (x *teTestNode) reach(id int) error {
	n := x.net
	x.te.mu.Lock()
	x.te.publishForwarding()
	x.te.mu.Unlock()
	f := (*x.te.fwd.Load())[1000+id]
	if !f.Path.NextHop.IsValid() {
		return fmt.Errorf("Tunnel%d of %s is down: %s", id, x.name, x.te.tunnels[fmt.Sprintf("Tunnel%d", id)].reason)
	}
	l := n.links[f.Path.Ifindex-1]
	s := 0
	if l.ends[1] == x {
		s = 1
	}
	if l.down || l.cut {
		return fmt.Errorf("Tunnel%d of %s goes into a dead link", id, x.name)
	}
	end, _, err := n.walk(l.ends[1-s], f.Path.Out, 0)
	if err == nil && end.rid != f.Tail {
		err = fmt.Errorf("Tunnel%d of %s ends at %s", id, x.name, end.name)
	}
	return err
}

func (n *teNet) tell() {
	v := map[string]*teNode{}
	for _, x := range n.nodes {
		if x.dead {
			continue
		}
		v[x.name] = &teNode{ID: x.name, Addr: x.rid}
	}
	for _, l := range n.links {
		if l.down || l.gone || l.ends[0].dead || l.ends[1].dead {
			continue
		}
		for s, e := range l.ends {
			ps := e.te.current()
			if ps == nil {
				continue
			}
			a := ps.Links[l.name[s]]
			a.Local, a.Remote = l.addr[s], l.addr[1-s]
			v[e.name].Links = append(v[e.name].Links, teLink{To: l.ends[1-s].name, IGP: l.cost, teAttrs: a})
		}
	}
	for _, x := range n.sorted() {
		if !x.dead {
			x.te.publish("ospf", []*teView{{Proto: "ospf", Area: "0.0.0.0", Self: x.name, Nodes: v}})
		}
	}
}

func (n *teNet) run(d time.Duration) {
	end := n.now.Add(d)
	tick := n.now
	for {
		next := tick
		k := -1
		for i, f := range n.queue {
			if !f.at.After(next) && (k < 0 || f.at.Before(n.queue[k].at)) {
				next, k = f.at, i
			}
		}
		if next.After(end) {
			n.now = end
			return
		}
		n.now = next
		if k >= 0 {
			f := n.queue[k]
			n.queue = slices.Delete(n.queue, k, k+1)
			if !f.to.dead {
				f.to.te.Input(f.ifn, f.src, f.ttl, f.data)
			}
		} else {
			if !n.now.Before(n.view) {
				n.view = n.now.Add(2 * time.Second)
				n.tell()
			}
			for _, x := range n.sorted() {
				if !x.dead {
					x.te.step(n.now)()
				}
			}
			tick = n.now.Add(200 * time.Millisecond)
		}
		if n.watch != nil {
			n.watch()
		}
	}
}

func (l *teTestLink) fail(tell bool) {
	l.cut = true
	if tell {
		l.down = true
		for _, e := range l.ends {
			e.te.linkEvent(slices.Index(e.net.links, l)+1, false)
		}
	}
}

// clean fails unless a router has no path, label or bandwidth in use.
func (x *teTestNode) clean() error {
	var left []string
	for _, l := range x.te.eng.all() {
		left = append(left, fmt.Sprintf("path %d.%d from %s", l.Session.Tunnel, l.Sender.LSP, l.Sender.Addr))
	}
	for _, i := range x.te.eng.ifs {
		if len(i.booked) > 0 {
			left = append(left, fmt.Sprintf("bandwidth on %s", i.Name))
		}
	}
	if len(x.lfib.m) > 0 {
		left = append(left, fmt.Sprintf("%d labels", len(x.lfib.m)))
	}
	if len(x.te.labels.used) > 0 {
		left = append(left, fmt.Sprintf("allocated %v", x.te.labels.used))
	}
	if e := x.te.eng; len(e.groups) > 0 || len(e.out) > 0 || len(e.in) > 0 {
		left = append(left, fmt.Sprintf("%d resv, %d sent and %d received message IDs", len(e.groups), len(e.out), len(e.in)))
	}
	if left == nil {
		return nil
	}
	return fmt.Errorf("%s has left: %s", x.name, strings.Join(left, "; "))
}

func (x *teTestNode) mustReach(id int) {
	x.net.t.Helper()
	if err := x.reach(id); err != nil {
		x.net.t.Fatal(err)
	}
}

func (x *teTestNode) route(id int) string {
	p := x.te.tunnels[fmt.Sprintf("Tunnel%d", id)].cur
	if p == nil {
		return "down"
	}
	var out []string
	for _, s := range p.steps {
		out = append(out, s.Node)
	}
	return strings.Join(out, " ")
}

// diamond: a - b - d - e and a - c - d - e, the way over c costs more.
func diamond(t *testing.T, seed uint64) (*teNet, map[string]*teTestLink) {
	n := newTENet(t, seed)
	l := map[string]*teTestLink{}
	l["ab"], l["bd"] = n.link("a", "b", 10, 10000), n.link("b", "d", 10, 10000)
	l["ac"], l["cd"] = n.link("a", "c", 20, 10000), n.link("c", "d", 20, 10000)
	l["de"] = n.link("d", "e", 10, 100000)
	return n, l
}

func TestRSVPTunnel(t *testing.T) {
	for _, reduction := range []bool{false, true} {
		for i, loss := range []float64{0, 0.1, 0.1, 0.1} {
			t.Run(fmt.Sprintf("reduction %v loss %v", reduction, loss), func(t *testing.T) {
				n, _ := diamond(t, uint64(i+1))
				for _, x := range n.nodes {
					x.conf.RSVP.Reduction, x.conf.RSVP.Hello = reduction, true
				}
				n.loss = loss
				a := n.nodes["a"]
				a.tunnel(1, "e", TETunnel{Kbps: 4000, Record: true})
				n.apply()
				n.run(60 * time.Second)
				a.mustReach(1)
				if r := a.route(1); r != "b d e" {
					t.Errorf("path %q", r)
				}
				if f := n.nodes["b"].te.current().Links["to-d-2"].Free; f[7] != 6000*125 || f[6] != 10000*125 {
					t.Errorf("free on b-d: %v", f)
				}
				if rr := a.te.tunnels["Tunnel1"].cur.lsp.RRODown; len(rr) != 3 {
					t.Errorf("recorded route %v", rr)
				}
				up := a.te.tunnels["Tunnel1"].since
				n.sent = map[uint8]int{}
				n.run(20 * time.Minute)
				a.mustReach(1)
				if x := a.te.tunnels["Tunnel1"]; x.since != up || x.ups != 1 {
					t.Errorf("the tunnel flapped: %+v", x.hist)
				}
				if reduction && loss == 0 && (n.sent[rsvpPath] > 0 || n.sent[rsvpSrefresh] == 0) {
					t.Errorf("messages with refresh reduction: %v", n.sent)
				}
				a.conf.Tunnels = nil
				a.apply()
				n.run(13 * time.Minute) // a lost tear needs the timeout, on every link that loses it
				for _, x := range n.sorted() {
					if err := x.clean(); err != nil {
						t.Error(err)
					}
				}
			})
		}
	}
}

// TestRSVPMakeBeforeBreak: a tunnel changes its bandwidth and its path without a moment in
// which its packets do not arrive, although the link has no room for both paths.
func TestRSVPMakeBeforeBreak(t *testing.T) {
	n, l := diamond(t, 2)
	a := n.nodes["a"]
	a.tunnel(1, "e", TETunnel{Kbps: 6000})
	n.apply()
	n.run(10 * time.Second)
	a.mustReach(1)
	n.watch = func() {
		if err := a.reach(1); err != nil {
			t.Fatalf("at %s: %v", n.now.Format("05.000"), err)
		}
	}
	a.tunnel(1, "e", TETunnel{Kbps: 9000})
	a.apply()
	n.run(20 * time.Second)
	if f := n.nodes["b"].te.current().Links["to-d-2"].Free[7]; f != 1000*125 {
		t.Errorf("free after the change: %d", f)
	}
	if a.route(1) != "b d e" {
		t.Errorf("path %q", a.route(1))
	}
	// b-d becomes expensive: the next look for a better path moves the tunnel
	w := uint32(100)
	for _, x := range n.nodes {
		for i := range x.conf.Ifaces {
			if x.conf.Ifaces[i].Name == l["bd"].name[0] || x.conf.Ifaces[i].Name == l["bd"].name[1] {
				x.conf.Ifaces[i].Weight = &w
			}
		}
	}
	a.conf.Reopt = 30 * time.Second
	n.apply()
	n.run(2 * time.Hour)
	if a.route(1) != "c d e" {
		t.Errorf("path %q after the reoptimization", a.route(1))
	}
	if len(n.nodes["b"].te.eng.all()) != 0 {
		t.Error("b still has the old path")
	}
}

func TestRSVPBandwidth(t *testing.T) {
	n, _ := diamond(t, 3)
	a := n.nodes["a"]
	five, two, three := 5, 2, 3
	a.tunnel(1, "e", TETunnel{Kbps: 7000, Setup: &five})
	n.apply()
	n.run(10 * time.Second)
	a.tunnel(2, "e", TETunnel{Kbps: 7000, Setup: &five})
	a.apply()
	n.run(10 * time.Second)
	if a.route(1) != "b d e" || a.route(2) != "c d e" {
		t.Fatalf("paths %q and %q", a.route(1), a.route(2))
	}
	a.tunnel(3, "e", TETunnel{Kbps: 7000, Setup: &five})
	a.apply()
	n.run(30 * time.Second)
	if x := a.te.tunnels["Tunnel3"]; x.cur != nil || !strings.Contains(x.reason, "enough bandwidth") {
		t.Errorf("a third tunnel: %q", x.reason)
	}
	// a better one takes the place of the first, which has nowhere to go
	a.tunnel(3, "e", TETunnel{Kbps: 7000, Setup: &three, Hold: &two})
	a.apply()
	n.run(30 * time.Second)
	a.mustReach(3)
	if a.route(3) != "b d e" || a.route(2) != "c d e" || a.route(1) != "down" {
		t.Errorf("after preemption: %q, %q, %q", a.route(1), a.route(2), a.route(3))
	}
	for _, x := range n.nodes {
		for _, i := range x.te.eng.ifs {
			var sum uint64
			for _, b := range i.sessions() {
				sum += b.rate
			}
			if sum > i.Bytes {
				t.Errorf("%s %s: %d of %d booked", x.name, i.Name, sum, i.Bytes)
			}
		}
	}
}

// TestRSVPLinkFailure: the tunnel moves when a link on its way fails, told by its router,
// or found out by hellos, or by the timeout of the state.
func TestRSVPLinkFailure(t *testing.T) {
	for _, how := range []string{"told", "hello", "igp", "timeout"} {
		t.Run(how, func(t *testing.T) {
			n, l := diamond(t, 4)
			for _, x := range n.nodes {
				x.conf.RSVP.Hello = how == "hello"
			}
			a := n.nodes["a"]
			a.tunnel(1, "e", TETunnel{Kbps: 1000})
			n.apply()
			n.run(20 * time.Second)
			a.mustReach(1)
			l["bd"].fail(how == "told")
			within := map[string]time.Duration{"told": 3 * time.Second, "hello": 9 * time.Second, "igp": 5 * time.Second, "timeout": 165 * time.Second}[how]
			l["bd"].gone = how == "igp"
			n.run(within)
			if how == "timeout" {
				if err := a.reach(1); err == nil || !strings.Contains(err.Error(), "is down") {
					t.Errorf("after the timeout: %v", err)
				}
				l["bd"].gone = true
				n.run(time.Minute)
			}
			a.mustReach(1)
			if x := a.te.tunnels["Tunnel1"]; how == "igp" && x.ups != 1 {
				t.Errorf("not make before break: %+v", x.hist)
			}
			if a.route(1) != "c d e" {
				t.Errorf("path %q", a.route(1))
			}
			n.run(4 * time.Minute)
			a.mustReach(1)
			if err := n.nodes["b"].clean(); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestRSVPReoptimizeAfterFailure: a link that failed is used again when the operator says so,
// not only after the time it is left out; and every path has an LSP ID of its own.
func TestRSVPReoptimizeAfterFailure(t *testing.T) {
	n, l := diamond(t, 5)
	a := n.nodes["a"]
	a.tunnel(1, "e", TETunnel{Kbps: 1000})
	a.tunnel(2, "e", TETunnel{Kbps: 1000})
	n.apply()
	n.run(20 * time.Second)
	l["bd"].fail(true)
	n.run(3 * time.Second)
	if a.route(1) != "c d e" {
		t.Fatalf("path %q", a.route(1))
	}
	if x, y := a.te.tunnels["Tunnel1"].cur.lsp.Sender.LSP, a.te.tunnels["Tunnel2"].cur.lsp.Sender.LSP; x == y {
		t.Errorf("both tunnels have LSP ID %d", x)
	}
	l["bd"].down, l["bd"].cut = false, false
	for _, e := range l["bd"].ends {
		e.te.linkEvent(slices.Index(n.links, l["bd"])+1, true)
	}
	n.run(3 * time.Second)
	if err := a.te.Reoptimize(""); err != nil {
		t.Fatal(err)
	}
	n.run(3 * time.Second)
	a.mustReach(1)
	if a.route(1) != "b d e" {
		t.Errorf("path %q after the link came back: %+v", a.route(1), a.te.tunnels["Tunnel1"].hist)
	}
}

// TestRSVPFastReroute: b protects its link to d with a tunnel over c. When the link fails,
// the packets of the tunnel arrive at once, before anybody has been told, and the head then
// moves the tunnel away.
func TestRSVPFastReroute(t *testing.T) {
	for _, loss := range []float64{0, 0.2} {
		t.Run(fmt.Sprintf("loss %v", loss), func(t *testing.T) {
			n, l := diamond(t, 6)
			n.link("b", "c", 50, 10000)
			n.link("e", "f", 10, 10000)
			n.loss = loss
			a, b := n.nodes["a"], n.nodes["b"]
			b.conf.Paths["around"] = []TEHop{{Index: 1, Addr: l["bd"].addr[1].String(), Exclude: true}}
			b.tunnel(9, "d", TETunnel{Options: []TEPathOption{{Pref: 1, Explicit: "around"}}})
			for i := range b.conf.Ifaces {
				if b.conf.Ifaces[i].Name == l["bd"].name[0] {
					b.conf.Ifaces[i].Backup = []string{"Tunnel9"}
				}
			}
			a.tunnel(1, "f", TETunnel{Kbps: 1000, FRR: true, Record: true})
			a.tunnel(2, "f", TETunnel{Kbps: 1000})
			n.apply()
			n.run(40 * time.Second)
			a.mustReach(1)
			b.mustReach(9)
			if a.route(1) != "b d e f" {
				t.Fatalf("path %q", a.route(1))
			}
			for _, x := range b.te.eng.all() {
				if x.OutIface == l["bd"].name[0] && (x.Backup != nil) != (x.Session.Tunnel == 1) {
					t.Errorf("tunnel %d has the backup %v", x.Session.Tunnel, x.Backup)
				}
			}
			l["bd"].cut, l["bd"].down = true, true
			b.te.linkEvent(2, false)
			a.mustReach(1) // now
			if a.reach(2) == nil {
				t.Error("the tunnel without protection still works")
			}
			// the state holds while the head has no other way to go
			n.watch = func() {
				if err := a.reach(1); err != nil {
					t.Fatalf("at %s: %v", n.now.Format("05.000"), err)
				}
			}
			n.nodes["d"].te.linkEvent(2, false)
			n.run(4 * time.Minute)
			if a.route(1) != "c d e f" {
				t.Errorf("path %q", a.route(1))
			}
			for _, s := range b.te.eng.all() {
				if s.Repair {
					t.Error("b still repairs")
				}
			}
			n.watch = nil
			a.conf.Tunnels, b.conf.Tunnels = nil, nil
			n.apply()
			n.run(16 * time.Minute) // as long as every link may lose a tear
			for _, x := range n.sorted() {
				if err := x.clean(); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// TestRSVPFastRerouteTopologyFirst: the failed link's addresses leave b's topology while the
// tunnel still depends on the repair, or before b notices that its link is gone. Neither may
// cost the path its backup.
func TestRSVPFastRerouteTopologyFirst(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprintf("topology before link %v", first), func(t *testing.T) {
			n, l := diamond(t, 6)
			n.link("b", "c", 50, 10000)
			n.link("e", "f", 10, 10000)
			a, b := n.nodes["a"], n.nodes["b"]
			b.conf.Paths["around"] = []TEHop{{Index: 1, Addr: l["bd"].addr[1].String(), Exclude: true}}
			b.tunnel(9, "d", TETunnel{Options: []TEPathOption{{Pref: 1, Explicit: "around"}}})
			for i := range b.conf.Ifaces {
				if b.conf.Ifaces[i].Name == l["bd"].name[0] {
					b.conf.Ifaces[i].Backup = []string{"Tunnel9"}
				}
			}
			a.tunnel(1, "f", TETunnel{Kbps: 1000, FRR: true, Record: true})
			n.apply()
			n.run(40 * time.Second)
			a.mustReach(1)
			if a.route(1) != "b d e f" {
				t.Fatalf("path %q", a.route(1))
			}
			topology := func() {
				l["bd"].gone = true
				n.tell()
				b.te.step(n.now)()
			}
			if first {
				topology()
				a.mustReach(1)
			}
			l["bd"].cut, l["bd"].down = true, true
			b.te.linkEvent(2, false)
			a.mustReach(1)
			if !first {
				topology()
				a.mustReach(1)
			}
			n.watch = func() {
				if err := a.reach(1); err != nil {
					t.Fatalf("at %s: %v", n.now.Format("05.000"), err)
				}
			}
			n.nodes["d"].te.linkEvent(2, false)
			n.run(time.Minute)
			if a.route(1) != "c d e f" {
				t.Errorf("path %q", a.route(1))
			}
		})
	}
}

// TestRSVPExplicitAndTransitErrors: explicit paths, a router without room that the IGP does
// not tell about in time, a router that dies.
func TestRSVPExplicitAndTransitErrors(t *testing.T) {
	n, l := diamond(t, 5)
	a := n.nodes["a"]
	a.conf.Paths["via-c"] = []TEHop{{Index: 1, Addr: l["ac"].addr[1].String()}, {Index: 2, Addr: n.nodes["e"].rid.String(), Loose: true}}
	a.tunnel(1, "e", TETunnel{Kbps: 1000, Options: []TEPathOption{{Pref: 5, Explicit: "nothing"}, {Pref: 10, Explicit: "via-c"}, {Pref: 20}}})
	n.apply()
	n.run(5 * time.Second)
	if a.route(1) != "c d e" {
		t.Fatalf("path %q", a.route(1))
	}
	// c forgets everything and does not come back
	n.nodes["c"].dead = true
	l["ac"].fail(true)
	l["cd"].fail(true)
	n.run(10 * time.Second)
	a.mustReach(1)
	if a.route(1) != "b d e" {
		t.Errorf("path %q without c", a.route(1))
	}
}

// TestRSVPRandomNetworks: whatever fails and comes back, tunnels that are up deliver, no
// link is overbooked, and at the end nothing is left over.
func TestRSVPRandomNetworks(t *testing.T) {
	total := 0
	defer func() {
		if total < 12 {
			t.Errorf("only %d tunnels were up in all networks", total)
		}
	}()
	for seed := range uint64(12) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			n := newTENet(t, 100+seed)
			names := []string{"a", "b", "c", "d", "e", "f"}
			for i := 1; i < len(names); i++ {
				n.link(names[n.rng.IntN(i)], names[i], uint32(1+n.rng.IntN(20)), 10000)
			}
			for range 5 {
				x, y := n.rng.IntN(6), n.rng.IntN(6)
				if x != y {
					n.link(names[x], names[y], uint32(1+n.rng.IntN(20)), 10000)
				}
			}
			for _, x := range n.nodes {
				x.conf.RSVP.Reduction = n.rng.IntN(2) == 0
				x.conf.RSVP.Hello = true
				x.conf.Reopt = 20 * time.Second
			}
			n.loss = 0.1
			random := func() {
				x, y := n.rng.IntN(6), n.rng.IntN(6)
				if x == y {
					return
				}
				p := n.rng.IntN(8)
				n.nodes[names[x]].tunnel(1+n.rng.IntN(3), names[y], TETunnel{Kbps: n.rng.IntN(8) * 1000, Setup: &p, Record: n.rng.IntN(2) == 0})
				n.nodes[names[x]].apply()
			}
			n.apply()
			n.watch = func() {
				for _, x := range n.nodes {
					for _, i := range x.te.eng.ifs {
						var sum uint64
						for _, b := range i.sessions() {
							sum += b.rate
						}
						if sum > i.Bytes {
							t.Fatalf("%s %s: %d of %d booked", x.name, i.Name, sum, i.Bytes)
						}
					}
				}
			}
			for range 25 {
				random()
				if l := n.links[n.rng.IntN(len(n.links))]; n.rng.IntN(2) == 0 {
					if l.cut {
						l.cut, l.down = false, false
					} else {
						l.fail(n.rng.IntN(3) > 0)
					}
				}
				n.run(time.Duration(1+n.rng.IntN(20)) * time.Second)
			}
			n.loss = 0
			n.run(5 * time.Minute)
			up := 0
			for _, x := range n.sorted() {
				for _, c := range x.conf.Tunnels {
					tun := x.te.tunnels[c.Name]
					if tun.cur == nil {
						if p, err := x.te.find(tun); err == nil && !n.broken(p.steps) {
							t.Errorf("%s of %s is down (%s) although it has a path; history %v", c.Name, x.name, tun.reason, tun.hist)
						}
						continue
					}
					up++
					if err := x.reach(int(c.ID)); err != nil {
						t.Error(err)
					}
				}
				x.conf.Tunnels = nil
				x.apply()
			}
			total += up // none in a network that the failures took apart
			n.run(5 * time.Minute)
			for _, x := range n.sorted() {
				if err := x.clean(); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// broken says whether a path has a link that carries nothing: the IGP of these networks
// does not tell of a link that is cut.
func (n *teNet) broken(steps []teStep) bool {
	return slices.ContainsFunc(steps, func(s teStep) bool {
		return slices.ContainsFunc(n.links, func(l *teTestLink) bool {
			return (l.cut || l.down) && (l.addr[0] == s.Out || l.addr[1] == s.Out)
		})
	})
}

// rsvpExamples are messages of every kind.
func rsvpExamples() []*rsvpMsg {
	s := rsvpSession{ip("192.0.2.4"), 7, 0xc0000201}
	snd := rsvpSender{ip("192.0.2.1"), 3}
	hop := &rsvpHop{ip("10.0.0.1"), 5}
	return []*rsvpMsg{{Type: rsvpPath, TTL: 64, Session: s, HasSession: true, Hop: hop, RefreshMS: 30000, LabelReq: 0x800, HasERO: true,
		ERO: []rsvpERO{{Prefix: pfx("10.0.0.2/32")}, {Prefix: pfx("192.0.2.4/32"), Loose: true}}, HasRRO: true, RRO: []rsvpRR{{Addr: ip("10.0.0.1")}},
		Attr: &rsvpAttr{Setup: 5, Hold: 4, Flags: rsvpAttrSE | rsvpAttrProtect, Name: "Tunnel7", HasAffinity: true, ExclAny: 1, InclAny: 2, InclAll: 4}, FastRR: true, Ads: &rsvpAds{3, 125000, 0, 9000},
		Sender: &snd, Rate: 125000, HasRate: true, ID: &rsvpMsgID{1, 77, 9}, Unknown: [][]byte{{0, 8, 0xd0, 1, 1, 2, 3, 4}}},
		{Type: rsvpResv, Session: s, HasSession: true, Hop: hop, RefreshMS: 30000, Style: rsvpStyleSE, Rate: 125000, HasRate: true,
			Flows: []rsvpFlow{{Sender: snd, Label: 17, RRO: []rsvpRR{{Addr: ip("10.0.0.2"), Flags: 1}, {IsLab: true, Flags: 1, Label: 17}}}, {Sender: rsvpSender{snd.Addr, 4}, Label: 3}}},
		{Type: rsvpPathErr, Session: s, HasSession: true, Err: &rsvpError{ip("10.0.0.9"), 0, 1, 2}, Sender: &snd, Rate: 125000, HasRate: true},
		{Type: rsvpSrefresh, ID: &rsvpMsgID{1, 77, 10}, List: []rsvpMsgID{{Epoch: 77, ID: 1}, {Epoch: 77, ID: 2}, {Epoch: 78, ID: 1}}},
		{Type: rsvpAck, Acks: []rsvpMsgID{{Epoch: 5, ID: 6}, {Flags: rsvpNack, Epoch: 5, ID: 7}}},
		{Type: rsvpHello, Hello: &rsvpHelloObj{true, 1, 2}},
	}
}

func rsvpSeeds() (out [][]byte) {
	for _, m := range rsvpExamples() {
		out = append(out, m.encode())
	}
	return out
}

func ipPacketSeed() []byte {
	return (&rsvpPacket{Src: ip("10.0.0.1"), Dst: ip("192.0.2.4"), Alert: true, TTL: 64, Data: rsvpSeeds()[0]}).ipPacket(1)
}

func teSeed() teAttrs {
	return teAttrs{Local: ip("10.0.0.1"), Remote: ip("10.0.0.2"), Metric: 7, HasMetric: true, Flags: 5, Max: 125e6, Reservable: 1e6, HasBW: true}
}

// TestRSVPWire: a message of every kind survives encoding.
func TestRSVPWire(t *testing.T) {
	for _, m := range rsvpExamples() {
		got, err := decodeRSVP(m.encode())
		if err != nil || len(got) != 1 {
			t.Errorf("type %d: %v", m.Type, err)
			continue
		}
		if !jsonEqual(got[0], m) {
			t.Errorf("type %d:\n got %+v\nwant %+v", m.Type, got[0], m)
		}
	}
	b := (&rsvpMsg{Type: rsvpHello, Hello: &rsvpHelloObj{Src: 1}}).encode()
	b[len(b)-1] ^= 1
	if _, err := decodeRSVP(b); err == nil {
		t.Error("a wrong checksum is accepted")
	}
}
