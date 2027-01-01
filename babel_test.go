package main

import (
	"container/heap"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fuzzBabel(b []byte) { parseBabel(b, netip.MustParseAddr("fe80::1")) }

// FRR's babeld ignores a retraction that comes without a router-id, or an IPv4 one without a
// next hop, and keeps the route: every packet that starts with one must have both. babeld takes
// the sequence number of a router-id it does not know from a retraction too, so it must be ours.
func TestBabelRetractionHasIDAndNextHop(t *testing.T) {
	r := &Babel{id: babelID{9}, seqno: 59925, table: map[netip.Prefix]*babelEntry{}}
	i := &babelIf{sent: map[netip.Prefix]bool{}}
	i.V4 = []netip.Prefix{pfx("10.0.0.1/24")}
	p := &babelPacker{max: 512}
	for n := range 100 {
		u, ok := r.announce(i, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(n), 0}), 24), true, false)
		if !ok || u.Metric != babelInfinity {
			t.Fatalf("not a retraction: %+v %v", u, ok)
		}
		p.update(u)
	}
	out, got := p.finish(), 0
	for _, k := range out {
		m, err := parseBabel(k.b, ip("fe80::1"))
		if err != nil || m.Bad != 0 {
			t.Fatal(err, m)
		}
		for _, v := range m.TLVs {
			if v.Type != babelUpdate {
				continue
			}
			got++
			if v.ID != r.id || v.NextHop != ip("10.0.0.1") {
				t.Fatalf("retraction of %s with router-id %v, next hop %s", v.Prefix, v.ID, v.NextHop)
			}
			if v.Seqno != r.seqno {
				t.Fatalf("retraction of %s with sequence number %d", v.Prefix, v.Seqno)
			}
		}
	}
	if got != 100 || len(out) < 2 {
		t.Fatalf("%d retractions in %d packets", got, len(out))
	}
}

// babelSeedPackets are valid packets for the random input tests.
func babelSeedPackets() [][]byte {
	ll, dst := netip.AddrPortFrom(ip("fe80::1"), babelPort), netip.AddrPortFrom(babelGroup, babelPort)
	p := &babelPacker{max: 1400}
	p.hello(1, 400)
	p.ihu(ip("fe80::2"), 96, 1200, []uint32{1, 2})
	p.routeRequest(netip.Prefix{})
	p.routeRequest(pfx("10.1.0.0/16"))
	p.seqnoRequest(pfx("2001:db8:1::/48"), babelID{1}, 7, 64)
	p.update(babelOut{Prefix: pfx("10.1.0.0/16"), ID: babelID{1}, Seqno: 7, Metric: 96, Interval: 1600, NextHop4: ip("10.0.0.1")})
	p.update(babelOut{Prefix: pfx("10.2.0.0/16"), ID: babelID{1}, Seqno: 7, Metric: 96, Interval: 1600})
	p.update(babelOut{Prefix: pfx("2001:db8:1::/48"), ID: babelID{2}, Seqno: 7, Metric: 96, Interval: 1600})
	p.update(babelOut{Prefix: pfx("2001:db8:1:2::/64"), ID: babelID{2}, Seqno: 7, Metric: babelInfinity, Interval: 1600})
	var out [][]byte
	for _, k := range p.finish() {
		out = append(out, k.seal(5, &babelSign{babelHMACSHA256, "k", []byte("index"), 9}, ll, dst))
	}
	return out
}

func TestBabelMessages(t *testing.T) {
	src := ip("fe80::1")
	m, err := parseBabel(babelSeedPackets()[0], src)
	if err != nil || m.Bad != 0 || len(m.MACs) != 1 {
		t.Fatalf("%+v %v", m, err)
	}
	if !m.verified(babelHMACSHA256, "k", netip.AddrPortFrom(src, babelPort), netip.AddrPortFrom(babelGroup, babelPort)) ||
		m.verified(babelHMACSHA256, "k", netip.AddrPortFrom(src, babelPort), netip.AddrPortFrom(ip("fe80::9"), babelPort)) {
		t.Error("the MAC must cover the addresses")
	}
	var got []string
	for _, u := range m.TLVs {
		got = append(got, fmt.Sprint(u.Type, u.Prefix, u.NextHop, u.ID, u.Metric, u.Seqno, u.Stamps, u.Wildcard, u.Hop))
	}
	z := babelID{}
	want := []string{
		fmt.Sprint(babelHello, netip.Prefix{}, netip.Addr{}, z, 0, 1, []uint32{5}, false, 0),
		fmt.Sprint(babelIHU, netip.Prefix{}, netip.Addr{}, z, 96, 0, []uint32{1, 2}, false, 0),
		fmt.Sprint(babelRouteReq, netip.Prefix{}, netip.Addr{}, z, 0, 0, []uint32{}, true, 0),
		fmt.Sprint(babelRouteReq, pfx("10.1.0.0/16"), netip.Addr{}, z, 0, 0, []uint32{}, false, 0),
		fmt.Sprint(babelSeqnoReq, pfx("2001:db8:1::/48"), netip.Addr{}, babelID{1}, 0, 7, []uint32{}, false, 64),
		fmt.Sprint(babelUpdate, pfx("10.1.0.0/16"), ip("10.0.0.1"), babelID{1}, 96, 7, []uint32{}, false, 0),
		fmt.Sprint(babelUpdate, pfx("10.2.0.0/16"), ip("fe80::1"), babelID{1}, 96, 7, []uint32{}, false, 0), // RFC 9229
		fmt.Sprint(babelUpdate, pfx("2001:db8:1::/48"), ip("fe80::1"), babelID{2}, 96, 7, []uint32{}, false, 0),
		fmt.Sprint(babelUpdate, pfx("2001:db8:1:2::/64"), ip("fe80::1"), babelID{2}, babelInfinity, 7, []uint32{}, false, 0),
		fmt.Sprint(babelPC, netip.Prefix{}, netip.Addr{}, z, 0, 0, []uint32{}, false, 0),
	}
	for i := range max(len(got), len(want)) {
		if i >= len(got) || i >= len(want) || got[i] != want[i] {
			t.Fatalf("TLV %d\n got %q\nwant %q", i, got, want)
		}
	}
	// written by hand from RFC 8966 section 4.6
	raw, _ := hex.DecodeString("2a020000" +
		"081a" + "02c08000" + "0190" + "0001" + "0040" + "20010db8000100020000000000090001" + // sets the default prefix and the router-id
		"63020000" + "00" + // an unknown TLV, padding
		"080a" + "02003807" + "0190" + "0002" + "0041" + // 7 octets omitted
		"0814" + "02004008" + "0190" + "0002" + "0041" + "8008" + "4020010db8000900" + // a mandatory sub-TLV: RFC 9079's source prefix
		"080d" + "02004008" + "0190" + "0003" + "0042" + "7f01" + "00") // an unknown optional one
	raw[3] = byte(len(raw) - 4)
	m, err = parseBabel(raw, src)
	if err != nil || m.Bad != 0 || len(m.TLVs) != 3 {
		t.Fatalf("%+v %v", m, err)
	}
	for i, w := range []babelTLV{
		{Prefix: pfx("2001:db8:1:2::9:1/128"), Seqno: 1, Metric: 0x40},
		{Prefix: pfx("2001:db8:1::/56"), Seqno: 2, Metric: 0x41},
		{Prefix: pfx("2001:db8:1:2::/64"), Seqno: 3, Metric: 0x42},
	} {
		if g := m.TLVs[i]; g.Prefix != w.Prefix || g.Seqno != w.Seqno || g.Metric != w.Metric || g.ID != (babelID{5: 9, 7: 1}) || g.NextHop != src || g.Interval != 400 {
			t.Errorf("update %d: %+v", i, g)
		}
	}
	for _, s := range []string{"", "2a", "2a010000", "2a020008" + "0406"} {
		b, _ := hex.DecodeString(s)
		if _, err := parseBabel(b, src); err == nil {
			t.Errorf("%q must be refused", s)
		}
	}
}

func TestBLAKE2s(t *testing.T) {
	for _, c := range []struct {
		key, msg string
		size     int
		want     string
	}{
		{"", "abc", 32, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"}, // RFC 7693
		{"", "", 16, "64550d6ffe2c0a01a14aba1eade0200c"},
		{"key", strings.Repeat("x", 200), 16, "7465692eea4c7b40ebb7472a1ccd4557"},
		{strings.Repeat("k", 32), strings.Repeat("x", 64), 16, "8388235fe39d2d5c306081753b4e6670"},
	} {
		if got := hex.EncodeToString(blake2s([]byte(c.key), []byte(c.msg), c.size)); got != c.want {
			t.Errorf("key %q, %d octets: %s, want %s", c.key, len(c.msg), got, c.want)
		}
	}
}

func TestBabelHelloHistory(t *testing.T) {
	now := time.Unix(1000, 0)
	h := babelHist{}
	for i := range 3 {
		h.hello(uint16(65534+i), time.Second, now)
	}
	if h.got != 0xe000 {
		t.Errorf("three Hellos across the wrap: %04x", h.got)
	}
	h.hello(3, time.Second, now) // 1 and 2 lost
	if h.got != 0x9c00 {
		t.Errorf("after two lost: %04x", h.got)
	}
	h.tick(now.Add(1600 * time.Millisecond))
	h.hello(4, time.Second, now) // it was only late
	if h.got != 0xce00 {
		t.Errorf("a late one: %04x", h.got)
	}
	if !h.hello(500, time.Second, now) {
		t.Error("a jump is a restart")
	}
}

// ---- a network of routers in virtual time

type babelEvent struct {
	at time.Time
	n  int
	f  func()
}

type babelEvents []babelEvent

func (q babelEvents) Len() int { return len(q) }
func (q babelEvents) Less(i, j int) bool {
	return q[i].at.Before(q[j].at) || q[i].at.Equal(q[j].at) && q[i].n < q[j].n
}
func (q babelEvents) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *babelEvents) Push(x any)   { *q = append(*q, x.(babelEvent)) }
func (q *babelEvents) Pop() any {
	o := *q
	x := o[len(o)-1]
	*q = o[:len(o)-1]
	return x
}

type babelNet struct {
	t     *testing.T
	now   time.Time
	rng   *rand.Rand
	nodes []*babelNode
	links []*babelWire
	q     babelEvents
	seq   int
	loss  float64
	loops int
	sent  int
	tap   func(w *babelWire, from *babelNode, b []byte)
	check bool
}

type babelNode struct {
	*Babel
	net  *babelNet
	name string
	rib  *MainRIB
	ifs  []babelLink
	on   map[string]*babelWire
	run  *babelRun
	next time.Time
	up   bool
	born time.Time
	late int // so many sockets are still to come: the kernel has not answered
}

type babelWire struct {
	up    bool
	delay time.Duration
	ends  map[*babelNode]string
}

type babelFakeConn struct {
	n    *babelNode
	ifn  string
	wire *babelWire
	open bool
}

func newBabelNet(t *testing.T, seed int64) *babelNet {
	return &babelNet{t: t, now: time.Unix(1_800_000_000, 0), rng: rand.New(rand.NewSource(seed)), check: true}
}

func (w *babelNet) at(d time.Duration, f func()) {
	w.seq++
	heap.Push(&w.q, babelEvent{w.now.Add(d), w.seq, f})
}

func (w *babelNet) node() *babelNode {
	n := &babelNode{net: w, name: fmt.Sprint("r", len(w.nodes)), on: map[string]*babelWire{}, run: &babelRun{Ifaces: map[string]BabelIface{}}, rib: newMainRIB(nil)}
	n.run.Conf.RouterID = fmt.Sprintf("02:00:00:00:00:00:00:%02x", len(w.nodes)+1)
	lo := babelLink{Name: "lo0", Index: 1, Up: true, Loop: true, V4: []netip.Prefix{pfx(fmt.Sprintf("10.255.0.%d/32", len(w.nodes)+1))}}
	n.ifs = append(n.ifs, lo)
	n.run.Ifaces["lo0"] = BabelIface{Name: "lo0", Enable: true}
	w.nodes = append(w.nodes, n)
	return n
}

func (n *babelNode) loop() netip.Prefix { return n.ifs[0].V4[0] }

// wire connects nodes; f changes the interface configuration.
func (w *babelNet) wire(f func(*BabelIface), ns ...*babelNode) *babelWire {
	l := &babelWire{up: true, delay: time.Millisecond, ends: map[*babelNode]string{}}
	id := len(w.links) + 1
	for k, n := range ns {
		name := fmt.Sprint("eth", id)
		n.ifs = append(n.ifs, babelLink{Name: name, Index: 10 + id, MTU: 1500, Up: true, LL: ip(fmt.Sprintf("fe80::%d:%d", id, k+1)),
			V4: []netip.Prefix{netip.PrefixFrom(ip(fmt.Sprintf("10.0.%d.%d", id, k+1)), 24)}})
		c := BabelIface{Name: name, Enable: true}
		if f != nil {
			f(&c)
		}
		n.run.Ifaces[name] = c
		l.ends[n] = name
		n.on[name] = l
	}
	w.links = append(w.links, l)
	return l
}

func (c *babelFakeConn) Close() error { c.open = false; return nil }
func (c *babelFakeConn) Recv([]byte) (int, netip.AddrPort, bool, time.Time, error) {
	panic("not used")
}

func (c *babelFakeConn) Send(dst netip.AddrPort, b []byte) error {
	w := c.n.net
	w.sent++
	if w.tap != nil {
		w.tap(c.wire, c.n, b)
	}
	if !c.wire.up {
		return nil
	}
	from := netip.AddrPortFrom(c.n.Babel.ifs[c.ifn].LL, babelPort)
	for _, m := range w.nodes {
		ifn, ok := c.wire.ends[m]
		if !ok || m == c.n || w.rng.Float64() < w.loss {
			continue
		}
		d := c.wire.delay + time.Duration(w.rng.Int63n(int64(2*time.Millisecond)))
		data := slices.Clone(b)
		w.at(d, func() {
			if !m.up {
				return
			}
			i := m.Babel.ifs[ifn]
			if !c.wire.up || i == nil || i.conn == nil || dst.Addr() != babelGroup && dst.Addr() != i.LL {
				return
			}
			m.Babel.receive(babelRx{i: i, conn: i.conn, from: from, group: dst.Addr() == babelGroup, at: w.now, data: data})
			m.step()
		})
	}
	return nil
}

func (n *babelNode) start() { n.startWith(nil) }

// startWith starts a process that takes over from another, if live is not nil.
func (n *babelNode) startWith(live *liveState) {
	w := n.net
	n.Babel = newBabel("", n.run, n.rib)
	b := n.Babel
	b.live = live
	b.sync, b.log = true, discardLogger()
	b.now = func() time.Time { return w.now }
	b.rng = func(m int64) int64 { return w.rng.Int63n(m) }
	b.scan = func(names []string) []babelLink {
		var out []babelLink
		for _, d := range n.ifs {
			if slices.Contains(names, d.Name) {
				if l := n.on[d.Name]; l != nil {
					d.Up = d.Up && l.up
				}
				out = append(out, d)
			}
		}
		return out
	}
	b.open = func(d *babelLink) (babelConn, error) {
		if n.late > 0 {
			n.late--
			return nil, errNotYet
		}
		return &babelFakeConn{n: n, ifn: d.Name, wire: n.on[d.Name], open: true}, nil
	}
	n.up, n.born = true, w.now
	b.begin()
	n.step()
}

// step lets the node do what is due, checks its routes and plans the next call.
func (n *babelNode) step() {
	n.next = n.work()
	if n.net.check {
		n.net.noLoop(n)
	}
	b, at := n.Babel, n.next
	n.net.at(max(at.Sub(n.net.now), time.Microsecond), func() {
		if n.Babel == b && n.up && n.next.Equal(at) {
			n.step()
		}
	})
}

func (n *babelNode) stop() { n.up = false; n.shutdown() }

// crash: the node is gone without a word.
func (n *babelNode) crash() {
	n.up = false
	n.started = false
	n.rib.Flush("babel")
}

func (w *babelNet) startAll() {
	for _, n := range w.nodes {
		n.start()
	}
}

func (w *babelNet) run(d time.Duration) {
	end := w.now.Add(d)
	for len(w.q) > 0 && !w.q[0].at.After(end) {
		e := heap.Pop(&w.q).(babelEvent)
		w.now = e.at
		e.f()
	}
	w.now = end
}

// via is where a node sends packets for exactly p.
func (n *babelNode) via(p netip.Prefix) *babelNode {
	r, ok := n.rib.selectedExact(p)
	if !ok || r.Type != "" {
		return nil
	}
	for _, d := range n.ifs {
		if d.Index != r.Ifindex {
			continue
		}
		for m, ifn := range n.on[d.Name].ends {
			for _, x := range m.ifs {
				if x.Name == ifn && (x.LL == r.NextHop || slices.ContainsFunc(x.V4, func(q netip.Prefix) bool { return q.Addr() == r.NextHop })) {
					return m
				}
			}
		}
	}
	return nil
}

// describe tells what each router of a loop knows, from x round to x.
func (w *babelNet) describe(x *babelNode, p netip.Prefix) (out string) {
	for n := x; ; {
		to := n.via(p)
		out += fmt.Sprintf("\n  %s (up %v) -> %s", n.name, w.now.Sub(n.born), to.name)
		if e := n.table[p]; e != nil && e.sel != nil {
			t := e.sel
			out += fmt.Sprintf(" id %v seqno %d metric %d+%d, neighbor since %v", t.id, t.seqno, t.ref, t.nbr.cost, w.now.Sub(t.nbr.since))
			if s := n.src[babelKey{p, t.id}]; s != nil {
				out += fmt.Sprintf(", feasibility distance %d/%d", s.metric, s.seqno)
			}
		}
		if n = to; n == x {
			return out
		}
	}
}

func (w *babelNet) noLoop(n *babelNode) {
	for _, o := range w.nodes {
		p := o.loop()
		seen := map[*babelNode]bool{}
		for x := n; x != nil && x.up; x = x.via(p) {
			if seen[x] {
				if w.loops++; w.loops < 5 {
					w.t.Errorf("%v: routing loop for %s:%s", w.now.Sub(time.Unix(1_800_000_000, 0)), p, w.describe(x, p))
				}
				return
			}
			seen[x] = true
		}
	}
}

// want compares every node's metrics with the shortest paths.
func (w *babelNet) want(what string) {
	w.t.Helper()
	const inf = 1 << 30
	for _, o := range w.nodes {
		if !o.up {
			continue
		}
		dist := map[*babelNode]int{o: 0}
		for range w.nodes {
			for _, l := range w.links {
				for a, an := range l.ends {
					for b, bn := range l.ends {
						d, ok := dist[b]
						if a == b || !l.up || !a.up || !b.up || !ok {
							continue
						}
						// what a pays to send through b is b's cost of receiving
						c := d + int(b.run.Ifaces[bn].params(false).Cost)
						if old, ok := dist[a]; !ok || c < old {
							dist[a] = c
						}
						_ = an
					}
				}
			}
		}
		for _, n := range w.nodes {
			if n == o || !n.up {
				continue
			}
			want, ok := dist[n]
			if !ok {
				want = inf
			}
			got := inf
			if r, ok := n.rib.selectedExact(o.loop()); ok && r.Type == "" {
				got = int(r.Metric)
			}
			if got != want {
				w.t.Errorf("%s: %s to %s: metric %d, want %d", what, n.name, o.name, got, want)
			}
		}
	}
}

func babelCostOf(c int) func(*BabelIface) { return func(i *BabelIface) { i.Cost = c } }

func TestBabelTriangle(t *testing.T) {
	w := newBabelNet(t, 1)
	a, b, c := w.node(), w.node(), w.node()
	ab := w.wire(nil, a, b)
	w.wire(nil, b, c)
	w.wire(babelCostOf(500), a, c)
	c.ifs = append(c.ifs, babelLink{Name: "lan", Index: 99, Up: true, V6: []netip.Prefix{pfx("2001:db8:c::1/64")}})
	c.run.Ifaces["lan"] = BabelIface{Name: "lan", Enable: true}
	c.run.Conf.Passive = []string{"lan"}
	w.startAll()
	w.run(3 * time.Second)
	w.want("three seconds after the start")
	r, _ := a.rib.selectedExact(pfx("2001:db8:c::/64"))
	if r.NextHop != b.ifs[1].LL || r.Metric != 192 || r.Distance != 100 {
		t.Errorf("IPv6 route: %+v", r)
	}
	if r, _ := a.rib.selectedExact(c.loop()); r.NextHop != ip("10.0.1.2") || r.Onlink {
		t.Errorf("IPv4 route: %+v", r)
	}
	ab.up = false // seen by the interface: at once
	w.run(5 * time.Second)
	w.want("link down")
	ab.up = true
	w.run(60 * time.Second)
	w.want("link up")
	// c stops: its routes are gone at once everywhere
	c.stop()
	w.run(time.Second)
	if r, ok := a.rib.selectedExact(c.loop()); ok && r.Type == "" {
		t.Error("the route to a stopped router stays")
	}
	c.start()
	w.run(60 * time.Second)
	w.want("restarted")
	if st := a.Status(); len(st.Neighbors) != 2 || st.Neighbors[0].State != "up" || len(st.Routes) == 0 {
		t.Errorf("status %+v", st)
	}
}

// TestBabelRestart: a router without a configured router-id is a new origin after a crash
// and is not refused because of its old sequence numbers.
func TestBabelRestart(t *testing.T) {
	w := newBabelNet(t, 3)
	a, b, c := w.node(), w.node(), w.node()
	w.wire(nil, a, b)
	w.wire(nil, b, c)
	w.startAll()
	w.run(10 * time.Second)
	id := c.id
	c.run.Conf.RouterID = ""
	for k := range 6 {
		c.crash()
		w.run(100 * time.Millisecond)
		c.start()
		w.run(8 * time.Second)
		if k < 3 && c.id == id {
			t.Fatal("the same router-id")
		}
		if id = c.id; k >= 2 { // a fixed one: the sequence numbers go on
			c.run.Conf.RouterID = "02:00:00:00:00:00:00:77"
		}
		w.want(fmt.Sprint("restart ", k))
	}
}

// TestBabelRandomNetworks: random topologies, costs, loss and failures. There is never a
// loop, and at rest every router has the shortest path.
func TestBabelRandomNetworks(t *testing.T) {
	for seed := range int64(24) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			w := newBabelNet(t, seed)
			w.loss = []float64{0, 0.05, 0.25}[seed%3]
			for range 5 + w.rng.Intn(6) {
				w.node()
			}
			for k, n := range w.nodes[1:] {
				w.wire(babelCostOf(1+w.rng.Intn(300)), n, w.nodes[w.rng.Intn(k+1)])
			}
			for range len(w.nodes) {
				p := w.rng.Perm(len(w.nodes))
				ns := []*babelNode{w.nodes[p[0]], w.nodes[p[1]]}
				if w.rng.Intn(3) == 0 {
					ns = append(ns, w.nodes[p[2]])
				}
				w.wire(babelCostOf(1+w.rng.Intn(300)), ns...)
			}
			w.startAll()
			for range 40 {
				w.run(time.Duration(w.rng.Int63n(int64(12 * time.Second))))
				l := w.links[w.rng.Intn(len(w.links))]
				n := w.nodes[w.rng.Intn(len(w.nodes))]
				switch w.rng.Intn(6) {
				case 0, 1:
					l.up = !l.up
				case 2: // a cost changes
					for m, ifn := range l.ends {
						r := *m.run
						r.Ifaces = map[string]BabelIface{}
						for k, v := range m.run.Ifaces {
							r.Ifaces[k] = v
						}
						i := r.Ifaces[ifn]
						i.Cost = 1 + w.rng.Intn(600)
						r.Ifaces[ifn] = i
						m.run = &r
						if m.up {
							m.reconfigure(&r)
							m.step()
						}
					}
				case 3:
					if n.up {
						n.crash()
					} else {
						n.start()
					}
				case 4:
					if n.up {
						n.stop()
					} else {
						n.start()
					}
				}
			}
			for _, l := range w.links {
				l.up = true
			}
			for _, n := range w.nodes {
				if !n.up {
					n.start()
				}
			}
			w.loss = 0
			w.run(5 * time.Minute)
			w.want("at rest")
			for _, n := range w.nodes {
				if len(n.acks) > 0 || len(n.src) > 200 {
					t.Errorf("%s: %d acknowledgments open, %d sources", n.name, len(n.acks), len(n.src))
				}
			}
			var switches uint64
			for _, n := range w.nodes {
				switches -= n.stats.Switches
			}
			w.run(5 * time.Minute)
			for _, n := range w.nodes {
				switches += n.stats.Switches
			}
			if switches != 0 {
				t.Errorf("%d route changes at rest", switches)
			}
		})
	}
}

// TestBabelQuickRestarts: routers that crash and are back before their neighbors have
// noticed. They have forgotten their feasibility distances, and a neighbor may still send
// packets through them.
func TestBabelQuickRestarts(t *testing.T) {
	seeds := int64(40)
	if n, _ := strconv.Atoi(os.Getenv("LAB_ITER")); n > 0 {
		seeds = int64(n)
	}
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			w := newBabelNet(t, 1000+seed)
			w.loss = []float64{0, 0.05, 0.25}[seed%3]
			for range 4 + w.rng.Intn(5) {
				w.node()
			}
			for k, n := range w.nodes[1:] {
				w.wire(babelCostOf(1+w.rng.Intn(300)), n, w.nodes[w.rng.Intn(k+1)])
			}
			for range len(w.nodes) {
				p := w.rng.Perm(len(w.nodes))
				w.wire(babelCostOf(1+w.rng.Intn(300)), w.nodes[p[0]], w.nodes[p[1]])
			}
			w.startAll()
			w.run(20 * time.Second)
			for range 30 {
				n := w.nodes[w.rng.Intn(len(w.nodes))]
				n.crash()
				w.run(time.Duration(w.rng.Int63n(int64(2 * time.Second))))
				n.start()
				w.run(time.Duration(w.rng.Int63n(int64(20 * time.Second))))
			}
		})
	}
}

// TestBabelStarvation is the example of RFC 8966 section 2.6: after the direct link to the
// origin fails, the only route left is not feasible until the origin raises its sequence
// number, which a request achieves in well under a second.
func TestBabelStarvation(t *testing.T) {
	w := newBabelNet(t, 5)
	s, a, b := w.node(), w.node(), w.node()
	sa := w.wire(babelCostOf(1), s, a)
	w.wire(babelCostOf(2), s, b)
	w.wire(babelCostOf(1), a, b)
	w.startAll()
	w.run(60 * time.Second)
	w.want("start")
	before := s.seqno
	sa.up = false
	w.run(3 * time.Second)
	w.want("after the failure")
	if s.seqno == before {
		t.Error("the origin was not asked for a sequence number")
	}
	if s.seqno-before > 3 {
		t.Errorf("the sequence number went up by %d", s.seqno-before)
	}
	// through a chain: the request is forwarded
	w = newBabelNet(t, 6)
	s, x, y, a, b := w.node(), w.node(), w.node(), w.node(), w.node()
	w.wire(babelCostOf(10), s, x)
	xa := w.wire(babelCostOf(1), x, a)
	w.wire(babelCostOf(1), x, y)
	w.wire(babelCostOf(5), y, b)
	w.wire(babelCostOf(1), a, b)
	w.startAll()
	w.run(60 * time.Second)
	xa.up = false
	w.run(3 * time.Second)
	w.want("chain")
	if a.stats.SeqnoRequests+b.stats.SeqnoRequests+a.stats.SeqnoForwarded+b.stats.SeqnoForwarded == 0 {
		t.Error("no request")
	}
}

// TestBabelRetractionBeforeRequest: a neighbor must hear that our route is gone before it is
// asked for a sequence number, or it may pass the request to somebody who sends it back.
func TestBabelRetractionBeforeRequest(t *testing.T) {
	asked := 0
	for seed := range int64(30) {
		w := newBabelNet(t, 500+seed)
		o, g, d, b := w.node(), w.node(), w.node(), w.node()
		og := w.wire(nil, o, g)
		w.wire(babelCostOf(1000), o, d)
		lan := w.wire(nil, g, d, b)
		w.startAll()
		w.run(30 * time.Second)
		p, last := o.loop(), uint16(0)
		w.tap = func(on *babelWire, from *babelNode, raw []byte) {
			if on != lan || from != g {
				return
			}
			m, err := parseBabel(raw, ip("fe80::1"))
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range m.TLVs {
				switch {
				case v.Prefix != p:
				case v.Type == babelUpdate:
					last = v.Metric
				case v.Type == babelSeqnoReq:
					if asked++; last != babelInfinity {
						t.Errorf("seed %d: a request while the neighbors have our route with metric %d", seed, last)
					}
				}
			}
		}
		og.up = false
		w.run(3 * time.Second)
		w.want("after the failure")
	}
	if asked < 30 {
		t.Errorf("%d requests", asked)
	}
}

// TestBabelLeftover: only Babel's routes, and only those of the instance's table, are
// removed after a crash.
func TestBabelLeftover(t *testing.T) {
	for _, c := range []struct {
		proto, typ, prefix, nh string
		table, of              uint32
		want                   bool
	}{
		{"babel", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, true},
		{"babel", "", "0.0.0.0/0", "10.0.0.2", rtTableMain, rtTableMain, true},
		{"babel", "", "2001:db8::/32", "fe80::2", rtTableMain, rtTableMain, true},
		{"babel", "", "10.1.0.0/16", "fe80::2", rtTableMain, rtTableMain, true},
		{"babel", "unreachable", "10.1.0.0/16", "", rtTableMain, rtTableMain, true},
		{"babel", "", "10.1.0.0/16", "10.0.0.2", 1001, 1001, true},
		{"babel", "", "10.1.0.0/16", "10.0.0.2", 1001, rtTableMain, false},
		{"babel", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, 1001, false},
		{"static", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, false},
		{"ospf", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, false},
	} {
		rt := &Route{Prefix: pfx(c.prefix), Proto: c.proto, Type: c.typ, Ifindex: 3}
		if c.nh != "" {
			rt.NextHop = ip(c.nh)
		}
		del, ok := babelLeftover(routeMsg(rtmNewRoute, rt, c.table), c.of)
		if ok != c.want {
			t.Errorf("%+v: %v", c, ok)
		}
		if ok {
			d := slices.Clone(del)
			d[5] = rtprotBGPNum
			if k, good := parseGRRoute(d, []uint32{c.of}); !good || k.Prefix != rt.Prefix || del[5] != 42 || del[7] != 0 {
				t.Errorf("%+v: deletes %v, protocol %d", c, k, del[5])
			}
		}
	}
	for n := range 12 {
		if _, ok := babelLeftover(make([]byte, n), rtTableMain); ok {
			t.Error("a short message")
		}
	}
}

// TestBabelHold: a lost prefix must not fall back to a shorter one that leads to a router
// that still uses the lost route.
func TestBabelHold(t *testing.T) {
	w := newBabelNet(t, 7)
	a, b, c := w.node(), w.node(), w.node()
	w.wire(nil, a, b)
	bc := w.wire(nil, b, c)
	a.rib.Set(&Route{Prefix: pfx("0.0.0.0/0"), Proto: "static", Ifindex: 77, Distance: 1})
	a.run.Conf.DefaultInfo = &IGPDefaultInfo{}
	w.startAll()
	w.run(30 * time.Second)
	if r, ok := b.rib.selectedExact(pfx("0.0.0.0/0")); !ok || r.Metric != 97 {
		t.Fatalf("default route %+v %v", r, ok)
	}
	bc.up = false
	b.mu.Lock()
	b.watchIfaces()
	b.mu.Unlock()
	r, ok := b.rib.selectedExact(c.loop())
	if !ok || r.Type != "unreachable" || r.Distance != babelHoldDist {
		t.Errorf("while a still sends packets for it here: %+v %v", r, ok)
	}
	if len(b.rib.RedistSet("bgp", []string{"babel"})) != 2 || leakable(r) { // the default route and a's loopback
		t.Errorf("the unreachable route must not be redistributed or leaked: %v", b.rib.RedistSet("bgp", []string{"babel"}))
	}
	b.step()
	w.run(time.Second)
	if r, ok := b.rib.selectedExact(c.loop()); ok {
		t.Errorf("a has acknowledged, but %+v stays", r)
	}
	if r, ok := a.rib.selectedExact(c.loop()); ok {
		t.Errorf("a still has %+v", r)
	}
}

func TestBabelAuthentication(t *testing.T) {
	old := keyChainReg.Load()
	defer keyChainReg.Store(old)
	setKeyChains([]KeyChain{{Name: "babel-one", Keys: []KeyChainKey{{ID: 1, KeyString: "first"}}},
		{Name: "babel-roll", Keys: []KeyChainKey{{ID: 1, KeyString: "second"}, {ID: 2, KeyString: "first"}}},
		{Name: "babel-other", Keys: []KeyChainKey{{ID: 1, KeyString: "third"}}}})
	key := func(name, mode string, opt bool) func(*BabelIface) {
		return func(i *BabelIface) { i.KeyChain, i.AuthMode, i.AuthOptional = name, mode, opt }
	}
	for _, mode := range []string{"", babelBLAKE2s} {
		w := newBabelNet(t, 11)
		a, b := w.node(), w.node()
		l := w.wire(key("babel-one", mode, false), a, b)
		type rec struct {
			from *babelNode
			b    []byte
		}
		var log []rec
		w.tap = func(_ *babelWire, from *babelNode, b []byte) { log = append(log, rec{from, slices.Clone(b)}) }
		w.startAll()
		w.run(12 * time.Second)
		w.want("authenticated " + mode)
		// everything said so far, again: nothing is taken
		i := a.Babel.ifs[l.ends[a]]
		n, bad := i.nbrs[b.ifs[1].LL], i.rxBad
		heard, seq := n.heard, n.mc.next
		count := 0
		for _, x := range log {
			if x.from == b {
				count++
				a.receive(babelRx{i: i, conn: i.conn, from: netip.AddrPortFrom(b.ifs[1].LL, babelPort), group: true, at: w.now, data: x.b})
			}
		}
		if i.rxBad-bad != uint64(count) || n.heard != heard || n.mc.next != seq {
			t.Errorf("replayed: %d of %d refused", i.rxBad-bad, count)
		}
		// b restarts: its counter begins again, with another index
		b.crash()
		b.start()
		w.run(12 * time.Second)
		w.want("restarted " + mode)
	}
	pair := func(fa, fb func(*BabelIface)) *babelNet {
		w := newBabelNet(t, 12)
		a, b := w.node(), w.node()
		l := w.wire(nil, a, b)
		for n, f := range map[*babelNode]func(*BabelIface){a: fa, b: fb} {
			i := n.run.Ifaces[l.ends[n]]
			f(&i)
			n.run.Ifaces[l.ends[n]] = i
		}
		w.startAll()
		w.run(15 * time.Second)
		return w
	}
	none := func(*BabelIface) {}
	for _, c := range []struct {
		what   string
		fa, fb func(*BabelIface)
		up     bool
	}{
		{"another key", key("babel-one", "", false), key("babel-other", "", false), false},
		{"another algorithm", key("babel-one", "", false), key("babel-one", babelBLAKE2s, false), false},
		{"one side only", key("babel-one", "", false), none, false},
		{"one side only, optional", key("babel-one", "", true), none, true},
		{"the key is not defined", key("babel-missing", "", false), none, false},
	} {
		w := pair(c.fa, c.fb)
		if n := w.nodes[0].Babel.ifs["eth1"].reachable(); (n == 1) != c.up {
			t.Errorf("%s: %d neighbors", c.what, n)
		}
	}
}

// TestBabelRTTSamples: a first packet that waited for a tunnel's handshake does not spoil the
// round-trip time, a later one counts little, and a real change is followed.
func TestBabelRTTSamples(t *testing.T) {
	ms := func(n *babelNbr) int { return int(n.rtt.Round(time.Millisecond).Milliseconds()) }
	n := &babelNbr{}
	n.sampleRTT(5 * time.Second)
	if ms(n) != 5000 {
		t.Error("the only sample is not used:", n.rtt)
	}
	for range 9 {
		n.sampleRTT(60 * time.Millisecond)
	}
	if ms(n) != 60 {
		t.Error("the first sample still counts:", n.rtt)
	}
	n.sampleRTT(160 * time.Millisecond)
	if ms(n) != 76 {
		t.Error("one slow answer:", n.rtt)
	}
	for range 40 {
		n.sampleRTT(100 * time.Millisecond)
	}
	if ms(n) != 100 {
		t.Error("a slower link:", n.rtt)
	}
}

func TestBabelRTTCost(t *testing.T) {
	w := newBabelNet(t, 13)
	a, b := w.node(), w.node()
	tun := func(i *BabelIface) { i.LinkType = babelTunnel }
	slow := w.wire(tun, a, b)
	fast := w.wire(tun, a, b)
	slow.delay, fast.delay = 80*time.Millisecond, 2*time.Millisecond
	w.startAll()
	w.run(90 * time.Second)
	st := a.Status()
	if len(st.Neighbors) != 2 || st.Neighbors[0].RTT < 158 || st.Neighbors[0].RTT > 170 || st.Neighbors[0].Cost != 96+150 || st.Neighbors[1].Cost != 96 {
		t.Fatalf("%+v", st.Neighbors)
	}
	if r, _ := a.rib.selectedExact(b.loop()); r.Ifindex != 12 || r.Metric != 96 {
		t.Errorf("the faster link must be used: %+v", r)
	}
}

func TestBabelWireless(t *testing.T) {
	w := newBabelNet(t, 14)
	a, b := w.node(), w.node()
	w.wire(func(i *BabelIface) { i.LinkType = babelWireless }, a, b)
	w.startAll()
	w.run(2 * time.Minute)
	if c := a.Status().Neighbors[0].Cost; c != 256 {
		t.Errorf("cost without loss %d", c)
	}
	w.loss = 0.4
	w.run(3 * time.Minute)
	if c := a.Status().Neighbors; len(c) == 1 && c[0].Cost <= 256 {
		t.Errorf("cost with loss %d", c[0].Cost)
	}
}

// TestBabelV4viaV6: no IPv4 address on the link (RFC 9229), and unnumbered links.
func TestBabelV4viaV6(t *testing.T) {
	w := newBabelNet(t, 15)
	a, b, c := w.node(), w.node(), w.node()
	w.wire(nil, a, b)
	w.wire(nil, b, c)
	b.ifs[1].V4 = nil
	b.ifs[2].V4 = []netip.Prefix{pfx("10.255.0.2/32")}
	w.startAll()
	w.run(10 * time.Second)
	if r, _ := a.rib.selectedExact(c.loop()); r.NextHop != b.ifs[1].LL || r.Metric != 192 {
		t.Errorf("IPv4 through an IPv6 next hop: %+v", r)
	}
	if r, _ := c.rib.selectedExact(a.loop()); r.NextHop != ip("10.255.0.2") || !r.Onlink {
		t.Errorf("unnumbered: %+v", r)
	}
}

func TestBabelPolicy(t *testing.T) {
	w := newBabelNet(t, 16)
	a, b, c := w.node(), w.node(), w.node()
	w.wire(nil, a, b)
	w.wire(nil, b, c)
	cfg, err := parseIOS(`router-id 192.0.2.1
interface Ethernet1
 ip address 10.0.0.1 255.255.255.0
ip prefix-list NOT-C seq 5 deny 10.255.0.3/32
ip prefix-list NOT-C seq 10 permit 0.0.0.0/0 le 32
route-map RM permit 10
 set metric 500
`)
	if err != nil {
		t.Fatal(err)
	}
	b.run.Conf.Filters = []BabelFilter{{Prefix: "NOT-C", Out: true, Interface: "eth1"}}
	ten := uint32(10)
	c.run.Conf.Redistribute = []string{"static", "bgp", "ospf"}
	c.run.Conf.DefaultMetric = 7
	c.run.Conf.RedistOptions = map[string]IGPRedist{"static": {Metric: &ten}, "bgp": {RouteMap: "RM"}}
	for i, p := range []string{"static", "bgp", "ospf"} {
		c.rib.Set(&Route{Prefix: pfx(fmt.Sprintf("192.0.%d.0/24", i)), Proto: p, Ifindex: 50, Distance: 5})
	}
	for _, n := range w.nodes {
		n.start()
		n.setPolicy(cfg.policy)
	}
	c.updateLocal()
	c.step()
	w.run(20 * time.Second)
	if _, ok := a.rib.selectedExact(c.loop()); ok {
		t.Error("filtered prefix")
	}
	for i, m := range []uint32{10, 500, 7} {
		if r, _ := a.rib.selectedExact(pfx(fmt.Sprintf("192.0.%d.0/24", i))); r.Metric != m+192 {
			t.Errorf("redistributed route %d: %+v", i, r)
		}
	}
	// the filter goes, another comes
	run := *b.run
	run.Conf.Filters = []BabelFilter{{Prefix: "NOT-C"}}
	b.reconfigure(&run)
	b.step()
	w.run(2 * time.Second)
	if _, ok := b.rib.selectedExact(c.loop()); ok {
		t.Error("filtered on receipt")
	}
	run.Conf.Filters = nil
	b.reconfigure(&run)
	b.step()
	w.run(2 * time.Second)
	if r, ok := a.rib.selectedExact(c.loop()); !ok || r.Metric != 192 {
		t.Errorf("without the filter: %+v", r)
	}
	c.rib.Delete("static", pfx("192.0.0.0/24"))
	c.updateLocal()
	c.step()
	w.run(time.Second)
	if _, ok := a.rib.selectedExact(pfx("192.0.0.0/24")); ok {
		t.Error("a withdrawn route stays")
	}
}

// TestBabelRandomInput: packets of a hostile neighbor change no more than its own routes.
func TestBabelRandomInput(t *testing.T) {
	w := newBabelNet(t, 17)
	a, b := w.node(), w.node()
	w.wire(nil, a, b)
	w.startAll()
	w.run(10 * time.Second)
	i := a.Babel.ifs["eth1"]
	seeds := babelSeedPackets()
	for k := range 20000 {
		p := slices.Clone(seeds[k%len(seeds)])
		for range 1 + w.rng.Intn(4) {
			p[4+w.rng.Intn(len(p)-4)] = byte(w.rng.Intn(256))
		}
		a.receive(babelRx{i: i, conn: i.conn, from: netip.AddrPortFrom(ip("fe80::bad"), babelPort), group: k%2 == 0, at: w.now, data: p})
		if k%50 == 0 {
			a.step()
			w.run(20 * time.Millisecond)
		}
	}
	w.check = false // the neighbor may well claim anything about its own routes
	w.run(10 * time.Minute)
	w.want("afterwards")
	if len(a.Babel.ifs["eth1"].nbrs) != 1 {
		t.Error("the neighbor that fell silent stays")
	}
}

const babelTestConfig = `router-id 192.0.2.1
vrf definition blue
 rd 65000:1
!
key chain KC
 key 1
  key-string s3cret
!
interface Ethernet1
 ip address 10.0.0.1 255.255.255.0
 babel enable
 babel link-type tunnel
 babel cost 200
 babel hello-interval 2
 babel update-interval 20
 no babel split-horizon
 babel rtt-cost 100 min 5 max 50
 babel authentication mode blake2s-128
 babel authentication key-chain KC
 babel authentication accept-unauthenticated
 babel bfd disable
!
interface Ethernet2
 vrf forwarding blue
 ip address 10.0.1.1 255.255.255.0
 babel enable
 babel hello-interval msec 250
 babel split-horizon
 babel bfd
!
interface Ethernet3
 ip address 10.0.2.1 255.255.255.0
 babel enable
!
ip prefix-list PL seq 5 permit 0.0.0.0/0 le 24
!
route-map RM permit 10
!
router babel
 router-id 02:00:00:ff:fe:00:00:01
 passive-interface default
 no passive-interface Ethernet1
 redistribute static metric 10 route-map RM
 redistribute connected
 default-information originate always metric 5 route-map RM
 default-metric 128
 distance 120
 distribute-list prefix PL in
 distribute-list prefix PL out Ethernet1
 bfd all-interfaces
!
router babel vrf blue
 redistribute ospf
!
router bgp 65000
 address-family ipv4 vrf blue
  redistribute babel
 exit-address-family
`

func TestIOSBabel(t *testing.T) {
	c, err := parseIOS(babelTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(babelTestConfig, "\n") {
		if strings.Contains(l, "babel") || strings.HasPrefix(l, " redis") || strings.HasPrefix(l, " dist") || strings.HasPrefix(l, " default-") {
			if !strings.Contains(text, l+"\n") {
				t.Errorf("not rendered: %q", l)
			}
		}
	}
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if again := renderIOS(d); again != text {
		t.Errorf("rendering changed:\n%s\n---\n%s", text, again)
	}
	blue, def := babelRunOf(c, "blue"), babelRunOf(c, "")
	if blue == nil || len(blue.Ifaces) != 1 || def == nil || len(def.Ifaces) != 2 || def.distance() != 120 || def.Conf.RouterID == "" {
		t.Fatalf("instances: %+v %+v", def, blue)
	}
	if !needBFD(c) || def.bfdOn(c.BabelIfaces[0]) {
		t.Error("bfd")
	}
	a := &allowList{c: c, seen: map[string]bool{}}
	a.babel()
	if s := fmt.Sprint(a); !strings.Contains(s, "udp dport 6696") {
		t.Errorf("firewall rule: %s", s)
	}
	for _, bad := range []string{
		"router babel\n router-id 1\n", "router babel\n redistribute babel\n", "router babel\n redistribute static route-map NONE\n",
		"interface Ethernet1\n babel rtt-cost 10 min 50 max 20\n", "interface Ethernet1\n babel cost 65535\n",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
	if c, err := parseIOS("router-id 192.0.2.1\ninterface Ethernet1\n ip address 10.0.0.1 255.255.255.0\n"); err != nil || babelRunOf(c, "") != nil || c.BabelIfaces != nil {
		t.Error("off by default")
	}
}

func TestBabelNoRouter(t *testing.T) {
	e := newE2ERig(t, "router-id 192.0.2.1\nrouter babel\n redistribute static\n!\ninterface eth0\n babel enable\n no babel split-horizon\n")
	e.mustApply(t, "interface eth0", "no babel split-horizon", "babel cost 5", "no babel cost", "exit", "end")
	if c := e.r.config(); len(c.BabelIfaces) != 1 || c.BabelIfaces[0].Cost != 0 || c.BabelIfaces[0].SplitHorizon == nil {
		t.Errorf("%s", renderIOS(c))
	}
	e.mustApply(t, "no router babel", "end")
	if c := e.r.config(); c.Babel != nil || len(c.BabelIfaces) > 0 {
		t.Errorf("left: %s", renderIOS(c))
	}
}

// TestBabelChangeLeavesTheVRFAlone: Babel in a VRF is a unit of its own.
func TestBabelChangeLeavesTheVRFAlone(t *testing.T) {
	base := "router-id 192.0.2.1\nvrf definition red\n!\nrouter babel vrf red\n redistribute static\n"
	a, b := mustIOS(t, base), mustIOS(t, base+" distance 99\n")
	if x, y := (&Router{}).vrfSpecOf(a, "red"), (&Router{}).vrfSpecOf(b, "red"); !jsonEqual(x, y) {
		t.Errorf("the VRF unit sees a Babel setting:\n%s\n%s", marshal(x), marshal(y))
	}
}

func TestBabelShowCommands(t *testing.T) {
	w := newBabelNet(t, 21)
	a, b := w.node(), w.node()
	w.wire(func(i *BabelIface) { i.LinkType = babelTunnel }, a, b)
	w.startAll()
	w.run(20 * time.Second)
	cfg := mustIOS(t, "hostname r1\nrouter-id 192.0.2.1\ninterface eth1\n babel enable\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/config", func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(cfg) })
	mux.HandleFunc("/api/babel", func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(a.Status()) })
	mux.HandleFunc("/api/babel/clear", func(rw http.ResponseWriter, req *http.Request) {
		json.NewEncoder(rw).Encode(map[string]int{"cleared": a.clear(req.URL.Query().Get("interface"))})
		a.step()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, x := range [][2]string{
		{"show babel", "Neighbors: 1, 1 usable"},
		{"show babel interface", "Link type tunnel, cost 96, split horizon on"},
		{"show babel neighbors", "fe80::1:2"},
		{"show babel topology", ">f [96/0] via 10.0.1.2, eth1, router-id 02:00:00:00:00:00:00:02"},
		{"show ip protocols", "Routing Protocol is \"babel\""},
		{"clear babel neighbors", ""},
	} {
		out := &strings.Builder{}
		c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
		got := cliRun(t, c, out, x[0])
		if t.Logf("%s\n%s", x[0], got); !strings.Contains(got, x[1]) {
			t.Errorf("%s: no %q in\n%s", x[0], x[1], got)
		}
	}
	if len(a.Babel.ifs["eth1"].nbrs) != 0 {
		t.Error("the neighbors are still there")
	}
	w.run(5 * time.Second)
	w.want("after clear")
}

// TestBabelBFD: a session that goes down takes the neighbor along, one that was never up
// does not (the neighbor may not run BFD).
func TestBabelBFD(t *testing.T) {
	w := newBabelNet(t, 31)
	a, b := w.node(), w.node()
	w.wire(func(i *BabelIface) { i.BFD = "enable" }, a, b)
	bfd := newBFD(nil)
	bfd.log = discardLogger()
	bfd.dial = func(peer, _ netip.Addr, _ string, multi bool) (bfdSender, error) {
		return &bfdMemSender{w: &bfdWire{mgrs: map[netip.Addr]*BFD{}}, local: a.ifs[1].LL, peer: peer}, nil
	}
	w.startAll()
	a.Babel.bfd = bfd
	w.run(10 * time.Second)
	w.want("BFD not up yet")
	if len(bfd.sessions) != 1 {
		t.Fatalf("%d sessions", len(bfd.sessions))
	}
	set := func(st byte) {
		for _, s := range bfd.sessions {
			runAll(bfd.setState(s, st, 0, time.Now()))
		}
		a.step()
		w.run(time.Second)
	}
	set(bfdUp)
	w.want("up")
	set(bfdDown)
	if r, ok := a.rib.selectedExact(b.loop()); ok && r.Type == "" || a.Status().Neighbors[0].BFD != "down" {
		t.Error("BFD is down, the route stays")
	}
	w.run(20 * time.Second)
	set(bfdUp)
	w.run(5 * time.Second)
	w.want("up again")
	a.stop()
	if len(bfd.sessions) != 0 {
		t.Error("the session is left behind")
	}
}

type babelPipe struct {
	in, out chan []byte
	ll      netip.Addr
	done    chan struct{}
	once    sync.Once
	closed  *atomic.Int32 // counts, unless nil
}

func (p *babelPipe) Close() error {
	p.once.Do(func() {
		close(p.done)
		if p.closed != nil {
			p.closed.Add(1)
		}
	})
	return nil
}

func (p *babelPipe) Send(_ netip.AddrPort, b []byte) error {
	select {
	case p.out <- slices.Clone(b):
	default:
	}
	return nil
}
func (p *babelPipe) Recv(b []byte) (int, netip.AddrPort, bool, time.Time, error) {
	select {
	case x := <-p.in:
		return copy(b, x), netip.AddrPortFrom(p.ll, babelPort), true, time.Now(), nil
	case <-p.done:
		return 0, netip.AddrPort{}, false, time.Time{}, net.ErrClosed
	}
}

// TestBabelOutlivesStuckKernel: r1's kernel does not answer for longer than r2 waits for Hellos
// (late.go). r2 must not notice, and what changed meanwhile must count afterwards.
func TestBabelOutlivesStuckKernel(t *testing.T) {
	t.Parallel()
	steady(t, 300*time.Millisecond, 100*time.Millisecond, func() error {
		k := newStall(t)
		defer k.release() // the routers of a failed attempt stop, too
		ab, ba := make(chan []byte, 256), make(chan []byte, 256)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var wg sync.WaitGroup
		var late atomic.Bool
		var opened, closed atomic.Int32
		var ribs []*MainRIB
		var bs []*Babel
		for n := range 2 {
			run := &babelRun{Ifaces: map[string]BabelIface{"eth0": {Name: "eth0", Enable: true, HelloInterval: 100}, "eth1": {Name: "eth1", Enable: true}}}
			rib := newMainRIB(nil)
			b := newBabel("", run, rib)
			b.log = discardLogger()
			me, peer := ip(fmt.Sprintf("fe80::%d", n+1)), ip(fmt.Sprintf("fe80::%d", 2-n))
			b.scan = func([]string) []babelLink {
				if n == 0 {
					k.wait()
				}
				out := []babelLink{{Name: "eth0", Index: 2, MTU: 1500, Up: true, LL: me}}
				if n == 0 && late.Load() {
					out = append(out, babelLink{Name: "eth1", Index: 3, MTU: 1500, Up: true, LL: ip("fe80::9"), V6: []netip.Prefix{pfx("2001:db8:9::1/64")}})
				}
				return out
			}
			b.open = func(d *babelLink) (babelConn, error) {
				if n == 0 {
					k.wait()
				}
				if d.Name == "eth1" {
					opened.Add(1)
					return &babelPipe{in: make(chan []byte), out: make(chan []byte, 4096), ll: ip("fe80::99"), done: make(chan struct{}), closed: &closed}, nil
				}
				p := &babelPipe{in: ab, out: ba, ll: peer, done: make(chan struct{})}
				if n == 1 {
					p.in, p.out = ba, ab
				}
				return p, nil
			}
			ribs, bs = append(ribs, rib), append(bs, b)
			wg.Add(1)
			go func() { defer wg.Done(); b.Run(ctx) }()
		}
		nbr := func() *babelNbr {
			bs[1].mu.Lock()
			defer bs[1].mu.Unlock()
			if i := bs[1].ifs["eth0"]; i != nil {
				for _, x := range i.nbrs {
					if x.cost != babelInfinity {
						return x
					}
				}
			}
			return nil
		}
		eventually(t, 30*time.Second, "the neighbor", func() bool { return nbr() != nil })
		before := nbr()
		k.stick()
		late.Store(true)
		for end := time.Now().Add(lateHold); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if nbr() != before {
				return errors.New("r2 lost the neighbor")
			}
		}
		if k.asked.Load() == 0 {
			return errors.New("nobody asked the stuck kernel")
		}
		k.release()
		eventually(t, 30*time.Second, "the interface that came meanwhile", func() bool {
			_, ok := ribs[1].selectedExact(pfx("2001:db8:9::/64"))
			return ok
		})
		if nbr() != before {
			return errors.New("r2 lost the neighbor afterwards")
		}
		cancel()
		wg.Wait()
		eventually(t, 10*time.Second, "every socket closed", func() bool { return opened.Load() == 1 && closed.Load() == 1 })
		return nil
	})
}

// TestBabelLinkEvent: a lost link takes the interface, its neighbors and its networks down at
// once, also while the kernel does not answer, whose last answer still has the link. An event for
// another interface changes nothing. The returned link is used without waiting for the next scan.
func TestBabelLinkEvent(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	var up atomic.Bool
	up.Store(true)
	run := &babelRun{Ifaces: map[string]BabelIface{"eth0": {Name: "eth0", Enable: true}, "eth1": {Name: "eth1", Enable: true}}}
	b := newBabel("", run, newMainRIB(nil))
	b.log = discardLogger()
	b.scan = func([]string) []babelLink {
		k.wait()
		return []babelLink{
			{Name: "eth0", Index: 2, MTU: 1500, Up: true, LL: ip("fe80::1"), V6: []netip.Prefix{pfx("2001:db8:1::1/64")}},
			{Name: "eth1", Index: 3, MTU: 1500, Up: true, LL: ip("fe80::2")}}
	}
	b.open = func(d *babelLink) (babelConn, error) {
		return &babelPipe{in: make(chan []byte), out: make(chan []byte, 4096), ll: ip("fe80::99"), done: make(chan struct{})}, nil
	}
	b.followLinks(func(index int) bool { return index != 2 || up.Load() })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.Run(ctx) }()
	defer func() { cancel(); <-done }()
	// state is whether eth0 runs, eth1's object and whether eth0's network is announced
	state := func() (bool, *babelIf, bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		i, e := b.ifs["eth0"], b.table[pfx("2001:db8:1::/64")]
		return i != nil && i.conn != nil, b.ifs["eth1"], e != nil && e.local != nil
	}
	runs := func() bool { on, i1, net := state(); return on && i1 != nil && i1.conn != nil && net }
	eventually(t, 10*time.Second, "the interfaces", runs)
	_, eth1, _ := state()
	b.linkEvent(7, "eth7", false)
	if !runs() {
		t.Fatal("the link of another interface took one down")
	}

	k.stick()
	up.Store(false)
	b.linkEvent(2, "eth0", false)
	for end := time.Now().Add(babelScanEvery + 500*time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if on, _, net := state(); on || net {
			t.Fatalf("while the kernel is stuck: eth0 runs %v, its network is announced %v", on, net)
		}
	}
	k.release()
	time.Sleep(300 * time.Millisecond)
	if on, i, net := state(); on || net || i != eth1 {
		t.Fatalf("after the kernel's answer: eth0 runs %v, network %v, eth1 untouched %v", on, net, i == eth1)
	}
	up.Store(true)
	at := time.Now()
	b.linkEvent(2, "eth0", true)
	b.mu.Lock()
	if b.rescan.IsZero() && b.lastScan.Before(at) {
		t.Error("the returned link waits for the next regular scan")
	}
	b.mu.Unlock()
	eventually(t, 10*time.Second, "eth0 again", runs)
}

// TestBabelRun runs the real loop and its goroutines, for the race detector.
func TestBabelRun(t *testing.T) {
	t.Parallel()
	ab, ba := make(chan []byte, 256), make(chan []byte, 256)
	var ribs []*MainRIB
	var bs []*Babel
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for k := range 2 {
		run := &babelRun{Ifaces: map[string]BabelIface{"eth0": {Name: "eth0", Enable: true, HelloInterval: 100}, "lan": {Name: "lan", Enable: true}}}
		run.Conf.Passive = []string{"lan"}
		rib := newMainRIB(nil)
		b := newBabel("", run, rib)
		b.log = discardLogger()
		me, peer := ip(fmt.Sprintf("fe80::%d", k+1)), ip(fmt.Sprintf("fe80::%d", 2-k))
		b.scan = func([]string) []babelLink {
			return []babelLink{{Name: "eth0", Index: 2, MTU: 1500, Up: true, LL: me},
				{Name: "lan", Index: 3, Up: true, V6: []netip.Prefix{pfx(fmt.Sprintf("2001:db8:%d::1/64", k+1))}}}
		}
		b.open = func(*babelLink) (babelConn, error) {
			p := &babelPipe{in: ab, out: ba, ll: peer, done: make(chan struct{})}
			if k == 1 {
				p.in, p.out = ba, ab
			}
			return p, nil
		}
		ribs, bs = append(ribs, rib), append(bs, b)
		wg.Add(1)
		go func() { defer wg.Done(); b.Run(ctx) }()
	}
	eventually(t, 30*time.Second, "routes both ways", func() bool {
		_, x := ribs[0].selectedExact(pfx("2001:db8:2::/64"))
		_, y := ribs[1].selectedExact(pfx("2001:db8:1::/64"))
		return x && y
	})
	run := *bs[0].cfg
	run.Conf.Redistribute = []string{"static"}
	bs[0].reconfigure(&run)
	ribs[0].Set(&Route{Prefix: pfx("192.0.2.0/24"), Proto: "static", Ifindex: 9, Distance: 1})
	eventually(t, 30*time.Second, "a redistributed route", func() bool {
		bs[0].Status()
		_, ok := ribs[1].selectedExact(pfx("192.0.2.0/24"))
		return ok
	})
	bs[1].clear("")
	eventually(t, 30*time.Second, "back after clear", func() bool {
		r, ok := ribs[1].selectedExact(pfx("192.0.2.0/24"))
		return ok && r.Type == ""
	})
	cancel()
	wg.Wait()
	bs[1].shutdown()
	if r, ok := ribs[1].selectedExact(pfx("192.0.2.0/24")); ok {
		t.Errorf("left behind: %+v", r)
	}
}
