package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// ---- messages

func TestRIPMessages(t *testing.T) {
	routes := []ripRTE{{Prefix: pfx("10.1.0.0/16"), Metric: 3, Tag: 7, NextHop: ip("10.0.0.9")}, {Prefix: pfx("0.0.0.0/0"), Metric: 1}, {Prefix: pfx("10.2.2.2/32"), Metric: 16}}
	for _, s := range []ripSign{{}, {Type: ripAuthText, Key: "secret"}, {Type: ripAuthMD5, KeyID: 5, Key: "a key of more than 16 bytes", Seq: 99}} {
		b := encodeRIP(ripResponse, 2, routes, s)
		m, err := parseRIP(b)
		if err != nil || m.Version != 2 || m.Auth.Type != s.Type || !slices.Equal(m.Routes[:2], routes[:2]) || m.Routes[2].Metric != 16 {
			t.Fatalf("auth %d: %+v %v", s.Type, m, err)
		}
		if s.Type != 0 && (!m.Auth.verify(b, s.Key) || m.Auth.verify(b, "other")) {
			t.Errorf("auth %d: verification", s.Type)
		}
		if s.Type == ripAuthMD5 {
			b[30] ^= 1
			if m, err := parseRIP(b); err == nil && m.Auth.verify(b, s.Key) {
				t.Error("a changed message verifies")
			}
		}
		if m, err := parseRIP(encodeRIPWholeRequest(2, s)); err != nil || !m.WholeTable {
			t.Errorf("auth %d: request: %+v %v", s.Type, m, err)
		}
	}
	b := encodeRIPWholeRequest(2, ripSign{Type: ripAuthMD5, Key: "k"})
	if m, _ := parseRIP(b); !m.Auth.verify(b, "k") {
		t.Error("the request does not verify")
	}
	// version 1: no mask, tag or next hop
	m, err := parseRIP(encodeRIP(ripResponse, 1, routes[:2], ripSign{}))
	if err != nil || !m.Routes[0].noMask || m.Routes[0].Tag != 0 || m.Routes[0].NextHop.IsValid() || m.Routes[1].Prefix != pfx("0.0.0.0/0") {
		t.Errorf("version 1: %+v %v", m, err)
	}
	// bad entries are left out, the good one stays
	bad := encodeRIP(ripResponse, 2, []ripRTE{{Prefix: pfx("10.1.0.0/16"), Metric: 17}, {Prefix: pfx("224.0.0.0/8"), Metric: 1}, {Prefix: pfx("127.0.0.0/8"), Metric: 1}, {Prefix: pfx("10.3.0.0/16"), Metric: 1}}, ripSign{})
	if m, _ := parseRIP(bad); len(m.Routes) != 1 || m.Bad != 3 {
		t.Errorf("bad entries: %+v", m)
	}
	six := []ripRTE{{Prefix: pfx("2001:db8:1::/48"), Metric: 2, Tag: 1}, {Prefix: pfx("2001:db8:2::/48"), Metric: 3, NextHop: ip("fe80::5")}, {Prefix: pfx("2001:db8:3::/48"), Metric: 3, NextHop: ip("fe80::5")}}
	b = encodeRIPng(ripResponse, six)
	if m, err := parseRIPng(b); err != nil || !slices.Equal(m.Routes, six) || len(b) != 4+4*20 {
		t.Errorf("ripng: %+v %v", m, err)
	}
	if m, err := parseRIPng(encodeRIPngWholeRequest()); err != nil || !m.WholeTable {
		t.Errorf("ripng request: %+v %v", m, err)
	}
}

// ---- a network of routers in virtual time

type ripNet struct {
	t     *testing.T
	now   time.Time
	rng   *rand.Rand
	nodes []*ripNode
	links []*ripLink
	queue []func()
	loss  float64
}

type ripNode struct {
	*RIP
	name string
	rib  *MainRIB
	ifs  []dvIface
	late int // so many sockets are still to come: the kernel has not answered
}

type ripLink struct {
	up   bool
	ends []ripEnd
}

type ripEnd struct {
	n  *ripNode
	ix int // in n.ifs
}

type ripFakeConn struct {
	net    *ripNet
	link   *ripLink
	n      *ripNode
	name   string
	closed bool
}

func newRIPNet(t *testing.T, seed int64) *ripNet {
	return &ripNet{t: t, now: time.Unix(1_800_000_000, 0), rng: rand.New(rand.NewSource(seed))}
}

func (w *ripNet) node(run *ripRun) *ripNode {
	n := &ripNode{name: fmt.Sprint("r", len(w.nodes))}
	if run.Ifaces == nil {
		run.Ifaces = map[string]ripIfRun{}
	}
	w.process(n, run)
	w.nodes = append(w.nodes, n)
	return n
}

// process makes a router's process, its first or the next one.
func (w *ripNet) process(n *ripNode, run *ripRun) {
	n.rib = newMainRIB(nil)
	n.RIP = newRIP("", run, n.rib)
	n.RIP.sync, n.RIP.log = true, slog.New(slog.NewTextHandler(io.Discard, nil))
	n.RIP.now = func() time.Time { return w.now }
	n.RIP.rng = func(m int64) int64 { return w.rng.Int63n(m) }
	n.RIP.scan = func() []dvIface { return slices.Clone(n.ifs) }
	n.RIP.open = func(d *dvIface, _ bool) (ripConn, error) {
		if n.late > 0 {
			n.late--
			return nil, errNotYet
		}
		for _, l := range w.links {
			for _, e := range l.ends {
				if e.n == n && n.ifs[e.ix].Name == d.Name {
					return &ripFakeConn{net: w, link: l, n: n, name: d.Name}, nil
				}
			}
		}
		return nil, fmt.Errorf("no link")
	}
}

func (n *ripNode) addIf(name string, addr string) int {
	p := hostPfx(addr)
	d := dvIface{Name: name, Index: len(n.ifs) + 1, MTU: 1500, Up: true}
	if p.Addr().Is6() {
		d.V6 = []netip.Prefix{p}
		b := p.Addr().As16()
		d.LL = netip.AddrFrom16([16]byte{0xfe, 0x80, 8: b[4], b[5], b[6], b[7], 0, 0, b[14], b[15]})
	} else {
		d.V4 = []netip.Prefix{p}
	}
	d.Loop = strings.HasPrefix(name, "lo")
	n.ifs = append(n.ifs, d)
	return len(n.ifs) - 1
}

// hostPfx keeps the host bits.
func hostPfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// join puts nodes on one link, with the addresses given.
func (w *ripNet) join(addrs map[*ripNode]string) *ripLink {
	l := &ripLink{up: true}
	for _, n := range w.nodes {
		if a := addrs[n]; a != "" {
			l.ends = append(l.ends, ripEnd{n, n.addIf(fmt.Sprint("eth", len(n.ifs)), a)})
		}
	}
	w.links = append(w.links, l)
	return l
}

func (l *ripLink) set(up bool) {
	l.up = up
	for _, e := range l.ends {
		e.n.ifs[e.ix].Up = up
	}
}

func (c *ripFakeConn) Close() error { c.closed = true; return nil }
func (c *ripFakeConn) Recv([]byte) (int, netip.AddrPort, int, error) {
	return 0, netip.AddrPort{}, 0, io.EOF
}

func (c *ripFakeConn) Send(src netip.Addr, dst netip.AddrPort, b []byte) error {
	b = slices.Clone(b)
	to := dst.Addr()
	if to.Zone() != "" { // Go may take it for an interface that is gone, see sendTo
		return errors.New("destination with a zone")
	}
	for _, e := range c.link.ends {
		d := &e.n.ifs[e.ix]
		if e.n == c.n || !to.IsMulticast() && to != bcast4 && !d.owns(to) {
			continue
		}
		c.net.queue = append(c.net.queue, func() {
			i := e.n.RIP.ifs[d.Name]
			if !c.link.up || i == nil || c.net.rng.Float64() < c.net.loss {
				return
			}
			e.n.receive(ripRx{i: i, from: netip.AddrPortFrom(src, dst.Port()), hop: 255, data: b})
			e.n.flashNow()
		})
	}
	return nil
}

func (w *ripNet) deliver() {
	for k := 0; len(w.queue) > 0; k++ {
		f := w.queue[0]
		w.queue = w.queue[1:]
		f()
		if k > 1_000_000 {
			w.t.Fatal("the messages never end")
		}
	}
}

func (w *ripNet) start() {
	for _, n := range w.nodes {
		n.begin()
	}
	w.deliver()
}

func (w *ripNet) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(time.Second)
		for _, n := range w.nodes {
			n.updateLocal()
			n.tick()
		}
		w.deliver()
	}
}

func v2run(nets ...string) *ripRun { return &ripRun{Conf: RIPConfig{Version: 2, Networks: nets}} }

func (n *ripNode) route(p string) string {
	r, ok := n.rib.selectedExact(pfx(p))
	if !ok {
		return ""
	}
	var via []string
	for _, h := range r.paths() {
		via = append(via, h.Addr.String())
	}
	return fmt.Sprintf("%s %d/%d %s", r.Proto, r.Distance, r.Metric, strings.Join(via, " "))
}

func wantRIPRoute(t *testing.T, n *ripNode, p, want string) {
	t.Helper()
	if got := n.route(p); got != want {
		t.Errorf("%s: route %s is %q, want %q", n.name, p, got, want)
	}
}

func TestRIPLine(t *testing.T) {
	w := newRIPNet(t, 1)
	a, b, c := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
	a.addIf("lo1", "10.9.1.1/32")
	w.join(map[*ripNode]string{a: "10.0.1.1/24", b: "10.0.1.2/24"})
	bc := w.join(map[*ripNode]string{b: "10.0.2.2/24", c: "10.0.2.3/24"})
	w.start()
	w.run(40 * time.Second)
	wantRIPRoute(t, c, "10.9.1.1/32", "rip 120/2 10.0.2.2")
	wantRIPRoute(t, b, "10.9.1.1/32", "rip 120/1 10.0.1.1")
	wantRIPRoute(t, c, "10.0.1.0/24", "rip 120/1 10.0.2.2")
	wantRIPRoute(t, c, "10.0.2.0/24", "")
	// the loopback goes: a withdrawal reaches c in seconds
	a.ifs[0].Up = false
	w.run(15 * time.Second)
	wantRIPRoute(t, c, "10.9.1.1/32", "")
	if e := c.table[pfx("10.9.1.1/32")]; e == nil || !e.dead || e.holdUntil.IsZero() {
		t.Error("c should hold the prefix down")
	}
	// back from the same neighbor: holddown does not keep it out
	a.ifs[0].Up = true
	w.run(15 * time.Second)
	wantRIPRoute(t, c, "10.9.1.1/32", "rip 120/2 10.0.2.2")
	// b falls silent: invalid after 180 s, flushed after 240
	bc.up = false
	w.run(150 * time.Second)
	wantRIPRoute(t, c, "10.9.1.1/32", "rip 120/2 10.0.2.2")
	w.run(40 * time.Second)
	wantRIPRoute(t, c, "10.9.1.1/32", "")
	w.run(60 * time.Second)
	if c.table[pfx("10.9.1.1/32")] != nil {
		t.Error("not flushed")
	}
}

// TestRIPCoPPPeers: control plane policing knows the neighbors, in VRFs too.
func TestRIPCoPPPeers(t *testing.T) {
	w := newRIPNet(t, 1)
	a, b := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
	a.addIf("lo1", "10.9.1.1/32") // something to announce: an empty table is not sent
	b.addIf("lo1", "10.9.1.2/32")
	w.join(map[*ripNode]string{a: "10.0.1.1/24", b: "10.0.1.2/24"})
	w.start()
	w.run(40 * time.Second)
	saved := coppTCPSessions
	t.Cleanup(func() { coppTCPSessions = saved })
	coppTCPSessions = func() []coppTCP { return nil }
	r := &Router{st: newUnitState(), dvIGP: dvIGP{rip: a.RIP}, vrfIGPs: map[string]*vrfIGP{"red": {dv: dvIGP{rip: b.RIP}}}}
	got, whole := r.coppElements(false)
	if want := []string{"cp_udp4 10.0.1.1 . 520", "cp_udp4 10.0.1.2 . 520"}; !whole || !slices.Equal(sortedKeys(got), want) {
		t.Errorf("guard %q, want %q", sortedKeys(got), want)
	}
}

func TestRIPHolddown(t *testing.T) {
	w := newRIPNet(t, 2)
	r := w.node(v2run("10.0.0.0/8"))
	x, y := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
	w.join(map[*ripNode]string{r: "10.0.0.1/24", x: "10.0.0.2/24", y: "10.0.0.3/24"})
	r.begin()
	i := r.RIP.ifs["eth0"]
	p := pfx("10.7.0.0/16")
	say := func(from string, m uint32) { r.learn(i, ip(from), ripRTE{Prefix: p}, m) }
	say("10.0.0.2", 3)
	say("10.0.0.2", 16)
	say("10.0.0.3", 5)
	if r.route("10.7.0.0/16") != "" {
		t.Error("a worse route came in during holddown")
	}
	say("10.0.0.3", 3)
	wantRIPRoute(t, r, "10.7.0.0/16", "rip 120/3 10.0.0.3")
	say("10.0.0.2", 3)
	wantRIPRoute(t, r, "10.7.0.0/16", "rip 120/3 10.0.0.2 10.0.0.3")
	say("10.0.0.3", 4)
	wantRIPRoute(t, r, "10.7.0.0/16", "rip 120/3 10.0.0.2")
	say("10.0.0.2", 6)
	wantRIPRoute(t, r, "10.7.0.0/16", "rip 120/6 10.0.0.2")
	r.cfg.Conf.Timers = &RIPTimers{30, 180, 0, 240}
	say("10.0.0.2", 16)
	say("10.0.0.3", 9)
	wantRIPRoute(t, r, "10.7.0.0/16", "rip 120/9 10.0.0.3")
}

// TestRIPRandomNetworks: after any sequence of link failures and repairs, with messages
// lost on the way, every router has exactly the routes of a shortest path calculation.
func TestRIPRandomNetworks(t *testing.T) {
	t.Parallel()
	ripRandomNetworks(t, nil)
}

// ripRandomNetworks changes links at random moments, and calls more, if any, after each.
func ripRandomNetworks(t *testing.T, more func(w *ripNet)) {
	for seed := int64(1); seed <= int64(envInt("LAB_ITER", 40)); seed++ {
		w := newRIPNet(t, seed)
		ng := seed%2 == 0
		n := 3 + w.rng.Intn(8)
		for k := 0; k < n; k++ {
			run := v2run("10.0.0.0/8")
			if ng {
				run = &ripRun{NG: true, Conf: RIPConfig{Name: "X"}, Ifaces: map[string]ripIfRun{}}
				for j := 0; j < 20; j++ {
					run.Ifaces[fmt.Sprint("eth", j)], run.Ifaces["lo0"] = ripIfRun{}, ripIfRun{}
				}
			} else if seed%3 == 0 {
				run.Conf.Timers = &RIPTimers{30, 180, 0, 240}
			}
			run.Conf.PoisonReverse = ng && seed%4 == 0
			nd := w.node(run)
			nd.addIf("lo0", map[bool]string{false: fmt.Sprintf("10.255.0.%d/32", k), true: fmt.Sprintf("2001:db8:ffff::%x/128", k+1)}[ng])
		}
		type edge struct{ a, b int }
		var edges []edge
		link := func(a, b int) {
			k := len(edges)
			edges = append(edges, edge{a, b})
			f := "10.%d.0.%d/24"
			if ng {
				f = "2001:db8:%x::%x/64"
			}
			w.join(map[*ripNode]string{w.nodes[a]: fmt.Sprintf(f, k+1, a+1), w.nodes[b]: fmt.Sprintf(f, k+1, b+1)})
		}
		for k := 1; k < n; k++ {
			link(k, w.rng.Intn(k))
		}
		for k := 0; k < n/2; k++ {
			if a, b := w.rng.Intn(n), w.rng.Intn(n); a != b {
				link(a, b)
			}
		}
		w.start()
		w.run(60 * time.Second)
		w.loss = 0.1
		for k := 0; k < 6; k++ {
			l := w.links[w.rng.Intn(len(w.links))]
			l.set(!l.up)
			if more != nil {
				more(w)
			}
			w.run(time.Duration(1+w.rng.Intn(60)) * time.Second)
		}
		w.loss = 0
		w.run(600 * time.Second) // longer than invalid and holddown together
		dist := make([][]int, n)
		for a := range dist {
			dist[a] = make([]int, n)
			for b := range dist[a] {
				dist[a][b] = 1000
			}
			dist[a][a] = 0
			for q := []int{a}; len(q) > 0; q = q[1:] {
				for k, e := range edges {
					for _, s := range [][2]int{{e.a, e.b}, {e.b, e.a}} {
						if w.links[k].up && s[0] == q[0] && dist[a][s[1]] > dist[a][s[0]]+1 {
							dist[a][s[1]] = dist[a][s[0]] + 1
							q = append(q, s[1])
						}
					}
				}
			}
		}
		for a, nd := range w.nodes {
			for b := range w.nodes {
				if a == b {
					continue
				}
				p := w.nodes[b].ifs[0].V4
				off := 0
				if ng {
					p, off = w.nodes[b].ifs[0].V6, 1
				}
				r, ok := nd.rib.selectedExact(p[0])
				if want := dist[a][b]; ok != (want < 1000) || ok && int(r.Metric) != want+off {
					t.Errorf("seed %d: %s to r%d: %v metric %d, want %d", seed, nd.name, b, ok, r.Metric, want+off)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
}

func TestRIPAdvertising(t *testing.T) {
	five := uint32(5)
	run := v2run("10.0.0.0/8")
	run.Conf.Redistribute = []string{"static", "bgp"}
	run.Conf.DefaultInfo = &RIPDefaultInfo{}
	run.Conf.DistributeLists = []DistributeList{{List: "10", Out: true}}
	run.Conf.OffsetLists = []OffsetList{{List: "0", Out: true, Offset: 2, Interface: "eth0"}}
	run.ACLs = map[string][]ACLEntry{"10": {{"deny", "192.0.2.0/24"}, {"permit", "any"}}}
	run.Ifaces = map[string]ripIfRun{"eth0": {RIPIface: RIPIface{Summaries: []string{"172.16.0.0/12"}}}}
	w := newRIPNet(t, 3)
	a, b := w.node(run), w.node(v2run("10.0.0.0/8"))
	w.join(map[*ripNode]string{a: "10.0.0.1/24", b: "10.0.0.2/24"})
	testConnected(a.rib, "10.0.0.0/24", "192.0.2.128/25")
	for _, p := range []string{"172.16.1.0/24", "172.16.2.0/24", "192.0.2.0/24", "198.51.100.0/24"} {
		a.rib.Set(&Route{Prefix: pfx(p), Proto: "static", Distance: 1, NextHop: ip("10.0.0.77"), Ifindex: 1})
	}
	a.rib.Set(&Route{Prefix: pfx("203.0.113.0/24"), Proto: "bgp", Distance: 20, NextHop: ip("10.0.0.77"), Ifindex: 1})
	w.start()
	w.run(40 * time.Second)
	wantRIPRoute(t, b, "0.0.0.0/0", "rip 120/3 10.0.0.1")
	wantRIPRoute(t, b, "172.16.0.0/12", "rip 120/3 10.0.0.1")
	wantRIPRoute(t, b, "172.16.1.0/24", "")
	wantRIPRoute(t, b, "192.0.2.0/24", "")
	wantRIPRoute(t, b, "198.51.100.0/24", "rip 120/3 10.0.0.77") // the nearer next hop
	wantRIPRoute(t, b, "203.0.113.0/24", "")                     // BGP without a metric
	if st := a.Status(); !slices.Equal(st.NoMetric, []string{"bgp"}) {
		t.Errorf("without metric: %v", st.NoMetric)
	}
	// changes on the running instance: withdrawn and advertised in seconds
	n := *run
	n.Conf.Redistribute = []string{"bgp"}
	n.Conf.RedistOptions = map[string]IGPRedist{"bgp": {Metric: &five}}
	n.Conf.DefaultInfo = nil
	n.Ifaces = nil
	a.reconfigure(&n)
	w.deliver()
	w.run(10 * time.Second)
	wantRIPRoute(t, b, "0.0.0.0/0", "")
	wantRIPRoute(t, b, "172.16.0.0/12", "")
	wantRIPRoute(t, b, "203.0.113.0/24", "rip 120/7 10.0.0.77")
	// passive: told that it is over
	n2 := n
	n2.Conf.PassiveDefault = true
	a.reconfigure(&n2)
	w.deliver()
	wantRIPRoute(t, b, "203.0.113.0/24", "")
	n3 := n2
	n3.Conf.Neighbors = []string{"10.0.0.2"}
	a.reconfigure(&n3)
	w.deliver()
	w.run(40 * time.Second)
	wantRIPRoute(t, b, "203.0.113.0/24", "rip 120/7 10.0.0.77")
	a.shutdown()
	w.deliver()
	wantRIPRoute(t, b, "203.0.113.0/24", "")
}

func TestRIPVersion1AndAutoSummary(t *testing.T) {
	w := newRIPNet(t, 4)
	v1 := func() *ripRun {
		return &ripRun{Conf: RIPConfig{Networks: []string{"10.0.0.0/8", "192.0.2.0/24", "172.16.0.0/16"}}}
	}
	a, b := w.node(v1()), w.node(v1())
	a.addIf("lo1", "10.5.5.1/24")
	a.addIf("lo2", "10.6.6.6/32")
	a.addIf("lo3", "10.7.0.1/16") // cannot be said in version 1 here
	a.addIf("lo4", "172.16.3.1/24")
	w.join(map[*ripNode]string{a: "10.0.0.1/24", b: "10.0.0.2/24"})
	w.start()
	w.run(40 * time.Second)
	wantRIPRoute(t, b, "10.5.5.0/24", "rip 120/1 10.0.0.1")
	wantRIPRoute(t, b, "10.6.6.6/32", "rip 120/1 10.0.0.1")
	wantRIPRoute(t, b, "10.7.0.0/16", "")
	wantRIPRoute(t, b, "172.16.0.0/16", "rip 120/1 10.0.0.1")
	n := *a.cfg
	n.Conf.Version, n.Conf.AutoSummary = 2, true
	a.reconfigure(&n)
	w.deliver()
	w.run(40 * time.Second)
	wantRIPRoute(t, b, "10.7.0.0/16", "rip 120/1 10.0.0.1")
	wantRIPRoute(t, b, "172.16.0.0/16", "rip 120/1 10.0.0.1")
	wantRIPRoute(t, b, "172.16.3.0/24", "")
}

func TestRIPAuthentication(t *testing.T) {
	setKeyChains([]KeyChain{{Name: "RIPT1", Keys: []KeyChainKey{{ID: 1, KeyString: "one"}, {ID: 2, KeyString: "two"}}}, {Name: "RIPT2", Keys: []KeyChainKey{{ID: 1, KeyString: "other"}}}})
	defer setKeyChains(nil)
	for _, c := range []struct {
		a, b RIPIface
		ok   bool
	}{
		{RIPIface{KeyChain: "RIPT1"}, RIPIface{KeyChain: "RIPT1"}, true},
		{RIPIface{KeyChain: "RIPT1", AuthMode: "md5"}, RIPIface{KeyChain: "RIPT1", AuthMode: "md5"}, true},
		{RIPIface{KeyChain: "RIPT1", AuthMode: "md5"}, RIPIface{KeyChain: "RIPT2", AuthMode: "md5"}, false},
		{RIPIface{KeyChain: "RIPT1", AuthMode: "md5"}, RIPIface{KeyChain: "RIPT1"}, false},
		{RIPIface{KeyChain: "RIPT1"}, RIPIface{}, false},
		{RIPIface{}, RIPIface{KeyChain: "RIPT1", AuthMode: "md5"}, false},
		{RIPIface{KeyChain: "NONE"}, RIPIface{}, false},
	} {
		w := newRIPNet(t, 5)
		ra, rb := v2run("10.0.0.0/8"), v2run("10.0.0.0/8")
		ra.Ifaces, rb.Ifaces = map[string]ripIfRun{"eth1": {RIPIface: c.a}}, map[string]ripIfRun{"eth0": {RIPIface: c.b}}
		a, b := w.node(ra), w.node(rb)
		a.addIf("lo0", "10.9.9.9/32")
		w.join(map[*ripNode]string{a: "10.0.0.1/24", b: "10.0.0.2/24"})
		w.start()
		w.run(35 * time.Second)
		if got := b.route("10.9.9.9/32") != ""; got != c.ok {
			t.Errorf("%+v to %+v: route %v, want %v", c.a, c.b, got, c.ok)
		}
	}
}

func TestRIPRefusesForeignSources(t *testing.T) {
	w := newRIPNet(t, 6)
	a, b := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
	w.join(map[*ripNode]string{a: "10.0.0.1/24", b: "10.0.0.2/24"})
	a.begin()
	msg := encodeRIP(ripResponse, 2, []ripRTE{{Prefix: pfx("10.8.0.0/16"), Metric: 1}}, ripSign{})
	for _, from := range []string{"192.0.2.1:520", "10.0.0.2:521", "10.0.0.1:520"} {
		a.receive(ripRx{i: a.RIP.ifs["eth0"], from: netip.MustParseAddrPort(from), data: msg})
		if a.route("10.8.0.0/16") != "" {
			t.Errorf("accepted from %s", from)
		}
	}
	a.receive(ripRx{i: a.RIP.ifs["eth0"], from: netip.MustParseAddrPort("10.0.0.2:520"), data: msg})
	wantRIPRoute(t, a, "10.8.0.0/16", "rip 120/1 10.0.0.2")
	a.nbrLost("eth0", ip("10.0.0.2"))
	wantRIPRoute(t, a, "10.8.0.0/16", "")
}

// ---- configuration

const ripIOS = `router-id 1.1.1.1
!
vrf definition red
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip rip send version 1 2
 ip rip receive version 2
 ip rip v2-broadcast
 ip rip authentication mode md5
 ip rip authentication key-chain KC
 ip rip split-horizon poisoned-reverse
 ip summary-address rip 10.4.0.0 255.252.0.0
 ip rip bfd
 ipv6 rip HOME enable
 ipv6 rip HOME metric-offset 3
 ipv6 rip HOME summary-address 2001:db8::/32
 ipv6 rip HOME default-information originate metric 4
!
interface eth1
 vrf forwarding red
 ip address 10.1.0.1 255.255.255.0
 no ip split-horizon
 ip rip bfd disable
 ipv6 rip RED enable
 ipv6 rip RED default-information only
!
ip prefix-list PL seq 5 permit 10.0.0.0/8
access-list 10 permit 10.0.0.0 0.255.255.255
!
route-map RM permit 10
!
router rip
 version 2
 timers basic 10 60 60 90
 passive-interface default
 no passive-interface eth0
 network 10.0.0.0
 network 172.16.5.0/24
 neighbor 10.0.0.9
 redistribute static metric 3 route-map RM
 redistribute ospf
 default-information originate route-map RM
 default-metric 2
 distance 130
 distance 90 10.0.0.2 0.0.0.0 10
 distribute-list 10 in eth0
 distribute-list prefix PL out
 offset-list 10 in 3 eth0
 maximum-paths 6
 auto-summary
 no validate-update-source
 bfd all-interfaces
 !
 address-family ipv4 vrf red
  version 1
  network 0.0.0.0
  redistribute bgp metric 1
 exit-address-family
!
ipv6 router rip HOME
 timers 10 60 0 40
 redistribute connected
 redistribute rip metric 2
 distance 121
 distribute-list prefix-list P6 in eth0
 poison-reverse
 no split-horizon
!
ipv6 router rip RED vrf red
 maximum-paths 2
!
`

func TestRIPConfigRoundTrip(t *testing.T) {
	c := mustIOS(t, ripIOS)
	text := renderIOS(c)
	for _, l := range strings.Split(ripIOS, "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "!" && !strings.Contains(text, l) {
			t.Errorf("lost line %q", l)
		}
	}
	if d := mustIOS(t, text); !jsonEqual(c, d) {
		t.Errorf("round trip:\n%s\n%s", marshal(c), marshal(d))
	}
	run := ripRunOf(c, "red", false)
	if run == nil || len(run.Ifaces) != 1 || !run.Ifaces["eth1"].NoSplitHorizon {
		t.Errorf("vrf instance: %+v", run)
	}
	if run := ripRunOf(c, "", false); run.distanceOf(ip("10.0.0.2"), pfx("10.5.0.0/16")) != 90 || run.distanceOf(ip("10.0.0.2"), pfx("11.0.0.0/8")) != 130 {
		t.Error("distance per source")
	}
	for _, bad := range []string{
		"router rip\n timers basic 30 20 0 240\n", "router rip\n redistribute static route-map NONE\n",
		"ipv6 router rip A\n!\ninterface eth0\n ipv6 rip B enable\n", "interface eth0\n ip summary-address rip 10.0.0.0 255.0.255.0\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
}

func TestRIPInterfaceCreatesProcess(t *testing.T) {
	c := mustIOS(t, "router-id 1.1.1.1\ninterface eth0\n ipv6 rip HOME enable\n")
	if run := ripRunOf(c, "", true); run == nil || run.Conf.Name != "HOME" {
		t.Errorf("no process: %+v", run)
	}
	if ripRunOf(c, "", false) != nil {
		t.Error("RIP for IPv4 runs without a network statement")
	}
}

func TestRIPNoRouterRemovesInterfaceLines(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter rip\n network 10.0.0.0\n!\nipv6 router rip HOME\n!\ninterface eth0\n ipv6 rip HOME enable\n")
	e.mustApply(t, "no ipv6 router rip HOME", "no router rip", "end")
	c := e.r.config()
	if c.RIP != nil || c.RIPng != nil || len(c.RoutingIfaces) > 0 {
		t.Errorf("left: %s", renderIOS(c))
	}
}

// TestRIPChangeLeavesTheVRFAlone: RIP in a VRF is a unit of its own.
func TestRIPChangeLeavesTheVRFAlone(t *testing.T) {
	base := "router-id 1.1.1.1\nvrf definition red\n!\nrouter rip\n address-family ipv4 vrf red\n  network 10.0.0.0\n"
	a, b := mustIOS(t, base), mustIOS(t, base+"  distance 99\n")
	if x, y := (&Router{}).vrfSpecOf(a, "red"), (&Router{}).vrfSpecOf(b, "red"); !jsonEqual(x, y) {
		t.Errorf("the VRF unit sees a RIP setting:\n%s\n%s", marshal(x), marshal(y))
	}
}

// The show commands as the CLI runs them: without the clock that other tests inject.
func TestRIPShowCommands(t *testing.T) {
	w := newRIPNet(t, 3)
	a, b := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
	a.addIf("lo1", "10.9.1.1/32")
	w.join(map[*ripNode]string{a: "10.0.1.1/24", b: "10.0.1.2/24"})
	w.start()
	w.run(40 * time.Second)
	cfg := mustIOS(t, "hostname r1\nrouter-id 10.0.1.2\nrouter rip\n version 2\n network 10.0.0.0\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/config", func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(cfg) })
	mux.HandleFunc("/api/rip", func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(b.Status()) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for cmd, want := range map[string]string{
		"show ip rip database":  "10.9.1.1/32",
		"show ip rip neighbors": "10.0.1.1",
		"show ip rip interface": "10.0.1.2/24",
		"show ip protocols":     "10.0.1.1 ",
	} {
		out := &strings.Builder{}
		c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
		if got := cliRun(t, c, out, cmd); !strings.Contains(got, want) {
			t.Errorf("%s: no %q in\n%s", cmd, want, got)
		}
	}
}
