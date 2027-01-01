package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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

// ---- codec

// TestEIGRPAuthenticationVectors: digests that Cisco IOS computed (published with John the
// Ripper as test vectors for its EIGRP format).
func TestEIGRPAuthenticationVectors(t *testing.T) {
	head := "020500000000000000000000000000000000002a000200280002001000000001000000000000000000000000"
	for _, x := range []struct{ rest, key, digest string }{
		{"", "password12345", "1a42aaf8ebe2f766100ea1fa05a5fa55"},
		{"", "123456789012345678901234567890", "61f237e29d28538a372f01121f2cd12f"},
		{"0001000c010001000000000f000400080500030000f5000c0000000400", "password12345", "560c87396267310978883da92c0cff90"},
	} {
		b := append(append(unhex(t, head), make([]byte, 16)...), unhex(t, x.rest)...)
		if got := hex.EncodeToString(eigrpDigest(b, eigrpSign{Type: eigrpAuthMD5, KeyID: 1, Key: x.key}, false)); got != x.digest {
			t.Errorf("md5 with %q: %s, want %s", x.key, got, x.digest)
		}
	}
	b := unhex(t, "020500000000000000000000000000000000000a00020038000300200000000000000000"+strings.Repeat("00", 40)+"0001000c010001000000000f000400080f00020000f5000a000000020000")
	s := eigrpSign{Type: eigrpAuthSHA, Key: "password12345", Src: ip("10.0.0.2")}
	if got := hex.EncodeToString(eigrpDigest(b, s, false)); got != "cff66484cea20c6f58f175f8c004fc6d73be72090e53429c2616309aca38d5f3" {
		t.Errorf("sha-256: %s", got)
	}
}

func eigrpRouteSamples(v6 bool) []eRoute {
	p, q, nh := pfx("10.1.2.0/23"), pfx("0.0.0.0/0"), ip("10.0.0.9")
	if v6 {
		p, q, nh = pfx("2001:db8:1::/49"), pfx("::/0"), ip("fe80::9")
	}
	v := eVec{Delay: 30 * eigrpTens, BW: 100_000, MTU: 1500, Rel: 255, Load: 1, Hops: 3}
	return []eRoute{
		{Prefix: p, Vec: v, RID: 0x01010101},
		{Prefix: q, NextHop: nh, Vec: v, RID: 0x01010101, Ext: true, X: eExt{RID: 0x01010101, AS: 65000, Tag: 7, Metric: 20, Proto: 6}},
		{Prefix: p, Vec: v, RID: 0x01010101, Active: true},
	}
}

func TestEIGRPRoutesOnTheWire(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, wide := range []bool{false, true} {
			for k, r := range eigrpRouteSamples(v6) {
				b := encodeEIGRP(eigrpUpdate, eigrpFlagInit, 5, 6, 100, encodeERoute(r, wide), eigrpSign{Type: eigrpAuthMD5, KeyID: 9, Key: "k"})
				p, err := parseEIGRP(b, v6)
				if err != nil || len(p.Routes) != 1 || p.Seq != 5 || p.Ack != 6 || p.AS != 100 || p.Auth.KeyID != 9 {
					t.Fatalf("v6 %v wide %v route %d: %v %+v", v6, wide, k, err, p)
				}
				if !p.Auth.verify(b, eigrpSign{Type: eigrpAuthMD5, KeyID: 9, Key: "k"}) || p.Auth.verify(b, eigrpSign{Type: eigrpAuthMD5, KeyID: 9, Key: "x"}) {
					t.Error("authentication")
				}
				if !wide {
					r.RID = 0 // the classic form of an internal route does not say
				}
				got := p.Routes[0]
				if !wide {
					got.RID = 0
				}
				if got != r {
					t.Errorf("v6 %v wide %v route %d:\n%+v\n%+v", v6, wide, k, got, r)
				}
				b[20]++
				if _, err := parseEIGRP(b, v6); err == nil {
					t.Error("wrong checksum accepted")
				}
			}
		}
	}
}

// TestEIGRPCompositeMetric: known values of IOS.
func TestEIGRPCompositeMetric(t *testing.T) {
	m := eMetric{K: [6]uint8{1, 0, 1}}
	for _, x := range []struct{ bw, tens, want uint64 }{
		{100_000, 10, 28160}, {1_000_000, 1, 2816}, {1544, 2000, 2169856}, {1544, 2010, 2172416}, {1544, 2500, 2297856},
	} {
		if got := m.composite(eVec{Delay: x.tens * eigrpTens, BW: x.bw, Rel: 255, Load: 1, MTU: 1500}); got != x.want {
			t.Errorf("%d kbit/s, %d0 us: %d, want %d", x.bw, x.tens, got, x.want)
		}
	}
	m.Wide = true // 1 Gbit/s and 10 us: 1310720 in both releases of the wide formula
	if got := m.composite(eVec{Delay: 10_000_000, BW: 1_000_000, Rel: 255, Load: 1}); got != 1310720 {
		t.Errorf("wide: %d", got)
	}
}

// ---- a network of EIGRP processes on a simulated clock

type eigrpNet struct {
	t     *testing.T
	now   time.Time
	rng   *rand.Rand
	nodes []*eigrpNode
	links []*eigrpLink
	queue []func()
	loss  float64
	after func() // called after every packet
	sent  []eigrpSent
}

// eigrpSent is a packet other than a plain hello, for the report of a failure.
type eigrpSent struct {
	at       time.Time
	from, to *eigrpNode
	i        string
	lost     bool
	b        []byte
}

// between lists the last packets that two routers exchanged.
func (w *eigrpNet) between(a, b *eigrpNode, last int) (out []string) {
	for _, s := range w.sent {
		if s.from == a && s.to == b || s.from == b && s.to == a {
			h := s.b
			out = append(out, fmt.Sprintf("    %s %s>%s %s op %d flags %x seq %d ack %d lost %v %x", s.at.Format("04:05.0"), s.from.name, s.to.name, s.i,
				h[1], h[7], binary.BigEndian.Uint32(h[8:]), binary.BigEndian.Uint32(h[12:]), s.lost, h[20:min(len(h), 90)]))
		}
	}
	return out[max(0, len(out)-last):]
}

type eigrpNode struct {
	*EIGRP
	name string
	rib  *MainRIB
	ifs  []dvIface
	late int // so many sockets are still to come: the kernel has not answered
}

type eigrpLink struct {
	up   bool
	drop func(from *eigrpNode, b []byte) bool
	ends []eigrpEnd
}

type eigrpEnd struct {
	n  *eigrpNode
	ix int
}

type eigrpFakeConn struct {
	net  *eigrpNet
	link *eigrpLink
	n    *eigrpNode
}

func newEIGRPNet(t *testing.T, seed int64) *eigrpNet {
	return &eigrpNet{t: t, now: time.Unix(1_800_000_000, 0), rng: rand.New(rand.NewSource(seed))}
}

func classicRun() *eigrpRun {
	return &eigrpRun{Process: "100", AF: EIGRPAF{AS: 100, Networks: []string{"10.0.0.0/8"}}, Ifaces: map[string]EIGRPIface{}, Links: map[string][2]int{}}
}

func namedRun(v6 bool) *eigrpRun {
	r := &eigrpRun{Process: "LAB", Named: true, AF: EIGRPAF{V6: v6, AS: 100}, Ifaces: map[string]EIGRPIface{}, Links: map[string][2]int{}}
	if !v6 {
		r.AF.Networks = []string{"10.0.0.0/8"}
	}
	return r
}

func (w *eigrpNet) node(run *eigrpRun) *eigrpNode {
	k := len(w.nodes)
	n := &eigrpNode{name: fmt.Sprint("r", k)}
	run.RID = netip.AddrFrom4([4]byte{1, 1, 1, byte(k + 1)})
	w.process(n, run)
	w.nodes = append(w.nodes, n)
	return n
}

// process makes a router's process, its first or the next one.
func (w *eigrpNet) process(n *eigrpNode, run *eigrpRun) {
	n.rib = newMainRIB(nil)
	n.EIGRP = newEIGRP("", run, n.rib)
	n.sync, n.log = true, slog.New(slog.NewTextHandler(io.Discard, nil))
	n.EIGRP.now = func() time.Time { return w.now }
	n.rng = func(m int64) int64 { return w.rng.Int63n(m) }
	n.scan = func() []dvIface { return slices.Clone(n.ifs) }
	n.speed = func(string) int { return 0 }
	n.open = func(d *dvIface, _ bool) (eigrpConn, error) {
		if n.late > 0 {
			n.late--
			return nil, errNotYet
		}
		for _, l := range w.links {
			for _, e := range l.ends {
				if e.n == n && n.ifs[e.ix].Name == d.Name {
					return &eigrpFakeConn{w, l, n}, nil
				}
			}
		}
		return nil, fmt.Errorf("no link")
	}
}

func (n *eigrpNode) addIf(name, addr string) int {
	h := &ripNode{ifs: n.ifs}
	k := h.addIf(name, addr)
	n.ifs = h.ifs
	return k
}

func (w *eigrpNet) join(addrs map[*eigrpNode]string) *eigrpLink {
	l := &eigrpLink{up: true}
	for _, n := range w.nodes {
		if a := addrs[n]; a != "" {
			l.ends = append(l.ends, eigrpEnd{n, n.addIf(fmt.Sprint("eth", len(n.ifs)), a)})
		}
	}
	w.links = append(w.links, l)
	return l
}

func (l *eigrpLink) set(up bool) {
	l.up = up
	for _, e := range l.ends {
		e.n.ifs[e.ix].Up = up
	}
}

func (c *eigrpFakeConn) Close() error                         { return nil }
func (c *eigrpFakeConn) Recv([]byte) (int, netip.Addr, error) { return 0, netip.Addr{}, io.EOF }
func (c *eigrpFakeConn) Send(src, dst netip.Addr, b []byte) error {
	b = slices.Clone(b)
	for _, e := range c.link.ends {
		d := &e.n.ifs[e.ix]
		if e.n == c.n || dst.IsValid() && !d.owns(dst.WithZone("")) {
			continue
		}
		c.net.queue = append(c.net.queue, func() {
			i := e.n.EIGRP.ifs[d.Name]
			lost := !c.link.up || i == nil || c.net.rng.Float64() < c.net.loss || c.link.drop != nil && c.link.drop(c.n, b)
			if len(b) >= 20 && (b[1] != eigrpHello || binary.BigEndian.Uint32(b[12:]) != 0) {
				c.net.sent = append(c.net.sent, eigrpSent{c.net.now, c.n, e.n, d.Name, lost, b})
			}
			if lost {
				return
			}
			e.n.receive(eRx{i: i, from: src, data: b})
			e.n.flush()
		})
	}
	return nil
}

func (w *eigrpNet) deliver() {
	for k := 0; len(w.queue) > 0; k++ {
		f := w.queue[0]
		w.queue = w.queue[1:]
		f()
		if w.after != nil {
			w.after()
		}
		if k > 300_000 {
			w.t.Fatal("the packets never end")
		}
	}
}

func (w *eigrpNet) start() {
	for _, n := range w.nodes {
		n.begin()
		n.flush()
	}
	w.deliver()
}

func (w *eigrpNet) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end) && !w.t.Failed(); {
		w.now = w.now.Add(200 * time.Millisecond)
		for _, n := range w.nodes {
			if n.started {
				n.tick()
				n.flush()
			}
		}
		w.deliver()
	}
}

func (n *eigrpNode) route(p string) string { return (&ripNode{rib: n.rib}).route(p) }

func (n *eigrpNode) want(t *testing.T, p, want string) {
	t.Helper()
	if got := n.route(p); got != want {
		t.Errorf("%s: route %s is %q, want %q", n.name, p, got, want)
	}
}

func (n *eigrpNode) iface(name string) (s EIGRPIfaceStatus) {
	for _, s = range n.Status().Interfaces {
		if s.Name == name {
			return s
		}
	}
	return EIGRPIfaceStatus{}
}

func (n *eigrpNode) up() (k int) {
	for _, x := range n.nbrs {
		if x.up {
			k++
		}
	}
	return k
}

func (n *eigrpNode) set(f func(*eigrpRun)) {
	c := *n.cfg
	c.Ifaces = map[string]EIGRPIface{}
	for k, v := range n.cfg.Ifaces {
		c.Ifaces[k] = v
	}
	f(&c)
	n.reconfigure(&c)
	n.EIGRP.mu.Lock()
	n.flush()
	n.EIGRP.mu.Unlock()
}

// chain is r0 - r1 - ... with 10.K.0.0/24 between K-1 and K and 10.255.0.K/32 on lo0.
func eigrpChain(w *eigrpNet, runs ...*eigrpRun) {
	for k, run := range runs {
		v6 := run.AF.V6
		n := w.node(run)
		if v6 {
			n.addIf("lo0", fmt.Sprintf("2001:db8:ffff::%x/128", k+1))
		} else {
			n.addIf("lo0", fmt.Sprintf("10.255.0.%d/32", k))
		}
		if k > 0 {
			f := "10.%d.0.%d/24"
			if v6 {
				f = "2001:db8:%x::%x/64"
			}
			w.join(map[*eigrpNode]string{w.nodes[k-1]: fmt.Sprintf(f, k, k), n: fmt.Sprintf(f, k, k+1)})
		}
	}
}

func TestEIGRPLine(t *testing.T) {
	w := newEIGRPNet(t, 1)
	eigrpChain(w, classicRun(), classicRun(), classicRun())
	w.start()
	w.run(20 * time.Second)
	a, c := w.nodes[0], w.nodes[2]
	// 1 Gbit/s links of 10 us and a loopback of 5 ms: 256*(10 + 1 + 1 + 500)
	a.want(t, "10.255.0.2/32", "eigrp 90/131072 10.1.0.2")
	a.want(t, "10.2.0.0/24", "eigrp 90/3072 10.1.0.2")
	st := a.Status()
	if len(st.Neighbors) != 1 || !st.Neighbors[0].Up || st.Neighbors[0].Queue != 0 || len(st.Topology) != 5 {
		t.Errorf("status: %+v", st)
	}
	sent := w.nodes[1].iface("eth2").Sent["updates"]
	w.run(60 * time.Second)
	if n := w.nodes[1].iface("eth2").Sent["updates"]; n != sent {
		t.Errorf("updates without news: %d, then %d", sent, n)
	}
	w.links[1].set(false)
	w.run(5 * time.Second)
	a.want(t, "10.255.0.2/32", "")
	w.links[1].set(true)
	w.run(20 * time.Second)
	a.want(t, "10.255.0.2/32", "eigrp 90/131072 10.1.0.2")
	c.EIGRP.mu.Lock()
	c.goodbye()
	c.EIGRP.mu.Unlock()
	w.deliver()
	a.want(t, "10.255.0.2/32", "") // at once: it said goodbye
	if len(w.nodes[1].nbrs) != 1 {
		t.Error("the neighbor stays after its goodbye")
	}
}

// TestEIGRPCoPPPeers: control plane policing knows the neighbors, and access lists the protocol.
func TestEIGRPCoPPPeers(t *testing.T) {
	w := newEIGRPNet(t, 1)
	eigrpChain(w, classicRun(), classicRun())
	w.start()
	w.run(20 * time.Second)
	saved := coppTCPSessions
	t.Cleanup(func() { coppTCPSessions = saved })
	coppTCPSessions = func() []coppTCP { return nil }
	r := &Router{st: newUnitState(), dvIGP: dvIGP{eigrp: w.nodes[0].EIGRP}, vrfIGPs: map[string]*vrfIGP{"red": {dv: dvIGP{eigrp: w.nodes[1].EIGRP}}}}
	got, whole := r.coppElements(false)
	if want := []string{"cp_ip4 10.1.0.1 . 88", "cp_ip4 10.1.0.2 . 88"}; !whole || !slices.Equal(sortedKeys(got), want) {
		t.Errorf("guard %q, want %q", sortedKeys(got), want)
	}
	const acl = "router-id 1.1.1.1\nip access-list extended CP-ROUTING\n 10 permit eigrp any any\n"
	c, err := parseIOS(acl)
	if err != nil || !strings.Contains(renderIOS(c), " permit eigrp any any\n") {
		t.Errorf("permit eigrp: %v", err)
	}
}

// TestEIGRPStaleReply: the answer to such a query is the distance of the time when it is
// sent. b loses the route while a waits; a must never hear that b has one.
func TestEIGRPStaleReply(t *testing.T) {
	w := newEIGRPNet(t, 13)
	eigrpChain(w, classicRun(), classicRun())
	a, b := w.nodes[0], w.nodes[1]
	hold := true
	w.links[0].drop = func(from *eigrpNode, p []byte) bool { return hold && from == b && p[1] == eigrpUpdate }
	p := pfx("10.255.7.7/32")
	ka, kb := a.addIf("lo7", p.String()), b.addIf("lo7", p.String())
	w.start()
	w.run(3 * time.Second)
	a.ifs[ka].V4 = nil
	w.run(3 * time.Second)
	if e := a.d.dests[p]; e == nil || !e.active || b.d.dests[p] == nil {
		t.Fatalf("a should wait for b, which has the route: %+v", e)
	}
	b.ifs[kb].V4 = nil
	w.run(3 * time.Second)
	w.after = func() {
		if e := a.d.dests[p]; e != nil && len(e.paths) > 0 {
			t.Fatalf("a was told an old distance: %+v", e)
		}
	}
	hold = false
	w.run(20 * time.Second)
	if e := a.d.dests[p]; e != nil && e.active {
		t.Errorf("no reply: %+v", e)
	}
}

// TestEIGRPOldAdjacency: a router that lost its neighbor, but not the other way round, takes
// no routes before the neighbor begins again too. They would stay in the new adjacency, and
// the neighbor may raise its distance without asking a router that is not up: a loop.
func TestEIGRPOldAdjacency(t *testing.T) {
	w := newEIGRPNet(t, 1)
	eigrpChain(w, classicRun(), classicRun())
	w.start()
	w.run(20 * time.Second)
	a, b := w.nodes[0], w.nodes[1]
	a.nbrDown(a.sortedNbrs()[0], "test", false)
	a.flush()
	w.links[0].drop = func(from *eigrpNode, p []byte) bool { return from == a && p[1] != eigrpHello } // b does not notice
	b.addIf("lo1", "10.255.9.9/32")
	w.run(8 * time.Second)
	if n := a.sortedNbrs(); len(n) != 1 || n[0].up || b.up() != 1 {
		t.Fatal("the adjacency should be up at b only")
	}
	a.want(t, "10.255.9.9/32", "")
	w.links[0].drop = nil
	w.run(20 * time.Second)
	a.want(t, "10.255.9.9/32", "eigrp 90/130816 10.1.0.2")
}

// TestEIGRPNoInitBack: freeRtr answers an INIT with its routes, but without an INIT of its
// own. One that comes after all starts the adjacency again, without the routes from before.
func TestEIGRPNoInitBack(t *testing.T) {
	w := newEIGRPNet(t, 1)
	eigrpChain(w, classicRun(), classicRun())
	w.start()
	w.run(20 * time.Second)
	a := w.nodes[0]
	n := a.sortedNbrs()[0]
	n.gotInit, n.lastSeq = false, 0
	rt := eRoute{Prefix: pfx("10.255.7.7/32"), Vec: eVec{BW: 1_000_000, Delay: 10 * eigrpTens, MTU: 1500, Rel: 255}}
	a.EIGRP.mu.Lock()
	a.reliable(n, &ePacket{Op: eigrpUpdate, Seq: 8999, Ack: n.initSeq - 1, Routes: []eRoute{rt}})
	_, early := n.in[rt.Prefix]
	a.reliable(n, &ePacket{Op: eigrpUpdate, Seq: 9000, Ack: n.initSeq, Routes: []eRoute{rt}})
	_, taken := n.in[rt.Prefix]
	a.reliable(n, &ePacket{Op: eigrpUpdate, Seq: 9001, Flags: eigrpFlagInit})
	n = a.nbrs[n.ePeer]
	_, kept := n.in[rt.Prefix]
	a.EIGRP.mu.Unlock()
	if early || !taken || kept || !n.gotInit {
		t.Errorf("taken before the INIT %v, after it %v, kept after the neighbor's %v, INIT seen %v", early, taken, kept, n.gotInit)
	}
}

// TestEIGRPInitWar: both routers begin again at the same time, and both have seen an INIT of
// the other already. They must not answer INIT with INIT for ever.
func TestEIGRPInitWar(t *testing.T) {
	w := newEIGRPNet(t, 1)
	eigrpChain(w, classicRun(), classicRun())
	w.start()
	w.run(20 * time.Second)
	for _, x := range w.nodes {
		x.EIGRP.mu.Lock()
		n := x.sortedNbrs()[0]
		x.nbrDown(n, "test", false)
		x.gotHello(n.i, n.Addr, nil, &ePacket{HasParam: true, K: x.m.K, Hold: 15, Version: n.version})
		x.nbrs[n.ePeer].gotInit = true
		x.EIGRP.mu.Unlock()
	}
	from := len(w.sent)
	for _, x := range w.nodes {
		x.flush()
	}
	w.deliver()
	w.run(2 * time.Second)
	if k := len(w.sent) - from; k > 30 {
		t.Errorf("%d packets", k)
	}
	w.nodes[0].want(t, "10.255.0.1/32", "eigrp 90/130816 10.1.0.2")
	w.nodes[1].want(t, "10.255.0.0/32", "eigrp 90/130816 10.1.0.1")
}

// TestEIGRPLostInit: a's INIT never arrived when a begins again on its own. b, which had
// sent it everything, has to do so again.
func TestEIGRPLostInit(t *testing.T) {
	w := newEIGRPNet(t, 1)
	eigrpChain(w, classicRun(), classicRun())
	a, b := w.nodes[0], w.nodes[1]
	lost := true
	w.links[0].drop = func(from *eigrpNode, p []byte) bool { return lost && from == a && p[1] == eigrpUpdate }
	b.addIf("lo1", "10.255.9.9/32")
	w.start()
	w.run(8 * time.Second)
	n := b.sortedNbrs()
	if len(n) != 1 || !n[0].up || n[0].gotInit {
		t.Fatal("the adjacency should be up at b, without a's INIT")
	}
	a.want(t, "10.255.9.9/32", "eigrp 90/130816 10.1.0.2")
	a.EIGRP.mu.Lock()
	a.nbrDown(a.sortedNbrs()[0], "test", false)
	a.EIGRP.mu.Unlock()
	a.flush()
	lost = false
	w.run(30 * time.Second)
	a.want(t, "10.255.9.9/32", "eigrp 90/130816 10.1.0.2")
}

// TestEIGRPSilentLoss: a neighbor that vanishes, or that is heard but does not hear.
func TestEIGRPSilentLoss(t *testing.T) {
	w := newEIGRPNet(t, 3)
	eigrpChain(w, classicRun(), classicRun())
	oneWay := false
	w.links[0].drop = func(from *eigrpNode, _ []byte) bool { return from == w.nodes[0] || !oneWay }
	oneWay = true
	w.start()
	w.run(60 * time.Second)
	if w.nodes[0].up()+w.nodes[1].up() != 0 {
		t.Error("an adjacency over a link that works in one direction")
	}
	w.links[0].drop = nil
	w.run(30 * time.Second)
	w.nodes[1].want(t, "10.255.0.0/32", "eigrp 90/130816 10.1.0.1")
	w.links[0].drop = func(*eigrpNode, []byte) bool { return true }
	w.run(20 * time.Second)
	w.nodes[1].want(t, "10.255.0.0/32", "")
}

func TestEIGRPLANClassicAndNamed(t *testing.T) {
	w := newEIGRPNet(t, 4)
	at := map[*eigrpNode]string{}
	for k, run := range []*eigrpRun{classicRun(), namedRun(false), classicRun(), namedRun(false)} {
		n := w.node(run)
		n.addIf("lo0", fmt.Sprintf("10.255.0.%d/32", k))
		at[n] = fmt.Sprintf("10.1.0.%d/24", k+1)
	}
	w.join(at)
	w.loss = 0.2
	w.start()
	w.run(120 * time.Second)
	w.loss = 0
	w.run(30 * time.Second)
	for _, n := range w.nodes {
		if n.up() != 3 {
			t.Errorf("%s has %d neighbors", n.name, n.up())
		}
	}
	w.nodes[0].want(t, "10.255.0.2/32", "eigrp 90/130816 10.1.0.3")
	w.nodes[0].want(t, "10.255.0.1/32", "eigrp 90/130816 10.1.0.2") // from a named router in the classic form
	if r, ok := w.nodes[1].rib.selectedExact(pfx("10.255.0.3/32")); !ok || r.NextHop != ip("10.1.0.4") {
		t.Errorf("named to named: %+v", r)
	}
	for _, n := range w.nodes[1].nbrs {
		if want := n.Addr == ip("10.1.0.4"); n.wide != want {
			t.Errorf("neighbor %s: wide metrics %v", n.Addr, n.wide)
		}
	}
}

// TestEIGRPRandomNetworks: with links that come and go and packets that are lost, there is
// never a loop between the routing tables of routers that are neighbors on both sides, and
// in the end every route is a shortest one.
func TestEIGRPRandomNetworks(t *testing.T) {
	t.Parallel()
	for seed := int64(1); seed <= int64(envInt("LAB_ITER", 30)); seed++ {
		eigrpRandomNetwork(t, seed, nil)
		if t.Failed() {
			return
		}
	}
}

// explain is what a router and its neighbors believe about a destination.
func (n *eigrpNode) explain(p netip.Prefix, now time.Time) string {
	e := n.d.dests[p]
	if e == nil {
		return n.name + ": not in the table"
	}
	s := fmt.Sprintf("%s: dist %d fd %d active %v succ %s waiting %d", n.name, e.dist, e.fd, e.active, e.succ.If, len(e.waiting))
	for _, x := range n.sortedNbrs() {
		s += fmt.Sprintf("\n    %s %s up %v age %v queue %d", x.If, x.Addr, x.up, now.Sub(x.created), len(x.q))
		if h := e.paths[x.ePeer]; h != nil {
			s += fmt.Sprintf(" reports %d, distance %d", h.rd, h.dist)
		}
		if a, ok := x.sent[p]; ok {
			s += fmt.Sprintf(", was told delay %d", a.rt.Vec.Delay)
		}
	}
	return s
}

// eigrpRandomNetwork changes links at random moments, and calls more, if any, after each.
func eigrpRandomNetwork(t *testing.T, seed int64, more func(w *eigrpNet, loops func())) {
	w := newEIGRPNet(t, seed)
	v6 := seed%2 == 0
	n := 3 + w.rng.Intn(7)
	for k := 0; k < n; k++ {
		run := classicRun()
		if v6 || seed%3 == 0 {
			run = namedRun(v6)
		}
		run.AF.Variance = 1 + int(seed%3)
		nd := w.node(run)
		nd.addIf("lo0", map[bool]string{false: fmt.Sprintf("10.255.0.%d/32", k), true: fmt.Sprintf("2001:db8:ffff::%x/128", k+1)}[v6])
	}
	type edge struct{ a, b, ab, ba int } // delays in tens of microseconds
	var edges []edge
	link := func(a, b int) {
		k := len(edges)
		e := edge{a, b, 1 + w.rng.Intn(500), 1 + w.rng.Intn(500)}
		f := "10.%d.0.%d/24"
		if v6 {
			f = "2001:db8:%x::%x/64"
		}
		na, nb := w.nodes[a], w.nodes[b]
		na.cfg.Links[fmt.Sprint("eth", len(na.ifs))] = [2]int{1_000_000, e.ab}
		nb.cfg.Links[fmt.Sprint("eth", len(nb.ifs))] = [2]int{1_000_000, e.ba}
		w.join(map[*eigrpNode]string{na: fmt.Sprintf(f, k+1, a+1), nb: fmt.Sprintf(f, k+1, b+1)})
		edges = append(edges, e)
	}
	for k := 1; k < n; k++ {
		link(k, w.rng.Intn(k))
	}
	for k := 0; k < n; k++ {
		if a, b := w.rng.Intn(n), w.rng.Intn(n); a != b {
			link(a, b)
		}
	}
	lo := func(k int) netip.Prefix {
		if v6 {
			return w.nodes[k].ifs[0].V6[0]
		}
		return w.nodes[k].ifs[0].V4[0]
	}
	owner := map[netip.Addr]int{}
	over := map[netip.Addr]*eigrpLink{}
	for _, l := range w.links {
		for _, e := range l.ends {
			d := &e.n.ifs[e.ix]
			for _, p := range d.V4 {
				over[p.Addr()] = l
			}
			if d.LL.IsValid() {
				over[d.LL] = l
			}
		}
	}
	for k, nd := range w.nodes {
		for _, d := range nd.ifs {
			for _, p := range d.V4 {
				owner[p.Addr()] = k
			}
			if d.LL.IsValid() && !d.Loop {
				owner[d.LL] = k
			}
		}
	}
	loops := func() {
		for dst := range w.nodes {
			state := make([]int, n)
			var walk func(int)
			walk = func(k int) {
				state[k] = 1
				if r, ok := w.nodes[k].rib.selectedExact(lo(dst)); ok && k != dst {
					for _, h := range r.paths() {
						if next, ok := owner[h.Addr.WithZone("")]; !ok {
							t.Errorf("seed %d: unknown next hop %s", seed, h.Addr)
						} else if l := over[h.Addr.WithZone("")]; !l.up {
							// no packet gets there: the router has not noticed yet
						} else if !slices.ContainsFunc(w.nodes[next].sortedNbrs(), func(x *eNbr) bool {
							a := x.Addr.WithZone("")
							return x.up && owner[a] == k && over[a] == l
						}) {
							// next has ended the adjacency and k has not heard of it: next can
							// neither ask k nor tell it, so DUAL promises nothing for this hop
						} else if state[next] == 1 {
							t.Errorf("seed %d: a loop to r%d through r%d and r%d", seed, dst, k, next)
							for x := range w.nodes {
								t.Log(w.nodes[x].explain(lo(dst), w.now))
							}
						} else if state[next] == 0 {
							walk(next)
						}
					}
				}
				state[k] = 2
			}
			for k := range w.nodes {
				if state[k] == 0 {
					walk(k)
				}
			}
		}
	}
	w.after = func() {
		if !t.Failed() && w.rng.Intn(4) == 0 {
			loops()
		}
	}
	w.start()
	w.run(20 * time.Second)
	w.loss = 0.1
	for k := 0; k < 8; k++ {
		l := w.links[w.rng.Intn(len(w.links))]
		l.set(!l.up)
		if more != nil {
			more(w, loops)
		}
		w.run(time.Duration(w.rng.Intn(20_000)) * time.Millisecond)
	}
	w.loss = 0
	w.run(60 * time.Second)
	loops()
	const inf = 1 << 40
	for b := range w.nodes { // Bellman and Ford
		dist := make([]int, n)
		for k := range dist {
			dist[k] = inf
		}
		dist[b] = 500 // the loopback's own delay
		for range w.nodes {
			for k, e := range edges {
				if w.links[k].up {
					dist[e.a] = min(dist[e.a], dist[e.b]+e.ab)
					dist[e.b] = min(dist[e.b], dist[e.a]+e.ba)
				}
			}
		}
		for a, nd := range w.nodes {
			if a == b {
				continue
			}
			e := nd.d.dests[lo(b)]
			_, ok := nd.rib.selectedExact(lo(b))
			if want := dist[a] < inf; ok != want || (e != nil && e.active) {
				t.Errorf("seed %d: %s to r%d: route %v, want %v\n%s", seed, nd.name, b, ok, want, nd.explain(lo(b), w.now))
				if e != nil {
					for k, q := range e.waiting {
						x := w.nodes[owner[k.Addr.WithZone("")]]
						t.Logf("waits since %s for %s\n%s\n%s", q.since.Format("04:05.0"), x.name, x.explain(lo(b), w.now), strings.Join(w.between(nd, x, 60), "\n"))
					}
				}
				continue
			} else if !want {
				continue
			}
			if got, want := e.dist, nd.m.composite(eVec{Delay: uint64(dist[a]) * eigrpTens, BW: 1_000_000, Rel: 255, Load: 1}); got != want {
				t.Errorf("seed %d: %s to r%d: distance %d, want %d", seed, nd.name, b, got, want)
			}
		}
	}
}

func TestEIGRPUnequalPaths(t *testing.T) {
	w := newEIGRPNet(t, 5)
	// r0 reaches r3 through r1 (short) and r2 (long)
	for k := 0; k < 4; k++ {
		w.node(classicRun()).addIf("lo0", fmt.Sprintf("10.255.0.%d/32", k))
	}
	r := w.nodes
	r[0].cfg.Links["eth2"] = [2]int{0, 600}
	w.join(map[*eigrpNode]string{r[0]: "10.1.0.1/24", r[1]: "10.1.0.2/24"})
	w.join(map[*eigrpNode]string{r[0]: "10.2.0.1/24", r[2]: "10.2.0.3/24"})
	w.join(map[*eigrpNode]string{r[1]: "10.3.0.2/24", r[3]: "10.3.0.4/24"})
	w.join(map[*eigrpNode]string{r[2]: "10.4.0.3/24", r[3]: "10.4.0.4/24"})
	w.start()
	w.run(20 * time.Second)
	r[0].want(t, "10.255.0.3/32", "eigrp 90/131072 10.1.0.2")
	r[0].set(func(c *eigrpRun) { c.AF.Variance = 3 })
	r[0].want(t, "10.255.0.3/32", "eigrp 90/131072 10.1.0.2 10.2.0.3")
	x, _ := r[0].rib.selectedExact(pfx("10.255.0.3/32"))
	if ps := x.paths(); len(ps) == 2 && ps[0].Weight <= ps[1].Weight {
		t.Errorf("weights %d and %d", ps[0].Weight, ps[1].Weight)
	}
	// the feasible successor takes over without a query
	before := r[0].iface("eth2").Sent["queries"]
	r[0].set(func(c *eigrpRun) { c.AF.Variance = 1 })
	w.links[0].set(false)
	w.run(3 * time.Second)
	if got := r[0].route("10.255.0.3/32"); !strings.HasSuffix(got, " 10.2.0.3") || r[0].iface("eth2").Sent["queries"] > before+1 {
		t.Errorf("after the failure: %q", got)
	}
	r[0].set(func(c *eigrpRun) { c.AF.MaximumPaths, c.AF.Variance = 1, 100 })
	w.links[0].set(true)
	w.run(20 * time.Second)
	r[0].want(t, "10.255.0.3/32", "eigrp 90/131072 10.1.0.2")
}

func TestEIGRPStubAndSummary(t *testing.T) {
	w := newEIGRPNet(t, 6)
	eigrpChain(w, classicRun(), classicRun(), classicRun())
	mid, end := w.nodes[1], w.nodes[2]
	end.ifs = append(end.ifs, dvIface{Name: "lo1", Index: 9, Up: true, Loop: true, V4: []netip.Prefix{pfx("10.9.1.0/24")}}, dvIface{Name: "lo2", Index: 10, Up: true, Loop: true, V4: []netip.Prefix{pfx("10.9.2.0/24")}})
	mid.cfg.AF.Stub = []string{"connected"}
	w.start()
	w.run(20 * time.Second)
	a := w.nodes[0]
	a.want(t, "10.255.0.1/32", "eigrp 90/130816 10.1.0.2") // connected at the stub
	a.want(t, "10.9.1.0/24", "")                           // learned by the stub
	if st := a.Status(); len(st.Neighbors) != 1 || strings.Join(st.Neighbors[0].Stub, " ") != "connected" {
		t.Errorf("stub: %+v", st.Neighbors)
	}
	q := a.iface("eth1").Sent["queries"]
	mid.set(func(c *eigrpRun) { c.AF.Stub = nil })
	w.run(20 * time.Second)
	a.want(t, "10.9.1.0/24", "eigrp 90/131072 10.1.0.2")
	mid.set(func(c *eigrpRun) {
		c.Ifaces["eth1"] = EIGRPIface{Summaries: []EIGRPSummary{{Prefix: "10.9.0.0/16"}}}
	})
	w.run(20 * time.Second)
	a.want(t, "10.9.1.0/24", "")
	a.want(t, "10.9.0.0/16", "eigrp 90/131072 10.1.0.2")
	if r, ok := mid.rib.selectedExact(pfx("10.9.0.0/16")); !ok || r.Type != "blackhole" || r.Distance != 5 {
		t.Errorf("discard route: %v %+v", ok, r)
	}
	w.links[1].set(false)
	w.run(10 * time.Second)
	a.want(t, "10.9.0.0/16", "") // nothing below it is left
	w.links[1].set(true)
	w.run(20 * time.Second)
	mid.set(func(c *eigrpRun) { c.Ifaces["eth1"] = EIGRPIface{} })
	w.run(5 * time.Second)
	a.want(t, "10.9.0.0/16", "")
	a.want(t, "10.9.2.0/24", "eigrp 90/131072 10.1.0.2")
	_ = q
}

func TestEIGRPRedistribution(t *testing.T) {
	for _, named := range []bool{false, true} {
		w := newEIGRPNet(t, 7)
		run := func() *eigrpRun {
			if named {
				return namedRun(false)
			}
			return classicRun()
		}
		eigrpChain(w, run(), run(), run())
		a, b := w.nodes[0], w.nodes[2]
		b.rib.Set(&Route{Prefix: pfx("192.0.2.0/24"), NextHop: ip("10.255.0.2"), Ifindex: 1, Proto: "static", Distance: 1, Tag: 77})
		w.start()
		w.run(20 * time.Second)
		a.want(t, "192.0.2.0/24", "")
		b.set(func(c *eigrpRun) { c.AF.Redistribute = []string{"static"} })
		w.run(5 * time.Second)
		r, ok := a.rib.selectedExact(pfx("192.0.2.0/24"))
		if !ok || r.Distance != 170 || r.NextHop != ip("10.1.0.2") || r.Tag != 77 {
			t.Errorf("named %v: external route: %v %+v", named, ok, r)
		}
		var x EIGRPPathStatus
		for _, d := range a.Status().Topology {
			if d.Prefix == "192.0.2.0/24" && len(d.Paths) > 0 {
				x = d.Paths[0]
			}
		}
		if !x.External || x.OriginRID != "1.1.1.3" || x.OriginFrom != "Static" || x.Tag != 77 {
			t.Errorf("named %v: external data %+v", named, x)
		}
		b.set(func(c *eigrpRun) { c.AF.Redistribute = []string{"ospf"} })
		b.rib.Set(&Route{Prefix: pfx("198.51.100.0/24"), NextHop: ip("10.255.0.2"), Ifindex: 1, Proto: "ospf", Distance: 110, Metric: 5})
		b.updateLocal()
		b.flush()
		w.run(5 * time.Second)
		a.want(t, "192.0.2.0/24", "")
		a.want(t, "198.51.100.0/24", "") // no metric
		if st := b.Status(); !slices.Contains(st.NoMetric, "ospf") {
			t.Errorf("not told: %v", st.NoMetric)
		}
		b.set(func(c *eigrpRun) {
			c.AF.DefaultMetric = &EIGRPMetric{Bandwidth: 10000, Delay: 100, Reliability: 255, Load: 1, MTU: 1500}
		})
		w.run(5 * time.Second)
		if r, ok := a.rib.selectedExact(pfx("198.51.100.0/24")); !ok || r.Distance != 170 {
			t.Errorf("default-metric: %+v", r)
		}
	}
}

func TestEIGRPAuthentication(t *testing.T) {
	setKeyChains([]KeyChain{{Name: "KC", Keys: []KeyChainKey{{ID: 3, KeyString: "one"}}}, {Name: "KD", Keys: []KeyChainKey{{ID: 3, KeyString: "two"}}}})
	defer setKeyChains(nil)
	for _, x := range []struct {
		a, b EIGRPIface
		ok   bool
	}{
		{EIGRPIface{AuthMode: "md5", KeyChain: "KC"}, EIGRPIface{AuthMode: "md5", KeyChain: "KC"}, true},
		{EIGRPIface{AuthMode: "md5", KeyChain: "KC"}, EIGRPIface{AuthMode: "md5", KeyChain: "KD"}, false},
		{EIGRPIface{AuthMode: "md5", KeyChain: "KC"}, EIGRPIface{}, false},
		{EIGRPIface{AuthMode: "hmac-sha-256", Key: "s"}, EIGRPIface{AuthMode: "hmac-sha-256", Key: "s"}, true},
		{EIGRPIface{AuthMode: "hmac-sha-256", Key: "s"}, EIGRPIface{AuthMode: "hmac-sha-256", Key: "t"}, false},
		{EIGRPIface{AuthMode: "hmac-sha-256", Key: "s"}, EIGRPIface{AuthMode: "md5", KeyChain: "KC"}, false},
	} {
		w := newEIGRPNet(t, 8)
		ra, rb := classicRun(), namedRun(false)
		eigrpChain(w, ra, rb)
		ra.Ifaces["eth1"], rb.Ifaces["eth1"] = x.a, x.b
		w.start()
		w.run(20 * time.Second)
		if got := w.nodes[0].route("10.255.0.1/32") != ""; got != x.ok || (w.nodes[1].up() == 1) != x.ok {
			t.Errorf("%+v and %+v: route %v (%+v)", x.a, x.b, got, w.nodes[0].Status().Interfaces)
		}
	}
}

func TestEIGRPRefusesWrongNeighbors(t *testing.T) {
	for name, f := range map[string]func(a, b *eigrpRun){
		"K values":      func(a, _ *eigrpRun) { a.AF.Weights = []int{0, 1, 1, 1, 0, 0} },
		"AS":            func(a, _ *eigrpRun) { a.AF.AS = 7 },
		"passive":       func(a, _ *eigrpRun) { a.AF.PassiveDefault = true },
		"static on one": func(a, _ *eigrpRun) { a.AF.Neighbors = []EIGRPNeighbor{{Address: "10.1.0.77", Interface: "eth1"}} },
	} {
		w := newEIGRPNet(t, 9)
		a, b := classicRun(), classicRun()
		f(a, b)
		eigrpChain(w, a, b)
		w.start()
		w.run(30 * time.Second)
		if w.nodes[0].up()+w.nodes[1].up() != 0 {
			t.Errorf("%s: an adjacency came up", name)
		}
	}
	w := newEIGRPNet(t, 10) // unicast neighbors on both sides
	a, b := classicRun(), classicRun()
	a.AF.Neighbors, b.AF.Neighbors = []EIGRPNeighbor{{Address: "10.1.0.2", Interface: "eth1"}}, []EIGRPNeighbor{{Address: "10.1.0.1", Interface: "eth1"}}
	eigrpChain(w, a, b)
	w.start()
	w.run(30 * time.Second)
	w.nodes[0].want(t, "10.255.0.1/32", "eigrp 90/130816 10.1.0.2")
	if w.nodes[0].iface("eth1").Multicast != 0 {
		t.Error("multicast on an interface with static neighbors")
	}
}

func TestEIGRPRestartsAndFilters(t *testing.T) {
	w := newEIGRPNet(t, 11)
	eigrpChain(w, classicRun(), classicRun(), classicRun())
	w.start()
	w.run(20 * time.Second)
	a, m := w.nodes[0], w.nodes[1]
	// a crash without a goodbye: the INIT flag tells the neighbors
	m.EIGRP.mu.Lock()
	m.started = false
	m.reset()
	m.EIGRP.mu.Unlock()
	m.rib.Flush("eigrp")
	m.begin()
	m.flush()
	w.run(20 * time.Second)
	a.want(t, "10.255.0.2/32", "eigrp 90/131072 10.1.0.2")
	m.want(t, "10.255.0.2/32", "eigrp 90/130816 10.2.0.3")
	if n := a.clearNbrs(netip.Addr{}, ""); n != 1 {
		t.Errorf("cleared %d", n)
	}
	w.run(20 * time.Second)
	a.want(t, "10.255.0.2/32", "eigrp 90/131072 10.1.0.2")
	acls := map[string][]ACLEntry{"10": {{Action: "deny", Source: "10.255.0.2/32"}, {Action: "permit", Source: "any"}}}
	a.set(func(c *eigrpRun) {
		c.ACLs = acls
		c.AF.DistributeLists = []DistributeList{{List: "10"}}
	})
	w.run(5 * time.Second)
	a.want(t, "10.255.0.2/32", "")
	a.want(t, "10.255.0.1/32", "eigrp 90/130816 10.1.0.2")
	a.set(func(c *eigrpRun) {
		c.AF.DistributeLists = nil
		c.AF.OffsetLists = []OffsetList{{List: "0", Offset: 256}}
	})
	w.run(5 * time.Second)
	a.want(t, "10.255.0.2/32", "eigrp 90/131328 10.1.0.2")
}

// TestEIGRPStuckInActive: a neighbor that acknowledges a query and never replies is asked
// for its state and reset in the end.
func TestEIGRPStuckInActive(t *testing.T) {
	w := newEIGRPNet(t, 12)
	eigrpChain(w, classicRun(), classicRun(), classicRun())
	one := 1
	w.nodes[1].cfg.AF.ActiveTime = &one
	w.start()
	w.run(20 * time.Second)
	sia := 0
	w.links[0].drop = func(from *eigrpNode, b []byte) bool {
		if b[1] == eigrpSIAQuery {
			sia++
		}
		if from == w.nodes[0] && (b[1] == eigrpReply || b[1] == eigrpSIAReply) {
			// the packet is lost but its sender believes that it arrived
			for _, n := range from.nbrs {
				from.acked(n, uint32(b[8])<<24|uint32(b[9])<<16|uint32(b[10])<<8|uint32(b[11]))
			}
			return true
		}
		return false
	}
	w.links[1].set(false)
	w.run(5 * time.Second)
	if e := w.nodes[1].d.dests[pfx("10.255.0.2/32")]; e == nil || !e.active {
		t.Fatalf("not active: %+v", e)
	}
	w.run(120 * time.Second)
	if sia == 0 {
		t.Error("no SIA query")
	}
	if e := w.nodes[1].d.dests[pfx("10.255.0.2/32")]; e != nil && e.active {
		t.Errorf("still active: %+v", e)
	}
	w.links[0].drop = nil
	w.run(30 * time.Second)
	w.nodes[1].want(t, "10.255.0.0/32", "eigrp 90/130816 10.1.0.1")
}

// TestEIGRPQueryBeforeUp: a neighbor may be up on its side, and ask, while this router's
// INIT packet has not reached it. It gets its reply.
func TestEIGRPQueryBeforeUp(t *testing.T) {
	w := newEIGRPNet(t, 13)
	eigrpChain(w, classicRun(), classicRun())
	a, b := w.nodes[0], w.nodes[1]
	hold := true
	w.links[0].drop = func(from *eigrpNode, p []byte) bool { // b's INIT packets get lost
		return hold && from == b && p[1] == eigrpUpdate
	}
	w.start()
	w.run(3 * time.Second)
	if a.up() != 1 || b.up() != 0 {
		t.Fatalf("up: %d and %d", a.up(), b.up())
	}
	a.ifs[0].V4 = nil // a loses its loopback and asks b
	w.run(5 * time.Second)
	if e := a.d.dests[pfx("10.255.0.0/32")]; e == nil || !e.active {
		t.Fatalf("not asked: %+v", e)
	}
	hold = false
	w.run(20 * time.Second)
	if e := a.d.dests[pfx("10.255.0.0/32")]; e != nil && e.active {
		t.Errorf("no reply: %+v", e)
	}
}

// ---- configuration

const eigrpIOS = `router-id 1.1.1.1
!
vrf definition red
!
key chain KC
 key 1
  key-string one
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 bandwidth 10000
 delay 20
 ip hello-interval eigrp 100 2
 ip hold-time eigrp 100 6
 ip authentication mode eigrp 100 md5
 ip authentication key-chain eigrp 100 KC
 ip summary-address eigrp 100 10.8.0.0 255.248.0.0
 no ip split-horizon eigrp 100
 no ip next-hop-self eigrp 100
 ipv6 eigrp 200
 ipv6 hello-interval eigrp 200 3
!
interface eth1
 vrf forwarding red
 ip address 10.1.0.1 255.255.255.0
!
route-map RM permit 10
!
access-list 10 permit 10.0.0.0 0.255.255.255
!
router eigrp 100
 eigrp router-id 9.9.9.9
 network 10.0.0.0
 network 172.16.5.0 0.0.0.255
 passive-interface default
 no passive-interface eth0
 neighbor 10.0.0.2 eth0
 redistribute static metric 10000 100 255 1 1500 route-map RM
 redistribute ospf
 default-metric 1000 200 255 1 1500
 distance eigrp 80 160
 distribute-list 10 in eth0
 variance 3
 maximum-paths 6
 metric maximum-hops 50
 timers active-time 5
 eigrp stub connected summary
!
router eigrp LAB
 !
 address-family ipv4 unicast vrf red autonomous-system 300
  !
  af-interface default
   hello-interval 7
  exit-af-interface
  !
  af-interface eth1
   authentication mode hmac-sha-256 SECRET
   summary-address 10.16.0.0 255.240.0.0
   no split-horizon
  exit-af-interface
  !
  topology base
   redistribute connected
   variance 2
  exit-af-topology
  network 10.0.0.0
  metric rib-scale 64
 exit-address-family
!
ipv6 router eigrp 200
 redistribute connected
 passive-interface eth3
!
`

func TestEIGRPConfigRoundTrip(t *testing.T) {
	c := mustIOS(t, eigrpIOS)
	text := renderIOS(c)
	for _, l := range strings.Split(eigrpIOS, "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "!" && !strings.Contains(text, l) {
			t.Errorf("lost line %q", l)
		}
	}
	if d := mustIOS(t, text); !jsonEqual(c, d) {
		t.Errorf("round trip:\n%s\n%s", marshal(c), marshal(d))
	}
	if t.Failed() {
		t.Log(text)
	}
	run := eigrpRunOf(c, "", false)
	if run == nil || run.Links["eth0"] != [2]int{10000, 20} || run.Ifaces["eth0"].Hello != 2 || run.RID != ip("9.9.9.9") || run.Named {
		t.Errorf("classic: %+v", run)
	}
	if run := eigrpRunOf(c, "red", false); run == nil || !run.Named || run.Default.Hello != 7 || run.AF.Variance != 2 {
		t.Errorf("vrf: %+v", run)
	}
	if run := eigrpRunOf(c, "", true); run == nil || !run.Ifaces["eth0"].Enable || run.AF.AS != 200 {
		t.Errorf("IPv6: %+v", run)
	}
	if red := redactIOS(text); strings.Contains(red, "SECRET") {
		t.Error("the key is not redacted")
	}
	for _, bad := range []string{
		"router eigrp 100\n redistribute static route-map NONE\n", "router eigrp 0\n", "router eigrp 100\n variance 200\n",
		"router eigrp 1\n network 10.0.0.0\n!\nrouter eigrp 2\n network 10.0.0.0\n", "router eigrp 1\n metric weights 0 0 0 0 0 0\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
}

func TestEIGRPCLI(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n!\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\n ip hello-interval eigrp 100 2\n!\nrouter eigrp 100\n network 10.0.0.0\n")
	e.mustApply(t, "router eigrp 100", "variance 4", "end")
	if c := e.r.config(); len(c.EIGRP) != 1 || c.EIGRP[0].AFs[0].Variance != 4 {
		t.Errorf("not applied: %s", renderIOS(c))
	}
	e.mustApply(t, "no router eigrp 100", "end")
	if c := e.r.config(); len(c.EIGRP) != 0 || strings.Contains(renderIOS(c), "eigrp") {
		t.Errorf("left: %s", renderIOS(c))
	}
}

// The show commands as the CLI runs them: without the clock that other tests inject.
func TestEIGRPShowCommands(t *testing.T) {
	w := newEIGRPNet(t, 1)
	eigrpChain(w, classicRun(), classicRun(), classicRun())
	w.start()
	w.run(20 * time.Second)
	cfg := mustIOS(t, "hostname r1\nrouter-id 10.0.1.2\nrouter eigrp 100\n network 10.0.0.0\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/config", func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(cfg) })
	mux.HandleFunc("/api/eigrp", func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(w.nodes[0].Status()) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for cmd, want := range map[string]string{
		"show ip eigrp neighbors":                                   "10.1.0.2",
		"show ip eigrp neighbors detail":                            "10.1.0.2",
		"show ip eigrp topology":                                    "10.255.0.2/32",
		"show ip eigrp topology all-links":                          "10.255.0.2/32",
		"show ip eigrp topology 10.255.0.2/32":                      "10.1.0.2",
		"show ip eigrp interfaces":                                  "Lo",
		"show ip eigrp interfaces detail":                           "Hello",
		"show ip eigrp traffic":                                     "Hello",
		"show ip protocols":                                         "10.1.0.2",
		"show eigrp address-family ipv4 neighbors":                  "10.1.0.2",
		"show eigrp address-family ipv4 100 topology all-links":     "10.255.0.2/32",
		"show eigrp address-family ipv4 vrf red 100 interfaces":     "Lo",
		"show eigrp address-family ipv4 100 topology 10.255.0.2/32": "10.1.0.2",
		"show eigrp address-family ipv4 7 neighbors":                "autonomous system 100 here, not in 7",
	} {
		out := &strings.Builder{}
		c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
		if got := cliRun(t, c, out, cmd); !strings.Contains(strings.ToLower(got), strings.ToLower(want)) {
			t.Errorf("%s: no %q in\n%s", cmd, want, got)
		}
	}
}
