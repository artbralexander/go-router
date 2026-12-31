package main

import (
	"container/heap"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"
)

// Sites, NATs, the anchor's relay and WireGuard's roaming in simulated time.

type simPkt struct {
	src, dst netip.AddrPort
	b        []byte
}

type simEvent struct {
	at  time.Time
	seq int
	do  func()
}
type simQueue []simEvent

func (q simQueue) Len() int { return len(q) }
func (q simQueue) Less(i, j int) bool {
	return q[i].at.Before(q[j].at) || q[i].at.Equal(q[j].at) && q[i].seq < q[j].seq
}
func (q simQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *simQueue) Push(x any)   { *q = append(*q, x.(simEvent)) }
func (q *simQueue) Pop() any     { o := *q; x := o[len(o)-1]; *q = o[:len(o)-1]; return x }

type natSim struct {
	now    time.Time
	q      simQueue
	seq    int
	rng    *rand.Rand
	loss   float64
	delay  time.Duration
	jitter time.Duration
	public map[netip.Addr]func(simPkt)
	block  func(p simPkt) bool
	nats   map[netip.Addr]*simNAT
}

func newNATSim(seed int64) *natSim {
	return &natSim{now: time.Unix(1800000000, 0), rng: rand.New(rand.NewSource(seed)), delay: 20 * time.Millisecond, public: map[netip.Addr]func(simPkt){}, nats: map[netip.Addr]*simNAT{}}
}

func (n *natSim) after(d time.Duration, do func()) {
	n.seq++
	heap.Push(&n.q, simEvent{n.now.Add(d), n.seq, do})
}

func (n *natSim) run(d time.Duration) {
	end := n.now.Add(d)
	for len(n.q) > 0 && !n.q[0].at.After(end) {
		e := heap.Pop(&n.q).(simEvent)
		n.now = e.at
		e.do()
	}
	n.now = end
}

// send is the Internet.
func (n *natSim) send(p simPkt) {
	if n.rng.Float64() < n.loss || n.block != nil && n.block(p) {
		return
	}
	p.b = slices.Clone(p.b)
	n.after(n.delay+time.Duration(n.rng.Int63n(int64(n.jitter)+1)), func() {
		if to := n.public[p.dst.Addr()]; to != nil {
			to(p)
		}
	})
}

type simNATKind struct {
	name     string
	perDest  bool // another mapping per destination
	anyone   bool // full cone
	addrOnly bool // filters by address, not by port
	hairpin  bool
	timeout  time.Duration
}

type simMapKey struct {
	in, dst netip.AddrPort
}
type simMapping struct {
	in      netip.AddrPort
	out     uint16
	used    time.Time
	allowed map[netip.AddrPort]bool
	key     simMapKey
}

type simNAT struct {
	n      *natSim
	kind   simNATKind
	out    netip.Addr
	up     func(simPkt)
	inside map[netip.Addr]func(simPkt)
	maps   map[simMapKey]*simMapping
	ports  map[uint16]*simMapping
}

func newSimNAT(n *natSim, kind simNATKind, out string, parent *simNAT) *simNAT {
	x := &simNAT{n: n, kind: kind, out: ip(out), up: n.send, inside: map[netip.Addr]func(simPkt){}, maps: map[simMapKey]*simMapping{}, ports: map[uint16]*simMapping{}}
	n.nats[x.out] = x
	if x.kind.timeout == 0 {
		x.kind.timeout = 120 * time.Second
	}
	if parent != nil {
		x.up = parent.send
		parent.inside[x.out] = x.recv
	} else {
		n.public[x.out] = x.recv
	}
	return x
}

func (x *simNAT) forget() { clear(x.maps); clear(x.ports) }

func (x *simNAT) send(p simPkt) { // from inside
	if to := x.inside[p.dst.Addr()]; to != nil {
		x.n.after(time.Millisecond, func() { to(p) })
		return
	}
	if p.dst.Addr().IsPrivate() && !x.out.IsPrivate() {
		return
	}
	k := simMapKey{in: p.src}
	if x.kind.perDest {
		k.dst = p.dst
	}
	m := x.maps[k]
	if m != nil && x.n.now.Sub(m.used) > x.kind.timeout {
		delete(x.ports, m.out)
		m = nil
	}
	if m == nil {
		port := uint16(1024 + x.n.rng.Intn(60000))
		for x.ports[port] != nil {
			port++
		}
		m = &simMapping{in: p.src, out: port, allowed: map[netip.AddrPort]bool{}, key: k}
		x.maps[k], x.ports[port] = m, m
	}
	m.used = x.n.now
	m.allowed[p.dst] = true
	if x.kind.addrOnly {
		m.allowed[netip.AddrPortFrom(p.dst.Addr(), 0)] = true
	}
	p.src = netip.AddrPortFrom(x.out, m.out)
	if p.dst.Addr() == x.out {
		if x.kind.hairpin {
			x.n.after(time.Millisecond, func() { x.recv(p) })
		}
		return
	}
	x.up(p)
}

func (x *simNAT) recv(p simPkt) { // from outside
	m := x.ports[p.dst.Port()]
	if m == nil || x.n.now.Sub(m.used) > x.kind.timeout {
		return
	}
	if !x.kind.anyone && !m.allowed[p.src] && !m.allowed[netip.AddrPortFrom(p.src.Addr(), 0)] {
		return
	}
	m.used = x.n.now
	p.dst = m.in
	if to := x.inside[m.in.Addr()]; to != nil {
		to(p)
	}
}

const simPort = 51821

// simSite is a site with one WireGuard device and one peer.
type simSite struct {
	n        *natSim
	name     string
	id, addr netip.Addr
	priv     secretKey
	pub      [32]byte
	out      func(simPkt)
	e        *mnPunch
	peer     *simSite
	key      mnPairKey
	endpoint netip.AddrPort
	rx, tx   uint64
	got      map[uint32]time.Time
	sent     uint32
	quiet    bool
	stopped  bool
	direct   int // probes this site has sent
}

func (s *simSite) recv(p simPkt) {
	if p.dst.Port() != simPort || s.stopped {
		return
	}
	if mnKind(p.b) != 0 {
		s.e.input(simPort, p.src, p.b, s.n.now)
		return
	}
	if len(p.b) >= 32 && p.b[0] == 4 {
		if _, again := s.got[binary.BigEndian.Uint32(p.b[16:])]; again {
			return // replayed
		}
		s.endpoint = p.src // the last authenticated packet wins
		s.rx += uint64(len(p.b))
		s.got[binary.BigEndian.Uint32(p.b[16:])] = s.n.now
	}
}

func (s *simSite) data() {
	if !s.quiet && !s.stopped && s.endpoint.IsValid() {
		b := make([]byte, 32)
		b[0] = 4
		s.sent++
		binary.BigEndian.PutUint32(b[16:], s.sent)
		s.tx += 32
		s.out(simPkt{netip.AddrPortFrom(s.addr, simPort), s.endpoint, b})
	} else if s.endpoint.IsValid() {
		s.sent++
	}
	s.n.after(20*time.Millisecond, s.data)
}

func (s *simSite) apply() {
	if s.stopped {
		return
	}
	s.e.observe(s.key, wgPeerState{Endpoint: s.endpoint, RxBytes: s.rx, TxBytes: s.tx}, s.n.now)
	if w := s.e.endpoints(s.n.now)[s.key].Addr; w.IsValid() {
		s.endpoint = w
	}
}

func (s *simSite) tick() {
	if !s.stopped {
		s.apply()
		s.e.tick(s.n.now)
	}
	s.n.after(100*time.Millisecond, s.tick)
}

func (s *simSite) status() punchStatus { return s.e.status4show(s.n.now)[0] }

type simWorld struct {
	*natSim
	a, b   *simSite
	relays []*mnRelay
	confs  []*mnRelayConf
	off    []bool
}

func natSimKey(rng *rand.Rand) (k secretKey, pub [32]byte) {
	rng.Read(k[:])
	pub, _ = wgPublicKey(k)
	return
}

// newSimWorld makes two sites behind NATs and one or two anchors.
func newSimWorld(seed int64, na, nb []simNATKind, same bool, anchors int) *simWorld {
	w := &simWorld{natSim: newNATSim(seed)}
	site := func(name string, id, addr string) *simSite {
		s := &simSite{n: w.natSim, name: name, id: ip(id), addr: ip(addr), got: map[uint32]time.Time{}}
		s.priv, s.pub = natSimKey(w.rng)
		s.e = newMNPunch(func(port uint16, to netip.AddrPort, b []byte) {
			if len(b) == mnPingLen {
				s.direct++
			}
			s.out(simPkt{netip.AddrPortFrom(s.addr, port), to, b})
		})
		s.e.rnd = w.rng.Float64
		return s
	}
	w.a, w.b = site("a", "10.255.0.1", "192.168.1.10"), site("b", "10.255.0.2", "192.168.2.10")
	attach := func(s *simSite, kinds []simNATKind, pub string) *simNAT {
		var x *simNAT
		for i, k := range kinds {
			out := pub
			if i > 0 {
				out = "100.64.0." + fmt.Sprint(i+1)
			}
			x = newSimNAT(w.natSim, k, out, x)
		}
		if x == nil {
			w.public[s.addr], s.out = s.recv, w.send
		} else {
			x.inside[s.addr], s.out = s.recv, x.send
		}
		return x
	}
	x := attach(w.a, na, "198.51.100.1")
	if same {
		x.inside[w.b.addr], w.b.out = w.b.recv, x.send
	} else {
		attach(w.b, nb, "203.0.113.1")
	}
	var conf []mnAnchor
	for i := range anchors {
		addr := netip.AddrPortFrom(ip(fmt.Sprintf("192.0.2.%d", i+1)), defaultRelayPort)
		c := &mnRelayConf{FirstPort: defaultRelayPort, Ports: 8, Forward: true, Limits: defaultRelayLimits()}
		c.Priv, c.Pub = natSimKey(w.rng)
		for _, s := range []*simSite{w.a, w.b} {
			c.Sites = append(c.Sites, mnRelaySite{ID: s.id, Key: s.pub, Devices: []mnDevice{{simPort, []uint64{7}}}})
		}
		w.confs, w.relays, w.off = append(w.confs, c), append(w.relays, nil), append(w.off, false)
		w.restart(i)
		w.public[addr.Addr()] = func(p simPkt) {
			if w.off[i] || p.dst.Port() < defaultRelayPort || int(p.dst.Port()) >= defaultRelayPort+c.Ports {
				return
			}
			if out, to, ok := w.relays[i].input(p.dst.Port(), p.src, p.b, w.now); ok {
				w.send(simPkt{netip.AddrPortFrom(addr.Addr(), out), to, p.b})
			}
		}
		conf = append(conf, mnAnchor{ID: ip(fmt.Sprintf("10.255.0.%d", 101+i)), Key: c.Pub, Addr: addr})
	}
	var relays func()
	relays = func() {
		for _, r := range w.relays {
			r.tick(w.now)
		}
		w.after(100*time.Millisecond, relays)
	}
	relays()
	for _, s := range []*simSite{w.a, w.b} {
		if s.peer = w.a; s == w.a {
			s.peer = w.b
		}
		pc := mnPairConf{Device: "wg-RED", Port: simPort, Peer: s.peer.id, PeerKey: s.peer.pub, PeerPort: simPort}
		s.key = pc.key()
		s.e.wake = func() { w.after(5*time.Millisecond, s.apply) }
		s.e.configure(&mnSiteConf{ID: s.id, Priv: s.priv, Pub: s.pub, Anchors: conf, Pairs: []mnPairConf{pc}, Local: []netip.Addr{s.addr}}, w.now)
		s.tick()
		s.data()
	}
	return w
}

func (w *simWorld) restart(i int) {
	addr := ip(fmt.Sprintf("192.0.2.%d", i+1))
	w.relays[i] = newMNRelay(func(port uint16, to netip.AddrPort, b []byte) { w.send(simPkt{netip.AddrPortFrom(addr, port), to, b}) })
	w.relays[i].configure(w.confs[i])
}

// flows checks that packets pass in both directions now, and returns the losses of each.
func (w *simWorld) flows(d time.Duration) (lost int) {
	a, b := w.a.sent, w.b.sent
	w.run(d)
	a2, b2 := w.a.sent, w.b.sent
	w.run(2 * time.Second)
	for i := a + 1; i <= a2; i++ {
		if _, ok := w.b.got[i]; !ok {
			lost++
		}
	}
	for i := b + 1; i <= b2; i++ {
		if _, ok := w.a.got[i]; !ok {
			lost++
		}
	}
	return
}

func (w *simWorld) paths() string { return w.a.status().Path + "/" + w.b.status().Path }

var (
	simEIM     = simNATKind{name: "port-restricted"}
	simSym     = simNATKind{name: "symmetric", perDest: true}
	simCone    = simNATKind{name: "full cone", anyone: true}
	simAddr    = simNATKind{name: "address-restricted", addrOnly: true}
	simHairpin = simNATKind{name: "port-restricted with hairpin", hairpin: true}
	simShort   = simNATKind{name: "short timeout", timeout: 15 * time.Second}
)

func TestWGPunchNATPairs(t *testing.T) {
	kinds := [][]simNATKind{oneNAT(simEIM), oneNAT(simSym), oneNAT(simCone), oneNAT(simAddr), oneNAT(simShort), {simHairpin, simEIM}}
	seeds := 3
	if os.Getenv("LAB_FULL") != "" {
		seeds = 40
	}
	for i, ka := range kinds {
		for j, kb := range kinds {
			if j < i {
				continue
			}
			want := "punched/punched"
			for _, x := range [][2]simNATKind{{ka[0], kb[0]}, {kb[0], ka[0]}} {
				// A symmetric NAT's port is not known before its packet arrives, and that passes
				// only where the other NAT does not look at the port.
				if x[0].perDest && !x[1].anyone && !x[1].addrOnly {
					want = "relay/relay"
				}
			}
			for seed := range seeds {
				for _, loss := range []float64{0, .2} {
					w := newSimWorld(int64(seed), ka, kb, false, 1)
					w.loss, w.jitter = loss, 10*time.Millisecond
					w.run(30 * time.Second)
					if loss > 0 && w.paths() != want {
						w.run(5 * time.Minute) // a lost attempt is repeated
					}
					if got := w.paths(); got != want {
						t.Errorf("%s and %s, seed %d, loss %v: %s, want %s\n%v\n%v", ka[len(ka)-1].name, kb[len(kb)-1].name, seed, loss, got, want, w.a.status(), w.b.status())
						continue
					}
					if w.loss = 0; w.flows(3*time.Second) != 0 {
						t.Errorf("%s and %s: traffic is lost", ka[0].name, kb[0].name)
					}
				}
			}
		}
	}
}

func TestWGPunchReasons(t *testing.T) {
	for _, c := range []struct {
		a, b  simNATKind
		same  bool
		block bool
		path  string
		why   string
	}{
		{a: simSym, b: simEIM, path: "relay", why: "our NAT gives another port per destination"},
		{a: simEIM, b: simSym, path: "relay", why: "the other site's NAT gives another port per destination"},
		{a: simSym, b: simSym, path: "relay", why: "both NATs give another port per destination"},
		{a: simEIM, b: simEIM, block: true, path: "relay", why: "no answer: a firewall or NAT between the sites drops UDP"},
	} {
		w := newSimWorld(1, oneNAT(c.a), oneNAT(c.b), c.same, 1)
		if c.block {
			w.block = func(p simPkt) bool {
				return p.src.Addr() != ip("192.0.2.1") && p.dst.Addr() != ip("192.0.2.1")
			}
		}
		w.run(20 * time.Second)
		if s := w.a.status(); s.Path != c.path || s.Result != c.why || s.NextTry.Before(w.now) {
			t.Errorf("%s and %s: %v, want %q", c.a.name, c.b.name, s, c.why)
		}
		if w.flows(time.Second) != 0 {
			t.Error("traffic is lost on the relay")
		}
	}
}

func TestWGPunchSameNAT(t *testing.T) {
	for _, hairpin := range []bool{false, true} {
		for _, isolated := range []bool{false, true} {
			w := newSimWorld(1, oneNAT(simNATKind{hairpin: hairpin}), nil, true, 1)
			if isolated { // two LANs behind one NAT that do not reach each other
				for _, s := range []*simSite{w.a, w.b} {
					out := s.out
					s.out = func(p simPkt) {
						if !p.dst.Addr().IsPrivate() {
							out(p)
						}
					}
				}
			}
			w.run(20 * time.Second)
			want := "punched/punched"
			if isolated && !hairpin {
				want = "relay/relay"
			}
			if got := w.paths(); got != want || w.flows(time.Second) != 0 {
				t.Errorf("hairpin %v, isolated %v: %s, want %s (%v)", hairpin, isolated, got, want, w.a.status())
			}
			if !isolated && w.a.status().Endpoint != netip.AddrPortFrom(w.b.addr, simPort) {
				t.Errorf("not the LAN's address: %v", w.a.status().Endpoint)
			}
			if want == "relay/relay" && w.a.status().Result != "both sites are behind the same NAT, which does not connect its own hosts" {
				t.Errorf("reason: %s", w.a.status().Result)
			}
		}
	}
}

// Changing between the paths costs next to nothing, also when the relay is slow and packets
// of both paths overtake each other.
func TestWGPunchSwitchLosesNoTraffic(t *testing.T) {
	for seed := range int64(20) {
		w := newSimWorld(seed, oneNAT(simEIM), oneNAT(simEIM), false, 1)
		slow := time.Duration(w.rng.Intn(150)) * time.Millisecond
		w.jitter = 20 * time.Millisecond
		pass := w.public[ip("192.0.2.1")]
		w.public[ip("192.0.2.1")] = func(p simPkt) { w.after(slow, func() { pass(p) }) }
		for i := 0; w.a.status().Path == "down" || w.b.status().Path == "down"; i++ {
			if w.run(20 * time.Millisecond); i > 500 {
				t.Fatal("no relay")
			}
		}
		lost := w.flows(15 * time.Second)
		if w.paths() != "punched/punched" {
			t.Fatalf("seed %d: %s", seed, w.paths())
		}
		if lost > 40 { // of 1500: 0.4 s of both directions
			t.Errorf("seed %d, relay %v slower: %d packets lost", seed, slow, lost)
		}
		if w.a.endpoint.Addr() != ip("203.0.113.1") || w.b.endpoint.Addr() != ip("198.51.100.1") {
			t.Errorf("seed %d: endpoints %v %v", seed, w.a.endpoint, w.b.endpoint)
		}
		n := w.relays[0].status4show()
		before := n.Pairs[0].PacketsAB
		w.run(10 * time.Second)
		if after := w.relays[0].status4show().Pairs[0]; after.PacketsAB != before || after.State != "direct" {
			t.Errorf("seed %d: the relay still carries traffic: %+v", seed, after)
		}
	}
}

func TestWGPunchPathDies(t *testing.T) {
	w := newSimWorld(3, oneNAT(simEIM), oneNAT(simEIM), false, 1)
	w.run(20 * time.Second)
	if w.paths() != "punched/punched" {
		t.Fatal(w.paths())
	}
	dead := true
	w.block = func(p simPkt) bool {
		return dead && p.src.Addr() != ip("192.0.2.1") && p.dst.Addr() != ip("192.0.2.1")
	}
	w.run(16 * time.Second)
	if w.paths() != "relay/relay" || w.flows(time.Second) != 0 {
		t.Fatalf("after the direct path died: %s %v", w.paths(), w.a.status())
	}
	// only one direction dies
	dead = false
	w.run(3 * time.Minute)
	if w.paths() != "punched/punched" {
		t.Fatalf("not punched again: %v %v", w.a.status(), w.b.status())
	}
	w.block = func(p simPkt) bool { return p.src.Addr() == ip("198.51.100.1") && p.dst.Addr() == ip("203.0.113.1") }
	w.run(17 * time.Second)
	if w.paths() != "relay/relay" || w.flows(time.Second) != 0 {
		t.Fatalf("after one direction died: %s", w.paths())
	}
	// told by BFD
	w.block = nil
	w.run(6 * time.Minute)
	if w.paths() != "punched/punched" {
		t.Fatalf("not punched again: %v", w.a.status())
	}
	w.a.e.lost("wg-RED", w.b.id, "BFD down", w.now)
	w.run(300 * time.Millisecond)
	if w.paths() != "relay/relay" || w.flows(time.Second) != 0 {
		t.Fatalf("after BFD: %s", w.paths())
	}
}

// Retries are rare, and always of both sites at the same time.
func TestWGPunchRetriesTogether(t *testing.T) {
	w := newSimWorld(5, oneNAT(simEIM), oneNAT(simEIM), false, 1)
	var probes [2][]time.Time
	w.block = func(p simPkt) bool {
		if len(p.b) != mnPingLen {
			return false
		}
		i := 0
		if p.src.Addr() == ip("203.0.113.1") {
			i = 1
		}
		if l := probes[i]; len(l) == 0 || w.now.Sub(l[len(l)-1]) > 10*time.Second {
			probes[i] = append(l, w.now)
		}
		return true
	}
	w.loss = .1
	w.run(6 * time.Hour)
	if n := len(probes[0]); n < 6 || n > 14 || n != len(probes[1]) {
		t.Fatalf("%d and %d attempts in 6 hours", len(probes[0]), len(probes[1]))
	}
	for i := range probes[0] {
		if d := probes[0][i].Sub(probes[1][i]).Abs(); d > 2*time.Second {
			t.Errorf("attempt %d: %v apart", i, d)
		}
	}
	w.block, w.loss = nil, 0
	w.run(80 * time.Minute)
	if w.paths() != "punched/punched" {
		t.Error("never tried again")
	}
}

func TestWGPunchAnchors(t *testing.T) {
	w := newSimWorld(7, oneNAT(simSym), oneNAT(simSym), false, 2)
	w.run(20 * time.Second)
	if s := w.a.status(); s.Path != "relay" || s.Anchor != ip("10.255.0.101") {
		t.Fatal(s)
	}
	w.off[0] = true
	w.run(40 * time.Second)
	if s := w.a.status(); s.Path != "relay" || s.Anchor != ip("10.255.0.102") || w.flows(time.Second) != 0 {
		t.Fatalf("the other anchor does not take over: %v", s)
	}
	w.off[0] = false
	w.run(time.Minute)
	if w.flows(time.Second) != 0 {
		t.Fatal("traffic is lost after the return of the first anchor")
	}
	w.off[1] = true
	w.run(40 * time.Second)
	if w.flows(time.Second) != 0 {
		t.Fatal("no way back to the first anchor")
	}
	w.restart(0) // it has forgotten everything
	w.run(12 * time.Second)
	if w.flows(time.Second) != 0 {
		t.Fatalf("traffic is lost after a restart of the anchor: %v", w.a.status())
	}
	// every anchor is lost: a punched path stays, and finds itself again after a cut
	w = newSimWorld(8, oneNAT(simEIM), oneNAT(simEIM), false, 1)
	w.run(20 * time.Second)
	w.off[0] = true
	w.run(10 * time.Minute)
	if w.paths() != "punched/punched" || w.flows(time.Second) != 0 {
		t.Fatalf("a punched path needs no anchor: %s", w.paths())
	}
	w.block = func(simPkt) bool { return true }
	w.run(30 * time.Second)
	if w.paths() != "down/down" {
		t.Fatal(w.paths())
	}
	w.block = nil
	w.run(20 * time.Second)
	if w.paths() != "punched/punched" || w.flows(time.Second) != 0 {
		t.Fatalf("not direct again: %v", w.a.status())
	}
}

// A NAT that forgets everything gives new ports. The relay learns them, and a direct path
// follows WireGuard's roaming or goes over the relay.
func TestWGPunchNATForgets(t *testing.T) {
	for _, k := range []simNATKind{simEIM, simSym} {
		w := newSimWorld(9, oneNAT(k), oneNAT(simCone), false, 1)
		w.run(20 * time.Second)
		if w.paths() != "punched/punched" {
			t.Fatal(w.paths())
		}
		for range 5 {
			w.nat("198.51.100.1").forget()
			w.run(25 * time.Second)
			if lost := w.flows(2 * time.Second); lost != 0 {
				t.Fatalf("%s: %d lost after the NAT forgot its table: %v", k.name, lost, w.a.status())
			}
		}
	}
}

func TestWGPunchNoRelay(t *testing.T) {
	w := newSimWorld(1, oneNAT(simEIM), oneNAT(simEIM), false, 1)
	w.confs[0].Forward = false
	w.restart(0)
	w.run(20 * time.Second)
	if w.paths() != "punched/punched" || w.flows(time.Second) != 0 {
		t.Fatalf("a rendezvous without a relay is enough to punch: %v", w.a.status())
	}
	w = newSimWorld(1, oneNAT(simSym), oneNAT(simEIM), false, 1)
	w.confs[0].Forward = false
	w.restart(0)
	w.run(20 * time.Second)
	if s := w.a.status(); s.Path != "down" || s.Result != "the anchor does not relay" {
		t.Fatal(s)
	}
}

func TestWGPunchIgnoresStrangers(t *testing.T) {
	w := newSimWorld(1, oneNAT(simCone), oneNAT(simCone), false, 1)
	var taped []simPkt
	w.block = func(p simPkt) bool { taped = append(taped, p); return false }
	w.run(3 * time.Second)
	w.block = nil
	before := w.a.direct + w.b.direct
	// everything recorded so far again, from another address
	var answers int
	w.public[ip("192.0.2.66")] = func(p simPkt) {
		if p.src.Addr() != ip("192.0.2.1") {
			answers++
		}
	}
	for _, p := range taped {
		p.src = netip.MustParseAddrPort("192.0.2.66:7777")
		w.send(p)
	}
	w.run(3 * time.Second)
	if answers != 0 {
		t.Errorf("%d answers to recorded messages from a strange address", answers)
	}
	if n := w.a.direct + w.b.direct - before; n > 20 {
		t.Errorf("%d probes", n)
	}
	if w.paths() != "punched/punched" || w.flows(time.Second) != 0 {
		t.Errorf("paths %s", w.paths())
	}
}

// An anchor can make a site send some probes, not more, and not to its own network.
func TestWGPunchHostileAnchor(t *testing.T) {
	w := newSimWorld(1, oneNAT(simEIM), oneNAT(simEIM), false, 1)
	w.run(2 * time.Second)
	e := w.a.e
	p := e.pairs[w.a.key]
	l := p.legs[0]
	seen := mustAP("198.51.100.1:4000")
	for _, c := range []string{"127.0.0.1:53", "169.254.1.1:80", "10.0.0.1:53", "192.168.1.10:51821", "224.0.0.1:5000", "192.0.2.1:52000", "198.51.100.1:4000", "[fe80::1]:5"} {
		if e.sane(mustAP(c), l, mnState{Seen: seen, Candidates: []netip.AddrPort{mustAP(c)}}) {
			t.Errorf("%s taken as a site's address", c)
		}
	}
	w.off[0] = true
	w.run(time.Second)
	n := w.a.direct
	for i := range 6000 { // ten minutes of new attempts, ten a second
		w.a.e.mu.Lock()
		p.state, l.missed = pathRelay, 0
		e.status(p, l, l.port, mnState{Flags: mnBound, RelayPort: l.port, Port: simPort, Peer: w.b.id, PeerPort: simPort, Seen: seen, Attempt: uint64(i + 1), Candidates: []netip.AddrPort{mustAP("203.0.113.9:1"), mustAP("203.0.113.9:2"), mustAP("203.0.113.9:3"), mustAP("203.0.113.9:4")}}, w.now)
		w.a.e.mu.Unlock()
		w.run(100 * time.Millisecond)
	}
	if n = w.a.direct - n; n > 600*4*6 {
		t.Errorf("%d probes in ten minutes", n)
	} else {
		t.Logf("%d probes in ten minutes", n)
	}
}

func (w *simWorld) nat(out string) *simNAT { return w.nats[ip(out)] }

func mustAP(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func oneNAT(k simNATKind) []simNATKind { return []simNATKind{k} }

type endpointKernel struct {
	wgDataplane
	d   wgDeviceState
	got []wgPeerChange
}

func (k *endpointKernel) Device(string) (*wgDeviceState, error) { d := k.d; return &d, nil }
func (k *endpointKernel) Configure(c *wgDeviceChange) error {
	k.got = append(k.got, c.Peers...)
	return nil
}

// Only one site starts the first handshake; a session that exists is moved by both at once.
func TestWGPunchOneSiteStartsTheHandshake(t *testing.T) {
	w := newSimWorld(1, oneNAT(simSym), oneNAT(simSym), false, 1)
	for w.paths() != "relay/relay" {
		w.run(10 * time.Millisecond)
	}
	began := w.now
	for _, c := range []struct {
		s     *simSite
		since time.Duration // of the last handshake; 0: never
		later time.Duration
		sets  bool
	}{{w.a, 0, 0, true}, {w.b, 0, 0, false}, {w.b, time.Hour, 0, false}, {w.b, 0, punchFollow, true}, {w.b, time.Minute, 0, true}} {
		k := &endpointKernel{d: wgDeviceState{Peers: []wgPeerState{{PublicKey: c.s.peer.pub}}}}
		if c.since > 0 {
			k.d.Peers[0].LastHandshake = began.Add(-c.since)
		}
		pc := mnPairConf{Device: "wg-RED", Port: simPort, Peer: c.s.peer.id, PeerKey: c.s.peer.pub, PeerPort: simPort}
		if err := mnApply(k, c.s.e, "wg-RED", []mnPairConf{pc}, 25, began.Add(c.later)); err != nil {
			t.Fatal(err)
		}
		if (len(k.got) == 2) != c.sets {
			t.Errorf("site %s, handshake %v ago, %v later: %d changes", c.s.name, c.since, c.later, len(k.got))
		}
		if c.sets && (*k.got[0].Keepalive != 0 || !k.got[0].Endpoint.IsValid() || *k.got[1].Keepalive != 25) {
			t.Errorf("%+v", k.got)
		}
	}
}

// silence is the longest time in which one of the sites heard nothing, from a time on.
func (w *simWorld) silence(from time.Time) (worst time.Duration) {
	for _, s := range []*simSite{w.a, w.b} {
		at := []time.Time{from, w.now}
		for _, t := range s.got {
			if t.After(from) {
				at = append(at, t)
			}
		}
		slices.SortFunc(at, time.Time.Compare)
		for i := range at[1:] {
			worst = max(worst, at[i+1].Sub(at[i]))
		}
	}
	return
}

// How long traffic stands still when the direct path dies, with nobody but the engine to see
// it, and when BFD (three packets of a second) says so.
func TestWGPunchFallbackTime(t *testing.T) {
	for _, bfd := range []bool{false, true} {
		var worst time.Duration
		for seed := range int64(10) {
			w := newSimWorld(seed, oneNAT(simEIM), oneNAT(simEIM), false, 1)
			w.run(20*time.Second + time.Duration(w.rng.Intn(10000))*time.Millisecond)
			if w.paths() != "punched/punched" {
				t.Fatal(w.paths())
			}
			w.block = func(p simPkt) bool { return p.src.Addr() != ip("192.0.2.1") && p.dst.Addr() != ip("192.0.2.1") }
			from := w.now
			if bfd {
				w.after(900*time.Millisecond, func() { w.a.e.lost("wg-RED", w.b.id, "BFD is down", w.now) })
			}
			w.run(15 * time.Second)
			if w.paths() != "relay/relay" {
				t.Fatal(w.paths())
			}
			worst = max(worst, w.silence(from))
		}
		t.Logf("BFD %v: at most %v without traffic", bfd, worst)
		if limit := map[bool]time.Duration{false: 4 * time.Second, true: 1200 * time.Millisecond}[bfd]; worst > limit {
			t.Errorf("BFD %v: %v without traffic", bfd, worst)
		}
	}
}

// The other site is dead, not the path: the pair goes back to the relay, says so once, and does
// not punch before the site is heard again.
func TestWGPunchDeadSite(t *testing.T) {
	for _, bfd := range []bool{false, true} {
		w := newSimWorld(11, oneNAT(simEIM), oneNAT(simEIM), false, 1)
		w.run(20 * time.Second)
		if w.paths() != "punched/punched" {
			t.Fatal(w.paths())
		}
		w.b.stopped = true
		if bfd {
			w.run(time.Second)
			w.a.e.lost("wg-RED", w.b.id, "BFD is down", w.now)
		}
		before := w.a.e.results()
		probes := w.a.direct
		w.run(10 * time.Second)
		if s := w.a.status(); s.Path != "relay" || !s.NextTry.IsZero() {
			t.Errorf("BFD %v: 10 s after its death: %v", bfd, s)
		}
		w.run(6 * time.Hour)
		after := w.a.e.results()
		lost := after["lost"] - before["lost"]
		if bfd {
			lost++ // before the count
		}
		if after["attempts"] != before["attempts"] || lost != 1 || after["failures"] != before["failures"] {
			t.Errorf("BFD %v: a dead site was called: %v, then %v", bfd, before, after)
		}
		if n := w.a.direct - probes; n > 20 {
			t.Errorf("BFD %v: %d probes to a dead site", bfd, n)
		}
		if s := w.a.status(); s.Path != "down" {
			t.Errorf("BFD %v: the anchor has forgotten the site: %v", bfd, s)
		}
		w.b.stopped = false
		w.run(2 * time.Minute)
		if w.paths() != "punched/punched" || w.flows(time.Second) != 0 {
			t.Errorf("BFD %v: after its return: %v / %v", bfd, w.a.status(), w.b.status())
		}
	}
}

// Keys change at a site and at the anchor, and the others hear of it one after the other: no
// path ends for that, neither a direct one nor the relay.
func TestWGPunchKeysChange(t *testing.T) {
	for _, k := range []simNATKind{simEIM, simSym} {
		w := newSimWorld(12, oneNAT(k), oneNAT(k), false, 1)
		w.run(20 * time.Second)
		want := map[bool]string{false: "punched/punched", true: "relay/relay"}[k.perDest]
		if w.paths() != want {
			t.Fatal(w.paths())
		}
		lost := w.a.e.results()["lost"] + w.b.e.results()["lost"]
		change := func(e *mnPunch, f func(c *mnSiteConf)) {
			c := *e.conf
			c.Anchors, c.Pairs = slices.Clone(c.Anchors), slices.Clone(c.Pairs)
			f(&c)
			e.configure(&c, w.now)
		}
		relay := func(f func(c *mnRelayConf)) {
			c := *w.confs[0]
			c.Sites = slices.Clone(c.Sites)
			f(&c)
			w.confs[0] = &c
			w.relays[0].configure(&c)
		}
		// the site's key; the anchor and the other site follow
		priv, pub := natSimKey(w.rng)
		start := w.now
		change(w.a.e, func(c *mnSiteConf) { c.Priv, c.Pub = priv, pub })
		w.run(2 * time.Second)
		relay(func(c *mnRelayConf) { c.Sites[0].Key = pub })
		w.run(2 * time.Second)
		change(w.b.e, func(c *mnSiteConf) { c.Pairs[0].PeerKey = pub })
		w.run(time.Minute)
		// the anchor's
		priv, pub = natSimKey(w.rng)
		relay(func(c *mnRelayConf) { c.Priv, c.Pub = priv, pub })
		w.run(2 * time.Second)
		change(w.a.e, func(c *mnSiteConf) { c.Anchors[0].Key = pub })
		w.run(3 * time.Second)
		change(w.b.e, func(c *mnSiteConf) { c.Anchors[0].Key = pub })
		w.run(2 * time.Minute)
		if w.paths() != want || w.a.e.results()["lost"]+w.b.e.results()["lost"] != lost || w.silence(start) > 500*time.Millisecond {
			t.Errorf("%s: %s, %v without traffic, %v %v", k.name, w.paths(), w.silence(start), w.a.e.results(), w.b.e.results())
		}
		// the new keys do work: a direct path is found again with them
		if !k.perDest {
			w.a.e.lost("wg-RED", w.b.id, "test", w.now)
			w.run(3 * time.Minute)
			if w.paths() != want {
				t.Errorf("not punched with the new keys: %v", w.a.status())
			}
		}
	}
}

// Two anchors and a direct path: the death of the one that brought them together changes
// nothing, and the other one is there when the path dies.
// An anchor that offers no relay any more: a relayed pair takes the next one at once.
func TestWGPunchAnchorGone(t *testing.T) {
	w := newSimWorld(14, oneNAT(simSym), oneNAT(simSym), false, 2)
	w.run(20 * time.Second)
	if w.paths() != "relay/relay" {
		t.Fatal(w.paths())
	}
	for _, s := range []*simSite{w.a, w.b} {
		c := *s.e.conf
		c.Anchors = slices.Clone(c.Anchors[1:])
		s.e.configure(&c, w.now)
		if st := s.status(); st.Path != "relay" || st.Anchor != ip("10.255.0.102") || !st.Endpoint.IsValid() {
			t.Fatalf("%s: %+v", s.name, st)
		}
	}
	from := w.now
	w.run(20 * time.Second)
	if w.paths() != "relay/relay" || w.silence(from) > time.Second {
		t.Fatalf("%s, %v without traffic", w.paths(), w.silence(from))
	}
	c := *w.a.e.conf
	c.Anchors = nil
	w.a.e.configure(&c, w.now)
	if st := w.a.status(); st.Path != "down" {
		t.Fatalf("%+v", st)
	}
}

func TestWGPunchAnchorDiesBehindPath(t *testing.T) {
	w := newSimWorld(13, oneNAT(simEIM), oneNAT(simEIM), false, 2)
	w.run(20 * time.Second)
	if w.paths() != "punched/punched" {
		t.Fatal(w.paths())
	}
	from := w.now
	w.off[0] = true
	w.run(10 * time.Minute)
	if w.paths() != "punched/punched" || w.silence(from) > 200*time.Millisecond || w.a.e.results()["lost"] != 0 {
		t.Fatalf("%s, %v without traffic", w.paths(), w.silence(from))
	}
	from = w.now
	w.block = func(p simPkt) bool { return p.src.Addr().As4()[0] != 192 && p.dst.Addr().As4()[0] != 192 }
	w.run(15 * time.Second)
	if s := w.a.status(); w.paths() != "relay/relay" || s.Anchor != ip("10.255.0.102") || w.silence(from) > 4*time.Second {
		t.Fatalf("%v, %v without traffic", s, w.silence(from))
	}
}
