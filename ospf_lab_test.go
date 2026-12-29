package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// An in-memory OSPF network: routers joined by shared segments, no kernel.

type ospfSeg struct {
	mu    sync.Mutex
	conns []*memPkt
	nbma  bool // drops multicast, like a non-broadcast network (ospf_p2mp_test.go)
	// mcastOnly drops unicast, like an unnumbered link where the kernel has no
	// route or ARP entry for the neighbor's address yet (ospf_unnumbered_test.go)
	mcastOnly bool
	// far delivers unicast to addresses that are not on this segment, as routers between
	// would: to the interface it arrives on (setFar)
	far map[netip.Addr]*memPkt
}

type memMsg struct {
	data     []byte
	src, dst netip.Addr
	ttl      int
}

type memPkt struct {
	seg  *ospfSeg
	addr netip.Addr
	ch   chan memMsg
	done chan struct{}
	once sync.Once
	ttl  atomic.Int32 // SetTTL; 0 sends with 1
	last int          // LastTTL
}

func (c *memPkt) SetTTL(ttl int) error { c.ttl.Store(int32(ttl)); return nil }
func (c *memPkt) LastTTL() int         { return c.last }

func (c *memPkt) Send(dst netip.Addr, pkt []byte) error {
	c.seg.mu.Lock()
	peers := append([]*memPkt(nil), c.seg.conns...)
	if f := c.seg.far[dst]; f != nil {
		select {
		case f.ch <- memMsg{append([]byte(nil), pkt...), c.addr, dst, 254}:
		default:
		}
	}
	c.seg.mu.Unlock()
	for _, o := range peers {
		if o == c || !(dst.IsMulticast() && !c.seg.nbma || dst == o.addr && !c.seg.mcastOnly) {
			continue
		}
		select {
		case o.ch <- memMsg{append([]byte(nil), pkt...), c.addr, dst, max(1, int(c.ttl.Load()))}:
		default:
		}
	}
	return nil
}

func (c *memPkt) Recv(buf []byte) ([]byte, netip.Addr, netip.Addr, error) {
	select {
	case m := <-c.ch:
		n := copy(buf, m.data)
		c.last = m.ttl
		return buf[:n], m.src, m.dst, nil
	case <-c.done:
		return nil, netip.Addr{}, netip.Addr{}, errors.New("closed")
	}
}

func (c *memPkt) Join(*ifaceInfo, netip.Addr) error  { return nil }
func (c *memPkt) Leave(*ifaceInfo, netip.Addr) error { return nil }
func (c *memPkt) Close() error                       { c.once.Do(func() { close(c.done) }); return nil }

// labSegsMu guards the segments of every lab: a router that stops and starts again has a lab
// of its own with the same segments.
var labSegsMu sync.Mutex

type ospfLab struct {
	mu   sync.Mutex
	t    *testing.T
	ctx  context.Context
	segs map[string]*ospfSeg
	down map[string]bool           // interfaces that "disappeared"
	mtus map[string]int            // interface MTUs changed after start (setMTU)
	secs map[string][]netip.Prefix // secondary addresses (setSecondary)
	wg   sync.WaitGroup            // running routers; cleanup waits for them before restoring the timer globals
	prep func(*OSPF)               // runs before a router starts (igp_gr_test.go)
}

func (l *ospfLab) setDown(iface string, v bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down == nil {
		l.down = map[string]bool{}
	}
	l.down[iface] = v
}

// setFar routes packets for dst that leave on segment seg to segment last, where they arrive
// on the interface with address at. It waits until that interface is there.
func (l *ospfLab) setFar(seg, dst, last, at string) {
	l.t.Helper()
	eventually(l.t, 10*time.Second, "the interfaces of "+seg+" and "+last, func() bool {
		labSegsMu.Lock()
		from, to := l.segs[seg], l.segs[last]
		labSegsMu.Unlock()
		if from == nil || to == nil {
			return false
		}
		to.mu.Lock()
		n := slices.IndexFunc(to.conns, func(c *memPkt) bool { return c.addr == ip(at) })
		var c *memPkt
		if n >= 0 {
			c = to.conns[n]
		}
		to.mu.Unlock()
		if c == nil {
			return false
		}
		from.mu.Lock()
		defer from.mu.Unlock()
		if from.far == nil {
			from.far = map[netip.Addr]*memPkt{}
		}
		from.far[ip(dst)] = c
		return true
	})
}

// setMTU changes an interface's MTU as the kernel would: routers see it the next
// time they look the interface up.
func (l *ospfLab) setMTU(iface string, mtu int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mtus == nil {
		l.mtus = map[string]int{}
	}
	l.mtus[iface] = mtu
}

// setSecondary gives an interface these secondary addresses, as the kernel would show them.
func (l *ospfLab) setSecondary(iface string, addrs ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.secs == nil {
		l.secs = map[string][]netip.Prefix{}
	}
	l.secs[iface] = nil
	for _, a := range addrs {
		l.secs[iface] = append(l.secs[iface], netip.MustParsePrefix(a))
	}
}

// current is a fresh copy of an interface as a lookup in the kernel returns it.
func (l *ospfLab) current(i *ifaceInfo) *ifaceInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := *i
	if m, ok := l.mtus[i.Name]; ok {
		c.MTU = m
	}
	c.Secondary = slices.Clone(l.secs[i.Name])
	return &c
}

func (l *ospfLab) isDown(iface string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.down[iface]
}

// labIf describes one interface of a lab router.
type labIf struct {
	seg       string // segment name ("" for a loopback)
	addr      string // address/length
	area      string // "" = the router's default area
	cost      int
	loop      bool
	bcast     bool   // broadcast network type instead of point-to-point
	net       string // another network type (ospf_p2mp_test.go)
	prio      *int
	mtuIgnore bool // ip ospf mtu-ignore
	flex      FlexAlgoIface
}

// The OSPF labs run on short timers. They are set once for the whole test binary: labs
// run in parallel, so a lab must not change or restore them.
func init() {
	ospfTick, minLSInterval, rxmtInterval, minLSArrival = 50*time.Millisecond, 200*time.Millisecond, 500*time.Millisecond, 10*time.Millisecond
}

func newOSPFLab(t *testing.T) *ospfLab {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := &ospfLab{t: t, ctx: ctx, segs: map[string]*ospfSeg{}}
	t.Cleanup(func() {
		cancel()
		l.wg.Wait()
	})
	return l
}

// router starts a router. cfg supplies the default area and area settings.
func (l *ospfLab) router(name, rid string, cfg OSPFConfig, ifs ...labIf) *OSPF {
	l.t.Helper()
	if cfg.Area == "" {
		cfg.Area = "0.0.0.0"
	}
	cfg.HelloInterval, cfg.DeadInterval = 1, 4
	infos := map[string]*ifaceInfo{} // by interface name: unnumbered links share an address
	segOf := map[string]string{}
	for n, f := range ifs {
		p := netip.MustParsePrefix(f.addr)
		name := name + "-" + string(rune('a'+n))
		info := &ifaceInfo{Name: name, Index: 10 + n, MTU: 1500, Addr: p.Addr(), Prefix: p.Masked(), Bits: p.Bits(), Loop: f.loop}
		infos[name], segOf[name] = info, f.seg
		ic := OSPFIfaceConf{Name: name, Address: p.Addr().String(), Network: "point-to-point", Area: f.area, Cost: f.cost, Passive: f.loop, MTUIgnore: f.mtuIgnore, FlexAlgoIface: f.flex}
		if f.bcast {
			ic.Network = ""
		}
		if f.net != "" {
			ic.Network, ic.Priority = f.net, f.prio
		}
		cfg.Interfaces = append(cfg.Interfaces, ic)
	}
	o, err := newOSPF(&cfg, netip.MustParseAddr(rid), newMainRIB(nil))
	if err != nil {
		l.t.Fatal(err)
	}
	o.log = discardLogger()
	o.resolve = func(name, addr string) (*ifaceInfo, error) {
		i := infos[name]
		if name == "" {
			for _, x := range infos {
				if x.Addr.String() == addr {
					i = x
				}
			}
		}
		if i != nil && !l.isDown(i.Name) {
			return l.current(i), nil
		}
		return nil, errors.New("no such interface")
	}
	o.openSock = func(info *ifaceInfo) (pktConn, error) {
		seg := segOf[info.Name]
		labSegsMu.Lock()
		s := l.segs[seg]
		if s == nil {
			s = &ospfSeg{}
			l.segs[seg] = s
		}
		labSegsMu.Unlock()
		c := &memPkt{seg: s, addr: info.Addr, ch: make(chan memMsg, 256), done: make(chan struct{})}
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		return c, nil
	}
	if l.prep != nil {
		l.prep(o)
	}
	l.wg.Add(1)
	ctx := l.ctx // a test may give each router its own
	go func() { defer l.wg.Done(); _ = o.Run(ctx) }()
	return o
}

func (o *OSPF) route(p string) (*Route, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	r, ok := o.routes[netip.MustParsePrefix(p)]
	if !ok {
		return nil, false
	}
	c := *r
	return &c, true
}

func ospfWantRoute(t *testing.T, o *OSPF, prefix string, metric uint32) *Route {
	t.Helper()
	var got *Route
	eventually(t, 30*time.Second, "route "+prefix, func() bool {
		r, ok := o.route(prefix)
		got = r
		return ok && (metric == 0 || r.Metric == metric)
	})
	return got
}

func ospfWantNoRoute(t *testing.T, o *OSPF, prefix string) {
	t.Helper()
	time.Sleep(2 * time.Second)
	if r, ok := o.route(prefix); ok {
		t.Fatalf("unexpected route %s: %+v", prefix, r)
	}
}

// ---- tests

// R1 (area 1) -- R2 (ABR) -- R3 (area 0)
func TestOSPFMultiAreaABR(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1"},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{},
		labIf{seg: "s12", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", cost: 20})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{},
		labIf{seg: "s23", addr: "10.0.23.2/24", cost: 20}, labIf{addr: "10.3.3.3/32", loop: true})

	// the ABR sees both sides intra-area
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)
	ospfWantRoute(t, r2, "10.3.3.3/32", 20)
	// inter-area routes via the ABR's summaries
	r := ospfWantRoute(t, r1, "10.3.3.3/32", 10+20+0)
	if r.NextHop != ip("10.0.12.2") {
		t.Errorf("r1 next hop %v", r.NextHop)
	}
	ospfWantRoute(t, r1, "10.0.23.0/24", 30)
	r = ospfWantRoute(t, r3, "10.1.1.1/32", 20+10)
	if r.NextHop != ip("10.0.23.1") {
		t.Errorf("r3 next hop %v", r.NextHop)
	}
	ospfWantRoute(t, r3, "10.0.12.0/24", 30)
	r2.mu.Lock()
	abr := r2.isABR()
	r2.mu.Unlock()
	if !abr {
		t.Error("r2 must be an ABR")
	}
	// the area 1 router has no area 0 LSDB
	r1.mu.Lock()
	for k := range r1.lsdb {
		if k.Type == lsaRouter && k.Area == 0 {
			t.Errorf("area 0 router LSA leaked into area 1: %+v", k)
		}
	}
	r1.mu.Unlock()
}

func TestOSPFAreaRange(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1"},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10},
		labIf{addr: "10.9.1.1/32", loop: true}, labIf{addr: "10.9.2.1/32", loop: true})
	l.router("r2", "2.2.2.2", OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", Ranges: []OSPFRange{{Prefix: "10.9.0.0/16"}}}}},
		labIf{seg: "s12", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", cost: 20})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 20})
	_ = r1
	r := ospfWantRoute(t, r3, "10.9.0.0/16", 0)
	if r.Metric != 30 {
		t.Errorf("range cost = %d, want the largest component (20+10)", r.Metric)
	}
	time.Sleep(time.Second)
	if _, ok := r3.route("10.9.1.1/32"); ok {
		t.Error("more specific must be suppressed by the range")
	}
}

func TestOSPFAreaRangeNotAdvertise(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1"},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.9.1.1/32", loop: true})
	l.router("r2", "2.2.2.2", OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", Ranges: []OSPFRange{{Prefix: "10.9.0.0/16", NotAdvertise: true}}}}},
		labIf{seg: "s12", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", cost: 20})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 20})
	ospfWantRoute(t, r3, "10.0.12.0/24", 0)
	ospfWantNoRoute(t, r3, "10.9.1.1/32")
	ospfWantNoRoute(t, r3, "10.9.0.0/16")
}

func addStatic(o *OSPF, prefix string) {
	testConnected(o.mrib, "192.0.2.0/24") // the gateway must be reachable for the route to be used
	o.mrib.Set(&Route{Prefix: netip.MustParsePrefix(prefix), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1})
}

func (o *OSPF) hasLSA(typ uint8, area uint32) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, l := range o.lsdb {
		if k.Type == typ && k.Area == area && l.Age() < maxAge {
			return true
		}
	}
	return false
}

// R1 (area 1) -- R2 (ABR) -- R3 (area 0, ASBR)
func stubLab(t *testing.T, kind string, noSummary bool) (r1, r2, r3 *OSPF) {
	l := newOSPFLab(t)
	area := OSPFAreaConf{ID: "0.0.0.1", Type: kind, NoSummary: noSummary}
	r1 = l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1", Areas: []OSPFAreaConf{area}},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 = l.router("r2", "2.2.2.2", OSPFConfig{Areas: []OSPFAreaConf{area}},
		labIf{seg: "s12", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", cost: 20})
	r3 = l.router("r3", "3.3.3.3", OSPFConfig{Redistribute: []string{"static"}},
		labIf{seg: "s23", addr: "10.0.23.2/24", cost: 20}, labIf{addr: "10.3.3.3/32", loop: true})
	addStatic(r3, "172.16.0.0/16")
	return
}

func TestOSPFExternalThroughABR(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1"}, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", cost: 20})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{Redistribute: []string{"static"}}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 20})
	addStatic(r3, "172.16.0.0/16")
	// area 1 needs the ASBR summary (type 4) to resolve the external route
	r := ospfWantRoute(t, r1, "172.16.0.0/16", 20) // E2: the external metric
	if r.NextHop != ip("10.0.12.2") {
		t.Errorf("next hop %v", r.NextHop)
	}
	if !r1.hasLSA(lsaASBRSum, 1) {
		t.Error("no ASBR summary LSA in area 1")
	}
}

func TestOSPFStubArea(t *testing.T) {
	t.Parallel()
	r1, _, _ := stubLab(t, "stub", false)
	r := ospfWantRoute(t, r1, "0.0.0.0/0", 0)
	if r.NextHop != ip("10.0.12.2") || r.Metric != 11 {
		t.Errorf("default route: %+v", r)
	}
	ospfWantRoute(t, r1, "10.3.3.3/32", 0) // a plain stub area still gets inter-area routes
	ospfWantNoRoute(t, r1, "172.16.0.0/16")
	if r1.hasLSA(lsaExternal, 0) {
		t.Error("AS-external LSAs must not enter a stub area")
	}
	if r1.hasLSA(lsaASBRSum, 1) {
		t.Error("ASBR summaries must not enter a stub area")
	}
}

func TestOSPFTotallyStubbyArea(t *testing.T) {
	t.Parallel()
	r1, _, _ := stubLab(t, "stub", true)
	ospfWantRoute(t, r1, "0.0.0.0/0", 11)
	ospfWantNoRoute(t, r1, "10.3.3.3/32")
	ospfWantNoRoute(t, r1, "172.16.0.0/16")
}

func TestOSPFStubMismatchNoAdjacency(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1", Areas: []OSPFAreaConf{{ID: "0.0.0.1", Type: "stub"}}},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{Area: "0.0.0.1"}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10})
	for _, o := range []*OSPF{r1, r2} {
		eventually(t, 10*time.Second, "the interface is open", func() bool {
			o.mu.Lock()
			defer o.mu.Unlock()
			return len(o.ifaces) == 1
		})
	}
	time.Sleep(3 * time.Second)
	for _, o := range []*OSPF{r1, r2} {
		o.mu.Lock()
		n := 0
		for _, i := range o.ifaces {
			n += len(i.nbrs)
		}
		o.mu.Unlock()
		if n != 0 {
			t.Fatalf("a stub and a normal router formed a neighbor relationship")
		}
	}
}

func TestOSPFNSSA(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	area := OSPFAreaConf{ID: "0.0.0.1", Type: "nssa"}
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1", Areas: []OSPFAreaConf{area}, Redistribute: []string{"static"}},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{Areas: []OSPFAreaConf{area}},
		labIf{seg: "s12", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", cost: 20})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 20})
	addStatic(r1, "172.20.0.0/16")
	// the NSSA ASBR's external route reaches the backbone as a translated type 5
	r := ospfWantRoute(t, r3, "172.20.0.0/16", 20)
	if r.NextHop != ip("10.0.23.1") {
		t.Errorf("r3 next hop %v", r.NextHop)
	}
	if !r2.hasLSA(lsaNSSA, 1) {
		t.Error("the ABR holds no type 7 LSA")
	}
	if r1.hasLSA(lsaExternal, 0) {
		t.Error("no type 5 may enter the NSSA")
	}
	// the ABR injects a default into the NSSA
	ospfWantRoute(t, r1, "0.0.0.0/0", 0)
	ospfWantRoute(t, r1, "10.0.23.0/24", 0)
}

func TestOSPFInterfaceFlap(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	l.setDown("r1-a", true)
	eventually(t, 30*time.Second, "route gone while the interface is missing", func() bool { _, ok := r1.route("10.2.2.2/32"); return !ok })
	l.setDown("r1-a", false)
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
}

// An interface that does not exist at start-up is retried instead of aborting.
func TestOSPFInterfaceMissingAtStart(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.setDown("r1-a", true)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	time.Sleep(time.Second)
	if _, ok := r1.route("10.2.2.2/32"); ok {
		t.Fatal("route without an interface")
	}
	l.setDown("r1-a", false)
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
}
