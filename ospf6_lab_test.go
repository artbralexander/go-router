package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// In-memory OSPFv3 network, built on the memPkt segments of ospf_lab_test.go.

type ospf6Lab struct {
	mu   sync.Mutex
	t    *testing.T
	ctx  context.Context
	segs map[string]*ospfSeg
	down map[string]bool
	mtus map[string]int            // interface MTUs changed after start (setMTU)
	addr map[string][]netip.Prefix // global addresses changed after start (setAddr6)
	wg   sync.WaitGroup            // running routers; cleanup waits for them before restoring the timer globals
	prep func(*OSPF6)              // runs before a router starts (igp_gr_test.go)
}

func (l *ospf6Lab) setDown(iface string, v bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down == nil {
		l.down = map[string]bool{}
	}
	l.down[iface] = v
}

// setMTU changes an interface's MTU as the kernel would (see ospfLab.setMTU).
func (l *ospf6Lab) setMTU(iface string, mtu int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mtus == nil {
		l.mtus = map[string]int{}
	}
	l.mtus[iface] = mtu
}

// setAddr6 replaces an interface's global addresses.
func (l *ospf6Lab) setAddr6(iface string, a ...netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.addr == nil {
		l.addr = map[string][]netip.Prefix{}
	}
	l.addr[iface] = a
}

func (l *ospf6Lab) current(i *ifaceInfo) *ifaceInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := *i
	if m, ok := l.mtus[i.Name]; ok {
		c.MTU = m
	}
	if a, ok := l.addr[i.Name]; ok {
		c.Addr6 = a
	}
	return &c
}

func (l *ospf6Lab) isDown(iface string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.down[iface]
}

type labIf6 struct {
	seg       string
	addr      string // global address/length ("": link-local only)
	ll        string // link-local address
	area      string
	cost      int
	loop      bool
	bcast     bool
	prio      *int
	auth      *OSPF6Auth
	mtuIgnore bool   // ipv6 ospf mtu-ignore
	inst      int    // instance ID
	net       string // network type, over bcast
	opts      OSPF6IfaceOpts
}

func newOSPF6Lab(t *testing.T) *ospf6Lab {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := &ospf6Lab{t: t, ctx: ctx, segs: map[string]*ospfSeg{}}
	t.Cleanup(func() {
		cancel()
		l.wg.Wait()
	})
	return l
}

func (l *ospf6Lab) router(name, rid string, cfg OSPF6Config, ifs ...labIf6) *OSPF6 {
	l.t.Helper()
	if cfg.Area == "" {
		cfg.Area = "0.0.0.0"
	}
	cfg.HelloInterval, cfg.DeadInterval = 1, 4
	infos := map[string]*ifaceInfo{}
	segOf := map[string]string{}
	for n, f := range ifs {
		nm := name + "-" + string(rune('a'+n))
		info := &ifaceInfo{Name: nm, Index: 10 + n, MTU: 1500, Loop: f.loop}
		if f.addr != "" {
			info.Addr6 = []netip.Prefix{netip.MustParsePrefix(f.addr)}
		}
		if f.ll != "" {
			info.LL = netip.MustParseAddr(f.ll)
		}
		infos[nm] = info
		segOf[nm] = f.seg
		ic := OSPF6IfaceConf{Name: nm, Area: f.area, Network: "point-to-point", Cost: f.cost, Passive: f.loop, Priority: f.prio, Auth: f.auth, MTUIgnore: f.mtuIgnore, InstanceID: f.inst}
		if f.bcast {
			ic.Network = ""
		}
		ic.Network, ic.OSPF6IfaceOpts = orStr(f.net, ic.Network), f.opts
		cfg.Interfaces = append(cfg.Interfaces, ic)
	}
	o, err := newOSPF6(&cfg, netip.MustParseAddr(rid), newMainRIB(nil))
	if err != nil {
		l.t.Fatal(err)
	}
	o.log = discardLogger()
	o.resolve = func(n string) (*ifaceInfo, error) {
		if i := infos[n]; i != nil && !l.isDown(n) {
			return l.current(i), nil
		}
		return nil, errors.New("no such interface")
	}
	o.openSock = func(info *ifaceInfo) (pktConn, error) {
		labSegsMu.Lock()
		s := l.segs[segOf[info.Name]]
		if s == nil {
			s = &ospfSeg{}
			l.segs[segOf[info.Name]] = s
		}
		labSegsMu.Unlock()
		c := &memPkt{seg: s, addr: info.LL, ch: make(chan memMsg, 256), done: make(chan struct{})}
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

func (o *OSPF6) route(p string) (*Route, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	r, ok := o.routes[netip.MustParsePrefix(p)]
	if !ok {
		return nil, false
	}
	c := *r
	return &c, true
}

func ospf6WantRoute(t *testing.T, o *OSPF6, prefix string, metric uint32) *Route {
	t.Helper()
	var got *Route
	eventually(t, 30*time.Second, "route "+prefix, func() bool {
		r, ok := o.route(prefix)
		got = r
		return ok && (metric == 0 || r.Metric == metric)
	})
	return got
}

func ospf6Full(o *OSPF6) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, i := range o.ifaces {
		for _, nb := range i.nbrs {
			if nb.state == nbrFull {
				n++
			}
		}
	}
	return n
}

func TestOSPF6PointToPoint(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{},
		labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{},
		labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10}, labIf6{addr: "2001:db8:2::2/128", loop: true})
	eventually(t, 30*time.Second, "full", func() bool { return ospf6Full(r1) == 1 && ospf6Full(r2) == 1 })
	r := ospf6WantRoute(t, r1, "2001:db8:2::2/128", 10)
	if r.NextHop != ip("fe80::2") || r.Ifindex != 10 {
		t.Errorf("next hop %v ifindex %d", r.NextHop, r.Ifindex)
	}
	ospf6WantRoute(t, r2, "2001:db8:1::1/128", 10)
	// the shared /64 is our own connected prefix, never installed as ospf6
	if _, ok := r1.route("2001:db8:12::/64"); ok {
		t.Error("own connected prefix installed")
	}
	st := r1.Status()
	if st.RouterID != "1.1.1.1" || len(st.Neighbors) != 1 || st.Neighbors[0].State != "Full" {
		t.Errorf("status %+v", st)
	}
	if len(st.LSDB) < 6 {
		t.Errorf("lsdb has %d LSAs", len(st.LSDB))
	}
}

// An interface comes up with its link-local address and gets its global one later (a
// recreated device: VPP's mirrors after a restart, a veth, a tunnel). OSPFv3 has to
// advertise the prefix then, without losing the adjacency, and withdraw it again when
// it goes. It used to keep the addresses it had found first, for ever.
func TestOSPF6LateGlobalAddress(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{},
		labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10},
		labIf6{seg: "stub", ll: "fe80::11", cost: 5, bcast: true})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", ll: "fe80::2", cost: 10})
	eventually(t, 30*time.Second, "full", func() bool { return ospf6Full(r1) == 1 && ospf6Full(r2) == 1 })
	r1.mu.Lock()
	nbr := r1.ifaces[0].nbrs[0x02020202]
	r1.mu.Unlock()
	if _, ok := r2.route("2001:db8:91::/64"); ok {
		t.Fatal("route before the address")
	}
	l.setAddr6("r1-b", netip.MustParsePrefix("2001:db8:91::1/64")) // a LAN
	l.setAddr6("r1-a", netip.MustParsePrefix("2001:db8:12::1/64"), netip.MustParsePrefix("2001:db8:13::1/64"))
	ospf6WantRoute(t, r2, "2001:db8:91::/64", 15)
	ospf6WantRoute(t, r2, "2001:db8:13::/64", 20)
	l.setAddr6("r1-b")
	eventually(t, 30*time.Second, "withdrawn", func() bool { _, ok := r2.route("2001:db8:91::/64"); return !ok })
	r1.mu.Lock()
	defer r1.mu.Unlock()
	if n := r1.ifaces[0].nbrs[0x02020202]; n != nbr || n.state != nbrFull {
		t.Errorf("the address change disturbed the adjacency: %+v", n)
	}
}

func TestOSPF6BroadcastDR(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	p1, p0 := 1, 0
	mk := func(n int, prio *int) *OSPF6 {
		s := string(rune('0' + n))
		return l.router("r"+s, s+"."+s+"."+s+"."+s, OSPF6Config{},
			labIf6{seg: "lan", addr: "2001:db8:100::" + s + "/64", ll: "fe80::" + s, cost: 5, bcast: true, prio: prio},
			labIf6{addr: "2001:db8:" + s + "::1/128", loop: true})
	}
	r1, r2, r3 := mk(1, &p0), mk(2, &p1), mk(3, &p1)
	eventually(t, 90*time.Second, "full", func() bool {
		return ospf6Full(r2)+ospf6Full(r3) >= 3
	})
	// Election is not preemptive, so under load either priority-1 router may end up
	// DR; what must hold is exactly one DR and one Backup among them, and r1
	// (priority 0) staying DROther.
	var dr, bdr *OSPF6
	eventually(t, 90*time.Second, "roles", func() bool {
		s2, s3, s1 := r2.Status().Interfaces[0].State, r3.Status().Interfaces[0].State, r1.Status().Interfaces[0].State
		switch {
		case s2 == "DR" && s3 == "Backup":
			dr, bdr = r2, r3
		case s3 == "DR" && s2 == "Backup":
			dr, bdr = r3, r2
		default:
			return false
		}
		return s1 == "DROther"
	})
	_ = bdr
	r := ospf6WantRoute(t, r1, "2001:db8:3::1/128", 5)
	if r.NextHop != ip("fe80::3") {
		t.Errorf("r1 -> r3 next hop %v", r.NextHop)
	}
	ospf6WantRoute(t, r1, "2001:db8:2::1/128", 5)
	ospf6WantRoute(t, r3, "2001:db8:1::1/128", 5)
	// the DR originated the network LSA and its prefix LSA
	st := dr.Status()
	var net, pfx bool
	for _, a := range st.LSDB {
		if a.Self && a.Code == lsa6Network {
			net = true
		}
		if a.Self && a.Code == lsa6IntraPfx && a.ID != "0" {
			pfx = true
		}
	}
	if !net || !pfx {
		t.Errorf("DR LSAs: network=%v prefix=%v", net, pfx)
	}
}

// R1 (area 1) -- R2 (ABR) -- R3 (area 0)
func TestOSPF6MultiAreaABR(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{Area: "0.0.0.1"},
		labIf6{seg: "s12", addr: "2001:db8:12::1/64", ll: "fe80::11", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{},
		labIf6{seg: "s12", addr: "2001:db8:12::2/64", ll: "fe80::21", area: "0.0.0.1", cost: 10},
		labIf6{seg: "s23", addr: "2001:db8:23::1/64", ll: "fe80::22", cost: 20})
	r3 := l.router("r3", "3.3.3.3", OSPF6Config{},
		labIf6{seg: "s23", addr: "2001:db8:23::2/64", ll: "fe80::31", cost: 20}, labIf6{addr: "2001:db8:3::3/128", loop: true})
	ospf6WantRoute(t, r2, "2001:db8:1::1/128", 10)
	ospf6WantRoute(t, r2, "2001:db8:3::3/128", 20)
	r := ospf6WantRoute(t, r1, "2001:db8:3::3/128", 30)
	if r.NextHop != ip("fe80::21") {
		t.Errorf("r1 next hop %v", r.NextHop)
	}
	ospf6WantRoute(t, r1, "2001:db8:23::/64", 30)
	r = ospf6WantRoute(t, r3, "2001:db8:1::1/128", 30)
	if r.NextHop != ip("fe80::22") {
		t.Errorf("r3 next hop %v", r.NextHop)
	}
	r2.mu.Lock()
	abr := r2.isABR()
	r2.mu.Unlock()
	if !abr {
		t.Error("r2 must be an ABR")
	}
	if !r2.Status().ABR || r1.Status().ABR {
		t.Error("ABR flag in status")
	}
}

func TestOSPF6AreaRange(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	l.router("r1", "1.1.1.1", OSPF6Config{Area: "0.0.0.1"},
		labIf6{seg: "s12", addr: "2001:db8:12::1/64", ll: "fe80::11", cost: 10},
		labIf6{addr: "2001:db8:9:1::1/128", loop: true}, labIf6{addr: "2001:db8:9:2::1/128", loop: true})
	l.router("r2", "2.2.2.2", OSPF6Config{Areas: []OSPF6AreaConf{{ID: "0.0.0.1", Ranges: []OSPFRange{{Prefix: "2001:db8:9::/48"}}}}},
		labIf6{seg: "s12", addr: "2001:db8:12::2/64", ll: "fe80::21", area: "0.0.0.1", cost: 10},
		labIf6{seg: "s23", addr: "2001:db8:23::1/64", ll: "fe80::22", cost: 20})
	r3 := l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "s23", addr: "2001:db8:23::2/64", ll: "fe80::31", cost: 20})
	r := ospf6WantRoute(t, r3, "2001:db8:9::/48", 0)
	if r.Metric != 30 {
		t.Errorf("range cost %d, want 30", r.Metric)
	}
	time.Sleep(time.Second)
	if _, ok := r3.route("2001:db8:9:1::1/128"); ok {
		t.Error("specific covered by the range leaked")
	}
}

func TestOSPF6External(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{},
		labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{Redistribute: []string{"static"}},
		labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10})
	eventually(t, 30*time.Second, "full", func() bool { return ospf6Full(r1) == 1 })
	r2.mu.Lock()
	r2.redist = map[netip.Prefix]igpExternal{netip.MustParsePrefix("2001:db8:ee::/48"): {Route: Route{Metric: 77}}}
	r2.dirty = true
	r2.mu.Unlock()
	r := ospf6WantRoute(t, r1, "2001:db8:ee::/48", 77)
	if r.NextHop != ip("fe80::2") {
		t.Errorf("next hop %v", r.NextHop)
	}
	if !r2.Status().ASBR {
		t.Error("ASBR flag")
	}
	// withdrawn: flushed everywhere
	r2.mu.Lock()
	r2.redist = map[netip.Prefix]igpExternal{}
	r2.dirty = true
	r2.mu.Unlock()
	eventually(t, 30*time.Second, "withdrawn", func() bool { _, ok := r1.route("2001:db8:ee::/48"); return !ok })
}

func TestOSPF6NeighborLoss(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10},
		labIf6{addr: "2001:db8:2::2/128", loop: true})
	ospf6WantRoute(t, r1, "2001:db8:2::2/128", 10)
	// silence r2: its hellos stop, r1 declares it dead and drops the route
	r2.mu.Lock()
	for _, i := range r2.ifaces {
		if i.conn != nil {
			i.conn.Close()
		}
	}
	r2.mu.Unlock()
	eventually(t, 30*time.Second, "route gone", func() bool { _, ok := r1.route("2001:db8:2::2/128"); return !ok })
}

func TestOSPF6ECMP(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{},
		labIf6{seg: "a", addr: "2001:db8:a::1/64", ll: "fe80::a1", cost: 10}, labIf6{seg: "b", addr: "2001:db8:b::1/64", ll: "fe80::b1", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "a", addr: "2001:db8:a::2/64", ll: "fe80::a2", cost: 10},
		labIf6{seg: "c", addr: "2001:db8:c::2/64", ll: "fe80::c2", cost: 10})
	r3 := l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "b", addr: "2001:db8:b::3/64", ll: "fe80::b3", cost: 10},
		labIf6{seg: "d", addr: "2001:db8:d::3/64", ll: "fe80::d3", cost: 10})
	r4 := l.router("r4", "4.4.4.4", OSPF6Config{}, labIf6{seg: "c", addr: "2001:db8:c::4/64", ll: "fe80::c4", cost: 10},
		labIf6{seg: "d", addr: "2001:db8:d::4/64", ll: "fe80::d4", cost: 10}, labIf6{addr: "2001:db8:4::4/128", loop: true})
	var last string
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("last route seen: %s", last)
			for _, o := range []*OSPF6{r1, r2, r3, r4} { // seen under load only: the next failure must explain itself
				o.mu.Lock()
				for _, i := range o.ifaces {
					for _, n := range i.nbrs {
						t.Logf("%s %s (%s, dr %s): neighbor %s state %d", u32ToAddr(o.rid), i.ifc.Name, i.state, u32ToAddr(i.dr), u32ToAddr(n.rid), n.state)
					}
				}
				for k, x := range o.lsdb {
					t.Logf("%s lsa %+v seq %#x age %d body %x", u32ToAddr(o.rid), k, uint32(x.Seq), x.Age(), x.body())
				}
				o.mu.Unlock()
			}
		}
	})
	eventually(t, 40*time.Second, "ecmp", func() bool {
		r, ok := r1.route("2001:db8:4::4/128")
		last = fmt.Sprintf("%v %+v", ok, r)
		return ok && r.Metric == 20 && len(r.Alt) == 1
	})
}

// An interface that disappears (cable pulled, container disconnected) and comes
// back must bring its adjacency and routes back without a restart.
func TestOSPF6InterfaceFlap(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10})
	l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10},
		labIf6{addr: "2001:db8:2::2/128", loop: true})
	ospf6WantRoute(t, r1, "2001:db8:2::2/128", 10)
	l.setDown("r1-a", true)
	eventually(t, 30*time.Second, "route gone while the interface is missing", func() bool { _, ok := r1.route("2001:db8:2::2/128"); return !ok })
	l.setDown("r1-a", false)
	ospf6WantRoute(t, r1, "2001:db8:2::2/128", 10)
}
