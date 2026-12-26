package main

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// The distance vector protocols and a kernel that does not answer, as in late_igp_test.go: r1
// has the stuck kernel, r2 tells whether r1's packets came in time.

type dvPacket struct {
	from netip.AddrPort
	b    []byte
}

// dvPipe is one end of a link between two routers.
type dvPipe struct {
	in, out chan dvPacket
	done    chan struct{}
}

func (c *dvPipe) send(src netip.AddrPort, b []byte) error {
	select {
	case c.out <- dvPacket{src, append([]byte(nil), b...)}:
	default:
	}
	return nil
}

func (c *dvPipe) recv(b []byte) (int, netip.AddrPort, error) {
	select {
	case p := <-c.in:
		return copy(b, p.b), p.from, nil
	case <-c.done:
		return 0, netip.AddrPort{}, context.Canceled
	}
}

func (c *dvPipe) Close() error { close(c.done); return nil }

type ripPipe struct{ *dvPipe }

func (c ripPipe) Send(src netip.Addr, dst netip.AddrPort, b []byte) error {
	return c.send(netip.AddrPortFrom(src, dst.Port()), b)
}

func (c ripPipe) Recv(b []byte) (int, netip.AddrPort, int, error) {
	n, from, err := c.recv(b)
	return n, from, 255, err
}

type eigrpPipe struct{ *dvPipe }

func (c eigrpPipe) Send(src, _ netip.Addr, b []byte) error {
	return c.send(netip.AddrPortFrom(src, 0), b)
}

func (c eigrpPipe) Recv(b []byte) (int, netip.Addr, error) {
	n, from, err := c.recv(b)
	return n, from.Addr(), err
}

// dvStuck makes the interfaces and sockets of r1 (k nil: r2). eth9 appears when late says so.
type dvStuck struct {
	k       *stall
	in, out chan dvPacket
	ifs     []dvIface
}

func (s *dvStuck) scan() []dvIface {
	if s.k != nil {
		s.k.wait()
	}
	return s.ifs
}

func (s *dvStuck) open(d *dvIface) *dvPipe {
	if s.k != nil {
		s.k.wait()
	}
	c := &dvPipe{in: s.in, out: s.out, done: make(chan struct{})}
	if d.Name != "eth0" {
		c.in, c.out = make(chan dvPacket), make(chan dvPacket)
	}
	return c
}

func dvStuckPair(k *stall) (a, b *dvStuck) {
	x, y := make(chan dvPacket, 100), make(chan dvPacket, 100)
	port := func(name, addr string, n int) dvIface {
		return dvIface{Name: name, Index: n, MTU: 1500, Up: true, V4: []netip.Prefix{pfx(addr)}}
	}
	return &dvStuck{k: k, in: x, out: y, ifs: []dvIface{port("eth0", "10.0.12.1/24", 1), port("eth9", "10.0.99.1/24", 9)}},
		&dvStuck{in: y, out: x, ifs: []dvIface{port("eth0", "10.0.12.2/24", 1)}}
}

func TestEIGRPAdjacencyOutlivesStuckKernel(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	s1, s2 := dvStuckPair(k)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	slow := newStall(t) // the speed of eth9 is what nobody tells, from the start
	slow.stick()
	var rs []*EIGRP
	for n, s := range []*dvStuck{s1, s2} {
		run := classicRun()
		run.RID, run.Default = netip.AddrFrom4([4]byte{1, 1, 1, byte(n + 1)}), EIGRPIface{Hello: 1, Hold: 4}
		r := newEIGRP("", run, newMainRIB(nil))
		r.scan, r.speed = s.scan, func(name string) int {
			if name == "eth9" {
				slow.wait()
				return 10
			}
			if s.k != nil {
				s.k.wait()
			}
			return 1000
		}
		r.open = func(d *dvIface, _ bool) (eigrpConn, error) { return eigrpPipe{s.open(d)}, nil }
		rs = append(rs, r)
		go func() { _ = r.Run(ctx) }()
	}
	r2 := rs[1]
	nbr := func() *eNbr {
		r2.mu.Lock()
		defer r2.mu.Unlock()
		if n := r2.nbrs[ePeer{"eth0", ip("10.0.12.1")}]; n != nil && n.up {
			return n
		}
		return nil
	}
	has := func() bool {
		_, ok := r2.mrib.Lookup(ip("10.0.99.5"))
		return ok
	}
	eventually(t, 20*time.Second, "the adjacency", func() bool { return nbr() != nil })
	time.Sleep(2 * time.Second)
	if has() {
		t.Error("eth9 is advertised with a guessed speed")
	}
	slow.release()
	eventually(t, 20*time.Second, "the route", has)
	rt, _ := r2.mrib.Lookup(ip("10.0.99.5"))
	if want := uint32(256 * (10_000_000/10_000 + 100 + 1)); rt.Metric != want { // 10 Mbit/s, delays of eth9 and eth0
		t.Errorf("metric %d, want %d", rt.Metric, want)
	}
	before := nbr()
	k.stick()
	time.Sleep(lateHold)
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck kernel")
	}
	if nbr() != before || !has() {
		t.Error("r2 lost the adjacency")
	}
	k.release()
	time.Sleep(time.Second)
	if nbr() != before || !has() {
		t.Error("r2 lost the adjacency afterwards")
	}
}

func TestRIPRoutesOutliveStuckKernel(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	s1, s2 := dvStuckPair(k)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var rs []*RIP
	for _, s := range []*dvStuck{s1, s2} {
		r := newRIP("", &ripRun{Conf: RIPConfig{Version: 2, Networks: []string{"10.0.0.0/8"}, Timers: &RIPTimers{Update: 1, Invalid: 4, Holddown: 4, Flush: 5}}, Ifaces: map[string]ripIfRun{}}, newMainRIB(nil))
		r.scan = s.scan
		r.open = func(d *dvIface, _ bool) (ripConn, error) { return ripPipe{s.open(d)}, nil }
		rs = append(rs, r)
		go func() { _ = r.Run(ctx) }()
	}
	has := func() bool {
		_, ok := rs[1].mrib.Lookup(ip("10.0.99.5"))
		return ok
	}
	eventually(t, 20*time.Second, "the route", has)
	k.stick()
	for end := time.Now().Add(lateHold); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if !has() {
			t.Fatal("r2 lost r1's route")
		}
	}
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck kernel")
	}
}

// A lost link takes the interface, its neighbors and routes down at once, also while the kernel
// does not answer, whose last answer still has the link; the returned link is used at once.
func TestDVLinkEvents(t *testing.T) {
	t.Parallel()
	for _, proto := range []string{"rip", "eigrp"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			k := newStall(t)
			s1, s2 := dvStuckPair(k)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			links := &testLinks{}
			var ribs []*MainRIB
			var f linkFollower
			runs := func() bool { return true }
			alert := func() bool { return true }
			for n, s := range []*dvStuck{s2, s1} { // r1, whose link goes, is the last
				m := newMainRIB(nil)
				ribs = append(ribs, m)
				if proto == "rip" {
					r := newRIP("", &ripRun{Conf: RIPConfig{Version: 2, Networks: []string{"10.0.0.0/8"}, Timers: &RIPTimers{Update: 1, Invalid: 60, Holddown: 0, Flush: 90}}, Ifaces: map[string]ripIfRun{}}, m)
					r.scan, r.open = s.scan, func(d *dvIface, _ bool) (ripConn, error) { return ripPipe{s.open(d)}, nil }
					f = r
					runs = func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.ifs["eth0"] != nil }
					go func() { _ = r.Run(ctx) }()
				} else {
					run := classicRun()
					run.RID, run.Default = netip.AddrFrom4([4]byte{1, 1, 1, byte(n + 1)}), EIGRPIface{Hello: 1, Hold: 60}
					r := newEIGRP("", run, m)
					r.scan, r.speed = s.scan, func(string) int { return 1000 }
					r.open = func(d *dvIface, _ bool) (eigrpConn, error) { return eigrpPipe{s.open(d)}, nil }
					f = r
					runs = func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.ifs["eth0"] != nil }
					alert = func() bool { ifs, _ := r.adjStates(); return contains(ifs, "eth0") }
					go func() { _ = r.Run(ctx) }()
				}
				if n == 1 {
					f.followLinks(links.up)
				}
			}
			has := func() bool { _, ok := ribs[0].Lookup(ip("10.0.99.5")); return ok }
			eventually(t, 30*time.Second, "the route at the neighbor", func() bool { return has() && runs() })
			f.linkEvent(77, "eth7", false)
			if !runs() {
				t.Fatal("the link of another interface took one down")
			}
			k.stick()
			links.set(1, false)
			f.linkEvent(1, "eth0", false)
			for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				if runs() || !alert() {
					t.Fatalf("while the kernel is stuck: eth0 runs %v, is watched by the alerts %v", runs(), alert())
				}
			}
			k.release()
			time.Sleep(2500 * time.Millisecond) // a look at the interfaces: the scan has eth0 as up, the link does not
			if runs() || !alert() {
				t.Fatalf("without link: eth0 runs %v, is watched by the alerts %v", runs(), alert())
			}
			links.set(1, true)
			f.linkEvent(1, "eth0", true)
			eventually(t, 10*time.Second, "eth0 after the link returned", runs)
		})
	}
}

// RIP, EIGRP and Babel take each other's routes; EIGRP needs a metric for them, as on IOS.
func TestDVRedistributeEachOther(t *testing.T) {
	t.Parallel()
	cfg, err := parseIOS(`router-id 192.0.2.1
router rip
 network 10.0.0.0
 redistribute babel metric 3
 redistribute eigrp metric 4
!
ipv6 router rip HOME
 redistribute babel metric 3
 redistribute eigrp6 metric 4
!
router eigrp 100
 network 10.0.0.0
 redistribute babel metric 100000 10 255 1 1500
 redistribute rip metric 100000 10 255 1 1500
!
interface Ethernet1
 babel enable
!
router babel
 redistribute rip metric 10
 redistribute ripng metric 11
 redistribute eigrp metric 12
 redistribute eigrp6 metric 13
!
router ospf 1
 redistribute rip
 redistribute eigrp
 redistribute babel
`)
	if err != nil {
		t.Fatal(err)
	}
	m := newMainRIB(nil)
	m.Set(&Route{Prefix: pfx("192.0.2.0/24"), Proto: "babel", Ifindex: 9, Distance: 130})
	m.Set(&Route{Prefix: pfx("198.51.100.0/24"), Proto: "rip", Ifindex: 9, Distance: 120})
	m.Set(&Route{Prefix: pfx("203.0.113.0/24"), Proto: "eigrp", Ifindex: 9, Distance: 90})
	m.Set(&Route{Prefix: pfx("2001:db8:1::/48"), Proto: "babel", Ifindex: 9, Distance: 130})
	m.Set(&Route{Prefix: pfx("2001:db8:2::/48"), Proto: "ripng", Ifindex: 9, Distance: 120})
	m.Set(&Route{Prefix: pfx("2001:db8:3::/48"), Proto: "eigrp6", Ifindex: 9, Distance: 90})
	none := func() []dvIface { return []dvIface{} }
	for _, ng := range []bool{false, true} {
		r := newRIP("", ripRunOf(cfg, "", ng), m)
		r.scan, r.sync, r.started = none, true, true
		r.updateLocal()
		want := map[string]uint32{"192.0.2.0/24": 3, "203.0.113.0/24": 4}
		if ng {
			want = map[string]uint32{"2001:db8:1::/48": 3, "2001:db8:3::/48": 4}
		}
		for p, metric := range want {
			if e := r.table[pfx(p)]; e == nil || e.metric != metric {
				t.Errorf("RIP (ng %v) %s: %+v, want metric %d", ng, p, e, metric)
			}
		}
	}
	e := newEIGRP("", eigrpRunOf(cfg, "", false), m)
	e.scan, e.sync, e.started = none, true, true
	e.updateLocal()
	for _, p := range []string{"192.0.2.0/24", "198.51.100.0/24"} {
		if h := e.local[pfx(p)]; h == nil || !h.rt.Ext {
			t.Errorf("EIGRP %s: %+v", p, h)
		}
	}
	b := newBabel("", babelRunOf(cfg, ""), m)
	b.sync, b.started = true, true
	b.updateLocal()
	for p, metric := range map[string]int{"198.51.100.0/24": 10, "2001:db8:2::/48": 11, "203.0.113.0/24": 12, "2001:db8:3::/48": 13} {
		if x := b.table[pfx(p)]; x == nil || x.local == nil || int(x.local.Metric) != metric {
			t.Errorf("Babel %s: %+v", p, x)
		}
	}
}
