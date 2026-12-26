package main

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// stuckFIB is a kernel table whose writes wait.
type stuckFIB struct {
	lockedFIB
	*stall
	refuse atomic.Bool
}

func (f *stuckFIB) Replace(r *Route) error {
	f.wait()
	if f.refuse.Load() {
		return errors.New("network is unreachable")
	}
	return f.lockedFIB.Replace(r)
}

func (f *stuckFIB) Delete(r *Route) error { f.wait(); return f.lockedFIB.Delete(r) }

func newStuckFIB(t *testing.T) *stuckFIB {
	return &stuckFIB{lockedFIB: lockedFIB{routes: map[netip.Prefix]Route{}}, stall: newStall(t)}
}

// The RIB answers while the kernel does not take its routes, and the kernel has them afterwards.
func TestRIBDoesNotWaitForKernel(t *testing.T) {
	f := newStuckFIB(t)
	m := newMainRIB(newLateFIB(f))
	testConnected(m, "192.0.2.0/24")
	p, q := pfx("10.1.0.0/16"), pfx("10.2.0.0/16")
	m.Set(&Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("192.0.2.1"), Ifindex: 1})
	m.flushFIB() // a busy machine may take longer than the grace
	if _, ok := f.get(p); !ok {
		t.Fatal("the kernel does not get the route")
	}
	f.stick()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 500; i++ {
			m.Set(&Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("192.0.2.2"), Ifindex: 1, Metric: uint32(i)})
		}
		m.Set(&Route{Prefix: q, Proto: "ospf", Distance: 110, NextHop: ip("192.0.2.3"), Ifindex: 1})
		m.Delete("ospf", q)
		m.Selected()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the RIB waits for the kernel")
	}
	f.release()
	m.flushFIB()
	if r, _ := f.get(p); r.NextHop != ip("192.0.2.2") || r.Metric != 499 {
		t.Errorf("the kernel has %+v, want the last route", r)
	}
	if _, ok := f.get(q); ok {
		t.Error("the kernel kept a route that was removed")
	}
	m.Close()
	if _, ok := f.get(p); ok {
		t.Error("the route is left after Close")
	}
}

// A route that the kernel refuses after the RIB has gone on is not installed, is tried again,
// and does not leave the route of the protocol before it behind.
func TestRIBLateRefusal(t *testing.T) {
	f := newStuckFIB(t)
	m := newMainRIB(newLateFIB(f))
	m.quietFIB = true
	testConnected(m, "192.0.2.0/24")
	p := pfx("10.1.0.0/16")
	m.Set(&Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("192.0.2.1"), Ifindex: 1})
	f.stick()
	m.Set(&Route{Prefix: p, Proto: "static", Distance: 1, NextHop: ip("192.0.2.2"), Ifindex: 1})
	installed := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.table[p].inst != nil
	}
	if !installed() {
		t.Fatal("the RIB orders the route again before it hears what became of it")
	}
	f.refuse.Store(true)
	f.release()
	eventually(t, 10*time.Second, "the refusal", func() bool { return !installed() })
	m.flushFIB()
	if r, ok := f.get(p); ok {
		t.Errorf("the kernel still has %+v", r)
	}
	m.mu.Lock()
	again := len(m.failed)
	m.mu.Unlock()
	if again != 1 {
		t.Errorf("%d routes to try again, want 1", again)
	}
}

// A route is removed and another comes before the kernel has done anything: the delete is not
// needed any more, unless the kernel refuses the new route.
func TestRIBRefusalAfterDelete(t *testing.T) {
	f := newKernelModel(t)
	var refuse atomic.Bool
	f.refuse = func(*Route) bool { return refuse.Load() }
	m := newMainRIB(newLateFIB(f))
	m.quietFIB = true
	testConnected(m, "192.0.2.0/24")
	p := pfx("10.1.0.0/16")
	set := func(proto string, dist uint8) {
		m.Set(&Route{Prefix: p, Proto: proto, Distance: dist, NextHop: ip("192.0.2.1"), Ifindex: 1})
	}
	set("bgp", 200)
	f.stick()
	set("ospf", 110) // under way
	m.Delete("bgp", p)
	m.Delete("ospf", p)
	set("static", 1)
	refuse.Store(true)
	f.release()
	eventually(t, 10*time.Second, "the refusal", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.table[p].inst == nil
	})
	m.flushFIB()
	if r := f.get(p); r != nil {
		t.Errorf("the kernel still has %+v", r)
	}
	eventually(t, 10*time.Second, "nothing remembered", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.replaced) == 0
	})
}

// Closing a table while the kernel refuses its last routes ends.
func TestRIBCloseDuringLateRefusal(t *testing.T) {
	for i := 0; i < 50; i++ {
		f := newStuckFIB(t)
		f.refuse.Store(true)
		m := newMainRIB(newLateFIB(f))
		m.quietFIB = true
		testConnected(m, "192.0.2.0/24")
		f.stick()
		m.Set(&Route{Prefix: pfx("10.1.0.0/16"), Proto: "static", Distance: 1, NextHop: ip("192.0.2.2"), Ifindex: 1})
		done := make(chan struct{})
		go func() { m.Close(); close(done) }()
		f.release()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Close does not return")
		}
	}
}

// kernelModel is a kernel table: a route takes the place of any other for its prefix, and is
// deleted only by the protocol that has it.
type kernelModel struct {
	*stall
	mu     sync.Mutex
	routes map[netip.Prefix]*Route
	refuse func(*Route) bool
	writes int
}

func newKernelModel(t *testing.T) *kernelModel {
	return &kernelModel{stall: newStall(t), routes: map[netip.Prefix]*Route{}}
}

func (f *kernelModel) Replace(r *Route) error {
	f.wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.refuse != nil && f.refuse(r) {
		return syscall.ENETUNREACH
	}
	f.routes[r.Prefix] = r
	return nil
}

func (f *kernelModel) Delete(r *Route) error {
	f.wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if o := f.routes[r.Prefix]; o == nil || o.Proto != r.Proto {
		return syscall.ESRCH
	}
	delete(f.routes, r.Prefix)
	return nil
}

func (f *kernelModel) get(p netip.Prefix) *Route {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.routes[p]
}

// churnSeeds is how many random sequences to try; LATE_FIB_SEEDS=1000 looks for rare orders.
func churnSeeds() int64 {
	if n, err := strconv.ParseInt(os.Getenv("LATE_FIB_SEEDS"), 10, 64); err == nil {
		return n
	}
	return 20
}

// Protocols come and go, the kernel stops and goes on, and refuses routes now and then. In the
// end it has what the RIB believes, and that is what the RIB selected.
func TestRIBKernelAgreesAfterChurn(t *testing.T) {
	for seed := int64(1); seed <= churnSeeds(); seed++ {
		rng := rand.New(rand.NewSource(seed))
		f := newKernelModel(t)
		var refusing atomic.Bool
		f.refuse = func(r *Route) bool { return refusing.Load() && r.Metric%5 == 0 }
		m := newMainRIB(newLateFIB(f))
		m.quietFIB = true
		testConnected(m, "192.0.2.0/24")
		protos := []string{"static", "ospf", "bgp", "isis"}
		dist := []uint8{1, 110, 200, 115}
		for i := 0; i < 3000; i++ {
			switch rng.Intn(100) {
			case 0:
				f.stick()
			case 1, 2:
				f.release()
			case 3:
				refusing.Store(!refusing.Load())
			case 4:
				m.RetryFailed()
			case 5:
				m.KernelLost(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(rng.Intn(30)), 0}), 24), routeProto("ospf"))
			}
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(rng.Intn(30)), 0}), 24)
			if x := rng.Intn(len(protos)); rng.Intn(2) == 0 {
				m.Delete(protos[x], p)
			} else {
				m.Set(&Route{Prefix: p, Proto: protos[x], Distance: dist[x], Ifindex: 1, Metric: uint32(rng.Intn(100)),
					NextHop: netip.AddrFrom4([4]byte{192, 0, 2, byte(2 + rng.Intn(200))})})
			}
		}
		refusing.Store(false)
		f.release()
		m.flushFIB()
		m.RetryFailed()
		m.flushFIB()
		m.mu.Lock()
		n := 0
		for p, e := range m.table {
			got := f.get(p)
			switch {
			case e.sel == nil || e.sel.Proto == "connected":
				if got != nil {
					t.Errorf("seed %d: the kernel kept %+v", seed, got)
				}
			case got == nil || !m.inKernel(p, e):
				t.Errorf("seed %d: %s is not in the kernel (%v)", seed, p, e.inst)
			case !got.same(e.inst) || got.Proto != e.sel.Proto || got.NextHop != e.sel.NextHop:
				t.Errorf("seed %d: the kernel has %+v, the RIB selected %+v", seed, got, e.sel)
			default:
				n++
			}
		}
		if len(m.replaced) != 0 {
			t.Errorf("seed %d: %d prefixes remember replaced routes", seed, len(m.replaced))
		}
		m.mu.Unlock()
		if n == 0 {
			t.Errorf("seed %d: nothing compared", seed)
		}
		m.Close()
		f.mu.Lock()
		if len(f.routes) != 0 {
			t.Errorf("seed %d: %d routes left after Close", seed, len(f.routes))
		}
		f.mu.Unlock()
	}
}

// A table that changes all the time while the kernel takes nothing: what waits grows with the
// number of prefixes, not with that of the changes. LATE_FIB_N sets the number of prefixes, and
// has the heap checked too: for a run of this test alone.
func TestRIBStuckKernelMemory(t *testing.T) {
	n, rounds := 10000, 10
	if s := os.Getenv("LATE_FIB_N"); s != "" {
		if _, err := fmt.Sscan(s, &n); err != nil {
			t.Fatal(err)
		}
	}
	heap := func() uint64 {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return ms.HeapAlloc
	}
	f := newKernelModel(t)
	l := newLateFIB(f)
	m := newMainRIB(l)
	testConnected(m, "10.0.0.0/8")
	hops := []netip.Addr{ip("10.0.0.2"), ip("10.0.0.3"), ip("10.0.0.4")}
	set := func(round int) {
		for i := 0; i < n; i++ {
			m.Set(&Route{Prefix: benchPrefix(i), NextHop: hops[round%3], Proto: "bgp", Distance: 20})
			if round%2 == 1 {
				m.Set(&Route{Prefix: benchPrefix(i), NextHop: hops[round%3], Proto: "static", Distance: 1})
			} else {
				m.Delete("static", benchPrefix(i))
			}
		}
	}
	set(0)
	for r := 1; r <= rounds; r++ { // maps that change grow for a while: that is not the queue
		set(r)
	}
	m.flushFIB()
	before := heap()
	f.mu.Lock()
	f.writes = 0
	f.mu.Unlock()
	f.stick()
	start := time.Now()
	var first uint64
	for r := 1; r <= rounds; r++ {
		set(r)
		if r == 4 { // until then each prefix gets a route under way, and one that it replaces
			first = heap()
		}
	}
	took, after := time.Since(start), heap()
	l.w.mu.Lock()
	orders := l.w.n
	l.w.mu.Unlock()
	per := func(b uint64) int64 { return (int64(b) - int64(before)) / int64(n) }
	t.Logf("%d prefixes, %d changes each in %v: %d orders wait, %d bytes a prefix after 4 rounds, %d after %d",
		n, rounds*2, took.Round(time.Millisecond), orders, per(first), per(after), rounds)
	if orders > 2*n+2 {
		t.Errorf("%d orders for %d prefixes", orders, n)
	}
	m.mu.Lock()
	kept := 0
	for _, l := range m.replaced {
		kept += len(l)
	}
	m.mu.Unlock()
	if kept > 2*n { // one of each protocol
		t.Errorf("%d routes remembered for %d prefixes", kept, n)
	}
	// in the whole suite the heap has what other tests allocate as well
	if alone := os.Getenv("LATE_FIB_N") != ""; alone && (per(after) > 1500 || per(after) > per(first)+100) {
		t.Errorf("%d bytes a prefix, and %d after four rounds", per(after), per(first))
	}
	f.release()
	m.flushFIB()
	if r := f.get(benchPrefix(n - 1)); r == nil || r.NextHop != hops[rounds%3] || r.Proto != "bgp" {
		t.Errorf("the kernel has %+v", r)
	}
	if f.writes > n*(1+4) {
		t.Errorf("%d writes for %d prefixes", f.writes, n)
	}
}

// What an operator sees, and what takes a guard route away, is what the kernel has.
func TestRIBPendingIsNotInstalled(t *testing.T) {
	f := newKernelModel(t)
	wrap := map[string]func(FIB) FIB{
		"plain": func(k FIB) FIB { return newLateFIB(k) },
		"tee":   func(k FIB) FIB { return &vppTeeFIB{inner: newLateFIB(k), dp: newVPPDP()} },
		"vrf": func(k FIB) FIB {
			return &vrfFIB{inner: &vppTeeFIB{inner: newLateFIB(k), dp: newVPPDP(), table: 1001}}
		},
	}
	for name, w := range wrap {
		m := newMainRIB(w(f))
		testConnected(m, "192.0.2.0/24")
		p := pfx("10.1.0.0/16")
		see := func() (fib, wide bool) {
			for _, e := range m.All() {
				if e.Prefix == p && e.Selected {
					fib = e.FIB
				}
			}
			_, _, wide = m.widerRoute(pfx("10.1.2.0/24"))
			return
		}
		f.stick()
		m.Set(&Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("192.0.2.1"), Ifindex: 1})
		if fib, wide := see(); fib || wide {
			t.Errorf("%s: a route on its way: in the FIB %v, guards may go %v", name, fib, wide)
		}
		f.release()
		m.flushFIB()
		if fib, wide := see(); !fib || !wide {
			t.Errorf("%s: a route in the kernel: in the FIB %v, guards may go %v", name, fib, wide)
		}
		m.Close()
	}
}

// "bgp suppress-fib-pending" holds a route back until the kernel has it, and takes it back when
// the kernel refuses it in the end.
func TestRIBPendingForBGP(t *testing.T) {
	f := newKernelModel(t)
	f.refuse = func(r *Route) bool { return r.Metric == 7 }
	m := newMainRIB(newLateFIB(f))
	m.quietFIB = true
	testConnected(m, "192.0.2.0/24")
	m.TrackFIB(true)
	good, bad := pfx("10.1.0.0/16"), pfx("10.2.0.0/16")
	f.stick()
	m.Set(&Route{Prefix: good, Proto: "bgp", Distance: 20, NextHop: ip("192.0.2.1"), Ifindex: 1})
	m.Set(&Route{Prefix: bad, Proto: "bgp", Distance: 20, NextHop: ip("192.0.2.1"), Ifindex: 1, Metric: 7})
	if a, b := m.FIBState(good), m.FIBState(bad); a != fibPending || b != fibPending {
		t.Fatalf("states %v %v while the kernel is stuck", a, b)
	}
	m.takeFIBChanges()
	f.release()
	seen := map[netip.Prefix]bool{}
	eventually(t, 10*time.Second, "the end of both writes", func() bool {
		for _, p := range m.takeFIBChanges() {
			seen[p] = true
		}
		return seen[good] && seen[bad] && m.FIBState(good) == fibOK && m.FIBState(bad) == fibFailed
	})
}

// The sweep after a graceful restart leaves a route alone that this process has ordered, also
// while the kernel has not carried that out: it still forwards.
func TestRIBPendingIsNotSwept(t *testing.T) {
	f := newKernelModel(t)
	l := newLateFIB(f)
	l.table = 4242
	m := newMainRIB(l)
	testConnected(m, "192.0.2.0/24")
	p, q := pfx("10.1.0.0/16"), pfx("10.2.0.0/16")
	g := &grRestart{stale: map[grKey]bool{{4242, p}: true, {4242, q}: true}}
	old := grNote.Swap(g)
	defer grNote.Store(old)
	f.stick()
	m.Set(&Route{Prefix: p, Proto: "bgp", Distance: 20, NextHop: ip("192.0.2.1"), Ifindex: 1})
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stale[grKey{4242, p}] || !g.stale[grKey{4242, q}] {
		t.Errorf("to be swept: %v, want only %s", g.stale, q)
	}
}

// A failure switches to the backup at once in the RIB, and in the kernel when that goes on;
// interfaces that change meanwhile disturb nothing.
func TestRIBSwitchoverWithStuckKernel(t *testing.T) {
	f := newKernelModel(t)
	m := newMainRIB(newLateFIB(f))
	m.Set(&Route{Prefix: pfx("192.0.2.0/24"), Proto: "connected", Ifindex: 3})
	m.Set(&Route{Prefix: pfx("198.51.100.0/24"), Proto: "connected", Ifindex: 4})
	for i := 0; i < 1000; i++ {
		m.Set(&Route{Prefix: benchPrefix(i), Proto: "ospf", Distance: 110, NextHop: ip("192.0.2.1"), Ifindex: 3, repair: true,
			Backup: &Route{Prefix: benchPrefix(i), Proto: "ospf", Distance: 110, NextHop: ip("198.51.100.1"), Ifindex: 4}})
	}
	f.stick()
	start := time.Now()
	n := m.FailLink(3, true)
	m.InterfacesChanged(map[int]bool{3: true, 4: true})
	if d := time.Since(start); n != 1000 || d > 5*time.Second {
		t.Errorf("%d routes switched in %v", n, d)
	}
	f.release()
	m.flushFIB()
	for i := 0; i < 1000; i++ {
		if r := f.get(benchPrefix(i)); r == nil || r.Ifindex != 4 {
			t.Fatalf("the kernel has %+v", r)
		}
	}
}

// VPP does not keep a route that the kernel refuses in the end.
func TestVPPLateRefusal(t *testing.T) {
	f := newKernelModel(t)
	f.refuse = func(*Route) bool { return true }
	dp := newVPPDP()
	dp.configure([]string{"eth1"})
	m := newMainRIB(&vppTeeFIB{inner: newLateFIB(f), dp: dp})
	m.quietFIB = true
	testConnected(m, "192.0.2.0/24")
	p := pfx("10.1.0.0/16")
	wanted := func() bool {
		dp.mu.Lock()
		defer dp.mu.Unlock()
		for k, w := range dp.routes {
			if k.Prefix == p && w != nil {
				return true
			}
		}
		return false
	}
	f.stick()
	m.Set(&Route{Prefix: p, Proto: "static", Distance: 1, NextHop: ip("192.0.2.1"), Ifindex: 1})
	if !wanted() {
		t.Fatal("VPP does not get the route")
	}
	f.release()
	eventually(t, 10*time.Second, "the route out of VPP", func() bool { return !wanted() })
}

// A device goes after the routes through it, and comes before them, also when the kernel takes
// its time.
func TestUnitsWaitForRoutes(t *testing.T) {
	f := newKernelModel(t)
	m := newMainRIB(newLateFIB(f))
	testConnected(m, "192.0.2.0/24")
	p := pfx("10.1.0.0/16")
	r := &Router{mrib: m}
	var early atomic.Bool
	on := func(c *Config) any { // both units are there while there is a host name
		if c == nil || c.Hostname == "" {
			return nil
		}
		return c.Hostname
	}
	rec := newReconciler(func(_, _ *Config) []*unit {
		return []*unit{
			{name: "device", spec: on, start: func(*Config) error { return nil }, stop: func() {
				if f.get(p) != nil {
					early.Store(true)
				}
			}},
			{name: "routes", spec: on, start: func(*Config) error {
				m.Set(&Route{Prefix: p, Proto: "static", Distance: 1, NextHop: ip("192.0.2.1"), Ifindex: 1})
				return nil
			}, stop: func() { m.Delete("static", p) }},
		}
	})
	rec.settle = r.flushFIBs
	change := func(from, to *Config, want bool) {
		t.Helper()
		f.stick()
		done := make(chan error, 1)
		go func() { _, err := rec.apply(from, to); done <- err }()
		select {
		case <-done:
			t.Error("the change is over before the kernel has done it")
		case <-time.After(100 * time.Millisecond):
		}
		f.release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := f.get(p) != nil; got != want {
			t.Errorf("route in the kernel: %v, want %v", got, want)
		}
	}
	with, without := &Config{Hostname: "a"}, &Config{}
	change(without, with, true)
	change(with, without, false)
	if early.Load() {
		t.Error("the device went before the route through it")
	}
	change(without, with, true)
	rec.close()
	if early.Load() || f.get(p) != nil {
		t.Error("closing: the device went before the route through it")
	}
}

// stuckVPP takes its time for a batch.
type stuckVPP struct {
	vppClient
	k *stall
}

func (s stuckVPP) Batch(ops []vppOp) []error { s.k.wait(); return s.vppClient.Batch(ops) }

// A route leaves VPP before the kernel, and the RIB does not wait for either: VPP may have a
// whole table to write first.
func TestRIBDoesNotWaitForVPP(t *testing.T) {
	d, f, log := vppRig(t)
	k := newStall(t)
	if err := d.connect(stuckVPP{f, k}); err != nil {
		t.Fatal(err)
	}
	m := newMainRIB(&vppTeeFIB{inner: newLateFIB(orderFIB{log}), dp: d})
	m.Set(&Route{Prefix: pfx("10.1.0.0/24"), Proto: "connected", Ifindex: 5})
	r := rt("10.5.0.0/16", "10.1.0.2", 5)
	r.Proto, r.Distance = "static", 1
	m.Set(r)
	d.sync()
	logMu.Lock()
	*log = nil
	logMu.Unlock()
	k.stick()
	done := make(chan struct{})
	go func() { m.Delete("static", r.Prefix); m.Selected(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the RIB waits for VPP")
	}
	logMu.Lock()
	if len(*log) != 0 {
		t.Errorf("before VPP has done it: %q", *log)
	}
	logMu.Unlock()
	k.release()
	m.flushFIB()
	logMu.Lock()
	defer logMu.Unlock()
	if want := []string{"vpp route del 0 10.5.0.0/16", "kernel delete 10.5.0.0/16"}; !slices.Equal(*log, want) {
		t.Errorf("order %q, want %q", *log, want)
	}
}

// A route that goes while VPP is still being told of it does not stay in VPP.
func TestVPPRouteGoesWhileWritten(t *testing.T) {
	d, f, log := vppRig(t)
	k := newStall(t)
	if err := d.connect(stuckVPP{f, k}); err != nil {
		t.Fatal(err)
	}
	m := newMainRIB(&vppTeeFIB{inner: newLateFIB(orderFIB{log}), dp: d})
	m.Set(&Route{Prefix: pfx("10.1.0.0/24"), Proto: "connected", Ifindex: 5})
	d.sync()
	n := k.asked.Load()
	k.stick()
	r := rt("10.5.0.0/16", "10.1.0.2", 5)
	r.Proto, r.Distance = "static", 1
	m.Set(r)
	eventually(t, 10*time.Second, "the route on its way", func() bool { return k.asked.Load() > n })
	m.Delete("static", r.Prefix)
	k.release()
	m.flushFIB()
	d.sync()
	if f.route(0, "10.5.0.0/16") != nil {
		t.Error("VPP still has the route")
	}
}

// orderedKernel remembers in which order the kernel got its routes.
type orderedKernel struct {
	*kernelModel
	mu  sync.Mutex
	got []netip.Prefix
}

func (f *orderedKernel) Replace(r *Route) error {
	f.wait()
	f.mu.Lock()
	f.got = append(f.got, r.Prefix)
	f.mu.Unlock()
	return f.kernelModel.Replace(r)
}

// A link fails while a large table is on its way to the kernel: the routes in use switch before
// the new ones are written, also behind the wrappers of VPP and of a VRF. A new discard route
// goes before the wider routes that change after it.
func TestRIBSwitchoverGoesBeforeNewRoutes(t *testing.T) {
	for name, wrap := range map[string]func(FIB) FIB{
		"kernel": func(f FIB) FIB { return f },
		"vpp":    func(f FIB) FIB { return &vppTeeFIB{inner: f, dp: newVPPDP()} },
		"vrf":    func(f FIB) FIB { return &vrfFIB{inner: f, name: "red"} },
	} {
		t.Run(name, func(t *testing.T) {
			f := &orderedKernel{kernelModel: newKernelModel(t)}
			m := newMainRIB(wrap(newLateFIB(f)))
			defer m.Close()
			m.Set(&Route{Prefix: pfx("192.0.2.0/24"), Proto: "connected", Ifindex: 1})
			m.Set(&Route{Prefix: pfx("198.51.100.0/24"), Proto: "connected", Ifindex: 2})
			const used, fresh = 50, 1000
			for i := 0; i < used; i++ {
				p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i), 0}), 24)
				m.Set(&Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("192.0.2.2"), Ifindex: 1, repair: true,
					Backup: &Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("198.51.100.2"), Ifindex: 2}})
			}
			m.flushFIB()
			f.mu.Lock()
			f.got = nil
			f.mu.Unlock()
			f.stick()
			for i := 0; i < fresh; i++ {
				m.Set(&Route{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 0}), 24), Proto: "ospf", Distance: 110, NextHop: ip("198.51.100.2"), Ifindex: 2})
			}
			guard := pfx("10.1.0.128/25")
			m.Set(&Route{Prefix: guard, Proto: "static", Distance: 1, Type: "blackhole"})
			if n := m.FailLink(1, true); n != used {
				t.Fatalf("%d routes switched, want %d", n, used)
			}
			f.release()
			m.flushFIB()
			f.mu.Lock()
			defer f.mu.Unlock()
			last := -1
			for i, p := range f.got {
				if p.Addr().As4()[0] == 10 {
					if last < 0 || p == guard {
						if (last < 0) != (p == guard) {
							t.Error("the discard route does not come before the routes that change after it")
						}
					}
					last = i
				}
			}
			// one new route under way, and one after each lateAhead urgent ones
			if most := used + used/lateAhead + 3; last < 0 || last > most {
				t.Errorf("the last route in use was write %d, want at most %d", last, most)
			}
			if len(f.got) != used+fresh+1 {
				t.Errorf("%d writes, want %d", len(f.got), used+fresh+1)
			}
		})
	}
}
