package main

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// Kept kernel routes that wait for a path after a restart (bgp_grhold.go).

// grKernel is the kernel's routing tables, over several processes.
type grKernel struct {
	mu     sync.Mutex
	routes map[grKey]*Route
	gone   []grKey // every moment without a route that was there
}

func newGRKernel() *grKernel { return &grKernel{routes: map[grKey]*Route{}} }

func (k *grKernel) del(x grKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.routes[x] != nil {
		k.gone = append(k.gone, x)
	}
	delete(k.routes, x)
	return nil
}

func (k *grKernel) get(x grKey) *Route {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.routes[x]
}

func (k *grKernel) wasGone(x grKey) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Contains(k.gone, x)
}

// dump is what the next process reads, through the real messages.
func (k *grKernel) dump(tables ...uint32) (ks []grKey, old map[grKey]*grOld) {
	old = map[grKey]*grOld{}
	for _, x := range slices.Collect(maps.Keys(k.routes)) {
		d := routeMsg(rtmNewRoute, k.routes[x], x.Table)
		if y, ok := parseGRRoute(d, tables); ok {
			ks, old[y] = append(ks, y), parseGROld(d)
		}
	}
	return ks, old
}

// table is the FIB of one table.
func (k *grKernel) table(t uint32) FIB { return &grTable{k, t} }

type grTable struct {
	k *grKernel
	t uint32
}

func (f *grTable) kernelTable() (uint32, uint32) { return f.t, 1 }

func (f *grTable) Replace(r *Route) error {
	noteKernelWrite(f.t, r.Prefix)
	f.k.mu.Lock()
	defer f.k.mu.Unlock()
	f.k.routes[grKey{f.t, r.Prefix}] = r
	return nil
}

func (f *grTable) Delete(r *Route) error {
	noteKernelWrite(f.t, r.Prefix)
	return f.k.del(grKey{f.t, r.Prefix})
}

// grHoldRig is a PE that has restarted: one VRF, one other PE behind a P router.
type grHoldRig struct {
	*vrfRig
	t      *testing.T
	k      *grKernel
	table  uint32
	g      *grRestart
	mu     sync.Mutex
	labels map[netip.Prefix]uint32
}

const grPLabel = 777 // what the P router wants for the other PE

func newGRHoldRig(t *testing.T, left map[string]*Route) *grHoldRig {
	t.Helper()
	r := &grHoldRig{vrfRig: newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}}, &PolicyConfig{}),
		t: t, k: newGRKernel(), labels: map[netip.Prefix]uint32{}}
	r.table = r.v.p.table
	r.global.mrib = newMainRIB(r.k.table(rtTableMain))
	r.v.mrib = newMainRIB(&vrfFIB{inner: r.k.table(r.table), global: r.global.mrib, mpls: true, name: "red"})
	r.v.bgp.mrib = r.v.mrib
	r.global.mrib.SetLabeler(func(fec netip.Prefix, _ netip.Addr) (uint32, bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		l, ok := r.labels[fec]
		return l, ok
	})
	testConnected(r.global.mrib, "10.0.1.0/24")
	r.global.mrib.Set(&Route{Prefix: pfx("2.2.2.2/32"), NextHop: ip("10.0.1.2"), Ifindex: 900, Proto: "ospf", Distance: 110})
	for p, x := range left {
		x.Prefix, x.Proto, x.Onlink = pfx(p), "bgp", true
		r.k.routes[grKey{r.table, x.Prefix}] = x
	}
	ks, old := r.k.dump(rtTableMain, r.table)
	r.g = newGRRestart(&Config{BGP: &BGPConfig{GracefulRestart: true}}, true, ks, r.k.del)
	r.g.old = old
	grNote.Store(r.g)
	r.g.join(r.global)
	r.g.join(r.v.bgp)
	t.Cleanup(func() { r.g.stop(false) })
	return r
}

// grLeft is a route of the previous process with a transport and a VPN label.
func grLeft(label uint32) *Route {
	return &Route{NextHop: ip("10.0.1.2"), Ifindex: 900, Labels: []uint32{grPLabel, label}}
}

func (r *grHoldRig) key(p string) grKey { return grKey{r.table, pfx(p)} }

func (r *grHoldRig) vpn(p string) nlri {
	return nlri{Fam: famVPNv4, RD: rdIP(ip("2.2.2.2"), 1), Prefix: pfx(p)}
}

func (r *grHoldRig) announce(p string, label uint32) {
	r.global.mu.Lock()
	r.global.addPath(r.pe, r.vpn(p), peAttrs("65000:100"), mplsLabelField(label, true))
	r.global.mu.Unlock()
}

func (r *grHoldRig) withdraw(p string) {
	r.global.mu.Lock()
	r.global.withdrawPath(r.pe, r.vpn(p))
	r.global.mu.Unlock()
}

// converge has every neighbor's End-of-RIB arrive.
func (r *grHoldRig) converge() {
	r.t.Helper()
	r.g.seal()
	for _, b := range []*BGP{r.global, r.v.bgp} {
		b.mu.Lock()
		b.grEndLocked()
		b.mu.Unlock()
	}
	waitFor(r.t, 5*time.Second, "convergence", func() bool { return r.g.status().Converged })
}

// label has LDP learn the label of the other PE, and the VRFs hear of it.
func (r *grHoldRig) label(l uint32) {
	r.mu.Lock()
	r.labels[pfx("2.2.2.2/32")] = l
	r.mu.Unlock()
	r.global.mrib.Relabel()
	r.v.mrib.ResyncMPLS()
}

func (r *grHoldRig) has(p string) bool { return r.k.get(r.key(p)) != nil }

// LDP is later than BGP: routes that are still announced stay, the others go.
func TestGRHoldUntilLabel(t *testing.T) {
	r := newGRHoldRig(t, map[string]*Route{"10.1.0.0/16": grLeft(200), "10.2.0.0/16": grLeft(201), "10.3.0.0/16": grLeft(300), "10.4.0.0/16": grLeft(202)})
	r.announce("10.1.0.0/16", 200)
	r.announce("10.3.0.0/16", 301) // the other PE has another label for it now
	r.announce("10.4.0.0/16", 202)
	r.m.drain()
	r.converge()
	if r.has("10.2.0.0/16") || r.has("10.3.0.0/16") {
		t.Error("a route that nobody announces, or with a wrong VPN label, was kept")
	}
	if !r.has("10.1.0.0/16") || !r.has("10.4.0.0/16") {
		t.Fatal("a route that only waits for LDP was deleted")
	}
	if st := r.g.status(); st.WaitingForPath != 2 || st.Swept != 2 || !st.Converged {
		t.Errorf("status %+v", st)
	}
	r.withdraw("10.4.0.0/16")
	r.m.drain()
	waitFor(t, 2*time.Second, "the withdrawn route to go", func() bool { return !r.has("10.4.0.0/16") })
	if !r.has("10.1.0.0/16") {
		t.Fatal("the other route went with it")
	}
	r.label(888)
	if x := r.k.get(r.key("10.1.0.0/16")); x == nil || !slices.Equal(x.Labels, []uint32{888, 200}) || r.k.wasGone(r.key("10.1.0.0/16")) {
		t.Fatalf("route %+v after the label, gone in between: %v", x, r.k.wasGone(r.key("10.1.0.0/16")))
	}
	waitFor(t, 2*time.Second, "the end", func() bool { return grNote.Load() != r.g && !r.g.holds() })
	if st := r.g.status(); st.WaitingForPath != 0 || st.Swept != 3 {
		t.Errorf("status %+v", st)
	}
	// the label goes again: the route follows at once, as without a restart
	r.mu.Lock()
	clear(r.labels)
	r.mu.Unlock()
	r.v.mrib.ResyncMPLS()
	if r.has("10.1.0.0/16") {
		t.Error("the route stays without a label")
	}
}

// The VPN label changes while the route waits: packets with the old one could come out in
// another VRF.
func TestGRHoldServiceLabelChanges(t *testing.T) {
	r := newGRHoldRig(t, map[string]*Route{"10.1.0.0/16": grLeft(200)})
	r.announce("10.1.0.0/16", 200)
	r.m.drain()
	r.converge()
	if !r.has("10.1.0.0/16") {
		t.Fatal("not kept")
	}
	r.announce("10.1.0.0/16", 222)
	r.m.drain()
	waitFor(t, 2*time.Second, "the route with the old label to go", func() bool { return !r.has("10.1.0.0/16") })
}

// The neighbor never returns: select-defer-time ends it.
func TestGRHoldExpires(t *testing.T) {
	r := newGRHoldRig(t, map[string]*Route{"10.1.0.0/16": grLeft(200)})
	r.announce("10.1.0.0/16", 200)
	r.m.drain()
	r.converge()
	if !r.has("10.1.0.0/16") {
		t.Fatal("not kept")
	}
	r.g.timer.Reset(30 * time.Millisecond)
	waitFor(t, 2*time.Second, "the end", func() bool { return !r.has("10.1.0.0/16") })
	if grNote.Load() == r.g || r.g.holds() {
		t.Error("still waiting")
	}
	// and nothing is kept when the time is over about when the End-of-RIB comes
	r = newGRHoldRig(t, map[string]*Route{"10.1.0.0/16": grLeft(200)})
	r.announce("10.1.0.0/16", 200)
	r.m.drain()
	r.g.seal()
	r.g.timer.Reset(time.Millisecond)
	// the timer fires before, during or just after the convergence
	waitFor(t, 2*time.Second, "the sweep", func() bool { return r.g.status().Converged && !r.has("10.1.0.0/16") && !r.g.holds() })
}

// The End-of-RIB comes before the VRFs have taken the routes that came with it.
func TestGRSweepWaitsForTheVRFs(t *testing.T) {
	r := newGRHoldRig(t, map[string]*Route{"10.1.0.0/16": grLeft(200)})
	r.label(888)
	r.g.vrfs.Store(r.m)
	r.announce("10.1.0.0/16", 200)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, func() { _ = r.m.Run(ctx) })
	r.converge()
	if r.k.wasGone(r.key("10.1.0.0/16")) || !r.has("10.1.0.0/16") {
		t.Fatal("deleted while the route was on its way to the VRF")
	}
	waitFor(t, 2*time.Second, "the route", func() bool {
		return slices.Equal(r.k.get(r.key("10.1.0.0/16")).Labels, []uint32{888, 200})
	})
}

// A route of the default table whose next hop the IGP does not know yet.
func TestGRHoldNextHopLate(t *testing.T) {
	r := newGRHoldRig(t, nil)
	p, other := grKey{rtTableMain, pfx("10.8.0.0/16")}, grKey{rtTableMain, pfx("10.9.0.0/16")}
	for _, k := range []grKey{p, other} {
		r.k.routes[k] = &Route{Prefix: k.Prefix, NextHop: ip("10.0.1.2"), Ifindex: 900, Proto: "bgp"}
		r.g.stale[k], r.g.old[k] = true, &grOld{labels: []uint32{grNoLabel}}
	}
	r.global.nhTrack = true
	a := peAttrs()
	a.NextHop = ip("3.3.3.3")
	r.global.mu.Lock()
	r.global.addPath(r.pe, prefixNLRI(p.Prefix), a, nil)
	r.global.addPath(r.pe, prefixNLRI(other.Prefix), a, nil)
	r.global.mu.Unlock()
	r.converge()
	if r.k.get(p) == nil || r.k.get(other) == nil {
		t.Fatal("deleted although only the way to the next hop is missing")
	}
	r.global.mu.Lock()
	r.global.withdrawPath(r.pe, prefixNLRI(other.Prefix)) // it was not usable before either
	r.global.mu.Unlock()
	waitFor(t, 2*time.Second, "the withdrawn route to go", func() bool { return r.k.get(other) == nil })
	r.global.mrib.Set(&Route{Prefix: pfx("3.3.3.3/32"), NextHop: ip("10.0.1.3"), Ifindex: 900, Proto: "ospf", Distance: 110})
	r.global.nextHopScan()
	if x := r.k.get(p); x == nil || x.NextHop != ip("10.0.1.3") || r.k.wasGone(p) {
		t.Fatalf("route %+v", x)
	}
}

// Labeled unicast behind another router, and SRv6 without its IGP.
func TestGRHoldOtherTransports(t *testing.T) {
	r := newGRHoldRig(t, nil)
	lu, sid := pfx("10.8.0.0/16"), ip("2001:db8:f::1")
	for _, l := range []uint32{55, 56} { // the label that the old route leads to
		r := newGRHoldRig(t, nil)
		k := grKey{rtTableMain, lu}
		r.g.stale[k] = true
		r.g.old = map[grKey]*grOld{k: {labels: []uint32{l}}}
		r.global.mrib.Set(&Route{Prefix: lu, NextHop: ip("2.2.2.2"), Proto: "bgp", Distance: 200, lu: true, Labels: []uint32{55}})
		waits, _ := r.global.mrib.awaitsPath(lu, r.g.old[k])
		if want := l == 55; waits != want || r.g.isStale(k) != want || r.k.get(k) != nil == want {
			t.Errorf("labeled unicast, old label %d: waits %v", l, waits)
		}
		if l == 55 { // given up: written as without a restart
			r.g.expire()
			waitFor(t, 5*time.Second, "the route", func() bool { x := r.k.get(k); return x != nil && slices.Equal(x.Labels, []uint32{55}) })
		}
	}
	r.v.mrib.Set(&Route{Prefix: lu, NextHop: ip("2001:db8::2"), Proto: "bgp", Distance: 200, Encap: "srv6", SID: sid})
	for s, want := range map[netip.Addr]bool{sid: true, sid.Next(): false} {
		if waits, _ := r.v.mrib.awaitsPath(lu, &grOld{sids: []netip.Addr{s}}); waits != want {
			t.Errorf("SRv6, old SID %s: waits %v", s, waits)
		}
	}
	// another protocol has the prefix now
	r.v.mrib.Set(&Route{Prefix: lu, Type: "blackhole", Proto: "static", Distance: 1})
	if waits, none := r.v.mrib.awaitsPath(lu, nil); waits || none {
		t.Error("waits for a path that is not selected")
	}
	// a kernel without MPLS will never take it
	m := newMainRIB(&vrfFIB{inner: r.k.table(9), global: r.global.mrib})
	m.Set(&Route{Prefix: lu, NextHop: ip("2.2.2.2"), Proto: "bgp", Distance: 200, Encap: "mpls", Labels: []uint32{5}})
	if waits, _ := m.awaitsPath(lu, nil); waits {
		t.Error("waits for a kernel that forwards no labels")
	}
}

// A router that stops for good takes the routes of the process before it along.
func TestGRStopBeforeConvergence(t *testing.T) {
	for _, full := range []bool{false, true} {
		r := newGRHoldRig(t, map[string]*Route{"10.1.0.0/16": grLeft(200)})
		r.g.stop(full)
		if r.has("10.1.0.0/16") == full {
			t.Errorf("full stop %v: the route is there: %v", full, !full == r.has("10.1.0.0/16"))
		}
		if grNote.Load() == r.g {
			t.Error("still followed")
		}
	}
}

func TestParseGROld(t *testing.T) {
	r := &Route{Prefix: pfx("10.1.0.0/16"), Proto: "bgp", NextHop: ip("10.0.1.2"), Ifindex: 3, Labels: []uint32{grPLabel, 200}}
	if o := parseGROld(routeMsg(rtmNewRoute, r, 1001)); !slices.Equal(o.labels, []uint32{200}) {
		t.Errorf("one path: %+v", o)
	}
	r.Alt = []PathNH{{Addr: ip("10.0.1.3"), Ifindex: 3, Labels: []uint32{201}}, {Addr: ip("10.0.1.4"), Ifindex: 3}}
	if o := parseGROld(routeMsg(rtmNewRoute, r, 1001)); !slices.Equal(o.labels, []uint32{200, 201, grNoLabel}) {
		t.Errorf("three paths: %+v", o)
	}
	s := &Route{Prefix: pfx("10.1.0.0/16"), Proto: "bgp", Ifindex: 3, Encap: "srv6", SID: ip("2001:db8:f::1"), SIDSrc: ip("2001:db8::1")}
	if o := parseGROld(routeMsg(rtmNewRoute, s, 1001)); !slices.Equal(o.sids, []netip.Addr{s.SID}) {
		t.Errorf("SRv6: %+v", o)
	}
	for i := range 40 { // nothing makes it panic
		_ = parseGROld(routeMsg(rtmNewRoute, r, 1001)[:i])
	}
}

// A VPN route must not be written without the label of its transport before LDP has started.
func TestAwaitLabels(t *testing.T) {
	r := newGRHoldRig(t, map[string]*Route{"10.1.0.0/16": grLeft(200)})
	r.global.mrib.SetLabeler(nil)
	r.global.mrib.awaitLabels(true)
	r.announce("10.1.0.0/16", 200)
	r.m.drain()
	if x := r.k.get(r.key("10.1.0.0/16")); !slices.Equal(x.Labels, []uint32{grPLabel, 200}) {
		t.Fatalf("written with labels %v before LDP started", x.Labels)
	}
	// LDP does not run after all: the other PE is taken for a neighbor, as configured
	r.global.mrib.awaitLabels(false)
	r.v.mrib.ResyncMPLS()
	if x := r.k.get(r.key("10.1.0.0/16")); !slices.Equal(x.Labels, []uint32{200}) {
		t.Fatalf("labels %v without LDP", x.Labels)
	}
}
