package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func init() { fibSettle = 20 * time.Millisecond }

// kernelFIB is a FIB that behaves like the kernel where it matters here: it refuses
// routes through an interface that is down, and it can lose routes by itself.
type kernelFIB struct {
	routes map[netip.Prefix]Route
	down   map[int]bool
	writes int
}

func newKernelFIB() *kernelFIB {
	return &kernelFIB{routes: map[netip.Prefix]Route{}, down: map[int]bool{}}
}

func (f *kernelFIB) Replace(r *Route) error {
	for _, h := range r.paths() {
		if f.down[h.Ifindex] {
			return errors.New("network is down")
		}
	}
	f.routes[r.Prefix] = *r
	f.writes++
	return nil
}
func (f *kernelFIB) Delete(r *Route) error         { delete(f.routes, r.Prefix); return nil }
func (f *kernelFIB) kernelTable() (uint32, uint32) { return rtTableMain, 4242 }

// linkDown is what Linux does when an interface goes down: routes through it vanish.
func (f *kernelFIB) linkDown(idx int) {
	f.down[idx] = true
	for p, r := range f.routes {
		for _, h := range r.paths() {
			if h.Ifindex == idx {
				delete(f.routes, p)
			}
		}
	}
}

func TestParseKernelEvent(t *testing.T) {
	for _, c := range []struct {
		p     string
		table uint32
		proto string
	}{{"10.1.0.0/16", rtTableMain, "bgp"}, {"0.0.0.0/0", rtTableMain, "static"}, {"2001:db8:1::/48", 1000, "ospf"}, {"192.0.2.1/32", 77, "isis"}} {
		r := &Route{Prefix: pfx(c.p), NextHop: ip("10.0.0.1"), Proto: c.proto}
		body := routeMsg(rtmDelRoute, r, c.table)
		body[7] = rtnUnicast // the kernel's notification says what the route was
		ev, ok := parseKernelEvent(rtmDelRoute, body)
		if !ok || ev.kind != kevRouteGone || ev.prefix != pfx(c.p) || ev.table != c.table || ev.proto != routeProto(c.proto) {
			t.Errorf("%s: %+v %v", c.p, ev, ok)
		}
	}
	link := make([]byte, 16)
	binary.NativeEndian.PutUint32(link[4:], 7)
	binary.NativeEndian.PutUint32(link[8:], iffUp|0x40)
	if ev, ok := parseKernelEvent(rtmNewLink, link); !ok || ev.kind != kevLink || ev.ifindex != 7 || !ev.up || ev.gone {
		t.Errorf("link up: %+v %v", ev, ok)
	}
	binary.NativeEndian.PutUint32(link[8:], 0x40)
	if ev, ok := parseKernelEvent(rtmNewLink, link); !ok || ev.up {
		t.Errorf("link down: %+v %v", ev, ok)
	}
	if ev, ok := parseKernelEvent(rtmDelLink, link); !ok || !ev.gone || ev.up {
		t.Errorf("link deleted: %+v %v", ev, ok)
	}
	addr := []byte{afINET, 24, 0, 0, 9, 0, 0, 0}
	binary.NativeEndian.PutUint32(addr[4:], 9)
	if ev, ok := parseKernelEvent(rtmDelAddr, addr); !ok || ev.kind != kevAddr || ev.ifindex != 9 {
		t.Errorf("address: %+v %v", ev, ok)
	}
	// not acted on, or cut short: no event and no panic
	for name, c := range map[string]struct {
		typ uint16
		b   []byte
	}{
		"new route":       {rtmNewRoute, routeMsg(rtmNewRoute, &Route{Prefix: pfx("10.0.0.0/8"), NextHop: ip("10.0.0.1")}, rtTableMain)},
		"mpls route":      {rtmDelRoute, []byte{afMPLS, 20, 0, 0, 254, 4, 0, rtnUnicast, 0, 0, 0, 0}},
		"short route":     {rtmDelRoute, []byte{afINET, 8, 0}},
		"prefix too long": {rtmDelRoute, []byte{afINET, 40, 0, 0, 254, 4, 0, rtnUnicast, 0, 0, 0, 0}},
		"bad attribute":   {rtmDelRoute, []byte{afINET, 8, 0, 0, 254, 4, 0, rtnUnicast, 0, 0, 0, 0, 99, 0, 1, 0}},
		"short link":      {rtmNewLink, make([]byte, 8)},
		"short address":   {rtmNewAddr, []byte{afINET, 24}},
	} {
		if ev, ok := parseKernelEvent(c.typ, c.b); ok {
			t.Errorf("%s: accepted as %+v", name, ev)
		}
	}
}

// The kernel reports a deleted route: one the RIB had installed is written again,
// anything else is left alone.
func TestRIBKernelLostRoute(t *testing.T) {
	fib := newKernelFIB()
	m := newMainRIB(fib)
	p := pfx("10.1.0.0/16")
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.5.2"), Ifindex: 5, Proto: "ospf", Distance: distOSPF})
	delete(fib.routes, p) // ip route del
	if m.KernelLost(p, routeProto("bgp")) {
		t.Fatal("a route of another protocol was taken for ours")
	}
	if !m.KernelLost(p, routeProto("ospf")) {
		t.Fatal("the lost route was not recognised")
	}
	if _, ok := fib.routes[p]; !ok {
		t.Fatal("the route was not written again")
	}
	if m.KernelLost(pfx("10.2.0.0/16"), routeProto("ospf")) {
		t.Fatal("a prefix the RIB does not have")
	}
	m.Delete("ospf", p) // our own deletion, reported afterwards
	if m.KernelLost(p, routeProto("ospf")) || len(fib.routes) != 0 {
		t.Fatalf("a route we removed was put back: %v", fib.routes)
	}
}

// An interface goes down and comes back. The kernel drops the routes through it and
// refuses them while it is down; afterwards they are all back, also the one whose
// gateway is on the interface's subnet without naming the interface.
func TestRIBInterfaceBounce(t *testing.T) {
	fib := newKernelFIB()
	m := newMainRIB(fib)
	m.Set(&Route{Prefix: pfx("10.0.5.0/24"), Proto: "connected", Ifindex: 5})
	viaIf, viaGW, other := pfx("10.1.0.0/16"), pfx("10.2.0.0/16"), pfx("10.3.0.0/16")
	m.Set(&Route{Prefix: viaIf, NextHop: ip("10.0.5.2"), Ifindex: 5, Proto: "ospf", Distance: distOSPF})
	m.Set(&Route{Prefix: viaGW, NextHop: ip("10.0.5.9"), Proto: "static", Distance: 1})
	m.Set(&Route{Prefix: other, NextHop: ip("10.0.6.2"), Ifindex: 6, Proto: "ospf", Distance: distOSPF})
	if len(fib.routes) != 3 {
		t.Fatalf("installed %v", fib.routes)
	}

	fib.linkDown(5)
	delete(fib.routes, viaGW) // the kernel resolved its gateway through interface 5
	fib.down[0] = true        // and refuses a gateway it cannot reach
	before := fib.writes
	written, refused := m.InterfacesChanged(map[int]bool{5: true})
	if written != 0 || refused != 2 || fib.writes != before {
		t.Fatalf("down: %d written, %d refused", written, refused)
	}
	for _, e := range m.All() {
		if (e.Prefix == viaIf || e.Prefix == viaGW) && e.FIB {
			t.Errorf("%s is still reported as installed", e.Prefix)
		}
		if e.Prefix == other && !e.FIB {
			t.Errorf("%s, on another interface, was touched", e.Prefix)
		}
	}
	if n, left := m.RetryFailed(); n != 0 || left != 2 {
		t.Fatalf("retry while down: %d installed, %d left", n, left)
	}

	delete(fib.down, 5)
	delete(fib.down, 0)
	if n, left := m.RetryFailed(); n != 2 || left != 0 {
		t.Fatalf("retry after up: %d installed, %d left", n, left)
	}
	if len(fib.routes) != 3 {
		t.Fatalf("after the bounce: %v", fib.routes)
	}
	// a bounce too quick to see the interface down: the routes are simply rewritten
	fib.linkDown(5)
	delete(fib.down, 5)
	if written, refused := m.InterfacesChanged(map[int]bool{5: true}); written != 2 || refused != 0 {
		t.Fatalf("quick bounce: %d written, %d refused", written, refused)
	}
	if _, ok := fib.routes[viaIf]; !ok {
		t.Fatal("route not restored after a quick bounce")
	}
}

// A route the kernel refuses when it is first selected is not given up.
func TestRIBRetriesRefusedInstall(t *testing.T) {
	fib := newKernelFIB()
	m := newMainRIB(fib)
	fib.down[8] = true // the interface is not up yet
	p := pfx("10.4.0.0/16")
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.8.2"), Ifindex: 8, Proto: "isis", Distance: distISIS})
	if m.Installed(p) {
		t.Fatal("installed through a down interface")
	}
	delete(fib.down, 8)
	if n, left := m.RetryFailed(); n != 1 || left != 0 || !m.Installed(p) {
		t.Fatalf("%d installed, %d left", n, left)
	}
	// withdrawn while refused: nothing to retry, nothing appears later
	fib.down[8] = true
	q := pfx("10.5.0.0/16")
	m.Set(&Route{Prefix: q, NextHop: ip("10.0.8.2"), Ifindex: 8, Proto: "isis", Distance: distISIS})
	m.Delete("isis", q)
	delete(fib.down, 8)
	if n, left := m.RetryFailed(); n != 0 || left != 0 {
		t.Fatalf("a withdrawn route was retried: %d installed, %d left", n, left)
	}
	if _, ok := fib.routes[q]; ok {
		t.Fatal("a withdrawn route was installed")
	}
}

func TestRIBReinstallAll(t *testing.T) {
	fib := newKernelFIB()
	m := newMainRIB(fib)
	for i := 0; i < 1200; i++ { // more than one batch
		m.Set(&Route{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24), NextHop: ip("10.0.5.2"), Ifindex: 5, Proto: "bgp", Distance: distEBGP})
	}
	clear(fib.routes)
	if written, refused := m.ReinstallAll(); written != 1200 || refused != 0 || len(fib.routes) != 1200 {
		t.Fatalf("%d written, %d refused, %d in the kernel", written, refused, len(fib.routes))
	}
}

// The monitor loop, fed the events the kernel would send.
func TestFIBMonitorFollowsKernelEvents(t *testing.T) {
	fib := newKernelFIB()
	r := &Router{mrib: newMainRIB(fib)}
	m := r.mrib
	a, b := pfx("10.1.0.0/16"), pfx("10.2.0.0/16")
	m.Set(&Route{Prefix: a, NextHop: ip("10.0.5.2"), Ifindex: 5, Proto: "ospf", Distance: distOSPF})
	m.Set(&Route{Prefix: b, NextHop: ip("10.0.6.2"), Ifindex: 6, Proto: "ospf", Distance: distOSPF})
	events := make(chan kernelEvent)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.followKernel(ctx, events, nil) }()
	has := func(p netip.Prefix) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, ok := fib.routes[p]
		return ok
	}
	lose := func(p netip.Prefix) {
		m.mu.Lock()
		delete(fib.routes, p)
		m.mu.Unlock()
	}
	gone := func(p netip.Prefix, port uint32) kernelEvent {
		return kernelEvent{kind: kevRouteGone, table: rtTableMain, prefix: p, proto: routeProto("ospf"), port: port}
	}

	// the interfaces as first seen: both up
	events <- kernelEvent{kind: kevLink, ifindex: 5, up: true}
	events <- kernelEvent{kind: kevLink, ifindex: 6, up: true}
	time.Sleep(3 * fibSettle)

	// someone deletes a route by hand
	lose(a)
	events <- gone(a, 999)
	waitFor(t, 2*time.Second, "the deleted route to be installed again", func() bool { return has(a) })
	// the kernel deletes one itself
	lose(a)
	events <- gone(a, 0)
	waitFor(t, 2*time.Second, "the route the kernel dropped", func() bool { return has(a) })
	// our own deletion echoes back and must not bring the route back
	lose(b)
	events <- gone(b, 4242)
	// a route of another table is not ours
	ev := gone(b, 999)
	ev.table = 1000
	events <- ev
	events <- kernelEvent{kind: kevLink, ifindex: 6, up: true} // no change: carrier or statistics
	time.Sleep(3 * fibSettle)
	if has(b) {
		t.Fatal("a route was installed again on our own deletion, another table's, or a link event without a change")
	}

	// interface 6 goes down and up: the kernel dropped its routes without a word
	events <- kernelEvent{kind: kevLink, ifindex: 6, up: false}
	events <- kernelEvent{kind: kevLink, ifindex: 6, up: true}
	waitFor(t, 2*time.Second, "the routes of the bounced interface", func() bool { return has(b) })

	// an address is removed from interface 5
	lose(a)
	events <- kernelEvent{kind: kevAddr, ifindex: 5}
	waitFor(t, 2*time.Second, "the routes after an address change", func() bool { return has(a) })

	// events were lost: everything is written again
	lose(a)
	lose(b)
	events <- kernelEvent{kind: kevOverflow}
	waitFor(t, 2*time.Second, "every route after lost events", func() bool { return has(a) && has(b) })

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// opsFIB records the kernel operations, in order.
type opsFIB struct {
	kernelFIB
	ops []string
}

func (f *opsFIB) Replace(r *Route) error {
	f.ops = append(f.ops, "replace "+r.Proto)
	return f.kernelFIB.Replace(r)
}
func (f *opsFIB) Delete(r *Route) error {
	f.ops = append(f.ops, "delete "+r.Proto)
	return f.kernelFIB.Delete(r)
}

// A prefix that moves to another protocol is replaced in place: deleting it first
// would leave a moment with no route. If the replace fails, the old protocol's route
// is not left behind in the kernel.
func TestFIBProtocolChangeReplacesInPlace(t *testing.T) {
	fib := &opsFIB{kernelFIB: *newKernelFIB()}
	m := newMainRIB(fib)
	p := pfx("10.1.0.0/16")
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.5.2"), Ifindex: 5, Proto: "ospf", Distance: distOSPF})
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.5.3"), Ifindex: 5, Proto: "static", Distance: 1})
	if got := strings.Join(fib.ops, ", "); got != "replace ospf, replace static" {
		t.Fatal(got)
	}
	if r := fib.routes[p]; r.Proto != "static" {
		t.Fatalf("kernel has %+v", r)
	}
	fib.ops = nil
	fib.down[6] = true
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.6.2"), Ifindex: 6, Proto: "isis", Distance: 0})
	if got := strings.Join(fib.ops, ", "); got != "replace isis, delete static" {
		t.Fatal(got)
	}
	if _, ok := fib.routes[p]; ok || m.Installed(p) {
		t.Fatal("the static route stayed in the kernel")
	}
}

// The router never hands the RIB the kernel FIB itself: main.go puts the VPP tee in
// front of it, and a VRF's table is a vrfFIB around a tee. The monitor must still see
// the kernel table through both, or a route deleted behind the router's back is never
// written again (found by lab/frr-flap/loopback.sh).
func TestFIBMonitorSeesKernelTableThroughWrappers(t *testing.T) {
	for _, c := range []struct {
		name string
		wrap func(FIB) FIB
	}{
		{"tee", func(k FIB) FIB { return &vppTeeFIB{inner: k, dp: newVPPDP()} }},
		{"vrf around tee", func(k FIB) FIB { return &vrfFIB{inner: &vppTeeFIB{inner: k, dp: newVPPDP(), table: 1001}} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			fib := newKernelFIB()
			r := &Router{mrib: newMainRIB(c.wrap(fib))}
			m := r.mrib
			if table, port, ok := m.kernelTable(); !ok || table != rtTableMain || port != 4242 {
				t.Fatalf("kernelTable = %d, %d, %v; want the kernel FIB's %d, 4242", table, port, ok, rtTableMain)
			}
			a := pfx("10.1.0.0/16")
			m.Set(&Route{Prefix: a, NextHop: ip("10.0.5.2"), Ifindex: 5, Proto: "static", Distance: 1})
			events := make(chan kernelEvent)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- r.followKernel(ctx, events, nil) }()
			m.mu.Lock()
			delete(fib.routes, a)
			m.mu.Unlock()
			events <- kernelEvent{kind: kevRouteGone, table: rtTableMain, prefix: a, proto: routeProto("static"), port: 999}
			waitFor(t, 2*time.Second, "the deleted route to be installed again", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				_, ok := fib.routes[a]
				return ok
			})
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A VRF that takes over the table of a removed one must not take that one's deletions, which the
// monitor reads after the change, for a loss of its own routes.
func TestFIBOwnersForeign(t *testing.T) {
	var w fibWriters
	w.opened(1004, 700) // the VRF that goes
	early := time.Now()
	time.Sleep(time.Millisecond)
	w.opened(1004, 800) // the one that takes its table
	late := time.Now().Add(time.Millisecond)
	for _, c := range []struct {
		name string
		ev   kernelEvent
		want bool
	}{
		{"the old VRF's own deletion", kernelEvent{table: 1004, port: 700, at: late}, false},
		{"the kernel's, when the old device went", kernelEvent{table: 1004, at: early}, false},
		{"an operator's, before the change", kernelEvent{table: 1004, port: 999, at: early}, false},
		{"the kernel's, after the change", kernelEvent{table: 1004, at: late}, true},
		{"an operator's, after the change", kernelEvent{table: 1004, port: 999, at: late}, true},
		{"in a table without a writer", kernelEvent{table: 1005, port: 999, at: early}, true},
	} {
		if got := w.foreign(c.ev); got != c.want {
			t.Errorf("%s: foreign = %v, want %v", c.name, got, c.want)
		}
	}
}
