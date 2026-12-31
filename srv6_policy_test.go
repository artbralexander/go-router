package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Segment routing policies over SRv6: the program, the choice of paths, the runtime with a
// kernel of its own, steering, binding SIDs and restarts.

// ---------------------------------------------------------------- the program

func srv6TestIP4(dst string) []byte {
	b := append([]byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}, make([]byte, 28)...)
	b[14], b[17], b[22], b[23] = 0x45, 28, 63, 17
	copy(b[26:], ip("10.1.0.2").AsSlice())
	copy(b[30:], ip(dst).AsSlice())
	return b
}

// srv6Unwrap reads a packet that the program wrote: the SIDs in the order of travel, and
// what is inside.
func srv6Unwrap(t *testing.T, f []byte) (src netip.Addr, segs []string, inner []byte) {
	t.Helper()
	if len(f) < 54 || binary.BigEndian.Uint16(f[12:]) != 0x86dd || f[14]>>4 != 6 || f[21] != srv6PolHopLimit || int(binary.BigEndian.Uint16(f[18:])) != len(f)-54 {
		t.Fatalf("no IPv6 header: %x", f)
	}
	src, _ = netip.AddrFromSlice(f[22:38])
	dst, _ := netip.AddrFromSlice(f[38:54])
	segs = append(segs, dst.String())
	next, rest := f[20], f[54:]
	if next == ipv6RoutingHeader {
		n := int(rest[1]) / 2
		if rest[2] != srhType || int(rest[3]) != n || int(rest[4]) != n-1 || rest[1]%2 != 0 || n < 1 {
			t.Fatalf("routing header %x", rest[:8])
		}
		for i := n - 1; i >= 0; i-- { // segments left counts the first, which is in no list
			a, _ := netip.AddrFromSlice(rest[8+16*i : 24+16*i])
			segs = append(segs, a.String())
		}
		next, rest = rest[0], rest[8+16*n:]
	}
	if want := map[byte]byte{4: 4, 41: 6}[next]; want == 0 || rest[0]>>4 != want {
		t.Fatalf("next header %d before %x", next, rest)
	}
	return src, segs, rest
}

func TestSRv6PolicyProgram(t *testing.T) {
	code, err := srv6PolProgram(1, 2).assemble()
	if err != nil {
		t.Fatal(err)
	}
	pol, stats := newVMHash(4, srv6PolValue), newVMHash(4, srv6PolStats)
	src := ip("2001:db8:ffff::1")
	a, b, c, svc := ip("fc00:0:3:1::"), ip("fc00:0:4:1::"), ip("fc00:0:5:1::"), ip("fc00:0:5:40::")
	put := func(id uint32, service bool, l ...srv6Encap) {
		k := string(nlU32(srv6PolKey(id, service)))
		pol.hash[k], stats.hash[k] = srv6PolBytes(src, l, service), make([]byte, srv6PolStats)
	}
	run := func(id uint32, service bool, hash uint32, frame []byte) vmResult {
		t.Helper()
		key := make([]byte, tunnelKeyLen)
		binary.NativeEndian.PutUint32(key, srv6PolKey(id, service))
		if service {
			copy(key[28:], svc.AsSlice())
		}
		vm := &bpfVM{maps: map[int]*vmMap{1: pol, 2: stats}, tunnel: key, tunnel6: true}
		res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: 30, hash: hash, mark: 7})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	v4 := srv6TestIP4("10.2.0.1")
	v6 := append([]byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x86, 0xdd, 0x60, 0, 0, 0, 0, 0, 59, 64}, make([]byte, 32)...)
	for _, tc := range []struct {
		segs    []netip.Addr
		service bool
		want    string
	}{
		{nil, true, "fc00:0:5:40::"},
		{[]netip.Addr{a}, false, "fc00:0:3:1::"},
		{[]netip.Addr{a}, true, "fc00:0:3:1:: fc00:0:5:40::"},
		{[]netip.Addr{a, b, c}, false, "fc00:0:3:1:: fc00:0:4:1:: fc00:0:5:1::"},
		{[]netip.Addr{a, b, c}, true, "fc00:0:3:1:: fc00:0:4:1:: fc00:0:5:1:: fc00:0:5:40::"},
		{slices.Repeat([]netip.Addr{a}, srv6PolSegs), true, strings.Repeat("fc00:0:3:1:: ", srv6PolSegs) + "fc00:0:5:40::"},
	} {
		put(5, tc.service, srv6Encap{1, tc.segs})
		for _, f := range [][]byte{v4, v6} {
			res := run(5, tc.service, 0x12345678, f)
			if res.verdict != tcActRedirect || res.redirect != 30 || !res.ingress || res.mark != 0 {
				t.Fatalf("%s: verdict %+v", tc.want, res)
			}
			from, segs, inner := srv6Unwrap(t, res.frame)
			if got := strings.Join(segs, " "); got != tc.want || from != src || string(inner) != string(f[14:]) {
				t.Errorf("%s from %s, want %s; inside %x", got, from, tc.want, inner)
			}
			if label := binary.BigEndian.Uint32(res.frame[14:]) & 0xfffff; label != 0x45678 {
				t.Errorf("flow label %x", label)
			}
		}
		if n := binary.NativeEndian.Uint64(stats.hash[string(nlU32(srv6PolKey(5, tc.service)))]); n != 2 {
			t.Errorf("%s: %d packets counted", tc.want, n)
		}
	}
	// weights
	put(6, false, srv6Encap{1, []netip.Addr{a}}, srv6Encap{3, []netip.Addr{b}})
	got := map[string]int{}
	for i := range uint32(1024) {
		_, segs, _ := srv6Unwrap(t, run(6, false, i<<22, v4).frame)
		got[segs[0]]++
	}
	if got["fc00:0:3:1::"] != 256 || got["fc00:0:4:1::"] != 768 {
		t.Errorf("shares %v", got)
	}
	// an unknown policy, a packet that no route of ours sent, and another protocol
	if res := run(9, false, 0, v4); res.verdict != tcActShot {
		t.Errorf("an unknown policy: %+v", res)
	}
	vm := &bpfVM{maps: map[int]*vmMap{1: pol, 2: stats}}
	if res, err := vm.runProg(code, vmRun{frame: v4, tc: true, ifindex: 30}); err != nil || res.verdict != tcActShot {
		t.Errorf("without a tunnel key: %+v %v", res, err)
	}
	arp := slices.Clone(v4)
	arp[12], arp[13] = 8, 6
	if res := run(6, false, 0, arp); res.verdict != tcActShot {
		t.Errorf("ARP: %+v", res)
	}
}

// ---------------------------------------------------------------- the runtime

// fakePol is the device of the policies.
type fakePol struct {
	vals   map[uint32][]byte
	up     bool
	mtu    int
	source netip.Addr
	calls  []string
	fail   error
	closed bool
}

func (f *fakePol) Device(mtu int) (int, error) {
	if !f.up {
		f.calls = append(f.calls, "device")
	}
	f.up, f.mtu = true, mtu
	return 30, f.fail
}
func (f *fakePol) RemoveDevice() error {
	f.up = false
	f.calls = append(f.calls, "nodevice")
	return nil
}
func (f *fakePol) Put(id uint32, v []byte) error {
	f.vals[id] = v
	f.calls = append(f.calls, fmt.Sprint("put ", id))
	return nil
}
func (f *fakePol) Del(id uint32) error {
	delete(f.vals, id)
	f.calls = append(f.calls, fmt.Sprint("del ", id))
	return nil
}
func (f *fakePol) Stats(uint32) [3]uint64    { return [3]uint64{1, 100, 0} }
func (f *fakePol) Source(a netip.Addr) error { f.source = a; return nil }
func (f *fakePol) Close() error              { f.closed = true; return nil }

// lists reads back what the program would do for a key.
func (f *fakePol) lists(id uint32, service bool) string {
	v := f.vals[srv6PolKey(id, service)]
	if v == nil {
		return "none"
	}
	var out []string
	last := uint32(0)
	for i := range srv6PolLists {
		to := binary.NativeEndian.Uint32(v[4*i:])
		if to == last || to == 0 {
			break
		}
		s := v[4*srv6PolLists+i*srv6PolSlot:]
		h := s[8 : 8+binary.NativeEndian.Uint32(s)]
		var segs []string
		if a, _ := netip.AddrFromSlice(h[24:40]); !a.IsUnspecified() {
			segs = append(segs, a.String())
		}
		for at := len(h) - 16; at >= 48; at -= 16 {
			if a, _ := netip.AddrFromSlice(h[at : at+16]); !a.IsUnspecified() {
				segs = append(segs, a.String())
			}
		}
		out = append(out, fmt.Sprintf("%d%%[%s]", (to-last+327)*100/65536, strings.Join(segs, " ")))
		last = to
	}
	return strings.Join(out, " ")
}

// srv6PolRig is a router with SRv6, a default table, a VRF and policies: it is node 1, and
// an IGP knows nodes 3, 4 and 5 with the locators fc00:0:N::/48.
type srv6PolRig struct {
	*srteRig
	node *srv6Node
	fk   *fakeSRv6
	pol  *fakePol
	fib  *teFIB
	vrf  *vrfFIB
	vf   *teFIB
	now  time.Time
}

func srv6TopoTest(ns ...int) (out []srv6TopoNode) {
	for _, n := range ns {
		out = append(out, srv6TopoNode{ID: fmt.Sprint("r", n), Hosts: map[netip.Addr]uint32{ip(fmt.Sprintf("2001:db8::%d", n)): 0, ip(fmt.Sprintf("192.0.2.%d", n)): 0},
			Locs: []srv6TopoLoc{{Prefix: pfx(fmt.Sprintf("fc00:0:%d::/48", n)), End: srv6TopoSID{ip(fmt.Sprintf("fc00:0:%d:1::", n)), 28}},
				{Prefix: pfx(fmt.Sprintf("fc00:1:%d::/48", n)), Algo: 128, End: srv6TopoSID{ip(fmt.Sprintf("fc00:1:%d:1::", n)), sidEnd}}},
			Adj: []srv6TopoSID{{ip(fmt.Sprintf("fc00:0:%d:e::", n)), sidEndX}}})
	}
	return out
}

func newSRv6PolRig(t *testing.T, conf string) *srv6PolRig {
	r := &srv6PolRig{pol: &fakePol{vals: map[uint32][]byte{}}, now: time.Now()}
	m, f, _ := srteRIB()
	r.fib = f
	for n := 3; n <= 5; n++ {
		for _, p := range []string{"fc00:0:%d::/48", "fc00:1:%d::/48", "2001:db8::%d/128", "192.0.2.%d/32"} {
			m.Set(&Route{Prefix: pfx(fmt.Sprintf(p, n)), NextHop: ip("10.0.0.2"), Ifindex: 1, Proto: "isis", Distance: 115})
		}
	}
	r.fk = newFakeSRv6()
	r.fk.links["eth0"] = srv6Link{Index: 1, MTU: 1500, Up: true}
	r.node = newSRv6(r.fk, newSRv6Alloc(""))
	r.srteRig = newSRTERig(t, m, "")
	r.wire(r.node, r.pol)
	r.node.setTopology("isis", srv6TopoTest(3, 4, 5))
	r.vf = &teFIB{fakeFIB: fakeFIB{routes: map[netip.Prefix]Route{}}}
	r.vrf = &vrfFIB{inner: r.vf, global: m, srv6: func() *srv6Node { return r.node }, warned: map[string]bool{}}
	r.config(conf)
	return r
}

func (r *srv6PolRig) wire(n *srv6Node, p *fakePol) {
	n.log, n.now = discardLogger(), func() time.Time { return r.now }
	n.openPolicies = func() (srv6PolicyDP, error) { return p, nil }
	n.onPolicies = r.m.Relabel
	r.m.SetPolicies6(r.s.policy6)
	n.configure(srv6TestWant())
	n.sync()
	r.s.srv6.Store(n)
}

func (r *srv6PolRig) config(text string) { r.conf(text); r.round() }

func (r *srv6PolRig) round() {
	r.t.Helper()
	for range 3 { // SRv6 has the result only after SR.Run, and that needs the state of SRv6
		r.step()
		r.node.sync()
	}
}

const srv6P1 = ` segment-list name VIA3
  index 10 srv6 sid fc00:0:3:1::
  index 20 srv6 sid fc00:0:5:1::
 segment-list name VIA4
  index 10 srv6 sid fc00:0:4:1::
 policy SIX
  color 10 end-point ipv6 2001:db8::5
  candidate-paths
   preference 200
    explicit segment-list VIA3 weight 3
    explicit segment-list VIA4
   preference 100
    dynamic
`

func TestSRv6PolicyPaths(t *testing.T) {
	pol := func(pref string) string {
		return " policy SIX\n  color 10 end-point ipv6 2001:db8::5\n  srv6\n  candidate-paths\n   preference 1\n    " + pref
	}
	list := func(lines ...string) string {
		s := " segment-list name L\n"
		for i, l := range lines {
			if !strings.HasPrefix(l, "no ") {
				l = fmt.Sprintf("index %d %s", i+1, l)
			}
			s += "  " + l + "\n"
		}
		return s + pol("explicit segment-list L\n")
	}
	r := newSRv6PolRig(t, "")
	r.m.Set(&Route{Prefix: pfx("2001:db8:f::/48"), NextHop: ip("10.0.0.2"), Ifindex: 1, Proto: "static", Distance: 1})
	r.m.Set(&Route{Prefix: pfx("fc00:0:4::/48"), Proto: "static", Distance: 1, Type: "unreachable"})
	for _, tc := range []struct{ name, conf, want string }{
		{"explicit", list("srv6 sid fc00:0:3:1::", "srv6 sid fc00:0:5:1::"), "100%[fc00:0:3:1:: fc00:0:5:1::]"},
		{"dynamic", pol("dynamic\n"), "100%[fc00:0:5:1::]"},
		{"dynamic, algorithm", pol("constraints\n     segments\n      algorithm 128\n    dynamic\n"), "100%[fc00:1:5:1::]"},
		{"dynamic, no such algorithm", pol("constraints\n     segments\n      algorithm 129\n    dynamic\n"), "router r5 announces no End SID in a locator of algorithm 129"},
		{"dynamic, metric", pol("dynamic\n     metric\n      type te\n"), "needs a flexible algorithm"},
		{"dynamic, nobody", strings.ReplaceAll(pol("dynamic\n"), "::5", "::77"), "no IGP knows a router"},
		{"our own first", list("srv6 sid fc00:0:1:1::", "srv6 sid fc00:0:3:1::"), "100%[fc00:0:3:1::]"},
		{"only our own", list("srv6 sid fc00:0:1:1::"), "ends at this router"},
		{"our VRF first", list("srv6 sid fc00:0:1:40::", "srv6 sid fc00:0:3:1::"), "leads nowhere else"},
		{"a SID we do not have", list("srv6 sid fc00:0:1:77::", "srv6 sid fc00:0:3:1::"), "no such SID"},
		{"mixed", list("srv6 sid fc00:0:3:1::", "mpls label 16005"), "one data plane"},
		{"labels", list("mpls label 16005"), "its segments are labels"},
		{"unknown", list("srv6 sid 2001:db8:f::1"), "in no locator that this router knows"},
		{"trusted", list("no topology-check", "srv6 sid 2001:db8:f::1"), "100%[2001:db8:f::1]"},
		{"trusted, but no way there", list("no topology-check", "srv6 sid 2001:db8:e::1"), "no route to it"},
		{"the first cannot be reached", list("srv6 sid fc00:0:4:1::", "srv6 sid fc00:0:5:1::"), "segment 1, fc00:0:4:1::, is not reachable"},
		{"the second neither", list("srv6 sid fc00:0:3:1::", "srv6 sid fc00:0:4:1::"), "segment 2, fc00:0:4:1::, is not reachable"},
		{"empty", list(), "no segments"},
		{"no list", pol("explicit segment-list X\n"), "not configured"},
	} {
		r.config(tc.conf)
		p := r.policy("SIX")
		got := p.Problem
		if p.Up {
			got = r.pol.lists(r.node.state().Policies[p.srteKey].ID, true)
		}
		if p.Dataplane != "srv6" || !p.Up && !strings.Contains(got, tc.want) || p.Up && got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	long := []string{}
	for range srv6PolSegs + 1 {
		long = append(long, "srv6 sid fc00:0:3:1::")
	}
	r.config(list(long...))
	if p := r.policy("SIX"); p.Up || !strings.Contains(p.Problem, "at most 10") {
		t.Errorf("too long: %+v", p)
	}
	// without SRv6, and with an SRv6 that has no source address
	w := srv6TestWant()
	w.Source = netip.Addr{}
	r.node.configure(w)
	r.config(srv6P1)
	r.round()
	if p := r.policy("SIX"); p.Up || !strings.Contains(p.Problem, "no source address") {
		t.Errorf("no source: %+v", p)
	}
	r.s.srv6.Store(nil)
	r.step()
	if p := r.policy("SIX"); p.Up || p.Problem != "segment-routing srv6 is not configured" {
		t.Errorf("no SRv6: %+v", p)
	}
}

func TestSRv6PolicySteering(t *testing.T) {
	r := newSRv6PolRig(t, srv6P1)
	key := srteKey{10, ip("2001:db8::5")}
	k := r.node.state().Policies[key]
	if k.ID == 0 || !k.Plain || r.pol.lists(k.ID, true) != "75%[fc00:0:3:1:: fc00:0:5:1::] 25%[fc00:0:4:1::]" || r.pol.lists(k.ID, false) != r.pol.lists(k.ID, true) {
		t.Fatalf("%+v %s %s", k, r.pol.lists(k.ID, true), r.pol.lists(k.ID, false))
	}
	if last := r.pol.calls[len(r.pol.calls)-1]; last != "device" {
		t.Errorf("the device comes before the policies: %v", r.pol.calls)
	}
	if !strings.Contains(r.fk.guard, `"srv6pol"`) || !r.fk.rules[srv6PolicyDevice] {
		t.Errorf("the device is not in the domain: %v\n%s", r.fk.rules, r.fk.guard)
	}
	// 1500, less the IPv6 header, and a routing header with two of three SIDs
	if want := 1500 - 40 - 40; r.pol.mtu != want || r.fk.bigPol != want {
		t.Errorf("MTU %d, too big above %d, want %d", r.pol.mtu, r.fk.bigPol, want)
	}
	// the default table: either family, and what has no label
	route := func(p, nh string, color uint32) *Route {
		return &Route{Prefix: pfx(p), NextHop: ip(nh), Proto: "bgp", Distance: 200, Color: color}
	}
	r.m.Set(route("198.51.100.0/24", "2001:db8::5", 10))
	r.m.Set(route("2001:db8:100::/48", "2001:db8::5", 10))
	r.m.Set(route("2001:db8:101::/48", "2001:db8::5", 11))
	r.m.Set(route("2001:db8:102::/48", "2001:db8::4", 10))
	r.m.Set(route("fc00:0:5:7::/64", "2001:db8::5", 10))
	r.m.Set(route("fc00:0:4::/47", "2001:db8::5", 10)) // it has the SIDs themselves
	r.m.Set(route("2001:db8:103::/48", "2001:db8:100::1", 0))
	lu := route("2001:db8:104::/48", "2001:db8::5", 10)
	lu.lu = true
	r.m.Set(lu)
	steered := func(p string, want bool) {
		t.Helper()
		x := r.fib.route(p)
		if x == nil {
			t.Errorf("%s: no route", p)
		} else if got := x.Ifindex == 30 && x.pol == srv6PolKey(k.ID, false) && x.Encap == "srv6" && !x.SID.IsValid(); got != want {
			t.Errorf("%s: steered %v: %+v", p, got, x)
		}
	}
	all := func(on bool) {
		t.Helper()
		steered("198.51.100.0/24", on)
		steered("2001:db8:100::/48", on)
		steered("fc00:0:5:7::/64", on)
		steered("2001:db8:103::/48", on) // behind one that is steered
		steered("2001:db8:101::/48", false)
		steered("2001:db8:102::/48", false)
		steered("fc00:0:4::/47", false)
		steered("2001:db8:104::/48", false)
	}
	all(true)
	// a VRF: the service SID is the last segment, and only the policy must be reachable
	vpn := &Route{Prefix: pfx("10.2.0.0/16"), NextHop: ip("2001:db8::5"), Proto: "bgp", Encap: "srv6", SID: ip("fc00:0:5:40::"), Color: 10}
	x, err := r.vrf.prep(vpn)
	if err != nil || x.Ifindex != 30 || x.SID != vpn.SID || x.pol != srv6PolKey(k.ID, true) || !x.SIDSrc.IsValid() || x.Color != 0 {
		t.Fatalf("%+v %v", x, err)
	}
	if b := routeMsg(rtmNewRoute, x, 100); !strings.Contains(string(b), string(vpn.SID.AsSlice())) || !strings.Contains(string(b), string(binary.BigEndian.AppendUint64(nil, uint64(x.pol)))) {
		t.Errorf("not in the message: %x", b)
	}
	other := *vpn
	other.Color = 11
	if x, err := r.vrf.prep(&other); err != nil || x.Ifindex != 20 || x.pol != 0 {
		t.Errorf("another colour: %+v %v", x, err)
	}
	own := *vpn
	own.SID = ip("fc00:0:1:77::")
	if x, err := r.vrf.prep(&own); err == nil {
		t.Errorf("a SID of our own locator: %+v", x)
	}
	// a path that fails: one write to the map, no route
	r.pol.calls = nil
	r.m.Set(&Route{Prefix: pfx("fc00:0:3::/48"), Proto: "static", Distance: 1, Type: "unreachable"})
	if !r.s.moved6() {
		t.Error("the way to a segment is gone and nobody looks")
	}
	r.round()
	if got := r.pol.lists(k.ID, true); got != "100%[fc00:0:4:1::]" || fmt.Sprint(r.pol.calls) != fmt.Sprintf("[put %d put %d]", srv6PolKey(k.ID, true), srv6PolKey(k.ID, false)) {
		t.Errorf("after one list failed: %s, %v", got, r.pol.calls)
	}
	all(true)
	r.m.Set(&Route{Prefix: pfx("fc00:0:4::/48"), Proto: "static", Distance: 1, Type: "unreachable"})
	r.round()
	if got := r.pol.lists(k.ID, true); got != "100%[fc00:0:5:1::]" {
		t.Errorf("the dynamic path: %s", got)
	}
	if p := r.policy("SIX"); !p.Up || !p.Candidates[1].Active || !p.SRv6.Installed || p.SRv6.Packets != 2 {
		t.Errorf("%+v %+v", p, p.SRv6)
	}
	// down: the routes go the ordinary way, and the number leads straight to the SIDs
	r.config(srv6P1 + "  shutdown\n")
	all(false)
	if x, err := r.vrf.prep(vpn); err != nil || x.Ifindex != 20 || x.pol != 0 {
		t.Errorf("policy down: %+v %v", x, err)
	}
	if got := r.pol.lists(k.ID, true); got != "100%[]" || r.pol.lists(k.ID, false) != "none" {
		t.Errorf("the number of a policy that is down: %s", got)
	}
	r.now = r.now.Add(srv6PolicyLinger + time.Second)
	r.round()
	if r.pol.up || len(r.pol.vals) != 0 || r.node.pdp != nil {
		t.Errorf("left: %+v", r.pol)
	}
	r.round()
	if strings.Contains(r.fk.guard, "srv6pol") || r.fk.rules[srv6PolicyDevice] {
		t.Errorf("still in the domain: %v", r.fk.rules)
	}
	// and it comes back
	r.m.Delete("static", pfx("fc00:0:4::/48"))
	r.config(srv6P1)
	k = r.node.state().Policies[key]
	all(true)
	r.s.srv6.Store(nil)
	r.m.Relabel()
	all(false)
	r.node.stop(false)
	if r.pol.up {
		t.Error("the device stays after SRv6 has stopped")
	}
}

// A last segment that does not take the outer header off carries only what has a service
// SID behind it.
func TestSRv6PolicyPlain(t *testing.T) {
	r := newSRv6PolRig(t, ` policy SIX
  color 10 end-point ipv6 2001:db8::5
  srv6
  candidate-paths
   preference 100
    constraints
     segments
      algorithm 128
    dynamic
`)
	st := r.node.state()
	if _, ok := st.policy(10, ip("2001:db8::5"), netip.Addr{}); ok {
		t.Error("an End without USD takes plain packets")
	}
	if _, ok := st.policy(10, ip("2001:db8::5"), ip("fc00:0:5:40::")); !ok {
		t.Error("not even with a service SID")
	}
	if p := r.policy("SIX"); !strings.Contains(p.SRv6.Plain, "does not decapsulate") {
		t.Errorf("%+v", p.SRv6)
	}
}

func TestSRv6PolicyBindingSID(t *testing.T) {
	conf := func(bind string) string {
		return strings.Replace(srv6P1, "  candidate-paths\n", bind+"  candidate-paths\n", 1)
	}
	r := newSRv6PolRig(t, conf("  binding-sid srv6 fc00:0:1:9::\n"))
	sid := func() (out []srv6SID) {
		for _, x := range r.node.state().SIDs {
			if x.Behavior == sidEndB6 {
				out = append(out, x)
			}
		}
		return out
	}
	x := sid()
	if len(x) != 1 || x[0].SID != ip("fc00:0:1:9::") || !x[0].Installed || x[0].Policy != "SIX" {
		t.Fatalf("%+v", x)
	}
	rt := r.fk.routes[pfx("fc00:0:1:9::/128")]
	if rt.Act.Action != seg6ActEndB6Encap || rt.Act.Lists != "3 fc00:0:3:1:: fc00:0:5:1::;1 fc00:0:4:1::" || r.pol.source != ip("2001:db8:ffff::1") {
		t.Errorf("%+v, source %v", rt, r.pol.source)
	}
	if l := srv6ListsOf(rt.Act.Lists); len(l) != 2 || srv6ListsText(l) != rt.Act.Lists {
		t.Errorf("%+v", l)
	}
	p := r.policy("SIX")
	if p.SRv6.BindingSID != ip("fc00:0:1:9::") || p.BindingProblem != "" {
		t.Errorf("%+v %+v", p, p.SRv6)
	}
	r.config(conf("  srv6\n   locator A binding-sid dynamic\n"))
	x = sid()
	if len(x) != 1 || x[0].Locator != "A" || x[0].SID == ip("fc00:0:1:9::") {
		t.Errorf("dynamic: %+v", x)
	}
	was := x[0].SID
	r.config(conf("  srv6\n   locator A binding-sid dynamic\n") + "  shutdown\n")
	if len(sid()) != 0 {
		t.Error("a policy that is down keeps its binding SID in the kernel")
	}
	r.config(conf("  srv6\n   locator A binding-sid dynamic\n"))
	if x = sid(); len(x) != 1 || x[0].SID != was {
		t.Errorf("another SID after a while: %+v", x)
	}
	for bind, want := range map[string]string{
		"  binding-sid srv6 fc00:0:3:9::\n":           "in no locator of this router",
		"  binding-sid srv6 fc00:0:1:1::\n":           "the SID of this router",
		"  binding-sid srv6 fc00:0:1:40::\n":          "given out by the router itself",
		"  binding-sid srv6 fc00:0:1:9::1\n":          "has more than the locator",
		"  binding-sid srv6 fcbb:bb00:1:9::\n":        "another router's",
		"  srv6\n   locator NO binding-sid dynamic\n": "locator NO is not defined",
		"  srv6\n  binding-sid mpls 500\n":            "the policy is one of SRv6",
	} {
		r.config(conf(bind))
		if p := r.policy("SIX"); !p.Up || !strings.Contains(p.BindingProblem, want) || len(sid()) != 0 {
			t.Errorf("%s: %q, up %v, %+v", bind, p.BindingProblem, p.Up, sid())
		}
	}
	r.config(strings.Replace(conf("  binding-sid srv6 fc00:0:1:9::\n"), "index 20 srv6 sid fc00:0:5:1::", "index 20 srv6 sid fc00:0:5:e::", 1))
	if p := r.policy("SIX"); !p.Up || !strings.Contains(p.BindingProblem, "no binding SID: the last segment, fc00:0:5:e::, is an End.X") || len(sid()) != 0 {
		t.Errorf("a list that does not end in a decapsulation: %+v", p)
	}
	r.config(conf("  binding-sid srv6 fcbb:bb00:1:fe01::\n"))
	if x := sid(); len(x) != 1 || x[0].Match != pfx("fcbb:bb00:1:fe01::/128") {
		t.Errorf("micro-SID: %+v", x)
	}
	// BGP: with the S flag the path needs its binding SID
	r.config("")
	c := &srteBGPCand{srteKey: srteKey{12, ip("2001:db8::5")}, srteCand: srteCand{Pref: 100, Origin: srteFromBGP, Node: srteNode{65000, ip("7.7.7.7")}, NeedID: true,
		Bind6: srte6Bind{SID: ip("fc00:0:9:9::")}, Lists: []srteList{{Trust: true, Segs: []srteSeg{{SID: ip("fc00:0:3:1::")}}}}}}
	r.s.setBGPPolicy("x", c)
	r.round()
	if p := r.s.Policies(time.Now()).Policies[0]; p.Up || !strings.Contains(p.Problem, "must not be used without it") {
		t.Errorf("S flag: %+v", p)
	}
	d := *c
	d.Bind6 = srte6Bind{Any: true}
	r.s.setBGPPolicy("x", &d)
	r.round()
	if p := r.s.Policies(time.Now()).Policies[0]; !p.Up || len(sid()) != 1 || p.Dataplane != "srv6" {
		t.Errorf("any SID: %+v %+v", p, sid())
	}
}

// The next process finds the numbers its predecessor's routes have, and what they mean,
// before BGP and the IGP know anything again.
func TestSRv6PolicyHandover(t *testing.T) {
	file := t.TempDir() + "/api.sock.srv6-domain"
	r := newSRv6PolRig(t, srv6P1+" policy TWO\n  color 20 end-point ipv6 2001:db8::4\n  srv6\n  candidate-paths\n   preference 1\n    dynamic\n")
	six, two := srteKey{10, ip("2001:db8::5")}, srteKey{20, ip("2001:db8::4")}
	r.node.resume(file, &Config{})
	r.round()
	old := maps.Clone(r.node.state().Policies)
	if len(old) != 2 || old[six].ID == old[two].ID {
		t.Fatalf("%+v", old)
	}
	was := r.pol.lists(old[six].ID, true)
	r.node.stop(true)
	if !r.pol.up || !r.pol.closed {
		t.Fatalf("a graceful stop took the device: %+v", r.pol)
	}

	r.pol = &fakePol{vals: map[uint32][]byte{}}
	r.node = newSRv6(r.fk, newSRv6Alloc(""))
	r.node.log, r.node.now = discardLogger(), func() time.Time { return r.now }
	r.node.resume(file, &Config{})
	r.wire(r.node, r.pol)
	same := func(when string) {
		t.Helper()
		st := r.node.state()
		if len(st.Policies) != 2 || st.Policies[six].ID != old[six].ID || st.Policies[two].ID != old[two].ID || r.pol.lists(old[six].ID, true) != was {
			t.Errorf("%s: %+v, were %+v: %s", when, st.Policies, old, r.pol.lists(old[six].ID, true))
		}
	}
	same("at the start")
	r.round() // SR.Run runs: no IGP, so every policy is down
	same("while the IGP is away")
	r.node.setTopology("isis", srv6TopoTest(3, 4, 5))
	r.node.sync()
	same("the IGP is back, and nobody has computed a path yet")
	r.round()
	same("when the IGP is back")
	if len(r.node.polHeld) != 0 {
		t.Errorf("still held: %v", r.node.polHeld)
	}
	// one that is really down ends too, once the IGP has had its time
	r.node.stop(true)
	r.pol = &fakePol{vals: map[uint32][]byte{}}
	r.node = newSRv6(r.fk, newSRv6Alloc(""))
	r.node.log, r.node.now = discardLogger(), func() time.Time { return r.now }
	r.node.resume(file, &Config{})
	r.wire(r.node, r.pol)
	ns := srv6TopoTest(3, 4, 5)
	ns[1].Hosts = nil // TWO's end point is gone
	r.node.setTopology("isis", ns)
	r.round()
	same("one is down now, at first")
	r.now = r.now.Add(srv6PolicySettle)
	r.round()
	if st := r.node.state(); len(st.Policies) != 1 || st.Policies[six].ID != old[six].ID {
		t.Errorf("a policy that is down stays: %+v", st.Policies)
	}
	r.node.setTopology("isis", srv6TopoTest(3, 4, 5))
	r.round()
	old = maps.Clone(r.node.state().Policies)
	was = r.pol.lists(old[six].ID, true)
	// one that is no longer configured, or that BGP does not send again, ends
	r.node.saveHandover()
	r.node.stop(true)
	r.pol = &fakePol{vals: map[uint32][]byte{}}
	r.node = newSRv6(r.fk, newSRv6Alloc(""))
	r.node.log, r.node.now = discardLogger(), func() time.Time { return r.now }
	r.node.resume(file, &Config{})
	r.wire(r.node, r.pol)
	r.node.setTopology("isis", srv6TopoTest(3, 4, 5))
	r.config(srv6P1)
	same("one is not known yet")
	r.now = r.now.Add(srv6PolicyHold + time.Second)
	r.round()
	if st := r.node.state(); len(st.Policies) != 1 || st.Policies[six].ID != old[six].ID {
		t.Errorf("afterwards: %+v", st.Policies)
	}
}

func TestSRv6PolicyDeviceFails(t *testing.T) {
	r := newSRv6PolRig(t, "")
	r.pol.fail = errors.New("no such thing")
	r.config(srv6P1)
	st := r.node.state()
	if !st.Ready || len(st.Policies) != 0 || !strings.Contains(st.PolicyWhy, "no such thing") {
		t.Errorf("%+v", st)
	}
	if p := r.policy("SIX"); p.Up || !strings.Contains(p.Problem, "no such thing") {
		t.Errorf("%+v", p)
	}
	r.pol.fail = nil
	for range 3 {
		r.round()
	}
	if p := r.policy("SIX"); !p.Up || !p.SRv6.Installed {
		t.Errorf("it does not try again: %+v", p)
	}
}

func TestSRv6PolicyConfig(t *testing.T) {
	text := `router-id 10.255.0.1
segment-routing traffic-eng
 segment-list name FAR
  no topology-check
  index 10 srv6 sid 2001:db8:3:1::
 segment-list name MIXED
  index 10 srv6 sid 2001:db8:3:1::
  index 20 mpls label 16005
 policy A
  color 10 end-point ipv6 2001:db8::5
  binding-sid srv6 2001:db8:1:f::
  candidate-paths
   preference 100
    explicit segment-list FAR
 policy B
  color 11 end-point ipv4 192.0.2.5
  srv6
   locator MAIN binding-sid dynamic
  candidate-paths
   preference 100
    dynamic
 policy C
  srv6
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("%q is missing in\n%s", l, out)
		}
	}
	if again, err := parseIOS(out); err != nil || !jsonEqual(c, again) {
		t.Errorf("round trip: %v\n%s", err, out)
	}
	if c.srte6On() {
		t.Error("policies over SRv6 without SRv6")
	}
	for bad, want := range map[string]string{
		" segment-list name L\n  index 1 srv6 sid fe80::1\n":                                           "cannot be an SRv6 SID",
		" segment-list name L\n  index 1 srv6 sid 192.0.2.1\n":                                         "",
		" policy A\n  binding-sid srv6 ff02::1\n":                                                      "cannot be a SID",
		" policy A\n  binding-sid srv6 2001:db8:1:f::\n policy B\n  binding-sid srv6 2001:db8:1:f::\n": "already",
	} {
		if _, err := parseIOS("router-id 10.255.0.1\nsegment-routing traffic-eng\n" + bad); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Multipath routes of binding SIDs, as the kernel wants them.
func TestSRv6BindingSIDBytes(t *testing.T) {
	one := []srv6Encap{{1, []netip.Addr{ip("fc00:0:3:1::"), ip("fc00:0:5:1::")}}}
	m := parseAttrs(seg6B6Attrs(one, 20))
	in := parseAttrs(m[rtaEncap])
	if binary.NativeEndian.Uint32(m[rtaOif]) != 20 || binary.NativeEndian.Uint32(in[seg6LocalAction]) != seg6ActEndB6Encap {
		t.Fatalf("%x", m)
	}
	srh := in[seg6LocalSRH]
	if want := append(append([]byte{0, 4, 4, 1, 1, 0, 0, 0}, ip("fc00:0:5:1::").AsSlice()...), ip("fc00:0:3:1::").AsSlice()...); string(srh) != string(want) {
		t.Errorf("routing header %x, want %x", srh, want)
	}
	two := append(one, srv6Encap{3, []netip.Addr{ip("fc00:0:4:1::")}})
	b := parseAttrs(seg6B6Attrs(two, 20))[rtaMultipath]
	var weights []byte
	for len(b) >= 8 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 8 || n > len(b) || binary.NativeEndian.Uint32(b[4:]) != 20 || len(parseAttrs(b[8:n])[rtaGateway]) != 16 {
			t.Fatalf("%x", b)
		}
		weights = append(weights, b[3])
		b = b[n:]
	}
	if string(weights) != "\x00\x02" {
		t.Errorf("weights %v", weights)
	}
}

func TestCLIShowSRv6Policy(t *testing.T) {
	r := newSRv6PolRig(t, strings.Replace(srv6P1, "  candidate-paths\n", "  binding-sid srv6 fc00:0:1:9::\n  candidate-paths\n", 1))
	pols, err := json.Marshal(r.s.Policies(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	st, err := json.Marshal(r.node.status())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/segment-routing/policies", func(w http.ResponseWriter, _ *http.Request) { w.Write(pols) })
	mux.HandleFunc("/api/srv6", func(w http.ResponseWriter, _ *http.Request) { w.Write(st) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, out, _ := newVRFCLI(t)
	c.api = strings.TrimPrefix(srv.URL, "http://")
	wantLines(t, cliRun(t, c, out, "show segment-routing traffic-eng policy all"), "Name: SIX (Color: 10 End-point: 2001:db8::5)", "  Data plane: SRv6",
		"  Binding SID: fc00:0:1:9::", "        SIDs: fc00:0:3:1::, fc00:0:5:1::", "  Forwarding: H.Encaps.Red", "    segment list fc00:0:4:1::, weight 1", "    Packets: 2, bytes: 200, dropped: 0")
	wantLines(t, cliRun(t, c, out, "show segment-routing srv6 sid"), "policy SIX")
	wantLines(t, cliRun(t, c, out, "show segment-routing srv6 manager"), "Policies: 1, MTU of the packets inside: 1420")
}
