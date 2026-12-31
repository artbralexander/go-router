package main

import (
	"context"
	"encoding/json"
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

const srteText = `
router-id 10.255.0.1
segment-routing mpls
!
segment-routing traffic-eng
 segment-list name ADJ
  index 10 mpls adjacency 10.0.0.3
  index 20 mpls adjacency 2001:db8::9
 segment-list name VIA3
  index 10 mpls label 16003
  index 20 mpls label 16005
 policy P1
  shutdown
  color 10 end-point ipv4 192.0.2.5
  binding-sid mpls 15001
  candidate-paths
   preference 200
    explicit segment-list ADJ
    explicit segment-list VIA3 weight 3
   preference 100
    constraints
     segments
      algorithm 128
    dynamic
     metric
      type igp
   preference 50
    dynamic
 policy P2
  color 4294967295 end-point ipv6 2001:db8::5
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing mpls
!
route-map C permit 10
 set extcommunity color 20
!
`

func TestSRTERoundTrip(t *testing.T) {
	c, err := parseIOS(srteText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	at := 0
	for _, l := range strings.Split(srteText, "\n") {
		if l == "" || l == "!" || strings.HasPrefix(l, "router") || strings.HasPrefix(l, " net") || strings.HasPrefix(l, "route-map") {
			at = 0
			continue
		}
		i := strings.Index(text[at:], l+"\n")
		if i < 0 {
			t.Fatalf("%q is missing or out of place in\n%s", l, text)
		}
		at += i
	}
	again, err := parseIOS(text)
	if err != nil || !jsonEqual(c, again) {
		t.Errorf("not the same after saving and loading: %v\n%s", err, text)
	}
	p := compileSRTE(c.srTE())
	if len(p) != 2 || p[0].Down == "" || len(p[0].Cands) != 3 || p[0].Cands[0].Lists[1].Weight != 3 || p[0].Cands[1].Algo != 128 || p[1].Color != 4294967295 {
		t.Errorf("compiled: %+v", p)
	}
	// without segment-routing mpls the block still loads
	if _, err := parseIOS("router-id 10.255.0.1\nsegment-routing traffic-eng\n policy X\n  color 1 end-point ipv4 192.0.2.1\n"); err != nil {
		t.Error(err)
	}
	for name, bad := range map[string]string{
		"two with one colour": " policy A\n  color 1 end-point ipv4 192.0.2.1\n policy B\n  color 1 end-point ipv4 192.0.2.1\n",
		"one binding SID":     " policy A\n  binding-sid mpls 15001\n policy B\n  binding-sid mpls 15001\n",
		"both kinds":          " policy A\n  candidate-paths\n   preference 1\n    dynamic\n    explicit segment-list X\n",
		"13 segments": " segment-list name L\n" + func() (s string) {
			for i := 1; i <= 13; i++ {
				s += fmt.Sprintf("  index %d mpls label 16001\n", i)
			}
			return s
		}(),
		"family":    " policy A\n  color 1 end-point ipv6 192.0.2.1\n",
		"multicast": " policy A\n  color 1 end-point ipv4 224.0.0.5\n",
		"adjacency": " segment-list name L\n  index 1 mpls adjacency nobody\n",
	} {
		if _, err := parseIOS("router-id 10.255.0.1\nsegment-routing traffic-eng\n" + bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// srteView: r1 (we) with r2 and r3 beside it and r5 behind both; r4 does no segment
// routing and has 192.0.2.6 behind it. 192.0.2.5 has a SID of algorithm 128, by r3 alone.
func srteView() *srView {
	v := srTestView()
	r5 := &srNode{ID: "r5", SR: true, SRGB: []SRBlock{{16000, 23999}}}
	v.Nodes["r5"] = r5
	v.Nodes["r3"].Links = []srLink{{To: "r5", Labels: []uint32{31}, Remote: ip("10.0.35.5")}}
	v.Prefixes[pfx("192.0.2.1/32")] = &srPrefix{Local: true, Adverts: []srAdvert{srAd("r1", 1, 0)}}
	v.Prefixes[pfx("192.0.2.2/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}}
	v.Prefixes[pfx("192.0.2.3/32")] = &srPrefix{Paths: []PathNH{{Addr: ip("10.0.0.3"), Ifindex: 2}}, Adverts: []srAdvert{srAd("r3", 3, 10)}}
	v.Prefixes[pfx("192.0.2.5/32")] = &srPrefix{Paths: via("10.0.0.2", "10.0.0.3"), Adverts: []srAdvert{srAd("r5", 5, 20)}}
	v.Prefixes[pfx("192.0.2.6/32")] = &srPrefix{Paths: []PathNH{{Addr: ip("10.0.0.4"), Ifindex: 3}}, Adverts: []srAdvert{srAd("r5", 6, 20)}}
	v.Prefixes[pfx("2001:db8::5/128")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r5", 7, 20)}}
	v.Flex = map[uint8]map[netip.Prefix]*srPrefix{128: {pfx("192.0.2.5/32"): {Paths: []PathNH{{Addr: ip("10.0.0.3"), Ifindex: 2}}, Adverts: []srAdvert{srAd("r5", 85, 20)}}}}
	v.Adjs = []srOwnAdj{{Label: 24, Node: "r2", NextHop: ip("10.0.0.2"), Ifindex: 1}, {Label: 25, Node: "r3", NextHop: ip("10.0.0.3"), Ifindex: 2}}
	return v
}

func srHops(ps []PathNH) string {
	var out []string
	for _, p := range ps {
		s := p.Addr.String() + " " + srLabels(p.Labels)
		if p.Weight > 0 {
			s += fmt.Sprintf(" w%d", p.Weight)
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestSRTECompute(t *testing.T) {
	v := srteView()
	ps := testSRParams()
	res := srCompute(ps, []*srView{v}, nil, 1)
	n := &srteNet{ps: ps, views: []*srView{v}, res: res, table: res.lfib}
	labels := func(ls ...uint32) (out []srteSeg) {
		for _, l := range ls {
			out = append(out, srteSeg{Label: l})
		}
		return out
	}
	adj := func(a string) srteSeg { return srteSeg{Adj: ip(a)} }
	expl := func(pref uint32, lists ...srteList) srteCand {
		return srteCand{Pref: pref, Origin: srteFromConfig, Disc: pref, Lists: lists}
	}
	list := func(segs ...srteSeg) srteList { return srteList{Segs: segs} }
	bgp := func(pref, disc uint32, as uint32, id string, lists ...srteList) srteCand {
		return srteCand{Pref: pref, Origin: srteFromBGP, Disc: disc, Node: srteNode{as, ip(id)}, Lists: lists}
	}
	v2, v3 := list(labels(16002)...), list(labels(16003)...)
	for _, tc := range []struct {
		name  string
		end   string
		cands []srteCand
		want  string // paths, or part of the problem
	}{
		{"by way of r3", "192.0.2.5", []srteCand{expl(1, list(labels(16003, 16005)...))}, "10.0.0.3 16005"},
		{"our own SID first", "192.0.2.5", []srteCand{expl(1, list(labels(16001, 16003, 16005)...))}, "10.0.0.3 16005"},
		{"nothing but ourselves", "192.0.2.5", []srteCand{expl(1, list(labels(16001)...))}, "ends at this router"},
		{"two equal paths", "192.0.2.5", []srteCand{expl(1, list(labels(16005, 16002)...))}, "10.0.0.2 16005 16002, 10.0.0.3 16005 16002"},
		{"our link, then a remote one", "192.0.2.5", []srteCand{expl(1, list(adj("10.0.0.3"), adj("10.0.35.5")))}, "10.0.0.3 31"},
		{"a remote link first", "192.0.2.5", []srteCand{expl(1, list(adj("10.0.35.5")))}, "no adjacency SID of this router"},
		{"a link nobody has", "192.0.2.5", []srteCand{expl(1, list(labels(16003)[0], adj("10.9.9.9")))}, "no router advertises"},
		{"unknown first label", "192.0.2.5", []srteCand{expl(1, list(labels(17999)...))}, "not in segment routing's label table"},
		{"a neighbor without segment routing", "192.0.2.5", []srteCand{expl(1, list(labels(16006, 16005)...))}, "no neighbor on the way"},
		{"weights", "192.0.2.5", []srteCand{expl(1, srteList{Weight: 1, Segs: v2.Segs}, srteList{Weight: 3, Segs: v3.Segs})}, "10.0.0.2 none w1, 10.0.0.3 none w3"},
		{"one list of two is broken", "192.0.2.5", []srteCand{expl(1, list(), v3)}, "10.0.0.3 none"},
		{"all lists are broken", "192.0.2.5", []srteCand{expl(1, list(), list(labels(17999)...))}, "no segment list is valid"},
		{"the highest preference", "192.0.2.5", []srteCand{expl(1, v2), expl(2, v3)}, "10.0.0.3 none"},
		{"the next one when it is broken", "192.0.2.5", []srteCand{expl(1, v2), expl(2, list(labels(17999)...))}, "10.0.0.2 none"},
		{"the configuration before BGP", "192.0.2.5", []srteCand{bgp(1, 9, 1, "1.1.1.1", v3), expl(1, v2)}, "10.0.0.2 none"},
		{"but not before a preference", "192.0.2.5", []srteCand{bgp(2, 9, 1, "1.1.1.1", v3), expl(1, v2)}, "10.0.0.3 none"},
		{"the lower originator", "192.0.2.5", []srteCand{bgp(1, 9, 2, "1.1.1.1", v2), bgp(1, 1, 1, "2.2.2.2", v3)}, "10.0.0.3 none"},
		{"the lower router ID", "192.0.2.5", []srteCand{bgp(1, 9, 1, "2.2.2.2", v2), bgp(1, 1, 1, "1.1.1.1", v3)}, "10.0.0.3 none"},
		{"the higher discriminator", "192.0.2.5", []srteCand{bgp(1, 1, 1, "1.1.1.1", v2), bgp(1, 9, 1, "1.1.1.1", v3)}, "10.0.0.3 none"},
		{"dynamic", "192.0.2.5", []srteCand{{Pref: 1, Dynamic: true}}, "10.0.0.2 16005, 10.0.0.3 16005"},
		{"dynamic IPv6", "2001:db8::5", []srteCand{{Pref: 1, Dynamic: true, Metric: "igp"}}, "10.0.0.2 16007"},
		{"dynamic, algorithm", "192.0.2.5", []srteCand{{Pref: 1, Dynamic: true, Algo: 128, Metric: "delay"}}, "10.0.0.3 16085"},
		{"dynamic, another algorithm", "192.0.2.5", []srteCand{{Pref: 1, Dynamic: true, Algo: 129}}, "no prefix SID of algorithm 129"},
		{"dynamic, metric alone", "192.0.2.5", []srteCand{{Pref: 1, Dynamic: true, Metric: "te"}}, "needs a flexible algorithm"},
		{"dynamic, unknown", "192.0.2.77", []srteCand{{Pref: 1, Dynamic: true}}, "no prefix SID is known"},
		{"13 labels", "192.0.2.5", []srteCand{expl(1, list(labels(slices.Repeat([]uint32{16005}, 13)...)...))}, "at most 12"},
		{"nothing", "192.0.2.5", nil, "no candidate path"},
	} {
		in := srtePolicyIn{srteKey: srteKey{7, ip(tc.end)}, Name: "x", Cands: tc.cands}
		st := srteCompute(n, []srtePolicyIn{in}, func(srteKey, uint32) (uint32, string) { return 99, "" })
		p := st.pol[0]
		got := srHops(st.fwd[in.srteKey])
		if p.Up {
			if got != tc.want || p.BindingSID != 99 || srHops(p.Paths) != got {
				t.Errorf("%s: %q, want %q (%+v)", tc.name, got, tc.want, p)
			}
		} else if !strings.Contains(p.Problem, tc.want) || got != "" {
			t.Errorf("%s: down (%s), want %q", tc.name, p.Problem, tc.want)
		}
		if act := slices.IndexFunc(p.Candidates, func(c SRCandidateStatus) bool { return c.Active }); (act >= 0) != p.Up {
			t.Errorf("%s: active path %d while up is %v", tc.name, act, p.Up)
		}
	}
	// shut down, or nothing to run on
	in := srtePolicyIn{srteKey: srteKey{7, ip("192.0.2.5")}, Down: "shut down", Cands: []srteCand{expl(1, v2)}}
	if st := srteCompute(n, []srtePolicyIn{in}, nil); st.pol[0].Up || st.pol[0].Problem != "shut down" || len(st.fwd) != 0 {
		t.Errorf("shut down: %+v", st.pol[0])
	}
	// S flag: no binding SID, no path; else the path without one
	c := bgp(1, 1, 1, "1.1.1.1", v3)
	c.BSID = 500
	in = srtePolicyIn{srteKey: srteKey{7, ip("192.0.2.5")}, Cands: []srteCand{c}}
	none := func(srteKey, uint32) (uint32, string) { return 0, "taken" }
	if p := srteCompute(n, []srtePolicyIn{in}, none).pol[0]; !p.Up || p.BindingSID != 0 || p.BindingProblem != "taken" {
		t.Errorf("without a binding SID: %+v", p)
	}
	in.Cands[0].NeedID = true
	if p := srteCompute(n, []srtePolicyIn{in}, none).pol[0]; p.Up || !strings.Contains(p.Problem, "taken") {
		t.Errorf("S flag: %+v", p)
	}
}

// srteRig is segment routing with srteView and policies, run by hand.
type srteRig struct {
	t *testing.T
	s *SR
	f *srLFIB
	a *labelSpace
	m *MainRIB
}

func newSRTERig(t *testing.T, m *MainRIB, conf string) *srteRig {
	r := &srteRig{t: t, m: m}
	r.s, r.f, r.a = testSR(m)
	r.a.SetRange(100, 15999)
	m.SetPolicies(r.s.policyPaths)
	r.s.configure(testSRParams(), nil, nil)
	r.s.publish("isis", srteView(), nil)
	r.conf(conf)
	return r
}

func (r *srteRig) conf(text string) {
	r.t.Helper()
	c, err := parseIOS("router-id 10.255.0.1\nsegment-routing traffic-eng\n" + text)
	if err != nil {
		r.t.Fatal(err)
	}
	r.s.setPolicies(compileSRTE(c.srTE()))
	r.step()
}

// step is one round of SR.Run.
func (r *srteRig) step() {
	v6 := r.s.net6()
	r.s.mu.Lock()
	table, steer := r.s.runPolicies(r.s.res.Load().repaired(r.m.failures()), v6)
	want6 := r.s.pol.v6
	free := r.s.pol.free
	r.s.pol.free = nil
	r.s.mu.Unlock()
	r.s.srv6.Load().setPolicies(want6)
	r.s.syncLFIB(table)
	r.s.freeBindings(free)
	r.s.dpw.flush()
	if steer {
		r.m.Relabel()
	}
}

func (r *srteRig) policy(name string) SRPolicyStatus {
	r.t.Helper()
	for _, p := range r.s.Policies(time.Now()).Policies {
		if p.Name == name {
			return p
		}
	}
	r.t.Fatalf("no policy %s in %+v", name, r.s.Policies(time.Now()))
	return SRPolicyStatus{}
}

const srteP1 = ` segment-list name VIA3
  index 10 mpls label 16003
  index 20 mpls label 16005
 policy P1
  color 10 end-point ipv4 192.0.2.5
  candidate-paths
   preference 100
    explicit segment-list VIA3
`

func TestSRTEBindingSIDs(t *testing.T) {
	r := newSRTERig(t, newMainRIB(nil), srteP1)
	l := r.policy("P1").BindingSID
	if o, _ := r.a.Owner(l); l == 0 || o != labelOwnerSRPolicy {
		t.Fatalf("dynamic label %d of %q", l, o)
	}
	if ps, ok := r.f.get(l); !ok || len(ps) != 1 || ps[0].NextHop != ip("10.0.0.3") || !slices.Equal(ps[0].Out, []uint32{16005}) {
		t.Errorf("label table: %+v", ps)
	}
	// down: the label has no entry, but stays the policy's
	broken := strings.Replace(srteP1, "label 16003", "label 17999", 1)
	r.conf(broken)
	if _, ok := r.f.get(l); ok || r.policy("P1").Up {
		t.Error("a policy that is down forwards")
	}
	r.conf(srteP1)
	if got := r.policy("P1").BindingSID; got != l {
		t.Errorf("label %d after the policy came back, was %d", got, l)
	}
	// a configured one of the local block, one of nobody, one of somebody, one of the global block
	set := func(v uint32) string {
		return strings.Replace(srteP1, "  candidate-paths", fmt.Sprintf("  binding-sid mpls %d\n  candidate-paths", v), 1)
	}
	r.conf(set(15001))
	if _, ok := r.f.get(15001); !ok || r.policy("P1").BindingSID != 15001 {
		t.Errorf("15001: %+v", r.policy("P1"))
	}
	if _, ok := r.f.get(l); ok {
		t.Error("the old binding SID is still there")
	}
	if _, held := r.a.Owner(l); held {
		t.Error("the dynamic label was not given back")
	}
	r.conf(set(9000))
	if o, _ := r.a.Owner(9000); o != labelOwnerSRPolicy || r.policy("P1").BindingSID != 9000 {
		t.Errorf("9000: owner %q", o)
	}
	r.a.Reserve("ldp", 9001)
	for v, why := range map[uint32]string{9001: "ldp", 16100: "global block"} {
		r.conf(set(v))
		if p := r.policy("P1"); !p.Up || p.BindingSID != 0 || !strings.Contains(p.BindingProblem, why) {
			t.Errorf("%d: %+v", v, p)
		}
	}
	r.conf(srteP1)
	// gone with everything it had
	r.conf("")
	if _, held := r.a.Owner(9000); held || len(r.s.pol.ids) != 0 || len(r.s.Policies(time.Now()).Policies) != 0 {
		t.Errorf("left behind: %v", r.s.pol.ids)
	}
	for l, e := range r.s.lfib {
		if e.Proto == labelOwnerSRPolicy {
			t.Errorf("label %d is left in the table", l)
		}
	}
}

// coloured is a BGP route with colour c.
func coloured(p, nh string, c uint32, labels ...uint32) *Route {
	return &Route{Prefix: pfx(p), NextHop: ip(nh), Proto: "bgp", Distance: 200, Color: c, Labels: labels, lu: len(labels) > 0}
}

func srteRIB() (*MainRIB, *teFIB, *map[int]teForward) {
	m, f, tun := teRIB() // te_rib_test.go
	testConnected(m, "10.0.0.0/24")
	m.Set(&Route{Prefix: pfx("192.0.2.5/32"), NextHop: ip("10.0.0.2"), Ifindex: 1, Proto: "isis", Distance: 115})
	m.Set(&Route{Prefix: pfx("192.0.2.6/32"), NextHop: ip("10.0.0.4"), Ifindex: 1, Proto: "isis", Distance: 115})
	return m, f, tun
}

func routeText(r *Route) string {
	if r == nil {
		return "none"
	}
	return srHops(r.paths())
}

// The order is policy, tunnel, label switched path; what a policy does not cover, or no
// longer covers, goes the way it always did.
func TestSRTESteering(t *testing.T) {
	m, f, tun := srteRIB()
	r := newSRTERig(t, m, "")
	want := func(p, s string) {
		t.Helper()
		if got := routeText(f.route(p)); got != s {
			t.Errorf("%s: %s, want %s", p, got, s)
		}
	}
	m.Set(coloured("198.51.100.0/24", "192.0.2.5", 10))
	m.Set(coloured("198.51.101.0/24", "192.0.2.5", 11))
	m.Set(coloured("198.51.102.0/24", "192.0.2.6", 10)) // colour, but another end point
	m.Set(coloured("198.51.103.0/24", "192.0.2.5", 10, 77))
	m.Set(coloured("198.51.104.0/24", "198.51.103.9", 0)) // behind the labeled one
	m.Set(&Route{Prefix: pfx("2001:db8:1::/48"), NextHop: ip("::ffff:192.0.2.5"), Proto: "bgp", Distance: 200, Color: 10})
	plain := func() {
		t.Helper()
		want("198.51.100.0/24", "10.0.0.2 none")
		want("198.51.101.0/24", "10.0.0.2 none")
		want("198.51.102.0/24", "10.0.0.4 none")
		want("198.51.103.0/24", "10.0.0.2 77")
	}
	plain()
	v6 := routeText(f.route("2001:db8:1::/48"))
	r.conf(srteP1)
	steered := func() {
		t.Helper()
		want("198.51.100.0/24", "10.0.0.3 16005")
		want("198.51.103.0/24", "10.0.0.3 16005 77")
		want("198.51.104.0/24", "10.0.0.3 16005 77")
		want("192.0.2.5/32", "10.0.0.2 none") // the end point's own route is no BGP route
	}
	steered()
	want("198.51.101.0/24", "10.0.0.2 none")
	want("198.51.102.0/24", "10.0.0.4 none")
	want("2001:db8:1::/48", v6) // the last router would get an IPv6 packet it may not know
	if ps := m.TransportColor(ip("192.0.2.5"), 10); srHops(ps) != "10.0.0.3 16005" {
		t.Errorf("transport: %s", srHops(ps))
	}
	if ps := m.TransportColor(ip("192.0.2.5"), 0); srHops(ps) != "10.0.0.2 none" {
		t.Errorf("transport without colour: %s", srHops(ps))
	}

	// two lists behind one neighbor are two paths
	r.conf(strings.Replace(srteP1, " policy P1", " segment-list name B\n  index 1 mpls label 16003\n  index 2 mpls label 16002\n policy P1", 1) + "    explicit segment-list B weight 3\n")
	want("198.51.100.0/24", "10.0.0.3 16002 w3, 10.0.0.3 16005 w1")
	r.conf(srteP1)

	// a tunnel to the end point: the policy goes before it, all others take it
	*tun = map[int]teForward{9: {Name: "Tunnel1", Tail: ip("192.0.2.5"), Path: lfibPath{NextHop: ip("10.0.1.2"), Ifindex: 1, Out: []uint32{500}}}}
	m.TunnelsChanged()
	igp := &Route{Prefix: pfx("192.0.2.5/32"), NextHop: ip("10.0.0.2"), Ifindex: 1, Proto: "isis", Distance: 115}
	auto := *igp
	auto.NextHop, auto.Ifindex, auto.Backup, auto.repair = ip("192.0.2.5"), 9, igp, true
	m.Set(&auto)
	want("198.51.100.0/24", "10.0.0.3 16005")
	want("198.51.101.0/24", "10.0.1.2 500")
	if ps := m.TransportColor(ip("192.0.2.5"), 10); srHops(ps) != "10.0.0.3 16005" {
		t.Errorf("transport beside a tunnel: %s", srHops(ps))
	}
	r.conf(strings.Replace(srteP1, "policy P1", "policy P1\n  shutdown", 1))
	want("198.51.100.0/24", "10.0.1.2 500") // the policy is down: the tunnel
	r.conf(srteP1)
	m.Set(igp)
	steered()

	// the first segment fails: fast reroute's table decides
	n := f.deleted
	r.conf(strings.Replace(srteP1, "label 16003", "label 17999", 1))
	plain()
	if f.deleted != n {
		t.Error("a route was deleted while its policy went down")
	}
	// the next hop is gone: a policy does not make a route
	r.conf(srteP1)
	m.Delete("isis", pfx("192.0.2.5/32"))
	want("198.51.100.0/24", "none")
}

// A policy whose first link fails follows the repair, or the other link, at once.
func TestSRTEFollowsRepair(t *testing.T) {
	m, _, _ := srteRIB()
	r := newSRTERig(t, m, " policy D\n  color 10 end-point ipv4 192.0.2.5\n  candidate-paths\n   preference 1\n    dynamic\n")
	if got := srHops(m.TransportColor(ip("192.0.2.5"), 10)); got != "10.0.0.2 16005, 10.0.0.3 16005" {
		t.Fatal(got)
	}
	v := srteView()
	v.Prefixes[pfx("192.0.2.5/32")].Paths = via("10.0.0.2")
	r.s.publish("isis", v, nil)
	r.step()
	if got := srHops(m.TransportColor(ip("192.0.2.5"), 10)); got != "10.0.0.2 16005" {
		t.Error(got)
	}
	// a VPN route in a VRF and an option B swap go the policy's way too
	r.conf(srteP1)
	inner := &fakeFIB{routes: map[netip.Prefix]Route{}}
	vf := &vrfFIB{inner: inner, global: m, mpls: true}
	if err := vf.Replace(&Route{Prefix: pfx("172.16.1.0/24"), Proto: "bgp", Encap: "mpls", NextHop: ip("192.0.2.5"), Labels: []uint32{1000}, Color: 10}); err != nil {
		t.Fatal(err)
	}
	got := inner.routes[pfx("172.16.1.0/24")]
	if routeText(&got) != "10.0.0.3 16005 1000" || got.Color != 0 {
		t.Errorf("vpn route: %+v", got)
	}
	lf := newBGPLFIB(m, &recLFIB{m: map[uint32][]lfibPath{}})
	lf.sync([]bgpLocalLabel{{Label: 500, N: prefixNLRI(pfx("10.9.0.0/16")), NH: ip("192.0.2.5"), Out: []uint32{40}, Color: 10}})
	if e := lf.entries(); len(e) != 1 || e[0].Paths[0].NextHop != ip("10.0.0.3") || !slices.Equal(e[0].Paths[0].Out, []uint32{16005, 40}) {
		t.Errorf("swap: %+v", e)
	}
}

// The whole manager: policies come and go with it, and with the network.
func TestSRTERun(t *testing.T) {
	m, f, _ := srteRIB()
	s, lf, a := testSR(m)
	m.SetPolicies(s.policyPaths)
	c, err := parseIOS("router-id 10.255.0.1\nsegment-routing traffic-eng\n" + srteP1)
	if err != nil {
		t.Fatal(err)
	}
	s.setPolicies(compileSRTE(c.srTE()))
	m.Set(coloured("198.51.100.0/24", "192.0.2.5", 10))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	route := func(want string) {
		t.Helper()
		eventually(t, 10*time.Second, want, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return routeText(f.route("198.51.100.0/24")) == want
		})
	}
	down := func(why string) {
		t.Helper()
		eventually(t, 10*time.Second, why, func() bool {
			ps := s.Policies(time.Now()).Policies
			return len(ps) == 1 && !ps[0].Up && strings.Contains(ps[0].Problem, why)
		})
	}
	down("not configured")
	s.configure(testSRParams(), nil, nil)
	down("no IGP")
	s.publish("isis", srteView(), nil)
	route("10.0.0.3 16005")
	s.publish("isis", nil, nil)
	down("no IGP")
	s.publish("isis", srteView(), nil)
	route("10.0.0.3 16005")
	eventually(t, 10*time.Second, "the binding SID in show mpls", func() bool {
		st := &MPLSStatus{Kernel: true}
		s.addMPLSStatus(st)
		return slices.ContainsFunc(st.Forwarding, func(e lfibEntry) bool { return e.Proto == "sr-policy" })
	})
	cancel()
	<-done
	route("10.0.0.2 none")
	lf.mu.Lock()
	defer lf.mu.Unlock()
	if len(lf.m) != 0 || slices.Contains(slices.Collect(maps.Values(a.used)), labelOwnerSRPolicy) {
		t.Errorf("left behind: %v %v", lf.m, a.used)
	}
}

func TestRouteColor(t *testing.T) {
	a := &pathAttrs{ExtCommunities: []uint64{colorCommunity(5), rtOf(t, "65000:1"), colorCommunity(9), colorCommunity(7) | 1<<46}}
	if routeColor(a.ExtCommunities) != 9 {
		t.Error("the highest colour counts")
	}
	setColor(a, 3)
	if len(a.ExtCommunities) != 2 || routeColor(a.ExtCommunities) != 3 || !hasRT(a, "65000:1") {
		t.Errorf("%x", a.ExtCommunities)
	}
	c, err := parseIOS("router-id 10.255.0.1\nroute-map C permit 10\n set extcommunity color 20\n")
	if err != nil {
		t.Fatal(err)
	}
	b, se, _ := policyBGP(t, c.Policy, NeighborConfig{RouteMapIn: "C"})
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), ceAttrs(), nil)
	if d := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]; d == nil || routeColor(d.best.Attrs.ExtCommunities) != 20 {
		t.Errorf("route-map: %+v", d)
	}
}

func TestCLIShowSRPolicy(t *testing.T) {
	r := newSRTERig(t, newMainRIB(nil), srteP1+" policy P2\n  color 20 end-point ipv4 192.0.2.77\n  candidate-paths\n   preference 5\n    dynamic\n")
	r.s.setBGPPolicy("x", &srteBGPCand{srteKey: srteKey{10, ip("192.0.2.5")}, srteCand: srteCand{Pref: 50, Origin: srteFromBGP, Node: srteNode{65000, ip("7.7.7.7")}, Disc: 3,
		Name: "blue", Lists: []srteList{{Weight: 1, Segs: []srteSeg{{Label: 16002}}}}}})
	r.step()
	b, err := json.Marshal(r.s.Policies(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/segment-routing/policies", func(w http.ResponseWriter, _ *http.Request) { w.Write(b) })
	mux.HandleFunc("/api/rib", func(w http.ResponseWriter, _ *http.Request) {
		var es []RIBEntry
		for i, x := range []struct {
			color uint32
			nh    string
		}{{10, "192.0.2.5"}, {20, "192.0.2.77"}, {30, "192.0.2.5"}} {
			es = append(es, RIBEntry{Route: Route{Prefix: pfx(fmt.Sprintf("198.51.%d.0/24", 100+i)), NextHop: ip(x.nh), Proto: "bgp", Color: x.color}, Selected: true})
		}
		json.NewEncoder(w).Encode(es)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	run := func(line string, want ...string) string {
		t.Helper()
		c, out, _ := newVRFCLI(t)
		c.api = strings.TrimPrefix(srv.URL, "http://")
		text := cliRun(t, c, out, line)
		wantLines(t, text, want...)
		return text
	}
	bsid := r.policy("P1").BindingSID
	all := run("show segment-routing traffic-eng policy",
		"Name: P1 (Color: 10 End-point: 192.0.2.5)", "  Status: up for 0s", fmt.Sprintf("  Binding SID: %d", bsid),
		"    Preference 100 (configuration): active", "      Explicit: segment-list VIA3, weight 1", "        Labels: 16003 16005",
		"    Preference 50 (bgp, 65000:7.7.7.7, discriminator 3): valid", "      Name: blue", "        Labels: 16002",
		"Name: P2 (Color: 20 End-point: 192.0.2.77)", "    Reason: no prefix SID is known for 192.0.2.77", "    Traffic with this colour takes the IGP's path to the next hop",
		"    Preference 5 (configuration): not valid", "      Dynamic: metric type igp")
	t.Log("\n" + all)
	if one := run("show segment-routing traffic-eng policy name P2", "Name: P2 (Color: 20 End-point: 192.0.2.77)"); strings.Contains(one, "P1") {
		t.Errorf("not one policy:\n%s", one)
	}
	run("show ip route 198.51.100.1", "    Color 10, segment routing policy P1")
	run("show ip route 198.51.101.1", "    Color 20, segment routing policy P2 is down: IGP path")
	run("show ip route 198.51.102.1", "    Color 30, no segment routing policy: IGP path")
	run("show segment-routing traffic-eng policy name P9", "% No such segment routing policy")
	t.Log("\n" + run("show segment-routing traffic-eng policy summary"))
}

// The limit takes the oldest, and a policy of both sources has the paths of both.
func TestSRTEManyFromBGP(t *testing.T) {
	r := newSRTERig(t, newMainRIB(nil), srteP1)
	for i := range srteMaxBGP + 5 {
		r.s.setBGPPolicy(fmt.Sprint(i), &srteBGPCand{srteKey: srteKey{uint32(i + 10), ip("192.0.2.5")}, srteCand: srteCand{Pref: 200, Origin: srteFromBGP, Node: srteNode{65000, ip("7.7.7.7")},
			Lists: []srteList{{Weight: 1, Segs: []srteSeg{{Label: 16002}}}}}})
	}
	start := time.Now()
	r.step()
	t.Logf("%d policies in %v", srteMaxBGP, time.Since(start))
	st := r.s.Policies(time.Now())
	if len(st.Policies) != srteMaxBGP || st.Ignored != 5 || len(r.s.pol.ids) != srteMaxBGP {
		t.Fatalf("%d policies, %d ignored, %d labels", len(st.Policies), st.Ignored, len(r.s.pol.ids))
	}
	if p := r.policy("P1"); len(p.Candidates) != 2 || p.Candidates[0].Origin != "bgp" || !p.Candidates[0].Active {
		t.Errorf("P1: %+v", p)
	}
	r.s.clearBGPPolicies()
	r.step()
	if p := r.policy("P1"); len(p.Candidates) != 1 || !p.Candidates[0].Active || len(r.s.pol.ids) != 1 {
		t.Errorf("after BGP stopped: %+v", p)
	}
}
