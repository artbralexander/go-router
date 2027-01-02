package main

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// liveCopy is h as the next process reads it.
func liveCopy(t *testing.T, h *liveIGPs) *liveIGPs {
	t.Helper()
	b, err := json.Marshal(liveHandover{Format: liveFormat, IGPs: h})
	if err != nil {
		t.Fatal(err)
	}
	var out liveHandover
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out.IGPs
}

// Redistribution goes on with the old process's routes until a prefix has a route again, or
// until the wait ends.
func TestLiveRedistHeld(t *testing.T) {
	old := newMainRIB(nil)
	testConnected(old, "10.0.0.0/24")
	info := &ospfRouteInfo{Type: 2, Area: 7, RouterID: 9, Domain: 0x0005_0a01_0203_0200}
	for _, r := range []*Route{
		{Prefix: pfx("10.1.0.0/16"), Proto: "bgp", Distance: 20, Metric: 5, NextHop: ip("10.0.0.2"), Encap: "mpls", Labels: []uint32{16}, ospf: info},
		{Prefix: pfx("10.2.0.0/16"), Proto: "bgp", Distance: 20, NextHop: ip("10.0.0.2"), Tag: 77},
		{Prefix: pfx("10.3.0.0/16"), Proto: "static", Distance: 1, NextHop: ip("10.0.0.3")},
		{Prefix: pfx("0.0.0.0/0"), Proto: "isis", Distance: 115, NextHop: ip("10.0.0.3")},
	} {
		old.Set(r)
	}
	if len(old.liveRedist()) != 1 {
		t.Errorf("nobody redistributes, yet %+v is handed over", old.liveRedist())
	}
	before := old.RedistSet("ospf", []string{"bgp"})
	h := liveCopy(t, &liveIGPs{Redist: map[string][]liveRoute{"": old.liveRedist()}})
	if len(h.Redist[""]) != 3 { // the static one is in no set
		t.Fatalf("handed over: %+v", h.Redist)
	}
	m := newMainRIB(nil)
	m.hold(h.Redist[""])
	sub := m.Subscribe()
	got := m.RedistSet("ospf", []string{"bgp", "static"})
	if len(got) != 2 {
		t.Fatalf("offered: %+v", got)
	}
	a, b := got[pfx("10.1.0.0/16")], before[pfx("10.1.0.0/16")]
	if !a.fromVPN() || a.Metric != 5 || !sameOSPFInfo(a.ospf, b.ospf) || got[pfx("10.2.0.0/16")].Tag != 77 {
		t.Errorf("changed on the way: %+v, was %+v", a, b)
	}
	if len(m.RedistSet("bgp", []string{"bgp", "isis"})) != 0 {
		t.Error("BGP must not export old routes as its own")
	}
	if d := ribDefault(m, pfx("0.0.0.0/0"), "ospf"); d == nil || d.Proto != "isis" {
		t.Errorf("default route: %+v", d)
	}
	if ribDefault(m, pfx("0.0.0.0/0"), "isis") != nil {
		t.Error("a protocol's own default is offered to it")
	}
	if _, ok := m.selectedExact(pfx("10.1.0.0/16")); ok {
		t.Error("an old route is selected")
	}
	testConnected(m, "10.0.0.0/24")
	m.Set(&Route{Prefix: pfx("10.2.0.0/16"), Proto: "bgp", Distance: 20, NextHop: ip("10.0.0.2"), Tag: 78})
	if got = m.RedistSet("ospf", []string{"bgp"}); got[pfx("10.2.0.0/16")].Tag != 78 || len(got) != 2 {
		t.Errorf("the new route does not replace the old one: %+v", got)
	}
	if l := m.liveRedist(); len(l) != 3 { // back to the old version during the trial
		t.Errorf("the next handover: %+v", l)
	}
	for len(sub) > 0 {
		<-sub
	}
	if n := m.dropHeld(); n != 2 || len(sub) != 1 {
		t.Errorf("%d dropped, %d notified", n, len(sub))
	}
	if got = m.RedistSet("ospf", []string{"bgp"}); len(got) != 1 {
		t.Errorf("afterwards: %+v", got)
	}
	if m.dropHeld() != 0 || newMainRIB(nil).dropHeld() != 0 {
		t.Error("nothing to drop")
	}
}

// Instances in VRFs find their restart and the routes of their own table.
func TestLiveGRInVRFs(t *testing.T) {
	c, err := parseIOS(igpVRFText)
	if err != nil {
		t.Fatal(err)
	}
	var vrf string
	for _, in := range c.igpInstances() {
		if in.VRF != "" && in.OSPF != nil {
			vrf = in.VRF
		}
	}
	table := c.vrfTable(vrf)
	stale, back, other := pfx("10.1.0.0/24"), pfx("10.2.0.0/24"), pfx("10.3.0.0/24")
	now := time.Now().Unix()
	setLiveIGPs(liveCopy(t, &liveIGPs{Grace: []liveGrace{
		{Proto: "ospf", VRF: vrf, At: now, For: 60, Shams: []netip.Addr{ip("192.0.2.9")}},
		{Proto: "isis", VRF: "gone", At: now, For: 60},
		{Proto: "ospf6", VRF: vrf, At: now - 3600, For: 60}}}))
	defer setLiveIGPs(nil)
	var gone []grKey
	kernel := func(tab uint32) func(string) ([]grKey, error) {
		return func(proto string) ([]grKey, error) {
			if proto == "ospf6" {
				return []grKey{{tab, pfx("2001:db8::/64")}}, nil
			}
			return []grKey{{tab, stale}, {tab, back}}, nil
		}
	}
	del := func(string) func(grKey) error { return func(k grKey) error { gone = append(gone, k); return nil } }
	liveGRPrepare(c, kernel, del)
	if len(gone) != 1 || gone[0] != (grKey{table, pfx("2001:db8::/64")}) {
		t.Errorf("the instance that comes too late: %v", gone)
	}
	if b := igpGRTakeBoot("ospf"); b != nil {
		t.Error("the default instance takes a VRF's restart")
	}
	igpGRRelease(c) // it is configured: stays
	b := igpGRTakeBoot(igpBootKey("ospf", vrf))
	if b == nil || b.kept != 2 || len(b.shams) != 1 {
		t.Fatalf("no restart: %+v", b)
	}
	igpNoteWrite(table, back)
	igpNoteWrite(rtTableMain, stale)
	igpNoteWrite(table, other)
	gone = nil
	if b.sweep.run(); len(gone) != 1 || gone[0] != (grKey{table, stale}) {
		t.Errorf("swept %v", gone)
	}
	liveGRPrepare(c, kernel, del)
	if igpGRTakeBoot(igpBootKey("ospf", vrf)) != nil {
		t.Error("the restart is there twice")
	}
}

// liveReplaceOSPF ends o as a live upgrade does and returns how the next one starts.
func liveReplaceOSPF(t *testing.T, o *OSPF, stop func(), shams []netip.Addr) func(*OSPF) {
	t.Helper()
	o.graceStop(30*time.Second, graceReasonRestart, time.Second)
	h := liveCopy(t, &liveIGPs{Redist: map[string][]liveRoute{"red": o.mrib.liveRedist()}})
	stop()
	return func(n *OSPF) {
		n.gr = igpGR{restarting: true, restarted: true, started: time.Now(), until: time.Now().Add(30 * time.Second),
			sweep: newIGPSweep("ospf", nil, nil), shams: shams}
		n.mrib.hold(h.Redist["red"])
	}
}

// A PE is replaced. Its OSPF is back before BGP has the routes of the VPN: its customer must
// not lose them, neither the inter-area nor the external ones.
func TestLivePEKeepsVPNRoutes(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	ce := l.router("ce", "10.0.0.1", OSPFConfig{}, labIf{seg: "s", addr: "10.1.0.1/24", cost: 10}, labIf{addr: "10.11.0.1/32", loop: true})
	l1, stop := grSubLab(t, l)
	pe := func(l *ospfLab, prep func(*OSPF)) *OSPF {
		l.prep = func(o *OSPF) {
			testConnected(o.mrib, "10.1.0.0/24")
			peMode(&OSPFPEConf{DomainID: "10.255.0.1"}, 65000)(o)
			if prep != nil {
				prep(o)
			}
		}
		return l.router("pe", "192.0.2.1", OSPFConfig{Redistribute: []string{"bgp"}}, labIf{seg: "s", addr: "10.1.0.2/24", cost: 10})
	}
	d, _ := parseOSPFDomain("10.255.0.1")
	vpn := func(p string, i *ospfRouteInfo) *Route {
		return &Route{Prefix: pfx(p), Proto: "bgp", Distance: distIBGP, Metric: 7, NextHop: ip("10.1.0.1"), Encap: "mpls", Labels: []uint32{9}, ospf: i}
	}
	inter, ext, lost := vpn("10.50.0.0/16", &ospfRouteInfo{Type: 2, Domain: d}), vpn("10.51.0.0/16", nil), vpn("10.52.0.0/16", nil)
	old := pe(l1, nil)
	for _, r := range []*Route{inter, ext, lost} {
		old.mrib.Set(r)
	}
	ospfWantRoute(t, ce, "10.50.0.0/16", 17)
	ospfWantRoute(t, ce, "10.51.0.0/16", 0)
	ospfWantRoute(t, ce, "10.52.0.0/16", 0)
	done := make(chan struct{})
	gone := grWatch(ce.route, done, "10.50.0.0/16", "10.51.0.0/16")
	prep := liveReplaceOSPF(t, old, func() { stop(); l1.wg.Wait() }, nil)
	l2, _ := grSubLab(t, l)
	next := pe(l2, prep)
	eventually(t, 20*time.Second, "restart over", func() bool { return !next.Status().GR.Restarting })
	time.Sleep(time.Second) // BGP takes longer
	ospfWantRoute(t, ce, "10.52.0.0/16", 0)
	next.mrib.Set(inter)
	next.mrib.Set(ext)
	time.Sleep(300 * time.Millisecond)
	next.mrib.dropHeld()
	eventually(t, 10*time.Second, "the route that did not come back is withdrawn", func() bool { _, ok := ce.route("10.52.0.0/16"); return !ok })
	close(done)
	if n := gone.Load(); n != 0 {
		t.Errorf("the customer lost routes %d times", n)
	}
}

// The same with a sham link, which returns only with the VPN's routes: the restart waits for
// it, so the customer's traffic does not move to the backdoor.
func TestLivePEKeepsShamLink(t *testing.T) {
	t.Parallel()
	net := &shamNet{}
	l := newOSPFLab(t)
	conf := func(r ...string) OSPFConfig { return OSPFConfig{Redistribute: r} }
	s := &shamSites{net: net}
	s.ce1 = l.router("ce1", "10.0.0.1", conf(), labIf{seg: "s1", addr: "10.1.0.1/24", cost: 10}, labIf{seg: "bd", addr: "10.9.0.1/24", cost: 100}, labIf{addr: "10.11.0.1/32", loop: true})
	s.ce2 = l.router("ce2", "10.0.0.2", conf(), labIf{seg: "s2", addr: "10.2.0.1/24", cost: 10}, labIf{seg: "bd", addr: "10.9.0.2/24", cost: 100}, labIf{addr: "10.22.0.1/32", loop: true})
	c := OSPFShamConf{Cost: 5}
	l.prep = shamPE(net, shamB, shamA, c)
	s.pe2 = l.router("pe2", "192.0.2.2", conf("bgp"), labIf{seg: "s2", addr: "10.2.0.2/24", cost: 10})
	testConnected(s.pe2.mrib, "10.2.0.0/24")
	pe1 := func(l *ospfLab, prep func(*OSPF)) *OSPF {
		l.prep = func(o *OSPF) {
			shamPE(net, shamA, shamB, c)(o)
			testConnected(o.mrib, "10.1.0.0/24")
			if prep != nil {
				prep(o)
			}
		}
		return l.router("pe1", "192.0.2.1", conf("bgp"), labIf{seg: "s1", addr: "10.1.0.2/24", cost: 10})
	}
	l1, stop := grSubLab(t, l)
	s.pe1 = pe1(l1, nil)
	s.vpn = newTestVPN(t, s.pe1.mrib, s.pe2.mrib)
	s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 pe1 pe2 ce2")
	s.wantPath(t, s.ce2, "10.11.0.1/32", "ce2 pe2 pe1 ce1")
	h := &vrfIGP{ospf: s.pe1}
	r := &Router{vrfIGPs: map[string]*vrfIGP{"red": h}}
	eventually(t, 10*time.Second, "the sham link is full", func() bool { return len(r.upShams("red", "ospf")) == 1 })
	shams := r.upShams("red", "ospf")
	if !slices.Equal(shams, []netip.Addr{ip(shamB)}) {
		t.Fatalf("sham links up: %v", shams)
	}

	done := make(chan struct{})
	lost := grWatch(func(p string) (*Route, bool) {
		x, ok := s.ce1.route(p)
		return x, ok && x.Metric == 25
	}, done, "10.22.0.1/32")
	s.vpn.mu.Lock() // BGP says nothing from here on
	s.vpn.frozen = func() (bool, bool) { return true, true }
	s.vpn.mu.Unlock()
	prep := liveReplaceOSPF(t, s.pe1, func() { stop(); l1.wg.Wait() }, shams)
	l2, _ := grSubLab(t, l)
	next := pe1(l2, prep)
	time.Sleep(2 * time.Second)
	if !next.Status().GR.Restarting {
		t.Fatal("the restart is over without the sham link")
	}
	s.vpn.mu.Lock()
	s.vpn.ribs[0], s.vpn.have[0] = next.mrib, nil
	s.vpn.frozen = func() (bool, bool) { return next.Status().GR.Restarting, false }
	s.vpn.mu.Unlock()
	eventually(t, 20*time.Second, "restart over", func() bool { return !next.Status().GR.Restarting })
	if why := next.Status().GR.ExitReason; !strings.Contains(why, "re-formed") {
		t.Errorf("ended by %q", why)
	}
	time.Sleep(time.Second)
	next.mrib.dropHeld()
	time.Sleep(time.Second)
	close(done)
	if n := lost.Load(); n != 0 {
		t.Errorf("ce1 left the path over the VPN %d times", n)
	}
	s.pe1 = next
	s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 pe1 pe2 ce2")
	s.wantPath(t, s.ce2, "10.11.0.1/32", "ce2 pe2 pe1 ce1")
}
