package main

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLLGRCapability(t *testing.T) {
	o := &bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4, famIPv6}, GRTime: 120,
		LLGR: map[afiSafi]llgrFam{famIPv4: {Fwd: true, Time: 86400}, famIPv6: {Time: llgrMaxTime}}}
	got, err := decodeOpen(encodeOpen(o)[bgpHeaderLen:])
	if err != nil || !reflect.DeepEqual(got.LLGR, o.LLGR) || !got.GRSeen {
		t.Fatalf("%+v %v", got.LLGR, err)
	}
	if got, _ := decodeOpen(encodeOpen(&bgpOpenMsg{ASN: 1, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}, GRTime: 120})[bgpHeaderLen:]); got.LLGR != nil {
		t.Error("capability without configuration")
	}
	// truncated entries are ignored
	if m := decodeLLGRCap([]byte{0, 1, 1, 0x80, 0, 0}); len(m) != 0 {
		t.Errorf("%v", m)
	}
	b := &BGP{cfg: &BGPConfig{LLGRStaleTime: 300}}
	o = &bgpOpenMsg{GRTime: 120, GRFams: map[afiSafi]bool{famIPv4: true}}
	b.llgrOpen(o, []afiSafi{famIPv4, famIPv6})
	if o.LLGR[famIPv4] != (llgrFam{Fwd: true, Time: 300}) || o.LLGR[famIPv6] != (llgrFam{Time: 300}) {
		t.Errorf("%+v", o.LLGR)
	}
	o = &bgpOpenMsg{}
	b.llgrOpen(o, []afiSafi{famIPv4})
	if o.LLGR != nil {
		t.Error("LLGR without the graceful restart capability")
	}
}

func llgrBGP(t *testing.T, peerTime uint32) (*BGP, *session, *session) {
	t.Helper()
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.StalePathTime, b.cfg.LLGRStaleTime = 1, 3600
	se.grFams = map[afiSafi]bool{famIPv4: true}
	se.grTime = 5 * time.Second
	se.grRecv = &bgpOpenMsg{GRSeen: true, GRFams: se.grFams, LLGR: map[afiSafi]llgrFam{famIPv4: {Fwd: true, Time: peerTime}}}
	b.sessions[se] = struct{}{}
	b.sessions[si] = struct{}{}
	return b, se, si
}

func TestLLGRHelperPhases(t *testing.T) {
	t.Parallel()
	b, se, si := llgrBGP(t, 2)
	keep, noLLGR := prefixNLRI(pfx("10.1.0.0/16")), prefixNLRI(pfx("10.2.0.0/16"))
	b.addPath(se, keep, grAttrs(), nil)
	a := grAttrs()
	a.Communities = []uint32{commNoLLGR}
	b.addPath(se, noLLGR, a, nil)
	// a worse path from the iBGP neighbor for the kept prefix
	b.addPath(si, keep, &pathAttrs{NextHop: ip("10.0.1.2"), ASPath: []asSegment{{asSequence, []uint32{65009, 65008, 65007}}}, HasLocalPref: true, LocalPref: 50}, nil)
	b.mu.Lock()
	if b.dests[keep].best.src != se {
		t.Fatal("setup: the eBGP path must win")
	}
	b.mu.Unlock()
	b.sessionDown(se)
	b.mu.Lock()
	if len(b.dests) != 2 || !b.dests[keep].best.stale || b.dests[keep].best.src != se {
		t.Fatal("restart-time phase: the stale path stays best")
	}
	b.mu.Unlock()
	// the restart-time phase (1 s) ends: the long-lived phase starts
	waitFor(t, 5*time.Second, "long-lived phase", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		d := b.dests[keep]
		return d != nil && len(d.paths) == 2 && slices.ContainsFunc(d.paths, func(x *bgpPath) bool { return x.llgrStale() })
	})
	b.mu.Lock()
	d := b.dests[keep]
	if d.best.src != si {
		t.Error("a long-lived stale path must lose to every other path")
	}
	if _, ok := b.dests[noLLGR]; ok {
		t.Error("a NO_LLGR route must go when the long-lived phase starts")
	}
	var stale *bgpPath
	for _, x := range d.paths {
		if x.src == se {
			stale = x
		}
	}
	// only neighbors that sent the capability get long-lived stale routes
	other := &session{peer: &Peer{addr: ip("10.0.3.2"), cfg: NeighborConfig{RemoteAS: 65003}}, local4: ip("10.0.3.1"), families: se.families, adjOut: map[nlri]struct{}{}}
	if b.exportAttrs(other, stale) != nil {
		t.Error("long-lived stale route advertised to a neighbor without LLGR")
	}
	other.grRecv = &bgpOpenMsg{LLGR: map[afiSafi]llgrFam{}}
	if x := b.exportAttrs(other, stale); x == nil || !slices.Contains(x.Communities, commLLGRStale) {
		t.Errorf("LLGR neighbor: %+v", x)
	}
	g := b.grNeighbors()[se.peer]
	b.mu.Unlock()
	if g == nil || g.LLGRRoutes != 1 || len(g.LLGRFamilies) != 1 {
		t.Errorf("status %+v", g)
	}
	// the neighbor's 2 s stale time (shorter than ours) runs out
	waitFor(t, 5*time.Second, "long-lived expiry", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.dests[keep].paths) == 1 && b.stale[se.peer] == nil
	})
}

// A neighbor with restart time 0 goes straight to the long-lived phase; its return with
// the F bit and End-of-RIB end it.
func TestLLGRHelperImmediateThenEndOfRIB(t *testing.T) {
	b, se, _ := llgrBGP(t, 3600)
	se.grTime = 0
	n := prefixNLRI(pfx("10.1.0.0/16"))
	gone := prefixNLRI(pfx("10.3.0.0/16"))
	b.addPath(se, n, grAttrs(), nil)
	b.addPath(se, gone, grAttrs(), nil)
	b.sessionDown(se)
	b.mu.Lock()
	if d := b.dests[n]; d == nil || !d.best.llgrStale() {
		t.Fatal("restart time 0: not long-lived stale at once")
	}
	if st := b.stale[se.peer]; st == nil || st.until[famIPv4].IsZero() {
		t.Fatal("no long-lived deadline")
	}
	b.mu.Unlock()
	ns := &session{peer: se.peer, local4: se.local4, families: se.families, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1),
		grRecv: &bgpOpenMsg{GRSeen: true, LLGR: map[afiSafi]llgrFam{famIPv4: {Fwd: true, Time: 3600}}}}
	b.sessionUp(ns)
	b.mu.Lock()
	if len(b.dests) != 2 {
		t.Fatal("LLGR F bit set: the long-lived routes stay until End-of-RIB")
	}
	b.mu.Unlock()
	b.handleUpdate(ns, &bgpUpdateMsg{Attrs: grAttrs(), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}})
	b.handleUpdate(ns, &bgpUpdateMsg{})
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := b.dests[n]; d == nil || d.best.llgrStale() || d.best.src != ns {
		t.Error("refreshed route still stale")
	}
	if _, ok := b.dests[gone]; ok || b.stale[se.peer] != nil {
		t.Error("End-of-RIB must end the long-lived phase")
	}
}

func TestLLGRNotKeptWithoutConfig(t *testing.T) {
	b, se, _ := llgrBGP(t, 3600)
	b.cfg.LLGRStaleTime = 0
	se.grFams = nil
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	b.sessionDown(se)
	if len(b.dests) != 0 {
		t.Error("routes kept although long-lived graceful restart is not configured")
	}
}

func TestLLGRIOS(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n bgp graceful-restart\n bgp long-lived-graceful-restart stale-time 86400\n neighbor 10.0.0.2 remote-as 65002\nend\n")
	if err != nil || c.BGP.LLGRStaleTime != 86400 {
		t.Fatal(err)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " bgp long-lived-graceful-restart stale-time 86400\n") {
		t.Fatal(text)
	}
	if d, err := parseIOS(text); err != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"router bgp 65000\n bgp long-lived-graceful-restart stale-time 60\n",
		"router bgp 65000\n bgp graceful-restart\n bgp long-lived-graceful-restart stale-time 16777216\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad + "end\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// An outbound "set community" without additive must not hide that a route is stale.
func TestLLGRStaleSurvivesExportPolicy(t *testing.T) {
	best := &bgpPath{Attrs: &pathAttrs{Communities: []uint32{commLLGRStale}}}
	a := keepLLGRStale(best, &pathAttrs{Communities: []uint32{65001<<16 | 77}})
	if !slices.Contains(a.Communities, commLLGRStale) || !slices.Contains(a.Communities, 65001<<16|77) {
		t.Fatalf("communities %v", a.Communities)
	}
	if keepLLGRStale(best, nil) != nil {
		t.Fatal("a filtered route must stay filtered")
	}
	fresh := &bgpPath{Attrs: &pathAttrs{}}
	if a := keepLLGRStale(fresh, &pathAttrs{}); len(a.Communities) != 0 {
		t.Fatalf("fresh route got %v", a.Communities)
	}
}

// The only path of a prefix entering the long-lived phase is exported again (with
// LLGR_STALE): an edit in place left the best path unchanged, so nothing was sent.
func TestLLGRStaleReexported(t *testing.T) {
	t.Parallel()
	b, se, _ := llgrBGP(t, 2)
	keep := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPath(se, keep, grAttrs(), nil)
	var announced atomic.Bool
	b.mu.Lock()
	b.onBest = func(n nlri, best *bgpPath) {
		if n == keep && best != nil && best.llgrStale() {
			announced.Store(true)
		}
	}
	b.mu.Unlock()
	b.sessionDown(se)
	waitFor(t, 5*time.Second, "long-lived stale best path announced", announced.Load)
}
