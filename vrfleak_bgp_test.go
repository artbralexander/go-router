package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// leakRig: VRFs a and b, each with a RIB and a BGP instance, leaking both ways.
type leakRig struct {
	a, b     *BGP
	aCE, bCE *session // eBGP neighbors (AS 65002 in a, 65003 in b)
	bIBGP    *session
	l        *vrfLeaker
}

func newLeakRig(t *testing.T) *leakRig {
	t.Helper()
	a, aCE, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b, bCE, bI := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	a.vrf, b.vrf = "a", "b"
	bCE.peer.cfg.RemoteAS = 65003
	a.mrib.Set(&Route{Prefix: pfx("10.0.0.0/24"), Proto: "connected", Ifindex: 11})
	b.mrib.Set(&Route{Prefix: pfx("10.9.0.0/24"), Proto: "connected", Ifindex: 12})
	ribs := map[string]*MainRIB{"a": a.mrib, "b": b.mrib}
	bgps := map[string]*BGP{"a": a, "b": b}
	l := newVRFLeaker(func(n string) *MainRIB { return ribs[n] })
	l.bgpOf = func(n string) *BGP { return bgps[n] }
	return &leakRig{a: a, b: b, aCE: aCE, bCE: bCE, bIBGP: bI, l: l}
}

func (r *leakRig) configure(t *testing.T, extra string) {
	t.Helper()
	c, err := parseIOS("router-id 1.1.1.1\nvrf definition a\n route-target both 65000:1\nvrf definition b\n route-target both 65000:1\n" + extra)
	if err != nil {
		t.Fatal(err)
	}
	r.a.pol, r.b.pol = c.policy, c.policy
	r.l.configure(nil, c)
}

func ceLearned() *pathAttrs {
	return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002, 64512}}},
		MED: 5, HasMED: true, Communities: []uint32{65002<<16 | 1}, LargeCommunities: []largeComm{{65002, 1, 2}}}
}

func TestVRFLeakBGPAttributes(t *testing.T) {
	r := newLeakRig(t)
	r.a.addPath(r.aCE, prefixNLRI(pfx("10.21.0.0/16")), ceLearned(), nil)
	// a route a's BGP originates (as with redistribute static), and one it does not have
	r.a.mrib.Set(&Route{Prefix: pfx("10.11.0.0/16"), Proto: "static", NextHop: ip("10.0.0.7"), Distance: 1, Metric: 3})
	r.a.setLocal(prefixNLRI(pfx("10.11.0.0/16")), &pathAttrs{Origin: originIncomplete, NextHop: ip("10.0.0.7"), MED: 3, HasMED: true}, nil)
	r.a.mrib.Set(&Route{Prefix: pfx("10.31.0.0/16"), Proto: "ospf", NextHop: ip("10.0.0.9"), Distance: 110, Metric: 20})
	r.configure(t, "")

	best := bestOf(r.b, "10.21.0.0/16")
	if best == nil || best.importKey != leakKey("a") || best.vpn == nil || best.vpn.SrcVRF != "a" {
		t.Fatalf("not imported into b's BGP: %+v", best)
	}
	at := best.Attrs
	if at.asPathString() != "65002 64512" || at.Origin != originIGP || !at.HasMED || at.MED != 5 ||
		communitiesString(at.Communities) != "65002:1" || largeCommsString(at.LargeCommunities) != "65002:1:2" || !hasRT(at, "65000:1") {
		t.Fatalf("attributes lost: %s %+v", extCommsText(at.ExtCommunities), at)
	}
	// the RIB route forwards, through a's interface; BGP adds no route of its own
	if rr := ribSelected(r.b.mrib, "10.21.0.0/16"); rr == nil || rr.Proto != "leak" || rr.LeakFrom != "a" || rr.Ifindex != 11 || rr.NextHop != ip("10.0.0.2") {
		t.Fatalf("RIB: %+v", rr)
	}
	for _, e := range r.b.mrib.All() {
		if e.Proto == "bgp" {
			t.Fatalf("leaked path installed as a BGP route: %+v", e)
		}
	}
	// what b's neighbors receive: the AS path and communities, our AS in front for eBGP
	r.b.mu.Lock()
	ebgp, ibgp := r.b.exportAttrs(r.bCE, best), r.b.exportAttrs(r.bIBGP, best)
	r.b.mu.Unlock()
	if ebgp == nil || ebgp.asPathString() != "65000 65002 64512" || communitiesString(ebgp.Communities) != "65002:1" || ebgp.NextHop != ip("10.0.0.1") {
		t.Fatalf("to eBGP: %+v", ebgp)
	}
	if ibgp == nil || ibgp.asPathString() != "65002 64512" || ibgp.LocalPref != 100 || ibgp.NextHop != ip("10.0.1.1") || ibgp.MED != 5 {
		t.Fatalf("to iBGP: %+v", ibgp)
	}
	// locally originated in a: origin and MED as a's BGP has them
	if b := bestOf(r.b, "10.11.0.0/16"); b == nil || b.Attrs.Origin != originIncomplete || b.Attrs.MED != 3 || b.Attrs.asPathString() != "" {
		t.Fatalf("a's redistributed route: %+v", b)
	}
	// not in a's BGP: leaked in the RIB only
	if b := bestOf(r.b, "10.31.0.0/16"); b != nil {
		t.Fatalf("OSPF route that a's BGP does not have went into b's BGP: %+v", b.Attrs)
	}
	if rr := ribSelected(r.b.mrib, "10.31.0.0/16"); rr == nil || rr.Proto != "leak" {
		t.Fatalf("OSPF route not leaked: %+v", rr)
	}

	// attribute changes follow (no RIB change): a new community
	na := ceLearned()
	na.Communities = append(na.Communities, 65002<<16|9)
	r.a.addPath(r.aCE, prefixNLRI(pfx("10.21.0.0/16")), na, nil)
	r.l.sync()
	if b := bestOf(r.b, "10.21.0.0/16"); b == nil || communitiesString(b.Attrs.Communities) != "65002:1 65002:9" {
		t.Fatalf("community change not followed: %+v", b)
	}
	// withdrawal follows
	r.a.withdrawPath(r.aCE, prefixNLRI(pfx("10.21.0.0/16")))
	r.l.sync()
	if b := bestOf(r.b, "10.21.0.0/16"); b != nil {
		t.Fatalf("withdrawn route stays in b's BGP: %+v", b)
	}
	if rr := ribSelected(r.b.mrib, "10.21.0.0/16"); rr != nil {
		t.Fatalf("withdrawn route stays in b's RIB: %+v", rr)
	}
	// listing
	ls := r.l.routes("b")
	if len(ls) != 3 || ls[0].Prefix != "10.0.0.0/24" || ls[1].Prefix != "10.11.0.0/16" || !ls[1].BGP || ls[2].BGP {
		t.Fatalf("routes %+v", ls)
	}
	r.l.stop()
	if b := bestOf(r.b, "10.11.0.0/16"); b != nil {
		t.Fatal("stop left a leaked BGP path")
	}
}

func TestVRFLeakBGPNoLoops(t *testing.T) {
	r := newLeakRig(t)
	r.a.addPath(r.aCE, prefixNLRI(pfx("10.21.0.0/16")), ceLearned(), nil)
	r.b.addPath(r.bCE, prefixNLRI(pfx("10.50.0.0/16")), &pathAttrs{Origin: originIGP, NextHop: ip("10.9.0.2"), ASPath: []asSegment{{asSequence, []uint32{65003}}}}, nil)
	r.configure(t, "")
	r.l.sync() // a second pass sees what the first one imported
	if b := bestOf(r.a, "10.50.0.0/16"); b == nil || b.vpn == nil || b.vpn.SrcVRF != "b" {
		t.Fatalf("b's route not in a: %+v", b)
	}
	// a's route went to b, and never comes back to a as a leak
	r.a.mu.Lock()
	for _, x := range r.a.dests[prefixNLRI(pfx("10.21.0.0/16"))].paths {
		if x.importKey != "" {
			t.Errorf("a's own route came back: %+v", x.vpn)
		}
	}
	r.a.mu.Unlock()
	for _, e := range r.a.mrib.All() {
		if e.Proto == "leak" && e.Prefix == pfx("10.21.0.0/16") {
			t.Errorf("a's own route came back to its RIB: %+v", e)
		}
	}
	// a third VRF importing from b gets b's own routes, not a's (no A -> B -> C)
	c := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	l := newVRFLeaker(func(n string) *MainRIB { return map[string]*MainRIB{"b": r.b.mrib, "c": c}[n] })
	l.bgpOf = func(n string) *BGP {
		if n == "b" {
			return r.b
		}
		return nil
	}
	cfg, err := parseIOS("router-id 1.1.1.1\nvrf definition b\n route-target export 65000:7\nvrf definition c\n route-target import 65000:7\n")
	if err != nil {
		t.Fatal(err)
	}
	l.configure(nil, cfg)
	if ribSelected(c, "10.21.0.0/16") != nil || ribSelected(c, "10.50.0.0/16") == nil {
		t.Fatalf("c: %+v", c.All())
	}
	// overlapping prefixes: b's own route for a prefix a also has wins in b
	r.b.addPath(r.bCE, prefixNLRI(pfx("10.21.0.0/16")), &pathAttrs{Origin: originIGP, NextHop: ip("10.9.0.2"), ASPath: []asSegment{{asSequence, []uint32{65003}}}}, nil)
	r.l.sync()
	r.l.sync()
	if b := bestOf(r.b, "10.21.0.0/16"); b == nil || b.src != r.bCE {
		t.Fatalf("b's own eBGP path lost to the leaked one: %+v", b)
	}
	if rr := ribSelected(r.b.mrib, "10.21.0.0/16"); rr == nil || rr.Proto != "bgp" || rr.NextHop != ip("10.9.0.2") {
		t.Fatalf("b's RIB: %+v", rr)
	}
	// b's path is leaked to a and wins there by AS path length, as FRR selects
	// leaked paths; then a's best is a leaked path, so b gets nothing back from a
	if b := bestOf(r.a, "10.21.0.0/16"); b == nil || b.vpn == nil || b.vpn.SrcVRF != "b" {
		t.Fatalf("a's best: %+v", b)
	}
	if rr := ribSelected(r.a.mrib, "10.21.0.0/16"); rr == nil || rr.Proto != "leak" || rr.NextHop != ip("10.9.0.2") || rr.Ifindex != 12 {
		t.Fatalf("a's RIB: %+v", rr)
	}
	r.b.mu.Lock()
	for _, x := range r.b.dests[prefixNLRI(pfx("10.21.0.0/16"))].paths {
		if x.importKey != "" {
			t.Errorf("b got a leaked path back from a: %+v", x.vpn)
		}
	}
	r.b.mu.Unlock()
	l.stop()
	r.l.stop()
}

func TestVRFLeakMaps(t *testing.T) {
	r := newLeakRig(t)
	r.a.addPath(r.aCE, prefixNLRI(pfx("10.21.0.0/16")), ceLearned(), nil)
	r.a.addPath(r.aCE, prefixNLRI(pfx("10.22.0.0/16")), &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}, nil)
	r.a.mrib.Set(&Route{Prefix: pfx("10.31.0.0/16"), Proto: "ospf", NextHop: ip("10.0.0.9"), Distance: 110, Metric: 20})
	r.configure(t, `vrf definition b
 import map IMP
vrf definition a
 export map EXP
bgp community-list standard C1 seq 5 permit 65002:1
route-map EXP permit 10
 match community C1
 set local-preference 300
 set community 65000:42 additive
 set large-community 65000:4:2 additive
route-map EXP permit 20
 match source-protocol ospf
 set metric 77
 set tag 9
route-map IMP deny 5
 match ip address prefix-list B-ONLY
route-map IMP permit 10
ip prefix-list B-ONLY seq 5 permit 10.0.0.0/24
`)
	best := bestOf(r.b, "10.21.0.0/16")
	if best == nil || !best.Attrs.HasLocalPref || best.Attrs.LocalPref != 300 || communitiesString(best.Attrs.Communities) != "65002:1 65000:42" ||
		largeCommsString(best.Attrs.LargeCommunities) != "65002:1:2 65000:4:2" {
		t.Fatalf("export map set clauses: %+v", best)
	}
	// no community: denied by the export map, in BGP and in the RIB alike
	if bestOf(r.b, "10.22.0.0/16") != nil || ribSelected(r.b.mrib, "10.22.0.0/16") != nil {
		t.Fatal("route the export map denies was leaked")
	}
	if rr := ribSelected(r.b.mrib, "10.31.0.0/16"); rr == nil || rr.Metric != 77 || rr.Tag != 9 {
		t.Fatalf("match source-protocol / set metric / set tag: %+v", rr)
	}
	if ribSelected(r.b.mrib, "10.0.0.0/24") != nil {
		t.Fatal("import map deny ignored")
	}
	st := r.l.status()
	if len(st) != 2 || st[0].From != "a" || st[0].ExportMap != "EXP" || st[0].ImportMap != "IMP" {
		t.Errorf("status %+v", st)
	}
	r.l.stop()
}

func TestCLIShowVRFLeaks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/vrf-leak", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode([]LeakStatus{{From: "a", To: "b", RTs: []string{"65000:1"}, ImportMap: "IMP", Routes: 2}})
	})
	mux.HandleFunc("/api/vrf-leak/routes", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("vrf") != "b" {
			http.Error(w, "want vrf=b", 400)
			return
		}
		json.NewEncoder(w).Encode([]LeakedRoute{
			{Prefix: "10.0.0.0/24", From: "a", To: "b", Proto: "connected", Iface: "eth1"},
			{Prefix: "10.21.0.0/16", From: "a", To: "b", Proto: "bgp", NextHop: "10.0.0.2", Iface: "eth1", Metric: 5, BGP: true, ASPath: "65002 64512"},
		})
	})
	mux.HandleFunc("/api/rib", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode([]RIBEntry{{Route: Route{Prefix: pfx("10.21.0.0/16"), NextHop: ip("10.0.0.2"), Proto: "leak", Distance: 200, LeakFrom: "a"}, Selected: true, FIB: true, Iface: "eth1"}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	wantLines(t, cliRun(t, c, out, "show vrf leaks b"), "From  To  Route targets  Export map  Import map", "a     b   65000:1        -           IMP",
		"b    10.0.0.0/24   a     connected  directly connected, eth1  0       -    no", "b    10.21.0.0/16  a     bgp        10.0.0.2, eth1            5       -    yes  65002 64512",
		"Total leaked routes: 2")
	wantLines(t, cliRun(t, c, out, "show ip route"), "V>* 10.21.0.0/16 [200/0] via 10.0.0.2, eth1 (vrf a)")
}

// The configuration lab/verify.sh applies and removes for its leak check.
func TestCLIConfigureVRFLeakExportMap(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nvrf definition blue\n rd 65001:1\n route-target both 65000:300\nrouter bgp 65001\n address-family ipv4 vrf blue\n  redistribute connected\nend\n")
	e.mustApply(t, "route-map LEAK-OUT permit 10", "set community 65001:555 additive", "set large-community 65001:5:5 additive", "set as-path prepend 64999", "exit",
		"vrf definition green", "route-target export 65000:300", "export map LEAK-OUT", "exit", "ip route vrf green 10.220.1.0 255.255.255.0 Null0",
		"router bgp 65001", "address-family ipv4 vrf green", "redistribute static", "end")
	c := e.r.config()
	if pairs := leakPairs(c); len(pairs) != 1 || pairs[0].Src != "green" || pairs[0].Dst != "blue" || pairs[0].ExportMap != "LEAK-OUT" {
		t.Fatalf("pairs %+v", pairs)
	}
	e.mustApply(t, "router bgp 65001", "no address-family ipv4 vrf green", "exit", "no ip route vrf green 10.220.1.0 255.255.255.0 Null0",
		"no vrf definition green", "no route-map LEAK-OUT", "end")
	c = e.r.config()
	if len(leakPairs(c)) != 0 || len(c.VRFs) != 1 {
		t.Fatalf("green not removed: %+v", c.VRFs)
	}
}
