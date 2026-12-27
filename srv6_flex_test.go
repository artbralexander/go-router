package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func testFlexLoc(name, prefix string, algo int) srv6Loc {
	l := testLoc(name, prefix, false)
	l.Algo = uint8(algo)
	return l
}

func TestSRv6FlexBytes(t *testing.T) {
	l := testFlexLoc("F", "fc00:80:1::/48", 128)
	x := srv6SID{SID: ip("fc00:80:1:41::"), Behavior: sidEndX, Block: 24, Node: 24, Func: 16, Algo: 128}
	for name, v := range map[string]struct {
		got  []byte
		want string
	}{
		"capability":  {slices.Concat(isisSRv6Caps(128, 200)...), "19020000" + "1303" + "0080c8" + "1704" + "290a" + "2d0a"},
		"locator":     {isisLocatorEntry(l, nil), "00000000" + "00" + "80" + "30" + "fc0000800001" + "00"},
		"End.X":       {isisEndXSub(x, nil), "2b1c" + "008000" + "0005" + "fc000080000100410000000000000000" + "06" + "0104" + "18181000"},
		"passed up":   {isisPassLocator(pfx("fc00:80:1::/48"), 128, 300, false), "0000012c" + "00" + "80" + "30" + "fc0000800001" + "03" + "040140"},
		"passed down": {isisPassLocator(pfx("fc00:80:1::/44"), 129, 7, true), "00000007" + "80" + "81" + "2c" + "fc0000800001" + "03" + "040140"},
	} {
		if g := hex.EncodeToString(v.got); g != v.want {
			t.Errorf("%s\n got %s\nwant %s", name, g, v.want)
		}
	}
	ls, err := parseLocatorTLV(append([]byte{0, 2}, isisPassLocator(pfx("fc00:80:1::/48"), 128, 300, true)...))
	if err != nil || len(ls) != 1 || !ls[0].Down || ls[0].Metric != 300 || ls[0].Algo != 128 || ls[0].MT != mtIPv6 {
		t.Errorf("%+v %v", ls, err)
	}
}

// A router that names two algorithms for one locator and topology has none (RFC 9352
// section 7.2); in two topologies that is fine.
func TestSRv6FlexUsable(t *testing.T) {
	a, b := pfx("fc00:80:1::/48"), pfx("fc00:80:2::/48")
	x := isisSRv6Info{Locators: []isisLocator{{Prefix: a, Algo: 128}, {Prefix: b, Algo: 128}, {Prefix: a, Algo: 129}, {Prefix: b, Algo: 129, MT: mtIPv6}, {Prefix: a, Algo: 128}}}
	got := x.usable()
	if len(got) != 2 || got[0].Prefix != b || got[1].Prefix != b {
		t.Errorf("%+v", got)
	}
}

// srv6FlexRouter adds a router whose segment routing is SRv6 only. Its link-local address on
// every link is fe80::ID.
func srv6FlexRouter(t *testing.T, n *isisNet, id int, cfg ISISConfig, delay map[string]uint32, locs []srv6Loc, ifs ...isisIf) (*isisRouter, *srv6Node) {
	r := n.router(cfg, ifs...)
	w := srv6TestWant()
	w.Locators, w.VRFs, w.Domain, w.Links = locs, nil, nil, flexLinks{Delay: delay}
	for _, i := range ifs {
		r.v6(i.name, fmt.Sprintf("fe80::%d", id))
		w.Domain = append(w.Domain, i.name)
	}
	node, f := testSRv6(t, w)
	for i, x := range ifs {
		f.links[x.name] = srv6Link{Index: i + 1, MTU: 1500, Up: true}
	}
	r.s.srv6 = func() *srv6Node { return node }
	for _, l := range locs {
		r.s.cfg.SRv6Locators = append(r.s.cfg.SRv6Locators, l.Name)
	}
	node.subscribe(r.s.srv6Changed)
	go node.Run(n.ctx)
	return r, node
}

// srv6Walk follows a packet to p over the routers' tables, the first of equal paths.
func srv6Walk(rs []*isisRouter, from int, p string) string {
	path := fmt.Sprint(from)
	for at := from; len(path) < 40; {
		x, ok := rs[at-1].route(p)
		if !ok {
			return path + " ?"
		}
		b := x.NextHop.WithZone("").As16()
		at = int(b[15])
		path += fmt.Sprint(" ", at)
		if slices.ContainsFunc(rs[at-1].s.srv6Locators(), func(l srv6Loc) bool { return l.Prefix == pfx(p) }) {
			return path
		}
	}
	return path + " loop"
}

func mustWalk(t *testing.T, rs []*isisRouter, from int, p, want string) {
	t.Helper()
	got := ""
	defer func() {
		if got != want {
			t.Logf("a packet to %s from %d goes %q, want %q", p, from, got, want)
		}
	}()
	eventually(t, 30*time.Second, "the path to a locator", func() bool { got = srv6Walk(rs, from, p); return got == want })
}

// A square: the IGP goes 1-2-4, the delay prefers 1-3-4. Router 3 has no locator of its own
// and forwards all the same. No router has segment routing with MPLS.
func TestSRv6FlexNetwork(t *testing.T) {
	for _, mode := range []string{"", "on"} {
		t.Run("multi-topology "+orStr(mode, "off"), func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			router := func(id int, define bool, delay map[string]uint32, locs []srv6Loc, metric int, ifs ...isisIf) (*isisRouter, *srv6Node) {
				cfg := isisCfg(fmt.Sprint("r", id), fmt.Sprintf("%04d", id), "")
				for _, i := range ifs {
					c := fastIf(i.name)
					c.Metric = metric
					cfg.Interfaces = append(cfg.Interfaces, c)
				}
				cfg.MultiTopology = mode
				cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: define, Metric: "delay"}}
				return srv6FlexRouter(t, n, id, cfg, delay, locs, ifs...)
			}
			locs := func(id int) []srv6Loc {
				return []srv6Loc{testLoc("A", fmt.Sprintf("fc00:0:%d::/48", id), false), testFlexLoc("F", fmt.Sprintf("fc00:80:%d::/48", id), 128)}
			}
			r1, n1 := router(1, false, map[string]uint32{"e1": 1000, "e2": 10}, locs(1), 10, isisIf{"e1", "l12", "10.0.12.1/24"}, isisIf{"e2", "l13", "10.0.13.1/24"})
			r2, _ := router(2, false, map[string]uint32{"e1": 1000, "e2": 1000}, locs(2), 10, isisIf{"e1", "l12", "10.0.12.2/24"}, isisIf{"e2", "l24", "10.0.24.2/24"})
			r3, _ := router(3, false, map[string]uint32{"e1": 10, "e2": 20}, nil, 50, isisIf{"e1", "l13", "10.0.13.3/24"}, isisIf{"e2", "l34", "10.0.34.3/24"})
			r4, _ := router(4, true, map[string]uint32{"e1": 1000, "e2": 20}, locs(4), 10, isisIf{"e1", "l24", "10.0.24.4/24"}, isisIf{"e2", "l34", "10.0.34.4/24"})
			rs := []*isisRouter{r1, r2, r3, r4}
			n.start()
			mustWalk(t, rs, 1, "fc00:0:4::/48", "1 2 4")
			mustWalk(t, rs, 1, "fc00:80:4::/48", "1 3 4")
			mustWalk(t, rs, 4, "fc00:80:1::/48", "4 3 1")
			mustWalk(t, rs, 2, "fc00:80:1::/48", "2 1")
			if x, _ := r1.route("fc00:80:4::/48"); x.Metric != 30 || x.Proto != "isis" {
				t.Errorf("%+v, want the delay as the metric", x)
			}
			// the locator is in the locator TLV only, the SID of the adjacency names the algorithm
			var r4s isisSRv6Node
			eventually(t, 20*time.Second, "4's SIDs at 1", func() bool {
				for _, x := range r1.s.SRv6Status() {
					if r4s = x; x.Name == "r4" && len(x.Adj) == 4 && len(x.Locators) == 2 {
						return true
					}
				}
				return false
			})
			if !slices.Equal(r4s.Algos, []uint8{0, 128}) || !r4s.Capable {
				t.Errorf("4 says it takes part in %v, SRv6 %v", r4s.Algos, r4s.Capable)
			}
			for _, a := range r4s.Adj {
				if want := pfx("fc00:80:4::/48").Contains(a.SID); want != (a.Algo == 128) || !want && a.Algo != 0 {
					t.Errorf("End.X %s in algorithm %d", a.SID, a.Algo)
				}
			}
			r1.s.mu.Lock()
			for _, ni := range r1.s.parseNodes(r1.s.lv[2]) {
				for _, m := range []map[netip.Prefix]reachInfo{ni.prefixes, ni.mt.prefixes} {
					for p := range m {
						if pfx("fc00:80::/32").Contains(p.Addr()) {
							t.Errorf("locator %s is an ordinary prefix", p)
						}
					}
				}
			}
			r1.s.mu.Unlock()
			eventually(t, 10*time.Second, "4's locator in 1's border", func() bool { return slices.Contains(n1.state().Border, pfx("fc00:80:4::/48")) })
			eventually(t, 10*time.Second, "both locators in 1's status", func() bool {
				st := r1.s.FlexStatus()
				if len(st.Flex) != 1 || !st.Flex[0].Active || len(st.Flex[0].Locators) != 2 {
					return false
				}
				l := st.Flex[0].Locators[1]
				return l.Node == "0000.0000.0004" && l.Unused == ""
			})
			if p := r1.s.srv6LocatorProblems(); len(p) != 0 {
				t.Errorf("problems %v", p)
			}

			// 3 leaves the algorithm: the way is over 2
			flexReconfigure(r3.s, func(c *ISISConfig) { c.FlexAlgos = nil })
			mustWalk(t, rs, 1, "fc00:80:4::/48", "1 2 4")
			eventually(t, 20*time.Second, "3 has no route of an algorithm it does not run", func() bool { _, ok := r3.route("fc00:80:4::/48"); return !ok })

			// nobody defines it any more: no locator of it is announced or reached
			flexReconfigure(r4.s, func(c *ISISConfig) { c.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128}} })
			eventually(t, 20*time.Second, "the routes are gone without a definition", func() bool {
				_, a := r1.route("fc00:80:4::/48")
				_, b := r2.route("fc00:80:1::/48")
				return !a && !b
			})
			eventually(t, 20*time.Second, "4 announces the ordinary locator only", func() bool {
				for _, x := range r1.s.SRv6Status() {
					if x.Name == "r4" {
						return len(x.Locators) == 1 && len(x.Adj) == 2
					}
				}
				return false
			})
			if p := strings.Join(r4.s.srv6LocatorProblems(), "\n"); !strings.Contains(p, "locator F is not announced at level-2: no router advertises a definition") {
				t.Errorf("problems %q", p)
			}
			mustWalk(t, rs, 1, "fc00:0:4::/48", "1 2 4")
		})
	}
}

// Locators go from level 1 to level 2 and back with the algorithm's metric, whatever the M
// flag says (RFC 9350 section 13.1), which chooses the border router.
func TestSRv6FlexLevels(t *testing.T) {
	for _, m := range []bool{false, true} {
		t.Run(fmt.Sprint("prefix-metric ", m), func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			router := func(id int, typ string, delay map[string]uint32, confs []ISISIfaceConf, ifs ...isisIf) *isisRouter {
				cfg := isisCfg(fmt.Sprint("r", id), fmt.Sprintf("%04d", id), typ, confs...)
				cfg.LeakL2L1 = typ == "level-1-2"
				cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay", PrefixMetric: m}}
				r, _ := srv6FlexRouter(t, n, id, cfg, delay, []srv6Loc{testFlexLoc("F", fmt.Sprintf("fc00:80:%d::/48", id), 128)}, ifs...)
				return r
			}
			typ := func(name, l string, metric int) ISISIfaceConf {
				c := fastIf(name)
				c.CircuitType, c.Metric = l, metric
				return c
			}
			// 1 - {2, 3} - 4. The IGP's metric prefers 2, the delay 3, in level 1
			rs := []*isisRouter{
				router(1, "level-1", map[string]uint32{"e1": 900, "e2": 10}, []ISISIfaceConf{typ("e1", "", 10), typ("e2", "", 40)}, isisIf{"e1", "l12", "10.0.1.1/24"}, isisIf{"e2", "l13", "10.0.2.1/24"}),
				router(2, "level-1-2", map[string]uint32{"e1": 900, "e2": 5}, []ISISIfaceConf{typ("e1", "level-1", 10), typ("e2", "level-2-only", 10)}, isisIf{"e1", "l12", "10.0.1.2/24"}, isisIf{"e2", "l24", "10.0.3.2/24"}),
				router(3, "level-1-2", map[string]uint32{"e1": 10, "e2": 5}, []ISISIfaceConf{typ("e1", "level-1", 40), typ("e2", "level-2-only", 10)}, isisIf{"e1", "l13", "10.0.2.3/24"}, isisIf{"e2", "l34", "10.0.4.3/24"}),
				router(4, "", map[string]uint32{"e1": 5, "e2": 5}, []ISISIfaceConf{typ("e1", "", 10), typ("e2", "", 10)}, isisIf{"e1", "l24", "10.0.3.4/24"}, isisIf{"e2", "l34", "10.0.4.4/24"}),
			}
			n.start()
			mustWalk(t, rs, 4, "fc00:80:1::/48", "4 3 1")
			mustWalk(t, rs, 1, "fc00:80:4::/48", "1 3 4")
			if x, _ := rs[3].route("fc00:80:1::/48"); x.Metric != 15 {
				t.Errorf("metric %d, want 15", x.Metric)
			}
			// what came down to level 1 does not go up again
			rs[1].s.mu.Lock()
			for _, e := range rs[1].s.flexPassLocators(rs[1].s.lv[2]) {
				if ls, _ := parseLocatorTLV(append([]byte{0, 0}, e...)); len(ls) != 1 || ls[0].Prefix == pfx("fc00:80:4::/48") || ls[0].Prefix == pfx("fc00:80:2::/48") {
					t.Errorf("2 passes %+v up", ls)
				}
			}
			rs[1].s.mu.Unlock()
		})
	}
}

// What a router must not route to, or not by the algorithm.
func TestSRv6FlexDoubtfulLocators(t *testing.T) {
	s, c := isisRig(t, "wide", 10)
	node, _ := testSRv6(t, srv6TestWant())
	s.srv6 = func() *srv6Node { return node }
	s.cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true}, {Algorithm: 129, Advertise: true}}
	c.adjs[0].ipv6 = []netip.Addr{ip("fe80::2")}
	lv := s.lv[2]
	ent := func(p string, algo int, metric uint32) []byte {
		e := isisLocatorEntry(testFlexLoc("X", p, algo), nil)
		e[0], e[1], e[2], e[3] = byte(metric>>24), byte(metric>>16), byte(metric>>8), byte(metric)
		return e
	}
	peerLSP(s, appendTLV(nil, tlvExtISReach, []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 10, 0}),
		isisRouterCap(ip("10.255.0.2"), 0, isisAlgoSub([]uint8{128, 129})),
		packTLVs(tlvIPv6Reach, nil, [][]byte{appendIPv6Reach(nil, pfx("fc00:80:3::/48"), 5, false)})[0],
		packTLVs(tlvSRv6Locator, []byte{0, 0}, [][]byte{ent("fc00:80:2::/48", 128, 7), ent("fc00:80:3::/48", 128, 0), ent("fc00:80:4::/48", 130, 0),
			ent("fc00:80:5::/48", 128, 0), ent("fc00:80:5::/48", 129, 0), ent("fc00:80:6::/48", 129, 0xffffffff), ent("fc00:0:1::/48", 128, 0)})[0],
		packTLVs(tlvSRv6Locator, []byte{0, 2}, [][]byte{ent("fc00:80:7::/48", 128, 0)})[0])
	for range 3 { // the first run elects, and this router says that it takes part
		s.originate(lv)
		s.spf(lv)
	}
	found := s.flexLocRoutes(lv.routes)
	if r := found[pfx("fc00:80:2::/48")]; r == nil || r.Metric != 17 || r.NextHop.WithZone("") != ip("fe80::2") {
		t.Errorf("%+v; %+v", r, lv.flex.algos[128])
	}
	if len(found) != 1 {
		t.Errorf("routes %v", found)
	}
	if lv.routes[pfx("fc00:80:3::/48")] == nil || !strings.Contains(s.locUnused[pfx("fc00:80:3::/48")], "ordinary prefix") {
		t.Errorf("a locator that is an ordinary prefix too: %v", s.locUnused)
	}
	if !strings.Contains(s.locUnused[pfx("fc00:0:1::/48")], "of this router") {
		t.Errorf("another router has our locator: %v", s.locUnused)
	}
	// another router says that fc00:80:2::/48 is in algorithm 129
	lv.flexLocs[pfx("fc00:80:2::/48")] = 0
	if found = s.flexLocRoutes(lv.routes); len(found) != 0 || !strings.Contains(s.locUnused[pfx("fc00:80:2::/48")], "several algorithms") {
		t.Errorf("%v %v", found, s.locUnused)
	}
	// narrow metrics: no algorithm runs, and nothing of it is left
	s.style = "narrow"
	s.spf(lv)
	if found = s.flexLocRoutes(lv.routes); len(found) != 0 || lv.flex != nil || lv.flexLocs != nil {
		t.Errorf("%v %v", found, lv.flex)
	}
}

const srv6FlexConf = `router-id 192.0.2.1
interface eth0
 ip address 10.0.0.1/24
 ipv6 address 2001:db8:12::1/64
 ip router isis
 segment-routing srv6
 isis affinity flex-algo
  name RED
  name BLUE
 srlg gid 100
performance-measurement
 interface eth0
  delay-measurement
   advertise-delay 1500
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::1
 locators
  locator MAIN
   prefix fc00:0:1::/48
  locator FAST
   algorithm 128
   format usid-f3216
   prefix fcbb:bb80:1::/48
router isis
 net 49.0001.0000.0000.0001.00
 affinity-map RED bit-position 4
 flex-algo 128
  advertise-definition
  metric-type delay
 segment-routing srv6 locator MAIN
 segment-routing srv6 locator FAST
`

func TestSRv6FlexConfig(t *testing.T) {
	c := srv6Conf(t, srv6FlexConf)
	ls := c.srv6Locators()
	if len(ls) != 2 || ls[0].Algo != 0 || ls[1].Algo != 128 || !ls[1].USID {
		t.Fatalf("%+v", ls)
	}
	out := renderIOS(c)
	if !strings.Contains(out, "  locator FAST\n   algorithm 128\n   format usid-f3216\n") {
		t.Errorf("not rendered:\n%s", out)
	}
	if again := srv6Conf(t, out); !jsonEqual(c, again) || renderIOS(again) != out {
		t.Errorf("round trip:\n%s", out)
	}
	// the attributes of the links reach IS-IS without segment routing with MPLS
	w := srv6WantOf(c)
	ifn := c.ISIS.Interfaces[0].Name
	if w.Links.Delay[ifn] != 1500 || !slices.Equal(w.Links.SRLG[ifn], []uint32{100}) {
		t.Errorf("%+v", w.Links)
	}
	if !slices.ContainsFunc(w.Notes, func(n string) bool { return strings.Contains(n, "BLUE") }) {
		t.Errorf("an affinity without a bit is not reported: %v", w.Notes)
	}
	for _, x := range []string{"127", "256", "0"} {
		if _, err := parseIOS("router-id 192.0.2.1\nsegment-routing srv6\n locators\n  locator A\n   algorithm " + x + "\n"); err == nil {
			t.Errorf("algorithm %s is accepted", x)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"192.0.2.1","segment_routing_srv6":{"locators":[{"name":"A","algorithm":1}]}}`)); err == nil || !strings.Contains(err.Error(), "128-255") {
		t.Errorf("JSON: %v", err)
	}
}

func TestSRv6FlexShow(t *testing.T) {
	way := []PathNH{{Addr: ip("fe80::2"), Ifindex: 7}}
	conf := &FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128}}}
	a := flexDecide(conf.FlexAlgos, []flexOffer{{flexDef{Algo: 128}, "0000.0000.0002", 2}})
	r := a.algos[128]
	for _, p := range []string{"fc00:80:2::/48", "fc00:80:3::/48"} {
		flexOfferTo(r.locs, pfx(p), flexRoute{metric: 30, paths: way, adverts: []srAdvert{{Node: "0000.0000.0002", Cost: 30}}})
	}
	r.finish(8)
	g := SRIGPStatus{Proto: "isis", Nodes: []srNode{{ID: "0000.0000.0002", Name: "r2"}}, Flex: a.status("level-2", "0000.0000.0001", conf)}
	g.Flex[0].Locators[1].Unused = "it is announced for several algorithms"
	// no segment routing with MPLS: the status has the algorithms all the same
	st := SRStatus{State: "disabled"}
	st.addSRv6Flex(g)
	st.addSRv6Flex(g)
	if len(st.IGPs) != 1 {
		t.Fatalf("%+v", st)
	}
	cl, _, _ := newVRFCLI(t)
	var buf strings.Builder
	cl.out = &buf
	cl.showFlexRIB(flexShown{proto: "isis", algo: 128, names: map[string]string{"0000.0000.0002": "r2"}, areas: st.IGPs[0].Flex})
	for _, want := range []string{"SRv6 locators", "fc00:80:2::/48", "r2", "fe80::2", "no route", "% fc00:80:3::/48 has no route of the algorithm: it is announced for several algorithms"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("%q is missing in\n%s", want, buf.String())
		}
	}
	// with labels the view has the algorithms already
	both := SRStatus{State: "enabled", IGPs: []SRIGPStatus{{Proto: "isis", Ready: true, Flex: []FlexAlgoStatus{{Algorithm: 200}}}}}
	both.addSRv6Flex(g)
	if len(both.IGPs) != 1 || both.IGPs[0].Flex[0].Algorithm != 200 {
		t.Errorf("%+v", both)
	}
}
