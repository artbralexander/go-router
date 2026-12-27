package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// v6 gives an interface of a test router a link-local address and prefixes.
func (r *isisRouter) v6(name, ll string, addrs ...string) {
	i, _ := r.s.resolve(name, "")
	if ll != "" {
		i.LL = netip.MustParseAddr(ll)
	}
	for _, a := range addrs {
		i.Addr6 = append(i.Addr6, netip.MustParsePrefix(a))
	}
}

// mtTriangle: r1 and r2 have a direct link without IPv6 on r2's side, and a longer way
// over r3 that has it.
func mtTriangle(t *testing.T, network string, mt ...string) (n *isisNet, rs [3]*isisRouter) {
	n = newISISNet(t)
	conf := func(host, id, mode string) ISISConfig {
		a, b := fastIf("eth0"), fastIf("eth1")
		a.Network, b.Network = network, network
		c := isisCfg(host, "0000.0000."+id, "", a, b, ISISIfaceConf{Name: "lo"})
		c.MultiTopology = mode
		return c
	}
	rs[0] = n.router(conf("r1", "0001", mt[0]), isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"eth1", "l13", "10.0.13.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	rs[1] = n.router(conf("r2", "0002", mt[1]), isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	rs[2] = n.router(conf("r3", "0003", mt[2]), isisIf{"eth0", "l13", "10.0.13.3/24"}, isisIf{"eth1", "l23", "10.0.23.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	rs[0].v6("eth0", "fe80::1")
	rs[0].v6("eth1", "fe80::1")
	rs[1].v6("eth1", "fe80::2")
	rs[2].v6("eth0", "fe80::3")
	rs[2].v6("eth1", "fe80::3")
	rs[0].v6("lo", "", "2001:db8::1/128")
	rs[1].v6("lo", "", "2001:db8::2/128")
	rs[2].v6("lo", "", "2001:db8::3/128")
	return n, rs
}

// With multi-topology IPv6 goes around a link without it, which a single topology cannot.
func TestISISMultiTopology(t *testing.T) {
	for _, network := range []string{"", "broadcast"} {
		t.Run(orStr(network, "p2p"), func(t *testing.T) {
			t.Parallel()
			n, r := mtTriangle(t, network, "on", "on", "on")
			n.start()
			wantRoute(t, r[0], "2.2.2.2/32", "10.0.12.2")
			wantRoute(t, r[0], "2001:db8::2/128", "fe80::3")
			wantRoute(t, r[1], "2001:db8::1/128", "fe80::3")
			if x, _ := r[0].route("2001:db8::2/128"); x.Metric != 20 {
				t.Errorf("metric %d, want 20", x.Metric)
			}
			st := r[0].s.Status()
			if !slices.ContainsFunc(st.Topology, func(x ISISTopoStatus) bool {
				return x.Topology == "ipv6-unicast" && x.Node == "r2" && x.Metric == 20 && x.NextHop == "fe80::3"
			}) {
				t.Errorf("topology: %+v", st.Topology)
			}
			detail := ""
			for _, l := range st.LSDB {
				detail += strings.Join(l.Detail, "\n") + "\n"
			}
			for _, w := range []string{"Multi-topology: ipv4-unicast, ipv6-unicast", "MT IPv6 Reachability: 2001:db8::2/128 (Metric: 0) ipv6-unicast", "MT Reachability: r3"} {
				if !strings.Contains(detail, w) {
					t.Errorf("no %q in the database:\n%s", w, detail)
				}
			}
			if strings.Contains(detail, "\nIPv6 Reachability") {
				t.Error("IPv6 prefixes in the standard topology")
			}
		})
	}
}

// A router in transition works with both kinds of neighbors.
func TestISISMultiTopologyTransition(t *testing.T) {
	t.Parallel()
	n, r := mtTriangle(t, "", mtTransition, "", "on")
	n.start()
	wantRoute(t, r[0], "2001:db8::3/128", "fe80::3") // from TLV 237
	wantRoute(t, r[2], "2001:db8::1/128", "fe80::1") // from TLV 237, which r1 sends too
	wantRoute(t, r[1], "1.1.1.1/32", "10.0.12.1")
	if _, ok := r[2].route("2001:db8::2/128"); ok {
		t.Error("r3 is not in transition and must not use the standard topology for IPv6")
	}
	// one tree, whose shortest path has no IPv6 (a route over r3 until the direct link is up)
	eventually(t, 10*time.Second, "no route to r2", func() bool { _, ok := r[0].route("2001:db8::2/128"); return !ok })
}

// The IPv6 metric counts in the IPv6 topology only.
func TestISISMultiTopologyMetric(t *testing.T) {
	t.Parallel()
	n, r := mtTriangle(t, "", "on", "on", "on")
	r[1].v6("eth0", "fe80::2") // now the direct link has IPv6
	r[0].s.cfg.Interfaces[0].Metric6 = 50
	n.start()
	wantRoute(t, r[0], "2001:db8::2/128", "fe80::3")
	wantRoute(t, r[1], "2001:db8::1/128", "fe80::1")
	wantRoute(t, r[0], "2.2.2.2/32", "10.0.12.2")
	c := *r[0].s.cfg
	c.Interfaces = slices.Clone(c.Interfaces)
	c.Interfaces[0].Metric6 = 0
	if why := isisRestartReason(r[0].s.cfg, &c); why != "" {
		t.Errorf("restarts: %s", why)
	}
	r[0].s.reconfigure(&c)
	wantRoute(t, r[0], "2001:db8::2/128", "fe80::2")
}

// A neighbor's new address is the next hop at once: no LSP changes with it.
func TestISISNeighborAddressChange(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"", "broadcast"} {
		t.Run(orStr(network, "p2p"), func(t *testing.T) {
			t.Parallel()
			n, r := mtTriangle(t, network, "", "", "")
			r[1].v6("eth0", "fe80::2")
			n.start()
			wantRoute(t, r[0], "2001:db8::2/128", "fe80::2")
			time.Sleep(2 * time.Second) // nothing else is left to compute
			r[1].s.mu.Lock()
			r[1].v6("eth0", "fe80::22")
			r[1].s.mu.Unlock()
			wantRoute(t, r[0], "2001:db8::2/128", "fe80::22")
		})
	}
}

// Each topology's alternates come from its own graph. In a triangle r3 is an alternate toward
// r2 only while its own link to r2 is cheap: where that link is dear it sends the packets
// back to r1.
func TestISISMultiTopologyFastReroute(t *testing.T) {
	t.Parallel()
	const v4, v6 = "2.2.2.2/32", "2001:db8::2/128"
	for _, x := range []struct {
		name                     string
		metric, metric6          int // of the link r2-r3
		with, via, without, loop string
	}{{"dear in IPv6", 10, 50, v4, "10.0.13.3", v6, "fe80::3"}, {"dear in IPv4", 50, 10, v6, "fe80::3", v4, "10.0.13.3"}} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			n, r := mtTriangle(t, "", "on", "on", "on")
			r[1].v6("eth0", "fe80::2") // the direct link has IPv6 as well
			r[0].s.cfg.FastReroute = &FRRConfig{Levels: map[string]string{"level-2": "all"}}
			for _, y := range r[1:] {
				for i := range y.s.cfg.Interfaces {
					if c := &y.s.cfg.Interfaces[i]; c.Name == "eth1" {
						c.Metric, c.Metric6 = x.metric, x.metric6
					}
				}
			}
			n.start()
			get := func(p string) func() (*Route, bool) {
				return func() (*Route, bool) { y, ok := r[0].route(p); return &y, ok }
			}
			wantBackup(t, x.with, get(x.with), x.via)
			wantRoute(t, r[0], x.without, map[string]string{v4: "10.0.12.2", v6: "fe80::2"}[x.without])
			if y, _ := get(x.without)(); y.Backup != nil {
				t.Errorf("%s would loop through %s: %+v", x.without, x.loop, *y.Backup)
			}
			seen := map[string]int{}
			for _, st := range r[0].s.FRRStatus() {
				for _, v := range st.Routes {
					seen[v.Prefix]++
				}
			}
			if seen[v4] != 1 || seen[v6] != 1 {
				t.Errorf("show isis fast-reroute has %v", seen)
			}
		})
	}
}

// Attached Level-2 routers give Level 1 a default route per topology.
func TestISISMultiTopologyAttached(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	conf := func(net, host, typ string, ifs ...ISISIfaceConf) ISISConfig {
		return ISISConfig{NET: net, Hostname: host, IsType: typ, Interfaces: ifs, ISISOptions: ISISOptions{MultiTopology: "on"}}
	}
	r1 := n.router(conf("49.0001.0000.0000.0001.00", "r1", "level-1", fastIf("eth0")), isisIf{"eth0", "l12", "10.0.12.1/24"})
	r2 := n.router(conf("49.0001.0000.0000.0002.00", "r2", "level-1-2", fastIf("eth0"), fastIf("eth1")),
		isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"})
	r3 := n.router(conf("49.0002.0000.0000.0003.00", "r3", "", fastIf("eth0")), isisIf{"eth0", "l23", "10.0.23.3/24"})
	r1.v6("eth0", "fe80::1")
	r2.v6("eth0", "fe80::2")
	r2.v6("eth1", "fe80::2")
	r3.v6("eth0", "fe80::3")
	n.start()
	wantRoute(t, r1, "0.0.0.0/0", "10.0.12.2")
	wantRoute(t, r1, "::/0", "fe80::2")
}

func TestISISSPFDelayIETF(t *testing.T) {
	d := &ISISSPFDelay{Init: 50, Short: 200, Long: 5000, Holddown: 10000, Learn: 500}
	var f ietfDelay
	t0 := time.Now()
	at := func(msec int) time.Time { return t0.Add(ms(msec)) }
	for _, x := range []struct {
		event, run int
		state      string
	}{{0, 50, "SHORT_WAIT"}, {100, 300, "SHORT_WAIT"}, {499, 699, "SHORT_WAIT"}, {500, 5500, "LONG_WAIT"},
		{9000, 14000, "LONG_WAIT"}, {18999, 23999, "LONG_WAIT"}, {28999, 29049, "SHORT_WAIT"}} {
		if got := f.event(d, at(x.event)); !got.Equal(at(x.run)) {
			t.Errorf("event at %d: SPF at %v, want %d ms", x.event, got.Sub(t0), x.run)
		}
		if n := f.name(at(x.event)); n != x.state {
			t.Errorf("event at %d: %s, want %s", x.event, n, x.state)
		}
	}
	if n := f.name(at(60000)); n != "QUIET" {
		t.Errorf("after the holddown: %s", n)
	}
}

// With a back-off the engine runs the SPF when its wait is over, not at the next tick.
func TestISISSPFBackoff(t *testing.T) {
	t.Parallel()
	for _, o := range []ISISOptions{{SPFInitial: 10, SPFSecond: 50}, {SPFDelay: &ISISSPFDelay{Init: 10, Short: 50, Long: 100, Holddown: 1000, Learn: 500}}} {
		c := isisCfg("r1", "0000.0000.0001", "")
		c.ISISOptions = o
		if o.SPFInitial > 0 {
			c.SPFInt = 1
		}
		s, err := newISIS(&c, netip.MustParseAddr("1.1.1.1"), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		s.log = discardLogger()
		s.mu.Lock()
		lv := s.lv[2]
		now := time.Now()
		lv.spfDirty = true
		s.scheduleSPF(now)
		if lv.spfRuns != 0 {
			t.Error("ran without the initial wait")
		}
		s.mu.Unlock()
		select {
		case <-s.wake:
		case <-time.After(5 * time.Second):
			t.Fatal("no wake-up")
		}
		s.mu.Lock()
		s.runSPFs(time.Now())
		if lv.spfRuns != 1 {
			t.Errorf("%d runs after the wait", lv.spfRuns)
		}
		s.runSPFs(time.Now().Add(time.Hour))
		if lv.spfRuns != 1 {
			t.Error("ran without a change")
		}
		s.stopSPFTimers()
		s.mu.Unlock()
	}
}

// A purge names its originator; a router that forwards one without the name adds itself and
// the neighbor it had the purge from.
func TestISISPurgeOriginator(t *testing.T) {
	for _, first := range []bool{true, false} {
		t.Run(map[bool]string{true: "own", false: "added"}[first], func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			auth := &ISISAuth{Type: "md5", Key: "x"}
			conf := func(host, id string, on bool, ifs ...ISISIfaceConf) ISISConfig {
				c := isisCfg(host, "0000.0000."+id, "", ifs...)
				c.PurgeOriginator, c.DomainAuth = on, auth
				return c
			}
			r1 := n.router(conf("r1", "0001", first, fastIf("eth0"), ISISIfaceConf{Name: "lo"}), isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
			n.router(conf("r2", "0002", true, fastIf("eth0"), fastIf("eth1")), isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"})
			r3 := n.router(conf("r3", "0003", true, fastIf("eth0")), isisIf{"eth0", "l23", "10.0.23.3/24"})
			n.start()
			wantRoute(t, r3, "1.1.1.1/32", "10.0.23.2")
			r1.s.mu.Lock()
			r1.s.purgeOwn(r1.s.lv[2], lspID(append(append([]byte(nil), r1.s.sys[:]...), 7, 0)), 1)
			r1.s.mu.Unlock()
			want := "Purge Originator: r1"
			if !first {
				want = "Purge Originator: r2, received from r1"
			}
			eventually(t, 20*time.Second, want, func() bool {
				for _, l := range r3.s.Status().LSDB {
					if slices.Contains(l.Detail, want) && l.ID == "r1.07-00" && l.Lifetime == 0 {
						return true
					}
				}
				return false
			})
		})
	}
}

// A link that waits for LDP has the largest usable metric in the standard topology.
func TestISISLDPSync(t *testing.T) { // not parallel: LDP's state is one for the process
	old, oldConf := ldpSyncState.Load(), ldpSyncCfg.Load()
	defer func() { ldpSyncState.Store(old); ldpSyncCfg.Store(oldConf) }()
	ldpSyncCfg.Store(nil)
	c := isisCfg("r1", "0000.0000.0001", "")
	c.LDPSync = true
	s, _ := newISIS(&c, netip.MustParseAddr("1.1.1.1"), newMainRIB(nil))
	s.log = discardLogger()
	ci := s.newCircuit(ISISIfaceConf{Name: "eth0"}, &ifaceInfo{Name: "eth0"}, 1)
	s.circuits = []*isisCircuit{ci}
	check := func(what string, st *map[string]bool, want uint32) {
		t.Helper()
		ldpSyncState.Store(st)
		s.lv[2].dirty = false
		before := s.circMetric(ci)
		s.ldpSyncTick(time.Now())
		if got := s.circMetric(ci); got != want || s.lv[2].dirty != (before != got) {
			t.Errorf("%s: metric %d, want %d; new LSP %v", what, got, want, s.lv[2].dirty)
		}
		if ci.metric6 != 10 {
			t.Errorf("%s: the IPv6 metric is %d", what, ci.metric6)
		}
	}
	check("no LDP", nil, 10)
	check("LDP on other interfaces", &map[string]bool{"eth1": false}, 10)
	check("waiting", &map[string]bool{"eth0": false}, 16777214)
	check("up", &map[string]bool{"eth0": true}, 10)
	s.style = "narrow"
	check("waiting", &map[string]bool{"eth0": false}, 16777214)
	if m := s.linkMetric(ci); m != 63 {
		t.Errorf("narrow metric %d", m)
	}
	c.LDPSync = false
	check("switched off", &map[string]bool{"eth0": false}, 10)
}

func TestISISClear(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	r1 := n.router(isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"}), isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(isisCfg("r2", "0000.0000.0002", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"}), isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	n.start()
	wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2")
	wantRoute(t, r2, "1.1.1.1/32", "10.0.12.1")
	if k := r1.s.ClearNeighbors("r9"); k != 0 {
		t.Errorf("%d cleared for an unknown name", k)
	}
	for _, clear := range []func(){
		func() {
			if k := r1.s.ClearNeighbors("r2"); k != 1 {
				t.Errorf("%d neighbors cleared", k)
			}
		},
		r1.s.ClearProcess,
	} {
		clear()
		eventually(t, 10*time.Second, "the route to go", func() bool { _, ok := r1.route("2.2.2.2/32"); return !ok })
		wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2")
		wantRoute(t, r2, "1.1.1.1/32", "10.0.12.1")
	}
}

func TestISISSummaries(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	c1 := isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), ISISIfaceConf{Name: "a", Metric: 7}, ISISIfaceConf{Name: "b", Metric: 3}, ISISIfaceConf{Name: "c", Metric: 9})
	c1.Summaries = []ISISSummary{{Prefix: "10.1.0.0/16"}, {Prefix: "10.2.0.0/16", Metric: 40}, {Prefix: "10.3.0.0/16"}, {Prefix: "2001:db8:1::/48", Level: "level-1-2"}}
	c1.Distance, c1.Distance6 = 120, 121
	r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"a", "x", "10.1.1.1/24"}, isisIf{"b", "y", "10.1.2.1/24"}, isisIf{"c", "z", "10.2.1.1/24"})
	r2 := n.router(isisCfg("r2", "0000.0000.0002", "", fastIf("eth0")), isisIf{"eth0", "l12", "10.0.12.2/24"})
	r1.v6("eth0", "fe80::1")
	r2.v6("eth0", "fe80::2")
	r1.v6("a", "", "2001:db8:1:1::1/64")
	r1.v6("b", "", "2001:db8:2:1::1/64")
	n.start()
	wantRoute(t, r2, "10.1.0.0/16", "10.0.12.1")
	wantRoute(t, r2, "10.2.0.0/16", "10.0.12.1")
	wantRoute(t, r2, "2001:db8:1::/48", "fe80::1")
	wantRoute(t, r2, "2001:db8:2:1::/64", "fe80::1")
	for p, m := range map[string]uint32{"10.1.0.0/16": 13, "10.2.0.0/16": 50} {
		if x, _ := r2.route(p); x.Metric != m {
			t.Errorf("%s: metric %d, want %d", p, x.Metric, m)
		}
	}
	for _, p := range []string{"10.1.1.0/24", "10.2.1.0/24", "10.3.0.0/16", "2001:db8:1:1::/64"} {
		if _, ok := r2.route(p); ok {
			t.Errorf("%s is announced", p)
		}
	}
	for p, d := range map[string]uint8{"10.1.0.0/16": 120, "2001:db8:1::/48": 121} {
		eventually(t, 10*time.Second, "discard route "+p, func() bool {
			x, ok := r1.route(p)
			return ok && x.Type == "blackhole" && x.Distance == d
		})
	}
	c := *r1.s.cfg
	c.Summaries = nil
	r1.s.reconfigure(&c)
	wantRoute(t, r2, "10.1.1.0/24", "10.0.12.1")
	eventually(t, 10*time.Second, "no discard route", func() bool { _, ok := r1.route("10.1.0.0/16"); return !ok })
}

// grPair is r1 - r2 - r3 on point-to-point links or one LAN; r2 restarts.
type grRig struct {
	n          *isisNet
	r1, r2, r3 *isisRouter
	stop       context.CancelFunc
	macs       map[string]net.HardwareAddr
	network    string
	prep       func(*isisRouter) // before a router starts
}

func (g *grRig) newR2(network string) *isisRouter {
	a, b := fastIf("eth0"), fastIf("eth1")
	a.Network, b.Network = network, network
	hi := 100 // the DIS
	a.Priority, b.Priority = &hi, &hi
	c := isisCfg("r2", "0000.0000.0002", "level-1-2", a, b, ISISIfaceConf{Name: "lo"})
	c.GR = &OSPFGRConfig{Restart: true, GracePeriod: 30}
	r := g.n.router(c, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	for _, name := range []string{"eth0", "eth1"} {
		i, _ := r.s.resolve(name, "")
		if g.macs[name] == nil {
			g.macs[name] = i.MAC
		}
		i.MAC = g.macs[name]
	}
	if g.prep != nil {
		g.prep(r)
	}
	return r
}

func newGRRig(t *testing.T, network string, helper bool, prep ...func(*isisRouter)) *grRig {
	g := &grRig{n: newISISNet(t), macs: map[string]net.HardwareAddr{}, network: network}
	conf := func(host, id string) ISISConfig {
		a := fastIf("eth0")
		a.Network = network
		c := isisCfg(host, "0000.0000."+id, "level-1-2", a, ISISIfaceConf{Name: "lo"})
		c.GRHelperDisable = !helper
		return c
	}
	g.r1 = g.n.router(conf("r1", "0001"), isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	g.r3 = g.n.router(conf("r3", "0003"), isisIf{"eth0", "l23", "10.0.23.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	for _, f := range prep {
		g.prep = f
		f(g.r1)
		f(g.r3)
	}
	g.r2 = g.newR2(network)
	ctx, stop := context.WithCancel(g.n.ctx)
	g.stop = stop
	go g.r1.s.Run(g.n.ctx)
	go g.r3.s.Run(g.n.ctx)
	go g.r2.s.Run(ctx)
	wantRoute(t, g.r1, "3.3.3.3/32", "10.0.12.2")
	wantRoute(t, g.r3, "1.1.1.1/32", "10.0.23.2")
	return g
}

func (g *grRig) restart(planned bool) (*isisRouter, int) {
	told := 0
	if planned {
		told = g.r2.s.graceStop(30*time.Second, 1, time.Second)
	}
	g.stop()
	time.Sleep(300 * time.Millisecond)
	r := g.newR2(g.network)
	r.s.gr.begin(&igpBoot{until: time.Now().Add(30 * time.Second), sweep: newIGPSweep("isis", nil, nil)}, discardLogger())
	go r.s.Run(g.n.ctx)
	return r, told
}

// A graceful restart leaves the routes and adjacencies of the neighbors alone.
func TestISISGracefulRestart(t *testing.T) {
	for _, network := range []string{"", "broadcast"} {
		slack := 3 * time.Second // of the 5 s the neighbors wait for a hello, sent every second
		if network != "" {
			slack = 500 * time.Millisecond // the designated router's hold time is 1.7 s
		}
		try := func(t *testing.T) error {
			g := newGRRig(t, network, true, func(r *isisRouter) {
				r.s.cfg.FastReroute = &FRRConfig{Levels: map[string]string{"level-1": "all", "level-2": "all"}, Microloop: true}
			})
			var failed atomic.Bool // of what the restart does to microloop avoidance
			g.r1.rib.OnFailure(func() { failed.Store(true) })
			done := make(chan struct{})
			lost := make(chan string, 1)
			go func() {
				defer close(done)
				for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
					if _, ok := g.r1.route("3.3.3.3/32"); !ok {
						lost <- "r1 lost its route through the restarting router"
						return
					}
					for _, a := range g.r3.s.Status().Adjacency {
						if a.State != "Up" {
							lost <- "adjacency " + a.State
							return
						}
					}
				}
			}()
			r2, told := g.restart(true)
			route := func(r *isisRouter, p, via string) error {
				return within(20*time.Second, "route "+p+" via "+via, func() bool { x, ok := r.route(p); return ok && x.NextHop.String() == via })
			}
			err := errors.Join(route(r2, "3.3.3.3/32", "10.0.23.3"), route(r2, "1.1.1.1/32", "10.0.12.1"))
			if failed.Load() {
				err = errors.Join(err, errors.New("microloop avoidance took the restart for a failure"))
			}
			if told == 0 {
				err = errors.Join(err, errors.New("no neighbor told"))
			}
			if st := r2.s.Status().GR; st.Restarting || st.ExitReason != "databases synchronized" {
				err = errors.Join(err, fmt.Errorf("restart: %+v", st))
			}
			<-done
			select {
			case why := <-lost:
				err = errors.Join(err, errors.New(why))
			default:
			}
			return errors.Join(err,
				within(5*time.Second, "helper mode to end", func() bool { return g.r1.s.Status().GR.Helping == 0 && g.r3.s.Status().GR.Helping == 0 }),
				// the restarted router's LSPs are its own again
				route(g.r1, "2.2.2.2/32", "10.0.12.2"))
		}
		t.Run(orStr(network, "p2p"), func(t *testing.T) {
			t.Parallel()
			steady(t, 5*time.Second, slack, func() error { return try(t) })
		})
	}
}

// Neighbors that do not help drop the adjacency; the restart still ends and routes return.
func TestISISGracefulRestartNoHelper(t *testing.T) {
	t.Parallel()
	g := newGRRig(t, "", false)
	r2, _ := g.restart(false)
	wantRoute(t, r2, "3.3.3.3/32", "10.0.23.3")
	wantRoute(t, g.r1, "3.3.3.3/32", "10.0.12.2")
	if g.r1.s.Status().GR.Helping != 0 {
		t.Error("the helper is disabled")
	}
}

func TestISISOptionsRoundTrip(t *testing.T) {
	text := `router-id 10.0.0.1
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip router isis
 isis metric 20
 isis ipv6 metric 30
!
router isis
 net 49.0001.0000.0000.0001.00
 hostname r1
 spf-interval 10 100 500
 spf-delay-ietf init-delay 50 short-delay 200 long-delay 5000 holddown 10000 time-to-learn 500
 purge-originator
 mpls ldp sync
 nsf ietf
 nsf t3 manual 300
 nsf ietf helper disable
 distance 120
 summary-address 10.1.0.0 255.255.0.0
 summary-address 10.2.0.0 255.255.0.0 level-1-2 metric 40
 address-family ipv6
  multi-topology
  distance 121
  summary-prefix 2001:db8:1::/48 level-1
 exit-address-family
!
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "!" && !strings.HasPrefix(l, "interface ") && !strings.Contains(out, l+"\n") {
			t.Errorf("%q is missing in\n%s", l, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if marshal(c.ISIS) != marshal(c2.ISIS) {
		t.Errorf("round trip:\n%s\n%s", marshal(c.ISIS), marshal(c2.ISIS))
	}
	if o := c.ISIS; o.MultiTopology != "on" || o.Interfaces[0].Metric6 != 30 || len(o.Summaries) != 3 || o.GR.GracePeriod != 300 {
		t.Errorf("parsed: %+v", o)
	}
	if _, err := parseIOS("router-id 10.0.0.1\nrouter isis\n net 49.0001.0000.0000.0001.00\n"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{" address-family ipv6\n  summary-prefix ::/0", " summary-address 0.0.0.0 0.0.0.0"} {
		if _, err := parseIOS("router-id 10.0.0.1\nrouter isis\n net 49.0001.0000.0000.0001.00\n" + bad + "\n"); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
	if _, err := parseIOS("router-id 10.0.0.1\nvrf definition red\n!\nrouter isis X vrf red\n net 49.0001.0000.0000.0001.00\n nsf ietf\n"); err == nil {
		t.Error("nsf ietf in a vrf is accepted")
	}
}

// isisFuzzLSP takes a received LSP through everything that reads it: the SPF of both
// topologies, the purge texts and the show output.
func isisFuzzLSP(b []byte) {
	l, err := parseLSPOpt(b, false)
	if err != nil {
		return
	}
	conf := &ISISConfig{NET: "49.0001.0000.0000.0001.00"}
	conf.MultiTopology = "on"
	s, err := newISIS(conf, ip("1.1.1.1"), newMainRIB(nil))
	if err != nil {
		panic(err)
	}
	s.log = discardLogger()
	s.purgeText(purgeSource(l))
	s.describeLSP(l)
	l.life = 1200
	s.lv[2].lsdb[l.id] = l
	s.spf(s.lv[2])
}

func isisFuzzSeeds() [][]byte {
	id := []byte{0, 0, 0, 0, 0, 2}
	lsp := func(body []byte) []byte {
		b := append([]byte{0x83, 27, 1, 0, 20, 1, 0, 0, 0, byte(27 + len(body)), 4, 0xb0}, id...)
		return append(append(b, 0, 0, 0, 0, 0, 1, 0, 0, 3), body...)
	}
	nb := []byte{0, 0, 0, 0, 0, 3, 0, 0, 0, 10, 0}
	p6 := []byte{0, 0, 0, 10, 0, 32, 0x20, 1, 0x0d, 0xb8}
	b := appendTLV(nil, 229, []byte{0, 0, 0x40, 2})
	b = appendTLV(b, 222, append([]byte{0, 2}, nb...))
	b = appendTLV(b, 237, append([]byte{0, 2}, p6...))
	b = appendTLV(b, 22, nb)
	b = appendTLV(b, 236, p6)
	return [][]byte{lsp(b), lsp(appendTLV(nil, 13, append(append([]byte{2}, id...), id...)))}
}
