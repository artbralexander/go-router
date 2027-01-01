package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestOSPF2OptionsRoundTrip(t *testing.T) {
	c := wantOwnLines(t, `router-id 192.0.2.1
!
key chain KC
 key 1
  key-string secret
  cryptographic-algorithm hmac-sha-256
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip ospf prefix-suppression disable
 ip ospf database-filter all out
 ip ospf ttl-security hops 3
 ip ospf shutdown
!
interface eth1
 ip address 10.0.1.1 255.255.255.0
 ip ospf prefix-suppression
 ip ospf ttl-security disable
!
router ospf 1
 area 0.0.0.1 virtual-link 192.0.2.9
 area 0.0.0.1 virtual-link 192.0.2.9 authentication key-chain KC
 max-metric router-lsa external-lsa 100 include-stub on-startup 60 summary-lsa
 ospf abr-type ibm
 no compatible rfc1583
 prefix-suppression
 ttl-security all-interfaces
 max-lsa 1000 80 ignore-time 3 ignore-count 2 reset-time 9
 redistribute maximum-prefix 50 90 warning-only
 shutdown
 redistribute static
 network 10.0.0.0 0.0.255.255 area 0.0.0.0
`)
	o := c.OSPF
	if m := o.MaxMetric; *m.External != 100 || *m.Summary != ospfMaxMetricLSA || !m.IncludeStub || m.Administrative {
		t.Errorf("max-metric %+v", m)
	}
	if *o.MaxLSA != (OSPFMaxLSA{Max: 1000, Threshold: 80, IgnoreTime: 3, IgnoreCount: 2, ResetTime: 9}) || o.TTLHops != 1 {
		t.Errorf("%s", marshal(o.OSPF2Options))
	}
	// any order, each option replaced as a whole
	c = mustParse(t, "router-id 192.0.2.1\nrouter ospf 1\n max-metric router-lsa summary-lsa 7 external-lsa include-stub\n ospf abr-type cisco\n")
	if m := c.OSPF.MaxMetric; *m.Summary != 7 || *m.External != ospfMaxMetricLSA || !m.Administrative || c.OSPF.ABRType != "" {
		t.Errorf("max-metric %+v", m)
	}
	if _, err := parseIOS("router-id 192.0.2.1\nrouter ospf 1\n area 1 virtual-link 192.0.2.9 authentication key-chain NONE\n"); err == nil {
		t.Error("an undefined key chain on a virtual link is accepted")
	}
}

func ospfFulls(o *OSPF) (n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, i := range o.ifaces {
		for _, x := range i.nbrs {
			if x.state == nbrFull {
				n++
			}
		}
	}
	return n
}

func ospfWantFull(t *testing.T, o *OSPF, n int) {
	t.Helper()
	eventually(t, 30*time.Second, fmt.Sprint(n, " full neighbors"), func() bool { return ospfFulls(o) == n })
}

// change applies a changed configuration, as the reconciler does.
func (o *OSPF) change(f func(c *OSPFConfig)) {
	o.mu.Lock()
	c := *o.qol.user
	c.Interfaces = append([]OSPFIfaceConf(nil), c.Interfaces...)
	o.mu.Unlock()
	f(&c)
	o.reconfigure(&c)
}

// r1 -(point-to-point)- r2 -(broadcast)- r3, each with a loopback
func TestOSPFPrefixSuppression(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	sup := OSPFConfig{OSPF2Options: OSPF2Options{PrefixSuppression: true}}
	r1 := l.router("r1", "1.1.1.1", sup, labIf{seg: "a", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", sup, labIf{seg: "a", addr: "10.0.12.2/24", cost: 10}, labIf{seg: "b", addr: "10.0.23.2/24", cost: 10, bcast: true})
	r3 := l.router("r3", "3.3.3.3", sup, labIf{seg: "b", addr: "10.0.23.3/24", cost: 10, bcast: true}, labIf{addr: "10.3.3.3/32", loop: true})
	ospfWantRoute(t, r1, "10.3.3.3/32", 20)
	ospfWantRoute(t, r3, "10.1.1.1/32", 20)
	ospfWantNoRoute(t, r3, "10.0.12.0/24")
	ospfWantNoRoute(t, r1, "10.0.23.0/24")
	r1.mu.Lock()
	for p := range r1.routes {
		if p.Bits() == 32 && p != pfx("10.3.3.3/32") && p != pfx("10.1.1.1/32") {
			t.Errorf("a suppressed network appears as %v", p)
		}
	}
	r1.mu.Unlock()
	// the interface setting wins, and a change needs no new adjacency
	for _, r := range []*OSPF{r2, r3} {
		r.change(func(c *OSPFConfig) {
			no := false
			for k := range c.Interfaces {
				c.Interfaces[k].PrefixSuppression = &no
			}
		})
	}
	ospfWantRoute(t, r1, "10.0.23.0/24", 20)
	if ospfFulls(r2) != 2 {
		t.Error("the change reset an adjacency")
	}
}

func TestOSPFDatabaseFilterAndShutdown(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "a", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "a", addr: "10.0.12.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)
	// ip ospf shutdown: the neighbor hears of it at once, not after the dead interval
	r1.change(func(c *OSPFConfig) { c.Interfaces[0].Shutdown = true })
	eventually(t, 2*time.Second, "neighbor left Full", func() bool { return ospfFulls(r2) == 0 })
	r1.change(func(c *OSPFConfig) { c.Interfaces[0].Shutdown = false })
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)
	// the whole process, and back
	r1.change(func(c *OSPFConfig) { c.Shutdown = true })
	eventually(t, 20*time.Second, "LSAs flushed", func() bool { _, ok := r2.route("10.1.1.1/32"); return !ok })
	if n := len(r1.Status().Interfaces); n != 0 {
		t.Errorf("%d interfaces run after shutdown", n)
	}
	r1.change(func(c *OSPFConfig) { c.Shutdown = false })
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)

	// the filter of r3 keeps its LSAs from r4, which never had them, and lets r4's in
	l = newOSPFLab(t)
	l.prep = func(o *OSPF) {
		if o.rid == 0x03030303 {
			o.cfg.Interfaces[0].DatabaseFilter = true
		}
	}
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "a", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r4 := l.router("r4", "4.4.4.4", OSPFConfig{}, labIf{seg: "a", addr: "10.0.12.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantFull(t, r3, 1)
	ospfWantFull(t, r4, 1)
	time.Sleep(time.Second)
	r3.mu.Lock()
	got := r3.lsdb[lsaKey{lsaRouter, 0x04040404, 0x04040404, 0}] != nil
	r3.mu.Unlock()
	r4.mu.Lock()
	leaked := r4.lsdb[lsaKey{lsaRouter, 0x03030303, 0x03030303, 0}] != nil
	r4.mu.Unlock()
	if !got || leaked {
		t.Errorf("r3 has r4's LSA: %v; r4 has r3's: %v", got, leaked)
	}
}

func TestOSPFTTLSecurity(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{OSPF2Options: OSPF2Options{TTLHops: 1}}, labIf{seg: "a", addr: "10.0.12.1/24"})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "a", addr: "10.0.12.2/24"})
	time.Sleep(2 * time.Second)
	if ospfFulls(r1) != 0 {
		t.Fatal("a neighbor with TTL 1 is accepted")
	}
	one, off := 1, 0
	r2.change(func(c *OSPFConfig) { c.Interfaces[0].OSPF2IfaceOpts.TTLHops = &one })
	ospfWantFull(t, r1, 1)
	ospfWantFull(t, r2, 1)
	r1.mu.Lock()
	i := r1.ifaces[0]
	for ttl, refused := range map[int]bool{255: false, 254: false, 253: true, 1: true, 0: false} {
		if r1.ttlRefused(i, ttl) != refused {
			t.Errorf("ttl %d: refused %v", ttl, !refused)
		}
	}
	i.cfg.OSPF2IfaceOpts.TTLHops = &off
	if r1.ttlRefused(i, 1) {
		t.Error("disable on the interface has no effect")
	}
	r1.mu.Unlock()
}

func TestOSPFMaxMetricOptions(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	ext, sum := uint32(5000), uint32(6000)
	// r1 (area 1) - r2 - r3 (area 0); r2 announces the maximum
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1"}, labIf{seg: "a", addr: "10.0.12.1/24", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{},
		labIf{seg: "a", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "b", addr: "10.0.23.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "b", addr: "10.0.23.3/24", cost: 10}, labIf{addr: "10.3.3.3/32", loop: true})
	ospfWantRoute(t, r1, "10.3.3.3/32", 20)
	r2.change(func(c *OSPFConfig) {
		c.MaxMetric = &OSPFMaxMetric{Administrative: true, IncludeStub: true, External: &ext, Summary: &sum}
	})
	ospfWantRoute(t, r1, "10.3.3.3/32", 10+6000)
	r2.mu.Lock()
	if r2.maxed(7, maxExternal) != 5000 {
		t.Error("external metric")
	}
	r2.mu.Unlock()
	r2.change(func(c *OSPFConfig) { c.MaxMetric = nil })
	ospfWantRoute(t, r1, "10.3.3.3/32", 20)
}

func TestOSPFPathPreference(t *testing.T) {
	route := func(kind int, area, cost uint32) *areaRoute { return &areaRoute{kind: kind, area: area, cost: cost} }
	for _, c := range []struct {
		a, b *areaRoute
		old  bool // compatible rfc1583
		want int
	}{
		{route(routeIntra, 1, 90), route(routeIntra, 0, 10), false, 1}, // through another area first
		{route(routeIntra, 1, 90), route(routeIntra, 0, 10), true, -1}, // the cost
		{route(routeIntra, 1, 90), route(routeInter, 0, 10), true, 1},  // intra-area first, as ever
		{route(routeInter, 0, 10), route(routeInter, 0, 20), true, 1},
		{route(routeIntra, 0, 90), route(routeInter, 2, 10), false, -1}, // equal preference: the cost
		{route(routeIntra, 0, 90), route(routeInter, 0, 10), false, 1},  // in one area
		{route(routeIntra, 1, 90), route(routeInter, 0, 10), false, 1},
		{route(routeIntra, 1, 10), route(routeIntra, 2, 10), false, 0},
	} {
		o := &OSPF{cfg: &OSPFConfig{OSPF2Options: OSPF2Options{NoRFC1583: !c.old}}}
		if got := o.betterASBR(c.a, c.b); got != c.want {
			t.Errorf("%+v against %+v (rfc1583 %v): %d, want %d", c.a, c.b, c.old, got, c.want)
		}
	}
	if (&areaRoute{pref: 0, cost: 9}).better(&areaRoute{pref: 1, cost: 1}) <= 0 {
		t.Error("the preferred path must win over the cheaper one")
	}
}

// r2 attaches to areas 1 and 2 and to a backbone without neighbors.
func TestOSPFABRTypes(t *testing.T) {
	t.Parallel()
	for typ, wantTransit := range map[string]bool{"": true, ospfABRStandard: false} {
		t.Run("type "+typ, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			// r3 is a border router of area 1 with a prefix in the backbone behind it
			r2 := l.router("r2", "2.2.2.2", OSPFConfig{OSPF2Options: OSPF2Options{ABRType: typ}},
				labIf{seg: "a", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10},
				labIf{seg: "b", addr: "10.0.24.2/24", area: "0.0.0.2", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
			l.router("r3", "3.3.3.3", OSPFConfig{},
				labIf{seg: "a", addr: "10.0.12.3/24", area: "0.0.0.1", cost: 10}, labIf{addr: "10.3.3.3/32", loop: true})
			r4 := l.router("r4", "4.4.4.4", OSPFConfig{Area: "0.0.0.2"}, labIf{seg: "b", addr: "10.0.24.4/24", cost: 10})
			ospfWantRoute(t, r4, "10.0.12.0/24", 20)
			if wantTransit {
				ospfWantRoute(t, r2, "10.3.3.3/32", 10)
			} else {
				ospfWantNoRoute(t, r2, "10.3.3.3/32")
			}
			ospfWantNoRoute(t, r4, "10.3.3.3/32") // never passed on to another area
		})
	}
	o := &OSPF{cfg: &OSPFConfig{Area: "0.0.0.1", Interfaces: []OSPFIfaceConf{{Name: "eth0", Area: "0.0.0.0"}}}}
	for typ, want := range map[string]bool{"": false, ospfABRIBM: true, ospfABRStandard: true} {
		o.cfg.ABRType = typ
		if o.abrByType(2, false) != want || o.abrByType(1, true) {
			t.Errorf("abr-type %q without an attached backbone", typ)
		}
	}
}

func TestOSPFMaxLSA(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "a", addr: "10.0.12.1/24"})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "a", addr: "10.0.12.2/24"}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantFull(t, r1, 1)
	ospfWantFull(t, r2, 1)
	r1.mu.Lock()
	cfg := *r1.cfg
	cfg.MaxLSA = &OSPFMaxLSA{Max: 1, IgnoreCount: 1}
	r1.cfg = &cfg
	for k := range 3 { // LSAs of other routers
		key := lsaKey{lsaExternal, uint32(k), 0x09090909, 0}
		r1.lsdb[key] = &ospfLSA{lsaKey: key, raw: make([]byte, 36), at: time.Now()}
	}
	now := time.Now()
	r1.lsaLimitTick(now)
	r1.lsaLimitTick(now.Add(59 * time.Second))
	if r1.lim.ignoring || !r1.lim.warned {
		t.Errorf("before the minute is over: %+v", r1.lim)
	}
	now = now.Add(61 * time.Second)
	r1.lsaLimitTick(now)
	if !r1.lim.ignoring || len(r1.ifaces) != 0 || len(r1.lsdb) != 0 {
		t.Errorf("after a minute: %+v, %d interfaces", r1.lim, len(r1.ifaces))
	}
	r1.mu.Unlock()
	time.Sleep(2500 * time.Millisecond) // the interface scan must not open them again
	if st := r1.Status(); len(st.Interfaces) != 0 || !st.Options.Ignoring {
		t.Errorf("status while ignoring: %+v", st.Options)
	}
	r1.mu.Lock()
	r1.lsaLimitTick(now.Add(301 * time.Second))
	if r1.lim.ignoring || r1.lim.count != 1 {
		t.Errorf("after the ignore time: %+v", r1.lim)
	}
	r1.mu.Unlock()
	ospfWantFull(t, r1, 1)
	r1.mu.Lock()
	r1.lim.over = time.Now().Add(-2 * time.Minute)
	for k := range 3 {
		key := lsaKey{lsaExternal, uint32(k), 0x09090909, 0}
		r1.lsdb[key] = &ospfLSA{lsaKey: key, raw: make([]byte, 36), at: time.Now()}
	}
	r1.lsaLimitTick(time.Now())
	if !r1.lim.ignoring || !r1.lim.until.IsZero() {
		t.Errorf("the second time is for good: %+v", r1.lim)
	}
	r1.mu.Unlock()
	r1.ClearProcess()
	ospfWantFull(t, r1, 1)
}

func TestOSPFRedistMaximum(t *testing.T) {
	o := &OSPF{log: discardLogger(), cfg: &OSPFConfig{OSPF2Options: OSPF2Options{RedistMax: &OSPFRedistMax{Max: 2}}},
		redist: map[netip.Prefix]igpExternal{pfx("10.9.0.0/16"): {}}}
	table := func() map[netip.Prefix]igpExternal {
		return map[netip.Prefix]igpExternal{pfx("0.0.0.0/0"): {}, pfx("10.1.0.0/16"): {}, pfx("10.2.0.0/16"): {}, pfx("10.9.0.0/16"): {}}
	}
	got := o.limitRedist(table())
	_, dflt := got[pfx("0.0.0.0/0")]
	_, kept := got[pfx("10.9.0.0/16")]
	if len(got) != 3 || !dflt || !kept || !o.lim.redistFull {
		t.Errorf("%v", got)
	}
	o.cfg.RedistMax.WarningOnly = true
	if got := o.limitRedist(table()); len(got) != 4 {
		t.Errorf("warning-only drops prefixes: %v", got)
	}
}

func TestOSPF2OptionsShown(t *testing.T) {
	o := &OSPF{cfg: &OSPFConfig{OSPF2Options: OSPF2Options{PrefixSuppression: true, ABRType: "ibm", MaxLSA: &OSPFMaxLSA{Max: 9}, RedistMax: &OSPFRedistMax{Max: 3}}}}
	o.lim.ignoring, o.lim.redistFull = true, true
	var b strings.Builder
	ospf2OptLines(&cliCtx{out: &b}, o.optStatus())
	wantLines(t, b.String(), "ABR type ibm", "RFC1583 compatibility enabled", "Prefix-suppression is enabled",
		"non self-generated LSA allowed 9", `until "clear ip ospf process"`, "redistributed prefixes 3, exceeded")
}

// A point-to-point neighbor with a new address is the next hop there, although no LSA changes
// and its old address has not timed out yet.
func TestOSPFNeighborAddressChange(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	r1.mu.Lock()
	defer r1.mu.Unlock()
	i := r1.areas[0].ifaces[0]
	old := i.nbrs[ip("10.0.12.2")]
	moved := &ospfNbr{ifc: old.ifc, rid: old.rid, prio: old.prio, options: old.options, last: old.last, addr: ip("10.0.12.9"), state: nbrLoading}
	i.nbrs[moved.addr] = moved
	r1.spfDirty = false
	r1.setNbrState(moved, nbrFull)
	if !r1.spfDirty {
		t.Error("no SPF for the new address")
	}
	for range 20 { // whatever the order of the map
		if nhs := r1.spfArea(r1.areas[0]).routerVertex(addrToU32(ip("2.2.2.2"))).nhs; len(nhs) != 1 || nhs[0].addr != moved.addr {
			t.Fatalf("next hops %v", nhs)
		}
	}
}
