package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// reconf changes a running router's configuration in place.
func (o *OSPF) reconf(f func(c *OSPFConfig)) {
	o.mu.Lock()
	c := *o.cfg
	o.mu.Unlock()
	c.Interfaces, c.Areas = slices.Clone(c.Interfaces), slices.Clone(c.Areas)
	f(&c)
	o.reconfigure(&c)
}

// adjacencies names every full neighbor with the time it became full, so that two calls
// differ when an adjacency was reset in between.
func (o *OSPF) adjacencies() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for _, i := range o.ifaces {
		for a, n := range i.nbrs {
			if n.state == nbrFull {
				out = append(out, fmt.Sprint(i.ifc.Name, a, n.since.UnixNano(), n.changes))
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// The labs' adjacencies end after ospfLabDead without a hello, which come every second: when
// the process stood still for longer than ospfLabSlack, that one ended is nobody's fault.
const (
	ospfLabDead  = 4 * time.Second
	ospfLabSlack = time.Second
)

func ospfGone(t *testing.T, o *OSPF, prefix string) {
	t.Helper()
	eventually(t, 15*time.Second, prefix+" withdrawn", func() bool { _, ok := o.route(prefix); return !ok })
}

func ospfExt(o *OSPF, prefix string) (externalLSA, bool) {
	p := pfx(prefix)
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, l := range o.lsdb {
		if k.Type != lsaExternal || l.Age() >= maxAge {
			continue
		}
		if e, ok := decodeExternalLSA(l.body()); ok && netip.PrefixFrom(u32ToAddr(k.ID&e.Mask), maskBits(u32ToAddr(e.Mask))) == p {
			return e, true
		}
	}
	return externalLSA{}, false
}

func wantExt(t *testing.T, o *OSPF, prefix string, ok func(e externalLSA) bool) {
	t.Helper()
	var last externalLSA
	defer func() {
		if t.Failed() {
			t.Logf("external %s: %+v", prefix, last)
		}
	}()
	eventually(t, 15*time.Second, "external "+prefix, func() bool {
		e, have := ospfExt(o, prefix)
		last = e
		return have && ok(e)
	})
}

func TestOSPFSummaryAddress(t *testing.T) {
	t.Parallel()
	steady(t, ospfLabDead, ospfLabSlack, func() error {
		r1, r2, r3 := stubLab(t, "", false)
		for _, p := range []string{"198.51.100.0/25", "198.51.100.128/26", "203.0.113.0/24"} {
			addStatic(r3, p)
		}
		ospfWantRoute(t, r1, "198.51.100.0/25", 20)
		before := r3.adjacencies()
		sum := func(s ...OSPFSummaryAddr) { r3.reconf(func(c *OSPFConfig) { c.Summaries = s }) }

		sum(OSPFSummaryAddr{Prefix: "198.51.100.0/24", Tag: 7})
		if r := ospfWantRoute(t, r1, "198.51.100.0/24", 20); r.Tag != 7 {
			t.Errorf("tag %d", r.Tag)
		}
		ospfGone(t, r1, "198.51.100.0/25")
		ospfGone(t, r1, "198.51.100.128/26")
		r1.mu.Lock()
		for k, x := range r1.lsdb { // the /25 had the ID 198.51.100.0: the summary must not take it over
			if e, _ := decodeExternalLSA(x.body()); k.Type == lsaExternal && u32ToAddr(k.ID) == ip("198.51.100.0") && x.Age() < maxAge && maskBits(u32ToAddr(e.Mask)) == 24 {
				t.Error("the summary took over the LSA of a component")
			}
		}
		r1.mu.Unlock()
		ospfWantRoute(t, r1, "203.0.113.0/24", 20)
		// the originator discards what the summary covers and it has no route for
		r := ospfWantRoute(t, r3, "198.51.100.0/24", 0)
		if r.Type != "blackhole" || r.Distance != 254 {
			t.Errorf("discard route %+v", r)
		}
		r3.reconf(func(c *OSPFConfig) { c.Discard = &OSPFDiscard{NoExternal: true} })
		ospfGone(t, r3, "198.51.100.0/24")
		r3.reconf(func(c *OSPFConfig) { c.Discard = &OSPFDiscard{ExternalDistance: 250} })
		eventually(t, 10*time.Second, "the discard route's distance", func() bool {
			r, ok := r3.route("198.51.100.0/24")
			return ok && r.Distance == 250
		})
		// the status names what the summary covers
		st := r3.Status()
		if len(st.Summaries) != 1 || st.Summaries[0].Own != 2 || st.Summaries[0].MetricType != 2 || st.Summaries[0].Metric != 20 {
			t.Errorf("summaries %+v", st.Summaries)
		}

		sum(OSPFSummaryAddr{Prefix: "198.51.100.0/24", NotAdvertise: true})
		ospfGone(t, r1, "198.51.100.0/24")
		ospfGone(t, r3, "198.51.100.0/24") // nothing is advertised: nothing to discard
		if _, ok := r1.route("198.51.100.0/25"); ok {
			t.Error("a suppressed component is advertised")
		}
		// the last component goes: so does the summary
		sum(OSPFSummaryAddr{Prefix: "203.0.113.0/24"}, OSPFSummaryAddr{Prefix: "198.51.0.0/16"})
		ospfWantRoute(t, r1, "198.51.0.0/16", 20)
		ospfWantRoute(t, r1, "203.0.113.0/24", 20)
		r3.mrib.Delete("static", pfx("198.51.100.0/25"))
		r3.mrib.Delete("static", pfx("198.51.100.128/26"))
		ospfGone(t, r1, "198.51.0.0/16")
		ospfGone(t, r3, "198.51.0.0/16")
		sum()
		ospfWantRoute(t, r1, "203.0.113.0/24", 20)
		if got := r3.adjacencies(); got != before {
			return fmt.Errorf("adjacency reset:\n%s\n%s", before, got)
		}
		_ = r2
		return nil
	})
}

func TestOSPFSummaryMetric(t *testing.T) {
	for _, tc := range []struct{ in, want []extMetric }{
		{[]extMetric{{10, false}, {30, false}, {20, false}}, []extMetric{{30, false}}},
		{[]extMetric{{100, false}, {5, true}, {7, true}, {300, false}}, []extMetric{{7, true}}},
	} {
		for range 4 {
			m := tc.in[0]
			for _, x := range tc.in[1:] {
				m = m.add(x)
			}
			if m != tc.want[0] {
				t.Errorf("%v: %v", tc.in, m)
			}
			tc.in = append(tc.in[1:], tc.in[0]) // any order gives the same
		}
	}
	rs := []areaRange{{pfx: pfx("10.0.0.0/8")}, {pfx: pfx("10.1.0.0/16")}}
	if r := matchRange(rs, pfx("10.1.2.0/24")); r == nil || r.pfx != pfx("10.1.0.0/16") {
		t.Errorf("longest match %v", r)
	}
	if r := matchRange(rs, pfx("0.0.0.0/0")); r != nil {
		t.Errorf("default matched %v", r)
	}
}

func TestOSPFAreaRangeOptions(t *testing.T) {
	t.Parallel()
	steady(t, ospfLabDead, ospfLabSlack, func() error {
		l := newOSPFLab(t)
		l.router("r1", "1.1.1.1", OSPFConfig{Area: "0.0.0.1"},
			labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10},
			labIf{addr: "10.9.1.1/32", loop: true}, labIf{addr: "10.9.2.1/32", loop: true})
		r2 := l.router("r2", "2.2.2.2", OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", Ranges: []OSPFRange{{Prefix: "10.9.0.0/16"}}}}},
			labIf{seg: "s12", addr: "10.0.12.2/24", area: "0.0.0.1", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", cost: 20})
		r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 20})
		ospfWantRoute(t, r3, "10.9.0.0/16", 30)
		if r, ok := r2.route("10.9.0.0/16"); ok {
			t.Errorf("an existing range must not get a discard route by itself: %+v", r)
		}
		before := r2.adjacencies()
		rng := func(d *OSPFDiscard, rs ...OSPFRange) {
			r2.reconf(func(c *OSPFConfig) { c.Discard, c.Areas = d, []OSPFAreaConf{{ID: "0.0.0.1", Ranges: rs}} })
		}
		rng(&OSPFDiscard{Internal: true}, OSPFRange{Prefix: "10.9.0.0/16", Cost: 100})
		ospfWantRoute(t, r3, "10.9.0.0/16", 120)
		if r := ospfWantRoute(t, r2, "10.9.0.0/16", 0); r.Type != "blackhole" || r.Distance != 110 {
			t.Errorf("discard route %+v", r)
		}
		rng(nil, OSPFRange{Prefix: "10.9.0.0/16", Substitute: "10.99.0.0/16"})
		ospfWantRoute(t, r3, "10.99.0.0/16", 30)
		ospfGone(t, r3, "10.9.0.0/16")
		ospfGone(t, r2, "10.9.0.0/16")
		// the most specific range takes a prefix
		rng(nil, OSPFRange{Prefix: "10.9.0.0/16"}, OSPFRange{Prefix: "10.9.2.0/24", NotAdvertise: true})
		ospfWantRoute(t, r3, "10.9.0.0/16", 30)
		ospfGone(t, r3, "10.99.0.0/16")
		rng(nil)
		ospfWantRoute(t, r3, "10.9.2.1/32", 30)
		if got := r2.adjacencies(); got != before {
			return fmt.Errorf("adjacency reset:\n%s\n%s", before, got)
		}
		return nil
	})
}

// r1 is an ASBR in an NSSA, r2 its border router, r3 in the backbone.
func TestOSPFNSSAOptions(t *testing.T) {
	t.Parallel()
	steady(t, ospfLabDead, ospfLabSlack, func() error {
		r1, r2, r3 := stubLab(t, "nssa", false)
		r1.reconf(func(c *OSPFConfig) { c.Redistribute = []string{"static"} })
		for _, p := range []string{"198.51.100.0/25", "198.51.100.128/25"} {
			addStatic(r1, p)
		}
		addStatic(r2, "203.0.113.0/24")
		r2.reconf(func(c *OSPFConfig) { c.Redistribute = []string{"static"} })
		wantExt(t, r3, "198.51.100.0/25", func(e externalLSA) bool { return e.FwdAddr != 0 && e.Metric == 20 })
		ospfWantRoute(t, r1, "0.0.0.0/0", 11) // the default a plain NSSA always got: type 1, metric 1
		ospfWantRoute(t, r1, "203.0.113.0/24", 0)
		before := r2.adjacencies()
		opts := func(n OSPFNSSAConf) {
			r2.reconf(func(c *OSPFConfig) { c.Areas = []OSPFAreaConf{{ID: "0.0.0.1", Type: "nssa", NSSA: &n}} })
		}
		opts(OSPFNSSAConf{DefaultMetric: 50, DefaultMetricType: 2})
		ospfWantRoute(t, r1, "0.0.0.0/0", 50)
		opts(OSPFNSSAConf{NoDefault: true, NoRedistribution: true})
		ospfGone(t, r1, "0.0.0.0/0")
		ospfGone(t, r1, "203.0.113.0/24")
		wantExt(t, r3, "203.0.113.0/24", func(externalLSA) bool { return true }) // still in the rest of the AS

		opts(OSPFNSSAConf{SuppressFA: true})
		wantExt(t, r3, "198.51.100.0/25", func(e externalLSA) bool { return e.FwdAddr == 0 })
		opts(OSPFNSSAConf{Ranges: []OSPFRange{{Prefix: "198.51.100.0/24"}}})
		wantExt(t, r3, "198.51.100.0/24", func(e externalLSA) bool { return e.Metric == 21 && e.E2 && e.FwdAddr == 0 })
		ospfGone(t, r3, "198.51.100.0/25")
		if r := ospfWantRoute(t, r2, "198.51.100.0/24", 0); r.Type != "blackhole" {
			t.Errorf("discard route %+v", r)
		}
		opts(OSPFNSSAConf{Ranges: []OSPFRange{{Prefix: "198.51.100.0/24", Cost: 77}}})
		wantExt(t, r3, "198.51.100.0/24", func(e externalLSA) bool { return e.Metric == 77 })
		opts(OSPFNSSAConf{Ranges: []OSPFRange{{Prefix: "198.51.100.0/24", NotAdvertise: true}}})
		ospfGone(t, r3, "198.51.100.0/24")
		// summary-address covers translated routes as well
		opts(OSPFNSSAConf{})
		r2.reconf(func(c *OSPFConfig) { c.Summaries = []OSPFSummaryAddr{{Prefix: "198.51.0.0/16", Tag: 9}} })
		wantExt(t, r3, "198.51.0.0/16", func(e externalLSA) bool { return e.Tag == 9 && e.Metric == 21 })
		r2.reconf(func(c *OSPFConfig) { c.Summaries = nil })
		wantExt(t, r3, "198.51.100.0/25", func(e externalLSA) bool { return e.Metric == 20 })

		opts(OSPFNSSAConf{Translate: "never"})
		ospfGone(t, r3, "198.51.100.0/25")
		opts(OSPFNSSAConf{Translate: "always"})
		wantExt(t, r3, "198.51.100.0/25", func(externalLSA) bool { return true })
		r2.mu.Lock()
		fl, _ := decodeRouterLSA(r2.findLSA(1, lsaRouter, r2.rid).body())
		r2.mu.Unlock()
		if fl&0x10 == 0 {
			t.Errorf("router LSA flags %#x: the Nt bit must tell the others", fl)
		}
		if got := r2.adjacencies(); got != before {
			return fmt.Errorf("adjacency reset:\n%s\n%s", before, got)
		}
		return nil
	})
}

func TestOSPFAreaAuthentication(t *testing.T) {
	t.Parallel()
	steady(t, ospfLabDead, ospfLabSlack, func() error {
		r1, r2, r3 := stubLab(t, "", false)
		ospfWantRoute(t, r1, "10.3.3.3/32", 0)
		before := r2.adjacencies()
		// both ends of the area turn it on within the dead interval: nothing goes down
		for _, o := range []*OSPF{r1, r2} {
			o.reconf(func(c *OSPFConfig) {
				c.Areas = []OSPFAreaConf{{ID: "0.0.0.1", Authentication: "md5"}}
			})
		}
		time.Sleep(6 * time.Second)
		if got := r2.adjacencies(); got != before {
			return fmt.Errorf("adjacency reset:\n%s\n%s", before, got)
		}
		auth := map[string]string{}
		for _, i := range r2.Status().Interfaces {
			auth[i.Name] = i.Auth
		}
		if auth["r2-a"] == "" || auth["r2-b"] != "" {
			t.Errorf("authentication by area: %v", auth)
		}
		// "null" on the interface overrides the area: the two ends no longer agree
		r1.reconf(func(c *OSPFConfig) { c.Interfaces[0].Auth = &OSPFAuth{Type: "null"} })
		eventually(t, 15*time.Second, "neighbor lost", func() bool { return !strings.Contains(r2.adjacencies(), "r2-a") })
		r2.reconf(func(c *OSPFConfig) { c.Interfaces[0].Auth = &OSPFAuth{Type: "null"} })
		ospfWantRoute(t, r1, "10.3.3.3/32", 0)
		_ = r3
		return nil
	})
}

func TestOSPFMD5KeyRollover(t *testing.T) {
	t.Parallel()
	steady(t, ospfLabDead, ospfLabSlack, func() error {
		l := newOSPFLab(t)
		r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
		r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10})
		key := func(o *OSPF, ks ...int) {
			a := &OSPFAuth{Type: "md5", KeyID: ks[0], Key: fmt.Sprint("key", ks[0])}
			for _, k := range ks[1:] {
				a.MoreKeys = append(a.MoreKeys, OSPFMD5Key{k, fmt.Sprint("key", k)})
			}
			o.reconf(func(c *OSPFConfig) { c.Interfaces[0].Auth = a })
		}
		key(r1, 1)
		key(r2, 1)
		ospfWantRoute(t, r2, "10.1.1.1/32", 0)
		copies := func(o *OSPF) int {
			o.mu.Lock()
			defer o.mu.Unlock()
			return len(o.ifaces[0].sendAuth())
		}
		eventually(t, 10*time.Second, "full", func() bool { return r1.adjacencies() != "" && r2.adjacencies() != "" })
		b1, b2 := r1.adjacencies(), r2.adjacencies()
		key(r1, 1, 2)
		time.Sleep(6 * time.Second) // longer than the dead interval: r2 has only the old key
		if n := copies(r1); n != 2 {
			return fmt.Errorf("r1 sends %d copies while r2 has the old key", n)
		}
		key(r2, 1, 2)
		eventually(t, 10*time.Second, "one copy per packet", func() bool { return copies(r1) == 1 && copies(r2) == 1 })
		key(r1, 2)
		key(r2, 2)
		time.Sleep(6 * time.Second)
		if r1.adjacencies() != b1 || r2.adjacencies() != b2 {
			return errors.New("the key change reset the adjacency")
		}
		return nil
	})
}

func TestOSPFFastHellos(t *testing.T) {
	t.Parallel()
	steady(t, time.Second, 300*time.Millisecond, func() error {
		l := newOSPFLab(t)
		r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
		r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10})
		for _, o := range []*OSPF{r1, r2} {
			o.reconf(func(c *OSPFConfig) {
				c.Interfaces[0].HelloMultiplier, c.Interfaces[0].RetransmitInterval, c.Interfaces[0].TransmitDelay = 3, 2, 5
			})
		}
		ospfWantRoute(t, r2, "10.1.1.1/32", 0)
		st := r2.Status().Interfaces[0]
		if st.Dead != "1s" || st.Rxmt != "2s" || st.Delay != 5 {
			t.Errorf("timers %+v", st)
		}
		// what r1 sent aged by its transmit delay on the way
		r2.mu.Lock()
		age := r2.findLSA(0, lsaRouter, r1.rid).Age()
		r2.mu.Unlock()
		if age < 5 {
			t.Errorf("age %d, want at least the transmit delay", age)
		}
		l.setDown("r1-a", true)
		start := time.Now()
		ospfGone(t, r2, "10.1.1.1/32")
		if d := time.Since(start); d > 3500*time.Millisecond { // 1 s, plus the SPF; the normal dead interval is 4 s
			return fmt.Errorf("loss noticed after %v", d)
		}
		return nil
	})
}

func TestOSPFVirtualLinkOptions(t *testing.T) {
	t.Parallel()
	steady(t, ospfLabDead, ospfLabSlack, func() error {
		_, r1, r2, r3, _ := vlinkNet(t, false)
		eventually(t, 20*time.Second, "adjacencies", func() bool { return r2.adjacencies() != "" && r3.adjacencies() != "" })
		link := func(o *OSPF, peer string, v *OSPFVLinkConf) {
			o.reconf(func(c *OSPFConfig) {
				c.Areas = nil
				if v != nil {
					c.Areas = []OSPFAreaConf{{ID: "0.0.0.1", VirtualLinks: []string{peer}, VirtualLinkOptions: map[string]OSPFVLinkConf{peer: *v}}}
				}
			})
		}
		both := func(v *OSPFVLinkConf) { link(r2, "3.3.3.3", v); link(r3, "2.2.2.2", v) }
		v := &OSPFVLinkConf{HelloInterval: 1, DeadInterval: 3, RetransmitInterval: 2, Auth: &OSPFAuth{Type: "md5", KeyID: 1, Key: "vlink"}}
		both(v)
		ospfWantRoute(t, r1, "10.4.4.4/32", 60) // added in place
		st := r3.Status().VirtualLinks
		if len(st) != 1 || !st[0].Up || st[0].Dead != "3s" || st[0].Rxmt != "2s" || st[0].Neighbor != "Full" || st[0].Auth == "" {
			t.Errorf("virtual links %+v", st)
		}
		// a wrong key breaks the link only
		link(r3, "2.2.2.2", &OSPFVLinkConf{HelloInterval: 1, DeadInterval: 3, Auth: &OSPFAuth{Type: "md5", KeyID: 1, Key: "other"}})
		ospfGone(t, r1, "10.4.4.4/32")
		both(v)
		ospfWantRoute(t, r1, "10.4.4.4/32", 60)
		real := func(o *OSPF) string { // without the virtual link
			return strings.Join(slices.DeleteFunc(strings.Split(o.adjacencies(), "\n"), func(s string) bool { return strings.HasPrefix(s, "VL-") }), "\n")
		}
		before := real(r2)
		both(nil)
		ospfGone(t, r1, "10.4.4.4/32") // removed in place
		if len(r2.Status().VirtualLinks) != 0 || strings.Contains(r2.adjacencies(), "VL-") {
			t.Error("virtual link left behind")
		}
		if got := real(r2); got != before {
			return fmt.Errorf("adjacency reset:\n%s\n%s", before, got)
		}
		return nil
	})
}

func TestOSPFMaximumPaths(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "a", addr: "10.0.1.1/24", cost: 10}, labIf{seg: "b", addr: "10.0.2.1/24", cost: 10}, labIf{seg: "c", addr: "10.0.3.1/24", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "a", addr: "10.0.1.2/24", cost: 10}, labIf{seg: "b", addr: "10.0.2.2/24", cost: 10}, labIf{seg: "c", addr: "10.0.3.2/24", cost: 10},
		labIf{addr: "10.2.2.2/32", loop: true})
	paths := func(n int) {
		t.Helper()
		eventually(t, 20*time.Second, fmt.Sprint(n, " paths"), func() bool {
			r, ok := r1.route("10.2.2.2/32")
			return ok && len(r.paths()) == n
		})
	}
	paths(3)
	for _, n := range []int{2, 1} {
		r1.reconf(func(c *OSPFConfig) { c.MaximumPaths = n })
		paths(n)
	}
	r1.reconf(func(c *OSPFConfig) { c.MaximumPaths = 0 })
	paths(3)
}

func TestOSPFHelperOptions(t *testing.T) {
	r := uint32(0x01010101)
	for _, tc := range []struct {
		name     string
		g        *OSPFGRConfig
		disabled bool
		reason   uint8
		period   uint32
		want     bool
	}{
		{"default", nil, false, 0, 1800, true},
		{"disabled", nil, true, 1, 60, false},
		{"disabled but for this one", &OSPFGRConfig{HelperFor: []string{"1.1.1.1"}}, true, 0, 60, true},
		{"disabled but for another", &OSPFGRConfig{HelperFor: []string{"2.2.2.2"}}, true, 0, 60, false},
		{"planned, reload", &OSPFGRConfig{HelperPlannedOnly: true}, false, 2, 60, true},
		{"planned, unknown reason", &OSPFGRConfig{HelperPlannedOnly: true}, false, 0, 60, false},
		{"grace too long", &OSPFGRConfig{HelperMaxGrace: 100}, false, 1, 101, false},
		{"grace short enough", &OSPFGRConfig{HelperMaxGrace: 100}, false, 1, 100, true},
	} {
		if got := tc.g.helps(tc.disabled, r, tc.reason, tc.period); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	if graceReason(append(graceLSABody(90)[:8], 0, 2, 0, 1, 2, 0, 0, 0)) != 2 || graceReason(graceLSABody(90)) != 1 || graceReason(graceLSABody(90)[:8]) != 0 || graceReason([]byte{0, 2, 0, 9, 1}) != 0 {
		t.Error("restart reason")
	}
}

func TestOSPFClear(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := stubLab(t, "", false)
	ospfWantRoute(t, r1, "10.3.3.3/32", 0)
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	before := r2.adjacencies()
	if n := r2.ClearNeighbors(ip("9.9.9.9")); n != 0 || r2.adjacencies() != before {
		t.Errorf("cleared %d unknown neighbors", n)
	}
	if n := r2.ClearNeighbors(ip("1.1.1.1")); n != 1 {
		t.Errorf("cleared %d", n)
	}
	eventually(t, 20*time.Second, "both adjacencies, one of them new", func() bool {
		a := strings.Split(r2.adjacencies(), "\n")
		b := strings.Split(before, "\n")
		return len(a) == 2 && a[0] != b[0] && a[1] == b[1]
	})
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	seq := func() int32 {
		r3.mu.Lock()
		defer r3.mu.Unlock()
		if l := r3.findLSA(0, lsaRouter, r2.rid); l != nil {
			return l.Seq
		}
		return 0
	}
	old := seq()
	before = r2.adjacencies()
	r2.ClearProcess()
	eventually(t, 30*time.Second, "the process starts over", func() bool {
		a := r2.adjacencies()
		return strings.Count(a, "\n") == 1 && a != before
	})
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	ospfWantRoute(t, r1, "10.3.3.3/32", 0)
	eventually(t, 10*time.Second, "sequence numbers go on", func() bool { return seq() > old })
}

const ospfAreasIOS = `router-id 1.1.1.1
interface eth0
 ip address 192.0.2.1/24
 ip ospf 1 area 1
 ip ospf authentication null
 ip ospf dead-interval minimal hello-multiplier 4
 ip ospf retransmit-interval 7
 ip ospf transmit-delay 2
interface eth1
 ip address 198.51.100.1/24
 ip ospf 1 area 0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 old
 ip ospf message-digest-key 2 md5 new
router ospf 1
 area 0.0.0.1 range 10.1.0.0 255.255.0.0 cost 5 substitute 10.200.0.0/16
 area 0.0.0.1 range 10.2.0.0/16 not-advertise
 area 0.0.0.1 authentication message-digest
 area 0.0.0.1 virtual-link 192.0.2.9 hello-interval 3 dead-interval 12 authentication message-digest
 area 0.0.0.1 virtual-link 192.0.2.9 message-digest-key 1 md5 vone
 area 0.0.0.1 virtual-link 192.0.2.9 message-digest-key 2 md5 vtwo
 area 2 nssa no-redistribution default-information-originate metric 30 metric-type 2
 area 2 nssa translate type7 always
 area 2 nssa translate type7 suppress-fa
 area 2 nssa range 203.0.113.0/24 cost 9
 area 3 nssa no-default-information
 summary-address 198.18.0.0 255.254.0.0 tag 12
 summary-address 198.51.100.0/24 not-advertise
 discard-route internal 200
 no discard-route external
 maximum-paths 4
 graceful-restart helper planned-only
 graceful-restart helper supported-grace-time 300
 graceful-restart helper enable 192.0.2.7
`

func TestOSPFAreaOptionsIOS(t *testing.T) {
	c, err := parseIOS(ospfAreasIOS)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	back, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !jsonEqual(c.OSPF, back.OSPF) {
		t.Fatalf("round trip:\n%s\n%s", marshal(c.OSPF), marshal(back.OSPF))
	}
	o := c.OSPF
	area := map[string]OSPFAreaConf{}
	for _, a := range o.Areas {
		area[a.ID] = a
	}
	a1, a2 := area["0.0.0.1"], area["0.0.0.2"]
	if len(a1.Ranges) != 2 || a1.Ranges[0] != (OSPFRange{Prefix: "10.1.0.0/16", Cost: 5, Substitute: "10.200.0.0/16"}) || a1.Authentication != "md5" {
		t.Errorf("area 1: %+v", a1)
	}
	v := a1.VirtualLinkOptions["192.0.2.9"]
	if v.HelloInterval != 3 || v.DeadInterval != 12 || v.Auth == nil || v.Auth.sendKey() != (OSPFMD5Key{2, "vtwo"}) {
		t.Errorf("virtual link %+v %+v", v, v.Auth)
	}
	if n := a2.NSSA; n == nil || !a2.DefaultOriginate || n.DefaultMetric != 30 || n.DefaultMetricType != 2 || n.Translate != "always" || !n.SuppressFA || len(n.Ranges) != 1 {
		t.Errorf("area 2: %+v", a2)
	}
	if n := area["0.0.0.3"].NSSA; n == nil || !n.NoDefault {
		t.Error("area 3")
	}
	if o.MaximumPaths != 4 || len(o.Summaries) != 2 || !o.Discard.Internal || !o.Discard.NoExternal {
		t.Errorf("%+v", o)
	}
	for _, i := range o.Interfaces {
		if i.Name == "eth0" && (i.Auth == nil || i.Auth.Type != "null" || i.HelloMultiplier != 4 || i.RetransmitInterval != 7 || i.TransmitDelay != 2) {
			t.Errorf("eth0 %+v", i)
		}
	}
	// no key leaves the router in a redacted copy
	red := string(configJSON(redactedConfig(c))) + redactIOS(text)
	for _, k := range []string{"vone", "vtwo", " old", " new", `"old"`, `"new"`} {
		if strings.Contains(red, k) {
			t.Errorf("key %q in the redacted configuration", k)
		}
	}
	for _, bad := range []string{
		"router ospf 1\n summary-address 0.0.0.0 0.0.0.0\n",
		"router ospf 1\n area 1 virtual-link 192.0.2.9 hello-interval 9 dead-interval 3\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

// The same options work in a VRF's instance.
func TestOSPFAreaOptionsInVRF(t *testing.T) {
	text := `router-id 1.1.1.1
vrf definition red
interface eth0
 vrf forwarding red
 ip address 192.0.2.1/24
 ip ospf 2 area 1
 ip ospf retransmit-interval 7
router ospf 2 vrf red
 area 0.0.0.1 nssa no-default-information
 area 0.0.0.1 nssa range 203.0.113.0/24
 summary-address 198.51.100.0 255.255.255.0
 maximum-paths 2
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !jsonEqual(c, back) {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(c))
	}
	o := c.VRFs[0].OSPF
	if o == nil || len(o.Summaries) != 1 || o.MaximumPaths != 2 || !o.Areas[0].NSSA.NoDefault || o.Interfaces[0].RetransmitInterval != 7 {
		b, _ := json.Marshal(c.VRFs)
		t.Fatalf("%s", b)
	}
}

// FRR lists its grace LSA in the database exchange of a virtual link. The exchange must
// get through, and the LSA be acknowledged.
func TestOSPFLinkLocalLSAOnVirtualLink(t *testing.T) {
	o, _ := ospfRig(t, 0x02020202)
	i := &ospfIface{cfg: OSPFIfaceConf{Name: "VL-x"}, p2p: true, ifc: &ifaceInfo{Name: "VL-x", MTU: 1500}, virt: &ospfVLink{}, nbrs: map[netip.Addr]*ospfNbr{}}
	o.attach(i, 0)
	n := &ospfNbr{ifc: i, rid: 9, state: nbrExchange, lsReq: map[lsaKey]*ospfLSA{}, rxmt: map[lsaKey]*ospfLSA{}}
	g := buildLSA(lsaKey{lsaOpaqueLink, graceOpaqueID, 9, 0}, optO, initialSeq, graceLSABody(60))
	if !o.processDDHeaders(n, []*ospfLSA{g}) || len(n.lsReq) != 0 || n.guard.fails != 0 {
		t.Errorf("exchange refused: %+v", n.guard)
	}
}

func TestDDGuard(t *testing.T) {
	var g ddGuard
	now := time.Now()
	for i := 1; i <= ddGuardTries; i++ {
		if g.holds(now) {
			t.Fatalf("holds after %d failures", i-1)
		}
		g.failed(now, time.Second)
	}
	if !g.holds(now) || g.holds(now.Add(time.Second)) {
		t.Error("must hold for the interval")
	}
	g.done()
	if g.holds(now) {
		t.Error("holds after a success")
	}
}
