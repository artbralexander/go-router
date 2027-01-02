package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIGPGraceLSACodec(t *testing.T) {
	b := graceBody(90*time.Second, graceReasonRestart, netip.MustParseAddr("10.0.0.1"))
	gi, err := parseGrace(b)
	if err != nil || gi.Period != 90 || gi.Reason != graceReasonRestart || gi.Addr != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("%+v %v", gi, err)
	}
	// the helper's reader (ospf_grace.go) understands what we send
	if p, ok := gracePeriod(b); !ok || p != 90 {
		t.Fatalf("helper reads period %d %v", p, ok)
	}
	// OSPFv3: no address TLV
	b6 := graceBody(30*time.Second, graceReasonReload, netip.Addr{})
	if gi, err := parseGrace(b6); err != nil || gi.Period != 30 || gi.Addr.IsValid() || len(b6) != 16 {
		t.Fatalf("v3 %+v %v len %d", gi, err, len(b6))
	}
	for name, bad := range map[string][]byte{
		"no period":       b[8:],
		"truncated":       b[:6],
		"short period":    {0, 1, 0, 2, 0, 0},
		"long TLV":        {0, 1, 0, 40, 0, 0, 0, 1},
		"bad reason size": append(append([]byte(nil), b[:8]...), 0, 2, 0, 2, 1, 1, 0, 0),
	} {
		if _, err := parseGrace(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if graceReasonName(1) != "software restart" || graceReasonName(9) != "9" {
		t.Error("reason names")
	}
}

func TestIGPGRMarker(t *testing.T) {
	api := filepath.Join(t.TempDir(), "api.sock")
	now := time.Unix(1_700_000_000, 0)
	if err := igpGRWriteMarker(api, "ospf", 60*time.Second, now); err != nil {
		t.Fatal(err)
	}
	until, ok := igpGRTakeMarker(api, "ospf", now.Add(10*time.Second))
	if !ok || !until.Equal(now.Add(60*time.Second)) {
		t.Fatalf("%v %v", until, ok)
	}
	if _, err := os.Stat(igpGRMarkerPath(api, "ospf")); err == nil {
		t.Error("marker not removed")
	}
	if _, ok := igpGRTakeMarker(api, "ospf", now); ok {
		t.Error("a marker is used once")
	}
	_ = igpGRWriteMarker(api, "ospf6", 60*time.Second, now)
	if _, ok := igpGRTakeMarker(api, "ospf6", now.Add(61*time.Second)); ok {
		t.Error("a marker past its grace period must be ignored")
	}
	for _, s := range []string{"", "x 5", "1 0", "1 99999", "1700000000"} {
		if _, ok := parseIGPGRMarker(s, now); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestIGPGRKeptProtocols(t *testing.T) {
	if !grKeepsProto("bgp") || grKeepsProto("ospf") {
		t.Fatal("default: BGP only")
	}
	defer grKeptProtos.Store(nil)
	grKeep(&Config{OSPF: &OSPFConfig{GR: &OSPFGRConfig{Restart: true}}, OSPF6: &OSPF6Config{GR: &OSPFGRConfig{HelperStrict: true}}})
	if grKeepsProto("bgp") || !grKeepsProto("ospf") || grKeepsProto("ospf6") || grKeepsProto("static") {
		t.Fatal("OSPF only")
	}
}

func TestIGPGRKernelRoutes(t *testing.T) {
	p := netip.MustParsePrefix("10.9.0.0/16")
	m := routeMsg(rtmNewRoute, &Route{Prefix: p, NextHop: netip.MustParseAddr("10.0.0.2"), Proto: "ospf"}, rtTableMain)
	k, ok := parseIGPRoute(m, 188, afINET, rtTableMain)
	if !ok || k.Prefix != p || k.Table != rtTableMain {
		t.Fatalf("%+v %v", k, ok)
	}
	if _, ok := parseIGPRoute(m, 188, afINET6, rtTableMain); ok {
		t.Error("wrong family accepted")
	}
	st := routeMsg(rtmNewRoute, &Route{Prefix: p, Proto: "static"}, rtTableMain)
	if _, ok := parseIGPRoute(st, 188, afINET, rtTableMain); ok {
		t.Error("static route taken for OSPF")
	}
	other := routeMsg(rtmNewRoute, &Route{Prefix: p, Proto: "ospf"}, 1000)
	if _, ok := parseIGPRoute(other, 188, afINET, rtTableMain); ok {
		t.Error("only the main table")
	}
	p6 := netip.MustParsePrefix("2001:db8:5::/64")
	m6 := routeMsg(rtmNewRoute, &Route{Prefix: p6, Proto: "ospf6"}, rtTableMain)
	if k, ok := parseIGPRoute(m6, 188, afINET6, rtTableMain); !ok || k.Prefix != p6 {
		t.Fatalf("ospf6 %+v %v", k, ok)
	}
	if n, f := igpKernelProto("ospf6"); n != 188 || f != afINET6 {
		t.Error("OSPFv3 routes are protocol ospf (188), as FRR's")
	}
	d := igpDeleteMsg("ospf", grKey{rtTableMain, p})
	if d[5] != 188 || d[7] != 0 {
		t.Errorf("delete message protocol %d type %d", d[5], d[7])
	}
}

func TestIGPGRSweep(t *testing.T) {
	a, b := netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("10.2.0.0/24")
	var deleted []netip.Prefix
	s := newIGPSweep("ospf", []grKey{{rtTableMain, a}, {rtTableMain, b}}, func(k grKey) error {
		deleted = append(deleted, k.Prefix)
		return nil
	})
	igpNoteWrite(rtTableMain, a) // written again by the new process
	if s.pending() != 1 {
		t.Fatalf("pending %d", s.pending())
	}
	if swept, failed := s.run(); swept != 1 || failed != 0 || len(deleted) != 1 || deleted[0] != b {
		t.Fatalf("swept %d failed %d %v", swept, failed, deleted)
	}
	if swept, _ := s.run(); swept != 1 {
		t.Error("a second run deletes nothing more")
	}
}

// OSPFv2's and OSPFv3's IPv4 routes have the same protocol number in the kernel: with
// both restarting, the first to finish must not sweep the other's.
func TestIGPGRSweepShared(t *testing.T) {
	a, b := netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("10.2.0.0/24")
	var deleted []netip.Prefix
	s := newIGPSweep("ospf", []grKey{{rtTableMain, a}, {rtTableMain, b}}, func(k grKey) error {
		deleted = append(deleted, k.Prefix)
		return nil
	})
	s.users++
	if swept, _ := s.run(); swept != 0 || len(deleted) != 0 || s.pending() != 2 {
		t.Fatalf("the first swept %v", deleted)
	}
	igpNoteWrite(rtTableMain, a) // the second is back
	if swept, _ := s.run(); swept != 1 || len(deleted) != 1 || deleted[0] != b {
		t.Fatalf("the last swept %v", deleted)
	}
}

// Routes kept for a graceful restart must not stay when the protocol or address family was
// removed from the configuration while the router was down, or when it starts too late.
func TestIGPGRSweepsWhatIsNoLongerConfigured(t *testing.T) {
	const v2, v6, v4 = "router ospf 1\n", "ipv6 router ospf 1\n", "router ospfv3 1\n address-family ipv4 unicast\n"
	r4, r6 := netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")
	now := time.Now()
	for name, tc := range map[string]struct {
		marks   map[string]time.Time // when each protocol stopped
		config  string
		at      []netip.Prefix // deleted when startup is finished
		running []string       // instances that go on restarting
		after   []netip.Prefix // deleted once those are done too
	}{
		"ipv4 family removed":              {map[string]time.Time{ospf6IPv4: now}, v6, []netip.Prefix{r4}, nil, []netip.Prefix{r4}},
		"ipv4 family removed, ospfv2 back": {map[string]time.Time{"ospf": now, ospf6IPv4: now}, v2, nil, []string{"ospf"}, []netip.Prefix{r4}},
		"ospfv2 removed, ipv4 family back": {map[string]time.Time{"ospf": now, ospf6IPv4: now}, v4, nil, []string{ospf6IPv4}, []netip.Prefix{r4}},
		"both removed":                     {map[string]time.Time{"ospf": now, ospf6IPv4: now}, "", []netip.Prefix{r4}, nil, []netip.Prefix{r4}},
		"ipv6 family removed":              {map[string]time.Time{"ospf6": now, ospf6IPv4: now}, v4, []netip.Prefix{r6}, []string{ospf6IPv4}, []netip.Prefix{r6, r4}},
		"nothing removed":                  {map[string]time.Time{ospf6IPv4: now}, v4, nil, []string{ospf6IPv4}, []netip.Prefix{r4}},
		"too late":                         {map[string]time.Time{"ospf": now.Add(-time.Hour), ospf6IPv4: now.Add(-time.Hour)}, v2 + v4, []netip.Prefix{r4}, nil, []netip.Prefix{r4}},
		"one too late":                     {map[string]time.Time{"ospf": now.Add(-time.Hour), ospf6IPv4: now}, v2 + v4, nil, []string{ospf6IPv4}, []netip.Prefix{r4}},
		"no marker":                        {nil, "", nil, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			api := filepath.Join(t.TempDir(), "api.sock")
			for proto, at := range tc.marks {
				if err := igpGRWriteMarker(api, proto, time.Minute, at); err != nil {
					t.Fatal(err)
				}
			}
			c, err := parseIOS("router-id 1.1.1.1\n" + tc.config)
			if err != nil {
				t.Fatal(err)
			}
			var gone []netip.Prefix
			igpGRPrepare(api, func(proto string) ([]grKey, error) {
				if proto == "ospf6" {
					return []grKey{{rtTableMain, r6}}, nil
				}
				return []grKey{{rtTableMain, r4}}, nil
			}, func(string) func(grKey) error {
				return func(k grKey) error { gone = append(gone, k.Prefix); return nil }
			})
			var boots []*igpBoot // what the instances that start take
			for _, proto := range tc.running {
				b := igpGRTakeBoot(proto)
				if b == nil {
					t.Fatalf("no restart for %s", proto)
				}
				boots = append(boots, b)
			}
			igpGRRelease(c)
			if !slices.Equal(gone, tc.at) {
				t.Fatalf("after startup %v are gone, want %v", gone, tc.at)
			}
			for _, b := range boots {
				b.sweep.run()
			}
			if !slices.Equal(gone, tc.after) {
				t.Fatalf("in the end %v are gone, want %v", gone, tc.after)
			}
			if igpBootsMu.Lock(); len(igpBoots) != 0 {
				t.Errorf("left over: %v", igpBoots)
			}
			igpBootsMu.Unlock()
		})
	}
}

// BGP keeps its sweep back while an IGP restarts: its next hops may resolve through
// IGP routes that are not in the RIB yet.
func TestIGPGRHoldsBGPSweepBack(t *testing.T) {
	var ran atomic.Bool
	if igpGRDefer(func() { ran.Store(true) }) {
		t.Fatal("nothing restarting: no deferral")
	}
	var g igpGR
	g.begin(&igpBoot{until: time.Now().Add(time.Minute), sweep: newIGPSweep("ospf", nil, nil)}, discardLogger())
	if !igpGRDefer(func() { ran.Store(true) }) {
		t.Fatal("not deferred")
	}
	g.end("test", discardLogger())
	eventually(t, 5*time.Second, "BGP sweep released", ran.Load)
}

func TestIGPGRConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n nsf ietf restart-interval 60\n nsf ietf helper strict-lsa-checking\n" +
		"ipv6 router ospf 1\n graceful-restart grace-period 90\n graceful-restart helper disable\n")
	if err != nil {
		t.Fatal(err)
	}
	if g := c.OSPF.GR; g == nil || !g.Restart || g.GracePeriod != 60 || !g.HelperStrict {
		t.Fatalf("ospf %+v", g)
	}
	if g := c.OSPF6.GR; g == nil || !g.Restart || g.GracePeriod != 90 || g.HelperStrict || !c.OSPF6.GRHelperDisable {
		t.Fatalf("ospf6 %+v", g)
	}
	out := renderIOS(c)
	for _, want := range []string{" nsf ietf restart-interval 60\n", " nsf ietf helper strict-lsa-checking\n",
		" graceful-restart restart-interval 90\n", " graceful-restart helper disable\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendering lacks %q", want)
		}
	}
	back, err := parseIOS(out)
	if err != nil || !jsonEqual(back.OSPF, c.OSPF) || !jsonEqual(back.OSPF6, c.OSPF6) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	for _, s := range []string{"nsf ietf", "graceful-restart", "nsf ietf helper disable"} {
		c, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n " + s + "\n")
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		back, err := parseIOS(renderIOS(c))
		if err != nil || !jsonEqual(back.OSPF, c.OSPF) {
			t.Fatalf("%s: round trip %v", s, err)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ospf":{"area":"0.0.0.0","hello_interval":10,"dead_interval":40,"redistribute":null,"interfaces":null,"graceful_restart":{"restart":true,"grace_period":5000}}}`)); err == nil ||
		!strings.Contains(err.Error(), "1-1800") {
		t.Fatalf("grace period out of range: %v", err)
	}
}

// grSubLab is a lab on the same segments as base with its own lifetime, so that a
// router can stop and start again.
func grSubLab(t *testing.T, base *ospfLab) (*ospfLab, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &ospfLab{t: t, ctx: ctx, segs: base.segs}
	t.Cleanup(func() { cancel(); l.wg.Wait() })
	return l, cancel
}

// grWatch records whether o ever lost one of prefixes until stop is closed.
func grWatch(route func(string) (*Route, bool), stop chan struct{}, prefixes ...string) *atomic.Int32 {
	var lost atomic.Int32
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			for _, p := range prefixes {
				if _, ok := route(p); !ok {
					lost.Add(1)
				}
			}
		}
	}()
	return &lost
}

// r1 restarts gracefully next to r2: r2 keeps the adjacency and its routes throughout,
// the new r1 neither originates nor computes routes until its adjacency is full again,
// then its LSAs come back with higher sequence numbers and the grace LSA is flushed.
// On a broadcast segment where r1 was the DR it is the DR again.
func TestOSPFGracefulRestart(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		bcast bool
		bfd   bool // r1's BFD session with r2 ends with r1's process
	}{{"point-to-point", false, false}, {"broadcast, restarting DR", true, false}, {"BFD", false, true}, {"broadcast, BFD", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			r2 := l.router("r2", "2.2.2.2", OSPFConfig{IGPOptions: IGPOptions{FastReroute: microloopOn()}},
				labIf{seg: "s", addr: "10.0.0.2/24", cost: 10, bcast: tc.bcast}, labIf{addr: "10.2.2.2/32", loop: true})
			eventually(t, 5*time.Second, "r2 interfaces up", func() bool { return len(r2.Status().Interfaces) == 2 })
			gr := &OSPFGRConfig{Restart: true, GracePeriod: 30}
			l1, stop1 := grSubLab(t, l)
			// r1 has the higher router ID: on the broadcast segment it becomes DR
			r1 := l1.router("r1", "3.3.3.3", OSPFConfig{GR: gr},
				labIf{seg: "s", addr: "10.0.0.1/24", cost: 10, bcast: tc.bcast}, labIf{addr: "10.1.1.1/32", loop: true})
			ospfWantRoute(t, r2, "10.1.1.1/32", 10)
			ospfWantRoute(t, r1, "10.2.2.2/32", 10)
			if tc.bcast {
				eventually(t, 15*time.Second, "r1 DR", func() bool { return r1.Status().Interfaces[0].State == "DR" })
			}
			r2.mu.Lock()
			pre := r2.lsdb[lsaKey{lsaRouter, r1.rid, r1.rid, 0}].Seq
			r2.mu.Unlock()

			var bfd *BFD
			if tc.bfd {
				eventually(t, 10*time.Second, "r2 full", func() bool { return ospfFull(r2) == 1 })
				bfd = bfdOnOSPF(t, r2)
			}
			defer noFailure(t, r2.mrib)()
			if n := r1.graceStop(gr.period(), graceReasonRestart, time.Second); n != 1 {
				t.Fatalf("grace LSAs sent on %d interfaces", n)
			}
			eventually(t, 3*time.Second, "r2 helps r1", func() bool {
				st := r2.Status()
				return len(st.Neighbors) == 1 && st.Neighbors[0].Helper && st.GR.Helping == 1
			})
			done := make(chan struct{})
			defer close(done)
			lost := grWatch(r2.route, done, "10.1.1.1/32")
			stop1()
			l1.wg.Wait()
			if tc.bfd {
				bfdSet(bfd, bfdDown, false, bfdUp)
			}
			time.Sleep(5 * time.Second) // past r2's 4 s dead interval

			l2, _ := grSubLab(t, l)
			l2.prep = func(o *OSPF) {
				o.gr = igpGR{restarting: true, restarted: true, started: time.Now(), until: time.Now().Add(gr.period()),
					sweep: newIGPSweep("ospf", nil, nil)}
			}
			r1b := l2.router("r1", "3.3.3.3", OSPFConfig{GR: gr},
				labIf{seg: "s", addr: "10.0.0.1/24", cost: 10, bcast: tc.bcast}, labIf{addr: "10.1.1.1/32", loop: true})
			var during atomic.Bool
			go func() { // r1b computes no routes before the restart ends
				for {
					st := r1b.Status() // one snapshot: the restart may end between two
					if !st.GR.Restarting {
						return
					}
					if len(st.Routes) > 0 {
						during.Store(true)
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
			eventually(t, 20*time.Second, "restart over", func() bool { return !r1b.Status().GR.Restarting })
			st := r1b.Status()
			if st.GR.ExitReason != "adjacencies re-formed" || !st.GR.Restarted {
				t.Fatalf("restart ended: %+v", st.GR)
			}
			if during.Load() {
				t.Error("routes computed while restarting")
			}
			ospfWantRoute(t, r1b, "10.2.2.2/32", 10)
			eventually(t, 10*time.Second, "r2 helper mode over", func() bool {
				st := r2.Status()
				return len(st.Neighbors) == 1 && !st.Neighbors[0].Helper && st.Neighbors[0].State == "Full"
			})
			if n := lost.Load(); n != 0 {
				t.Errorf("r2 lost r1's loopback %d times", n)
			}
			var post int32
			polls(10*time.Second, 100*time.Millisecond, func() bool { // it may arrive after the grace LSA's flush
				r2.mu.Lock()
				defer r2.mu.Unlock()
				post = r2.lsdb[lsaKey{lsaRouter, r1.rid, r1.rid, 0}].Seq
				return post > pre
			})
			r2.mu.Lock()
			var grace *ospfLSA
			for k, x := range r2.lsdb {
				if k.Type == lsaOpaqueLink && k.Adv == r1.rid {
					grace = x
				}
			}
			r2.mu.Unlock()
			if post <= pre {
				t.Errorf("router LSA seq %x after restart, %x before", post, pre)
			}
			if grace != nil && grace.Age() != maxAge {
				t.Error("grace LSA not flushed")
			}
			if tc.bcast {
				if s := r1b.Status().Interfaces[0].State; s != "DR" {
					t.Errorf("restarted r1 is %s, not DR again", s)
				}
			}
		})
	}
}

// Without a neighbour coming back the restart ends with the grace period.
func TestOSPFGracefulRestartGraceExpires(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	var swept atomic.Int32
	l.prep = func(o *OSPF) {
		o.gr = igpGR{restarting: true, restarted: true, started: time.Now(), until: time.Now().Add(2 * time.Second),
			sweep: newIGPSweep("ospf", []grKey{{rtTableMain, netip.MustParsePrefix("10.77.0.0/24")}}, func(grKey) error {
				swept.Add(1)
				return nil
			})}
	}
	r := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10})
	eventually(t, 10*time.Second, "restart over", func() bool { return !r.Status().GR.Restarting })
	if st := r.Status().GR; st.ExitReason != "grace period expired" {
		t.Fatalf("%+v", st)
	}
	eventually(t, 5*time.Second, "stale route swept", func() bool { return swept.Load() == 1 })
}

// Strict LSA checking: a topology change while helping ends helper mode, so the
// silent neighbour is dropped; without it the neighbour is kept.
func TestOSPFHelperStrictLSAChecking(t *testing.T) {
	t.Parallel()
	for _, strict := range []bool{true, false} {
		t.Run(map[bool]string{true: "strict", false: "lax"}[strict], func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			r2 := l.router("r2", "2.2.2.2", OSPFConfig{GR: &OSPFGRConfig{HelperStrict: strict}},
				labIf{seg: "a", addr: "10.0.0.2/24", cost: 10}, labIf{seg: "b", addr: "10.0.1.2/24", cost: 10})
			r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "b", addr: "10.0.1.3/24", cost: 10}, labIf{addr: "10.3.3.3/32", loop: true})
			eventually(t, 5*time.Second, "r2 up", func() bool { return len(r2.Status().Interfaces) == 2 })
			l1, stop1 := grSubLab(t, l)
			r1 := l1.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "a", addr: "10.0.0.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
			ospfWantRoute(t, r2, "10.1.1.1/32", 10)
			ospfWantRoute(t, r2, "10.3.3.3/32", 10)
			r1.graceStop(30*time.Second, graceReasonRestart, time.Second)
			stop1()
			l1.wg.Wait()
			eventually(t, 3*time.Second, "helping", func() bool { return r2.Status().GR.Helping == 1 })
			l.setDown("r3-b", true) // r3's loopback goes: its router LSA changes
			_ = r3
			if strict {
				eventually(t, 15*time.Second, "helper mode ends, r1 dropped", func() bool {
					_, have := r2.route("10.1.1.1/32")
					return !have && r2.Status().GR.Helping == 0
				})
				return
			}
			// r2 notices r3 is gone after the dead interval (4 s here), not at once.
			eventually(t, 15*time.Second, "r3's route withdrawn", func() bool {
				_, have := r2.route("10.3.3.3/32")
				return !have
			})
			time.Sleep(3 * time.Second)
			if _, have := r2.route("10.1.1.1/32"); !have || r2.Status().GR.Helping != 1 {
				t.Fatal("lax helper dropped the restarting neighbour")
			}
		})
	}
}

func grSubLab6(t *testing.T, base *ospf6Lab) (*ospf6Lab, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &ospf6Lab{t: t, ctx: ctx, segs: base.segs}
	t.Cleanup(func() { cancel(); l.wg.Wait() })
	return l, cancel
}

// OSPFv3: the same restart as TestOSPFGracefulRestart, point-to-point.
func TestOSPF6GracefulRestart(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{IGPOptions: IGPOptions{FastReroute: microloopOn()}},
		labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10}, labIf6{addr: "2001:db8:2::2/128", loop: true})
	eventually(t, 5*time.Second, "r2 up", func() bool { return len(r2.Status().Interfaces) == 2 })
	gr := &OSPFGRConfig{Restart: true, GracePeriod: 30}
	l1, stop1 := grSubLab6(t, l)
	mk := func(l *ospf6Lab) *OSPF6 {
		return l.router("r1", "1.1.1.1", OSPF6Config{GR: gr},
			labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	}
	r1 := mk(l1)
	ospf6WantRoute(t, r2, "2001:db8:1::1/128", 10)
	ospf6WantRoute(t, r1, "2001:db8:2::2/128", 10)
	eventually(t, 10*time.Second, "r2 full", func() bool { return ospf6Full(r2) == 1 })
	bfd := bfdOnOSPF6(t, r2)
	defer noFailure(t, r2.mrib)()
	if n := r1.graceStop(gr.period(), graceReasonRestart, time.Second); n != 1 {
		t.Fatalf("grace LSAs sent on %d interfaces", n)
	}
	eventually(t, 3*time.Second, "r2 helps r1", func() bool { return r2.Status().GR.Helping == 1 })
	done := make(chan struct{})
	defer close(done)
	lost := grWatch(r2.route, done, "2001:db8:1::1/128")
	stop1()
	l1.wg.Wait()
	bfdSet(bfd, bfdDown, false, bfdUp) // it ends with r1's process
	time.Sleep(5 * time.Second)
	l2, _ := grSubLab6(t, l)
	l2.prep = func(o *OSPF6) {
		o.gr = igpGR{restarting: true, restarted: true, started: time.Now(), until: time.Now().Add(gr.period()), sweep: newIGPSweep("ospf6", nil, nil)}
	}
	r1b := mk(l2)
	eventually(t, 20*time.Second, "restart over", func() bool { return !r1b.Status().GR.Restarting })
	if st := r1b.Status().GR; st.ExitReason != "adjacencies re-formed" {
		t.Fatalf("%+v", st)
	}
	ospf6WantRoute(t, r1b, "2001:db8:2::2/128", 10)
	eventually(t, 10*time.Second, "r2 helper mode over", func() bool { return r2.Status().GR.Helping == 0 })
	if n := lost.Load(); n != 0 {
		t.Errorf("r2 lost r1's loopback %d times", n)
	}
}

// The restarting DR waits for every router of its network LSA, also for one whose first
// hello has not come yet when the others are full again.
func TestOSPFGracefulRestartDRWaitsForAll(t *testing.T) {
	t.Parallel()
	// check hides each neighbor in turn from the instance, whose lock is held
	check := func(t *testing.T, reformed func() bool, hide func(rid uint32) (back func())) {
		t.Helper()
		if !reformed() {
			t.Fatal("every neighbor is full, but the restart goes on")
		}
		for _, rid := range []uint32{0x01010101, 0x02020202} {
			back := hide(rid)
			if reformed() {
				t.Errorf("restart over without %s", u32ToAddr(rid))
			}
			back()
		}
	}
	t.Run("ospf", func(t *testing.T) {
		t.Parallel()
		l := newOSPFLab(t)
		mk := func(n string) *OSPF {
			return l.router("r"+n, n+"."+n+"."+n+"."+n, OSPFConfig{}, labIf{seg: "s", addr: "10.0.0." + n + "/24", cost: 10, bcast: true})
		}
		r := []*OSPF{mk("1"), mk("2"), mk("3")}
		dr := r[2]
		eventually(t, 30*time.Second, "r3 DR with two full neighbors", func() bool {
			st := dr.Status()
			return len(st.Neighbors) == 2 && st.Neighbors[0].State == "Full" && st.Neighbors[1].State == "Full" && st.Interfaces[0].State == "DR"
		})
		netLSA := func() bool {
			i := dr.ifaces[0]
			x := dr.lsdb[lsaKey{lsaNetwork, addrToU32(i.ifc.Addr), dr.rid, 0}]
			return x != nil && len(x.body()) == 4+3*4
		}
		eventually(t, 10*time.Second, "network LSA", func() bool { dr.mu.Lock(); defer dr.mu.Unlock(); return netLSA() })
		dr.mu.Lock()
		defer dr.mu.Unlock()
		i := dr.ifaces[0]
		check(t, func() bool { return dr.grReformed(time.Now()) }, func(rid uint32) func() {
			for a, n := range i.nbrs {
				if n.rid == rid {
					delete(i.nbrs, a)
					return func() { i.nbrs[a] = n }
				}
			}
			t.Fatal("no neighbor")
			return nil
		})
	})
	t.Run("ospfv3", func(t *testing.T) {
		t.Parallel()
		l := newOSPF6Lab(t)
		mk := func(n string) *OSPF6 {
			return l.router("r"+n, n+"."+n+"."+n+"."+n, OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::" + n + "/64", ll: "fe80::" + n, cost: 10, bcast: true})
		}
		r := []*OSPF6{mk("1"), mk("2"), mk("3")}
		dr := r[2]
		eventually(t, 30*time.Second, "r3 DR with two full neighbors", func() bool {
			st := dr.Status()
			return len(st.Neighbors) == 2 && st.Neighbors[0].State == "Full" && st.Neighbors[1].State == "Full" && st.Interfaces[0].State == "DR"
		})
		eventually(t, 10*time.Second, "network LSA", func() bool {
			dr.mu.Lock()
			defer dr.mu.Unlock()
			x := dr.lsdb[lsa6Key{lsa6Network, dr.ifaces[0].id, dr.rid, 0}]
			return x != nil && len(x.body()) == 4+3*4
		})
		dr.mu.Lock()
		defer dr.mu.Unlock()
		i := dr.ifaces[0]
		check(t, func() bool { return dr.grReformed(time.Now()) }, func(rid uint32) func() {
			n := i.nbrs[rid]
			delete(i.nbrs, rid)
			return func() { i.nbrs[rid] = n }
		})
	})
}
