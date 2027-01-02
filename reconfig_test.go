package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testUnits builds units whose spec is a static route with the unit's name, so that a
// test can add, change and remove them by editing a configuration.
type unitLog struct {
	calls []string
	fail  map[string]bool // "start b" and so on fail once
}

func (l *unitLog) do(what string) error {
	l.calls = append(l.calls, what)
	if l.fail[what] {
		delete(l.fail, what)
		return errors.New("boom")
	}
	return nil
}

func (l *unitLog) units(_, _ *Config) []*unit {
	mk := func(name string, deps []string, inPlace bool) *unit {
		u := &unit{name: name, class: classProtocol, deps: deps,
			spec: func(c *Config) any {
				for _, r := range c.StaticRoutes {
					if r.Prefix == name {
						return r
					}
				}
				return nil
			},
			start: func(*Config) error { return l.do("start " + name) },
			stop:  func() { l.do("stop " + name) },
		}
		if inPlace {
			u.update = func(_, _ *Config) error { return l.do("update " + name) }
		}
		return u
	}
	return []*unit{mk("a", nil, true), mk("b", []string{"a"}, false), mk("c", nil, true)}
}

// unitConfig describes units as "name=value".
func unitConfig(spec ...string) *Config {
	c := &Config{}
	for _, s := range spec {
		name, value, _ := strings.Cut(s, "=")
		c.StaticRoutes = append(c.StaticRoutes, StaticRoute{Prefix: name, NextHop: value})
	}
	return c
}

func (l *unitLog) take() string {
	out := strings.Join(l.calls, ", ")
	l.calls = nil
	return out
}

func TestReconcileTouchesOnlyWhatChanged(t *testing.T) {
	l := &unitLog{fail: map[string]bool{}}
	r := newReconciler(l.units)
	cfg := unitConfig("a=1", "b=1", "c=1")
	if _, err := r.apply(nil, cfg); err != nil {
		t.Fatal(err)
	}
	if got := l.take(); got != "start a, start b, start c" {
		t.Fatal(got)
	}
	steps := []struct {
		next *Config
		want string
	}{
		{unitConfig("a=1", "b=1", "c=1"), ""},
		{unitConfig("a=1", "b=1", "c=2"), "update c"},
		{unitConfig("a=2", "b=1", "c=2"), "update a"},         // an update does not disturb dependents
		{unitConfig("a=2", "b=2", "c=2"), "stop b, start b"},  // b has no update
		{unitConfig("b=2", "c=2"), "stop b, stop a, start b"}, // dependents stop first and follow
		{unitConfig("a=2", "b=2", "c=2"), "stop b, start a, start b"},
		{unitConfig("a=2", "b=2"), "stop c"},
	}
	for i, s := range steps {
		if _, err := r.apply(cfg, s.next); err != nil {
			t.Fatal(err)
		}
		if got := l.take(); got != s.want {
			t.Fatalf("step %d: %q, want %q", i, got, s.want)
		}
		cfg = s.next
	}
	r.close()
	if got := l.take(); got != "stop b, stop a" {
		t.Fatal(got)
	}
}

func TestReconcileRollsBack(t *testing.T) {
	for _, tc := range []struct{ fail, next, want string }{
		// a new unit cannot start: the change to c is undone, b is not touched
		{"start a", "a=1 b=1 c=2", ""},
		{"update c", "a=1 b=1 c=2", "update c, stop c, start c"},
		// what b's failed start set up is taken back before the rollback starts it again
		{"start b", "a=1 b=2 c=1", "stop b, start b, stop b, start b"},
	} {
		l := &unitLog{fail: map[string]bool{}}
		r := newReconciler(l.units)
		old := unitConfig("a=1", "b=1", "c=1")
		if tc.fail == "start a" {
			old = unitConfig("b=1", "c=1")
		}
		if _, err := r.apply(nil, old); err != nil {
			t.Fatal(err)
		}
		l.take()
		l.fail[tc.fail] = true
		if _, err := r.apply(old, unitConfig(strings.Fields(tc.next)...)); err == nil {
			t.Fatalf("%s: the failure was not reported", tc.fail)
		}
		got := l.take()
		if tc.want != "" && got != tc.want {
			t.Errorf("%s: %q, want %q", tc.fail, got, tc.want)
		}
		if tc.want == "" && !strings.Contains(got, "start a") {
			t.Errorf("%s: %q", tc.fail, got)
		}
		// afterwards the router is back where it was: nothing left to do
		if p := r.plan(old); len(p) != 0 {
			t.Errorf("%s: still differs from the previous configuration: %+v", tc.fail, p)
		}
	}
}

// A unit that fails to start at startup is stopped too: its start may have left
// something behind before it failed.
func TestReconcileStopsAFailedStart(t *testing.T) {
	l := &unitLog{fail: map[string]bool{"start b": true}}
	r := newReconciler(l.units)
	if _, err := r.apply(nil, unitConfig("a=1", "b=1", "c=1")); err == nil {
		t.Fatal("the failure was not reported")
	}
	if got := l.take(); got != "start a, start b, stop b, stop a" {
		t.Fatal(got)
	}
}

func TestReconcilePlanChangesNothing(t *testing.T) {
	l := &unitLog{fail: map[string]bool{}}
	r := newReconciler(l.units)
	old := unitConfig("a=1", "b=1")
	if _, err := r.apply(nil, old); err != nil {
		t.Fatal(err)
	}
	l.take()
	p := r.plan(unitConfig("a=1", "b=2", "c=1"))
	if len(p) != 2 || p[0].Unit != "b" || p[0].Action != "restart" || !strings.Contains(p[0].Reason, "next_hop") || p[1].Action != "start" {
		t.Fatalf("plan %+v", p)
	}
	if got := l.take(); got != "" {
		t.Fatalf("a plan ran %q", got)
	}
}

// The restart reasons decide which changes reset adjacencies.
func TestRestartReasons(t *testing.T) {
	bgp := &BGPConfig{ASN: 65001, Listen: ":179", Neighbors: []NeighborConfig{{Address: "10.0.0.2", RemoteAS: 65002}}}
	for name, change := range map[string]func(*BGPConfig){
		"neighbor": func(c *BGPConfig) {
			c.Neighbors = append(c.Neighbors, NeighborConfig{Address: "10.0.0.3", RemoteAS: 3})
		},
		"network": func(c *BGPConfig) { c.Networks = []string{"10.1.0.0/16"} },
		"timers":  func(c *BGPConfig) { c.HoldTime = 30 },
		"paths":   func(c *BGPConfig) { c.MaximumPathsEBGP = 4 },
	} {
		c := *bgp
		change(&c)
		if why := bgpRestartReason(bgp, &c); why != "" {
			t.Errorf("%s restarts BGP: %s", name, why)
		}
	}
	for name, change := range map[string]func(*BGPConfig){
		"local AS": func(c *BGPConfig) { c.ASN = 65009 },
		"listen":   func(c *BGPConfig) { c.Listen = ":1179" },
	} {
		c := *bgp
		change(&c)
		if bgpRestartReason(bgp, &c) == "" {
			t.Errorf("%s does not restart BGP", name)
		}
	}
	a := ISISIfaceConf{Name: "eth0"}
	b := a
	b.Metric, b.HelloInterval = 50, 3
	if isisCircuitFixed(a) != isisCircuitFixed(b) {
		t.Error("an IS-IS metric change reopens the circuit")
	}
	b.Network = "broadcast"
	if isisCircuitFixed(a) == isisCircuitFixed(b) {
		t.Error("an IS-IS network type change keeps the circuit")
	}
	o := OSPFIfaceConf{Name: "eth0"}
	p := o
	p.Cost = 40
	if ospfCircuit(o) != ospfCircuit(p) {
		t.Error("an OSPF cost change reopens the interface")
	}
}

// Changing one neighbor, a network or a description must leave the other established
// sessions alone; removing a neighbor withdraws only its routes.
func TestBGPReconfigureKeepsOtherSessions(t *testing.T) {
	a, b := liveBGPPair(t)
	waitFor(t, 15*time.Second, "session", func() bool { return established(a) == 1 && established(b) == 1 })
	peer := a.peerAt(netip.MustParseAddr("127.0.0.2"))
	peer.mu.Lock()
	sess, since := peer.est, peer.upSince
	peer.mu.Unlock()

	cfg := *a.cfg
	cfg.Networks = append(slices.Clone(cfg.Networks), "10.77.0.0/16")
	cfg.Neighbors = slices.Clone(cfg.Neighbors)
	cfg.Neighbors[0].Description = "uplink"
	cfg.Neighbors = append(cfg.Neighbors, NeighborConfig{Address: "127.0.0.9", RemoteAS: 65099, Passive: true})
	if err := a.reconfigure(&cfg, a.pol, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "new network at the peer", func() bool { return hasRoute(b, "10.77.0.0/16") })
	if a.peerAt(netip.MustParseAddr("127.0.0.9")) == nil {
		t.Fatal("neighbor not added")
	}

	cfg2 := cfg
	cfg2.Neighbors = cfg.Neighbors[:1]
	cfg2.Networks = cfg.Networks[:len(cfg.Networks)-1]
	if err := a.reconfigure(&cfg2, a.pol, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "withdraw at the peer", func() bool { return !hasRoute(b, "10.77.0.0/16") })
	if a.peerAt(netip.MustParseAddr("127.0.0.9")) != nil {
		t.Fatal("neighbor not removed")
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if peer.est != sess || !peer.upSince.Equal(since) {
		t.Fatal("the unaffected session was reset")
	}
}

func established(b *BGP) (n int) {
	for _, p := range b.peerMap() {
		p.mu.Lock()
		if p.est != nil {
			n++
		}
		p.mu.Unlock()
	}
	return n
}

func hasRoute(b *BGP, prefix string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.dests[prefixNLRI(netip.MustParsePrefix(prefix))]
	return d != nil && d.best != nil
}

// liveBGPPair runs two speakers with a session over loopback TCP.
func liveBGPPair(t *testing.T) (a, b *BGP) {
	t.Helper()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	mk := func(cfg *BGPConfig, id string) *BGP {
		s, err := newBGP(cfg, netip.MustParseAddr(id), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		s.log = discardLogger()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go s.Run(ctx)
		return s
	}
	b = mk(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true}}}, "2.2.2.2")
	a = mk(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Networks:  []string{"10.10.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1"}}}, "1.1.1.1")
	return a, b
}

func TestStaticRoutesChangeIncrementally(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	r := &Router{mrib: newMainRIB(fib), st: newUnitState(), ctx: t.Context()}
	cfg := func(routes ...string) *Config {
		c := &Config{}
		for _, s := range routes {
			p, nh, _ := strings.Cut(s, " ")
			c.StaticRoutes = append(c.StaticRoutes, StaticRoute{Prefix: p, NextHop: nh})
		}
		return c
	}
	testConnected(r.mrib, "192.0.2.0/24")
	r.applyStatic(cfg("10.1.0.0/16 192.0.2.1", "10.2.0.0/16 192.0.2.1"))
	since := func(p string) time.Time {
		for _, e := range r.mrib.All() {
			if e.Prefix.String() == p {
				return e.Since
			}
		}
		return time.Time{}
	}
	kept := since("10.1.0.0/16")
	r.applyStatic(cfg("10.1.0.0/16 192.0.2.1", "10.3.0.0/16 192.0.2.1"))
	var got []string
	for _, rt := range r.mrib.Selected() {
		if rt.Proto == "static" {
			got = append(got, fmt.Sprint(rt.Prefix))
		}
	}
	slices.Sort(got)
	if strings.Join(got, " ") != "10.1.0.0/16 10.3.0.0/16" {
		t.Fatal(got)
	}
	if !since("10.1.0.0/16").Equal(kept) {
		t.Fatal("an unchanged route was replaced")
	}
}

func TestCommitMode(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nservice commit-mode\nhostname r1\nend\n")
	got := e.session(t, "hostname r2", "show configuration", "commit check")
	// end of input at the confirmation discards
	if e.r.config().Hostname != "r1" {
		t.Fatalf("applied without commit:\n%s", got)
	}
	for _, want := range []string{"Commit mode", "- hostname r1", "+ hostname r2", "changes nothing that runs"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	got = e.session(t, "hostname r3", "commit", "end")
	if e.r.config().Hostname != "r3" || !strings.Contains(got, "Commit complete") {
		t.Fatalf("commit: %s", got)
	}
	got = e.session(t, "hostname r4", "discard", "show configuration", "end")
	if e.r.config().Hostname != "r3" || !strings.Contains(got, "No uncommitted changes") {
		t.Fatalf("discard: %s", got)
	}
	// turning it off is itself committed, after which lines apply at once again
	got = e.session(t, "no service commit-mode", "commit", "hostname r5", "end")
	if e.r.config().Hostname != "r5" || e.r.config().CommitMode {
		t.Fatalf("leaving commit mode: %+v\n%s", e.r.config().CommitMode, got)
	}
}

// A restarted service binds the ports the old one held, so they must be free by the time
// its run function returns.
func TestDNSServeReleasesItsPorts(t *testing.T) {
	var addr netip.AddrPort
	// a port free for both: Windows reserves ranges of them per protocol
	for i := 0; !addr.IsValid(); i++ {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if pc, err := net.ListenPacket("udp", probe.Addr().String()); err == nil {
			addr = netip.MustParseAddrPort(probe.Addr().String())
			pc.Close()
		} else if i > 20 {
			t.Skip("no port free for both TCP and UDP:", err)
		}
		probe.Close()
	}
	for i := 0; i < 50; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- newDNSServer(&DNSConfig{Listen: []string{addr.String()}}).Serve(ctx) }()
		time.Sleep(time.Millisecond)
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
}

type closingFIB struct {
	fakeFIB
	closed int
}

func (f *closingFIB) Close() error { f.closed++; return nil }

// Every VRF has a netlink socket of its own: removing the VRF must close it.
func TestClosingARIBClosesItsFIB(t *testing.T) {
	f := &closingFIB{}
	m := newMainRIB(&vrfFIB{inner: f})
	m.Close()
	m.Close()
	if f.closed != 1 {
		t.Errorf("closed %d times, want 1", f.closed)
	}
}

// A tunnel updated in place may have lost what the interfaces unit set on it.
func TestUpdateOfADependencyResynchronises(t *testing.T) {
	var ran []string
	spec := func(name string) func(*Config) any {
		return func(c *Config) any {
			if name == "device" {
				return c.Hostname
			}
			return "same"
		}
	}
	rec := newReconciler(func(_, _ *Config) []*unit {
		mk := func(name string, resync bool, deps ...string) *unit {
			return &unit{name: name, spec: spec(name), deps: deps, resync: resync, stop: func() {},
				start:  func(*Config) error { ran = append(ran, "start "+name); return nil },
				update: func(_, _ *Config) error { ran = append(ran, "update "+name); return nil }}
		}
		return []*unit{mk("device", false), mk("addresses", true, "device"), mk("other", false, "device")}
	})
	a, b := &Config{Hostname: "a"}, &Config{Hostname: "b"}
	if _, err := rec.apply(nil, a); err != nil {
		t.Fatal(err)
	}
	ran = nil
	if _, err := rec.apply(a, b); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ran, ", "); got != "update device, update addresses" {
		t.Errorf("ran %q", got)
	}
}

// Settings derived while parsing are not in the JSON form; the units that use them must
// still notice a change.
func TestUnitSpecsSeeDerivedSettings(t *testing.T) {
	parse := func(mtu string) *Config {
		c, err := parseIOS("router-id 192.0.2.1\ninterface eth0\n mtu 9000\n!\ninterface dial0\n" + mtu +
			" source interface eth0\n ppp chap hostname subscriber\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	with, without := parse(" mtu 1500\n"), parse("")
	r := &Router{st: newUnitState()}
	for _, u := range r.units(with, without) {
		if u.name != "pppoe eth0" {
			continue
		}
		a, _ := specJSON(u, with)
		b, _ := specJSON(u, without)
		if a == b {
			t.Errorf("removing the dialer's mtu looks like no change: %s", a)
		}
		return
	}
	t.Fatal("no pppoe unit")
}

// The addresses of a kept WireGuard device that are still configured are not touched.
func TestDropWireGuardAddresses(t *testing.T) {
	var ran []string
	run := func(args ...string) ([]byte, error) {
		if cmd := strings.Join(args, " "); !strings.Contains(cmd, "show") {
			ran = append(ran, cmd)
			return nil, nil
		}
		return []byte(`[{"addr_info":[{"local":"10.9.0.1","prefixlen":24},{"local":"10.9.1.1","prefixlen":24},{"local":"2001:db8:9::1","prefixlen":64}]}]`), nil
	}
	if err := dropWireGuardAddresses("wg0", []string{"10.9.0.1/24", "2001:db8:9::1/64"}, run); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ran, "; "); got != "ip addr del 10.9.1.1/24 dev wg0" {
		t.Errorf("ran %q", got)
	}
}

type countingFIB struct{ replaced map[netip.Prefix]int }

func (f *countingFIB) Replace(r *Route) error { f.replaced[r.Prefix]++; return nil }
func (f *countingFIB) Delete(*Route) error    { return nil }

func TestReinstallProgramsMatchingRoutesAgain(t *testing.T) {
	f := &countingFIB{replaced: map[netip.Prefix]int{}}
	m := newMainRIB(f)
	a, b := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")
	for _, n := range []string{"10.9.0.0/24", "10.1.0.0/24"} {
		m.Set(&Route{Prefix: netip.MustParsePrefix(n), Proto: "connected"})
	}
	m.Set(&Route{Prefix: a, NextHop: netip.MustParseAddr("10.9.0.2"), Proto: "static", Distance: 1})
	m.Set(&Route{Prefix: b, NextHop: netip.MustParseAddr("10.1.0.2"), Proto: "static", Distance: 1})
	tunnel := netip.MustParsePrefix("10.9.0.0/24")
	m.Reinstall(func(r *Route) bool { return tunnel.Contains(r.NextHop) })
	if f.replaced[a] != 2 || f.replaced[b] != 1 {
		t.Errorf("replaced %v", f.replaced)
	}
}

// A GRE tunnel depends only on the VRFs it uses: removing another VRF must not
// restart it (the soak lab saw every tunnel restart on every VRF change).
func TestGREDependsOnlyOnItsVRFs(t *testing.T) {
	parse := func(extra string) *Config {
		c, err := parseIOS("router-id 192.0.2.1\nvrf definition red\n!\n" + extra +
			"interface Tunnel1\n vrf forwarding red\n ip address 10.9.1.1 255.255.255.252\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n!\n" +
			"interface Tunnel2\n ip address 10.9.2.1 255.255.255.252\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.3\n tunnel vrf green\n!\n" +
			"interface Tunnel3\n ip address 10.9.3.1 255.255.255.252\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.4\n!\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	vrfs := "vrf definition green\n!\nvrf definition blue\n!\n"
	with, without := parse(vrfs), parse("vrf definition green\n!\n")
	r := &Router{st: newUnitState()}
	got := map[string]string{}
	for _, u := range r.units(with, without) {
		if strings.HasPrefix(u.name, "gre ") {
			var vrf []string
			for _, d := range u.deps {
				if strings.HasPrefix(d, "vrf-device ") {
					vrf = append(vrf, strings.TrimPrefix(d, "vrf-device "))
				}
			}
			got[strings.TrimPrefix(u.name, "gre ")] = strings.Join(vrf, ",")
		}
	}
	if len(got) != 3 {
		t.Fatalf("gre units: %v", got)
	}
	want := []string{"red", "green", ""}
	i := 0
	for _, name := range slices.Sorted(maps.Keys(got)) {
		if got[name] != want[i] {
			t.Errorf("%s depends on VRFs %q, want %q", name, got[name], want[i])
		}
		i++
	}
}

// Route targets of a VRF that only leaks locally change without restarting the VRF, and
// with it the sessions that depend on it.
func TestLocalRouteTargetsDoNotRestartVRF(t *testing.T) {
	parse := func(s string) *Config {
		c, err := parseIOS("router-id 192.0.2.1\nrouter bgp 65000\n!\nl2vpn evpn\n vtep source 192.0.2.1\n!\nvrf definition A\n" + s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, tc := range []struct {
		name, lines string
		restart     bool
	}{{"plain", "", false}, {"with an RD", " rd 65000:1\n", false}, {"with a VNI", " vni 5000\n", true}} {
		old, new := parse(tc.lines), parse(tc.lines+" route-target import 65000:2\n")
		r := &Router{st: newUnitState()}
		if got := r.vrfUnit("A").restart(old, new) != ""; got != tc.restart {
			t.Errorf("%s: restart %v, want %v", tc.name, got, tc.restart)
		}
	}
}
