package main

import (
	"net/netip"
	"slices"
	"testing"
)

func TestLeakPairs(t *testing.T) {
	c, err := parseIOS(`router-id 1.1.1.1
vrf definition a
 route-target export 65000:1
 route-target import 65000:2
vrf definition b
 route-target both 65000:2
 route-target import 65000:1
vrf definition c
 route-target both 65000:9
ip prefix-list ONLY seq 5 permit 10.0.0.0/8 le 32
route-map NOT-11 deny 10
 match ip address prefix-list ELEVEN
route-map NOT-11 permit 20
 set metric 77
ip prefix-list ELEVEN seq 5 permit 10.11.0.0/16
`)
	if err != nil {
		t.Fatal(err)
	}
	pairs := leakPairs(c)
	if len(pairs) != 2 || pairs[0].Src != "a" || pairs[0].Dst != "b" || pairs[1].Src != "b" || pairs[1].Dst != "a" ||
		!slices.Equal(pairs[0].RTs, []string{"65000:1"}) {
		t.Fatalf("pairs %+v", pairs)
	}
}

func TestVRFLeaking(t *testing.T) {
	a, b := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}}), newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	a.Set(&Route{Prefix: netip.MustParsePrefix("10.1.0.0/24"), Proto: "connected", Ifindex: 11})
	a.Set(&Route{Prefix: netip.MustParsePrefix("10.11.0.0/16"), Proto: "static", NextHop: netip.MustParseAddr("10.1.0.7"), Distance: 1, Metric: 5})
	a.Set(&Route{Prefix: netip.MustParsePrefix("10.12.0.0/16"), Proto: "static", Type: "blackhole", Distance: 1})
	// VPN routes imported into a are not passed on
	a.Set(&Route{Prefix: netip.MustParsePrefix("10.99.0.0/16"), Proto: "bgp", NextHop: netip.MustParseAddr("192.0.2.1"), Labels: []uint32{100}, Encap: "mpls", Distance: 200})
	// b has its own route for 10.12.0.0/16: it wins over the leaked one
	b.Set(&Route{Prefix: netip.MustParsePrefix("10.2.0.0/24"), Proto: "connected", Ifindex: 12})
	b.Set(&Route{Prefix: netip.MustParsePrefix("10.12.0.0/16"), Proto: "static", NextHop: netip.MustParseAddr("10.2.0.9"), Distance: 1})
	ribs := map[string]*MainRIB{"a": a, "b": b}
	l := newVRFLeaker(func(n string) *MainRIB { return ribs[n] })
	cfg := func(extra string) *Config {
		c, err := parseIOS("router-id 1.1.1.1\nvrf definition a\n export static\n route-target both 65000:1\nvrf definition b\n route-target both 65000:1\n" + extra)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	l.configure(nil, cfg(""))
	r := ribSelected(b, "10.11.0.0/16")
	if r == nil || r.Proto != "leak" || r.NextHop.String() != "10.1.0.7" || r.Ifindex != 11 || !r.Onlink || r.Distance != leakDistance || r.Metric != 5 {
		t.Fatalf("recursive static leaked as %+v", r)
	}
	if r := ribSelected(b, "10.1.0.0/24"); r == nil || r.Proto != "leak" || r.Ifindex != 11 || r.NextHop.IsValid() {
		t.Fatalf("connected leaked as %+v", r)
	}
	if r := ribSelected(b, "10.12.0.0/16"); r == nil || r.Proto != "static" {
		t.Fatalf("own route lost to a leaked one: %+v", r)
	}
	if r := ribSelected(b, "10.99.0.0/16"); r != nil {
		t.Fatalf("VPN route re-leaked: %+v", r)
	}
	// both directions, never back where they came from
	if r := ribSelected(a, "10.2.0.0/24"); r == nil || r.Proto != "leak" {
		t.Fatalf("b's connected not in a: %+v", r)
	}
	for _, e := range a.All() {
		if e.Proto == "leak" && e.Prefix.String() == "10.1.0.0/24" {
			t.Fatal("a's own route came back from b")
		}
	}
	// the FIB of b gets the leaked routes: the connected one as an interface route
	if fr, ok := b.fib.(*fakeFIB).routes[netip.MustParsePrefix("10.1.0.0/24")]; !ok || fr.Ifindex != 11 {
		t.Errorf("leaked connected route not in b's FIB: %+v", fr)
	}
	// a source route goes: the leak goes
	a.Delete("static", netip.MustParsePrefix("10.11.0.0/16"))
	l.sync()
	if r := ribSelected(b, "10.11.0.0/16"); r != nil {
		t.Fatalf("withdrawn route stays: %+v", r)
	}
	a.Set(&Route{Prefix: netip.MustParsePrefix("10.11.0.0/16"), Proto: "static", NextHop: netip.MustParseAddr("10.1.0.7"), Distance: 1})
	// an export map filters and sets the metric
	c, err := parseIOS("router-id 1.1.1.1\nvrf definition a\n route-target both 65000:1\n export static\n export map EXP\nvrf definition b\n route-target both 65000:1\n" +
		"ip prefix-list ELEVEN seq 5 permit 10.11.0.0/16\nroute-map EXP permit 10\n match ip address prefix-list ELEVEN\n set metric 77\n")
	if err != nil {
		t.Fatal(err)
	}
	l.configure(nil, c)
	if r := ribSelected(b, "10.11.0.0/16"); r == nil || r.Metric != 77 {
		t.Fatalf("export map: %+v", r)
	}
	if r := ribSelected(b, "10.1.0.0/24"); r != nil {
		t.Fatalf("export map let through %+v", r)
	}
	st := l.status()
	if len(st) != 2 || st[0].From != "a" || st[0].ExportMap != "EXP" || st[0].Routes != 1 {
		t.Errorf("status %+v", st)
	}
	// no shared route target: everything leaked goes
	none, err := parseIOS("router-id 1.1.1.1\nvrf definition a\n route-target both 65000:1\nvrf definition b\n route-target both 65000:2\n")
	if err != nil {
		t.Fatal(err)
	}
	l.configure(nil, none)
	for _, m := range []*MainRIB{a, b} {
		for _, e := range m.All() {
			if e.Proto == "leak" {
				t.Fatalf("leaked route stays: %+v", e)
			}
		}
	}
	l.configure(nil, cfg(""))
	l.stop()
	for _, e := range b.All() {
		if e.Proto == "leak" {
			t.Fatalf("stop left %+v", e)
		}
	}
}
