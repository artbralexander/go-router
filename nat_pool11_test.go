package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const pool11Cfg = "access-list 2 permit 10.0.0.0 0.0.0.255\nip nat pool PUB 203.0.113.10 203.0.113.11 prefix-length 24\n" +
	"ip nat inside source list 2 pool PUB\n"

// A pool without overload is a one-to-one pool: its own chain, map and request set.
func TestNATPoolOneToOneConfig(t *testing.T) {
	c, s := natRuleset(t, natInterfaces+pool11Cfg)
	if !c.Firewall.SourceNAT[0].NoOverload {
		t.Fatal("NoOverload not set")
	}
	for _, want := range []string{"map np0 { type ipv4_addr : ipv4_addr; }", "set np0_want {", "snat to ip saddr map @np0",
		"update @np0_want { ip saddr } counter drop", "jump np0"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "snat to 203.0.113.10-203.0.113.11") {
		t.Errorf("one-to-one pool translated by range\n%s", s)
	}
	text := renderIOS(c)
	wantLines(t, text, "ip nat inside source list 2 pool PUB")
	if strings.Contains(text, "pool PUB overload") {
		t.Errorf("rendered with overload:\n%s", text)
	}
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	// the overload form still is a range
	_, s = natRuleset(t, natInterfaces+strings.Replace(pool11Cfg, "pool PUB\n", "pool PUB overload\n", 1))
	if !strings.Contains(s, "snat to 203.0.113.10-203.0.113.11") || strings.Contains(s, "np0") {
		t.Errorf("overload changed:\n%s", s)
	}
	// one pool with and without overload is rejected
	bad := natInterfaces + pool11Cfg + "access-list 3 permit 10.1.0.0 0.0.0.255\nip nat inside source list 3 pool PUB overload\n"
	if c, err := parseIOS(bad); err == nil {
		if _, _, err := compileRouterFirewallOpts(c, fwCompileOpts{}); err == nil || !strings.Contains(err.Error(), "with and without overload") {
			t.Errorf("mixed use accepted: %v", err)
		}
	}
}

func TestNATPoolOneToOneBinder(t *testing.T) {
	var scripts []string
	var want []netip.Addr
	now := time.Unix(1000, 0)
	sn, sw, sc, sd := natPoolNft, natPoolWant, natPoolNow, ctDumpFn
	t.Cleanup(func() { natPoolNft, natPoolWant, natPoolNow, ctDumpFn = sn, sw, sc, sd })
	natPoolNft = func(s string) error { scripts = append(scripts, s); return nil }
	natPoolWant = func(idx int) ([]netip.Addr, error) { return want, nil }
	natPoolNow = func() time.Time { return now }
	var es []CTEntry
	ctDumpFn = func(string) ([]CTEntry, error) { return es, nil }

	c, err := parseIOS(natInterfaces + pool11Cfg + "ip nat translation timeout 60\n")
	if err != nil {
		t.Fatal(err)
	}
	nb := &natBinder{pools: map[string]*natPool11{}}
	nb.sync(c)
	defer nb.sync(&Config{})
	a := netip.MustParseAddr
	want = []netip.Addr{a("10.0.0.5"), a("10.0.0.2"), a("10.0.0.9")}
	nb.serve()
	np := nb.pools["PUB"]
	if np.bind[a("10.0.0.5")] != a("203.0.113.10") || np.bind[a("10.0.0.2")] != a("203.0.113.11") || len(np.bind) != 2 || np.misses != 1 {
		t.Fatalf("bindings %v misses %d", np.bind, np.misses)
	}
	all := strings.Join(scripts, "")
	for _, w := range []string{"add element ip bgprouter_nat np0 { 10.0.0.5 : 203.0.113.10 }", "delete element ip bgprouter_nat np0_want { 10.0.0.9 }"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in\n%s", w, all)
		}
	}
	// a reload keeps them
	kept := nb.keep("table ip bgprouter_nat {\n    map np0 { type ipv4_addr : ipv4_addr; }\n}\n")
	if !strings.Contains(kept, "add element ip bgprouter_nat np0 { 10.0.0.2 : 203.0.113.11, 10.0.0.5 : 203.0.113.10 }") {
		t.Errorf("keep:\n%s", kept)
	}
	// 10.0.0.5 has a connection, 10.0.0.2 is idle past the timeout
	es = []CTEntry{{Family: "ipv4",
		Status: 1 << 4, Original: CTTuple{Src: a("10.0.0.5"), Dst: a("198.51.100.1"), SPort: 1000, DPort: 80},
		Reply: CTTuple{Src: a("198.51.100.1"), Dst: a("203.0.113.10"), SPort: 80, DPort: 1000}}}
	now = now.Add(61 * time.Second)
	scripts = nil
	nb.expire(false)
	if _, ok := np.bind[a("10.0.0.2")]; ok || len(np.bind) != 1 {
		t.Fatalf("after expiry %v", np.bind)
	}
	if !strings.Contains(strings.Join(scripts, ""), "delete element ip bgprouter_nat np0 { 10.0.0.2 }") {
		t.Errorf("release not written: %v", scripts)
	}
	// the freed address goes to the next host
	want = []netip.Addr{a("10.0.0.9")}
	nb.serve()
	if np.bind[a("10.0.0.9")] != a("203.0.113.11") {
		t.Fatalf("reuse %v", np.bind)
	}
	st := []NATPoolStats{{Name: "PUB", Addresses: 2}}
	nb.stats(st)
	if st[0].Type != "one-to-one" || st[0].Allocated != 2 || st[0].Misses != 1 || len(st[0].Bindings) != 2 {
		t.Errorf("stats %+v", st[0])
	}
	// clear: bindings without connections go at once
	es = nil
	nb.expire(true)
	if len(np.bind) != 0 {
		t.Errorf("after clear %v", np.bind)
	}
	// a changed pool starts empty, a removed one is dropped
	np.bind[a("10.0.0.1")] = a("203.0.113.10")
	c2, _ := parseIOS(natInterfaces + strings.Replace(pool11Cfg, "203.0.113.11", "203.0.113.12", 1))
	nb.sync(c2)
	if len(nb.pools["PUB"].bind) != 0 {
		t.Errorf("changed pool kept bindings")
	}
	nb.sync(&Config{})
	if len(nb.pools) != 0 || nb.stop != nil {
		t.Errorf("not stopped")
	}
}

func TestParseNatWant(t *testing.T) {
	js := `{"nftables": [{"metainfo": {}}, {"set": {"family": "ip", "name": "np0_want", "table": "bgprouter_nat", "type": "ipv4_addr",
	"flags": ["timeout", "dynamic"], "timeout": 30, "elem": [{"elem": {"val": "10.0.0.2", "expires": 29}}, "10.0.0.3", {"elem": {"val": "bad"}}]}}]}`
	got := parseNatWant([]byte(js))
	if len(got) != 2 || got[0].String() != "10.0.0.2" || got[1].String() != "10.0.0.3" {
		t.Errorf("%v", got)
	}
}
