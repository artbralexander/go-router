package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const fqdnIOS = `router-id 1.1.1.1
object-group network PARTNERS
 fqdn api.example.com
 fqdn v4 vpn.example.net
 host 192.0.2.10
object-group network ALL
 group-object PARTNERS
 fqdn v6 six.example.org
ip access-list extended OUT
 10 permit tcp any object-group ALL eq 443
interface eth0
 ip access-group OUT out
`

func TestFQDNRoundTrip(t *testing.T) {
	c := aclConfig(t, fqdnIOS)
	e := c.ObjectGroups[0].Entries
	if e[0].FQDN != "api.example.com" || e[0].FQDNFamily != "" || e[1].FQDNFamily != "v4" {
		t.Fatalf("%+v", e)
	}
	out := renderIOS(c)
	wantLines(t, out, " fqdn api.example.com", " fqdn v4 vpn.example.net", " fqdn v6 six.example.org")
	d, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, d) {
		t.Errorf("round trip differs:\n%s", out)
	}
	if got := fqdnNames(c); !reflect.DeepEqual(got, []string{"api.example.com", "six.example.org", "vpn.example.net"}) {
		t.Errorf("names %v", got)
	}
	for _, bad := range []string{
		"object-group service S\n fqdn a.example.com",
		"object-group network N\n fqdn 192.0.2.1",
		"object-group network N\n fqdn bad..name",
		"object-group network N\n fqdn -x.example.com",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := (ObjEntry{FQDN: "a.example.com", FQDNFamily: "v5"}).check("network"); err == nil {
		t.Error("family v5 accepted")
	}
}

// dnsAnswer packs an answer to q with the given records.
func fqdnTestAnswer(t *testing.T, q []byte, rcode int, rrs ...dnsRR) []byte {
	m, err := parseDNSMsg(q)
	if err != nil {
		t.Fatal(err)
	}
	m.Flags |= dnsFlagQR
	m.setRcode(rcode)
	for _, rr := range rrs {
		if rr.Type == m.QType || rr.Type == dnsTypeCNAME {
			m.Answer = append(m.Answer, rr)
		}
	}
	return m.pack(4096)
}

func TestFQDNLookup(t *testing.T) {
	name := mustNameWire("api.example.com.")
	target := mustNameWire("edge.example.com.")
	ex := func(_ context.Context, q []byte) ([]byte, error) {
		return fqdnTestAnswer(t, q, rcodeOK,
			dnsRR{Name: name, Type: dnsTypeCNAME, Class: 1, TTL: 600, Data: target},
			dnsRR{Name: target, Type: dnsTypeA, Class: 1, TTL: 60, Data: []byte{192, 0, 2, 1}},
			dnsRR{Name: target, Type: dnsTypeA, Class: 1, TTL: 120, Data: []byte{192, 0, 2, 2}},
			dnsRR{Name: target, Type: dnsTypeAAAA, Class: 1, TTL: 30, Data: netip.MustParseAddr("2001:db8::1").AsSlice()}), nil
	}
	addrs, ttl, err := fqdnLookup(context.Background(), "api.example.com", ex)
	if err != nil || ttl != 30 || fmt.Sprint(addrs) != "[192.0.2.1 192.0.2.2 2001:db8::1]" {
		t.Fatalf("%v ttl %d: %v", addrs, ttl, err)
	}
	nx := func(_ context.Context, q []byte) ([]byte, error) { return fqdnTestAnswer(t, q, rcodeNXDomain), nil }
	if addrs, _, err := fqdnLookup(context.Background(), "gone.example.com", nx); err != nil || len(addrs) != 0 {
		t.Errorf("NXDOMAIN: %v %v", addrs, err)
	}
	sf := func(_ context.Context, q []byte) ([]byte, error) { return fqdnTestAnswer(t, q, rcodeServFail), nil }
	if _, _, err := fqdnLookup(context.Background(), "x.example.com", sf); err == nil {
		t.Error("SERVFAIL is not an answer")
	}
	wrongID := func(_ context.Context, q []byte) ([]byte, error) {
		b := fqdnTestAnswer(t, q, rcodeOK)
		b[0] ^= 0xff
		return b, nil
	}
	if _, _, err := fqdnLookup(context.Background(), "x.example.com", wrongID); err == nil {
		t.Error("an answer to another query was taken")
	}
}

func TestFQDNSetsFollowTheCache(t *testing.T) {
	t.Cleanup(fqdnCache.reset)
	c := aclConfig(t, fqdnIOS)
	now := time.Now()
	fqdnCache.set("api.example.com", []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("192.0.2.10")}, 300, now)
	fqdnCache.set("vpn.example.net", []netip.Addr{netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("2001:db8::6")}, 0, now)
	ogs, err := c.objGroups()
	if err != nil {
		t.Fatal(err)
	}
	g, _ := ogs.Network("ALL")
	if !g.Contains(netip.MustParseAddr("198.51.100.2")) || g.Contains(netip.MustParseAddr("2001:db8::6")) || !g.Contains(netip.MustParseAddr("2001:db8::5")) {
		t.Error("v4-only name or nested names wrong")
	}
	// the host 192.0.2.10 is a static member already: not added twice (interval sets refuse overlaps)
	if got := fmt.Sprint(g.nftElements(false)); got != "[192.0.2.10 198.51.100.1 198.51.100.2]" {
		t.Errorf("elements %s", got)
	}
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, s, "elements = { 192.0.2.10, 198.51.100.1, 198.51.100.2 }")
	script := fqdnSetScript(ogs, []string{"inet bgprouter og4_ALL", "inet bgprouter og6_ALL", "ip bgprouter_nat og4_PARTNERS",
		"inet other og4_ALL", "inet bgprouter og4_STATIC"})
	want := "flush set inet bgprouter og4_ALL\nadd element inet bgprouter og4_ALL { 192.0.2.10, 198.51.100.1, 198.51.100.2 }\n" +
		"flush set inet bgprouter og6_ALL\nadd element inet bgprouter og6_ALL { 2001:db8::5 }\n" +
		"flush set ip bgprouter_nat og4_PARTNERS\nadd element ip bgprouter_nat og4_PARTNERS { 192.0.2.10, 198.51.100.1, 198.51.100.2 }\n"
	if script != want {
		t.Errorf("script:\n%s\nwant:\n%s", script, want)
	}
	// a group whose name resolves to nothing empties its set but keeps the static members
	fqdnCache.set("api.example.com", nil, 60, now)
	fqdnCache.set("vpn.example.net", nil, 60, now)
	if s := fqdnSetScript(ogs, []string{"inet bgprouter og6_ALL"}); s != "flush set inet bgprouter og6_ALL\n" {
		t.Errorf("empty: %q", s)
	}
	// the analysis never takes a group with names as covering
	p, _ := lookupACL(c.Firewall, "OUT", false)
	if ruleCovers(&p.Rules[0], &aclRule{Src: p.Rules[0].Src, Dst: netip.MustParsePrefix("192.0.2.10/32"), Proto: 6, DPort: []portRange{{443, 443}}, ICMPType: -1, ICMPCode: -1, DSCP: -1, RTType: -1}, false) {
		t.Error("a group with DNS names covers a host")
	}
}

// At startup the resolver runs before the forwarder. The system's servers know nothing of
// a local name: it must wait for the forwarder instead of believing them.
func TestFQDNWaitsForTheForwarder(t *testing.T) {
	t.Cleanup(fqdnCache.reset)
	oldList := nftListSets
	t.Cleanup(func() { nftListSets = oldList })
	nftListSets = func() ([]string, error) { return nil, nil }
	c := aclConfig(t, "router-id 192.0.2.1\nip dns server\nip host web.lab 10.1.0.2\nobject-group network WEB\n fqdn v4 web.lab\n")
	f := &fqdnResolver{wake: make(chan struct{}, 1)}
	r := &Router{}
	f.exchange = r.fqdnExchange(f)
	f.configure(c)
	if _, err := f.exchange(context.Background(), nil); !errors.Is(err, errFQDNNoForwarder) {
		t.Fatalf("without the forwarder: %v", err)
	}
	fqdnRes.Lock()
	fqdnRes.r = f
	fqdnRes.Unlock()
	defer func() { fqdnRes.Lock(); fqdnRes.r = nil; fqdnRes.Unlock() }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	until := func(want string) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if fmt.Sprint(fqdnCache.addrs("web.lab", false)) == want {
				return
			}
		}
		t.Fatalf("web.lab is %v, want %s", fqdnCache.addrs("web.lab", false), want)
	}
	p, err := compileDNS(c)
	if err != nil {
		t.Fatal(err)
	}
	d := newDNSServerPlan(p)
	r.setService(func() { r.dns = d })
	fqdnRecheck() // startDNS
	until("[10.1.0.2]")
	c = aclConfig(t, "router-id 192.0.2.1\nip dns server\nip host web.lab 10.1.0.3\nobject-group network WEB\n fqdn v4 web.lab\n")
	if err := r.updateDNS(nil, c); err != nil {
		t.Fatal(err)
	}
	until("[10.1.0.3]")

	now := time.Now() // "no such name" is asked again soon, whatever the zone's TTL
	fqdnCache.set("web.lab", nil, 86400, now)
	if _, next := fqdnCache.due([]string{"web.lab"}, now); next.Sub(now) > fqdnMaxNegative {
		t.Errorf("next lookup after a negative answer in %s", next.Sub(now))
	}
}

// The forwarder starts, or its records change, while a lookup is running: the result that is
// noted afterwards is from before, and must not put the next lookup off.
func TestFQDNRecheckDuringLookup(t *testing.T) {
	oldList := nftListSets
	t.Cleanup(func() { nftListSets = oldList })
	nftListSets = func() ([]string, error) { return nil, nil }
	c := aclConfig(t, "router-id 192.0.2.1\nip dns server\nobject-group network WEB\n fqdn v4 web.lab\n")
	answer := func(q []byte, last byte) []byte {
		m, _ := parseDNSMsg(q)
		return fqdnTestAnswer(t, q, rcodeOK, dnsRR{Name: m.QName, Type: dnsTypeA, Class: 1, TTL: 3600, Data: []byte{10, 1, 0, last}})
	}
	for name, before := range map[string]func(q []byte) ([]byte, error){
		"no forwarder yet": func([]byte) ([]byte, error) { return nil, errFQDNNoForwarder },
		"the old records":  func(q []byte) ([]byte, error) { return answer(q, 2), nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(fqdnCache.reset)
			f := &fqdnResolver{wake: make(chan struct{}, 1)}
			asked := 0 // by the resolver's goroutine only
			f.exchange = func(_ context.Context, q []byte) ([]byte, error) {
				// a lookup is two queries, A and AAAA: both of the first are from before
				if asked++; asked > 2 {
					return answer(q, 3), nil
				}
				b, err := before(q)
				if asked == 2 { // the result is certain, but not noted yet
					fqdnRecheck()
				}
				return b, err
			}
			f.configure(c)
			fqdnRes.Lock()
			fqdnRes.r = f
			fqdnRes.Unlock()
			defer func() { fqdnRes.Lock(); fqdnRes.r = nil; fqdnRes.Unlock() }()
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { f.run(ctx); close(done) }()
			defer func() { cancel(); <-done }()
			// well below fqdnRetry, after which the lookup would be repeated anyway
			for end := time.Now().Add(fqdnRetry / 2); fmt.Sprint(fqdnCache.addrs("web.lab", false)) != "[10.1.0.3]"; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("web.lab is still %v", fqdnCache.addrs("web.lab", false))
				}
			}
			if due, _ := fqdnCache.due([]string{"web.lab"}, time.Now()); len(due) != 0 {
				t.Error("the name stays due after an answer that nothing has overtaken")
			}
		})
	}
}

func TestFQDNResolverPushes(t *testing.T) {
	defer func(d time.Duration) { fqdnMinRefresh = d }(fqdnMinRefresh) // after the resolver has stopped
	fqdnMinRefresh = 300 * time.Millisecond
	t.Cleanup(fqdnCache.reset)
	c := aclConfig(t, fqdnIOS)
	var mu sync.Mutex
	addr := byte(1)
	var scripts []string
	oldList, oldRun := nftListSets, runNft
	t.Cleanup(func() { nftListSets, runNft = oldList, oldRun })
	nftListSets = func() ([]string, error) { return []string{"inet bgprouter og4_PARTNERS"}, nil }
	runNft = func(s string) error {
		mu.Lock()
		scripts = append(scripts, s)
		mu.Unlock()
		return nil
	}
	f := &fqdnResolver{wake: make(chan struct{}, 1)}
	f.exchange = func(_ context.Context, q []byte) ([]byte, error) {
		m, _ := parseDNSMsg(q)
		mu.Lock()
		a := addr
		mu.Unlock()
		if strings.HasPrefix(namePresent(m.QName), "api.") {
			return fqdnTestAnswer(t, q, rcodeOK, dnsRR{Name: m.QName, Type: dnsTypeA, Class: 1, TTL: 0, Data: []byte{203, 0, 113, a}}), nil
		}
		return nil, fmt.Errorf("timeout")
	}
	f.configure(c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	wait := func(want string) {
		t.Helper()
		for range 200 {
			mu.Lock()
			n := len(scripts)
			last := ""
			if n > 0 {
				last = scripts[n-1]
			}
			mu.Unlock()
			if strings.Contains(last, want) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no script with %q: %q", want, scripts)
	}
	wait("203.0.113.1")
	if e := fqdnCache.m["vpn.example.net"]; e == nil || e.Failures == 0 {
		t.Error("the failed lookup was not recorded")
	}
	mu.Lock()
	addr = 2
	mu.Unlock()
	// TTL 0: asked again after the minimum refresh
	wait("203.0.113.2")
	if st := fqdnStatus(c); len(st) != 3 || st[0].Name != "api.example.com" || st[0].Addresses[0] != "203.0.113.2" || st[2].Error == "" {
		t.Errorf("%+v", st)
	}
	if v := objectGroupViews(c); !strings.Contains(v[0].Entries[0], "203.0.113.2; ttl 0") {
		t.Errorf("%v", v[0].Entries)
	}
}
