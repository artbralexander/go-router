package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const dnsBlockIOS = `router-id 192.0.2.2
vrf definition red
ip access-list standard KIDS
 permit 10.50.0.128 0.0.0.127
ip dns server
ip dns view corp
 dns forwarder 192.0.2.53
ip dns view vrf red lab
 dns forwarder 192.0.2.54
ip dns blocklist ADS
 description advertising
 url https://lists.example.com/ads.txt?key=1
 refresh 86400
 max-size 64
 shrink-limit 30
 authentication bearer blocksecret1
 vrf red
 source-interface eth0
 format hosts
 match subdomains
 max-entries 3000000
ip dns blocklist MINE
 domain Bad.example.
 domain *.wild.example
 domain zip
 host only.example
ip dns blocklist GOOD
 domain good.bad.example
ip dns filter KIDS
 description children
 order 10
 restrict source access-group KIDS
 restrict source vrf default
 restrict source vrf red
 restrict view corp
 restrict view vrf red lab
 block ADS
 block MINE
 allow GOOD
 answer address 192.0.2.99 2001:db8::99
 ttl 300
 router-lookups
 logging
ip dns filter ALL
 block MINE
 answer null
ip dns filter REST
 block MINE
interface eth0
 vrf forwarding red
 ip address 192.0.2.2/24
`

func TestDNSBlockIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(dnsBlockIOS)
	if err != nil {
		t.Fatal(err)
	}
	l, f := c.DNS.Blocklists, c.DNS.Filters
	if len(l) != 3 || len(f) != 3 || !slices.Equal(l[1].Domains, []string{"bad.example", "*.wild.example", "zip"}) || l[0].Match != "subdomains" || l[0].VRF != "red" {
		t.Fatalf("%+v\n%+v", l, f)
	}
	if len(f[0].Views) != 2 || len(f[0].SourceVRFs) != 2 || f[0].Order != 10 || len(f[0].Addresses) != 2 || f[1].Answer != "null" || f[2].Answer != "" {
		t.Errorf("%+v", f)
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if jsonOf(c) != jsonOf(c2) {
		t.Errorf("round trip:\n%s\n%s", jsonOf(c), jsonOf(c2))
	}
	if strings.Contains(redactIOS(text), "blocksecret1") || strings.Contains(jsonOf(redactedConfig(c)), "blocksecret1") {
		t.Error("the token is shown")
	}
}

func TestDNSBlockValidation(t *testing.T) {
	head := "router-id 192.0.2.2\nip dns server\nip dns blocklist L\n domain a.example\n"
	for bad, why := range map[string]string{
		"ip dns filter F\n block NONE\n":                                    "not configured",
		"ip dns filter F\n allow NONE\n":                                    "not configured",
		"ip dns filter F\n restrict source access-group 9\n":                "not defined",
		"ip dns filter F\n restrict view nope\n":                            "not defined",
		"ip dns blocklist L\n domain a..b\n":                                "bad domain",
		"ip dns blocklist L\n domain 192.0.2.1\n":                           "bad domain",
		"ip dns blocklist L\n host *.a.example\n":                           "bad host",
		"ip dns blocklist L\n url ftp://a.example/\n":                       "http",
		"ip dns blocklist L\n trustpoint X\n url https://192.0.2.1/x\n":     "trustpoint",
		"ip dns blocklist L\n authentication basic u:v pw\n url http://a\n": "user name",
	} {
		if _, err := parseIOS(head + bad); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, js := range []string{`{"name":"F","answer":"address"}`, `{"name":"F","answer":"address","addresses":["192.0.2.1","192.0.2.2"]}`,
		`{"name":"F","addresses":["192.0.2.1"]}`, `{"name":"F","answer":"x"}`, `{"name":"F","ttl":90000}`, `{"name":"a b"}`, `{"name":"F"},{"name":"F"}`} {
		if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","dns":{"filters":[` + js + `]}}`)); err == nil {
			t.Errorf("%s accepted", js)
		}
	}
	if _, err := parseIOS("router-id 192.0.2.2\nip dns blocklist L\n domain a.example\n"); err == nil {
		t.Error("a blocklist without ip dns server")
	}
}

func askName(name string) *asked {
	a := &asked{}
	a.prepare(mustNameWire(name))
	return a
}

func TestBlocklistFormats(t *testing.T) {
	type tc struct {
		name, format, match, body string
		entries, skipped          int
		read                      string
		hit, miss                 []string
	}
	for _, c := range []tc{
		{name: "domains", body: "\xef\xbb\xbf# list\r\nAds.example\r\n*.wild.example\n.dot.example. # note\nx_y.example\n\n", entries: 4, read: "domains",
			hit:  []string{"ads.example", "ADS.example", "a.b.ads.example", "a.wild.example", "dot.example", "a.dot.example", "x_y.example"},
			miss: []string{"wild.example", "xads.example", "example", "s.example"}},
		{name: "hosts", body: "127.0.0.1 localhost\n::1 localhost ip6-localhost\nff02::1 ip6-allnodes\n0.0.0.0 0.0.0.0\n0.0.0.0\tads.example  b.example # c\n:: six.example\n192.168.1.5 nas.example\n0.0.0.0 bad!name.example\n",
			entries: 3, skipped: 2, read: "hosts",
			hit: []string{"ads.example", "b.example", "six.example"}, miss: []string{"www.ads.example", "nas.example", "localhost"}},
		{name: "hosts, subdomains", match: "subdomains", body: "0.0.0.0 ads.example\n", entries: 1, read: "hosts", hit: []string{"ads.example", "a.ads.example"}},
		{name: "exact", match: "exact", body: "ads.example\n", entries: 1, read: "domains", hit: []string{"ads.example"}, miss: []string{"a.ads.example"}},
		{name: "adblock", body: "[Adblock Plus 2.0]\n! Title: x\n# note\n||ads.example^\n@@||ok.ads.example^\n||*.w.example^\n||path.example/banner\n||opt.example^$third-party\nplain.example\n##.banner\nsite.example##.ad\n/regex/\n@@||x.example^$document\n||192.0.2.1^\n||com^\n",
			entries: 3, skipped: 9, read: "adblock",
			hit: []string{"ads.example", "a.ads.example", "a.w.example"}, miss: []string{"path.example", "opt.example", "plain.example", "x.com", "w.example"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			lc, err := parseBlocklist(&DNSBlocklist{Format: c.format, Match: c.match}, []byte(c.body))
			if err != nil {
				t.Fatal(err)
			}
			s := lc.Data.(*blockSet)
			if lc.Entries != c.entries || lc.Skipped != c.skipped || s.Format != c.read {
				t.Errorf("%d entries, %d skipped (first %q), read as %s", lc.Entries, lc.Skipped, lc.BadLine, s.Format)
			}
			for _, n := range c.hit {
				if s.matchNames(askName(n)) < 0 {
					t.Errorf("%s not matched", n)
				}
			}
			for _, n := range c.miss {
				if s.matchNames(askName(n)) >= 0 {
					t.Errorf("%s matched", n)
				}
			}
			if c.name == "adblock" && (s.matchExcept(askName("ok.ads.example")) < 0 || s.matchExcept(askName("ads.example")) >= 0) {
				t.Error("exceptions")
			}
		})
	}
	// what is no list at all
	for _, body := range []string{"<!DOCTYPE html>\n<html><head><title>Log in</title></head>\n<body>x y</body></html>\n", `{"error":"no such list"}`,
		"address=/ads.example/0.0.0.0\nserver=/x/\n", "local-zone: \"ads.example\" refuse\n"} {
		lc, err := parseList(listJob{parse: func(b []byte) (listContent, error) { return parseBlocklist(&DNSBlocklist{}, b) }}, []byte(body))
		if err == nil {
			t.Errorf("%q accepted: %+v", body, lc)
		}
	}
	if _, err := parseBlocklist(&DNSBlocklist{MaxEntries: 2}, []byte("a.example\nb.example\nc.example\n")); err == nil {
		t.Error("max-entries")
	}
	if lc, _ := parseBlocklist(&DNSBlocklist{}, []byte("*.a.example\n*.b.example\n")); len(lc.Warnings) != 1 {
		t.Error("no warning about a list of wildcards")
	}
	// the document is saved after it was read: it must not change
	doc := []byte("ADS.Example\n")
	parseBlocklist(&DNSBlocklist{}, doc)
	if string(doc) != "ADS.Example\n" {
		t.Error("the parser changed the document")
	}
}

// A label may hold a dot: it must not turn into a boundary.
func TestAskedOddNames(t *testing.T) {
	var s nameSet
	s.add([]byte("b.example"), blockSelf|blockBelow)
	s.done()
	if s.match(askName(`a\.b.example`)) >= 0 {
		t.Error("the dot in a label was taken for a boundary")
	}
	if s.match(askName(`\001x.b.example`)) != 1 {
		t.Error("a name below an entry, with odd bytes")
	}
	long := strings.Repeat("a.", 120) + "b.example"
	if a := askName(long); s.match(a) != 120 || a.suffix(120) != "b.example" {
		t.Error("a name of many labels")
	}
	if s.match(askName("")) >= 0 {
		t.Error("the root")
	}
}

// Against a plain map, with random names.
func TestNameSetAgainstMap(t *testing.T) {
	var s nameSet
	want := map[string]uint64{}
	for i := range 5000 {
		n := fmt.Sprintf("n%d.example", i*7%3000)
		bits := uint64(i%3 + 1)
		s.add([]byte(n), bits)
		want[n] |= bits
	}
	s.done()
	if len(s) != len(want) {
		t.Fatalf("%d entries, want %d", len(s), len(want))
	}
	for i := range 6000 {
		n := fmt.Sprintf("n%d.example", i)
		if got := s.match(askName(n)) >= 0; got != (want[n]&blockSelf != 0) {
			t.Errorf("%s: %v", n, got)
		}
		if got := s.match(askName("x."+n)) >= 0; got != (want[n]&blockBelow != 0) {
			t.Errorf("x.%s: %v", n, got)
		}
	}
}

// setBlockList puts a list "from a URL" into use.
func setBlockList(t *testing.T, name, body string) {
	t.Helper()
	lc, err := parseBlocklist(&DNSBlocklist{}, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	blockLists.change(func(m map[string]*blockSet) { m[name] = lc.Data.(*blockSet) })
	t.Cleanup(func() { blockLists.change(func(m map[string]*blockSet) { delete(m, name) }) })
}

// aliasUpstream has aliases: alias.example -> x.ads.example, svc.example (HTTPS), and an
// address for every other name.
func aliasUpstream(t *testing.T) (netip.AddrPort, func() int32) {
	up, n := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		r := &dnsMsg{}
		cn := func(a, b string) dnsRR {
			return dnsRR{Name: mustNameWire(a), Type: dnsTypeCNAME, Class: dnsClassIN, TTL: 300, Data: mustNameWire(b)}
		}
		name := q.qkey()
		if strings.HasPrefix(name, "alias") {
			r.Answer = []dnsRR{cn(name, "mid.example"), cn("mid.example", "x.ads.example")}
			name = "x.ads.example"
		}
		switch {
		case q.QType == dnsTypeA:
			r.Answer = append(r.Answer, aRR(name, 300, "198.51.100.7"))
		case q.QType == dnsTypeHTTPS && name == "svc.example":
			r.Answer = append(r.Answer, dnsRR{Name: mustNameWire(name), Type: dnsTypeHTTPS, Class: dnsClassIN, TTL: 300, Data: append([]byte{0, 0}, mustNameWire("cdn.ads.example")...)})
		default:
			r.Auth = []dnsRR{soaRR("example", 300, 300)}
		}
		return r
	})
	return up, n.Load
}

const dnsBlockRig = `interface eth1
 ip address 10.50.0.1/24
ip dns server
ip host nas 10.50.0.5
ip host www.ads.example 10.50.0.6
ip host local.alias.test cname y.ads.example
ip dns blocklist ADS
 url http://192.0.2.80/ads
ip dns blocklist GOOD
 domain good.ads.example
 domain alias-ok.example
ip dns filter F
 block ADS
 allow GOOD
`

func TestDNSBlockAnswers(t *testing.T) {
	setBlockList(t, "ADS", "ads.example\nlan\nnas.lan\n")
	up, asked := aliasUpstream(t)
	run := func(extra string) *DNSServer {
		d, _ := testDNSPlan(t, "ip name-server "+up.Addr().String()+"\n"+dnsBlockRig+extra)
		d.plan.Load().cfg.Upstreams = []string{up.String()}
		return d
	}
	d := run("")
	before := asked()
	a := ask(t, d, lanClient, "Banner.ADS.example", dnsTypeA)
	if a.rcode != rcodeNXDomain || a.aa || len(a.msg.Auth) != 1 || a.msg.Auth[0].TTL != 60 || nameKey(a.msg.Auth[0].Name) != "ads.example" {
		t.Errorf("blocked: %+v", a.msg)
	}
	if mn, ok := soaMinimum(a.msg.Auth[0]); !ok || mn != 60 {
		t.Errorf("SOA minimum %d", mn)
	}
	if asked() != before {
		t.Error("a blocked name was asked upstream")
	}
	if a := ask(t, d, lanClient, "other.example", dnsTypeA); len(a.answers) != 1 {
		t.Errorf("other name: %+v", a)
	}
	// the allow list wins, for the name and for what it is an alias of
	if a := ask(t, d, lanClient, "www.good.ads.example", dnsTypeA); len(a.answers) != 1 {
		t.Errorf("allowed name: %+v", a)
	}
	if a := ask(t, d, lanClient, "alias-ok.example", dnsTypeA); len(a.answers) != 3 {
		t.Errorf("allowed alias: %+v", a)
	}
	// aliases, from the server and from the cache
	for range 2 {
		if a := ask(t, d, lanClient, "alias.example", dnsTypeA); a.rcode != rcodeNXDomain || len(a.answers) != 0 {
			t.Errorf("alias of a blocked name: %+v", a)
		}
	}
	if a := ask(t, d, lanClient, "svc.example", dnsTypeHTTPS); a.rcode != rcodeNXDomain {
		t.Errorf("HTTPS alias: %+v", a)
	}
	// local names are never blocked, nor what the operator made an alias of a listed name
	for n, want := range map[string]string{"nas.lan": "10.50.0.5", "www.ads.example": "10.50.0.6"} {
		if a := ask(t, d, lanClient, n, dnsTypeA); len(a.answers) != 1 || a.answers[0] != want {
			t.Errorf("%s: %+v", n, a)
		}
	}
	if a := ask(t, d, lanClient, "local.alias.test", dnsTypeA); len(a.answers) != 2 {
		t.Errorf("local alias: %+v", a)
	}
	// the router's own lookups
	d.ownSnap.Store(&map[netip.Addr]bool{netip.MustParseAddr("10.50.0.1"): true})
	for _, from := range []string{"127.0.0.1", "::1", "10.50.0.1"} {
		if a := ask(t, d, dnsClient{Addr: netip.MustParseAddr(from)}, "x.ads.example", dnsTypeA); len(a.answers) != 1 {
			t.Errorf("router lookup from %s: %+v", from, a)
		}
	}
	// extended error
	q := decodeAnswer(t, d.Resolve(context.Background(), dnsQueryEDNS(1, "x.ads.example", dnsTypeA, 1232, true), lanClient))
	if o := q.msg.EDNS.Options; q.rcode != rcodeNXDomain || len(o) < 6 || binary.BigEndian.Uint16(o[4:]) != edeBlocked || !strings.Contains(string(o[6:]), "ADS") {
		t.Errorf("extended error %q", o)
	}

	st := blockStatus(&Config{DNS: d.plan.Load().cfg}, d, 10)
	if st.Blocked != 5 || st.Lists[0].Blocked != 5 || st.Filters[0].Blocked != 5 || st.Filters[0].Allowed != 1 || st.Top[0] != (DNSBlockTop{"alias.example", 2}) {
		t.Errorf("%+v", st)
	}

	for _, c := range []struct {
		conf  string
		qtype uint16
		want  []string
		auth  int
	}{
		{" answer null\n", dnsTypeA, []string{"0.0.0.0"}, 0},
		{" answer null\n", dnsTypeAAAA, []string{"::"}, 0},
		{" answer null\n", dnsTypeHTTPS, nil, 1},
		{" answer null\n", dnsTypeANY, []string{"0.0.0.0", "::"}, 0},
		{" answer address 192.0.2.99\n ttl 300\n", dnsTypeA, []string{"192.0.2.99"}, 0},
		{" answer address 192.0.2.99\n ttl 300\n", dnsTypeAAAA, nil, 1},
		{" answer address 2001:db8::99 192.0.2.99\n", dnsTypeAAAA, []string{"2001:db8::99"}, 0},
	} {
		a := ask(t, run(c.conf), lanClient, "x.ads.example", c.qtype)
		if a.rcode != 0 || !slices.Equal(a.answers, c.want) || len(a.msg.Auth) != c.auth || strings.Contains(c.conf, "300") && len(a.ttls) > 0 && a.ttls[0] != 300 {
			t.Errorf("%q type %d: %+v", c.conf, c.qtype, a)
		}
	}
	// router-lookups, but never the list's own server
	d = run(" router-lookups\nip dns blocklist T\n url http://lists.ads.example/x\n")
	lo := dnsClient{Addr: netip.MustParseAddr("127.0.0.1")}
	if a := ask(t, d, lo, "x.ads.example", dnsTypeA); a.rcode != rcodeNXDomain {
		t.Errorf("router-lookups: %+v", a)
	}
	if a := ask(t, d, lo, "lists.ads.example", dnsTypeA); len(a.answers) != 1 {
		t.Errorf("the server of a list is blocked for the router: %+v", a)
	}
	if a := ask(t, d, lanClient, "lists.ads.example", dnsTypeA); a.rcode != rcodeNXDomain {
		t.Errorf("the server of a list, for a client: %+v", a)
	}
}

func TestDNSBlockWhom(t *testing.T) {
	setBlockList(t, "ADS", "ads.example\n")
	up, _ := aliasUpstream(t)
	d, clk := testDNSPlan(t, `vrf definition red
ip access-list standard KIDS
 permit 10.50.0.128 0.0.0.127
ip dns server
ip dns name-list 1 permit \.corp\.example$
ip dns view corp
ip dns view-list V
 view corp 10
  restrict name-group 1
ip dns server view-group V
ip dns blocklist ADS
 url http://192.0.2.80/ads
ip dns blocklist MORE
 domain games.example
 domain corp.example
ip dns filter KIDS
 order 10
 restrict source access-group KIDS
 block ADS
 block MORE
ip dns filter CORP
 order 20
 restrict view corp
ip dns filter RED
 order 30
 restrict source vrf red
 block MORE
ip dns filter REST
 restrict source vrf default
 block ADS
`)
	d.plan.Load().cfg.Upstreams = []string{up.String()}
	kid, adult := dnsClient{Addr: netip.MustParseAddr("10.50.0.200")}, dnsClient{Addr: netip.MustParseAddr("10.50.0.20")}
	red := dnsClient{Addr: netip.MustParseAddr("10.50.0.20"), VRF: "red"}
	for _, c := range []struct {
		cl      dnsClient
		name    string
		blocked bool
	}{
		{kid, "x.ads.example", true}, {kid, "games.example", true}, {kid, "a.corp.example", true},
		{adult, "x.ads.example", true}, {adult, "games.example", false}, {adult, "a.corp.example", false},
		{red, "games.example", true}, {red, "x.ads.example", false},
	} {
		if a := ask(t, d, c.cl, c.name, dnsTypeA); (a.rcode == rcodeNXDomain) != c.blocked {
			t.Errorf("%s vrf %q asks %s: rcode %d", c.cl.Addr, c.cl.VRF, c.name, a.rcode)
		}
	}
	blocked := func(cl dnsClient) bool { return ask(t, d, cl, "x.ads.example", dnsTypeA).rcode == rcodeNXDomain }
	d.block.setPause("KIDS", clk.now().Add(5*time.Minute))
	if blocked(kid) || !blocked(adult) {
		t.Error("pause of one filter")
	}
	d.block.setPause("", clk.now().Add(time.Minute))
	if blocked(adult) {
		t.Error("pause of all")
	}
	clk.add(61 * time.Second)
	if !blocked(adult) || blocked(kid) {
		t.Error("the pause of all ended")
	}
	// a change of the configuration keeps the pause and the counters
	d.Reconfigure(d.plan.Load())
	if blocked(kid) || d.block.value(blockCounter{"filter", "REST", "blocked"}) == 0 {
		t.Error("reconfiguration")
	}
	d.block.setPause("", time.Time{})
	if !blocked(kid) {
		t.Error("resume")
	}
	// a list that was never loaded blocks nothing
	blockLists.change(func(m map[string]*blockSet) { delete(m, "ADS") })
	if blocked(adult) {
		t.Error("a missing list blocks")
	}
}

// A blocked name is not bogus, and does not reach the validator.
func TestDNSBlockWithDNSSEC(t *testing.T) {
	h := sharedHierarchy(t)
	var name string
	d, _, n := dnssecRig(t, nil, h)
	for _, x := range []string{"www.example.com", "www.secure.test", "www.example.test"} {
		if a := secQuery(t, d, x, dnsTypeA, true, false, false); a.ad {
			name = x
		}
	}
	if name == "" {
		t.Skip("no secure name found in the test hierarchy")
	}
	d, _, n = dnssecRig(t, func(c *DNSConfig) {
		c.Blocklists = []DNSBlocklist{{Name: "L", Domains: []string{name}}}
		c.Filters = []DNSFilter{{Name: "F", Block: []string{"L"}}}
	}, h)
	for _, cd := range []bool{false, true} {
		a := secQuery(t, d, name, dnsTypeA, true, cd, true)
		if a.rcode != rcodeNXDomain || a.ad || a.ede != edeBlocked || a.sigs != 0 {
			t.Errorf("cd %v: %+v", cd, a)
		}
	}
	if n.Load() != 0 || d.sec.bogus.Load() != 0 {
		t.Errorf("%d queries upstream, %d bogus", n.Load(), d.sec.bogus.Load())
	}
}

func TestDNSBlockDNS64(t *testing.T) {
	up, _ := aliasUpstream(t)
	d, _ := testDNSPlan(t, `ip dns server
ip dns dns64 prefix 64:ff9b::/96
ip dns blocklist L
 domain ads.example
ip dns filter F
 block L
`)
	d.plan.Load().cfg.Upstreams = []string{up.String()}
	if a := ask(t, d, lanClient, "ok.example", dnsTypeAAAA); len(a.answers) != 1 {
		t.Errorf("synthesis: %+v", a)
	}
	for _, n := range []string{"ads.example", "alias.example"} {
		if a := ask(t, d, lanClient, n, dnsTypeAAAA); a.rcode != rcodeNXDomain {
			t.Errorf("%s: %+v", n, a)
		}
	}
}

func TestDNSBlockTopBounded(t *testing.T) {
	var s dnsBlockState
	for range 50 {
		s.hit("F", "L", "often.example")
	}
	for i := range 3 * blockTopMax {
		s.hit("F", "L", fmt.Sprintf("n%d.example", i))
	}
	if len(s.top) > blockTopMax || s.top["often.example"] != 50 {
		t.Errorf("%d names, often %d", len(s.top), s.top["often.example"])
	}
	s.clear()
	if s.total.Load() != 0 || s.value(blockCounter{"filter", "F", "blocked"}) != 0 {
		t.Error("clear")
	}
}

// The lists of the engine: from the server, from the disk at the next start, and gone
// with the configuration.
func TestBlocklistFetchAndCopy(t *testing.T) {
	old, oldE := listCopyDir, blockEngine
	listCopyDir, blockEngine = t.TempDir(), newListEngine("dns", "dns blocklist")
	t.Cleanup(func() {
		listCopyDir, blockEngine = old, oldE
		blockLists.change(func(m map[string]*blockSet) { clear(m) })
	})
	s := newListServer(t)
	c, err := parseIOS("router-id 192.0.2.1\nip dns server\nip dns blocklist A\n url " + s.URL + "/list\nip dns blocklist B\n domain b.example\n")
	if err != nil {
		t.Fatal(err)
	}
	configureBlocklists(c)
	if blockLists.get("A") != nil {
		t.Fatal("a list from nowhere")
	}
	s.set("||ads.example^\n" + strings.Repeat("example.com##.banner\n", 500))
	blockEngine.fetch(context.Background(), blockEngine.st["A"])
	if st := blockEngine.status("A"); st.State != "ok" || st.Entries != 1 || st.Skipped != 500 {
		t.Errorf("%+v", st)
	}
	s.set("<html>\n")
	blockEngine.fetch(context.Background(), blockEngine.st["A"])
	if st := blockEngine.status("A"); st.State != "stale" || blockLists.get("A").matchNames(askName("ads.example")) < 0 {
		t.Errorf("a web page replaced the list: %+v", st)
	}
	blockEngine.stop()
	blockLists.change(func(m map[string]*blockSet) { clear(m) })
	blockEngine = newListEngine("dns", "dns blocklist")
	configureBlocklists(c)
	if blockLists.get("A").matchNames(askName("ads.example")) < 0 {
		t.Error("the saved copy is not used")
	}
	// another reading of the same document
	c.DNS.Blocklists[0].Match = "exact"
	configureBlocklists(c)
	if blockLists.get("A").matchNames(askName("x.ads.example")) >= 0 {
		t.Error("match exact not applied")
	}
	c.DNS.Blocklists = nil
	configureBlocklists(c)
	if blockLists.get("A") != nil || blocklistSpec(c) != nil {
		t.Error("a removed list stays in use")
	}
	cleanListFiles("dns", nil)
	if es, _ := os.ReadDir(listCopyDir); len(es) != 0 {
		t.Error("the copy stays")
	}
}

func TestShowDNSBlocklist(t *testing.T) {
	setBlockList(t, "ADS", "ads.example\n")
	e := newE2ERig(t, "router-id 192.0.2.1\n"+dnsBlockRig+" description home\n")
	d, _ := testDNSPlan(t, dnsBlockRig)
	d.now = time.Now
	e.r.dns = d
	ask(t, d, lanClient, "x.ads.example", dnsTypeA)
	out := &strings.Builder{}
	c := e.c
	c.out = out
	for cmd, want := range map[string][]string{
		"show ip dns blocklist":                         {"ADS", "domains", "F (allow)"},
		"show ip dns blocklist ADS":                     {"DNS blocklist ADS", "URL: http://192.0.2.80/ads", "Queries blocked: 1", "block in F"},
		"show ip dns filter":                            {"DNS filter F, order 100, for every client", "Queries: 1, blocked: 1", "Answer: nxdomain, ttl 60"},
		"show ip dns blocklist top":                     {"1 queries blocked", "x.ads.example"},
		"show ip dns blocklist lookup a.ads.example":    {"a.ads.example is in list ADS (entry ads.example)", "Filter F: blocked by list ADS"},
		"show ip dns blocklist lookup good.ads.example": {"Filter F: allowed by list GOOD (entry good.ads.example), otherwise blocked by list ADS"},
		"show ip dns blocklist lookup nas.lan":          {"local name", "in no blocklist"},
		"show ip dns blocklist lookup x.example":        {"Filter F: not listed"},
	} {
		wantLines(t, cliRun(t, c, out, cmd), want...)
	}
	wantLines(t, cliRun(t, c, out, "dns blocklist pause 5 filter F"), "Filter F lets every name through for 5 minutes.")
	wantLines(t, cliRun(t, c, out, "show ip dns blocklist"), "Filter F is paused")
	wantLines(t, cliRun(t, c, out, "dns blocklist resume filter F"), "Filter F blocks again.")
	wantLines(t, cliRun(t, c, out, "dns blocklist pause 5"), "Every filter lets every name through")
	wantLines(t, cliRun(t, c, out, "dns blocklist resume"), "Every filter blocks again.")
	wantLines(t, cliRun(t, c, out, "clear dns blocklist"), "Blocklist counters cleared.")
	wantLines(t, cliRun(t, c, out, "show ip dns blocklist top"), "0 queries blocked")
}

// ---------------------------------------------------------------------------
// memory and speed (docs/dns.md has the numbers)

func manyNames(n int) []byte {
	var b bytes.Buffer
	for i := range n {
		fmt.Fprintf(&b, "tracker-%x.ads%d.example%d.com\n", uint32(i)*2654435761, i%1000, i%50000)
	}
	return b.Bytes()
}

func TestBlocklistMemory(t *testing.T) {
	const n = 200000
	body := manyNames(n)
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	h0 := heap()
	lc, err := parseBlocklist(&DNSBlocklist{}, body)
	if err != nil || lc.Entries != n {
		t.Fatal(lc.Entries, err)
	}
	s := lc.Data.(*blockSet)
	per := float64(int64(heap()-h0)) / n
	t.Logf("%d names, %.1f bytes each in memory, %.1f in the document", len(s.Names), per, float64(len(body))/n)
	if cap(s.Names) > len(s.Names)*9/8 {
		t.Errorf("%d words for %d names", cap(s.Names), len(s.Names))
	}
	runtime.KeepAlive(body)
}

func BenchmarkBlocklistRead(b *testing.B) {
	body := manyNames(1000000)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		if _, err := parseBlocklist(&DNSBlocklist{}, body); err != nil {
			b.Fatal(err)
		}
	}
}

// One name held against a filter with three lists of a million names.
func BenchmarkBlocklistCheck(b *testing.B) {
	lc, _ := parseBlocklist(&DNSBlocklist{}, manyNames(1000000))
	set := lc.Data.(*blockSet)
	blockLists.change(func(m map[string]*blockSet) { m["b1"], m["b2"], m["b3"] = set, set, set })
	defer blockLists.change(func(m map[string]*blockSet) { clear(m) })
	f := &dnsFilter{cfg: &DNSFilter{}, block: []blockList{{name: "b1"}, {name: "b2"}, {name: "b3"}}}
	var names [][]byte
	for i := range 1024 {
		names = append(names, mustNameWire(fmt.Sprintf("www.host-%d.cdn.example.net", i)))
	}
	a := &asked{}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		a.prepare(names[i%len(names)])
		i++
		if f.check(a, nil).blocked() {
			b.Fatal("blocked")
		}
	}
}
