package main

import (
	"math/rand"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const aclxIOS = `router-id 1.1.1.1
object-group service TWO
 tcp eq 80
 tcp eq 443
ip access-list logging interval 500
ip access-list extended LIMITS
 10 permit tcp any host 10.0.0.2 eq 22 connection-limit 3 per-source
 20 permit tcp any host 10.0.0.2 eq 80 rate-limit 10 second burst 20 per-source log WEB
 30 permit udp any any eq 53 rate-limit 100 minute
 40 permit tcp any any eq 25 connection-limit 50
 50 permit object-group TWO any any rate-limit 5 second
 60 deny ip any any log
ipv6 access-list EXT
 deny ipv6 any any routing-type 0
 deny ipv6 any any hbh
 deny tcp any any eq 23 dest-option
 permit ipv6 any any routing rate-limit 7 second per-source
 permit ipv6 any any
interface eth0
 ip access-group LIMITS in
 ipv6 traffic-filter EXT in
`

func TestACLXRoundTrip(t *testing.T) {
	c := aclConfig(t, aclxIOS)
	f := c.Firewall
	if f.ACLLogInterval != 500 {
		t.Errorf("log interval %d", f.ACLLogInterval)
	}
	e := f.ExtAccessLists[0].Entries
	if *e[0].ConnLimit != (ACLConnLimit{3, true}) || *e[1].RateLimit != (ACLRateLimit{10, "second", 20, true}) || e[1].LogCookie != "WEB" ||
		*e[2].RateLimit != (ACLRateLimit{100, "minute", 0, false}) || *e[3].ConnLimit != (ACLConnLimit{50, false}) {
		t.Fatalf("entries %+v", e)
	}
	v6 := f.IPv6AccessLists[0].Entries
	if *v6[0].RoutingType != 0 || !v6[1].HopByHop || !v6[2].DestOption || !v6[3].Routing || v6[3].RateLimit == nil {
		t.Fatalf("ipv6 entries %+v", v6)
	}
	out := renderIOS(c)
	wantLines(t, out, "ip access-list logging interval 500",
		" 10 permit tcp any host 10.0.0.2 eq 22 connection-limit 3 per-source",
		" 20 permit tcp any host 10.0.0.2 eq 80 rate-limit 10 second burst 20 per-source log WEB",
		" 30 permit udp any any eq 53 rate-limit 100 minute", " deny ipv6 any any routing-type 0", " deny ipv6 any any hbh",
		" deny tcp any any eq 23 dest-option", " permit ipv6 any any routing rate-limit 7 second per-source")
	d, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !reflect.DeepEqual(c, d) {
		t.Errorf("round trip differs:\n%s\n%s", out, renderIOS(d))
	}
}

func TestACLXNftables(t *testing.T) {
	c := aclConfig(t, aclxIOS)
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, s,
		"set cls4_LIMITS_10 { type ipv4_addr; flags dynamic; size 65535; }",
		"set rls4_LIMITS_20 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }",
		"limit rl4_LIMITS_30 { rate 100/minute; }",
		"set rls6_EXT_40 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65535; }",
		`ip daddr 10.0.0.2 tcp dport 22 add @cls4_LIMITS_10 { ip saddr ct count 3 } counter accept comment "ip LIMITS seq 10"`,
		// the log line is a rule of its own, rate-limited, without the entry's limit
		`ip daddr 10.0.0.2 tcp dport 80 limit rate 2/second log prefix "WEB: "`+"\n",
		`ip daddr 10.0.0.2 tcp dport 80 update @rls4_LIMITS_20 { ip saddr limit rate 10/second burst 20 packets } counter accept comment "ip LIMITS seq 20"`,
		`udp dport 53 limit name "rl4_LIMITS_30" counter accept comment "ip LIMITS seq 30"`,
		`tcp dport 25 ct count 50 counter accept comment "ip LIMITS seq 40"`,
		`tcp dport 80 limit name "rl4_LIMITS_50" counter accept comment "ip LIMITS seq 50"`,
		`tcp dport 443 limit name "rl4_LIMITS_50" counter accept comment "ip LIMITS seq 50/2"`,
		`rt type 0 counter drop comment "ipv6 EXT seq 10"`,
		`exthdr hbh exists counter drop comment "ipv6 EXT seq 20"`,
		`tcp dport 23 exthdr dst exists counter drop comment "ipv6 EXT seq 30"`,
		`exthdr rt exists update @rls6_EXT_40 { ip6 saddr limit rate 7/second } counter accept comment "ipv6 EXT seq 40"`)
	// every limited or extension-header entry is left to nftables by XDP, and keeps the
	// interface out of the flowtable
	pol, _ := buildFWPolicy(c.Firewall, nil)
	for _, v6 := range []bool{false, true} {
		for _, r := range pol.binding("eth0", false, v6).Prog.Rules {
			if (r.Rate != nil || r.Conn != nil || r.ExtHdr != 0) && (r.XDPDefer == "" || r.perPacket() == "") {
				t.Errorf("%s not deferred", r.Text)
			}
		}
	}
	if why := ftIneligible("eth0", pol, nil, true); why == "" {
		t.Error("an interface with limited entries can join the flowtable")
	}
}

func TestACLXEval(t *testing.T) {
	c := aclConfig(t, aclxIOS)
	pol, err := buildFWPolicy(c.Firewall, nil)
	if err != nil {
		t.Fatal(err)
	}
	v4, v6 := pol.binding("eth0", false, false).Prog, pol.binding("eth0", false, true).Prog
	seq := func(p *aclProg, k aclPkt) int {
		i, _ := p.eval(k)
		if i >= len(p.Rules) {
			return -1
		}
		return p.Rules[i].Seq
	}
	ssh := aclPkt{Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("10.0.0.2"), Proto: 6, SPort: 1000, DPort: 22, ICMPType: -1, ICMPCode: -1, RTType: -1}
	if seq(v4, ssh) != 10 {
		t.Error("under the limit, the limited entry permits")
	}
	ssh.OverLimit = true
	if seq(v4, ssh) != 60 {
		t.Error("over the limit, the packet falls through to the next matching entry")
	}
	p6 := aclPkt{V6: true, Src: netip.MustParseAddr("2001:db8::1"), Dst: netip.MustParseAddr("2001:db8::2"), Proto: 17, SPort: 1, DPort: 2, ICMPType: -1, ICMPCode: -1, RTType: -1}
	for _, x := range []struct {
		hdr  uint8
		rt   int
		want int
	}{{0, -1, 50}, {extHdrRT, 0, 10}, {extHdrRT, 2, 40}, {extHdrHBH, -1, 20}, {extHdrDst, -1, 50}, {extHdrHBH | extHdrRT, 0, 10}} {
		k := p6
		k.ExtHdr, k.RTType = x.hdr, x.rt
		if got := seq(v6, k); got != x.want {
			t.Errorf("headers %b type %d: entry %d, want %d", x.hdr, x.rt, got, x.want)
		}
	}
	k := p6
	k.Proto, k.DPort, k.ExtHdr = 6, 23, extHdrDst
	if seq(v6, k) != 30 {
		t.Error("tcp 23 with a destination options header")
	}
}

func TestACLXErrors(t *testing.T) {
	for _, x := range []struct{ text, want string }{
		{"ip access-list extended A\n deny tcp any any rate-limit 5 second", "permit entries"},
		{"ip access-list extended A\n permit tcp any any rate-limit 0 second", "Invalid input"},
		{"ip access-list extended A\n permit tcp any any rate-limit 5 hour", "Invalid input"},
		{"ip access-list extended A\n permit tcp any any connection-limit 2000000", "Invalid input"},
		{"ip access-list extended A\n permit ip any any hbh", "Invalid input"},
		{"ipv6 access-list A\n permit ipv6 any any routing routing-type 2", "not both"},
		{"ipv6 access-list A\n permit ipv6 any any routing-type 300", "Invalid input"},
		{"ip access-list logging interval 0", "Invalid input"},
		{"object-group service TWO\n tcp eq 80\n tcp eq 443\nip access-list extended A\n permit object-group TWO any any connection-limit 5\n" +
			"interface eth0\n ip access-group A in", "connection-limit without per-source"},
	} {
		c, err := parseIOS("router-id 1.1.1.1\n" + x.text + "\n")
		if err == nil {
			_, err = compileRouterFirewall(c)
		}
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v, want %q", x.text, err, x.want)
		}
	}
	// the values the grammar bounds are checked again for JSON configurations
	for _, e := range []ACE{
		{Action: "permit", RateLimit: &ACLRateLimit{Rate: 0, Unit: "second"}},
		{Action: "permit", RateLimit: &ACLRateLimit{Rate: 1, Unit: "hour"}},
		{Action: "permit", ConnLimit: &ACLConnLimit{Max: 2000000}},
		{Action: "permit", HopByHop: true},
	} {
		if _, err := aceRule(e, false); err == nil {
			t.Errorf("%+v accepted", e)
		}
	}
	bad := 256
	if _, err := aceRule(ACE{Action: "permit", RoutingType: &bad}, true); err == nil {
		t.Error("routing type 256 accepted")
	}
	// only the firewall honours limits: NAT, policy routing and QoS reject them
	for _, use := range []string{
		"interface eth1\n ip nat inside\ninterface eth0\n ip nat outside\nip nat inside source list A interface eth0 overload",
		"route-map PBR permit 10\n match ip address A\n set ip next-hop 192.0.2.9\ninterface eth1\n ip address 192.0.2.1/24\n ip policy route-map PBR",
	} {
		c, err := parseIOS("router-id 1.1.1.1\nip access-list extended A\n permit ip any any rate-limit 5 second\n" + use + "\n")
		if err == nil {
			_, err = compileRouterFirewall(c)
			if err == nil {
				_, err = compilePBR(c)
			}
		}
		if err == nil || !strings.Contains(err.Error(), "only interface access groups") {
			t.Errorf("%q: %v", use, err)
		}
	}
}

func TestACLLogLimit(t *testing.T) {
	for ms, want := range map[int]string{0: "", 100: "10/second", 1000: "1/second", 1500: "40/minute", 7000: "514/hour", 3600000: "1/hour"} {
		if got := aclLogLimit(ms); got != want {
			t.Errorf("%d ms: %q, want %q", ms, got, want)
		}
	}
}

// TestXDPNeverDropsWhatALimitedEntryPermits: limited and extension-header entries
// are deferred, so XDP drops only what the list denies whether or not the packet is
// over the limit.
func TestXDPNeverDropsWhatALimitedEntryPermits(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(7))
	for round := range 30 {
		progs := [2]*aclProg{}
		for f, v6 := range []bool{false, true} {
			p := &aclProg{Name: "R", V6: v6}
			for i := range 20 {
				e := randACE(r, v6)
				e.Sequence = (i + 1) * 10
				switch r.Intn(5) {
				case 0:
					e.Action = "permit"
					e.RateLimit = &ACLRateLimit{Rate: 5, Unit: "second", PerSource: r.Intn(2) == 0}
				case 1:
					e.Action = "permit"
					e.ConnLimit = &ACLConnLimit{Max: 3, PerSource: true}
				case 2:
					if v6 {
						e.HopByHop = true
					}
				}
				rule, err := aceRule(e, v6)
				if err != nil {
					t.Fatal(err)
				}
				p.Rules = append(p.Rules, rule)
			}
			progs[f] = p
		}
		tb, err := buildXDPTables(progs[0], progs[1])
		if err != nil {
			t.Fatal(err)
		}
		x, err := newVMXDP(tb)
		if err != nil {
			t.Fatal(err)
		}
		for range 200 {
			v6 := r.Intn(2) == 0
			k := randPkt(r, v6)
			prog := progs[map[bool]int{false: 0, true: 1}[v6]]
			got, err := x.run(buildFrame(k, pktOpt{}))
			if err != nil {
				t.Fatal(err)
			}
			for _, over := range []bool{false, true} {
				k.OverLimit = over
				if _, permit := prog.eval(k); got == xdpDrop && permit {
					t.Fatalf("round %d %+v: XDP drops a packet the list permits", round, k)
				}
			}
		}
	}
}

func TestExplainExtHeaders(t *testing.T) {
	c := aclConfig(t, aclxIOS)
	q := url.Values{"in": {"eth0"}, "out": {"eth1"}, "proto": {"udp"}, "src": {"2001:db8::1"}, "dst": {"2001:db8::2"}, "dport": {"53"},
		"routing-type": {"0"}}
	k, _, err := explainRequest(q)
	if err != nil {
		t.Fatal(err)
	}
	x, err := explainFirewall(c, k)
	if err != nil {
		t.Fatal(err)
	}
	if x.Verdict != "drop" || !strings.Contains(x.Steps[len(x.Steps)-1].Rule, "routing-type 0") {
		t.Errorf("%+v", x)
	}
	q = url.Values{"in": {"eth0"}, "out": {"eth1"}, "proto": {"tcp"}, "src": {"192.0.2.1"}, "dst": {"10.0.0.2"}, "dport": {"22"}}
	k, _, _ = explainRequest(q)
	x, _ = explainFirewall(c, k)
	if x.Verdict != "accept" || !strings.Contains(x.Steps[0].Rule, "within its limit") {
		t.Errorf("%+v", x)
	}
	q.Set("over-limit", "1")
	k, _, _ = explainRequest(q)
	x, _ = explainFirewall(c, k)
	if x.Verdict != "drop" || !strings.Contains(x.Steps[0].Rule, "60 deny") {
		t.Errorf("over the limit: %+v", x)
	}
	if _, _, err := explainRequest(url.Values{"in": {"eth0"}, "proto": {"tcp"}, "src": {"192.0.2.1"}, "dst": {"10.0.0.2"}, "ext-header": {"hbh"}}); err == nil {
		t.Error("extension headers on an IPv4 packet")
	}
}

// As on IOS, "no ENTRY" removes a numbered access-list entry; found by the fwaccel lab,
// whose revocation checks removed nothing once entries were rendered with numbers.
func TestNoACERemovesNumberedEntry(t *testing.T) {
	oldNft, oldIP := runNft, runIP
	runNft = func(string) error { return nil }
	runIP = func(...string) error { return nil }
	t.Cleanup(func() { runNft, runIP = oldNft, oldIP })
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.mustApply(t, "ip access-list extended WAN-IN", "permit tcp any eq 9100 any", "deny tcp any any eq 2222 log",
		"permit tcp any eq 9100 any log", "exit",
		"ipv6 access-list W6", "permit tcp any any eq 80", "permit ipv6 any any", "exit", "end")
	e.mustApply(t, "ip access-list extended WAN-IN", "no permit tcp any eq 9100 any", "no deny tcp any any eq 2222 log", "exit",
		"ipv6 access-list W6", "no permit tcp any any eq 80", "exit", "end")
	got := e.r.runningIOS()
	for _, gone := range []string{"permit tcp any eq 9100 any\n", "eq 2222", "eq 80"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q left:\n%s", gone, got)
		}
	}
	// only the exact entry: the one with log stays
	for _, kept := range []string{"permit tcp any eq 9100 any log", "permit ipv6 any any"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q removed:\n%s", kept, got)
		}
	}
}
