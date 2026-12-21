package main

import (
	"strings"
	"testing"
)

// The VyOS configuration's source NAT, written as "nat source rule" blocks.
const natRuleIOS = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
!
interface eth1
 ip address 10.100.100.1/24
!
nat source rule 120
 outbound-interface eth1
 protocol tcp_udp
 source address 10.100.100.0/24
 destination address 10.100.100.0/24
 translation address masquerade
!
nat source rule 10
 description masquerade to the Internet
 outbound-interface eth0
 translation address masquerade
!
nat source rule 5
 outbound-interface eth0
 destination address 192.0.2.0/24
 exclude
!
nat source rule 30
 outbound-interface eth0
 source address !10.100.0.0/16
 protocol udp
 destination port 53,123,1000-2000
 translation address 203.0.113.5-203.0.113.6
!
nat source rule 40
 translation address 203.0.113.9
 disable
`

func TestNATSourceRules(t *testing.T) {
	c, s := natRuleset(t, natRuleIOS)
	rules := c.Firewall.NATSourceRules
	if len(rules) != 5 || rules[0].Rule != 120 || rules[1].Description != "masquerade to the Internet" {
		t.Fatalf("%+v", rules)
	}
	// rule-number order, each with its own counter and comment
	want := []string{
		`oifname "eth0" ip daddr 192.0.2.0/24 counter accept comment "rule 5 exempt"`,
		`oifname "eth0" counter masquerade comment "rule 10 out"`,
		`oifname "eth0" ip saddr != 10.100.0.0/16 meta l4proto udp th dport { 53, 123, 1000-2000 } counter snat to 203.0.113.5-203.0.113.6 comment "rule 30 out"`,
		`oifname "eth1" ip saddr 10.100.100.0/24 ip daddr 10.100.100.0/24 meta l4proto { tcp, udp } counter masquerade comment "rule 120 out"`,
	}
	last := -1
	for _, w := range want {
		i := strings.Index(s, w)
		if i < 0 || i < last {
			t.Fatalf("missing or out of order: %s\n%s", w, s)
		}
		last = i
	}
	if strings.Contains(s, "rule 40") {
		t.Error("a disabled rule is in the ruleset")
	}
	// no inside or outside interfaces needed, and none made: no WAN zone, nothing dropped
	if len(c.Firewall.WAN) != 0 || len(c.Firewall.LAN) != 0 || strings.Contains(s, "ct status dnat") {
		t.Errorf("the rules changed the zones:\n%s", s)
	}

	// the configuration renders and reads back the same
	out := renderIOS(c)
	if !strings.Contains(out, "nat source rule 5\n outbound-interface eth0\n destination address 192.0.2.0/24\n exclude\n") ||
		strings.Index(out, "nat source rule 10\n") > strings.Index(out, "nat source rule 120\n") {
		t.Fatalf("render:\n%s", out)
	}
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	// VyOS spells the interface "outbound-interface name X"
	c3, err := parseIOS(strings.Replace(natRuleIOS, " outbound-interface eth1\n", " outbound-interface name eth1\n", 1))
	if err != nil || c3.Firewall.NATSourceRules[0].OutboundInterface != "eth1" {
		t.Fatal("outbound-interface name", err)
	}
}

// Rules come after static translations, which keep their address, and before the IOS
// dynamic statements.
func TestNATSourceRuleOrder(t *testing.T) {
	text := natInterfaces + `access-list 1 permit any
ip nat inside source static 10.0.0.20 203.0.113.20
ip nat inside source list 1 interface eth0 overload
nat source rule 10
 outbound-interface eth0
 translation address masquerade
`
	_, s := natRuleset(t, text)
	static, rule, list := strings.Index(s, `"static 1 out"`), strings.Index(s, `"rule 10 out"`), strings.Index(s, "jump list_1")
	if static < 0 || rule < 0 || list < 0 || !(static < rule && rule < list) {
		t.Fatalf("order static %d rule %d list %d:\n%s", static, rule, list, s)
	}
}

func TestNATSourceRuleErrors(t *testing.T) {
	for _, tc := range []struct{ rule, want string }{
		{" translation address masquerade\n exclude\n", "not both"},
		{" destination port 80\n translation address masquerade\n", "ports need protocol"},
		{" protocol icmp\n source port 80\n translation address masquerade\n", "ports need protocol"},
		{" protocol tcp\n destination port 70000\n translation address masquerade\n", `bad port "70000"`},
		{" protocol tcp\n destination port 90-80\n translation address masquerade\n", "bad port range"},
		{" source address 2001:db8::/32\n translation address masquerade\n", "bad source address"},
		{" translation address 203.0.113.9-203.0.113.1\n", "bad translation address"},
		{" translation address pppoe0\n", "bad translation address"},
	} {
		_, err := parseIOS("router-id 192.0.2.1\nnat source rule 7\n" + tc.rule)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nat source rule 7") {
			t.Errorf("%q: %v, want %q", tc.rule, err, tc.want)
		}
	}
	// a rule without a translation is accepted and does nothing, so it can be typed line by line
	c, s := natRuleset(t, "router-id 192.0.2.1\nnat source rule 7\n outbound-interface eth0\n")
	if strings.Contains(s, "rule 7") {
		t.Fatalf("an incomplete rule translates:\n%s", s)
	}
	if st := natStatistics(c, nil, nil); st.Statements[0].Statement != "nat source rule 7 (inactive: no translation address or exclude)" {
		t.Fatal(st.Statements[0].Statement)
	}
	// a protocol number of TCP or UDP takes ports, any service name in the table works
	if _, err := parseIOS("router-id 192.0.2.1\nnat source rule 7\n protocol 6\n destination port https,ssh\n translation address masquerade\n"); err != nil {
		t.Fatal(err)
	}
}

func TestNATSourceRuleStatistics(t *testing.T) {
	c, err := parseIOS(natRuleIOS)
	if err != nil {
		t.Fatal(err)
	}
	st := natStatistics(c, map[string]uint64{"rule 10 out": 4, "rule 5 exempt": 2}, nil)
	got := map[string]NATStatementStats{}
	for _, s := range st.Statements {
		got[s.ID] = s
	}
	if r := got["rule 10"]; r.Out != 4 || r.Statement != "nat source rule 10 (translation address masquerade)" {
		t.Fatalf("%+v", r)
	}
	if r := got["rule 5"]; r.Exempt != 2 || r.Statement != "nat source rule 5 (exclude)" {
		t.Fatalf("%+v", r)
	}
	// VPP leaves NAT to the kernel
	if why := vppFirewallConflict(c.Firewall); why != "NAT" {
		t.Fatalf("vpp reason %q", why)
	}
}

func TestNATSourceRuleConfigureTerminal(t *testing.T) {
	oldNft, oldIP := runNft, runIP
	runNft = func(string) error { return nil }
	runIP = func(...string) error { return nil }
	t.Cleanup(func() { runNft, runIP = oldNft, oldIP })
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.mustApply(t, "nat source rule 10", "outbound-interface eth0", "source address 10.0.0.0/8", "translation address masquerade", "end")
	c, err := parseIOS(e.r.runningIOS())
	if err != nil || len(c.Firewall.NATSourceRules) != 1 || c.Firewall.NATSourceRules[0].Source != "10.0.0.0/8" {
		t.Fatalf("%v %s", err, e.r.runningIOS())
	}
	e.mustApply(t, "nat source rule 10", "no source address 10.0.0.0/8", "end")
	if got := e.r.runningIOS(); strings.Contains(got, "source address") || !strings.Contains(got, "nat source rule 10") {
		t.Fatalf("no source address: %s", got)
	}
	e.mustApply(t, "no nat source rule 10", "end")
	if got := e.r.runningIOS(); strings.Contains(got, "nat source") {
		t.Fatalf("left over: %s", got)
	}
}
