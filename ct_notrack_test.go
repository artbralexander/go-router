package main

import (
	"reflect"
	"strings"
	"testing"
)

const ctExcludeCfg = `router-id 192.0.2.1
object-group network RESOLVERS
 host 192.0.2.53
!
ip access-list extended NOTRACK
 deny udp any host 10.0.0.9 eq 53
 permit udp any object-group RESOLVERS eq 53
 permit udp object-group RESOLVERS eq 53 any
!
ipv6 access-list NOTRACK6
 permit udp any any eq 4789
!
ip conntrack exclude access-list NOTRACK
ipv6 conntrack exclude access-list NOTRACK6
`

// Exclusion lists become notrack chains in prerouting and output, before
// connection tracking; deny entries leave packets tracked.
func TestConntrackExclude(t *testing.T) {
	c, s := natRuleset(t, ctExcludeCfg)
	mustContain(t, s,
		"chain ct_exclude_pre {\n    type filter hook prerouting priority raw - 10; policy accept;\n    meta nfproto ipv4 jump ctx0\n    meta nfproto ipv6 jump ctx1\n  }",
		"chain ct_exclude_out {\n    type filter hook output priority raw - 10; policy accept;",
		`ip daddr 10.0.0.9 udp dport 53 counter return comment "ctx ip NOTRACK seq 10"`,
		`ip daddr @og4_RESOLVERS udp dport 53 counter notrack return comment "ctx ip NOTRACK seq 20"`,
		`ip saddr @og4_RESOLVERS udp sport 53 counter notrack return comment "ctx ip NOTRACK seq 30"`,
		`udp dport 4789 counter notrack return comment "ctx ipv6 NOTRACK6 seq 10"`,
		"set og4_RESOLVERS {")
	// the implicit neighbour discovery entries of IPv6 lists stay tracked
	mustNotContain(t, s, "ctx ipv6 NOTRACK6 nd")
	if strings.Count(s, "set og4_RESOLVERS {") != 1 {
		t.Error("the group's set is declared more than once")
	}
	text := renderIOS(c)
	wantLines(t, text, "ip conntrack exclude access-list NOTRACK", "ipv6 conntrack exclude access-list NOTRACK6")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	// nothing is excluded until configured
	_, s = natRuleset(t, strings.ReplaceAll(strings.ReplaceAll(ctExcludeCfg, "ip conntrack exclude", "!"), "ipv6 conntrack exclude", "!"))
	mustNotContain(t, s, "notrack", "ct_exclude")

	for _, bad := range []string{
		"ip conntrack exclude access-list MISSING\n",
		"ip access-list extended L\n permit tcp any any rate-limit 5 second\n!\nip conntrack exclude access-list L\n",
		"ip access-list extended L\n permit tcp any any connection-limit 5\n!\nip conntrack exclude access-list L\n",
		"ip access-list extended L\n permit ip any any mac-source 02:00:00:00:00:01\n!\nip conntrack exclude access-list L\n",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCLIConntrackExclude(t *testing.T) {
	old := nftListTable
	nftListTable = func() ([]byte, error) {
		return []byte(`{"nftables":[{"rule":{"chain":"ctx0","comment":"ctx ip NOTRACK seq 20","expr":[{"counter":{"packets":5,"bytes":500}}]}}]}`), nil
	}
	defer func() { nftListTable = old }()
	oldC := fwCounters
	fwCounters = &fwCounterState{base: map[string]fwCount{}}
	defer func() { fwCounters = oldC }()
	e := newE2ERig(t, ctExcludeCfg)
	got := cliRun(t, e.c, e.out, "show conntrack exclude")
	wantLines(t, got, "IP access list NOTRACK:",
		"    10 deny udp any host 10.0.0.9 eq 53 (0 matches, tracked)",
		"    20 permit udp any object-group RESOLVERS eq 53 (5 matches, not tracked)",
		"IPv6 access list NOTRACK6:")
	e2 := newE2ERig(t, "router-id 192.0.2.1\n")
	if got := cliRun(t, e2.c, e2.out, "show conntrack exclude"); !strings.Contains(got, "No connection tracking exclusions") {
		t.Errorf("without exclusions: %s", got)
	}
}
