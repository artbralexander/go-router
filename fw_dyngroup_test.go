package main

import (
	"reflect"
	"strings"
	"testing"
)

const dynGroupCfg = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
 ip access-group WAN-IN in
 ipv6 traffic-filter WAN6 in
!
object-group dynamic SCANNERS
 description probed telnet
!
ip access-list extended WAN-IN
 deny ip object-group SCANNERS any
 deny tcp any any eq 23 add-to-group SCANNERS timeout 3600
 permit tcp any any eq 22 add-to-group SCANNERS
 permit ip any any
!
ipv6 access-list WAN6
 deny ipv6 object-group SCANNERS any
 deny tcp any any eq 23 add-to-group SCANNERS timeout 60
 permit ipv6 any any
!
`

func TestDynamicObjectGroups(t *testing.T) {
	c, s := natRuleset(t, dynGroupCfg)
	mustContain(t, s,
		"set og4_SCANNERS {\n    type ipv4_addr;\n    flags dynamic,timeout;\n    size 65535;\n  }",
		"set og6_SCANNERS {\n    type ipv6_addr;\n    flags dynamic,timeout;",
		`ip saddr @og4_SCANNERS counter drop comment "ip WAN-IN seq 10"`,
		`tcp dport 23 update @og4_SCANNERS { ip saddr timeout 3600s } counter drop comment "ip WAN-IN seq 20"`,
		`tcp dport 22 update @og4_SCANNERS { ip saddr } counter accept comment "ip WAN-IN seq 30"`,
		`ip6 saddr @og6_SCANNERS counter drop`,
		`tcp dport 23 update @og6_SCANNERS { ip6 saddr timeout 60s } counter drop`)
	if strings.Count(s, "set og4_SCANNERS {") != 1 {
		t.Errorf("set declared more than once:\n%s", s)
	}
	text := renderIOS(c)
	wantLines(t, text, "object-group dynamic SCANNERS", " description probed telnet",
		" deny tcp any any eq 23 add-to-group SCANNERS timeout 3600", " permit tcp any any eq 22 add-to-group SCANNERS")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) || !reflect.DeepEqual(c.ObjectGroups, d.ObjectGroups) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}

	// such entries are decided by nftables for every packet
	prog, err := lookupACL(c.Firewall, "WAN-IN", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range prog.Rules[:3] {
		if r.XDPDefer == "" || r.perPacket() == "" || r.firewallOnly() == "" {
			t.Errorf("%s: XDPDefer %q perPacket %q firewallOnly %q", r.Text, r.XDPDefer, r.perPacket(), r.firewallOnly())
		}
	}
	for _, bad := range []string{
		// only a dynamic group takes addresses
		"object-group network N\n host 10.0.0.1\n!\nip access-list extended L\n permit ip any any add-to-group N\n",
		"ip access-list extended L\n permit ip any any add-to-group MISSING\n",
		// a timeout needs a group
		"object-group dynamic D\n!\nip access-list extended L\n permit ip any any add-to-group D timeout 0\n",
		// NAT cannot use them
		"interface eth0\n ip nat outside\n!\ninterface lan0\n ip nat inside\n!\nobject-group dynamic D\n!\nip access-list extended L\n permit ip object-group D any\n!\nip nat inside source list L interface eth0 overload\n",
		// nor nest them
		"object-group dynamic D\n!\nobject-group network N\n group-object D\n",
	} {
		if c, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			if _, err := compileRouterFirewall(c); err == nil {
				t.Errorf("accepted %q", bad)
			}
		}
	}
	c.ObjectGroups[0].Entries = []ObjEntry{{Address: "10.0.0.1"}}
	if _, err := c.objGroups(); err == nil {
		t.Error("a dynamic group with configured members was accepted")
	}
}

const dynListing = `{"nftables":[{"metainfo":{}},
{"set":{"family":"inet","name":"og4_SCANNERS","table":"bgprouter","type":"ipv4_addr","flags":["timeout","dynamic"],
 "elem":[{"elem":{"val":"198.51.100.7","timeout":3600,"expires":3000}},"198.51.100.9"]}},
{"set":{"family":"inet","name":"og6_SCANNERS","table":"bgprouter","type":"ipv6_addr","flags":["timeout","dynamic"],
 "elem":[{"elem":{"val":"2001:db8::7","timeout":60,"expires":12}}]}}]}`

// A reload keeps the learned members, with what is left of their timeouts.
func TestDynamicGroupsSurviveReload(t *testing.T) {
	c, s := natRuleset(t, dynGroupCfg)
	got := dynKeepMembers(s, c, dynParseSets([]byte(dynListing)))
	mustContain(t, got,
		"add element inet bgprouter og4_SCANNERS { 198.51.100.7 timeout 3000s, 198.51.100.9 }",
		"add element inet bgprouter og6_SCANNERS { 2001:db8::7 timeout 12s }")
	if !strings.HasPrefix(got, s) {
		t.Error("the ruleset itself changed")
	}
	// a group no longer configured is not restored
	c2, s2 := natRuleset(t, "router-id 192.0.2.1\nip access-list extended L\n permit ip any any\n!\n")
	if dynKeepMembers(s2, c2, dynParseSets([]byte(dynListing))) != s2 {
		t.Error("restored members of a removed group")
	}
}

func TestCLIDynamicObjectGroups(t *testing.T) {
	old, oldNft := nftListTable, runNft
	nftListTable = func() ([]byte, error) { return []byte(dynListing), nil }
	var ran []string
	runNft = func(s string) error { ran = append(ran, s); return nil }
	defer func() { nftListTable, runNft = old, oldNft }()
	e := newE2ERig(t, dynGroupCfg)
	got := cliRun(t, e.c, e.out, "show object-group SCANNERS")
	wantLines(t, got, "Dynamic object group SCANNERS", " Description probed telnet",
		" 198.51.100.7 (expires in 3000 s of 3600)", " 198.51.100.9", " 2001:db8::7 (expires in 12 s of 60)", " 3 learned members")
	got = cliRun(t, e.c, e.out, "clear object-group SCANNERS 198.51.100.9")
	wantLines(t, got, "1 addresses removed from SCANNERS")
	if len(ran) != 1 || ran[0] != "delete element inet bgprouter og4_SCANNERS { 198.51.100.9 }\n" {
		t.Errorf("ran %q", ran)
	}
	ran = nil
	got = cliRun(t, e.c, e.out, "clear object-group SCANNERS")
	wantLines(t, got, "3 addresses removed from SCANNERS")
	if len(ran) != 1 || !strings.Contains(ran[0], "flush set inet bgprouter og4_SCANNERS\nflush set inet bgprouter og6_SCANNERS") {
		t.Errorf("ran %q", ran)
	}
	if got := cliRun(t, e.c, e.out, "clear object-group NOPE"); !strings.Contains(got, "not a configured dynamic group") {
		t.Errorf("unknown group: %s", got)
	}
}
