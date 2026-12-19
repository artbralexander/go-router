package main

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Two VRFs with the same inside subnet behind one outside interface, next to a
// global inside interface.
const natVRFConfig = `router-id 192.0.2.1
vrf definition red
!
vrf definition blue
!
interface eth0
 ip address 203.0.113.2/24
 ip nat outside
!
interface lan0
 ip address 10.0.0.1/24
 ip nat inside
!
interface red0
 vrf forwarding red
 ip address 10.1.0.1/24
 ip nat inside
!
interface blue0
 vrf forwarding blue
 ip address 10.1.0.1/24
 ip nat inside
!
access-list 1 permit 10.1.0.0 0.0.0.255
access-list 2 permit 10.0.0.0 0.0.0.255
ip nat inside source list 2 interface eth0 overload
ip nat inside source list 1 interface eth0 vrf red overload
ip nat inside source list 1 interface eth0 vrf blue overload
ip nat inside source static 10.1.0.5 203.0.113.50 vrf red
ip nat inside source static tcp 10.1.0.2 80 203.0.113.51 8080 vrf blue extendable
ip nat inside source static tcp 10.1.0.2 8081 interface eth0 8081 vrf red range 8090
`

func TestNATVRFGrammar(t *testing.T) {
	c, err := parseIOS(natVRFConfig)
	if err != nil {
		t.Fatal(err)
	}
	f := c.Firewall
	want := []SourceNAT{{List: "2", Interface: "eth0"}, {List: "1", Interface: "eth0", VRF: "red"}, {List: "1", Interface: "eth0", VRF: "blue"}}
	if !reflect.DeepEqual(f.SourceNAT, want) {
		t.Errorf("source nat %+v", f.SourceNAT)
	}
	wantPF := []StaticNAT{{To: "10.1.0.5", Glob: "203.0.113.50", VRF: "red"},
		{Proto: "tcp", To: "10.1.0.2:80", Glob: "203.0.113.51", DPort: 8080, VRF: "blue"},
		{Proto: "tcp", To: "10.1.0.2:8081", In: "eth0", DPort: 8081, PortEnd: 8090, VRF: "red"}}
	if !reflect.DeepEqual(f.PortForwards, wantPF) {
		t.Errorf("static %+v", f.PortForwards)
	}
	text := renderIOS(c)
	wantLines(t, text, "ip nat inside source list 1 interface eth0 vrf red overload", "ip nat inside source list 1 interface eth0 vrf blue overload",
		"ip nat inside source list 2 interface eth0 overload", "ip nat inside source static 10.1.0.5 203.0.113.50 vrf red",
		"ip nat inside source static tcp 10.1.0.2 80 203.0.113.51 8080 vrf blue",
		"ip nat inside source static tcp 10.1.0.2 8081 interface eth0 8081 vrf red range 8090")
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.Firewall.SourceNAT, d.Firewall.SourceNAT) || !reflect.DeepEqual(c.Firewall.PortForwards, d.Firewall.PortForwards) {
		t.Errorf("round trip:\n%s", text)
	}
	// the same list and VRF again replaces the statement; another VRF adds one
	e, err := parseIOS(natVRFConfig + "ip nat inside source list 1 pool P vrf red overload\nip nat pool P 203.0.113.60 203.0.113.61 prefix-length 24\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Firewall.SourceNAT) != 3 || e.Firewall.SourceNAT[2].Pool != "P" || e.Firewall.SourceNAT[2].VRF != "red" {
		t.Errorf("%+v", e.Firewall.SourceNAT)
	}
	// a statement in a VRF names the VRF in "show ip nat statistics"
	if got := natStatementText(f, "list 2"); got != "ip nat inside source list 1 interface eth0 vrf red overload" {
		t.Error(got)
	}
}

func TestNATVRFRuleset(t *testing.T) {
	_, s := natRuleset(t, natVRFConfig)
	mustContain(t, s,
		// zones: static translations first, then everything from the inside interfaces
		"chain zones {\n    type filter hook prerouting priority raw; policy accept;",
		`iifname { "eth0" } ip daddr 203.0.113.50 ct reply zone set 1001`,
		`iifname { "red0" } ip saddr 10.1.0.5 fib daddr oifname { "eth0" } ct zone set 1001`,
		`iifname { "eth0" } ip daddr 203.0.113.51 tcp dport 8080 ct reply zone set 1002`,
		`iifname { "blue0" } ip saddr 10.1.0.2 tcp sport 80 fib daddr oifname { "eth0" } ct zone set 1002`,
		`iifname "eth0" tcp dport 8081-8090 ct reply zone set 1001`,
		`iifname { "red0" } ct original zone set 1001`,
		`iifname { "blue0" } ct original zone set 1002`,
		// packets from the outside are routed in the VRF's table
		"chain vrf_routing {\n    type filter hook prerouting priority mangle; policy accept;",
		`iifname { "eth0" } ct original zone 1001 meta mark set meta mark and 0xf7ff0000 or 0x80003e9`,
		`iifname { "eth0" } ct reply zone 1002 meta mark set meta mark and 0xf7ff0000 or 0x80003ea`,
		// translation
		`ct original zone 1001 oifname "eth0" jump list_2`,
		`ct original zone 1002 oifname "eth0" jump list_3`,
		`iifname { "eth0" } ip daddr 203.0.113.50 counter dnat to 10.1.0.5 comment "static 1 in"`,
		`ct original zone 1001 oifname { "eth0" } ip saddr 10.1.0.5 counter snat to 203.0.113.50 comment "static 1 out"`,
		`ct original zone 1002 oifname { "eth0" } ip saddr 10.1.0.2 tcp sport 80 counter snat to 203.0.113.51:8080 comment "static 2 out"`,
		`ct original zone 1001 oifname "eth0" ip saddr 10.1.0.2 tcp sport 8081-8090 counter masquerade comment "static 3 out"`,
		// the global statement is unchanged
		`iifname { "lan0", "red0", "blue0" } oifname "eth0" jump list_1`)
	zones := strings.Index(s, "ct original zone set")
	if i := strings.Index(s, "ct zone set"); i < 0 || i > zones {
		t.Error("the zone rules of static translations must come first")
	}
	vrf := strings.Index(s, `ct original zone 1001 oifname "eth0" jump list_2`)
	global := strings.Index(s, `ct mark and 0x20000000 != 0 oifname "eth0" jump list_1`)
	if global >= 0 && global < vrf {
		t.Error("a global statement translates VRF hosts before their own statement")
	}
	if strings.Contains(s, `ip daddr 203.0.113.50 counter dnat to 10.1.0.5 comment "static 1 hairpin"`) {
		t.Error("hairpin for a VRF translation")
	}

	// without VRF statements the ruleset has neither chain
	_, plain := natRuleset(t, natInterfaces+natStatements)
	mustNotContain(t, plain, "chain zones", "chain vrf_routing", "zone set")
}

func TestNATVRFErrors(t *testing.T) {
	for _, bad := range []string{
		"ip nat inside source list 1 interface eth0 vrf green overload",
		"ip nat inside source static 10.1.0.6 203.0.113.52 vrf green",
	} {
		// the configuration is refused
		if _, err := parseIOS(natVRFConfig + bad + "\n"); err == nil || !strings.Contains(err.Error(), "vrf green is not configured") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	c, err := parseIOS(natVRFConfig)
	if err != nil {
		t.Fatal(err)
	}
	c.VRFs[0].Table = 70000
	if _, err := compileRouterFirewall(c); err == nil || !strings.Contains(err.Error(), "1-65535") {
		t.Errorf("table 70000: %v", err)
	}
	// a static translation needs its outside interface in the global table
	c, err = parseIOS(natVRFConfig + "interface eth0\n vrf forwarding blue\n ip address 203.0.113.2/24\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileRouterFirewall(c); err == nil || !strings.Contains(err.Error(), "must be in the global table") {
		t.Errorf("outside interface in a VRF: %v", err)
	}
	// a VRF without inside interfaces: the statement does nothing yet
	c, err = parseIOS(strings.Replace(natVRFConfig, "interface blue0\n vrf forwarding blue\n ip address 10.1.0.1/24\n ip nat inside\n", "interface blue0\n vrf forwarding blue\n ip address 10.1.0.1/24\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	mustNotContain(t, s, "zone set 1002", "jump list_3")
	if got := natVRFTables(c); !slices.Equal(got, []uint32{1001}) {
		t.Errorf("tables %v", got)
	}
}

func TestNATVRFRules(t *testing.T) {
	var cmds []string
	old := runIP
	t.Cleanup(func() { runIP = old; natVRFRuleState.synced, natVRFRuleState.tables = false, nil })
	installed := 2 // rules a previous run left
	runIP = func(a ...string) error {
		cmds = append(cmds, strings.Join(a, " "))
		if a[2] == "del" {
			if installed == 0 {
				return errors.New("RTNETLINK answers: No such file or directory")
			}
			installed--
		}
		return nil
	}
	natVRFRuleState.synced, natVRFRuleState.tables = false, nil
	c, err := parseIOS(natVRFConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileRouterFirewall(c); err != nil {
		t.Fatal(err)
	}
	syncNATVRFRules(c)
	want := []string{"-4 rule del pref 990", "-4 rule del pref 990", "-4 rule del pref 990",
		"-4 rule add pref 990 fwmark 0x80003e9/0x800ffff lookup 1001", "-4 rule add pref 990 fwmark 0x80003ea/0x800ffff lookup 1002"}
	if !slices.Equal(cmds, want) {
		t.Errorf("first sync %q", cmds)
	}
	installed = 2
	cmds = nil
	syncNATVRFRules(c)
	if len(cmds) != 0 {
		t.Errorf("unchanged configuration ran %q", cmds)
	}
	// without NAT the rules go
	c.Firewall = nil
	syncNATVRFRules(c)
	if !slices.Equal(cmds, []string{"-4 rule del pref 990", "-4 rule del pref 990", "-4 rule del pref 990"}) {
		t.Errorf("removal %q", cmds)
	}
}

// natVRFSamples are connections of the VRF configuration: the same inside
// host in red and blue, a global one, and a static translation of red opened
// from the outside.
func natVRFSamples() []CTEntry {
	specs := []ctMsgSpec{
		{family: 2, proto: 6, orig: tup("10.1.0.2", 40000, "198.51.100.7", 443), reply: tup("198.51.100.7", 443, "203.0.113.2", 40000),
			status: ipsSrcNAT | 0x8, timeout: 100, id: 21, tcpState: 3, origZone: 1001},
		{family: 2, proto: 6, orig: tup("10.1.0.2", 40000, "198.51.100.7", 443), reply: tup("198.51.100.7", 443, "203.0.113.2", 1024),
			status: ipsSrcNAT | 0x8, timeout: 100, id: 22, tcpState: 3, origZone: 1002},
		{family: 2, proto: 6, orig: tup("10.0.0.2", 40000, "198.51.100.7", 443), reply: tup("198.51.100.7", 443, "203.0.113.2", 1025),
			status: ipsSrcNAT | 0x8, timeout: 100, id: 23, tcpState: 3},
		{family: 2, proto: 6, orig: tup("192.0.2.9", 5555, "203.0.113.2", 8081), reply: tup("10.1.0.2", 8081, "192.0.2.9", 5555),
			status: ipsDstNAT | 0x8, timeout: 100, id: 24, tcpState: 3, replyZone: 1001},
	}
	var out []CTEntry
	for _, s := range specs {
		e, err := parseCTEntry(ctMsg(s))
		if err != nil {
			panic(err)
		}
		out = append(out, e)
	}
	return out
}

func TestConntrackTupleZones(t *testing.T) {
	es := natVRFSamples()
	if es[0].Zone != 1001 || es[0].ReplyZone != 0 || es[0].zoneID() != 1001 {
		t.Errorf("original zone: %+v", es[0])
	}
	if es[3].Zone != 0 || es[3].ReplyZone != 1001 || es[3].zoneID() != 1001 {
		t.Errorf("reply zone: %+v", es[3])
	}
	// a zone of both directions
	e, err := parseCTEntry(ctMsg(ctMsgSpec{family: 2, proto: 17, orig: tup("10.1.0.5", 1, "192.0.2.1", 2), reply: tup("192.0.2.1", 2, "203.0.113.50", 1), zone: 1001, tcpState: -1}))
	if err != nil || e.Zone != 1001 || e.ReplyZone != 1001 {
		t.Errorf("%v %+v", err, e)
	}
	f := anyFilter()
	f.Zone = 1001
	if got := ctFilterEntries(es, f); len(got) != 2 || got[0].ID != 21 || got[1].ID != 24 {
		t.Errorf("zone filter %+v", got)
	}
	// deleting sends the zone of the original direction, which the kernel's lookup compares
	if b := encodeCTDelete(es[0]); !strings.Contains(string(b), string(rtattr(nil, ctaZone, be16(1001)))) {
		t.Error("delete without the zone")
	}
}

func TestCLINATVRF(t *testing.T) {
	c, out, deletes := natRigTable(t, natVRFConfig, natVRFSamples())
	got := cliRun(t, c, out, "show ip nat translations vrf red")
	wantLines(t, got, "---  203.0.113.50", "tcp  203.0.113.2:40000", "10.1.0.2:8081", "Total number of translations: 4")
	if strings.Contains(got, "203.0.113.51") || strings.Contains(got, ":1024") {
		t.Errorf("blue in red:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip nat translations vrf red verbose")
	wantLines(t, got, "zone 1001, vrf red, id 21", "zone 1001, vrf red, id 24")
	got = cliRun(t, c, out, "show ip nat translations vrf default")
	wantLines(t, got, "203.0.113.2:1025", "Total number of translations: 1")
	got = cliRun(t, c, out, "show ip nat translations vrf green")
	wantLines(t, got, "vrf green is not configured")
	got = cliRun(t, c, out, "show ip nat translations verbose")
	wantLines(t, got, "vrf blue, id 22", "Total number of translations: 7")
	got = cliRun(t, c, out, "show conntrack vrf blue")
	wantLines(t, got, "zone=1002 vrf=blue", "1 connections")
	got = cliRun(t, c, out, "show conntrack vrf red detail")
	wantLines(t, got, "id 24, timeout 100s, ESTABLISHED, reply zone 1001, vrf red", "2 connections")
	got = cliRun(t, c, out, "show conntrack zone 1 vrf red")
	wantLines(t, got, "give vrf or zone, not both")
	got = cliRun(t, c, out, "clear ip nat translation vrf blue")
	wantLines(t, got, "1 translations cleared")
	if d := (*deletes)[len(*deletes)-1]; d.Zone != 1002 || d.NAT != "nat" {
		t.Errorf("%+v", d)
	}
	got = cliRun(t, c, out, "clear conntrack vrf red")
	wantLines(t, got, "2 connections cleared")
	got = cliRun(t, c, out, "show ip nat translations")
	wantLines(t, got, "Total number of translations: 4") // three static, the global connection
}
