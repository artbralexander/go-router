package main

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const natInterfaces = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
 ip nat outside
 nat66 outside
!
interface lan0
 ip address 10.0.0.1/24
 ip nat inside
 nat66 inside
!
`

const natStatements = `ip access-list standard USERS
 deny 10.0.0.9
 permit 10.0.0.0 0.0.0.255
!
access-list 7 permit any
ip nat pool PUB 203.0.113.10 203.0.113.12 netmask 255.255.255.0
ip nat inside source list USERS interface eth0 overload
ip nat inside source list 7 pool PUB overload
ip nat inside source static 10.0.0.20 203.0.113.20
ip nat inside source static tcp 10.0.0.5 80 203.0.113.21 8080 extendable
ip nat inside source static udp 10.0.0.6 53 interface eth0 5353
nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64
`

func natRuleset(t *testing.T, text string) (*Config, string) {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

// Marking interfaces translates nothing by itself, as on IOS.
func TestNATIsOffByDefault(t *testing.T) {
	_, s := natRuleset(t, natInterfaces)
	for _, no := range []string{"masquerade", "snat", "dnat to", "bgprouter_nat {\n"} {
		if strings.Contains(s, no) {
			t.Errorf("translation without a NAT statement (%q):\n%s", no, s)
		}
	}
	// a statement naming a list or pool that does not exist does nothing either
	_, s = natRuleset(t, natInterfaces+"ip nat inside source list 1 interface eth0 overload\nip nat inside source list 2 pool NONE overload\n")
	if strings.Contains(s, "masquerade") || strings.Contains(s, "snat") {
		t.Errorf("translated without a list or pool:\n%s", s)
	}
	// nor does one whose interface is not marked outside
	_, s = natRuleset(t, "router-id 192.0.2.1\ninterface lan0\n ip nat inside\n!\naccess-list 1 permit any\nip nat inside source list 1 interface eth0 overload\n")
	if strings.Contains(s, "masquerade") {
		t.Errorf("translated through an unmarked interface:\n%s", s)
	}
}

func TestNATStatements(t *testing.T) {
	c, s := natRuleset(t, natInterfaces+natStatements)
	for _, want := range []string{
		"chain list_1 {\n      ip saddr 10.0.0.9 counter return comment \"list 1 exempt\"\n      ip saddr 10.0.0.0/24 counter masquerade comment \"list 1 out\"\n    }",
		"chain list_2 {\n      counter snat to 203.0.113.10-203.0.113.12 comment \"list 2 out\"\n    }",
		`iifname { "lan0" } oifname "eth0" jump list_1`,
		`iifname { "lan0" } oifname { "eth0" } jump list_2`,
		`iifname { "eth0" } ip daddr 203.0.113.20 counter dnat to 10.0.0.20 comment "static 1 in"`,
		`iifname { "lan0" } oifname { "eth0" } ip saddr 10.0.0.20 counter snat to 203.0.113.20 comment "static 1 out"`,
		`iifname { "eth0" } ip daddr 203.0.113.21 tcp dport 8080 counter dnat to 10.0.0.5:80 comment "static 2 in"`,
		`ip saddr 10.0.0.5 tcp sport 80 counter snat to 203.0.113.21:8080 comment "static 2 out"`,
		`iifname "eth0" fib daddr . iif type local udp dport 5353 counter dnat to 10.0.0.6:53 comment "static 3 in"`,
		`ip saddr 10.0.0.6 udp sport 53 counter masquerade to :5353 comment "static 3 out"`,
		`iifname { "eth0" } ip6 daddr 2001:db8:66::/64 counter dnat ip6 prefix to fd00:10::/64 comment "nat66 1 in"`,
		`iifname { "lan0" } oifname { "eth0" } ip6 saddr fd00:10::/64 counter snat ip6 prefix to 2001:db8:66::/64 comment "nat66 1 out"`,
		// inbound NAT66 is not a way past the zone: only IPv4 translations are
		`meta nfproto ipv4 ct status dnat counter accept`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
	post := s[strings.Index(s, "chain postrouting"):]
	if strings.Index(post, "snat to 203.0.113.20") > strings.Index(post, "jump list_1") {
		t.Error("static translations must come before the dynamic ones")
	}
	text := renderIOS(c)
	wantLines(t, text,
		"ip access-list standard USERS", " deny 10.0.0.9", " permit 10.0.0.0 0.0.0.255", "access-list 7 permit any",
		"ip nat pool PUB 203.0.113.10 203.0.113.12 prefix-length 24",
		"ip nat inside source list USERS interface eth0 overload", "ip nat inside source list 7 pool PUB overload",
		"ip nat inside source static 10.0.0.20 203.0.113.20",
		"ip nat inside source static tcp 10.0.0.5 80 203.0.113.21 8080",
		"ip nat inside source static udp 10.0.0.6 53 interface eth0 5353",
		"nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64", " nat66 inside", " nat66 outside")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
}

func TestNATRejectsBadStatements(t *testing.T) {
	for _, bad := range []string{
		"access-list 1 permit 10.0.0.0 0.255.0.255",
		"access-list 100 permit any",
		"ip nat pool P 10.0.0.9 10.0.0.1 prefix-length 24",
		"ip nat pool P 10.0.0.1 10.0.1.1 prefix-length 24",
		"ip nat pool P 10.0.0.1 10.0.0.2 netmask 255.0.255.0",
		"ip nat pool P 10.0.0.0 10.0.4.0 prefix-length 16",
		"ip nat inside source list 1 interface eth0",
		"ip nat inside source static tcp 10.0.0.5 80 any 8080",
		"ip nat masquerade source 10.0.0.0/24 out eth0",
		"ip nat inside source static tcp 10.0.0.5 80 interface eth0 80\nip nat inside source static tcp 10.0.0.6 80 interface eth0 80",
		"nat66 prefix inside fd00::/64 outside 2001:db8::/56",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNATConfigureTerminal(t *testing.T) {
	oldNft, oldIP := runNft, runIP
	runNft = func(string) error { return nil }
	runIP = func(...string) error { return nil }
	t.Cleanup(func() { runNft, runIP = oldNft, oldIP })
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.mustApply(t, "access-list 1 permit 10.0.0.0 0.0.0.255", "access-list 1 permit 10.0.1.0 0.0.0.255",
		"ip access-list standard LAB", "permit host 10.9.9.9", "exit",
		"ip nat inside source list 1 interface eth0 overload",
		// the same list again replaces the statement
		"ip nat inside source list 1 interface eth1 overload", "end")
	c, err := parseIOS(e.r.runningIOS())
	if err != nil {
		t.Fatal(err)
	}
	f := c.Firewall
	if len(f.AccessLists) != 2 || len(f.SourceNAT) != 1 || f.SourceNAT[0].Interface != "eth1" {
		t.Fatalf("%+v", f)
	}
	e.mustApply(t, "no access-list 1", "no ip access-list standard LAB", "no ip nat inside source list 1", "end")
	if got := e.r.runningIOS(); strings.Contains(got, "access-list") || strings.Contains(got, "ip nat") {
		t.Fatalf("left over: %s", got)
	}
}

func TestNATRejectedFirewall(t *testing.T) {
	c, err := parseIOS(natInterfaces + natStatements)
	if err != nil {
		t.Fatal(err)
	}
	oldIP, oldNft := runIP, runNft
	t.Cleanup(func() { runIP, runNft = oldIP, oldNft })
	runIP = func(args ...string) error { t.Errorf("unexpected ip %v", args); return nil }
	rejected := errors.New("ruleset rejected")
	runNft = func(string) error { return rejected }
	if err := syncFirewall(c); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
}

func TestNATPartialProxyARP(t *testing.T) {
	c, err := parseIOS(natInterfaces + natStatements)
	if err != nil {
		t.Fatal(err)
	}
	oldIP, oldARP, oldRoutes := runIP, proxyARP, natRoutes
	t.Cleanup(func() { runIP, proxyARP, natRoutes = oldIP, oldARP, oldRoutes })
	proxyARP, natRoutes = map[string]string{}, map[natHostRoute]bool{}
	route := natHostRoute{"203.0.113.20", ""}
	deletes := 0
	runIP = func(args ...string) error {
		switch strings.Join(args, " ") {
		case "neigh replace proxy 203.0.113.20 dev eth0":
			return errors.New("neighbor failed")
		case "route del 203.0.113.20/32 dev bgprouter-nat":
			deletes++
			if deletes == 1 {
				return errors.New("busy")
			}
		}
		return nil
	}
	syncProxyARP(c)
	if deletes != 1 || !natRoutes[route] {
		t.Fatal("failed rollback must be retried", deletes, natRoutes)
	}
	syncProxyARP(c)
	if deletes != 2 || natRoutes[route] || len(natRoutes) != 4 {
		t.Fatal("partial route remains", deletes, natRoutes)
	}
	c.Firewall.WAN = append(c.Firewall.WAN, "eth1")
	syncProxyARP(c)
	if deletes != 2 || !natRoutes[route] {
		t.Fatal("shared route removed", deletes, natRoutes)
	}
}

func TestNATProxyARP(t *testing.T) {
	var cmds []string
	old := runIP
	runIP = func(args ...string) error { cmds = append(cmds, strings.Join(args, " ")); return nil }
	proxyARP = map[string]string{}
	t.Cleanup(func() { runIP, proxyARP = old, map[string]string{} })

	c, err := parseIOS(natInterfaces + natStatements)
	if err != nil {
		t.Fatal(err)
	}
	syncProxyARP(c)
	for _, a := range []string{"10", "11", "12", "20", "21"} {
		for _, want := range []string{"route replace 203.0.113." + a + "/32 dev bgprouter-nat", "neigh replace proxy 203.0.113." + a + " dev eth0"} {
			if !slices.Contains(cmds, want) {
				t.Errorf("missing %q in %q", want, cmds)
			}
		}
	}
	cmds = nil
	syncProxyARP(&Config{})
	if len(cmds) != 11 || cmds[10] != "link del bgprouter-nat" || len(proxyARP) != 0 {
		t.Errorf("removal: %q", cmds)
	}
}

// An inside interface in a VRF is recognised by a mark set in the forward chain.
func TestNATInVRF(t *testing.T) {
	_, s := natRuleset(t, "router-id 192.0.2.1\nvrf definition isp\n!\ninterface eth0\n vrf forwarding isp\n ip nat outside\n!\n"+
		"interface lan0\n vrf forwarding isp\n ip nat inside\n!\naccess-list 1 permit any\nip nat inside source list 1 interface eth0 overload\n")
	for _, want := range []string{
		`meta sdifname { "lan0" } ct mark set ct mark or 0x20000000`,
		`ct mark and 0x20000000 != 0 oifname "eth0" jump list_1`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
	fwd := s[strings.Index(s, "chain forward"):]
	if strings.Index(fwd, "ct mark set") > strings.Index(fwd, "ct state established") {
		t.Error("the mark must be set before anything accepts")
	}
}
