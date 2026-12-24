package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustContain(t *testing.T, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in\n%s", w, s)
		}
	}
}

func mustNotContain(t *testing.T, s string, no ...string) {
	t.Helper()
	for _, w := range no {
		if strings.Contains(s, w) {
			t.Errorf("unexpected %q in\n%s", w, s)
		}
	}
}

const natForwards = `ip nat inside source static 10.0.0.20 203.0.113.20
ip nat inside source static tcp 10.0.0.5 80 203.0.113.21 8080
ip nat inside source static udp 10.0.0.6 53 interface eth0 5353
`

// Hairpin NAT is off until "ip nat hairpin"; then inside hosts reach each static
// translation by its outside address, and are masqueraded towards the server.
func TestNATHairpin(t *testing.T) {
	_, s := natRuleset(t, natInterfaces+natForwards)
	mustNotContain(t, s, "hairpin")
	c, s := natRuleset(t, natInterfaces+natForwards+"ip nat hairpin\n")
	mustContain(t, s,
		`iifname { "lan0" } ip daddr 203.0.113.20 counter dnat to 10.0.0.20 comment "static 1 hairpin"`,
		`iifname { "lan0" } ip daddr 203.0.113.21 tcp dport 8080 counter dnat to 10.0.0.5:80 comment "static 2 hairpin"`,
		`iifname { "lan0" } fib daddr type local fib daddr . iif type != local udp dport 5353 counter dnat to 10.0.0.6:53 comment "static 3 hairpin"`,
		`iifname { "lan0" } oifname { "lan0" } ct status dnat counter masquerade comment "hairpin"`)
	// the hairpin DNAT comes after the outside one, in prerouting
	pre := s[strings.Index(s, "chain prerouting"):strings.Index(s, "chain postrouting")]
	if !strings.Contains(pre, "static 1 hairpin") {
		t.Error("hairpin DNAT is not in prerouting")
	}
	if !c.Firewall.NATHairpin || !strings.Contains(renderIOS(c), "\nip nat hairpin\n") {
		t.Error("ip nat hairpin is not rendered")
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v", err)
	}
	// without inside interfaces there is nothing to hairpin
	_, s = natRuleset(t, "router-id 192.0.2.1\ninterface eth0\n ip nat outside\n!\n"+natForwards+"ip nat hairpin\n")
	mustNotContain(t, s, "hairpin")
	// an inside interface in a VRF is recognised by the forward chain's mark
	_, s = natRuleset(t, "router-id 192.0.2.1\nvrf definition isp\n!\ninterface eth0\n vrf forwarding isp\n ip nat outside\n!\n"+
		"interface lan0\n vrf forwarding isp\n ip nat inside\n!\n"+natForwards+"ip nat hairpin\n")
	mustContain(t, s, `ct mark and 0x20000000 != 0 oifname { "lan0" } ct status dnat counter masquerade comment "hairpin"`)
}

func TestNATPortRange(t *testing.T) {
	c, s := natRuleset(t, natInterfaces+
		"ip nat inside source static udp 10.0.0.7 60000 interface eth0 60000 range 60100\n"+
		"ip nat inside source static tcp 10.0.0.8 5000 203.0.113.30 5000 extendable range 5010\n")
	mustContain(t, s,
		`iifname "eth0" fib daddr . iif type local udp dport 60000-60100 counter dnat to 10.0.0.7 comment "static 1 in"`,
		`oifname "eth0" ip saddr 10.0.0.7 udp sport 60000-60100 counter masquerade comment "static 1 out"`,
		`iifname { "eth0" } ip daddr 203.0.113.30 tcp dport 5000-5010 counter dnat to 10.0.0.8 comment "static 2 in"`,
		`ip saddr 10.0.0.8 tcp sport 5000-5010 counter snat to 203.0.113.30 comment "static 2 out"`)
	text := renderIOS(c)
	wantLines(t, text, "ip nat inside source static udp 10.0.0.7 60000 interface eth0 60000 range 60100",
		"ip nat inside source static tcp 10.0.0.8 5000 203.0.113.30 5000 range 5010")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	for _, bad := range []string{
		"ip nat inside source static tcp 10.0.0.8 5000 203.0.113.30 5000 range 5000",
		"ip nat inside source static tcp 10.0.0.8 5000 203.0.113.30 5000 range 4000",
		"ip nat inside source static tcp 10.0.0.8 6000 203.0.113.30 5000 range 5010",
		// overlaps another forward of the same address and protocol
		"ip nat inside source static tcp 10.0.0.8 5000 203.0.113.30 5000 range 5010\nip nat inside source static tcp 10.0.0.9 5005 203.0.113.30 5005",
		"ip nat inside source static udp 10.0.0.8 100 interface eth0 100 range 200\nip nat inside source static udp 10.0.0.9 150 interface eth0 150 range 160",
	} {
		if _, err := parseIOS(natInterfaces + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// the same ports on another protocol or address are fine
	if _, err := parseIOS(natInterfaces + "ip nat inside source static tcp 10.0.0.8 5000 203.0.113.30 5000 range 5010\n" +
		"ip nat inside source static udp 10.0.0.9 5005 203.0.113.30 5005\nip nat inside source static tcp 10.0.0.9 5005 203.0.113.31 5005\n"); err != nil {
		t.Error(err)
	}
}

// An extended access list selects by destination and protocol: deny lines are
// NAT exemptions (for example traffic to a VPN), permit lines translate.
func TestNATExtendedList(t *testing.T) {
	_, s := natRuleset(t, natInterfaces+`ip access-list extended NAT
 deny ip 10.0.0.0 0.0.0.255 10.99.0.0 0.0.255.255
 permit tcp 10.0.0.0 0.0.0.255 any eq 443
 permit udp host 10.0.0.9 any range 5000 5010
 permit icmp any any echo
 permit ip 10.0.0.0 0.0.0.255 any
!
ip nat inside source list NAT interface eth0 overload
`)
	mustContain(t, s,
		`ip saddr 10.0.0.0/24 ip daddr 10.99.0.0/16 counter return comment "list 1 exempt"`,
		`ip saddr 10.0.0.0/24 tcp dport 443 counter masquerade comment "list 1 out"`,
		`ip saddr 10.0.0.9 udp dport 5000-5010 counter masquerade comment "list 1 out"`,
		`icmp type 8 counter masquerade comment "list 1 out"`,
		`ip saddr 10.0.0.0/24 counter masquerade comment "list 1 out"`,
		`iifname { "lan0" } oifname "eth0" jump list_1`)
	// a list that does not exist translates nothing, as before
	_, s = natRuleset(t, natInterfaces+"ip nat inside source list NONE interface eth0 overload\n")
	mustNotContain(t, s, "masquerade")
}

// Two outside interfaces, each with its own statement: a connection takes the
// address of the interface it leaves by (multi-WAN).
func TestNATMultiWAN(t *testing.T) {
	_, s := natRuleset(t, natInterfaces+"interface eth1\n ip nat outside\n!\naccess-list 1 permit 10.0.0.0 0.0.0.255\naccess-list 2 permit 10.0.0.0 0.0.0.255\n"+
		"ip nat inside source list 1 interface eth0 overload\nip nat inside source list 2 interface eth1 overload\n")
	mustContain(t, s, `iifname { "lan0" } oifname "eth0" jump list_1`, `iifname { "lan0" } oifname "eth1" jump list_2`)
}

func TestConntrackSettingsGrammar(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\nip nat translation tcp-timeout 3600\nip nat translation udp-timeout 60\n" +
		"ip nat translation icmp-timeout 10\nip nat translation timeout 300\nip nat translation finrst-timeout 30\n" +
		"ip nat translation syn-timeout 20\nip nat translation max-entries 100000\n")
	if err != nil {
		t.Fatal(err)
	}
	want := ConntrackConfig{Timeout: 300, TCPTimeout: 3600, UDPTimeout: 60, ICMPTimeout: 10, FinRstTimeout: 30, SynTimeout: 20, MaxEntries: 100000}
	if c.Conntrack == nil || *c.Conntrack != want {
		t.Fatalf("%+v", c.Conntrack)
	}
	if c.Firewall != nil {
		t.Error("conntrack settings turned the firewall on")
	}
	text := renderIOS(c)
	wantLines(t, text, "ip nat translation tcp-timeout 3600", "ip nat translation max-entries 100000")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Conntrack, d.Conntrack) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	sys := c.Conntrack.sysctls()
	if sys["nf_conntrack_udp_timeout"] != "60" || sys["nf_conntrack_udp_timeout_stream"] != "60" || sys["nf_conntrack_tcp_timeout_time_wait"] != "30" ||
		sys["nf_conntrack_max"] != "100000" || sys["nf_conntrack_icmpv6_timeout"] != "10" || len(sys) != 14 {
		t.Errorf("%v", sys)
	}
	for _, bad := range []string{"ip nat translation tcp-timeout 0", "ip nat translation tcp-timeout 9999999", "ip nat translation max-entries 0", "ip nat translation udp-timeout x"} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// the JSON model is validated too
	if _, err := parseConfig([]byte(`{"router_id":"192.0.2.1","conntrack":{"tcp_timeout":-1}}`)); err == nil {
		t.Error("negative timeout accepted")
	}
}

// ctApply writes the settings, remembers what the kernel had, and puts it back
// when a setting is removed, also after a restart of the daemon.
func TestConntrackApplyRestore(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldSaved := ctProc, ctSaved
	ctProc, ctSaved = dir, filepath.Join(dir, "run", "saved.json")
	t.Cleanup(func() { ctProc, ctSaved = oldProc, oldSaved; ctErrors = map[string]string{} })
	write := func(k, v string) { os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o644) }
	read := func(k string) string { v, _ := ctRead(k); return v }
	write("nf_conntrack_tcp_timeout_established", "432000")
	write("nf_conntrack_udp_timeout", "30")
	write("nf_conntrack_udp_timeout_stream", "120")
	write("nf_conntrack_max", "65536")

	ctApply(&ConntrackConfig{TCPTimeout: 3600, UDPTimeout: 60})
	if read("nf_conntrack_tcp_timeout_established") != "3600" || read("nf_conntrack_udp_timeout") != "60" || read("nf_conntrack_udp_timeout_stream") != "60" {
		t.Fatal("not applied")
	}
	// a changed value keeps the original saved
	ctApply(&ConntrackConfig{TCPTimeout: 7200})
	if read("nf_conntrack_tcp_timeout_established") != "7200" || read("nf_conntrack_udp_timeout") != "30" || read("nf_conntrack_udp_timeout_stream") != "120" {
		t.Fatal("udp not restored or tcp not changed")
	}
	// the daemon restarts: only the file remembers the original
	ctApply(nil)
	if read("nf_conntrack_tcp_timeout_established") != "432000" {
		t.Fatal("tcp not restored")
	}
	if _, err := os.Stat(ctSaved); !os.IsNotExist(err) {
		t.Error("saved file left behind")
	}
	// a setting the kernel does not have is reported, the others still apply
	ctApply(&ConntrackConfig{ICMPTimeout: 5, MaxEntries: 1000})
	if read("nf_conntrack_max") != "1000" || ctErrors["nf_conntrack_icmp_timeout"] == "" {
		t.Fatalf("max %s, errors %v", read("nf_conntrack_max"), ctErrors)
	}
	st := ctSettingsStatus(&ConntrackConfig{ICMPTimeout: 5, MaxEntries: 1000})
	var sawErr bool
	for _, s := range st {
		if s.Sysctl == "nf_conntrack_icmp_timeout" && s.Error != "" && s.Value == "-" && s.Configured == 5 {
			sawErr = true
		}
	}
	if !sawErr {
		t.Errorf("status does not report the refused setting: %+v", st)
	}
	// a damaged file does not stop the settings from being applied
	os.WriteFile(ctSaved, []byte("{"), 0o644)
	ctApply(&ConntrackConfig{MaxEntries: 2000})
	if read("nf_conntrack_max") != "2000" {
		t.Error("not applied after a damaged file")
	}
}

func TestNATNftCounters(t *testing.T) {
	js := `{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"table": {"family": "ip", "name": "bgprouter_nat"}},
	{"rule": {"family": "ip", "table": "bgprouter_nat", "chain": "prerouting", "handle": 3, "comment": "static 1 in",
	  "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}}, {"counter": {"packets": 4, "bytes": 240}}, {"dnat": {"addr": "10.0.0.20"}}]}},
	{"rule": {"family": "ip", "table": "bgprouter_nat", "chain": "list_1", "handle": 9, "comment": "list 1 out", "expr": [{"counter": {"packets": 7, "bytes": 1}}, {"masquerade": null}]}},
	{"rule": {"family": "ip", "table": "bgprouter_nat", "chain": "list_1", "handle": 10, "comment": "list 1 out", "expr": [{"counter": {"packets": 3, "bytes": 1}}, {"masquerade": null}]}},
	{"rule": {"family": "ip", "table": "bgprouter_nat", "chain": "postrouting", "handle": 11, "expr": [{"counter": {"packets": 99, "bytes": 1}}]}}]}`
	m := map[string]uint64{}
	if err := parseNftCounters([]byte(js), m); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m, map[string]uint64{"static 1 in": 4, "list 1 out": 10}) {
		t.Errorf("%v", m)
	}
	if err := parseNftCounters([]byte("not json"), m); err == nil {
		t.Error("bad json accepted")
	}
	// clearing sets a baseline; a reload that resets the counters drops it
	old := natCountersFn
	t.Cleanup(func() { natCountersFn = old; natBaseline = map[string]uint64{} })
	cur := map[string]uint64{"list 1 out": 10}
	natCountersFn = func() (map[string]uint64, error) { return maps2(cur), nil }
	natClearCounters()
	cur["list 1 out"] = 15
	if got, _ := natCountersSinceClear(); got["list 1 out"] != 5 {
		t.Errorf("since clear: %v", got)
	}
	cur["list 1 out"] = 2 // the ruleset was reloaded
	if got, _ := natCountersSinceClear(); got["list 1 out"] != 2 {
		t.Errorf("after reload: %v", got)
	}
}

func maps2(m map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestNATStatisticsAndTranslations(t *testing.T) {
	c, err := parseIOS(natInterfaces + natStatements + "ip nat hairpin\n")
	if err != nil {
		t.Fatal(err)
	}
	es := ctSamples()
	st := natStatistics(c, map[string]uint64{"static 2 in": 3, "list 1 out": 8, "list 1 exempt": 1, "hairpin": 2, "static 2 hairpin": 2, "nat66 1 out": 4, "unknown": 9}, es)
	if st.Static != 3 || st.Active != 4 || st.Dynamic != 3 || !st.Hairpin || len(st.Statements) != 7 {
		t.Fatalf("%+v", st)
	}
	byText := map[string]NATStatementStats{}
	for _, s := range st.Statements {
		byText[s.Statement] = s
	}
	if s := byText["ip nat inside source list USERS interface eth0 overload"]; s.Out != 8 || s.Exempt != 1 {
		t.Errorf("list: %+v", s)
	}
	if s := byText["ip nat inside source static tcp 10.0.0.5 80 203.0.113.21 8080"]; s.In != 3 || s.Hairpin != 2 {
		t.Errorf("static: %+v", s)
	}
	if s := byText["nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64"]; s.Out != 4 {
		t.Errorf("nat66: %+v", s)
	}
	if s := byText["ip nat hairpin"]; s.Out != 2 {
		t.Errorf("hairpin: %+v", s)
	}
	if len(st.Pools) != 1 || st.Pools[0].Addresses != 3 || st.Pools[0].InUse != 0 {
		t.Errorf("pools: %+v", st.Pools)
	}

	f := anyFilter()
	f.Family = "ipv4"
	tr := natTranslations(c.Firewall, es, f, func(n string) string { return "203.0.113.2" })
	var lines []string
	for _, x := range tr {
		lines = append(lines, x.Proto+" "+x.InsideGlobal+" "+x.InsideLocal+" "+x.OutsideLocal)
	}
	want := []string{
		"--- 203.0.113.20 10.0.0.20 ---",
		"tcp 203.0.113.21:8080 10.0.0.5:80 ---",
		"udp 203.0.113.2:5353 10.0.0.6:53 ---",
		"tcp 203.0.113.2:40000 10.1.0.2:40000 198.51.100.7:443",
		"tcp 203.0.113.2:8443 10.1.0.5:443 192.0.2.9:5555",
		"tcp 10.1.0.1:6000 10.1.0.3:6000 10.1.0.5:443",
		"icmp 203.0.113.2:77 10.1.0.2:77 192.0.2.1:77",
	}
	if !reflect.DeepEqual(lines, want) {
		t.Errorf("translations:\n%s", strings.Join(lines, "\n"))
	}
	// a connection filter leaves out the static lines
	f.Proto = 6
	if tr := natTranslations(c.Firewall, es, f, ifaceIPv4); len(tr) != 3 || tr[0].Static {
		t.Errorf("tcp only: %+v", tr)
	}
	// NAT64's internal range belongs to "show nat64 translations"
	n64 := ctSamples()[:1]
	n64[0].Original.Src = nat64Range.Addr().Next()
	f = anyFilter()
	f.Family, f.NAT = "ipv4", "nat"
	f.InsideLocal = n64[0].Original.Src
	if tr := natTranslations(c.Firewall, n64, f, ifaceIPv4); len(tr) != 0 {
		t.Errorf("nat64 connection listed: %+v", tr)
	}
}

// natRig serves the real API handlers over a fake connection table.
func natRig(t *testing.T, cfg string) (*cliCtx, *strings.Builder, *[]CTFilter) {
	t.Helper()
	return natRigTable(t, cfg, ctSamples())
}

// natRigTable is natRig with the given connection table.
func natRigTable(t *testing.T, cfg string, table []CTEntry) (*cliCtx, *strings.Builder, *[]CTFilter) {
	t.Helper()
	c, err := parseIOS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var deletes []CTFilter
	oldDump, oldDel, oldLim, oldCnt, oldAddr := ctDumpFn, ctDeleteFn, ctLimitsFn, natCountersFn, natAddrFn
	t.Cleanup(func() {
		ctDumpFn, ctDeleteFn, ctLimitsFn, natCountersFn, natAddrFn = oldDump, oldDel, oldLim, oldCnt, oldAddr
	})
	natAddrFn = func(n string) string { return "interface " + n }
	ctDumpFn = func(fam string) ([]CTEntry, error) {
		mu.Lock()
		defer mu.Unlock()
		f := anyFilter()
		f.Family = fam
		return ctFilterEntries(table, f), nil
	}
	ctDeleteFn = func(f CTFilter) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		deletes = append(deletes, f)
		var keep []CTEntry
		n := 0
		for _, e := range table {
			if f.Match(&e) {
				n++
				continue
			}
			keep = append(keep, e)
		}
		table = keep
		return n, nil
	}
	ctLimitsFn = func() (int, int) { return 6, 262144 }
	natCountersFn = func() (map[string]uint64, error) { return map[string]uint64{"list 1 out": 12}, nil }
	r := &Router{cfg: c}
	srv := httptest.NewServer(r.apiHandler())
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}, out, &deletes
}

func TestCLINATShow(t *testing.T) {
	c, out, _ := natRig(t, natInterfaces+natStatements)
	got := cliRun(t, c, out, "show ip nat translations")
	wantLines(t, got, "Pro   Inside global", "---   203.0.113.20         10.0.0.20       ---", "udp   interface eth0:5353  10.0.0.6:53",
		"tcp   203.0.113.2:40000    10.1.0.2:40000  198.51.100.7:443  198.51.100.7:443", "Total number of translations: 7")
	got = cliRun(t, c, out, "show ip nat translations verbose")
	wantLines(t, got, "timeout 431999s, ESTABLISHED, flags seen-reply assured snat, 8 packets, 800 bytes, id 11")
	got = cliRun(t, c, out, "show ip nat translations tcp")
	wantLines(t, got, "Total number of translations: 3")
	got = cliRun(t, c, out, "show ip nat translations inside 10.1.0.5")
	wantLines(t, got, "192.0.2.9:5555", "Total number of translations: 1")
	got = cliRun(t, c, out, "show nat66 translations")
	wantLines(t, got, "udp  [2001:db8:66::5]:5353  [fd00:10::5]:5353", "Total number of translations: 1")
	got = cliRun(t, c, out, "show ip nat statistics")
	wantLines(t, got, "Total active translations: 7 (3 static, 3 dynamic)", "Outside interfaces:", "  eth0", "Hairpin: disabled",
		"Connection table: 6 of 262144 entries", "ip nat inside source list USERS interface eth0 overload          0        12",
		"Pool PUB: 203.0.113.10 - 203.0.113.12, 3 addresses, 0 in use")
	got = cliRun(t, c, out, "show conntrack")
	wantLines(t, got, "Proto  Original", "tcp    10.1.0.2:40000 -> 198.51.100.7:443", "udp    [fd00:10::5]:5353", "zone=7", "6 connections")
	got = cliRun(t, c, out, "show conntrack protocol udp port 53")
	wantLines(t, got, "1 connections")
	got = cliRun(t, c, out, "show conntrack address 10.1.0.0/24 nat detail")
	wantLines(t, got, "ipv4 tcp  id 11, timeout 431999s, ESTABLISHED, seen-reply assured snat", "original 10.1.0.2:40000 -> 198.51.100.7:443", "4 connections")
	got = cliRun(t, c, out, "show conntrack ipv6")
	wantLines(t, got, "1 connections")
	got = cliRun(t, c, out, "show conntrack zone 7 bogus 1")
	wantLines(t, got, `unknown filter "bogus"`)
	got = cliRun(t, c, out, "show conntrack statistics")
	wantLines(t, got, "Connections: 6 of 262144 (0%)", "Translated: 5", "By protocol: tcp 3, udp 2, icmp 1", "TCP states: ESTABLISHED 2, SYN_SENT 1",
		"tcp-timeout")
}

func TestCLINATClear(t *testing.T) {
	c, out, deletes := natRig(t, natInterfaces+natStatements)
	got := cliRun(t, c, out, "clear ip nat translation inside 203.0.113.2 10.1.0.2 outside 198.51.100.7 198.51.100.7")
	wantLines(t, got, "1 translations cleared")
	got = cliRun(t, c, out, "clear ip nat translation outside 192.0.2.9 192.0.2.8")
	wantLines(t, got, "0 translations cleared") // without outside NAT no host has two addresses
	got = cliRun(t, c, out, "clear ip nat translation outside 192.0.2.9 192.0.2.9")
	wantLines(t, got, "1 translations cleared")
	got = cliRun(t, c, out, "clear ip nat translation *")
	wantLines(t, got, "2 translations cleared") // the hairpin and the ping; NAT66 and plain connections stay
	got = cliRun(t, c, out, "show conntrack")
	wantLines(t, got, "2 connections")
	got = cliRun(t, c, out, "clear conntrack protocol udp")
	wantLines(t, got, "2 connections cleared")
	if len(*deletes) != 5 || (*deletes)[3].NAT != "nat" || (*deletes)[3].Family != "ipv4" || !(*deletes)[3].NotSrc.IsValid() {
		t.Errorf("deletes: %+v", *deletes)
	}
	got = cliRun(t, c, out, "clear conntrack all")
	wantLines(t, got, "0 connections cleared")
	got = cliRun(t, c, out, "clear ip nat statistics")
	wantLines(t, got, "NAT statistics cleared")
	// the API refuses a clear without a filter, and a GET
	var res struct{ Deleted int }
	if err := c.natPost("/api/conntrack/clear", &res); err == nil || !strings.Contains(err.Error(), "all=1") {
		t.Errorf("unfiltered clear: %v", err)
	}
	if err := c.natPost("/api/conntrack/clear?srcport=1", &res); err == nil {
		t.Error("unknown filter accepted")
	}
	var v any
	if err := c.get("/api/nat/clear?all=1", &v); err == nil {
		t.Error("GET clear accepted")
	}
	_ = json.Marshal
}

// Object groups in a NAT access list: the network groups become sets in the NAT
// table, a service group one rule per member.
func TestNATObjectGroups(t *testing.T) {
	_, s := natRuleset(t, natInterfaces+`object-group network VPN
 10.99.0.0/16
 host 2001:db8::1
!
object-group network USERS
 range 10.0.0.10 10.0.0.20
!
object-group service WEB
 tcp eq 80
 tcp-udp eq 443
 icmpv6
!
ip access-list extended NAT
 deny ip any object-group VPN
 permit object-group WEB object-group USERS any
!
ip nat inside source list NAT interface eth0 overload
`)
	mustContain(t, s,
		"set og4_VPN {", "set og4_USERS {", "type ipv4_addr;",
		`ip daddr @og4_VPN counter return comment "list 1 exempt"`,
		`ip saddr @og4_USERS tcp dport 80 counter masquerade comment "list 1 out"`,
		`ip saddr @og4_USERS tcp dport 443 counter masquerade comment "list 1 out"`,
		`ip saddr @og4_USERS udp dport 443 counter masquerade comment "list 1 out"`)
	mustNotContain(t, s, "og6_VPN")
	// the firewall's input chain accepts neighbor discovery (icmpv6); the NAT table must not
	if i := strings.Index(s, "table ip bgprouter_nat {\n"); i < 0 {
		t.Fatalf("no NAT table:\n%s", s)
	} else {
		mustNotContain(t, s[i:], "icmpv6")
	}
	// an unknown group is an error, not a silent "translate nothing"
	if _, err := parseIOS(natInterfaces + "ip access-list extended NAT\n permit ip object-group NONE any\n!\nip nat inside source list NAT interface eth0 overload\n"); err == nil {
		t.Error("unknown object group accepted")
	}
}
