package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRouter serves canned API responses so CLI output can be checked exactly.
type fakeRouter struct {
	mu     sync.Mutex
	config string // IOS text served at /api/config/ios
	posted []string
	reject string // error returned for POST /api/config
	// rejectIf makes the daemon refuse any configuration containing this text
	rejectIf string
	clears   []string
	// saved is the startup configuration; it changes only through "write memory"
	saved   string
	saves   int
	queries []string // raw query of each POST /api/config
}

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func fakeRIB() []RIBEntry {
	e := func(p, nh, proto string, dist uint8, metric uint32, sel, fib bool, ifc string, age time.Duration) RIBEntry {
		r := RIBEntry{Route: Route{Prefix: netip.MustParsePrefix(p), Proto: proto, Distance: dist, Metric: metric},
			Selected: sel, FIB: fib, Iface: ifc, Since: testNow.Add(-age)}
		if nh != "" {
			r.NextHop = netip.MustParseAddr(nh)
		}
		return r
	}
	return []RIBEntry{
		e("0.0.0.0/0", "10.92.0.1", "dhcp", 254, 0, true, true, "eth3", 90*time.Minute),
		e("10.91.1.0/24", "", "connected", 0, 0, true, true, "eth0", 26*time.Hour),
		e("192.168.1.0/24", "10.91.1.3", "bgp", 20, 0, true, true, "eth0", 5*time.Minute),
		e("192.168.1.0/24", "10.91.2.3", "ospf", 110, 20, false, false, "eth1", 4*time.Minute),
		e("192.168.2.1/32", "10.91.2.3", "ospf", 110, 20, true, true, "eth1", 3*time.Minute),
		e("192.168.3.0/24", "10.91.3.3", "isis", 115, 20, true, true, "eth2", 10*24*time.Hour),
		e("2001:db8:1::/64", "fe80::1", "bgp", 20, 0, true, true, "eth0", time.Minute),
	}
}

func fakeBGPRIB() []BGPRouteStatus {
	return []BGPRouteStatus{
		{Family: "ipv4-unicast", Prefix: "172.16.0.0/24", Best: true, NextHop: "0.0.0.0", From: "local", Origin: "i", Weight: 32768},
		{Family: "ipv4-unicast", Prefix: "192.168.1.0/24", Best: false, NextHop: "10.0.0.9", From: "10.0.0.9", Internal: true,
			ASPath: "65009 65002", Origin: "i", LocalPref: "100", PeerID: "9.9.9.9", Age: "1m0s"},
		{Family: "ipv4-unicast", Prefix: "192.168.1.0/24", Best: true, NextHop: "10.91.1.3", From: "10.91.1.3", ASPath: "65002",
			Origin: "i", MED: "0", PeerID: "192.168.1.1", Age: "5m0s", Comm: "65002:1 no-export", LargeComm: "65002:0:1"},
		{Family: "ipv4-unicast", Prefix: "192.168.2.1/32", Best: true, NextHop: "10.91.1.3", From: "10.91.1.3", ASPath: "65002 65010",
			Origin: "?", PeerID: "192.168.1.1"},
		{Family: "ipv6-unicast", Prefix: "2001:db8:1::/64", Best: true, NextHop: "fe80::1", From: "10.91.1.3", ASPath: "65002", Origin: "i"},
		{Family: "l2vpn-evpn", Prefix: "[3]:[0]:[32]:[10.91.4.3]", Best: true, NextHop: "10.91.4.3", From: "10.91.4.3", ASPath: "65004",
			Origin: "i", Labels: "10100", ExtComm: "RT:65000:10100 ET:8"},
	}
}

func fakeNeighbors() []BGPNeighborStatus {
	return []BGPNeighborStatus{
		{Address: "10.91.1.3", RemoteAS: 65002, Type: "ebgp", State: "Established", RouterID: "192.168.1.1", Uptime: "1h2m3s",
			Families: []string{"ipv4-unicast", "ipv6-unicast"}, Configured: []string{"ipv4-unicast", "ipv6-unicast"},
			PfxRcvd: map[string]int{"ipv4-unicast": 2, "ipv6-unicast": 1}, PfxSent: map[string]int{"ipv4-unicast": 4, "ipv6-unicast": 2},
			MsgIn: 120, MsgOut: 99, Description: "frr-bgp"},
		{Address: "10.91.4.3", RemoteAS: 65004, Type: "ebgp", State: "Active", Configured: []string{"l2vpn-evpn"}, LastError: "connection refused",
			Malformed: 3, Discarded: 1, Oversize: 2, InboundRefused: "not listening: x"},
	}
}

func newFakeRouter(t *testing.T) (*fakeRouter, *cliCtx, *strings.Builder) {
	t.Helper()
	f := &fakeRouter{config: "hostname r1\nrouter-id 1.1.1.1\nip routing\nipv6 unicast-routing\n!\ninterface eth0\n description old\n ip address 10.0.0.1 255.255.255.0\n!\nrouter bgp 65001\n neighbor 9.9.9.9 remote-as 9\n neighbor 9.9.9.9 description gone\n!\nend\n"}
	f.saved = f.config
	mux := http.NewServeMux()
	j := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	j("/api/rib", fakeRIB())
	j("/api/processes", processStatus{Components: []componentStatus{}, Goroutines: 42, OpenFDs: 17, RSSBytes: 20 << 20})
	j("/api/pim6", PIMStatus{SSMRange: "ff3x::/32", EmbeddedRP: true,
		Interfaces: []PIMIfaceStatus{{Name: "eth0", Address: "fe80::1", DR: "fe80::2", DRPriority: 1, Neighbors: 1, IGMPVersion: 2, Querier: "fe80::1"}},
		Neighbors:  []PIMNeighborStatus{{Interface: "eth0", Address: "fe80::2", Uptime: "5m0s", Expires: "1m30s", DRPrio: 1}},
		RPs:        []PIMRPStatus{{RP: "2001:db8::9", Group: "ff00::/8", Source: "static"}},
		Groups:     []IGMPGroupStatus{{Interface: "eth0", Group: "ff1e::1", Mode: "EXCLUDE", Version: 2, Expires: "4m0s"}},
		Mroutes:    []MrouteStatus{{Source: "*", Group: "ff1e::1", Incoming: "eth0", Upstream: "fe80::2", Outgoing: []string{"eth1"}, Flags: "S", RP: "2001:db8::9"}}})
	j("/api/pim/rpf", PIMRPFStatus{Address: "10.5.5.5", Interface: "eth1", Neighbor: "10.1.1.2", Route: "10.5.0.0/16", Type: "static mroute"})
	j("/api/pim6/rpf", PIMRPFStatus{Address: "2001:db8::1"})
	j("/api/pim6/rp-hash", PIMGroupRP{RP: "2001:db8::9", Source: "static"})
	j("/api/pim", PIMStatus{
		Interfaces: []PIMIfaceStatus{{Name: "eth0", Address: "10.0.0.1", DR: "10.0.0.2", DRPriority: 1, Neighbors: 1, IGMPVersion: 3, Querier: "10.0.0.1", HelloTx: 5, HelloRx: 4}},
		Neighbors:  []PIMNeighborStatus{{Interface: "eth0", Address: "10.0.0.2", Uptime: "5m0s", Expires: "1m30s", DRPrio: 1, GenID: 7}},
		RPs:        []PIMRPStatus{{RP: "10.9.9.9", Group: "224.0.0.0/4"}}, SSMRange: "232.0.0.0/8", Static: []PIMMroute{{Prefix: "10.5.0.0/16", NextHop: "10.1.1.2", Distance: 5}},
		Groups: []IGMPGroupStatus{{Interface: "eth0", Group: "239.1.1.1", Mode: "EXCLUDE", Version: 2, Expires: "3m0s"}},
		Mroutes: []MrouteStatus{
			{Source: "*", Group: "239.1.1.1", RP: "10.9.9.9", Flags: "S", Incoming: "eth1", Upstream: "10.1.1.2", Outgoing: []string{"eth0"}},
			{Source: "10.5.5.5", Group: "239.1.1.1", Flags: "T", Incoming: "eth1", Outgoing: []string{"eth0"}, Packets: 42, Age: "1m0s"},
		},
	})
	j("/api/interfaces", []ifaceView{{Name: "eth0", Up: true, MTU: 1500, Addrs: []string{"10.0.0.1/24"}}})
	j("/api/bgp/rib", fakeBGPRIB())
	j("/api/bgp/neighbors", fakeNeighbors())
	j("/api/system", map[string]any{"RouterID": "10.255.0.1", "ASN": 65001, "hostname": "r1", "Version": "test"})
	mux.HandleFunc("GET /api/config/ios", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		io.WriteString(w, f.config)
	})
	mux.HandleFunc("GET /api/config/raw", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		c, err := parseIOS(f.config)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(c)
	})
	mux.HandleFunc("POST /api/config/save", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.saved = f.config
		f.saves++
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/config/startup", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		io.WriteString(w, f.saved)
	})
	mux.HandleFunc("POST /api/config", func(w http.ResponseWriter, r *http.Request) {
		f.queries = append(f.queries, r.URL.RawQuery)
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Requested-With") != "bgprouter" {
			http.Error(w, "csrf", 403)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.posted = append(f.posted, string(b))
		if f.reject != "" {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": f.reject})
			return
		}
		if f.rejectIf != "" && strings.Contains(string(b), f.rejectIf) {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "refused: " + f.rejectIf})
			return
		}
		// like the daemon: the configuration must parse as a whole
		if _, err := parseIOS(string(b)); err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		f.config = string(b)
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/bgp/received", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("neighbor") != "10.91.1.3" {
			http.Error(w, "Inbound soft reconfiguration not enabled", 400)
			return
		}
		json.NewEncoder(w).Encode([]BGPRouteStatus{
			{Family: "ipv4-unicast", Prefix: "192.168.1.0/24", Best: true, NextHop: "10.91.1.3", From: "10.91.1.3", ASPath: "65002", Origin: "i"},
			{Family: "ipv4-unicast", Prefix: "198.51.100.0/24", NextHop: "10.91.1.3", From: "10.91.1.3", ASPath: "65002 65099", Origin: "i"},
		})
	})
	mux.HandleFunc("/api/bgp/advertised", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]BGPRouteStatus{
			{Family: "ipv4-unicast", Prefix: "172.16.0.0/24", Best: true, NextHop: "10.91.1.2", From: "local", ASPath: "65001 65001", Origin: "i", Weight: 32768},
			{Family: "ipv4-vpn", RD: "65001:7", Prefix: "192.0.2.1/32", Best: true, NextHop: "10.91.1.2", From: "local", Origin: "?", LocalPref: "100", Labels: "16", ExtComm: "RT:65001:7", Weight: 32768},
			{Family: "ipv6-vpn", RD: "65001:7", Prefix: "2001:db8::1/128", Best: true, NextHop: "::ffff:10.91.1.2", From: "local", Origin: "?", LocalPref: "100", Labels: "16", ExtComm: "RT:65001:7", Weight: 32768},
		})
	})
	mux.HandleFunc("POST /api/bgp/clear", func(w http.ResponseWriter, r *http.Request) {
		c := r.URL.Query().Get("neighbor")
		if m := r.URL.Query().Get("mode"); m != "" {
			c += " " + m
		}
		f.clears = append(f.clears, c)
		json.NewEncoder(w).Encode("ok")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	return f, c, out
}

func cliRun(t *testing.T, c *cliCtx, out *strings.Builder, cmd string) string {
	t.Helper()
	out.Reset()
	c.exec(cliTree(), cmd)
	return out.String()
}

func wantLines(t *testing.T, got string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(got, l) {
			t.Errorf("output lacks %q\n---\n%s", l, got)
		}
	}
}

func TestCLIShowIPRoute(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip route")
	wantLines(t, got,
		"Codes: K - kernel route, C - connected, S - static, D - EIGRP or DHCP,",
		"> - selected route, * - FIB route",
		"Gateway of last resort is 10.92.0.1 to network 0.0.0.0/0",
		"D>* 0.0.0.0/0 [254/0] via 10.92.0.1, eth3, 01:30:00",
		"C>* 10.91.1.0/24 is directly connected, eth0, 1d02h00m",
		"B>* 192.168.1.0/24 [20/0] via 10.91.1.3, eth0, 00:05:00",
		"O   192.168.1.0/24 [110/20] via 10.91.2.3, eth1, 00:04:00",
		"i>* 192.168.3.0/24 [115/20] via 10.91.3.3, eth2, 1w3d00h",
	)
	if strings.Contains(got, "2001:db8") {
		t.Error("IPv6 route in the IPv4 table")
	}
	// the selected candidate is listed before the others for the same prefix
	if strings.Index(got, "B>* 192.168.1.0/24") > strings.Index(got, "O   192.168.1.0/24") {
		t.Error("selected route not first")
	}
	got = cliRun(t, c, out, "sh ip ro ospf")
	if !strings.Contains(got, "O>* 192.168.2.1/32") || strings.Contains(got, "B>*") {
		t.Errorf("protocol filter:\n%s", got)
	}
	got = cliRun(t, c, out, "show ipv6 route")
	wantLines(t, got, "B>* 2001:db8:1::/64 [20/0] via fe80::1, eth0, 00:01:00", "Gateway of last resort is not set")
}

func TestCLIShowRouteDetailAndSummary(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip route 192.168.1.77")
	wantLines(t, got,
		"Routing entry for 192.168.1.0/24",
		`Known via "bgp", distance 20, metric 0, best`,
		"Last update 00:05:00 ago",
		"* 10.91.1.3, via eth0",
		`Known via "ospf", distance 110, metric 20`,
	)
	if strings.Contains(got, `"ospf", distance 110, metric 20, best`) {
		t.Error("non-selected route marked best")
	}
	if got := cliRun(t, c, out, "show ip route 192.168.2.1/32"); !strings.Contains(got, "Routing entry for 192.168.2.1/32") {
		t.Errorf("exact prefix:\n%s", got)
	}
	if got := cliRun(t, c, out, "show ip route 192.168.9.0/24"); !strings.Contains(got, "% Network not in table") {
		t.Errorf("missing prefix:\n%s", got)
	}
	// longest match falls back to the default route
	if got := cliRun(t, c, out, "show ip route 8.8.8.8"); !strings.Contains(got, "Routing entry for 0.0.0.0/0") {
		t.Errorf("default route match:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip route summary")
	wantLines(t, got, "Route Source", "bgp           1       1", "ospf          1       1", "Totals        5       5")
}

func TestCLIShowBGP(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip bgp")
	wantLines(t, got,
		"BGP table version is 0, local router ID is 10.255.0.1, vrf id 0",
		"Default local pref 100, local AS 65001",
		"Status codes:  * valid, > best, i internal, r RIB-failure",
		" *>   172.16.0.0/24   0.0.0.0",
		"32768   i",
		" *>   192.168.1.0/24  10.91.1.3",
		" * i                  10.0.0.9",
		" r>   192.168.2.1/32  10.91.1.3", // best BGP path, but OSPF won in the RIB
		"65002 65010 ?",
		"Displayed 3 routes and 4 total paths",
	)
	if strings.Index(got, "10.91.1.3        0") > strings.Index(got, "10.0.0.9") {
		t.Error("best path must be listed first")
	}
	got = cliRun(t, c, out, "show bgp l2vpn evpn")
	wantLines(t, got, "[3]:[0]:[32]:[10.91.4.3]", "10100", "RT:65000:10100 ET:8")
	got = cliRun(t, c, out, "show ip bgp neighbors 10.0.0.9 routes")
	if !strings.Contains(got, "10.0.0.9") || strings.Contains(got, "172.16.0.0") {
		t.Errorf("neighbor routes filter:\n%s", got)
	}
}

func TestCLIShowBGPPrefixDetail(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip bgp 192.168.1.0/24")
	wantLines(t, got,
		"BGP routing table entry for 192.168.1.0/24",
		"Paths: (2 available, best #1)",
		"  65002\n    10.91.1.3 from 10.91.1.3 (192.168.1.1)\n      Origin IGP, metric 0, valid, external, best",
		"  65009 65002\n    10.0.0.9 from 10.0.0.9 (9.9.9.9)\n      Origin IGP, localpref 100, valid, internal",
		"Last update: 5m0s ago",
	)
	got = cliRun(t, c, out, "show ip bgp 172.16.0.5")
	wantLines(t, got, "BGP routing table entry for 172.16.0.0/24", "  Local\n    0.0.0.0 from 0.0.0.0 (10.255.0.1)",
		"Origin IGP, weight 32768, valid, sourced, local, best")
	if got := cliRun(t, c, out, "show ip bgp 8.8.8.8"); !strings.Contains(got, "% Network not in table") {
		t.Errorf("no match:\n%s", got)
	}
}

func TestCLIShowBGPSummaryAndNeighbors(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show bgp summary")
	wantLines(t, got,
		"IPv4 Unicast Summary:",
		"BGP router identifier 10.255.0.1, local AS number 65001 vrf-id 0",
		"BGP table has 4 paths",
		"10.91.1.3  4  65002  120      99       01:02:03  2             4       frr-bgp",
		"IPv6 Unicast Summary:",
		"L2VPN EVPN Summary:",
		"10.91.4.3  4  65004  0        0        never    Active",
		"Total number of neighbors 1",
	)
	if strings.Count(got, "10.91.4.3") != 1 {
		t.Error("EVPN-only neighbor listed under unicast families")
	}
	got = cliRun(t, c, out, "show bgp ipv6 unicast summary")
	if strings.Contains(got, "IPv4 Unicast") || !strings.Contains(got, "IPv6 Unicast Summary:") {
		t.Errorf("single family summary:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip bgp neighbors 10.91.4.3")
	wantLines(t, got, "BGP neighbor is 10.91.4.3, remote AS 65004, local AS 65001, external link", "BGP state = Active",
		"For address family: L2VPN EVPN", "Not negotiated", "Last reset: connection refused")
	if got := cliRun(t, c, out, "show ip bgp neighbors 1.2.3.4"); !strings.Contains(got, "% No such neighbor 1.2.3.4") {
		t.Errorf("unknown neighbor:\n%s", got)
	}
}

func TestCLIOutputFilters(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip route | include >\\*")
	if strings.Contains(got, "O   192.168.1.0/24") || !strings.Contains(got, "B>* 192.168.1.0/24") || strings.Contains(got, "Codes") {
		t.Errorf("include:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip route | exclude ^(Codes|  )")
	if strings.Contains(got, "Codes:") || !strings.Contains(got, "Gateway") {
		t.Errorf("exclude:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip route | begin Gateway")
	if !strings.HasPrefix(got, "Gateway of last resort") {
		t.Errorf("begin:\n%s", got)
	}
	if got := cliRun(t, c, out, "show ip route | count >\\*"); got != "Number of lines which match regexp = 16\n" &&
		!strings.HasPrefix(got, "Number of lines which match regexp = ") {
		t.Errorf("count: %q", got)
	}
	if got := cliRun(t, c, out, "show ip route | inc"); !strings.Contains(got, "Incomplete") {
		t.Errorf("missing argument: %q", got)
	}
	if got := cliRun(t, c, out, "show ip route | grep x"); !strings.Contains(got, "Invalid output modifier") {
		t.Errorf("bad modifier: %q", got)
	}
	if got := cliRun(t, c, out, "show ip route | include ("); !strings.Contains(got, "Invalid regular expression") {
		t.Errorf("bad regexp: %q", got)
	}
	got, _ = applyFilter([]byte("interface eth0\n ip address 1.1.1.1\ninterface eth1\n ip address 2.2.2.2\nrouter bgp 1\n"), "section", "eth1")
	if got != "interface eth1\n ip address 2.2.2.2\n" {
		t.Errorf("section: %q", got)
	}
}

func TestCLITypedParameters(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip route 300.1.1.1")
	if !strings.Contains(got, "show ip route 300.1.1.1\n              ^\n% Invalid input detected at '^' marker.") {
		t.Errorf("invalid address:\n%s", got)
	}
	if got := cliRun(t, c, out, "show ipv6 route 10.0.0.1"); !strings.Contains(got, "Invalid input") {
		t.Errorf("IPv4 address accepted for ipv6:\n%s", got)
	}
	if got := cliRun(t, c, out, "terminal length 9999"); !strings.Contains(got, "Invalid input") {
		t.Errorf("out-of-range number accepted:\n%s", got)
	}
	cliRun(t, c, out, "clear ip bgp 10.91.1.3")
	if got := cliRun(t, c, out, "clear ip bgp 10.91.1"); !strings.Contains(got, "Invalid input") {
		t.Errorf("partial address accepted:\n%s", got)
	}
}

func TestFmtAge(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "00:00:00", 61 * time.Second: "00:01:01", 23*time.Hour + 59*time.Minute: "23:59:00",
		26*time.Hour + 5*time.Minute: "1d02h05m", 15 * 24 * time.Hour: "2w1d00h",
	} {
		if got := fmtAge(testNow.Add(-d), testNow); got != want {
			t.Errorf("fmtAge(%v) = %s, want %s", d, got, want)
		}
	}
	if fmtAge(time.Time{}, testNow) != "" {
		t.Error("zero time")
	}
}

// ---------------------------------------------------------------- configure terminal

// configure feeds lines to "configure terminal" as a paste: input is always waiting, so
// the session applies everything once, at "end". configureLive types them one at a time.
func configure(t *testing.T, c *cliCtx, out *strings.Builder, lines ...string) string {
	t.Helper()
	c.pending = func() bool { return true }
	defer func() { c.pending = nil }()
	return configureLines(t, c, out, lines...)
}

func configureLive(t *testing.T, c *cliCtx, out *strings.Builder, lines ...string) string {
	t.Helper()
	c.pending = nil
	return configureLines(t, c, out, lines...)
}

func configureLines(t *testing.T, c *cliCtx, out *strings.Builder, lines ...string) string {
	t.Helper()
	out.Reset()
	c.readLine = func(string) (string, error) {
		if len(lines) == 0 {
			return "", io.EOF
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
	if err := c.configure(); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 0 {
		t.Fatalf("session ended early, left: %q", lines)
	}
	return out.String()
}

// "no neighbor" takes the address-family lines of the neighbor with it.
func TestCLINoNeighborRemovesAddressFamilyLines(t *testing.T) {
	for _, line := range []string{"no neighbor 10.1.1.1", "no neighbor 10.1.1.1 remote-as 65002"} {
		f, c, out := newFakeRouter(t)
		configure(t, c, out, "router bgp 65001", "neighbor 10.1.1.1 remote-as 65002",
			"address-family ipv4 unicast", "neighbor 10.1.1.1 activate", "exit", "end")
		configure(t, c, out, "router bgp 65001", line, "end")
		f.mu.Lock()
		got := f.config
		f.mu.Unlock()
		if strings.Contains(got, "10.1.1.1") {
			t.Errorf("%s left lines behind:\n%s\n%s", line, got, out)
		}
	}
}

func TestCLIConfigureTerminal(t *testing.T) {
	f, c, out := newFakeRouter(t)
	got := configure(t, c, out,
		"hostname r2", // replaces hostname r1
		"int eth0",
		"desc new uplink", // replaces the description
		"ip address 10.0.0.2 255.255.255.0",
		"ipv6 address 2001:db8::1/64",
		"router bgp 65001", // enclosing-mode command leaves interface mode
		"neighbor 10.1.1.1 remote-as 65002",
		"no neighbor 9.9.9.9", // removes both lines of that neighbor
		"address-family ipv4 unicast",
		"neighbor 10.1.1.1 activate",
		"network 192.168.50.0 mask 255.255.255.0",
		"exit",
		"exit",
		"no ip routing",
		"ip route 10.9.0.0 255.255.0.0 10.0.0.254",
		"ip route 10.9.0.0 255.255.0.0 10.0.0.254 5", // same route, new distance: replaces
		"end",
	)
	if !strings.Contains(got, "Enter configuration commands") || !strings.Contains(got, "differs from the saved one") {
		t.Fatalf("session output:\n%s", got)
	}
	if len(f.posted) != 1 {
		t.Fatalf("posted %d times", len(f.posted))
	}
	cfg, err := parseIOS(f.posted[0])
	if err != nil {
		t.Fatalf("posted configuration invalid: %v\n%s", err, f.posted[0])
	}
	if cfg.Hostname != "r2" || cfg.Interfaces[0].Description != "new uplink" ||
		strings.Join(cfg.Interfaces[0].Addresses, ",") != "10.0.0.2/24,2001:db8::1/64" {
		t.Errorf("interface: %q %+v", cfg.Hostname, cfg.Interfaces)
	}
	if len(cfg.BGP.Neighbors) != 1 || cfg.BGP.Neighbors[0].Address != "10.1.1.1" || cfg.BGP.Neighbors[0].Families[0] != "ipv4" {
		t.Errorf("neighbors %+v", cfg.BGP.Neighbors)
	}
	if cfg.BGP.Networks[0] != "192.168.50.0/24" || *cfg.IPForwarding {
		t.Errorf("network %v forwarding %v", cfg.BGP.Networks, *cfg.IPForwarding)
	}
	if len(cfg.StaticRoutes) != 1 || cfg.StaticRoutes[0].Distance != 5 {
		t.Errorf("static routes %+v", cfg.StaticRoutes)
	}
	if strings.Count(f.posted[0], "hostname") != 1 || strings.Contains(f.posted[0], "ip routing\n") && strings.Contains(f.posted[0], "\nip routing") {
		t.Errorf("duplicate settings in candidate:\n%s", f.posted[0])
	}
}

func TestCLIConfigureErrorsAndModes(t *testing.T) {
	f, c, out := newFakeRouter(t)
	got := configure(t, c, out,
		"interface eth0",
		"ip address 10.0.0.1 255.255.255.300", // bad mask token
		"frobnicate",
		"no description",
		"no description", // nothing left to remove
		"do show ip route 192.168.2.1",
	)
	wantLines(t, got,
		"ip address 10.0.0.1 255.255.255.300\n                    ^\n% Invalid input detected at '^' marker.",
		"frobnicate\n^\n% Invalid input",
		"% Nothing to remove",
		"Routing entry for 192.168.2.1/32",
	)
	if len(f.posted) != 1 || strings.Contains(f.posted[0], "description old") {
		t.Fatalf("only the one real change (no description) is posted: %q", f.posted)
	}
	f.posted = nil
	// no change: end does not post
	configure(t, c, out, "hostname r1", "end")
	if len(f.posted) != 0 {
		t.Fatal("unchanged configuration was posted")
	}
	// the daemon rejects the line: it is refused at once and leaves nothing behind
	f.reject = "interface lan9: no such interface"
	got = configureLive(t, c, out, "hostname r3", "hostname r5", "end")
	wantLines(t, got, "% Configuration rejected: interface lan9: no such interface")
	if len(f.posted) != 2 {
		t.Fatalf("each line is applied on its own: %q", f.posted)
	}
	f.reject = ""
	f.posted = nil
	// "hostname r3" was not kept by the failed session: the candidate is rebuilt from the router
	got = configureLive(t, c, out, "end")
	if len(f.posted) != 0 {
		t.Fatalf("a session without changes posted %q", f.posted)
	}
	f.posted = nil
	// EOF behaves like end
	configure(t, c, out, "hostname r4")
	if len(f.posted) != 1 || !strings.Contains(f.posted[0], "hostname r4") {
		t.Fatalf("EOF applies: %q", f.posted)
	}
}

func TestCLIConfigureScriptFromC(t *testing.T) {
	f, c, out := newFakeRouter(t)
	cmds := []string{"show ip route summary", "configure terminal", "hostname scripted", "end", "show ip bgp summary"}
	defer func() { c.pending = nil }()
	c.readLine = func(string) (string, error) {
		if len(cmds) == 0 {
			return "", io.EOF
		}
		l := cmds[0]
		cmds = cmds[1:]
		return l, nil
	}
	out.Reset()
	if rc := c.script(cliTree()); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, out.String())
	}
	if len(f.posted) != 1 || !strings.Contains(f.posted[0], "hostname scripted") || !strings.Contains(out.String(), "IPv4 Unicast Summary") {
		t.Fatalf("script: %q\n%s", f.posted, out.String())
	}
}

func TestCLIConfigHelpInMode(t *testing.T) {
	_, c, out := newFakeRouter(t)
	s := &cfgSession{c: c, exec: cliTree(), modes: []string{modeGlobal, modeIf}}
	h := strings.Join(help(s.root(), ""), "\n")
	for _, w := range []string{"description", "ip", "ipv6", "no", "exit", "end", "do"} {
		if !strings.Contains(h, "  "+w) {
			t.Errorf("interface mode '?' lacks %s:\n%s", w, h)
		}
	}
	if strings.Contains(h, "router") {
		t.Error("global commands listed in interface mode help")
	}
	if s.prompt() != "r1(config-if)# " {
		t.Errorf("prompt %q", s.prompt())
	}
	_ = out
}

func TestCLIRouteMapSession(t *testing.T) {
	f, c, out := newFakeRouter(t)
	got := configure(t, c, out,
		"ip prefix-list CUST seq 5 permit 192.0.2.0/24 le 28",
		"ip prefix-list CUST seq 5 permit 192.0.2.0/24 le 26", // same seq: replaces
		"bgp community-list standard NOEXP permit no-export",
		"route-map IN permit 10",
		"match ip address prefix-list CUST",
		"set local-preference 150",
		"set local-preference 250", // replaces
		"set community 65001:1 additive",
		"set ip next-hop 10.0.0.9",
		"set ip next-hop peer-address", // replaces the address form
		"exit",
		"route-map IN deny 20",
		"match community NOEXP",
		"router bgp 65001",
		"neighbor 9.9.9.9 route-map IN in",
		"no neighbor 9.9.9.9 send-community large",
		"end",
	)
	if !strings.Contains(got, "differs from the saved one") {
		t.Fatalf("session:\n%s", got)
	}
	cfg, err := parseIOS(f.posted[0])
	if err != nil {
		t.Fatalf("%v\n%s", err, f.posted[0])
	}
	p := cfg.Policy
	if e := p.PrefixLists["CUST"]; len(e) != 1 || e[0].LE != 26 {
		t.Errorf("prefix-list %+v", e)
	}
	in := p.RouteMaps["IN"]
	if len(in) != 2 || *in[0].Set.LocalPref != 250 || in[0].Set.NextHop != "peer-address" || in[1].Match.Community != "NOEXP" {
		t.Errorf("route-map %+v\n%s", in, f.posted[0])
	}
	n := cfg.BGP.Neighbors[0]
	if n.RouteMapIn != "IN" || len(n.NoSendCommunity) != 1 {
		t.Errorf("neighbor %+v", n)
	}
	if strings.Count(f.posted[0], "set local-preference") != 1 || strings.Count(f.posted[0], "set ip next-hop") != 1 {
		t.Errorf("duplicate set lines:\n%s", f.posted[0])
	}

	got = cliRun(t, c, out, "show route-map IN")
	wantLines(t, got, "route-map: IN, permit, sequence 10", "  Match clauses:\n    ip address prefix-list CUST",
		"    local-preference 250", "    community 65001:1 additive", "route-map: IN, deny, sequence 20", "    Exit routemap")
	got = cliRun(t, c, out, "show ip prefix-list")
	wantLines(t, got, "ip prefix-list CUST: 1 entries", "   seq 5 permit 192.0.2.0/24 le 26")
	got = cliRun(t, c, out, "show bgp community-list NOEXP")
	wantLines(t, got, "Community standard list NOEXP", "    permit no-export")
	got = cliRun(t, c, out, "show route-map NOPE")
	wantLines(t, got, "% route-map NOPE not found")

	// the route-map mode prompt and help
	s := &cfgSession{c: c, exec: cliTree(), modes: []string{modeGlobal, modeRouteMap}}
	wantLines(t, strings.Join(help(s.root(), ""), "\n"), "  match", "  set", "  on-match", "  call", "  exit")
	wantLines(t, strings.Join(help(s.root(), "set "), "\n"), "local-preference", "large-community", "extcommunity", "comm-list", "as-path", "weight")
	wantLines(t, strings.Join(help(s.root(), "set community "), "\n"), "LINE")
	if s.prompt() != "r1(config-route-map)# " {
		t.Errorf("prompt %q", s.prompt())
	}
}

func TestCLIShowBGPCommunities(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip bgp 192.168.1.0/24")
	wantLines(t, got, "      Community: 65002:1 no-export", "      Large Community: 65002:0:1")
}

func TestCLICiscoAliases(t *testing.T) {
	_, c, out := newFakeRouter(t)
	for _, cmd := range []string{"show ip interface brief", "sh ip int br"} {
		wantLines(t, cliRun(t, c, out, cmd), "Interface")
	}
	wantLines(t, cliRun(t, c, out, "show ipv6 interface brief"), "[up/up]") // the IOS layout, no header
	if cliRun(t, c, out, "show clock") == "" {
		t.Error("show clock printed nothing")
	}
}

// "r" (RIB-failure) is only for unicast paths learned from a peer: never for VPN paths (not
// installed as they are, and a prefix without its RD matches no one table), nor for paths
// this router originates, whose own route forwards. A VPN prefix that is also in the global
// table used to show "r" because it was checked against that table by prefix only.
func TestCLIShowBGPRIBFailureOnlyForLearnedUnicast(t *testing.T) {
	mux := http.NewServeMux()
	j := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	pfx := netip.MustParsePrefix
	j("/api/rib", []RIBEntry{
		{Route: Route{Prefix: pfx("0.0.0.0/0"), Proto: "static", Distance: 1}, Selected: true, FIB: true},
		{Route: Route{Prefix: pfx("10.100.5.0/24"), Proto: "connected"}, Selected: true, FIB: true},
		{Route: Route{Prefix: pfx("192.168.2.1/32"), Proto: "ospf", Distance: 110}, Selected: true, FIB: true},
	})
	j("/api/bgp/rib", []BGPRouteStatus{
		{Family: "ipv4-vpn", RD: "203873:200", Prefix: "0.0.0.0/0", Best: true, NextHop: "0.0.0.0", From: "local", Origin: "i", Weight: 32768},
		{Family: "ipv4-vpn", RD: "203873:200", Prefix: "10.100.5.0/24", Best: true, NextHop: "0.0.0.0", From: "local", Origin: "?", Weight: 32768},
		{Family: "ipv4-vpn", RD: "65011:100", Prefix: "10.100.5.0/24", Best: true, Internal: true, NextHop: "10.100.255.254", From: "10.100.255.254", Origin: "?", LocalPref: "100"},
		{Family: "ipv4-unicast", Prefix: "10.100.5.0/24", Best: true, NextHop: "0.0.0.0", From: "local", Origin: "?", Weight: 32768},
		{Family: "ipv4-unicast", Prefix: "192.168.2.1/32", Best: true, NextHop: "10.91.1.3", From: "10.91.1.3", ASPath: "65002", Origin: "?"},
	})
	j("/api/system", map[string]any{"RouterID": "10.64.0.1", "ASN": 203873})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}

	got := cliRun(t, c, out, "show bgp vpnv4 unicast all")
	wantLines(t, got, " *>   0.0.0.0/0", " *>   10.100.5.0/24", " *>i  10.100.5.0/24", "Displayed 3 routes and 3 total paths")
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, " r") {
			t.Errorf("VPN paths marked RIB-failure:\n%s", got)
		}
	}
	got = cliRun(t, c, out, "show ip bgp")
	wantLines(t, got, "*>  10.100.5.0/24", "r>  192.168.2.1/32") // originated: valid; learned, OSPF won: r
}
