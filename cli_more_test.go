package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newStatusCLI serves the given JSON bodies by path and returns a CLI client for them.
func newStatusCLI(t *testing.T, bodies map[string]any) (*cliCtx, *strings.Builder) {
	t.Helper()
	mux := http.NewServeMux()
	for path, v := range bodies {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}, out
}

func TestCLIShowVersion(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show version")
	wantLines(t, got, "bgprouter Software, Version test", "r1 uptime is", "Router ID 10.255.0.1", "Routing protocols enabled:")
}

func TestCLIShowRunningAndStartupConfig(t *testing.T) {
	_, c, out := newFakeRouter(t)
	for _, cmd := range []string{"show running-config", "show startup-config"} {
		got := cliRun(t, c, out, cmd)
		wantLines(t, got, "hostname r1", "interface eth0", " ip address 10.0.0.1 255.255.255.0", "router bgp 65001")
	}
}

func TestCLIShowInterfacesBrief(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/interfaces": []ifaceView{
		{Name: "eth0", Up: true, MTU: 1500, Addrs: []string{"10.91.1.2/24", "fd00::2/64"}},
		{Name: "eth1", MTU: 9000},
	}})
	got := cliRun(t, c, out, "show interfaces brief")
	wantLines(t, got, "Interface", "IP-Address", "Status", "Protocol", "MTU",
		"10.91.1.2/24", "fd00::2/64", "unassigned")
	if !strings.Contains(got, "up") || !strings.Contains(got, "down") {
		t.Errorf("want both up and down interfaces:\n%s", got)
	}
}

func ospfFixture() OSPFStatus {
	return OSPFStatus{
		RouterID: "10.255.0.1", Area: "0.0.0.0",
		Interfaces: []OSPFIfaceStatus{{Name: "eth1", Address: "10.91.2.2/24", State: "DR", Type: "broadcast", Cost: 10, DR: "10.91.2.2", BDR: "10.91.2.3", Nbrs: 1}},
		Neighbors:  []OSPFNeighborStatus{{RouterID: "192.168.2.1", Address: "10.91.2.3", Interface: "eth1", Priority: 1, State: "full", Role: "BDR", DeadIn: "00:00:35"}},
		LSDB: []OSPFLSAStatus{
			{Type: 1, ID: "10.255.0.1", Adv: "10.255.0.1", Age: 12, Seq: "80000003", Checksum: "abcd", Self: true},
			{Type: 5, ID: "172.16.0.0", Adv: "192.168.2.1", Age: 40, Seq: "80000001", Checksum: "1234"},
		},
	}
}

func TestCLIShowOSPF(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/ospf": ospfFixture()})
	wantLines(t, cliRun(t, c, out, "show ip ospf"),
		`Routing Process "ospf" with ID 10.255.0.1`,
		"Area 0.0.0.0: 1 interfaces, 1 neighbors, 2 LSAs, 0 routes")

	wantLines(t, cliRun(t, c, out, "show ip ospf neighbor"),
		"Neighbor ID", "Dead Time", "192.168.2.1", "FULL/BDR", "00:00:35", "10.91.2.3", "eth1")

	wantLines(t, cliRun(t, c, out, "show ip ospf interface"),
		"eth1 is up, line protocol is up",
		"Internet Address 10.91.2.2/24, Area 0.0.0.0",
		"Network Type BROADCAST, Cost: 10",
		"Designated Router 10.91.2.2, Backup Designated router 10.91.2.3",
		"Neighbor Count is 1")

	got := cliRun(t, c, out, "show ip ospf database")
	wantLines(t, got, "OSPF Router with ID (10.255.0.1)",
		"Router Link States (Area 0.0.0.0)", "Type-5 AS External Link States",
		"0x80000003", "0xabcd", "172.16.0.0", "192.168.2.1")
	if strings.Contains(got, "Type-5 AS External Link States (Area") {
		t.Errorf("external LSAs are not per-area:\n%s", got)
	}
}

func TestCLIShowISIS(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/isis": ISISStatus{
		SystemID:  "0000.0000.0001",
		Adjacency: []ISISAdjStatus{{System: "frr-isis", Interface: "eth2", State: "up", Holdtime: "27", IPv4: "10.91.3.3"}},
		LSDB: []ISISLSPStatus{
			{ID: "0000.0000.0001.00-00", Seq: "0x00000004", Checksum: "0xbeef", Lifetime: 1100, Self: true},
			{ID: "frr-isis.00-00", Seq: "0x00000002", Checksum: "0xcafe", Lifetime: 900},
		},
	}})
	wantLines(t, cliRun(t, c, out, "show isis neighbors"),
		"System Id", "Holdtime", "frr-isis", "eth2", "10.91.3.3", "UP", "27")

	got := cliRun(t, c, out, "show isis database")
	wantLines(t, got, "IS-IS Level-2 Link State Database:", "LSPID", "LSP Seq Num",
		"0000.0000.0001.00-00 *", "0xbeef", "frr-isis.00-00", "1100", "0/0/0")
	if strings.Contains(got, "frr-isis.00-00 *") {
		t.Errorf("only our own LSP carries the * marker:\n%s", got)
	}
}

func TestCLIShowEVPN(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/evpn": []EVPNVNIStatus{{
		VNI: 10100, RD: "10.255.0.1:10100", ImportRT: []string{"65000:10100"}, ExportRT: []string{"65000:10100"},
		Bridge: "br10100", VXLAN: "vx10100",
		LocalMACs:   []string{"aa:aa:aa:00:00:01"},
		RemoteMACs:  map[string]string{"bb:bb:bb:00:00:02": "10.91.4.3", "bb:bb:bb:00:00:01": "10.91.4.3"},
		RemoteVTEPs: []string{"10.91.4.3"},
	}}})
	wantLines(t, cliRun(t, c, out, "show evpn vni"),
		"VNI", "# Remote VTEPs", "10100", "L2", "vx10100", "br10100", "10.255.0.1:10100", "65000:10100",
		"VNI 10100 remote VTEPs (ingress replication): 10.91.4.3")

	got := cliRun(t, c, out, "show evpn mac vni all")
	wantLines(t, got, "VNI 10100 #MACs (local and remote) 3",
		"aa:aa:aa:00:00:01", "local", "br10100", "bb:bb:bb:00:00:02", "remote", "10.91.4.3")
	if strings.Index(got, "bb:bb:bb:00:00:01") > strings.Index(got, "bb:bb:bb:00:00:02") {
		t.Errorf("remote MACs must be sorted:\n%s", got)
	}
	if cliRun(t, c, out, "show evpn mac") != got {
		t.Errorf("show evpn mac and show evpn mac vni all differ")
	}
}

func TestCLIShowDHCPBinding(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/dhcp/leases": []DHCPLeaseStatus{
		{Interface: "eth3", IP: "192.168.50.10", MAC: "aa:bb:cc:dd:ee:ff", Hostname: "laptop", Expires: "2026/06/01 13:00:00", State: "active"},
	}})
	want := []string{"IP address", "Hardware address", "192.168.50.10", "aa:bb:cc:dd:ee:ff", "laptop", "eth3", "active"}
	wantLines(t, cliRun(t, c, out, "show ip dhcp binding"), want...)
	wantLines(t, cliRun(t, c, out, "show dhcp binding"), want...)
}

func TestCLIShowFirewall(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/firewall": "table inet filter {\n}\n"})
	wantLines(t, cliRun(t, c, out, "show firewall"), "table inet filter {")
}

func TestCLIShowKV(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{
		"/api/wan": map[string]any{"mode": "dhcp", "address": "192.0.2.10/24"},
		"/api/dns": map[string]any{"domain": "home", "statistics": map[string]any{"queries": 12}},
	})
	wantLines(t, cliRun(t, c, out, "show wan"), "mode", "dhcp", "address", "192.0.2.10/24")
	wantLines(t, cliRun(t, c, out, "show dns"), "Domain home", "queries", "12")
}

func TestCLIShowVPNSummaries(t *testing.T) {
	_, c, out := newFakeRouter(t)
	// The fake router has no VPN routes; the commands must still run and say so.
	for _, cmd := range []string{"show bgp ipv4 vpn", "show bgp ipv6 vpn"} {
		got := cliRun(t, c, out, cmd)
		if strings.Contains(got, "%") {
			t.Errorf("%q reported an error:\n%s", cmd, got)
		}
	}
}

func TestCLIShowBGPIPv6Unicast(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show bgp ipv6 unicast")
	wantLines(t, got, "2001:db8:1::/64", "fe80::1")
	if strings.Contains(got, "192.168.1.0/24") {
		t.Errorf("an IPv6 table must not list IPv4 routes:\n%s", got)
	}
}

func TestCLIShowBGPEVPN(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show bgp l2vpn evpn")
	wantLines(t, got, "[3]:[0]:[32]:[10.91.4.3]")
	if strings.Contains(got, "192.168.1.0/24") {
		t.Errorf("an EVPN table must not list IPv4 routes:\n%s", got)
	}
}

func TestCLIShowISISExtended(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/isis": ISISStatus{
		SystemID: "0000.0000.0001", Hostname: "r1", Area: "490001", IsType: "level-1-2", MetricStyle: "transition", Overload: true,
		Uptime: "5m0s",
		Levels: []ISISLevelStatus{{Level: 1, LSPs: 3, SPFRuns: 4, Routes: 2, Attached: true}, {Level: 2, LSPs: 5, SPFRuns: 6, Routes: 7, Auth: "md5"}},
		Circuits: []ISISCircuitStatus{{Name: "eth0", State: "Up", Type: "lan", Levels: "L1L2", Metric: 10, Hello: 3, Mult: 10, Priority: 64, ID: 1,
			Auth: "hmac-sha-256", Adjs: 1, DIS: "L1: r2.01, L2: r2.01", Address: "10.0.0.0/24"}},
		Adjacency: []ISISAdjStatus{{System: "r2", Interface: "eth0", State: "Up", Holdtime: "9s", IPv4: "10.0.0.2", IPv6: "fe80::2", SNPA: "02:00:00:00:00:02",
			Level: "L1", Type: "lan", Priority: 100, Area: "490001", Uptime: "1m0s"}},
		LSDB: []ISISLSPStatus{
			{ID: "r1.00-00", Seq: "0x00000003", Checksum: "0xaaaa", Lifetime: 1100, Self: true, Level: 1, Flags: "1/0/1",
				Detail: []string{"Hostname: r1", "Extended IP Reachability: 10.0.0.0/24 (Metric: 10)"}},
			{ID: "r2.01-00", Seq: "0x00000001", Checksum: "0xbbbb", Lifetime: 900, Level: 2, Flags: "0/0/0"},
		},
		Topology:  []ISISTopoStatus{{Level: 1, Node: "r1"}, {Level: 1, Node: "r2", Metric: 10, NextHop: "10.0.0.2", Interface: "eth0", Parent: "r1"}},
		Hostnames: map[string]string{"0000.0000.0001": "r1", "0000.0000.0002": "r2"},
	}})
	wantLines(t, cliRun(t, c, out, "show isis summary"), "hostname r1, system ID 0000.0000.0001, area 490001",
		"IS-type: level-1-2, metric-style: transition, overload bit: set", "Level-1: 3 LSPs, 4 SPF runs, 2 routes, attached",
		"Level-2: 5 LSPs, 6 SPF runs, 7 routes, authentication md5", "Circuits: 1, adjacencies up: 1")
	wantLines(t, cliRun(t, c, out, "show isis interface"), "CircId", "0x01", "lan", "L1L2", "L1: r2.01, L2: r2.01")
	wantLines(t, cliRun(t, c, out, "show isis interface detail"), "Interface eth0, state Up, circuit id 0x01",
		"Hello interval 3s, multiplier 10, priority 64", "Authentication: hmac-sha-256", "DIS: L1: r2.01, L2: r2.01")
	wantLines(t, cliRun(t, c, out, "show isis neighbors detail"), "SNPA 02:00:00:00:00:02, area 490001, uptime 1m0s",
		"IPv4 10.0.0.2, IPv6 fe80::2, priority 100", "L1")
	got := cliRun(t, c, out, "show isis database level-1 detail")
	wantLines(t, got, "IS-IS Level-1 Link State Database:", "r1.00-00 *", "1/0/1", "Hostname: r1", "Extended IP Reachability: 10.0.0.0/24")
	if strings.Contains(got, "r2.01-00") || strings.Contains(got, "Level-2") {
		t.Errorf("level filter ignored:\n%s", got)
	}
	got = cliRun(t, c, out, "show isis database")
	wantLines(t, got, "IS-IS Level-1 Link State Database:", "IS-IS Level-2 Link State Database:", "r2.01-00")
	if strings.Contains(got, "Hostname: r1") {
		t.Errorf("plain database must not decode LSPs:\n%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show isis topology"), "paths to level-1 routers", "r2", "10.0.0.2", "eth0")
	wantLines(t, cliRun(t, c, out, "show isis hostname"), "0000.0000.0001 *", "r1", "0000.0000.0002", "r2")
}

func TestCLIShowOSPFAreas(t *testing.T) {
	st := OSPFStatus{RouterID: "2.2.2.2", Area: "0.0.0.0", ABR: true, ASBR: true,
		Areas:      []OSPFAreaStatus{{ID: "0.0.0.0", Type: "normal", Interfaces: 1}, {ID: "0.0.0.1", Type: "totally stubby", Interfaces: 1, Ranges: 2}},
		Interfaces: []OSPFIfaceStatus{{Name: "eth1", Address: "10.0.12.0/24", Area: "0.0.0.1", State: "Point-To-Point", Type: "point-to-point", Cost: 10}},
		LSDB: []OSPFLSAStatus{
			{Type: 1, ID: "2.2.2.2", Adv: "2.2.2.2", Area: "0.0.0.0", Seq: "80000001", Checksum: "aaaa"},
			{Type: 3, ID: "10.1.1.1", Adv: "2.2.2.2", Area: "0.0.0.1", Seq: "80000001", Checksum: "bbbb"},
			{Type: 5, ID: "172.16.0.0", Adv: "3.3.3.3", Seq: "80000001", Checksum: "cccc"}}}
	c, out := newStatusCLI(t, map[string]any{"/api/ospf": st})
	wantLines(t, cliRun(t, c, out, "show ip ospf"),
		"It is an area border and autonomous system boundary router",
		"Area 0.0.0.1 (totally stubby): 1 interfaces, 2 ranges")
	wantLines(t, cliRun(t, c, out, "show ip ospf interface"), "Internet Address 10.0.12.0/24, Area 0.0.0.1")
	wantLines(t, cliRun(t, c, out, "show ip ospf database"),
		"Router Link States (Area 0.0.0.0)", "Summary Net Link States (Area 0.0.0.1)", "Type-5 AS External Link States")
}
