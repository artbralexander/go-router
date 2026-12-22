package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseIGMP6(t *testing.T) {
	text := `1    lo              ff020000000000000000000000000001     1 0000000C 0
2    eth0            ff0200000000000000000001ff000001     1 00000004 0
2    eth0            ff020000000000000000000000000002     1 00000004 0
3    eth1.100        ff020000000000000000000000000001     1 0000000C 0
bad line
4    eth2            zz020000000000000000000000000001     1 0000000C 0
`
	got := parseIGMP6(text)
	if !slices.Equal(got["eth0"], []string{"ff02::1:ff00:1", "ff02::2"}) || !slices.Equal(got["eth1.100"], []string{"ff02::1"}) || len(got) != 3 {
		t.Errorf("%v", got)
	}
}

// ipv6Rig: a fake daemon with interfaces in the default table and in VRF red, and an RA
// daemon on eth0.
func ipv6Rig(t *testing.T) (*cliCtx, *strings.Builder) {
	t.Helper()
	mux := http.NewServeMux()
	js := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	js("/api/interfaces", []ifaceView{
		{Name: "lo", Up: true, MTU: 65536, Oper: "unknown", Addrs: []string{"127.0.0.1/8", "::1/128"}},
		{Name: "eth0", Up: true, MTU: 1500, Oper: "up", Addrs: []string{"10.0.0.1/24", "2001:db8::1/64", "2001:db8:1::1/48", "fe80::1/64"},
			IPv6: &ifaceIPv6{DADTransmits: 1, ReachableMS: 30000, RetransMS: 1000, Forwarding: true, Groups: []string{"ff02::1", "ff02::2", "ff02::1:ff00:1"}}},
		{Name: "eth1", Up: true, MTU: 9000, Oper: "down", VRF: "red", Addrs: []string{"fe80::2/64", "2001:db8:2::1/64"},
			IPv6: &ifaceIPv6{DADTransmits: 0, MTU6: 1500}},
		{Name: "eth2", Up: false, MTU: 1500, Addrs: []string{"192.0.2.1/24"}},
		{Name: "eth3", Up: true, MTU: 1500, Oper: "up", Addrs: []string{"fe80::3/64"}, IPv6: &ifaceIPv6{Disabled: true}},
	})
	js("/api/ra", []RAStatus{{Interface: "eth0", Interval: "3m20s", Lifetime: 1800, Managed: true, Other: true,
		Preference: "high", Prefixes: []string{"2001:db8::/64"}, RDNSS: []string{"2001:db8::53"}}})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}, out
}

func TestCLIShowIPv6Interface(t *testing.T) {
	c, out := ipv6Rig(t)
	got := cliRun(t, c, out, "show ipv6 interface eth0")
	wantLines(t, got,
		"eth0 is up, line protocol is up\n  IPv6 is enabled, link-local address is fe80::1\n",
		"  Global unicast address(es):\n    2001:db8::1, subnet is 2001:db8::/64\n    2001:db8:1::1, subnet is 2001:db8:1::/48\n",
		"  Joined group address(es):\n    ff02::1\n    ff02::2\n    ff02::1:ff00:1\n",
		"  MTU is 1500 bytes",
		"  ND DAD is enabled, number of DAD attempts: 1",
		"  ND reachable time is 30000 milliseconds",
		"  ND retransmit interval is 1000 milliseconds",
		"  ND router advertisements are sent every 200 seconds",
		"  ND router advertisements live for 1800 seconds",
		"  ND advertised default router preference is High",
		"  Hosts use DHCP to obtain routable addresses.",
		"  Hosts use DHCP to obtain other configuration.",
		"  ND advertised prefix 2001:db8::/64",
		"  ND advertised DNS server 2001:db8::53",
	)
	if strings.Contains(got, "10.0.0.1") || strings.Contains(got, "VPN Routing") {
		t.Errorf("IPv4 or VRF in the IPv6 view:\n%s", got)
	}
	got = cliRun(t, c, out, "show ipv6 interface eth1")
	wantLines(t, got, "eth1 is down, line protocol is down", `  VPN Routing/Forwarding "red"`, "link-local address is fe80::2",
		"2001:db8:2::1, subnet is 2001:db8:2::/64", "  MTU is 1500 bytes", "  ND DAD is disabled",
		"  ND router advertisements are not sent")
	wantLines(t, cliRun(t, c, out, "show ipv6 interface eth2"), "eth2 is administratively down, line protocol is down", "  IPv6 is not enabled")
	wantLines(t, cliRun(t, c, out, "show ipv6 interface eth3"), "  IPv6 is disabled")
	wantLines(t, cliRun(t, c, out, "show ipv6 interface lo"), "link-local address is unassigned", "::1, subnet is ::1/128")
	wantLines(t, cliRun(t, c, out, "show ipv6 interface eth9"), "Invalid interface")

	// all: only the interfaces with IPv6, as on IOS
	got = cliRun(t, c, out, "show ipv6 interface")
	if n := strings.Count(got, "line protocol is"); n != 3 || strings.Contains(got, "eth2 ") || strings.Contains(got, "eth3 ") {
		t.Errorf("all (%d):\n%s", n, got)
	}
	got = cliRun(t, c, out, "show ipv6 interface vrf red")
	if strings.Count(got, "line protocol is") != 1 || !strings.Contains(got, "eth1 is down") {
		t.Errorf("vrf red:\n%s", got)
	}
}

func TestCLIShowIPv6InterfaceBrief(t *testing.T) {
	c, out := ipv6Rig(t)
	got := cliRun(t, c, out, "show ipv6 interface brief")
	wantLines(t, got,
		"eth0                   [up/up]\n    fe80::1\n    2001:db8::1\n    2001:db8:1::1\n",
		"eth1                   [down/down]\n    fe80::2\n    2001:db8:2::1\n",
		"eth2                   [administratively down/down]\n    unassigned\n",
		"eth3                   [up/up]\n    unassigned\n",
	)
	if strings.Contains(got, "10.0.0.1") {
		t.Errorf("IPv4 in the brief:\n%s", got)
	}
	got = cliRun(t, c, out, "sh ipv6 int br vrf red")
	if strings.Count(got, "[") != 1 || !strings.Contains(got, "eth1") {
		t.Errorf("brief vrf red:\n%s", got)
	}
}

func TestCLIShowIPv6InterfaceCiscoNames(t *testing.T) {
	c, out := ipv6Rig(t)
	c.cisco = true
	for _, name := range []string{"gi0/0/0", "GigabitEthernet0/0/0", "eth0"} {
		if got := cliRun(t, c, out, "show ipv6 interface "+name); !strings.Contains(got, "GigabitEthernet0/0/0 is up") ||
			!strings.Contains(got, "ND router advertisements are sent") { // the RA status matched by its Cisco name too
			t.Errorf("show ipv6 interface %s:\n%s", name, got)
		}
	}
}

// The endpoint adds the VRF from the configuration; the CLI completes interface names.
func TestShowIPv6InterfaceEndToEnd(t *testing.T) {
	e := newE2ERig(t, `router-id 1.1.1.1
vrf definition blue
 table 1001
!
interface eth1
 vrf forwarding blue
 ipv6 address 2001:db8::1/64
`)
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{
			{Name: "eth0", Physical: true, Up: true, MTU: 1500, Addrs: []string{"fe80::a/64"}},
			{Name: "eth1", Physical: true, Up: true, MTU: 1500, Addrs: []string{"2001:db8::1/64", "fe80::b/64"}},
		}, nil
	}
	views, err := e.r.interfaceViews()
	if err != nil || len(views) != 2 || views[0].VRF != "" || views[1].VRF != "blue" {
		t.Fatalf("%v %+v", err, views)
	}
	got := cliRun(t, e.c, e.out, "show ipv6 interface eth1")
	wantLines(t, got, `  VPN Routing/Forwarding "blue"`, "2001:db8::1, subnet is 2001:db8::/64")
	got = cliRun(t, e.c, e.out, "show ipv6 interface vrf blue")
	if strings.Contains(got, "eth0") || !strings.Contains(got, "eth1") {
		t.Errorf("vrf blue:\n%s", got)
	}
	ed := newLineEditor(strings.NewReader(""), e.out)
	e.c.attachEditor(ed, cliTree())
	for line, want := range map[string]string{
		"show ipv6 interface bri":  "show ipv6 interface brief ",
		"show ipv6 interface et":   "show ipv6 interface eth",
		"show ipv6 interface eth1": "show ipv6 interface eth1 ",
	} {
		if got, opts := ed.complete(line); got != want {
			t.Errorf("Tab %q got %q %v, want %q", line, got, opts, want)
		}
	}
}

// On Linux with IPv6, the loopback's sysctls are readable and it has joined ff02::1.
func TestReadIfaceIPv6Loopback(t *testing.T) {
	v := readIfaceIPv6("lo", readIGMP6()["lo"])
	if v == nil {
		t.Skip("no /proc/sys/net/ipv6 (not Linux, or IPv6 off)")
	}
	if v.Disabled {
		t.Skip("IPv6 disabled on lo")
	}
	if v.ReachableMS <= 0 || !slices.Contains(v.Groups, "ff02::1") {
		t.Errorf("%+v", v)
	}
}
