package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// Tunnel modes other than GRE over IPv4, tunnel options, TCP MSS clamping.

const tunnelModesIOS = `router-id 192.0.2.1
interface eth1
 ip address 192.0.2.1 255.255.255.252
 ipv6 address 2001:db8:f::1/64
!
interface Tunnel2
 tunnel mode gre ipv6
 tunnel source eth1
 tunnel destination 2001:db8:f::2
 tunnel key 7
 tunnel tos 184
 ip address 10.0.2.1 255.255.255.252
 ipv6 address 2001:db8:2::1/64
!
interface Tunnel3
 tunnel mode ipip
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
 no tunnel path-mtu-discovery
 ip address 10.0.3.1 255.255.255.252
 ip tcp adjust-mss 1360
!
interface Tunnel4
 tunnel mode ipv6ip
 tunnel source eth1
 tunnel destination 192.0.2.2
 tunnel ttl 64
 ipv6 address 2001:db8:4::1/64
 ipv6 tcp adjust-mss 1340
!
interface Tunnel5
 tunnel mode ipv6
 tunnel source 2001:db8:f::1
 tunnel destination 2001:db8:f::2
 tunnel mtu 1400
 ip address 10.0.5.1 255.255.255.252
 ipv6 address 2001:db8:5::1/64
`

func TestTunnelModesIOS(t *testing.T) {
	c, err := parseIOS(tunnelModesIOS)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]InterfaceConf{}
	for _, ic := range c.Interfaces {
		byName[ic.Name] = ic
	}
	if g := byName["Tunnel2"].GRE; g.Mode != "gre-ipv6" || *g.Key != 7 || g.TOS != 184 || g.Source != "eth1" {
		t.Fatalf("%+v", g)
	}
	if g := byName["Tunnel3"].GRE; g.Mode != "ipip" || !g.NoPMTUDisc || byName["Tunnel3"].TCPAdjustMSS != 1360 {
		t.Fatalf("%+v", g)
	}
	if byName["Tunnel4"].GRE.Mode != "ipv6ip" || byName["Tunnel4"].TCPAdjustMSS6 != 1340 || byName["Tunnel5"].GRE.Mode != "ipv6" {
		t.Fatal(byName)
	}
	out := renderIOS(c)
	for _, want := range []string{"tunnel mode gre ipv6", "tunnel tos 184", "no tunnel path-mtu-discovery", "ip tcp adjust-mss 1360", "ipv6 tcp adjust-mss 1340", "tunnel mode ipv6ip", "tunnel mode ipv6\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("render lacks %q:\n%s", want, out)
		}
	}
	d, err := parseIOS(out)
	if err != nil || renderIOS(d) != out || len(d.Interfaces) != len(c.Interfaces) {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, ic := range d.Interfaces {
		if !reflect.DeepEqual(ic, byName[ic.Name]) {
			t.Fatalf("%+v\n%+v", ic, byName[ic.Name])
		}
	}
	// the source of an IPv6 transport is the interface's IPv6 address
	if s, err := byName["Tunnel2"].GRE.resolveSource(c.Interfaces); err != nil || s != "2001:db8:f::1" {
		t.Fatal(s, err)
	}
	if s, err := byName["Tunnel4"].GRE.resolveSource(c.Interfaces); err != nil || s != "192.0.2.1" {
		t.Fatal(s, err)
	}
}

func TestTunnelModesValidation(t *testing.T) {
	base := "router-id 192.0.2.1\ninterface Tunnel1\n"
	for _, s := range []string{
		// transport family must match the mode
		" tunnel mode gre ipv6\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2",
		" tunnel mode ipv6\n tunnel source 2001:db8::1\n tunnel destination 192.0.2.2",
		" tunnel mode ipip\n tunnel source 2001:db8::1\n tunnel destination 2001:db8::2",
		" tunnel mode gre ip\n tunnel source ::ffff:192.0.2.1\n tunnel destination 192.0.2.2",
		// inner families
		" tunnel mode ipip\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n ipv6 address 2001:db8::1/64",
		" tunnel mode ipv6ip\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n ip address 10.0.0.1/30",
		// options
		" tunnel mode ipip\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n tunnel key 1",
		" tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n tunnel tos 5",
		" tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n tunnel tos 256",
		" tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n tunnel ttl 64\n no tunnel path-mtu-discovery",
		" tunnel mode ipv6\n tunnel source 2001:db8::1\n tunnel destination 2001:db8::2\n no tunnel path-mtu-discovery",
		" tunnel mode ipv6\n tunnel source 2001:db8::1\n tunnel destination 2001:db8::2\n tunnel mtu 65490",
		// an interface source without an address of the transport family
		" tunnel mode ipv6\n tunnel source Loopback0\n tunnel destination 2001:db8::2\n!\ninterface Loopback0\n ip address 10.9.9.9/32",
		// MSS ranges
		" tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n ip tcp adjust-mss 499",
		" tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n ipv6 tcp adjust-mss 1441",
	} {
		if _, err := parseIOS(base + s); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	// the fallback devices are the kernel's
	if _, err := parseIOS("router-id 192.0.2.1\ninterface sit0\n tunnel mode ipv6ip\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2"); err == nil {
		t.Error("accepted sit0")
	}
	// different modes may share endpoints; the same mode twice may not
	two := base + " tunnel mode ipip\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n!\ninterface Tunnel2\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n"
	if _, err := parseIOS(two); err != nil {
		t.Error(err)
	}
	if _, err := parseIOS(two + " tunnel mode ipip\n"); err == nil {
		t.Error("two ipip tunnels with the same endpoints")
	}
	// MSS clamping on a plain interface
	if _, err := parseIOS("router-id 192.0.2.1\ninterface eth1\n ip address 192.0.2.1/30\n ip tcp adjust-mss 1452\n ipv6 tcp adjust-mss 1432\n"); err != nil {
		t.Error(err)
	}
}

func TestTunnelModesCreate(t *testing.T) {
	c, err := parseIOS(tunnelModesIOS + "!\nvrf definition transit\n!\ninterface Tunnel6\n tunnel mode ipv6\n tunnel vrf transit\n tunnel source 2001:db8:e::1\n tunnel destination 2001:db8:e::2\n tunnel ttl 32\n tunnel tos 32\n")
	if err != nil {
		t.Fatal(err)
	}
	var cmds []string
	run := func(args ...string) ([]byte, error) {
		if args[1] == "-j" {
			// only our own tunnels, of any tunnel kind, are removed
			return []byte(`[{"ifname":"old4","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"sit"}},{"ifname":"old6","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"ip6tnl"}},{"ifname":"theirs","linkinfo":{"info_kind":"ipip"}},{"ifname":"veth","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"veth"}}]`), nil
		}
		if args[2] == "add" {
			cmds = append(cmds, strings.Join(args, " "))
		}
		return nil, nil
	}
	if _, err := startGRE(c.Interfaces, run); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip link add name Tunnel2 type ip6gre local 2001:db8:f::1 remote 2001:db8:f::2 key 7 tclass 0xb8",
		"ip link add name Tunnel3 type ipip mode ipip local 192.0.2.1 remote 192.0.2.2 nopmtudisc",
		"ip link add name Tunnel4 type sit mode ip6ip local 192.0.2.1 remote 192.0.2.2 ttl 64",
		"ip link add name Tunnel5 type ip6tnl mode any local 2001:db8:f::1 remote 2001:db8:f::2",
		"ip link add name Tunnel6 type ip6tnl mode any local 2001:db8:e::1 remote 2001:db8:e::2 dev transit ttl 32 tclass 0x20",
	}
	if !reflect.DeepEqual(cmds, want) {
		t.Fatalf("%q", cmds)
	}
	var dels []string
	_ = cleanGRE(func(args ...string) ([]byte, error) {
		if args[1] == "-j" {
			return []byte(`[{"ifname":"old4","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"sit"}},{"ifname":"theirs","linkinfo":{"info_kind":"ipip"}},{"ifname":"veth","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"veth"}}]`), nil
		}
		dels = append(dels, strings.Join(args, " "))
		return nil, nil
	})
	if !reflect.DeepEqual(dels, []string{"ip link delete dev old4"}) {
		t.Fatal(dels)
	}
}

func TestTunnelFirewallAllowsMode(t *testing.T) {
	c, err := parseIOS(tunnelModesIOS + "!\nfirewall\n input-policy drop\n")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{"ip6 saddr 2001:db8:f::2/128 meta l4proto 47", "ip saddr 192.0.2.2/32 meta l4proto 4 ", "ip saddr 192.0.2.2/32 meta l4proto 41", "ip6 saddr 2001:db8:f::2/128 meta l4proto { 4, 41 }"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
}

func TestTCPMSSScript(t *testing.T) {
	c, err := parseIOS(tunnelModesIOS)
	if err != nil {
		t.Fatal(err)
	}
	s := tcpMSSScript(c)
	for _, want := range []string{
		"table inet bgprouter_mss\ndelete table inet bgprouter_mss\n",
		"type filter hook forward priority mangle; policy accept;",
		`meta nfproto ipv4 iifname "Tunnel3" tcp flags & (syn | rst) == syn tcp option maxseg size > 1360 tcp option maxseg size set 1360 counter comment "Tunnel3 ipv4 in"`,
		`meta nfproto ipv4 oifname "Tunnel3" tcp flags & (syn | rst) == syn tcp option maxseg size > 1360 tcp option maxseg size set 1360 counter comment "Tunnel3 ipv4 out"`,
		`meta nfproto ipv6 oifname "Tunnel4"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if strings.Count(s, "maxseg size set") != 4 {
		t.Error(s)
	}
	if tcpMSSScript(&Config{}) != "" {
		t.Error("a script without clamping")
	}
	// loading: the rules, a failure reported, and removal without them
	var loaded []string
	defer func(f func(string) error) { tcpMSSLoad = f }(tcpMSSLoad)
	tcpMSSLoad = func(s string) error { loaded = append(loaded, s); return nil }
	if err := tcpMSSApply(c); err != nil || len(loaded) != 1 || loaded[0] != s {
		t.Fatal(err, loaded)
	}
	tcpMSSLoad = func(string) error { return errors.New("no nft") }
	if err := tcpMSSApply(c); err == nil || !strings.Contains(err.Error(), "tcp adjust-mss") {
		t.Fatal(err)
	}
	if err := tcpMSSApply(&Config{}); err != nil {
		t.Fatal("removing an absent table is not an error:", err)
	}
}

func TestTCPMSSCounters(t *testing.T) {
	out := `table inet bgprouter_mss {
	chain forward {
		type filter hook forward priority mangle; policy accept;
		meta nfproto ipv4 iifname "Tunnel3" tcp flags & (syn | rst) == syn tcp option maxseg size > 1360 tcp option maxseg size set 1360 counter packets 3 bytes 180 comment "Tunnel3 ipv4 in"
		meta nfproto ipv6 oifname "eth1.10" tcp flags & (syn | rst) == syn tcp option maxseg size > 1340 tcp option maxseg size set 1340 counter packets 0 bytes 0 comment "eth1.10 ipv6 out"
	}
}`
	got := parseTCPMSSCounters(out)
	want := []tcpMSSCounter{{"Tunnel3", "ipv4", "in", 1360, 3}, {"eth1.10", "ipv6", "out", 1340, 0}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

func TestTunnelVPPModes(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
dataplane vpp
 port eth1 af-packet veth1
 port eth2 af-packet veth2
 port eth3 af-packet veth3
!
interface eth1
 ip address 192.0.2.1 255.255.255.252
!
interface eth2
 ip address 198.51.100.1 255.255.255.252
!
interface eth3
 ip address 203.0.113.1 255.255.255.252
 ip tcp adjust-mss 1400
!
interface Tunnel1
 tunnel source eth1
 tunnel destination 192.0.2.2
 ip address 10.0.1.1 255.255.255.252
!
interface Tunnel3
 tunnel mode ipip
 tunnel source eth2
 tunnel destination 198.51.100.2
 ip address 10.0.3.1 255.255.255.252
`)
	if err != nil {
		t.Fatal(err)
	}
	ports := vppPortModes(c)
	if ports["eth1"] != "" || !strings.Contains(ports["eth2"], "source of Tunnel3: tunnel mode ipip") || ports["eth3"] != "tcp adjust-mss" {
		t.Fatalf("%q", ports)
	}
	tm := vppTunnelModes(c)
	if tm["Tunnel1"] != "" || !strings.Contains(tm["Tunnel3"], "tunnel mode ipip") {
		t.Fatalf("%q", tm)
	}
	if p := vppPlugins(c); !reflect.DeepEqual(p, []string{"gre"}) {
		t.Fatal(p)
	}
	// a GRE tunnel VPP carries refuses what VPP cannot do
	bad := strings.Replace(renderIOS(c), " tunnel destination 192.0.2.2\n", " tunnel destination 192.0.2.2\n tunnel tos 32\n", 1)
	if _, err := parseIOS(bad); err == nil || !strings.Contains(err.Error(), "tunnel tos") {
		t.Fatal(err)
	}
	// MSS clamping on it moves the tunnel and its source port to the kernel
	moved := strings.Replace(renderIOS(c), " tunnel destination 192.0.2.2\n", " tunnel destination 192.0.2.2\n ip tcp adjust-mss 1360\n", 1)
	d, err := parseIOS(moved)
	if err != nil {
		t.Fatal(err)
	}
	if tm := vppTunnelModes(d); tm["Tunnel1"] != "tcp adjust-mss" {
		t.Fatalf("%q", tm)
	}
	if ports := vppPortModes(d); !strings.Contains(ports["eth1"], "source of Tunnel1") {
		t.Fatalf("%q", ports)
	}
}

func TestShowTunnels(t *testing.T) {
	c, err := parseIOS(tunnelModesIOS)
	if err != nil {
		t.Fatal(err)
	}
	defer func(f func(string) (string, int, error)) { tunnelLinkState = f }(tunnelLinkState)
	tunnelLinkState = func(name string) (string, int, error) {
		if name == "Tunnel5" {
			return "", 0, errors.New("no device Tunnel5")
		}
		return "UNKNOWN", 1400, nil
	}
	rep := tunnelsStatus(c, func() ([]tcpMSSCounter, error) {
		return []tcpMSSCounter{{"Tunnel3", "ipv4", "in", 1360, 9}}, nil
	})
	if len(rep.Tunnels) != 4 || rep.Tunnels[0].Source != "2001:db8:f::1" || rep.Tunnels[0].Kind != "ip6gre" || rep.Tunnels[3].Problem == "" || len(rep.MSS) != 1 {
		t.Fatalf("%+v", rep)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/tunnels", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(rep) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	cli := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	wantLines(t, cliRun(t, cli, out, "show tunnel"),
		"Tunnel2    gre ipv6  2001:db8:f::1  2001:db8:f::2  -    7    inherit  184  yes    1400  UNKNOWN  kernel",
		"Tunnel3    ipip      192.0.2.1      192.0.2.2      -    -    inherit  -    no     1400  UNKNOWN  kernel",
		"Tunnel5: no device Tunnel5",
		"Tunnel3    ipv4    in         1360  9")
}
