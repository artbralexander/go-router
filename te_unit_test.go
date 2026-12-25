package main

import (
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestTECompile: what the manager gets from the configuration.
func TestTECompile(t *testing.T) {
	c, err := parseIOS(teConfigText)
	if err != nil {
		t.Fatal(err)
	}
	x := compileTE(c)
	if x == nil || len(x.Tunnels) != 1 {
		t.Fatalf("%+v", x)
	}
	tun := x.Tunnels[0]
	if tun.ID != 1 || tun.Tail != ip("192.0.2.4") || tun.Problem != "" || *tun.Setup != 3 || *tun.Hold != 2 || tun.Kbps != 2000 {
		t.Errorf("tunnel %+v", tun)
	}
	if x.Reopt != 0 || !x.RSVP.Hello || !x.RSVP.Reduction || x.RSVP.Refresh != 5*time.Second || x.RSVP.Misses != 3 {
		t.Errorf("%+v", x)
	}
	if x.RID["ospf"] != ip("192.0.2.1") {
		t.Errorf("router ID %v", x.RID)
	}
	if off, err := parseIOS(strings.Replace(teConfigText, "mpls traffic-eng tunnels\nmpls", "mpls", 1)); err != nil || compileTE(off) != nil {
		t.Errorf("without the global command it is on (%v)", err)
	}
	if got := c.teIfaces(); !slices.Equal(got, []string{"eth1", "eth2"}) {
		t.Errorf("interfaces %v", got)
	}
}

// TestTEWarnings: settings on a tunnel's device, which no packet passes.
func TestTEWarnings(t *testing.T) {
	text := "ip access-list extended A\n permit ip any any\n" + strings.Replace(teConfigText, " ip unnumbered lo\n", " ip unnumbered lo\n ip access-group A in\n ip tcp adjust-mss 1400\n", 1)
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(teWarnings(c), "\n")
	wantLines(t, got, "interface Tunnel1: an access group has no effect", "interface Tunnel1: tcp adjust-mss has no effect")
	if c, _ = parseIOS(teConfigText); len(teWarnings(c)) != 0 {
		t.Errorf("warnings %v", teWarnings(c))
	}
}

// TestTEFirewallAndPolicer: RSVP is a protocol of the router's own.
func TestTEFirewallAndPolicer(t *testing.T) {
	n, _ := diamond(t, 7)
	n.nodes["a"].tunnel(1, "e", TETunnel{Kbps: 1000})
	n.apply()
	n.run(10 * time.Second)
	b := n.nodes["b"].te
	var got []netip.Addr
	for _, p := range b.coppPeers() {
		if p.proto != 46 {
			t.Errorf("protocol %d", p.proto)
		}
		got = append(got, p.addr)
	}
	slices.SortFunc(got, netip.Addr.Compare)
	if !slices.Equal(got, []netip.Addr{ip("10.0.1.1"), ip("10.0.2.2")}) {
		t.Errorf("neighbors %v", got)
	}
	if (*TE)(nil).coppPeers() != nil {
		t.Error("peers without a manager")
	}
}

// TestTEVPPReasons: a port stays in VPP only with VPP's label table.
func TestTEVPPReasons(t *testing.T) {
	const conf = "dataplane vpp\n port vpp1 af-packet eth9\n!\nrouter-id 192.0.2.1\n%BACK%mpls traffic-eng tunnels\ninterface vpp1\n ip address 10.0.0.1 255.255.255.0\n mpls traffic-eng tunnels\n"
	for back, want := range map[string]string{"": "mpls traffic-eng tunnels: mpls forwarding backend linux", "mpls forwarding backend vpp\n": "",
		"mpls forwarding backend ebpf-tc\n": "mpls traffic-eng tunnels: mpls forwarding backend ebpf-tc"} {
		c, err := parseIOS(strings.Replace(conf, "%BACK%", back, 1))
		if err != nil {
			t.Fatal(err)
		}
		if got := vppPortModes(c)["vpp1"]; got != want {
			t.Errorf("%q: %q, want %q", back, got, want)
		}
	}
}

// TestCLITrafficEngineering: the show commands on a running network, through the API.
func TestCLITrafficEngineering(t *testing.T) {
	n, l := diamond(t, 8)
	for _, x := range n.nodes {
		x.conf.RSVP.Hello, x.conf.RSVP.Reduction = true, true
	}
	a, b := n.nodes["a"], n.nodes["b"]
	n.link("b", "c", 50, 10000)
	b.conf.Paths["around"] = []TEHop{{Index: 5, Addr: l["bd"].addr[1].String(), Exclude: true}}
	b.tunnel(9, "d", TETunnel{Options: []TEPathOption{{Pref: 1, Explicit: "around", Lockdown: true}}})
	for i := range b.conf.Ifaces {
		if b.conf.Ifaces[i].Name == l["bd"].name[0] {
			b.conf.Ifaces[i].Backup = []string{"Tunnel9"}
		}
	}
	a.tunnel(1, "e", TETunnel{Kbps: 4000, Record: true, FRR: true, Autoroute: true})
	a.tunnel(2, "e", TETunnel{Kbps: 99000})
	n.apply()
	n.run(40 * time.Second)
	cli := func(x *teTestNode) (*cliCtx, *strings.Builder) {
		mux := newAPIMux()
		(&Router{te: x.te}).registerTEAPI(mux)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		out := &strings.Builder{}
		return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: time.Now}, out
	}
	c, out := cli(a)
	show := func(cmd string, want ...string) {
		t.Helper()
		got := cliRun(t, c, out, cmd)
		t.Logf("%s\n%s", cmd, got)
		wantLines(t, got, want...)
	}
	show("show mpls traffic-eng tunnels", "Tunnel1", "Oper: up", "path option 10, type dynamic (Basis for Setup", "Bandwidth: 4000", "AutoRoute: enabled", "Tunnel2", "Reason:")
	show("show mpls traffic-eng tunnels Tunnel2", "Oper: down")
	show("show mpls traffic-eng tunnels brief", "192.0.2.5", "up/up", "up/down", "Displayed 2 (of 2) heads")
	show("show mpls traffic-eng topology", "My_System_id: a (ospf 0.0.0.0)", "max_reservable_bw_global: 10000 (kbps)")
	show("show mpls traffic-eng link-management bandwidth-allocation", "Allocated: 4000 kbps")
	show("show ip rsvp interface", "4000K")
	show("show ip rsvp neighbor", "10.0.1.2", "yes", "up")
	show("show ip rsvp sender", "none", "4000K")
	show("show ip rsvp reservation", "10.0.1.2", "SE")
	show("show ip rsvp counters", "Path ", "Resv ", "Hello ", "Malformed: 0")
	c, out = cli(b)
	show("show mpls traffic-eng tunnels", "LSP Tunnel", "FRR OutLabel : Tunnel9 (ready)", "path option 1, (LOCKDOWN) type explicit around")
	show("show ip explicit-paths", "PATH around", "5: exclude-address 10.0.2.2")
}
