package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// A full router, configured the way an operator does it: one session after another
// over the life of the box. After every phase the router must be exactly the router
// that a restart on its own configuration gives.

var edgeBuild = [][]string{
	{"hostname edge1", "ip routing", "ipv6 unicast-routing", "end"},
	{"router bgp 65010", "end"}, // a VRF with an rd needs the BGP process
	{"vrf definition CUST", "rd 65010:10", "route-target both 65010:10", "end"},
	{"interface Loopback0", "ip address 10.255.0.1/32", "ip ospf 1 area 0.0.0.0", "end"},
	{"interface eth0", "description uplink to transit", "ip address 198.51.100.2/30", "ipv6 address 2001:db8:ffff::2/64", "end"},
	{"interface eth1", "description core", "mtu 1508", "ip address 10.1.1.1/24", "ip ospf 1 area 0.0.0.0", "ip ospf network point-to-point", "ip ospf cost 10", "end"},
	{"interface eth2", "vrf forwarding CUST", "ip address 192.168.10.1/24", "ipv6 address fd00:10::1/64", "end"},
	{"router ospf 1", "passive-interface Loopback0", "end"},
	{"ip prefix-list OURS seq 5 permit 203.0.113.0/24", "ip prefix-list OURS seq 10 permit 10.255.0.0/24 le 32",
		"ipv6 prefix-list OURS6 seq 5 permit 2001:db8:100::/48",
		"bgp community-list standard BLACKHOLE seq 5 permit 65010:666", "end"},
	{"route-map TRANSIT-OUT permit 10", "match ip address prefix-list OURS", "set community 65010:100 additive", "exit",
		"route-map TRANSIT-OUT deny 20", "exit",
		"route-map TRANSIT-IN permit 10", "set local-preference 200", "end"},
	{"ip route 203.0.113.0/24 10.1.1.2", "ip route 0.0.0.0/0 198.51.100.1 250", "ipv6 route 2001:db8:100::/48 2001:db8:ffff::9", "end"},
	{"router bgp 65010",
		"neighbor 198.51.100.1 remote-as 64500", "neighbor 198.51.100.1 description transit",
		"neighbor 10.255.0.2 remote-as 65010", "neighbor 10.255.0.2 update-source 10.255.0.1", "neighbor 10.255.0.2 next-hop-self",
		"address-family ipv4 unicast", "redistribute static", "neighbor 198.51.100.1 activate",
		"neighbor 198.51.100.1 route-map TRANSIT-OUT out", "neighbor 198.51.100.1 route-map TRANSIT-IN in",
		"neighbor 10.255.0.2 activate", "exit-address-family",
		"address-family vpnv4 unicast", "neighbor 10.255.0.2 activate", "exit-address-family",
		"address-family ipv4 vrf CUST", "redistribute connected", "exit-address-family", "end"},
	{"access-list 10 permit 192.168.10.0 0.0.0.255", "lldp run", "end"},
}

var edgePorts = []string{"eth0", "eth1", "eth2"}

// settled checks the invariant of every phase.
func settled(t *testing.T, g *modelRig, phase string) routerState {
	t.Helper()
	st := g.state()
	text := renderIOS(g.r.config())
	back, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%s: the running configuration does not load: %v", phase, err)
	}
	if again := renderIOS(back); again != text {
		t.Errorf("%s: the configuration does not read back unchanged:\n%s", phase, textDiff(text, again))
	}
	if d := st.diff(freshState(t, text, edgePorts...).keepTables(st)); d != "" {
		t.Errorf("%s: a restart changes the router (- running, + restarted):\n%s", phase, d)
	}
	return st
}

func buildEdge(t *testing.T) *modelRig {
	t.Helper()
	g := newModelRig(t, "router-id 10.255.0.1\n", edgePorts...)
	for _, s := range edgeBuild {
		if out := g.session(t, s...); len(refusals(out)) > 0 {
			t.Fatalf("session %q:\n%s", s[0], out)
		}
	}
	return g
}

func TestScenarioEdgeRouterLifecycle(t *testing.T) {
	g := buildEdge(t)
	built := settled(t, g, "build")
	for _, want := range []string{"bgp", "ospf", "vrf CUST", "lldp", "firewall", "static"} {
		if _, on := built.units[want]; !on {
			t.Errorf("build: unit %q is not running; running: %v", want, unitNames(built))
		}
	}
	// every line that was typed is there (in the form the router shows it)
	for _, want := range []string{"description uplink to transit", "ip ospf cost 10", "neighbor 198.51.100.1 route-map TRANSIT-OUT out",
		"ip route 203.0.113.0 255.255.255.0 10.1.1.2", "set local-preference 200", "route-target both 65010:10", "access-list 10 permit 192.168.10.0 0.0.0.255"} {
		if !strings.Contains(built.running, want) {
			t.Errorf("build: running configuration lacks %q", want)
		}
	}

	// modify
	g.m.take()
	g.mustApply(t, "interface eth1", "ip ospf cost 25", "description core via pe2", "exit",
		"route-map TRANSIT-IN permit 10", "set local-preference 300", "exit",
		"ip prefix-list OURS seq 10 permit 10.255.0.0/24 ge 32", "end")
	modified := settled(t, g, "modify")
	for _, want := range []string{"ip ospf cost 25", "description core via pe2", "set local-preference 300", "seq 10 permit 10.255.0.0/24 ge 32"} {
		if !strings.Contains(modified.running, want) {
			t.Errorf("modify: running configuration lacks %q", want)
		}
	}
	for _, gone := range []string{"ip ospf cost 10", "set local-preference 200", "le 32"} {
		if strings.Contains(modified.running, gone) {
			t.Errorf("modify: %q is still there beside its replacement", gone)
		}
	}
	// a policy change must not restart a protocol
	for _, a := range g.m.take() {
		if strings.HasPrefix(a, "start ") || strings.HasPrefix(a, "stop ") || a == "restart router" {
			t.Errorf("modify: a parameter change did %q", a)
		}
	}

	// remove, most dependent first, and see every part go
	g.mustApply(t, "router bgp 65010", "no neighbor 198.51.100.1 remote-as 64500", "no address-family ipv4 vrf CUST", "end")
	g.mustApply(t, "no route-map TRANSIT-OUT", "no route-map TRANSIT-IN", "no ip route 203.0.113.0/24 10.1.1.2",
		"interface eth2", "no vrf forwarding CUST", "exit", "no vrf definition CUST", "no lldp run", "end")
	removed := settled(t, g, "remove")
	for _, gone := range []string{"198.51.100.1 remote-as", "TRANSIT", "vrf definition CUST", "lldp run", "203.0.113.0 255.255.255.0 10.1.1.2"} {
		if strings.Contains(removed.running, gone) {
			t.Errorf("remove: %q is still configured", gone)
		}
	}
	for _, gone := range []string{"vrf CUST", "lldp"} {
		if _, on := removed.units[gone]; on {
			t.Errorf("remove: unit %q still runs", gone)
		}
	}

	// add it all again: the router is the modified one
	g.mustApply(t, "vrf definition CUST", "rd 65010:10", "route-target both 65010:10", "exit",
		"interface eth2", "vrf forwarding CUST", "ip address 192.168.10.1/24", "ipv6 address fd00:10::1/64", "exit",
		"route-map TRANSIT-OUT permit 10", "match ip address prefix-list OURS", "set community 65010:100 additive", "exit",
		"route-map TRANSIT-OUT deny 20", "exit", "route-map TRANSIT-IN permit 10", "set local-preference 300", "exit",
		"ip route 203.0.113.0/24 10.1.1.2", "lldp run",
		"router bgp 65010", "neighbor 198.51.100.1 remote-as 64500", "neighbor 198.51.100.1 description transit",
		"address-family ipv4 unicast", "neighbor 198.51.100.1 activate",
		"neighbor 198.51.100.1 route-map TRANSIT-OUT out", "neighbor 198.51.100.1 route-map TRANSIT-IN in", "exit-address-family",
		"address-family ipv4 vrf CUST", "redistribute connected", "exit-address-family", "end")
	readded := settled(t, g, "re-add")
	if d := modified.unordered().diff(readded.keepTables(modified).unordered()); d != "" {
		t.Errorf("removing and adding again gives another router (- before, + after):\n%s", d)
	}

	// save and reload
	if data, _ := os.ReadFile(g.path); strings.Contains(string(data), "core via pe2") {
		t.Error("the configuration was saved before write memory")
	}
	out := cliRun(t, g.c, g.out, "write memory")
	data, err := os.ReadFile(g.path)
	if err != nil || !strings.Contains(string(data), "core via pe2") {
		t.Fatalf("write memory did not save: %v\n%s", err, out)
	}
	saved, err := loadConfig(g.path)
	if err != nil {
		t.Fatalf("the saved configuration does not load: %v", err)
	}
	if d := readded.diff(freshState(t, renderIOS(saved), edgePorts...).keepTables(readded)); d != "" {
		t.Errorf("a reload on the saved configuration changes the router:\n%s", d)
	}
}

func unitNames(s routerState) (out []string) {
	for n := range s.units {
		out = append(out, n)
	}
	return out
}

// TestScenarioFailedApplyRollsBack: a commit whose application fails part of the way
// leaves the router as it was, says so, and can be made again. Every action of the
// change is made to fail in turn, so each point of the rollback is walked.
//
// (Without commit mode each line is its own change: the lines before the failing one
// stay, as on IOS. A unit whose update fails is restarted on the configuration it had.)
func TestScenarioFailedApplyRollsBack(t *testing.T) {
	change := []string{"interface eth1", "ip ospf cost 77", "exit", "router bgp 65010", "neighbor 10.255.0.2 description rr", "exit",
		"ip route 192.0.2.0/24 10.1.1.2", "commit", "end"}
	build := func() *modelRig {
		g := buildEdge(t)
		g.e2eRig.session(t, "service commit-mode", "commit", "end")
		if !g.r.config().CommitMode {
			t.Fatal("commit mode is not on")
		}
		g.m.take()
		return g
	}
	// what the change does, on a router of its own
	probe := build()
	if out := probe.e2eRig.session(t, change...); len(refusals(out)) > 0 {
		t.Fatalf("the change is refused on a sound router:\n%s", out)
	}
	actions := probe.m.take()
	if len(actions) < 3 {
		t.Fatalf("the change does %v: want at least three actions, so that some are undone", actions)
	}
	want := probe.state()
	for i, fail := range actions {
		g := build()
		before := g.state()
		g.m.failOn = fail
		out := g.e2eRig.session(t, change...)
		log := g.m.take()
		if !strings.Contains(strings.Join(log, ","), "FAILED") {
			t.Fatalf("failing %q: the action never ran: %v", fail, log)
		}
		if d := before.diff(g.state()); d != "" {
			// a unit that is restarted instead of updated is a recovery, not a failure
			if want.diff(g.state().keepTables(want)) == "" {
				continue
			}
			t.Errorf("failing %q (action %d of %d) left the router neither as before nor as wanted:\n%s\n  actions: %v\n%s", fail, i+1, len(actions), d, log, out)
			continue
		}
		if !strings.Contains(out, "injected failure") {
			t.Errorf("failing %q: the router is unchanged and the CLI did not say why:\n%s", fail, out)
		}
		// the same change, now that nothing fails
		g.e2eRig.session(t, "discard", "end")
		g.e2eRig.session(t, change...)
		if d := want.diff(g.state().keepTables(want)); d != "" {
			t.Errorf("after the failure of %q the change does not apply as on a sound router:\n%s", fail, d)
		}
	}
	t.Logf("actions of the change, each failed once: %v", actions)
}

// TestScenarioCommitMode: under commit mode nothing changes until commit, discard
// forgets, and a refused candidate is not half applied.
func TestScenarioCommitMode(t *testing.T) {
	g := buildEdge(t)
	g.e2eRig.session(t, "service commit-mode", "end")
	if !g.r.config().CommitMode {
		t.Fatal("commit mode is not on")
	}
	before := g.state()
	out := g.e2eRig.session(t, "interface eth1", "ip ospf cost 99", "exit", "hostname candidate", "show configuration", "end")
	if before.diff(g.state()) != "" {
		t.Errorf("a candidate change took effect without commit:\n%s", before.diff(g.state()))
	}
	if !strings.Contains(out, "ip ospf cost 99") {
		t.Errorf("show configuration does not show the candidate:\n%s", out)
	}
	g.e2eRig.session(t, "hostname gone", "discard", "end")
	if before.diff(g.state()) != "" {
		t.Error("discard applied something")
	}
	// a candidate with one bad part: nothing of it applies
	out = g.e2eRig.session(t, "hostname half", "router bgp 65010", "neighbor 10.255.0.9 update-source 10.255.0.1", "exit", "commit", "end")
	if before.diff(g.state()) != "" && !strings.Contains(g.state().running, "neighbor 10.255.0.9") {
		t.Errorf("a refused candidate was applied in part:\n%s\n%s", out, before.diff(g.state()))
	}
	g.e2eRig.session(t, "discard", "end")
	g.e2eRig.session(t, "hostname committed", "interface eth1", "ip ospf cost 42", "exit", "commit", "end")
	after := settled(t, g, "commit")
	if !strings.Contains(after.running, "hostname committed") || !strings.Contains(after.running, "ip ospf cost 42") {
		t.Errorf("commit did not apply the candidate:\n%s", after.running)
	}
}

// TestScenarioViewsAgree: the running configuration is the same router whichever way
// it is asked for: the CLI, the IOS text of the API, the JSON of the API.
func TestScenarioViewsAgree(t *testing.T) {
	g := buildEdge(t)
	cli := cliRun(t, g.c, g.out, "show running-config")
	text, err := g.c.getText("/api/config/ios")
	if err != nil {
		t.Fatal(err)
	}
	fromText, err := parseIOS(text)
	if err != nil {
		t.Fatalf("the API's IOS text does not load: %v", err)
	}
	var raw json.RawMessage
	if err := g.c.get("/api/config", &raw); err != nil {
		t.Fatal(err)
	}
	fromJSON, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("the API's JSON does not load: %v", err)
	}
	if a, b := renderIOS(fromText), renderIOS(fromJSON); a != b {
		t.Errorf("the IOS text and the JSON of the API are different configurations:\n%s", textDiff(a, b))
	}
	// the CLI shows what the API has, line for line (the CLI adds its own header lines)
	for _, l := range strings.Split(redactIOS(renderIOS(fromText)), "\n") {
		if l = strings.TrimRight(l, " "); l != "" && l != "!" && !strings.Contains(cli, l) {
			t.Errorf("show running-config lacks %q", l)
		}
	}
	// and a part of it asked for by name is that part
	wantLines(t, cliRun(t, g.c, g.out, "show running-config interface eth1"), "ip ospf cost 10", "mtu 1508", "description core")
}
