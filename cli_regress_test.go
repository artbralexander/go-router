package main

import (
	"slices"
	"strings"
	"testing"
)

// One test per discrepancy the differential tests (cfgdiff_test.go) found between what
// the CLI accepts and what the router then runs. Each failed before its fix.

// "no" with a parameter that takes the rest of the line.
func TestCLINegateRestOfLineParameter(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\ninterface eth0\n description uplink to core\n!\n"+
		"route-map RM permit 10\n set community 65001:1 65001:2 additive\n")
	out := g.session(t, "interface eth0", "no description uplink to core", "exit",
		"route-map RM permit 10", "no set community 65001:1 65001:2 additive", "end")
	if bad := refusals(out); len(bad) > 0 {
		t.Fatalf("refused: %v", bad)
	}
	if run := g.state().running; strings.Contains(run, "description") || strings.Contains(run, "set community") {
		t.Errorf("still configured:\n%s", run)
	}
}

// "no router ospf 1" used to do nothing, without a word, while an interface was in the process.
func TestCLINoRouterRemovesInterfaceMembership(t *testing.T) {
	for _, c := range []struct{ proc, line, unit string }{
		{"router ospf 1", "ip ospf 1 area 0.0.0.0", "ospf"},
		{"ipv6 router ospf 1", "ipv6 ospf 1 area 0.0.0.0", "ospf6"},
		{"router isis", "ip router isis", "isis"},
	} {
		extra := ""
		if c.unit == "isis" {
			extra = " net 49.0001.0000.0000.0001.00\n"
		}
		g := newModelRig(t, "router-id 1.1.1.1\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\n "+c.line+"\n!\n"+c.proc+"\n"+extra)
		if _, on := g.state().units[c.unit]; !on {
			t.Fatalf("%s: unit %s is not running to begin with", c.proc, c.unit)
		}
		g.mustApply(t, "no "+c.proc, "end")
		st := g.state()
		if _, on := st.units[c.unit]; on || strings.Contains(st.running, c.proc) || strings.Contains(st.running, c.line) {
			t.Errorf("no %s: the process is still there:\n%s", c.proc, st.running)
		}
		wantLines(t, st.running, " ip address 10.0.0.1 255.255.255.0")
	}
}

// One line per confederation peer and per flowspec-accept prefix in the file; the CLI
// used to keep only the last one typed.
func TestCLIListLinesAccumulate(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\n")
	g.mustApply(t, "router bgp 65001", "bgp confederation identifier 100", "bgp confederation peers 65002", "bgp confederation peers 65003",
		"neighbor 10.0.0.2 remote-as 65002", "neighbor 10.0.0.2 flowspec-accept 192.0.2.0/24", "neighbor 10.0.0.2 flowspec-accept 198.51.100.0/24", "end")
	wantLines(t, g.state().running, " bgp confederation peers 65002\n bgp confederation peers 65003\n",
		" neighbor 10.0.0.2 flowspec-accept 192.0.2.0/24\n neighbor 10.0.0.2 flowspec-accept 198.51.100.0/24\n")
	g.mustApply(t, "router bgp 65001", "no bgp confederation peers 65002", "end")
	if run := g.state().running; strings.Contains(run, "peers 65002") || !strings.Contains(run, "peers 65003") {
		t.Errorf("removing one peer:\n%s", run)
	}
}

// The running configuration must be enterable in the order it is printed.
func TestCLIListenRangeFollowsItsPeerGroup(t *testing.T) {
	text := "router-id 1.1.1.1\nrouter bgp 65001\n neighbor SITES peer-group\n neighbor SITES remote-as 65001\n bgp listen range 10.255.0.0/16 peer-group SITES\n"
	cfg, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(cfg)
	if strings.Index(out, "bgp listen range") < strings.Index(out, "neighbor SITES peer-group") {
		t.Errorf("the listen range is printed before the peer group it names:\n%s", out)
	}
}

// "no ip multicast-routing" with PIM lines in place used to do nothing and say nothing.
func TestCLINoMulticastRoutingSaysWhy(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nip multicast-routing\ninterface eth0\n ip pim sparse-mode\n")
	before := g.state()
	out := g.session(t, "no ip multicast-routing", "end")
	wantLines(t, out, "Multicast routing stays on while")
	if d := before.diff(g.state()); d != "" {
		t.Errorf("a refused command changed the router:\n%s", d)
	}
	g.mustApply(t, "interface eth0", "no ip pim sparse-mode", "exit", "no ip multicast-routing", "end")
	if st := g.state(); st.units["pim"] != "" || strings.Contains(st.running, "multicast-routing") {
		t.Errorf("multicast routing is still on:\n%s", st.running)
	}
}

// A mesh key rotation is two lines that are only valid together; typed one at a time
// each was refused, so it could not be entered at all.
func TestCLIMeshRotationLinesAreHeldTogether(t *testing.T) {
	needDocs(t)
	text := ""
	for name, ex := range docExamples(t) {
		if strings.HasPrefix(name, "docs/wg-mesh.md#") && strings.Contains(ex, "next-identity key") {
			text = ex
		}
	}
	if text == "" {
		t.Fatal("docs/wg-mesh.md has no rotation example any more")
	}
	var base, pair []string
	for _, b := range parseCfgTree(text) {
		if b.text != "wireguard mesh" {
			base = append(base, renderCfgTree([]*cfgLine{b}))
			continue
		}
		rest := &cfgLine{text: b.text}
		for _, l := range b.children {
			if strings.HasPrefix(l.text, "next-") {
				pair = append(pair, l.text)
			} else {
				rest.children = append(rest.children, l)
			}
		}
		base = append(base, renderCfgTree([]*cfgLine{rest}))
	}
	g := newModelRig(t, strings.Join(base, ""))
	g.mustApply(t, append(append([]string{"wireguard mesh"}, pair...), "end")...)
	wantLines(t, g.state().running, pair...)
}

// With a shared secret there is no certificate to configure: the next key alone is a rotation.
func TestCLIMeshRotationWithSharedSecret(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n anchor 192.0.2.1 port 51820 key "+testAnchorKey+"\n shared-secret key S\n")
	g.mustApply(t, "wireguard mesh", "next-identity key K2", "end")
	wantLines(t, g.state().running, "shared-secret key S", "next-identity key K2")
	g.mustApply(t, "wireguard mesh", "no next-identity key", "end")
	if run := g.state().running; strings.Contains(run, "K2") {
		t.Errorf("the next key is still there:\n%s", run)
	}
}

// "no neighbor A remote-as N" removes the neighbor with everything said about it.
func TestCLINoRemoteASRemovesNeighbor(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nrouter bgp 65001\n neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 description peer\n"+
		" neighbor 10.0.0.3 remote-as 65003\n address-family ipv6 unicast\n  neighbor 10.0.0.2 activate\n")
	g.mustApply(t, "router bgp 65001", "no neighbor 10.0.0.2 remote-as 65002", "end")
	if run := g.state().running; strings.Contains(run, "10.0.0.2") || !strings.Contains(run, "neighbor 10.0.0.3 remote-as 65003") {
		t.Errorf("neighbor 10.0.0.2 must be gone and 10.0.0.3 kept:\n%s", run)
	}
}

// "no" followed by a line exactly as it was typed used to answer "Nothing to remove"
// whenever the router shows the line in another form: a prefix as a mask, an entry with
// its sequence number, an address with its host bits cleared.
func TestCLINoRemovesLineAsTyped(t *testing.T) {
	base := "router-id 1.1.1.1\nip routing\nipv6 unicast-routing\ninterface eth1\n ip address 10.9.8.1 255.255.255.0\n"
	for _, c := range []struct{ enter, line string }{
		{"", "access-list 33 permit 10.9.8.7 0.0.0.255"},
		{"ip access-list extended X1", "deny 85 any 10.9.8.7 0.0.0.255"},
		{"", "ip route 10.9.7.0/24 10.9.8.7"},
		{"", "ip nat pool X1 10.9.8.7 10.9.8.9 netmask 255.255.255.0"},
		{"router ospf 1", "area 10.9.8.7 range 10.9.8.0/24 not-advertise"},
	} {
		g := newModelRig(t, base)
		var in []string
		if c.enter != "" {
			in = []string{c.enter}
			g.session(t, c.enter, "end") // the block itself is not what is being removed
		}
		before := g.state()
		if bad := refusals(g.session(t, append(append([]string{}, in...), c.line, "end")...)); len(bad) > 0 {
			t.Fatalf("%s: refused: %v", c.line, bad)
		}
		if before.diff(g.state()) == "" {
			t.Fatalf("%s: changed nothing", c.line)
		}
		if bad := refusals(g.session(t, append(append([]string{}, in...), "no "+c.line, "end")...)); len(bad) > 0 {
			t.Errorf("no %s: %v", c.line, bad)
		}
		if d := before.unordered().diff(g.state().unordered()); d != "" {
			t.Errorf("no %s left:\n%s", c.line, d)
		}
	}
}

// The match by meaning must not take a line that only looks removable: with a NAT pool
// typed in another form, "ip routing" (a default written out) used to be taken instead
// of the pool, and came straight back.
func TestCLINoDoesNotTakeAnotherLine(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nip routing\nipv6 unicast-routing\nip nat pool A 10.0.0.1 10.0.0.9 prefix-length 24\n")
	out := g.session(t, "no ip nat pool B 10.0.1.1 10.0.1.9 netmask 255.255.255.0", "end")
	if !strings.Contains(out, "Nothing to remove") {
		t.Errorf("removing a pool that does not exist said:\n%s", out)
	}
	if run := g.state().running; !strings.Contains(run, "ip nat pool A") || !strings.Contains(run, "ip routing") {
		t.Errorf("another line was removed:\n%s", run)
	}
}

// "no" takes a line as it was typed, also where the router shows it differently: with
// a default written out, or with its secret hidden.
func TestCLINoOfLinesShownDifferently(t *testing.T) {
	for _, c := range [][]string{
		{"class-map WEB", "match dscp cs2"},
		{"class-map type inspect WEB", "match protocol http"},
		{"snmp-server host 10.9.8.7 version 2c notpublic"},
		{"username op password 0 some-secret"},
	} {
		g := newModelRig(t, sweepBase)
		if len(c) == 2 {
			keep := "match protocol ssh" // a class map needs a match line
			if c[0] == "class-map WEB" {
				keep = "match dscp cs1"
			}
			g.mustApply(t, c[0], keep, "end")
		}
		before := g.state()
		g.mustApply(t, append(slices.Clone(c), "end")...)
		if before.diff(g.state()) == "" {
			t.Fatalf("%q did nothing", c)
		}
		g.mustApply(t, append(slices.Clone(c[:len(c)-1]), "no "+c[len(c)-1], "end")...)
		if d := before.unordered().diff(g.state().unordered()); d != "" {
			t.Errorf("after \"no %s\":\n%s", c[len(c)-1], d)
		}
		if len(c) == 2 {
			g.mustApply(t, "no "+c[0], "end")
			if r := g.state().running; strings.Contains(r, "WEB") {
				t.Errorf("no %s left:\n%s", c[0], r)
			}
		}
	}
}

// "logging host vrf V ipv6 ADDRESS" kept the word ipv6 as the server and lost the address,
// and the saved line did not load at the next boot.
func TestLoggingHostVRFIPv6(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nvrf definition mgmt\n!\nlogging host vrf mgmt ipv6 2001:db8::7 transport tcp port 6514\n")
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	if !strings.Contains(text, "logging host ipv6 2001:db8::7 vrf mgmt transport tcp port 6514") {
		t.Errorf("rendered as\n%s", text)
	}
	if _, err := parseIOS(text); err != nil {
		t.Error(err)
	}
}

// "no" takes the line back as it was typed, also where the router shows another command
// or notation for it.
func TestCLINoOfAnotherSpelling(t *testing.T) {
	for _, ls := range [][]string{
		{"router ospf 1", "graceful-restart restart-interval 600"},
		{"router ospf 1", "nsf ietf helper disable"},
		{"object-group mac M", "00:11:22:33:44:55"},
		{"username bob password builder"},
		{"spanning-tree mode rapid-pvst"},
	} {
		g := newModelRig(t, "router-id 192.0.2.1\nrouter ospf 1\n!\nobject-group mac M\n!\ninterface eth1\n ip ospf 1 area 0\n!\n")
		before := renderIOS(g.r.config())
		g.mustApply(t, append(slices.Clone(ls), "end")...)
		if renderIOS(g.r.config()) == before {
			t.Errorf("%q changed nothing", ls)
		}
		no := slices.Clone(ls)
		no[len(no)-1] = "no " + no[len(no)-1]
		if out := g.session(t, append(no, "end")...); strings.Contains(out, "Nothing to remove") || renderIOS(g.r.config()) != before {
			t.Errorf("%q: %s\n%s", no, out, renderIOS(g.r.config()))
		}
	}
}

// A multipoint tunnel has no destination: typed line by line it waits for its source,
// NHRP and an address, not for a destination that never comes.
func TestCLINewMultipointTunnel(t *testing.T) {
	lines := []string{"tunnel mode gre multipoint", "tunnel source 192.0.2.2", "tunnel key 42", "ip nhrp network-id 1", "ip address 10.255.0.2 255.255.255.0"}
	for i := range lines {
		g := newModelRig(t, "router-id 1.1.1.1\n", "eth0")
		order := append(append([]string{"interface Tunnel0"}, lines[i:]...), lines[:i]...)
		g.mustApply(t, append(order, "end")...)
		if s := runningText(g.r.config()); !strings.Contains(s, "tunnel mode gre multipoint") || !strings.Contains(s, "ip nhrp network-id 1") {
			t.Errorf("order %q: %s", order, s)
		}
	}
}
