package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIModeScope(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter bgp 65000\n")
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{{Name: "eth0", Physical: true}, {Name: "eth1", Physical: true}, {Name: "lo"}, {Name: "loop0"}}, nil
	}
	refused := func(what string, lines ...string) {
		t.Helper()
		before := e.r.runningIOS()
		got := e.session(t, append(lines, "end")...)
		wantLines(t, got, "% Command does not apply to "+what)
		if after := e.r.runningIOS(); after != before {
			t.Errorf("%q changed the configuration:\n%s", lines, after)
		}
	}
	refused("a physical interface", "interface eth0", "tunnel source 192.0.2.1")
	refused("a physical interface", "interface eth0", "ppp chap hostname alice")
	refused("a physical interface", "interface eth0", "encapsulation dot1q 5")
	refused("a vlan interface", "interface vlan5", "switchport")
	refused("a vlan interface", "interface vlan5", "spanning-tree portfast")
	refused("a subinterface interface", "interface eth0.7", "channel-group 1 mode on")
	refused("a subinterface interface", "interface eth0.7", "switchport")
	refused("a port-channel interface", "interface po1", "channel-group 1 mode on")
	refused("a tunnel interface", "interface Tunnel1", "source interface eth0")
	refused("a PPPoE interface", "interface dial0", "ip address 192.0.2.1 255.255.255.0")
	refused("a PPPoE interface", "interface dial0", "tunnel source 192.0.2.1")
	// these exist globally: they must not run there instead
	refused("a system loopback interface", "interface lo", "mpls ip")
	refused("a virtual interface", "interface loop0", "lldp transmit")
	// Linux has a virtual mirror of a VPP port, which is a real port whatever its name
	tree := parseCfgTree("dataplane vpp\n port wan af-packet veth1\ninterface wan\ninterface loop0\n")
	for i, want := range map[int]string{1: "physical", 2: "virtual"} {
		if got := (&cfgSession{c: e.c, tree: tree}).interfaceKind(tree[i]); got != want {
			t.Errorf("%s is %q, want %q", tree[i].text, got, want)
		}
	}

	refused("the IPv4 address family", "router bgp 65000", "address-family ipv4 unicast", "network 2001:db8::/64")
	refused("the IPv6 address family", "router bgp 65000", "address-family ipv6 unicast", "network 10.0.0.0/8")
	refused("the vpnv4 address family", "router bgp 65000", "address-family vpnv4", "network 10.0.0.0/8")
	refused("the l2vpn address family", "router bgp 65000", "address-family l2vpn evpn", "redistribute connected")

	// a subinterface can be a bridge-group port
	e.mustApply(t, "bridge 1 protocol ieee", "interface eth1.70", "encapsulation dot1q 70", "bridge-group 1", "end")
	wantLines(t, e.r.runningIOS(), "interface eth1.70", " bridge-group 1")

	// what does apply still works, and global commands still leave the mode
	e.mustApply(t, "interface eth0", "ip address 10.0.0.1 255.255.255.0", "exit",
		"interface Tunnel1", "tunnel source 10.0.0.1", "tunnel destination 10.0.0.2", "exit",
		"interface lo", "ip address 1.1.1.1 255.255.255.255", "hostname scoped", "end")
	wantLines(t, e.r.runningIOS(), "hostname scoped", " tunnel destination 10.0.0.2", " ip address 1.1.1.1 255.255.255.255")

	// '?' and Tab follow
	s := &cfgSession{c: e.c, exec: cliTree(), tree: parseCfgTree("interface eth0\n"), modes: []string{modeGlobal, modeIf}}
	s.stack = []*cfgLine{s.tree[0]}
	offered := strings.Join(help(s.root(), ""), "\n")
	for _, word := range []string{"tunnel", "ppp ", "encapsulation"} {
		if strings.Contains(offered, "  "+word) {
			t.Errorf("offered %q:\n%s", word, offered)
		}
	}
	wantLines(t, offered, "switchport", "channel-group")
}

// Everything the router itself writes must be accepted back.
func TestModeScopeAcceptsRenderedConfigs(t *testing.T) {
	files, _ := filepath.Glob("lab/*.cfg")
	more, _ := filepath.Glob("lab/*/*.cfg")
	files = append(files, more...)
	if len(files) == 0 {
		t.Skip("no lab configurations")
	}
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.r.inventory = func() ([]ifaceView, error) { return nil, nil }
	checked := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := configFromBytes(b)
		if err != nil {
			continue
		}
		s := &cfgSession{c: e.c, tree: parseCfgTree(renderIOS(cfg))}
		var walk func(lines []*cfgLine, mode string)
		walk = func(lines []*cfgLine, mode string) {
			for _, l := range lines {
				g, what := s.modeGrammar(len(s.modes) - 1)
				n, _, _, err := parseCanon(g, l.text, false)
				if err != nil {
					if _, _, _, full := parseCanon(iosGrammar()[mode], l.text, false); full == nil && what != "" {
						t.Errorf("%s: %q refused for %s", f, l.text, what)
					}
					continue
				}
				checked++
				if n.mode != "" {
					s.stack, s.modes = append(s.stack, l), append(s.modes, n.mode)
					walk(l.children, n.mode)
					s.stack, s.modes = s.stack[:len(s.stack)-1], s.modes[:len(s.modes)-1]
				}
			}
		}
		s.modes = []string{modeGlobal}
		walk(s.tree, modeGlobal)
	}
	if checked < 50 {
		t.Fatalf("only %d lines checked", checked)
	}
}
