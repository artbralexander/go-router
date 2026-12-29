package main

import (
	"strings"
	"testing"
)

func TestCLIParse(t *testing.T) {
	root := cliTree()
	cases := []struct {
		line, want string // want: help text of the matched node, or an error prefix
		args       []string
	}{
		{"show ip bgp summary", "Summary of BGP neighbor status", nil},
		{"sh ip b su", "Summary of BGP neighbor status", nil},
		{"sh ip ospf nei", "Neighbor list", nil},
		{"show bgp ipv6 unicast", "Address Family modifier", nil},
		{"sh bgp l2 e", "Ethernet VPN", nil},
		{"sh isis nei", "IS-IS neighbor adjacencies", nil},
		{"show ipv6 route isis", "Isis routes", nil},
		{"clear ip bgp 10.0.0.1", "BGP neighbor address to clear", []string{"10.0.0.1"}},
		{"clear ipv6 ospf neighbor 192.0.2.1", "Neighbor ID", []string{"192.0.2.1"}},
		{"clear ipv6 ospf neighbor eth1", "Every neighbor on this interface", []string{"eth1"}},
		{"clear ip bgp *", "Clear all peers", []string{"*"}},
		{"show i", "% Ambiguous command", nil},
		{"show ip bgp bogus", "% Invalid input", nil},
		{"show ip", "% Incomplete command", nil},
	}
	for _, c := range cases {
		n, args, err := parse(root, c.line)
		got := ""
		if err != nil {
			got = err.Error()
		} else {
			got = n.help
		}
		if !strings.HasPrefix(got, c.want) {
			t.Errorf("%q: got %q want %q", c.line, got, c.want)
		}
		if err == nil && strings.Join(args, ",") != strings.Join(c.args, ",") {
			t.Errorf("%q: args %v want %v", c.line, args, c.args)
		}
	}
	// the '^' marker points at the offending word
	_, _, err := parse(root, "show ip bgp bogus")
	if ce, ok := err.(*cliError); !ok || ce.pos != 12 {
		t.Fatalf("marker position: %+v", err)
	}
}

func TestCLIHelp(t *testing.T) {
	root := cliTree()
	h := strings.Join(help(root, "show ip "), "\n")
	for _, w := range []string{"route", "bgp", "ospf"} {
		if !strings.Contains(h, w) {
			t.Errorf("help for 'show ip ' lacks %q:\n%s", w, h)
		}
	}
	h = strings.Join(help(root, "show ip bgp "), "\n")
	if !strings.Contains(h, "<cr>") {
		t.Errorf("'show ip bgp' is runnable, help must offer <cr>:\n%s", h)
	}
	if got := help(root, "show i"); len(got) != 6 { // install, inventory, interfaces, ip, ipv6, isis
		t.Errorf("partial-word help: %v", got)
	}
}
