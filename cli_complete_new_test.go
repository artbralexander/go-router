package main

import (
	"strings"
	"testing"
)

func TestCompleteNewInterfaceTypes(t *testing.T) {
	root := &cliNode{children: []*cliNode{kw("interface", "x", newIfaceParam("name"))}}
	for _, tc := range []struct{ line, want string }{
		{"interface Loo", "interface Loopback"},
		{"interface loo", "interface Loopback"},
		{"interface Di", "interface Dialer"},
		{"interface pp", "interface pppoe"},
		{"interface Tu", "interface Tunnel"},
		{"interface Po", "interface Port-channel"},
	} {
		got, _ := completeWithInterfaces(root, tc.line, func() []string { return nil })
		if got != tc.want {
			t.Errorf("%q: got %q want %q", tc.line, got, tc.want)
		}
	}
	got, c := completeWithInterfaces(root, "interface Loopback0", func() []string { return []string{"Loopback0"} })
	if got != "interface Loopback0 " {
		t.Errorf("existing loopback: %q %v", got, c)
	}
	if h := strings.Join(help(root, "interface "), "\n"); !strings.Contains(h, "Loopback") || !strings.Contains(h, "Dialer") {
		t.Errorf("help lacks types:\n%s", h)
	}
}
