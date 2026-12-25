package main

import (
	"slices"
	"strings"
	"testing"
)

// "default COMMAND" takes back a command and its "no" form, whichever was typed.
func TestCLIDefaultCommand(t *testing.T) {
	const start = "router-id 192.0.2.1\ncdp run\ninterface eth1\n description uplink\n no cdp enable\n!\n"
	port := func(e *e2eRig) (on, set bool) { on, set = e.r.config().CDP.Ports["eth1"]; return }
	for _, first := range []string{"no cdp enable", "cdp enable"} {
		e := newE2ERig(t, start)
		e.mustApply(t, "interface eth1", first, "end")
		if on, set := port(e); !set || on != (first == "cdp enable") {
			t.Fatalf("%s: %v %v", first, on, set)
		}
		e.mustApply(t, "interface eth1", "default cdp enable", "end")
		if _, set := port(e); set || strings.Contains(renderIOS(e.r.config()), "cdp enable") {
			t.Errorf("after %q and its default:\n%s", first, renderIOS(e.r.config()))
		}
		// where "no" just removes the line, "default" does the same
		e.mustApply(t, "interface eth1", "default description", "end")
		if text := renderIOS(e.r.config()); strings.Contains(text, "uplink") || !strings.Contains(text, "cdp run") {
			t.Errorf("default description:\n%s", text)
		}
	}
	// an abbreviation is still the command it was (in an interface "de" is delay, too)
	e := newE2ERig(t, start)
	e.mustApply(t, "event manager applet A", "event none", "de other", "end")
	if !strings.Contains(renderIOS(e.r.config()), "description other") {
		t.Errorf("de other:\n%s", renderIOS(e.r.config()))
	}
	// no mode has a command of that name, which would be out of reach now
	for mode, g := range iosGrammar() {
		if slices.ContainsFunc(g.children, func(n *cliNode) bool { return n.word == "default" }) {
			t.Errorf("mode %q has a command \"default\"", mode)
		}
	}
}

// A DMVPN tunnel has no destination: typed line by line it waits for what it needs.
func TestCLITypedMultipointTunnel(t *testing.T) {
	lines := []string{"tunnel mode gre multipoint", "tunnel source 192.0.2.2", "ip nhrp network-id 1", "ip address 10.255.0.2 255.255.255.0", "ip nhrp nhs 10.255.0.1 nbma 192.0.2.1", "ip nhrp shortcut"}
	for _, order := range [][]int{{0, 1, 2, 3, 4, 5}, {3, 1, 0, 2, 4, 5}, {1, 3, 2, 0, 5, 4}} {
		e := newE2ERig(t, "router-id 192.0.2.1\n!\n")
		in := []string{"interface Tunnel0"}
		for _, i := range order {
			in = append(in, lines[i])
		}
		e.mustApply(t, append(in, "end")...)
		text := renderIOS(e.r.config())
		for _, l := range lines {
			if !strings.Contains(text, " "+l+"\n") {
				t.Errorf("order %v: %q is missing in\n%s", order, l, text)
			}
		}
	}
}
