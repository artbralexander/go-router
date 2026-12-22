package main

import (
	"slices"
	"testing"
)

// pppd installs a default route only where the RIB cannot.
func TestPPPDDefaultRouteOptions(t *testing.T) {
	p := PPPoEConfig{Role: "client", Interface: "eth0", Device: "dial0", Username: "alice", IPv6: true, DefaultRoute: true}
	args := p.command("pppd", "")
	if !slices.Contains(args, "nodefaultroute") || !slices.Contains(args, "nodefaultroute6") || slices.Contains(args, "defaultroute") {
		t.Errorf("%q", args)
	}
	p.pppdDefault = true
	args = p.command("pppd", "")
	if !slices.Contains(args, "defaultroute") || !slices.Contains(args, "defaultroute6") {
		t.Errorf("no fib-install: %q", args)
	}
}
