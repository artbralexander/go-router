package main

import (
	"log/slog"
	"strings"
	"testing"
)

func TestDebugSubsystems(t *testing.T) {
	defer setDebug("all", false)
	ring := &logRing{max: 100}
	hub := newLogHub(&strings.Builder{}, ring)
	log := slog.New(hub.handler(slog.LevelInfo))
	bgp, ospf := log.With("proto", "bgp"), log.With("proto", "ospf")
	bgp.Debug("hidden")
	if debugWanted(slog.LevelDebug) || len(ring.Last(0)) != 0 {
		t.Fatalf("debug logged with no debug on: %q", ring.Last(0))
	}
	if err := setDebug("ip bgp", true); err != nil {
		t.Fatal(err)
	}
	bgp.Debug("bgp-shown")
	ospf.Debug("ospf-hidden")
	log.Debug("untagged-hidden", "proto", "isis")
	got := strings.Join(ring.Last(0), "\n")
	if !strings.Contains(got, "bgp-shown") || strings.Contains(got, "hidden") {
		t.Errorf("ip bgp: %s", got)
	}
	if err := setDebug("ip bgp", false); err != nil || debugCur.Load() != nil {
		t.Errorf("undebug: %v %v", err, debugCur.Load())
	}
	setDebug("all", true)
	log.Debug("everything")
	if !strings.Contains(strings.Join(ring.Last(0), "\n"), "everything") {
		t.Error("debug all")
	}
	setDebug("ip ospf", true)
	if got := debugList(); strings.Join(got, ",") != "all,ip ospf" {
		t.Errorf("list %v", got)
	}
	setDebug("all", false) // undebug all ends every topic
	if len(debugList()) != 0 || debugging("ospf") {
		t.Errorf("after undebug all: %v", debugList())
	}
	if err := setDebug("ip bogus", true); err == nil {
		t.Error("unknown topic accepted")
	}
}

func TestCLIDebug(t *testing.T) {
	defer setDebug("all", false)
	c, out, _ := diagRig(t)
	wantLines(t, cliRun(t, c, out, "show debugging"), "No debugging is on")
	wantLines(t, cliRun(t, c, out, "debug ip bgp"), "BGP neighbor state changes and UPDATEs received debugging is on")
	wantLines(t, cliRun(t, c, out, "deb mpls ldp"), "debugging is on")
	wantLines(t, cliRun(t, c, out, "show debugging"), "debug ip bgp (", "debug mpls ldp (", "show logging")
	wantLines(t, cliRun(t, c, out, "undebug ip bgp"), "debugging is off")
	wantLines(t, cliRun(t, c, out, "undebug all"), "All possible debugging has been turned off")
	wantLines(t, cliRun(t, c, out, "show debugging"), "No debugging is on")
	wantLines(t, cliRun(t, c, out, "debug ip nosuch"), "% Invalid input")
	wantLines(t, strings.Join(help(cliTree(), "debug ip "), "\n"), "bgp", "ospf", "pim", "dhcp")
}
