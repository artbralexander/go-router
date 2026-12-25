package main

import (
	"strings"
	"testing"
)

// Cisco behaviour: every accepted configuration line takes effect at once, a refused line
// leaves nothing behind, and nothing is saved until "write memory".

func TestCLILiveEachLineApplies(t *testing.T) {
	f, c, out := newFakeRouter(t)
	saved := f.saved
	got := configureLive(t, c, out, "hostname a1", "hostname a2", "interface eth0", "description up", "end")
	if len(f.posted) != 3 {
		t.Fatalf("posted %d times, want one per changing line (the mode entry changes nothing): %q", len(f.posted), f.posted)
	}
	for i, h := range []string{"hostname a1", "hostname a2", "description up"} {
		if !strings.Contains(f.posted[i], h) {
			t.Errorf("post %d lacks %q:\n%s", i, h, f.posted[i])
		}
	}
	for _, q := range f.queries {
		if q != "save=0" {
			t.Errorf("query %q: lines must be applied without saving", q)
		}
	}
	if f.saves != 0 || f.saved != saved {
		t.Error("configuring wrote the startup configuration")
	}
	wantLines(t, got, "differs from the saved one")
}

func TestCLILiveNoChangeNoPost(t *testing.T) {
	f, c, out := newFakeRouter(t)
	configureLive(t, c, out, "hostname r1", "hostname r1", "frobnicate", "no description", "interface eth0", "exit", "end")
	if len(f.posted) != 0 {
		t.Fatalf("lines that change nothing were posted: %q", f.posted)
	}
	if got := out.String(); strings.Contains(got, "differs from the saved") {
		t.Errorf("nothing changed, yet it warned:\n%s", got)
	}
}

func TestCLILiveRefusedLineLeavesNothingBehind(t *testing.T) {
	f, c, out := newFakeRouter(t)
	f.rejectIf = "description bad"
	got := configureLive(t, c, out, "interface eth0", "description good", "description bad", "ip address 10.0.0.9 255.255.255.0", "end")
	wantLines(t, got, "% Configuration rejected: refused: description bad")
	last := f.posted[len(f.posted)-1]
	if strings.Contains(last, "description bad") {
		t.Errorf("the refused line was kept:\n%s", last)
	}
	// the session stayed in the interface mode, so the next line still applies there
	if !strings.Contains(last, "10.0.0.9") || !strings.Contains(f.config, "description good") || strings.Contains(f.config, "description bad") {
		t.Errorf("running configuration:\n%s", f.config)
	}
}

func TestCLILiveRefusedLineInSubmodeKeepsPlace(t *testing.T) {
	f, c, out := newFakeRouter(t)
	f.rejectIf = "bogus"
	configureLive(t, c, out, "interface eth0", "description bogus", "description fine", "end")
	if !strings.Contains(f.config, "description fine") || strings.Contains(f.config, "bogus") {
		t.Errorf("after the refusal the session must remain inside interface eth0:\n%s", f.config)
	}
}

func TestCLIPastedBatchIsAppliedOnceAndSplitOnRefusal(t *testing.T) {
	f, c, out := newFakeRouter(t)
	configure(t, c, out, "hostname p1", "interface eth0", "description a", "end")
	if len(f.posted) != 1 {
		t.Fatalf("a paste is one reload, got %d posts", len(f.posted))
	}
	f.posted = nil
	f.rejectIf = "10.0.0.77"
	got := configure(t, c, out, "hostname p2", "interface eth0", "ip address 10.0.0.77 255.255.255.0", "description ok", "end")
	wantLines(t, got, "% Configuration rejected: refused: 10.0.0.77")
	if strings.Contains(f.config, "10.0.0.77") || !strings.Contains(f.config, "hostname p2") || !strings.Contains(f.config, "description ok") {
		t.Errorf("only the bad line may be lost:\n%s", f.config)
	}
	if len(f.posted) < 3 {
		t.Errorf("the refused batch should be replayed line by line: %d posts", len(f.posted))
	}
}

func TestCLIDoWriteSavesFromConfigMode(t *testing.T) {
	f, c, out := newFakeRouter(t)
	got := configureLive(t, c, out, "hostname w1", "do write memory", "end")
	if f.saves != 1 || !strings.Contains(f.saved, "hostname w1") {
		t.Fatalf("do write did not save the running configuration (saves %d)", f.saves)
	}
	if strings.Contains(got, "differs from the saved") {
		t.Errorf("saved and running are identical, yet it warned:\n%s", got)
	}
	// further changes make them differ again
	got = configureLive(t, c, out, "hostname w2", "end")
	if !strings.Contains(got, "differs from the saved") {
		t.Errorf("no warning for an unsaved change:\n%s", got)
	}
}

func TestCLIDoShowSeesEarlierLinesInBatch(t *testing.T) {
	f, c, out := newFakeRouter(t)
	got := configure(t, c, out, "hostname seen", "do show running-config", "end")
	if !strings.Contains(got, "hostname seen") || len(f.posted) != 1 {
		t.Errorf("do must flush the pending lines first (posts %d):\n%s", len(f.posted), got)
	}
}

func TestCLIConfigSnapshotRestore(t *testing.T) {
	_, c, _ := newFakeRouter(t)
	s := &cfgSession{c: c, exec: cliTree(), tree: parseCfgTree("hostname x\ninterface eth0\n description d\n"), modes: []string{modeGlobal}}
	s.stack = []*cfgLine{s.tree[1]}
	s.modes = []string{modeGlobal, "config-if"}
	sn := s.snapshot()
	s.tree[1].children = nil
	s.stack, s.modes = nil, []string{modeGlobal}
	s.restore(sn)
	if len(s.stack) != 1 || s.stack[0].text != "interface eth0" || len(s.stack[0].children) != 1 || s.mode() != "config-if" {
		t.Errorf("restore: %+v modes %v", s.stack, s.modes)
	}
}

// A block whose lines are not valid one by one: the replay alone would only say that each
// line is incomplete, and hide why the router refused them together.
func TestCLIPastedBlockRefusedSaysWhy(t *testing.T) {
	f, c, out := newFakeRouter(t)
	f.rejectIf = "ppp chap hostname vm"
	got := configure(t, c, out, "interface dial1", "source interface eth0", "ppp chap hostname vm", "end")
	wantLines(t, got, "% Configuration rejected: refused: ppp chap hostname vm")
	if strings.Contains(f.config, "dial1") {
		t.Errorf("the refused block was kept:\n%s", f.config)
	}
}
