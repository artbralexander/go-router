package main

import (
	"bytes"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLabLostNeighbors runs the filter of the live upgrade scenario on lines that the code
// itself writes: what counts as a lost neighbor there, and what does not.
func TestLabLostNeighbors(t *testing.T) {
	awk, err := exec.LookPath("awk")
	if err != nil {
		t.Skip("no awk")
	}
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	r1.mu.Lock()
	defer r1.mu.Unlock()
	n := r1.areas[0].ifaces[0].nbrs[ip("10.0.12.2")]
	if n == nil || n.state != nbrFull {
		t.Fatal("no neighbor")
	}
	var log bytes.Buffer
	r1.log = slog.New(slog.NewTextHandler(&log, nil)).With("proto", "ospf")
	defer func() { r1.log = discardLogger() }()
	help := func() {
		g := &ospfLSA{lsaKey: lsaKey{Type: lsaOpaqueLink, ID: graceOpaqueID, Adv: n.rid}, at: time.Now()}
		g.raw = append(make([]byte, 20), graceBody(time.Minute, 1, n.addr)...)
		r1.graceReceived(n, g)
		if !n.helper {
			t.Fatal("does not help")
		}
	}
	to := func(states ...int) {
		for _, s := range states {
			r1.setNbrState(n, s)
		}
	}
	again := []int{nbrExStart, nbrExchange, nbrLoading, nbrFull}
	for _, x := range []struct {
		name string
		do   func()
		lost int
	}{
		{"a graceful restart", func() { help(); to(again...); r1.exitHelper(n, "grace LSA flushed") }, 0},
		{"help runs out", func() { help(); r1.exitHelper(n, "grace period expired") }, 1},
		{"help ends with the interface", func() { help(); r1.exitHelper(n, "interface down") }, 1},
		{"a new exchange without help", func() { to(again...) }, 1},
		{"a new exchange after the help", func() { help(); r1.exitHelper(n, "grace LSA flushed"); to(again...) }, 1},
		{"down", func() { to(nbrDown); to(again...) }, 1},
		{"one way", func() { to(nbrInit); to(again...) }, 1},
		{"two way while helping", func() { help(); to(nbrTwoWay); to(again...); r1.exitHelper(n, "grace LSA flushed") }, 1},
		{"dead", func() { r1.log.Warn("neighbor dead", "if", "wan", "nbr", "2.2.2.2") }, 1},
		{"BGP", func() { r1.log.With("proto", "bgp").Warn("session down", "peer", "192.0.2.1", "err", "EOF") }, 1},
		{"BFD", func() {
			r1.log.With("proto", "bfd").Info("session state", "from", bfdStateName(bfdUp), "to", bfdStateName(bfdDown))
		}, 1},
	} {
		log.Reset()
		x.do()
		cmd := exec.Command(awk, "-f", "lab/scenarios/lost-neighbors.awk")
		cmd.Stdin = strings.NewReader(log.String())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got := slices.DeleteFunc(strings.Split(string(out), "\n"), func(s string) bool { return s == "" })
		if len(got) != x.lost {
			t.Errorf("%s: %d lost, want %d: %q\nlog:\n%s", x.name, len(got), x.lost, got, log.String())
		}
	}
}
