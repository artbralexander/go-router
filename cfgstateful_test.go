package main

import (
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Randomised, stateful configuration testing.
//
// A seed gives a sequence of operations on one router: commands drawn from the whole
// grammar (the samples of TestSweepGrammar), the removal of something typed earlier, and
// the same line again. After every operation the router must still be a router:
//
//   - nothing panics, and no operation takes longer than a deadlock would;
//   - a command that was refused changed nothing;
//   - the running configuration is one the router loads, and reads back unchanged;
//   - a router started on that configuration is the same router: no unit that should
//     have stopped, none that should have started, none running on other settings;
//   - goroutines do not accumulate.
//
// A failure names its seed and the step, and the sequence is reduced to the operations
// that are needed to reproduce it. Rerun with
//
//	LAB_SEED=<seed> go test -count=1 -run TestStatefulConfig .
//
// The regular suite runs a few short sequences. `bash lab/test.sh stateful` runs long
// ones: LAB_ITER sequences of LAB_STEPS operations.

type statefulOp struct {
	enter []string
	line  string
}

func (o statefulOp) String() string {
	return strings.Join(append(append([]string{}, o.enter...), o.line), " / ")
}

// statefulOps is the sequence a seed stands for.
func statefulOps(seed int64, steps int) []statefulOp {
	cmds := sweepCommands()
	rnd := rand.New(rand.NewSource(seed))
	var ops []statefulOp
	for len(ops) < steps {
		switch k := rnd.Intn(10); {
		case k < 6 || len(ops) == 0:
			c := cmds[rnd.Intn(len(cmds))]
			ops = append(ops, statefulOp{c.enter, c.line})
		case k < 9: // take back something typed earlier
			o := ops[rnd.Intn(len(ops))]
			ops = append(ops, statefulOp{o.enter, negated(o.line)})
		default: // and the same thing once more
			ops = append(ops, ops[rnd.Intn(len(ops))])
		}
	}
	return ops
}

// tryFresh is freshState for a configuration that may not load.
func tryFresh(text string, ports ...string) (st routerState, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	cfg, err := parseIOS(text)
	if err != nil {
		return st, err
	}
	var inv []ifaceView
	for _, p := range ports {
		inv = append(inv, ifaceView{Name: p, Physical: true})
	}
	r := &Router{inventory: func() ([]ifaceView, error) { return inv, nil }, cfg: cfg, mrib: newMainRIB(nil)}
	m := newUnitModel(r)
	if _, err := r.rec.apply(nil, canonicalConfig(cfg)); err != nil {
		return st, err
	}
	return stateOf(r, m), nil
}

// statefulStep runs one operation and checks the invariants. It returns the kind of
// violation and its detail.
func statefulStep(t *testing.T, g *modelRig, o statefulOp) (kind, detail string) {
	type result struct{ kind, detail string }
	done := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- result{"PANIC", fmt.Sprint(r)}
			}
		}()
		before := g.state()
		out := g.session(t, append(append([]string{}, o.enter...), o.line, "end")...)
		after := g.state()
		if len(o.enter) == 0 && len(refusals(out)) > 0 {
			if d := before.diff(after); d != "" {
				done <- result{"REFUSED-BUT-CHANGED", refusals(out)[0] + "\n" + d}
				return
			}
		}
		text := renderIOS(g.r.config())
		back, err := parseIOS(text)
		if err != nil {
			done <- result{"RUNNING-CONFIG-DOES-NOT-LOAD", err.Error()}
			return
		}
		if again := renderIOS(back); again != text {
			done <- result{"ROUND-TRIP", textDiff(text, again)}
			return
		}
		fresh, err := tryFresh(text, portsOf(sweepBase)...)
		if err != nil {
			done <- result{"RESTART-FAILS", err.Error()}
			return
		}
		if d := after.unordered().diff(fresh.keepTables(after).unordered()); d != "" {
			done <- result{"RESTART-DIFFERS", d}
			return
		}
		done <- result{}
	}()
	select {
	case r := <-done:
		return r.kind, r.detail
	case <-time.After(60 * time.Second):
		buf := make([]byte, 1<<20)
		return "TIMEOUT", string(buf[:runtime.Stack(buf, true)])
	}
}

// statefulRun plays ops on a new router. It returns the step that failed (-1: none).
func statefulRun(t *testing.T, ops []statefulOp) (step int, kind, detail string) {
	g := newModelRig(t, sweepBase)
	for i, o := range ops {
		if kind, detail = statefulStep(t, g, o); kind != "" {
			return i, kind, detail
		}
	}
	return -1, "", ""
}

// statefulReduce drops every operation the failure does not need.
func statefulReduce(t *testing.T, ops []statefulOp, kind string) []statefulOp {
	budget := 300
	for changed := true; changed && budget > 0; {
		changed = false
		for i := len(ops) - 2; i >= 0 && budget > 0; i-- {
			try := append(append([]statefulOp{}, ops[:i]...), ops[i+1:]...)
			budget--
			if step, k, _ := statefulRun(t, try); step == len(try)-1 && k == kind {
				ops, changed = try, true
			}
		}
	}
	return ops
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

func TestStatefulConfig(t *testing.T) {
	steps := envInt("LAB_STEPS", 60)
	var seeds []int64
	if v := os.Getenv("LAB_SEED"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("LAB_SEED=%q", v)
		}
		seeds = []int64{n}
	}
	for i := 0; len(seeds) < envInt("LAB_ITER", 4); i++ {
		seeds = append(seeds, int64(1000+i))
	}
	total := 0
	for _, seed := range seeds {
		ops := statefulOps(seed, steps)
		step, kind, detail := statefulRun(t, ops)
		total += len(ops)
		if step < 0 {
			continue
		}
		min := statefulReduce(t, ops[:step+1], kind)
		var lines []string
		for _, o := range min {
			lines = append(lines, "    "+o.String())
		}
		t.Errorf("seed %d, step %d of %d: %s\n%s\n  reduced to %d operations:\n%s\n  rerun: LAB_SEED=%d LAB_STEPS=%d go test -count=1 -run TestStatefulConfig .",
			seed, step+1, len(ops), kind, detail, len(min), strings.Join(lines, "\n"), seed, steps)
	}
	t.Logf("%d sequences, %d operations", len(seeds), total)
}

// TestStatefulGoroutines: configuring and unconfiguring does not leave goroutines
// behind. The second half of a long sequence must not have more than the first.
func TestStatefulGoroutines(t *testing.T) {
	ops := statefulOps(7, envInt("LAB_STEPS", 60)*2)
	g := newModelRig(t, sweepBase)
	settled := func() int {
		n := runtime.NumGoroutine()
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			runtime.Gosched()
			time.Sleep(20 * time.Millisecond)
			if m := runtime.NumGoroutine(); m >= n {
				return m
			} else {
				n = m
			}
		}
		return n
	}
	var half int
	for i, o := range ops {
		func() {
			defer func() { recover() }() // TestStatefulConfig reports panics
			g.session(t, append(append([]string{}, o.enter...), o.line, "end")...)
		}()
		if i == len(ops)/2 {
			half = settled()
		}
	}
	if end := settled(); end > half+10 {
		buf := make([]byte, 1<<20)
		t.Errorf("goroutines grew from %d to %d over %d operations\n%s", half, end, len(ops)/2, buf[:runtime.Stack(buf, true)])
	}
}

// TestStatefulDetectsFaults tests the test: a unit that is left running when nothing
// configures it, and one that was started twice, must be reported. The faults are made
// by hand, the way a stop function that forgot something would make them.
//
// What this model cannot see is a unit that takes a new configuration and does not act
// on it: the units' own code does not run here. lab/diff/run.sh compares the kernel.
func TestStatefulDetectsFaults(t *testing.T) {
	for _, c := range []struct {
		name  string
		fault func(m *unitModel)
		want  string
	}{
		{"a unit nothing configures", func(m *unitModel) { m.live["ospf"] = 1 }, "ORPHAN ospf"},
		{"a unit started twice", func(m *unitModel) { m.live["bgp"]++ }, "LEAK bgp"},
	} {
		g := newModelRig(t, sweepBase)
		if kind, detail := statefulStep(t, g, statefulOp{line: "hostname a"}); kind != "" {
			t.Fatalf("a sound router is reported: %s\n%s", kind, detail)
		}
		c.fault(g.m)
		kind, detail := statefulStep(t, g, statefulOp{line: "hostname b"})
		if kind != "RESTART-DIFFERS" || !strings.Contains(detail, c.want) {
			t.Errorf("%s was reported as %q, want RESTART-DIFFERS naming %q:\n%s", c.name, kind, c.want, detail)
		}
	}
}
