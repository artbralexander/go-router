package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveAlarm(t *testing.T) {
	step := int(liveStepMax / liveTick)
	ticks := func(a *liveAlarm, n int) string {
		for range n {
			if why, _ := a.tick(); why != "" {
				return why
			}
		}
		return ""
	}
	a := &liveAlarm{}
	a.begin()
	for range 20 { // an hour, but a step is complete now and then
		if why := ticks(a, step-1); why != "" {
			t.Fatalf("a start that is only slow: %s", why)
		}
		a.progress()
	}
	if why := ticks(a, step); !strings.Contains(why, "while it starts") {
		t.Errorf("a start that hangs: %q", why)
	}
	if a.end() || ticks(a, 10*step) != "" {
		t.Error("goes back twice, or accepts afterwards")
	}

	a = &liveAlarm{}
	a.begin()
	a.running()
	trial := int((liveTrial + time.Duration(liveGood)*livePause) / liveTick)
	if ticks(a, trial) != "" {
		t.Error("goes off while the trial decides")
	}
	a.progress() // a change of the configuration
	if ticks(a, step) == "" {
		t.Error("a router that nobody judges stays")
	}

	a = &liveAlarm{}
	a.begin()
	if !a.end() {
		t.Error("cannot be accepted")
	}
	a.begin()
	if ticks(a, 10*step) != "" {
		t.Error("goes off after the version was accepted")
	}
	var none *liveAlarm
	none.begin()
	none.progress()
	none.end()
}

// Every step of a start counts as progress.
func TestLiveAlarmHearsTheUnits(t *testing.T) {
	a := &liveAlarm{}
	curAlarm.Store(a)
	defer curAlarm.Store(nil)
	a.begin()
	a.left = 1
	left := 0
	r := newReconciler(func(_, _ *Config) []*unit {
		return []*unit{
			{name: "a", spec: func(*Config) any { return 1 }, start: func(*Config) error { return nil }},
			{name: "b", spec: func(*Config) any { return 1 }, start: func(*Config) error { left = a.left; a.left = 1; return nil }},
		}
	})
	if _, err := r.apply(nil, &Config{}); err != nil {
		t.Fatal(err)
	}
	if want := int(liveStepMax / liveTick); left != want || a.left != want {
		t.Errorf("%d ticks left at the second unit, %d at the end, want %d", left, a.left, want)
	}
}

// liveTrialRig makes this process one that has taken over, with short times.
func liveTrialRig(t *testing.T, h *liveHandover) (gone chan string) {
	trial, pause, good, become, die := liveTrial, livePause, liveGood, liveBecome, liveDie
	liveTrial, livePause, liveGood = 100*time.Millisecond, 5*time.Millisecond, 4
	gone = make(chan string, 1)
	liveBecome = func(program string, _, _ []string, _ map[int]bool) error { gone <- program; return errors.New("test") }
	liveDie = func() {}
	live.Lock()
	live.from, live.path, live.ran, live.cfg = h, filepath.Join(t.TempDir(), "live-handover.json"), false, nil
	live.st = LiveStatus{State: "on trial"}
	dir := filepath.Dir(live.path)
	live.Unlock()
	a := &liveAlarm{}
	a.begin()
	curAlarm.Store(a)
	t.Cleanup(func() {
		liveTrial, livePause, liveGood, liveBecome, liveDie = trial, pause, good, become, die
		curAlarm.Store(nil)
		live.Lock()
		live.from, live.st, live.path, live.ran, live.cfg = nil, LiveStatus{}, "", false, nil
		live.Unlock()
		_ = os.RemoveAll(dir)
	})
	return gone
}

// A change of the configuration that restarts all of the router does not end the trial.
func TestLiveTrialOutlivesARun(t *testing.T) {
	liveTrialRig(t, &liveHandover{Target: liveSelf()})
	bad, stop := liveTestRouter(map[string]string{"evpn": compFailed})
	bad.liveStarted()
	time.Sleep(20 * time.Millisecond)
	stop() // the main loop leaves this run
	if len(liveRequests) != 0 || liveStatus().State != "on trial" {
		t.Fatal("decided too early")
	}
	liveStarting(&Config{})
	good, stop2 := liveTestRouter(nil)
	defer stop2()
	good.liveStarted()
	select {
	case <-livePings:
	case <-time.After(10 * time.Second):
		t.Fatal("nobody asks whether the main loop is alive: the trial has no end")
	}
	eventually(t, 10*time.Second, "acceptance", func() bool { return liveStatus().State == "accepted" })
}

// The other end of the trial in a later run: back to the previous version.
func TestLiveTrialFailsInALaterRun(t *testing.T) {
	liveTrialRig(t, &liveHandover{Target: "/x/bgprouter", Previous: "/x/bgprouter"})
	first, stop := liveTestRouter(nil)
	first.liveStarted()
	stop()
	bad, stop2 := liveTestRouter(map[string]string{"evpn": compFailed})
	defer stop2()
	bad.liveStarted()
	select {
	case q := <-liveRequests:
		if q.program != "/x/bgprouter" || !strings.Contains(q.back, "evpn") {
			t.Errorf("%+v", q)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a version that is not healthy stays")
	}
}

// Without a main loop that answers, a healthy router is not accepted.
func TestLiveMainLoopStuck(t *testing.T) {
	liveTrialRig(t, &liveHandover{Target: liveSelf()})
	r, stop := liveTestRouter(nil)
	defer stop()
	r.liveStarted()
	time.Sleep(200 * time.Millisecond)
	if st := liveStatus().State; st != "on trial" {
		t.Errorf("%q", st)
	}
}

// A version that cannot start the router goes back, and the unsaved configuration with it.
func TestLiveNotStarted(t *testing.T) {
	gone := liveTrialRig(t, &liveHandover{Target: "/x/bgprouter", Previous: "/x/bgprouter.prev"})
	c, err := parseIOS("hostname unsaved\nrouter-id 192.0.2.1\n")
	if err != nil {
		t.Fatal(err)
	}
	setPending(c)
	defer setPending(nil)
	var left string
	liveBecome = func(program string, _, env []string, _ map[int]bool) error {
		for _, e := range env {
			if p, ok := strings.CutPrefix(e, liveEnv+"="); ok {
				b, _ := os.ReadFile(p)
				left = string(b)
			}
		}
		gone <- program
		return errors.New("test")
	}
	liveNotStarted(errors.New("listen: no such directory"))
	if len(gone) != 1 || <-gone != "/x/bgprouter.prev" {
		t.Fatal("does not go back")
	}
	for _, want := range []string{"hostname unsaved", "no such directory", `"target":"/x/bgprouter"`} {
		if !strings.Contains(left, want) {
			t.Errorf("the handover lacks %q: %s", want, left)
		}
	}
	// a configuration that is applied later is to blame itself
	liveTrialRig(t, &liveHandover{})
	r, stop := liveTestRouter(nil)
	defer stop()
	r.liveStarted()
	liveNotStarted(errors.New("bad configuration"))
	if len(gone) != 0 {
		t.Error("goes back for a configuration that was applied during the trial")
	}
}
