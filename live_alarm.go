package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Live upgrade: the alarm that brings the previous version back when the new one hangs.
//
// liveWatch (live_upgrade.go) judges a router that runs, and asks the main loop to go back.
// Neither exists while the router starts, and a main loop that is stuck hears nobody. The
// alarm needs none of them: a goroutine of its own counts seconds, and becomes the previous
// version by itself. It asks no part of the router for anything, because each may be what
// hangs; so BGP sessions are not handed over on this way.
// ============================================================================

var (
	// liveStepMax is how long one step of a start or restart may take. VPP, the slowest, gives
	// up after 90 s. A start is not limited as a whole: a large configuration is only slow.
	liveStepMax = 3 * time.Minute
	// liveBackMax is what the ordinary way back gets on top of the trial.
	liveBackMax = 30 * time.Second
)

const liveTick = time.Second

// liveAlarm counts ticks, not time: ticks of a time when the whole process stood still
// are not made up for.
type liveAlarm struct {
	mu       sync.Mutex
	left     int
	starting bool // progress counts
	over     bool // decided: accepted, going back, or the router stops
}

// curAlarm is the alarm of the trial that runs; the methods accept nil.
var curAlarm atomic.Pointer[liveAlarm]

func (a *liveAlarm) set(d time.Duration, starting bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.left, a.starting = int(d/liveTick), starting
}

// begin: a start, a restart or the way back begins.
func (a *liveAlarm) begin() { a.set(liveStepMax, true) }

// running: the router runs, liveWatch decides.
func (a *liveAlarm) running() {
	a.set(liveTrial+time.Duration(liveGood)*livePause+liveBackMax, false)
}

// progress: a step is complete.
func (a *liveAlarm) progress() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.starting {
		a.left = int(liveStepMax / liveTick)
	}
}

// end stops the alarm for good. false: it was decided before.
func (a *liveAlarm) end() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	was := a.over
	a.over = true
	return !was
}

// tick returns why it is time to go back, once; done says that the alarm has ended.
func (a *liveAlarm) tick() (why string, done bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.over {
		return "", true
	}
	if a.left--; a.left > 0 {
		return "", false
	}
	a.over = true
	if a.starting {
		return "it hangs while it starts", true
	}
	return "it hangs", true
}

func (a *liveAlarm) run(tick <-chan time.Time, back func(why string)) {
	for range tick {
		if why, done := a.tick(); done {
			if why != "" {
				back(why)
			}
			return
		}
	}
}

// liveBecome is liveExec; tests replace it.
var liveBecome = liveExec

// liveReturn becomes the previous version without the help of this one's router.
func liveReturn(h *liveHandover, why string) {
	curAlarm.Load().end()
	brief(func() { slog.Error("live upgrade: going back at once", "err", why) })
	back := liveHandover{Format: liveFormat, From: version, Stopped: time.Now(), Target: h.Target, Previous: liveSelf(),
		Back: "version " + version + ": " + why, Tunnels: allLiveTunnels()}
	live.Lock()
	cfg, path := live.cfg, filepath.Join(filepath.Dir(live.path), "live-return.json")
	live.Unlock()
	if c := takePending(); c != nil {
		back.Config = renderIOS(c)
	}
	if cfg != nil && cfg.BGP != nil {
		_ = grWriteMarker(cfg.API) // its routes stay in the kernel until BGP has them again
	}
	var untaken []livePPP
	back.Gateways, back.PPP = liveHeld()
	liveKept.Lock()
	untaken = append(untaken, liveKept.pppFrom...)
	liveKept.Unlock()
	back.PPP = append(back.PPP, untaken...)
	keep := map[int]bool{}
	for _, g := range back.Gateways {
		keep[g.FD] = true
	}
	b, err := json.Marshal(back)
	if err == nil {
		err = os.WriteFile(path, b, 0o600)
	}
	if err != nil {
		brief(func() { slog.Error("live upgrade: the handover is incomplete", "err", err) })
		_ = os.Remove(path)
	}
	brief(func() { logs.flush(100 * time.Millisecond) })
	err = liveBecome(h.Previous, os.Args, liveEnviron(path, keep), keep)
	brief(func() { slog.Error("fatal", "err", err) })
	liveDie()
}

// liveDie ends the process: the supervisor starts the installed version.
var liveDie = func() { brief(func() { logs.flush(logExitWait) }); os.Exit(1) }

// brief does not wait for f when it hangs.
func brief(f func()) {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}
