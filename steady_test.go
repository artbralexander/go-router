package main

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Tests that show that a session outlives something run on real timers of a few seconds, or
// of milliseconds. On a machine with too much to do the whole test binary stands still for
// longer than that, the session ends, and rightly so: that says nothing about the router.
// steady tells the two apart. It measures how long the process stood still, and repeats an
// attempt that failed when that was more than the timers allow.

// paceWatch measures how late the timers of this process are: what every goroutine sees.
type paceWatch struct {
	stop chan struct{}
	wg   sync.WaitGroup
	late [paceTickers][]paceTick
}

type paceTick struct {
	at time.Time
	d  time.Duration
}

const (
	paceTickers = 4 // one alone may be lucky
	paceEvery   = 10 * time.Millisecond
	paceNoise   = time.Millisecond // what timers are late by on a quiet machine
)

func watchPace() *paceWatch {
	w := &paceWatch{stop: make(chan struct{})}
	for n := range w.late {
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			for {
				start := time.Now()
				time.Sleep(paceEvery)
				now := time.Now()
				if d := now.Sub(start) - paceEvery; d > paceNoise {
					w.late[n] = append(w.late[n], paceTick{now, d})
				}
				select {
				case <-w.stop:
					return
				default:
				}
			}
		}()
	}
	return w
}

// worst ends the watch and returns how long the process stood still, at most, within window.
func (w *paceWatch) worst(window time.Duration) time.Duration {
	close(w.stop)
	w.wg.Wait()
	var most time.Duration
	for _, l := range w.late {
		most = max(most, paceWorst(l, window))
	}
	return most
}

func paceWorst(l []paceTick, window time.Duration) (most time.Duration) {
	var sum time.Duration
	from := 0
	for _, x := range l {
		sum += x.d
		for l[from].at.Before(x.at.Add(-window)) {
			sum -= l[from].d
			from++
		}
		most = max(most, sum)
	}
	return most
}

const steadyTries = 10

// steady runs try until it returns nil. An error counts, unless the process stood still for
// more than slack within a window: window is the time after which the session under test ends
// when it hears nothing, slack what of it may be lost without that. An error in every attempt
// counts as well, so what fails always is found on a slow machine, too. Each attempt makes
// its own routers. What does not depend on timers may use t.
func steady(t *testing.T, window, slack time.Duration, try func() error) {
	t.Helper()
	for n := 1; ; n++ {
		w := watchPace()
		err := try()
		still := w.worst(window)
		if err == nil {
			return
		}
		again, why := steadyAgain(n, still, slack)
		if !again {
			t.Fatalf("%v (attempt %d, %s)", err, n, why)
		}
		t.Logf("attempt %d does not count, %s: %v", n, why, err)
	}
}

func steadyAgain(n int, still, slack time.Duration) (bool, string) {
	why := fmt.Sprintf("the process stood still for %v, %v are allowed", still.Round(time.Millisecond), slack)
	return still > slack && n < steadyTries, why
}

// polls asks f every step, for d in all. It counts the steps, not the time: while the process
// stands still, what it waits for does not go on either, and that is one step and not many.
func polls(d, step time.Duration, f func() bool) bool {
	for range max(1, int(d/step)) {
		if f() {
			return true
		}
		time.Sleep(step)
	}
	return f()
}

// within waits for f, like waitFor, for use in an attempt.
func within(d time.Duration, what string, f func() bool) error {
	if !polls(d, 50*time.Millisecond, f) {
		return errors.New("timed out waiting for " + what)
	}
	return nil
}

func TestSteady(t *testing.T) {
	calls := 0
	if polls(20*time.Millisecond, 5*time.Millisecond, func() bool { calls++; time.Sleep(10 * time.Millisecond); return calls == 4 }); calls != 4 {
		t.Errorf("a slow machine gets %d looks instead of 4", calls)
	}
	t0 := time.Now()
	at := func(ms, late int) paceTick {
		return paceTick{t0.Add(time.Duration(ms) * time.Millisecond), time.Duration(late) * time.Millisecond}
	}
	l := []paceTick{at(100, 50), at(200, 30), at(1000, 60), at(1050, 10), at(3000, 5)}
	for window, want := range map[int]int{10: 60, 60: 70, 100: 80, 1000: 150, 10000: 155} {
		if got := paceWorst(l, time.Duration(window)*time.Millisecond); got != time.Duration(want)*time.Millisecond {
			t.Errorf("window %d ms: %v, want %d ms", window, got, want)
		}
	}
	for _, x := range []struct {
		n     int
		still time.Duration
		again bool
	}{{1, 0, false}, {1, time.Second, false}, {1, 2 * time.Second, true}, {steadyTries, 2 * time.Second, false}} {
		if again, why := steadyAgain(x.n, x.still, time.Second); again != x.again {
			t.Errorf("attempt %d after %v: %v", x.n, x.still, why)
		}
	}
	// a watch sees a process that does not run its goroutines
	w := watchPace()
	time.Sleep(50 * time.Millisecond)
	if d := w.worst(time.Second); d < 0 {
		t.Error(d)
	}
	n := 0
	steady(t, time.Second, time.Second, func() error { n++; return nil })
	if n != 1 {
		t.Errorf("%d attempts", n)
	}
}
