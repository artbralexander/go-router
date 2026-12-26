package main

// When IS-IS runs its SPF:
//
//	router isis
//	 spf-interval N                        at least N seconds between two runs (unchanged)
//	 spf-interval MAX INITIAL SECOND       exponential back-off (IOS: seconds, ms, ms)
//	 spf-delay-ietf init-delay A short-delay B long-delay C holddown D time-to-learn E
//	                                       RFC 8405 (FRR's syntax, milliseconds)
//
// Without any of them an SPF runs on the engine's half-second tick after a change. The two
// with delays are event driven: the change schedules the run, and a timer wakes the engine
// for it. RFC 8405 is meant to be the same on all routers of an area, so that they compute
// at about the same time and disagree for a shorter while; it wins when both are there.

import (
	"fmt"
	"time"
)

// ISISSPFDelay is "spf-delay-ietf", in milliseconds.
type ISISSPFDelay struct {
	Init     int `json:"init_delay"`
	Short    int `json:"short_delay"`
	Long     int `json:"long_delay"`
	Holddown int `json:"holddown"`
	Learn    int `json:"time_to_learn"`
}

func (d *ISISSPFDelay) line() string {
	return fmt.Sprintf("spf-delay-ietf init-delay %d short-delay %d long-delay %d holddown %d time-to-learn %d",
		d.Init, d.Short, d.Long, d.Holddown, d.Learn)
}

func (d *ISISSPFDelay) validate() error {
	if d == nil {
		return nil
	}
	for _, v := range []int{d.Init, d.Short, d.Long, d.Holddown, d.Learn} {
		if v < 0 || v > 60000 {
			return fmt.Errorf("isis spf-delay-ietf: values must be 0-60000 ms")
		}
	}
	return nil
}

// backoffTimers is "spf-interval MAX INITIAL SECOND" as the throttle that OSPF uses.
func (i *ISISConfig) backoffTimers() *OSPFThrottleTimers {
	if i.SPFInitial == 0 && i.SPFSecond == 0 {
		return nil
	}
	most := i.SPFInt * 1000
	return &OSPFThrottleTimers{Start: i.SPFInitial, Hold: min(i.SPFSecond, most), Max: most}
}

// RFC 8405 section 5: the states of the delay algorithm.
const (
	spfQuiet = iota
	spfShortWait
	spfLongWait
)

type ietfDelay struct {
	state  int
	learn  time.Time // SHORT_WAIT becomes LONG_WAIT
	settle time.Time // no change for the holddown: QUIET
}

func (f *ietfDelay) advance(now time.Time) {
	if f.state != spfQuiet && !now.Before(f.settle) {
		f.state = spfQuiet
	}
	if f.state == spfShortWait && !now.Before(f.learn) {
		f.state = spfLongWait
	}
}

// event is a change at now; it returns when the SPF for it runs if none is pending.
func (f *ietfDelay) event(d *ISISSPFDelay, now time.Time) time.Time {
	f.advance(now)
	delay := d.Long
	switch f.state {
	case spfQuiet:
		f.state, f.learn, delay = spfShortWait, now.Add(ms(d.Learn)), d.Init
	case spfShortWait:
		delay = d.Short
	}
	f.settle = now.Add(ms(d.Holddown))
	return now.Add(ms(delay))
}

func (f *ietfDelay) name(now time.Time) string {
	f.advance(now)
	return [...]string{"QUIET", "SHORT_WAIT", "LONG_WAIT"}[f.state]
}

// isisSPFSched schedules one level.
type isisSPFSched struct {
	ospfThrottler
	ietf ietfDelay
}

// scheduleSPF follows every received PDU: with delays configured a change has its run
// scheduled, or done, at once instead of at the next tick.
func (s *ISIS) scheduleSPF(now time.Time) {
	if s.delaysSPF() {
		s.runSPFs(now)
	}
}

// delaysSPF reports whether the configuration spaces the SPF runs with a back-off.
func (s *ISIS) delaysSPF() bool { return s.cfg.SPFDelay != nil || s.cfg.backoffTimers() != nil }

// runSPFs runs the SPFs that are due and installs the routes. Caller holds s.mu.
func (s *ISIS) runSPFs(now time.Time) {
	if s.gr.frozen() {
		return
	}
	ran := false
	s.eachLevel(func(lv *isisLevel) {
		t := s.cfg.backoffTimers()
		th := &lv.sched.ospfThrottler
		var ready bool
		switch d := s.cfg.SPFDelay; {
		case d != nil:
			if lv.spfDirty {
				lv.spfDirty = false
				if at := lv.sched.ietf.event(d, now); th.spfDue.IsZero() {
					th.spfDue = at
				}
			}
			t, ready = nil, !th.spfDue.IsZero() && !now.Before(th.spfDue)
		case t != nil:
			ready = (lv.spfDirty || !th.spfDue.IsZero()) && th.spfReady(t, now)
		default:
			ready = lv.spfDirty && now.Sub(lv.spfAt) >= time.Duration(s.cfg.SPFInt)*time.Second
		}
		if ready {
			lv.spfDirty = false
			s.spf(lv)
			th.spfRan(t, now)
			ran = true
		}
		th.arm(func() {
			select {
			case s.wake <- struct{}{}:
			default:
			}
		})
	})
	if d := s.cfg.FastReroute.hold(); ran && (d > 0 || len(s.hold.left)+len(s.hold.ended) > 0) {
		s.hold.farEnd(d, s.mrib, s.farEnds(), now) // igp_microloop.go
	}
	if ran || s.hold.due(now) {
		s.installRoutes()
	}
	s.hold.release(s.mrib, now)
}

func (s *ISIS) stopSPFTimers() {
	s.eachLevel(func(lv *isisLevel) { lv.sched.stop() })
}
