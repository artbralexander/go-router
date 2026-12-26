package main

// SPF and LSA throttling for OSPFv2 and OSPFv3 (IOS XE syntax, also FRR's for SPF):
//
//	router ospf 1 / ipv6 router ospf 1
//	  timers throttle spf START HOLD MAX     (milliseconds)
//	  timers throttle lsa START HOLD MAX     (milliseconds)
//	  timers lsa arrival MS                  (milliseconds)
//
// Without these commands nothing changes: SPF and LSA origination run on the
// engine's one-second tick, an LSA is originated at most every 5 s
// (MinLSInterval) and accepted at most every second (MinLSArrival).
//
// With "timers throttle spf", SPF is event driven: the first change after a quiet
// period runs SPF START ms later; the next run waits at least HOLD ms after the
// previous one, and every further run while changes keep coming doubles that wait,
// up to MAX. When no SPF has run for twice MAX, the back-off starts again at
// START/HOLD (as IOS).
//
// "timers throttle lsa" does the same for each self-originated LSA: changes are
// collected for START ms before an origination pass, and one LSA is originated
// again at the earliest HOLD ms after its previous instance, doubling to MAX
// while it keeps changing. "timers lsa arrival" is the minimum interval between
// two accepted instances of the same LSA from a neighbor.

import (
	"fmt"
	"strconv"
	"time"
)

// OSPFThrottleTimers is START HOLD MAX in milliseconds.
type OSPFThrottleTimers struct {
	Start int `json:"start"`
	Hold  int `json:"hold"`
	Max   int `json:"max"`
}

const ospfThrottleMaxMS = 600000

func (t *OSPFThrottleTimers) validate(what string) error {
	if t == nil {
		return nil
	}
	for _, v := range []int{t.Start, t.Hold, t.Max} {
		if v < 0 || v > ospfThrottleMaxMS {
			return fmt.Errorf("timers throttle %s: values must be 0-%d ms", what, ospfThrottleMaxMS)
		}
	}
	if t.Hold > t.Max {
		return fmt.Errorf("timers throttle %s: the hold time (%d) must not exceed the maximum (%d)", what, t.Hold, t.Max)
	}
	return nil
}

func ms(v int) time.Duration { return time.Duration(v) * time.Millisecond }

// backoff is the IOS exponential back-off of one throttled action.
type backoff struct {
	wait time.Duration // the current hold time
	last time.Time     // the last run
}

// quiet reports whether the back-off has reset: nothing ran for twice MAX.
func (b *backoff) quiet(t *OSPFThrottleTimers, now time.Time) bool {
	return b.last.IsZero() || now.Sub(b.last) >= 2*ms(t.Max)
}

// delay is how long an action wanted now must wait.
func (b *backoff) delay(t *OSPFThrottleTimers, now time.Time) time.Duration {
	if b.quiet(t, now) {
		return ms(t.Start)
	}
	return max(ms(t.Start), b.last.Add(b.wait).Sub(now))
}

// ran records a run at now: after a quiet period the next one waits HOLD,
// otherwise the wait doubles up to MAX.
func (b *backoff) ran(t *OSPFThrottleTimers, now time.Time) {
	if b.quiet(t, now) {
		b.wait = ms(t.Hold)
	} else {
		b.wait = min(2*b.wait, ms(t.Max))
		if b.wait == 0 {
			b.wait = ms(t.Hold)
		}
	}
	b.last = now
}

// ospfThrottler schedules SPF and LSA origination of one OSPF or OSPFv3 instance.
// Every method is called with the instance's lock held.
type ospfThrottler struct {
	spf     backoff
	spfDue  time.Time // when the pending SPF runs; zero when none is pending
	origDue time.Time // when the pending origination pass runs
	lsa     map[any]*backoff
	retry   time.Time // earliest time a rate-limited LSA may be originated
	sumDue  time.Time // when summaries are originated again without a new SPF (ospf_external.go)
	timer   *time.Timer
	timerAt time.Time
	runs    int // SPF runs, for show
	lastRun time.Time
	lastDur time.Duration
}

// spfReady reports whether a wanted SPF may run now; it schedules it otherwise.
func (th *ospfThrottler) spfReady(t *OSPFThrottleTimers, now time.Time) bool {
	if t == nil {
		return true
	}
	if th.spfDue.IsZero() {
		th.spfDue = now.Add(th.spf.delay(t, now))
	}
	return !now.Before(th.spfDue)
}

// spfRan records an SPF run that started at start.
func (th *ospfThrottler) spfRan(t *OSPFThrottleTimers, start time.Time) {
	th.runs++
	th.lastRun, th.lastDur = start, time.Since(start)
	th.spfDue = time.Time{}
	if t != nil {
		th.spf.ran(t, start)
	}
}

// origReady reports whether a wanted origination pass may run now.
func (th *ospfThrottler) origReady(t *OSPFThrottleTimers, now time.Time) bool {
	if t == nil {
		return true
	}
	if th.origDue.IsZero() {
		th.origDue = now.Add(ms(t.Start))
	}
	return !now.Before(th.origDue)
}

// origDone ends an origination pass; dirty says some LSA was rate limited.
func (th *ospfThrottler) origDone(t *OSPFThrottleTimers, dirty bool) {
	th.origDue = time.Time{}
	if t != nil && dirty && !th.retry.IsZero() {
		th.origDue = th.retry
	}
	th.retry = time.Time{}
}

// lsaAllowed reports whether LSA k, last originated at last, may be originated
// again now. Without LSA throttling that is MinLSInterval after the last one.
func (th *ospfThrottler) lsaAllowed(t *OSPFThrottleTimers, k any, last time.Time, now time.Time) bool {
	if t == nil {
		return now.Sub(last) >= minLSInterval
	}
	b := th.lsa[k]
	if b == nil || b.quiet(t, now) {
		return true
	}
	at := b.last.Add(b.wait)
	if !now.Before(at) {
		return true
	}
	if th.retry.IsZero() || at.Before(th.retry) {
		th.retry = at
	}
	return false
}

// lsaOriginated records the origination of LSA k.
func (th *ospfThrottler) lsaOriginated(t *OSPFThrottleTimers, k any, now time.Time) {
	if t == nil {
		return
	}
	if th.lsa == nil {
		th.lsa = map[any]*backoff{}
	}
	b := th.lsa[k]
	if b == nil {
		b = &backoff{}
		th.lsa[k] = b
	}
	b.ran(t, now)
}

// arrival is the minimum interval between accepted instances of one LSA.
func lsaArrival(o *IGPOptions) time.Duration {
	if o.LSAArrival != nil {
		return ms(*o.LSAArrival)
	}
	return minLSArrival
}

// arm sets the wake-up timer to the earliest pending deadline; wake runs with
// no lock held and must take it.
func (th *ospfThrottler) arm(wake func()) {
	var at time.Time
	for _, d := range []time.Time{th.spfDue, th.origDue, th.sumDue} {
		if !d.IsZero() && (at.IsZero() || d.Before(at)) {
			at = d
		}
	}
	if at.IsZero() || (th.timer != nil && th.timerAt.Equal(at)) {
		return
	}
	if th.timer != nil {
		th.timer.Stop()
	}
	th.timerAt = at
	th.timer = time.AfterFunc(max(time.Until(at), 0), wake)
}

// stop cancels the wake-up timer.
func (th *ospfThrottler) stop() {
	if th.timer != nil {
		th.timer.Stop()
		th.timer = nil
	}
}

// OSPFSPFStatus is the scheduling state "show ip ospf" prints.
type OSPFSPFStatus struct {
	Throttle    *OSPFThrottleTimers `json:"throttle_spf,omitempty"`
	LSA         *OSPFThrottleTimers `json:"throttle_lsa,omitempty"`
	ArrivalMS   int                 `json:"lsa_arrival_ms"`
	Runs        int                 `json:"spf_runs"`
	LastAgoMS   int64               `json:"spf_last_ago_ms,omitempty"` // 0: never ran
	LastDurUS   int64               `json:"spf_last_duration_us,omitempty"`
	HoldMS      int64               `json:"spf_current_hold_ms,omitempty"` // the back-off wait now in force
	PendingInMS int64               `json:"spf_pending_in_ms,omitempty"`
}

func (th *ospfThrottler) status(o *IGPOptions) *OSPFSPFStatus {
	now := time.Now()
	st := &OSPFSPFStatus{Throttle: o.SPFThrottle, LSA: o.LSAThrottle, ArrivalMS: int(lsaArrival(o) / time.Millisecond), Runs: th.runs}
	if !th.lastRun.IsZero() {
		st.LastAgoMS = max(now.Sub(th.lastRun).Milliseconds(), 1)
		st.LastDurUS = th.lastDur.Microseconds()
	}
	if t := o.SPFThrottle; t != nil && !th.spf.quiet(t, now) {
		st.HoldMS = th.spf.wait.Milliseconds()
	}
	if !th.spfDue.IsZero() {
		st.PendingInMS = max(th.spfDue.Sub(now).Milliseconds(), 0)
	}
	return st
}

// ospfSPFLines prints the scheduling state for "show ip ospf" / "show ipv6 ospf".
func ospfSPFLines(c *cliCtx, st *OSPFSPFStatus) {
	if st == nil {
		return
	}
	w := c.out
	if t := st.Throttle; t != nil {
		fmt.Fprintf(w, " Initial SPF schedule delay %d msecs\n Minimum hold time between two consecutive SPFs %d msecs\n Maximum wait time between two consecutive SPFs %d msecs\n", t.Start, t.Hold, t.Max)
		if st.HoldMS > 0 {
			fmt.Fprintf(w, " Current SPF hold time %d msecs\n", st.HoldMS)
		}
	} else {
		fmt.Fprintln(w, " SPF runs on the one-second timer (no timers throttle spf)")
	}
	if t := st.LSA; t != nil {
		fmt.Fprintf(w, " Initial LSA throttle delay %d msecs\n Minimum hold time for LSA throttle %d msecs\n Maximum wait time for LSA throttle %d msecs\n", t.Start, t.Hold, t.Max)
	}
	fmt.Fprintf(w, " Minimum LSA arrival %d msecs\n", st.ArrivalMS)
	if st.LastAgoMS > 0 {
		fmt.Fprintf(w, " SPF algorithm last executed %s ago (took %d usecs)\n", (time.Duration(st.LastAgoMS) * time.Millisecond).String(), st.LastDurUS)
	} else {
		fmt.Fprintln(w, " SPF algorithm has not run yet")
	}
	if st.PendingInMS > 0 {
		fmt.Fprintf(w, " SPF scheduled to run in %d msecs\n", st.PendingInMS)
	}
	fmt.Fprintf(w, " SPF algorithm executed %d times\n", st.Runs)
}

// throttleGrammar is "timers throttle spf|lsa START HOLD MAX" and "timers lsa
// arrival MS" in router ospf and ipv6 router ospf.
func throttleGrammar(opts func(b *iosB) *IGPOptions) *cliNode {
	three := func(what string, set func(o *IGPOptions, t *OSPFThrottleTimers)) *cliNode {
		f := func(b *iosB, t []string) error {
			v := &OSPFThrottleTimers{Start: atoi(t[3]), Hold: atoi(t[4]), Max: atoi(t[5])}
			if err := v.validate(what); err != nil {
				return err
			}
			set(opts(b), v)
			return nil
		}
		help := map[string][3]string{
			"spf": {"Delay between receiving a change to SPF calculation (ms)", "Delay between first and second SPF calculation (ms)", "Maximum wait time in milliseconds for SPF calculations"},
			"lsa": {"Delay to generate first occurrence of LSA in milliseconds", "Minimum delay between originating the same LSA in milliseconds", "Maximum delay between originating the same LSA in milliseconds"},
		}[what]
		return kw(what, map[string]string{"spf": "OSPF SPF throttle timers", "lsa": "OSPF LSA throttle timers"}[what],
			param("<0-600000>", help[0], param("<0-600000>", help[1], param("<0-600000>", help[2]).set(f))))
	}
	return kw("timers", "Adjust routing timers",
		kw("throttle", "OSPF throttle timers",
			three("spf", func(o *IGPOptions, t *OSPFThrottleTimers) { o.SPFThrottle = t }),
			three("lsa", func(o *IGPOptions, t *OSPFThrottleTimers) { o.LSAThrottle = t })),
		kw("lsa", "OSPF LSA timers",
			kw("arrival", "OSPF LSA arrival timer",
				param("<0-600000>", "The minimum interval in milliseconds between accepting the same LSA").set(func(b *iosB, t []string) error {
					v, err := strconv.Atoi(t[3])
					if err != nil || v < 0 || v > ospfThrottleMaxMS {
						return fmt.Errorf("timers lsa arrival: 0-%d ms", ospfThrottleMaxMS)
					}
					opts(b).LSAArrival = &v
					return nil
				}))))
}

// renderThrottle renders the timers lines of IGPOptions.
func renderThrottle(w func(depth int, f string, a ...any), o *IGPOptions) {
	if t := o.SPFThrottle; t != nil {
		w(1, "timers throttle spf %d %d %d", t.Start, t.Hold, t.Max)
	}
	if t := o.LSAThrottle; t != nil {
		w(1, "timers throttle lsa %d %d %d", t.Start, t.Hold, t.Max)
	}
	if o.LSAArrival != nil {
		w(1, "timers lsa arrival %d", *o.LSAArrival)
	}
}

// validateThrottle checks the throttle settings.
func (o *IGPOptions) validateThrottle() error {
	if err := o.SPFThrottle.validate("spf"); err != nil {
		return err
	}
	if err := o.LSAThrottle.validate("lsa"); err != nil {
		return err
	}
	if o.LSAArrival != nil && (*o.LSAArrival < 0 || *o.LSAArrival > ospfThrottleMaxMS) {
		return fmt.Errorf("timers lsa arrival: 0-%d ms", ospfThrottleMaxMS)
	}
	return nil
}

// ---- the engines

// runPending originates our LSAs and runs SPF when they are wanted, at once or,
// under throttling, when the back-off allows. Caller holds o.mu.
func (o *OSPF) runPending() {
	if o.gr.frozen() { // restarting gracefully: wait for the adjacencies (ospf_gr.go)
		return
	}
	now := time.Now()
	if o.dirty && o.thr.origReady(o.cfg.LSAThrottle, now) {
		o.originateAll()
		o.thr.origDone(o.cfg.LSAThrottle, o.dirty)
	}
	o.spfDirty = o.spfDirty || o.hold.due(now) // igp_microloop.go
	o.hold.release(o.mrib, now)
	if o.spfDirty && o.thr.spfReady(o.cfg.SPFThrottle, now) {
		o.spfDirty = false
		o.spf()
		o.tes.dirty = true
		o.thr.spfRan(o.cfg.SPFThrottle, now)
	}
	if o.table != nil && o.thr.summariesReady(now) {
		o.originateSummaries(o.table, o.asbrs)
		o.srs.dirty = true
	}
	o.srPending() // sr_ospf.go
	o.tePending() // te_ospf.go
	if o.cfg.SPFThrottle != nil || o.cfg.LSAThrottle != nil {
		o.thr.arm(o.throttleWake)
	}
}

// throttleKick runs what an event made pending without waiting for the tick,
// when throttling is configured (otherwise the tick does it, as before).
func (o *OSPF) throttleKick() {
	if o.cfg.SPFThrottle != nil || o.cfg.LSAThrottle != nil {
		o.runPending()
	}
}

func (o *OSPF) throttleWake() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.thr.timer, o.thr.timerAt = nil, time.Time{}
	if o.ctx == nil || o.ctx.Err() != nil {
		return
	}
	o.runPending()
}

// runPending is the OSPFv3 twin of (*OSPF).runPending.
func (o *OSPF6) runPending() {
	if o.gr.frozen() { // restarting gracefully: wait for the adjacencies (ospf_gr.go)
		return
	}
	now := time.Now()
	if o.dirty && o.thr.origReady(o.cfg.LSAThrottle, now) {
		o.originateAll()
		o.thr.origDone(o.cfg.LSAThrottle, o.dirty)
	}
	o.spfDirty = o.spfDirty || o.hold.due(now) // igp_microloop.go
	o.hold.release(o.mrib, now)
	if o.spfDirty && o.thr.spfReady(o.cfg.SPFThrottle, now) {
		o.spfDirty = false
		o.spf()
		o.thr.spfRan(o.cfg.SPFThrottle, now)
	}
	if o.table != nil && o.thr.summariesReady(now) {
		o.originateSummaries(o.areaList(), o.table, o.asbrs)
		o.translateNSSA(o.areaList())
		o.srs.dirty = true
	}
	o.srPending() // sr_ospf6.go
	if o.cfg.SPFThrottle != nil || o.cfg.LSAThrottle != nil {
		o.thr.arm(o.throttleWake)
	}
}

func (o *OSPF6) throttleKick() {
	if o.cfg.SPFThrottle != nil || o.cfg.LSAThrottle != nil {
		o.runPending()
	}
}

func (o *OSPF6) throttleWake() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.thr.timer, o.thr.timerAt = nil, time.Time{}
	if o.ctx == nil || o.ctx.Err() != nil {
		return
	}
	o.runPending()
}
