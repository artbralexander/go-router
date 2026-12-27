package main

// "ip sla reaction-configuration": what an operation's results lead to. Each reaction
// watches one element (round trip time, loss, jitter, MOS, a timeout, ...) and has two
// states: it "occurs" when the element crosses the upper threshold the way threshold-type
// asks, and "clears" when it comes back under the lower one the same way. Both changes are
// logged and reported (SNMP, call-home, event manager applets); an occurrence can start
// pending operations ("ip sla reaction-trigger").

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

// slaElement is something a reaction can watch.
type slaElement struct {
	help  string
	num   int  // RttMonReactVar of CISCO-RTTMON-MIB
	event bool // happens or not; no threshold
	low   bool // small values are the bad ones (MOS)
	upper int  // IOS's defaults
	lower int
	types []string // operations that measure it (nil: every one)
	codec bool
	// value reads it from a result; ok is false when the result says nothing about it
	value func(res *slaResult) (v int, ok bool)
}

func (e slaElement) fits(op *IPSLAConfig) bool {
	return (e.types == nil || slices.Contains(e.types, op.Type)) && (!e.codec || op.Codec != "")
}

func slaMS(us int64) int { return int((us + 500) / 1000) }

var slaElements = func() map[string]slaElement {
	udp, both := []string{"udp-jitter", "twamp", "twamp-light"}, []string{"udp-jitter", "icmp-jitter", "twamp", "twamp-light", slaEthDelay, slaEthLoss}
	loss, oneWay := append([]string{slaEthLoss}, udp...), append([]string{slaEthDelay}, udp...)
	is := func(code string) func(*slaResult) (int, bool) {
		return func(r *slaResult) (int, bool) {
			if r.code == code {
				return 1, true
			}
			return 0, true
		}
	}
	j := func(f func(j *SLAJitter) (int, bool)) func(*slaResult) (int, bool) {
		return func(r *slaResult) (int, bool) {
			if r.jitter == nil {
				return 0, false
			}
			return f(r.jitter)
		}
	}
	cnt := func(f func(j *SLAJitter) int64) func(*slaResult) (int, bool) {
		return j(func(x *SLAJitter) (int, bool) { return int(f(x)), true })
	}
	agg := func(f func(j *SLAJitter) SLAAgg, top bool) func(*slaResult) (int, bool) {
		return j(func(x *SLAJitter) (int, bool) {
			a := f(x)
			if top {
				return slaMS(a.Max), a.N > 0
			}
			return slaMS(a.avg()), a.N > 0
		})
	}
	mean := func(f func(j *SLAJitter) (int64, bool)) func(*slaResult) (int, bool) {
		return j(func(x *SLAJitter) (int, bool) { v, ok := f(x); return slaMS(v), ok })
	}
	raw := func(f func(j *SLAJitter) SLAAgg) func(*slaResult) (int, bool) {
		return j(func(x *SLAJitter) (int, bool) { a := f(x); return int(a.avg()), a.N > 0 })
	}
	return map[string]slaElement{
		"rtt": {help: "Round trip time, milliseconds", num: 1, upper: 5000, lower: 3000, value: func(r *slaResult) (int, bool) {
			return int(r.rtt.Milliseconds()), r.code == slaOK || r.code == slaOverThreshold
		}},
		"timeout":        {help: "The operation timed out", num: 7, event: true, value: is(slaTimeout)},
		"connectionLoss": {help: "No connection to the destination or its responder", num: 8, event: true, value: is(slaNoConnection)},
		"verifyError": {help: "The answer's data was wrong", num: 9, event: true, value: is(slaVerifyError),
			types: []string{"icmp-echo", "udp-echo", "udp-jitter"}},
		"jitterAvg":           {help: "Average jitter, both directions, milliseconds", num: 10, upper: 100, lower: 100, types: both, value: mean((*SLAJitter).jitterAvg)},
		"jitterSDAvg":         {help: "Average jitter from source to destination", num: 2, upper: 100, lower: 100, types: both, value: mean((*SLAJitter).jitterSD)},
		"jitterDSAvg":         {help: "Average jitter from destination to source", num: 3, upper: 100, lower: 100, types: both, value: mean((*SLAJitter).jitterDS)},
		"packetLossSD":        {help: "Packets lost from source to destination", num: 4, upper: 10000, lower: 10000, types: loss, value: cnt(func(x *SLAJitter) int64 { return x.LossSD })},
		"packetLossDS":        {help: "Packets lost from destination to source", num: 5, upper: 10000, lower: 10000, types: loss, value: cnt(func(x *SLAJitter) int64 { return x.LossDS })},
		"packetLoss":          {help: "Packets lost in all", num: 29, upper: 10000, lower: 10000, types: both, value: cnt(func(x *SLAJitter) int64 { return x.Sent - x.Received })},
		"packetMIA":           {help: "Packets lost, direction unknown", num: 12, upper: 10000, lower: 10000, types: both, value: cnt(func(x *SLAJitter) int64 { return x.MIA })},
		"packetLateArrival":   {help: "Packets that came after the timeout", num: 13, upper: 10000, lower: 10000, types: both, value: cnt(func(x *SLAJitter) int64 { return x.Late })},
		"packetOutOfSequence": {help: "Packets out of order", num: 14, upper: 10000, lower: 10000, types: loss, value: cnt(func(x *SLAJitter) int64 { return x.SeqSD + x.SeqDS })},
		"successivePacketLoss": {help: "Packets lost one after the other", num: 24, upper: 1000, lower: 1000, types: both,
			value: cnt(func(x *SLAJitter) int64 { return x.MaxBurst })},
		"maxOfPositiveSD": {help: "Largest positive jitter from source to destination", num: 15, upper: 10000, lower: 10000, types: both, value: agg(func(x *SLAJitter) SLAAgg { return x.PosSD }, true)},
		"maxOfNegativeSD": {help: "Largest negative jitter from source to destination", num: 16, upper: 10000, lower: 10000, types: both, value: agg(func(x *SLAJitter) SLAAgg { return x.NegSD }, true)},
		"maxOfPositiveDS": {help: "Largest positive jitter from destination to source", num: 17, upper: 10000, lower: 10000, types: both, value: agg(func(x *SLAJitter) SLAAgg { return x.PosDS }, true)},
		"maxOfNegativeDS": {help: "Largest negative jitter from destination to source", num: 18, upper: 10000, lower: 10000, types: both, value: agg(func(x *SLAJitter) SLAAgg { return x.NegDS }, true)},
		"maxOfLatencyDS":  {help: "Largest one-way delay from destination to source", num: 25, upper: 5000, lower: 3000, types: oneWay, value: agg(func(x *SLAJitter) SLAAgg { return x.OneWayDS }, true)},
		"maxOfLatencySD":  {help: "Largest one-way delay from source to destination", num: 26, upper: 5000, lower: 3000, types: oneWay, value: agg(func(x *SLAJitter) SLAAgg { return x.OneWaySD }, true)},
		"latencyDSAvg":    {help: "Average one-way delay from destination to source", num: 27, upper: 5000, lower: 3000, types: oneWay, value: agg(func(x *SLAJitter) SLAAgg { return x.OneWayDS }, false)},
		"latencySDAvg":    {help: "Average one-way delay from source to destination", num: 28, upper: 5000, lower: 3000, types: oneWay, value: agg(func(x *SLAJitter) SLAAgg { return x.OneWaySD }, false)},
		"mos":             {help: "Mean opinion score times 100 (codec operations)", num: 6, low: true, upper: 500, lower: 100, types: udp, codec: true, value: raw(func(x *SLAJitter) SLAAgg { return x.MOS })},
		"icpif":           {help: "Calculated planning impairment factor (codec operations)", num: 11, upper: 93, lower: 93, types: udp, codec: true, value: raw(func(x *SLAJitter) SLAAgg { return x.ICPIF })},
	}
}()

func slaElementNames() []string {
	var out []string
	for n := range slaElements {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// thresholds are the reaction's, or the element's defaults.
func (r SLAReaction) thresholds() (upper, lower int) {
	if r.Upper == nil {
		e := slaElements[r.Element]
		return e.upper, e.lower
	}
	return *r.Upper, r.Lower
}

func (r SLAReaction) traps() bool { return r.Action == "trapOnly" || r.Action == "trapAndTrigger" }
func (r SLAReaction) triggers() bool {
	return r.Action == "triggerOnly" || r.Action == "trapAndTrigger"
}

// SLAReactionStatus is a reaction in "show ip sla reaction-configuration".
type SLAReactionStatus struct {
	SLAReaction
	ShownUpper int       `json:"upper"` // with the default filled in
	ShownLower int       `json:"lower"`
	Occurred   bool      `json:"occurred"`
	Changed    time.Time `json:"last_change,omitzero"`
	Count      int       `json:"occurrences"`
	Value      int       `json:"value"`
	Read       bool      `json:"measured"`
}

// SLAReactEvent is a reaction that occurred or cleared.
type SLAReactEvent struct {
	SLAReaction
	Tag, Target, VRF string
	Occurred         bool
	Value            int
	Upper, Lower     int
	Started          []int // operations the event started
}

func (e SLAReactEvent) state() string {
	if e.Occurred {
		return "occurred"
	}
	return "cleared"
}

type slaReactState struct {
	cfg      SLAReaction
	vals     []int // the last 16 readings, newest last
	occurred bool
	changed  time.Time
	count    int
}

// slaReact is the reactions' state, under the tracker's lock.
type slaReact struct {
	states   []*slaReactState
	triggers []SLATrigger
	sink     func(SLAReactEvent) // where events go; tests replace it (nil: slaReport)
}

// ConfigureReactions replaces the reactions and triggers; those that did not change keep
// their state.
func (t *Tracker) ConfigureReactions(rs []SLAReaction, trig []SLATrigger) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.react.states
	t.react.states, t.react.triggers = nil, slices.Clone(trig)
	for _, r := range rs {
		i := slices.IndexFunc(old, func(s *slaReactState) bool { return jsonEqual(s.cfg, r) })
		if i >= 0 {
			t.react.states = append(t.react.states, old[i])
		} else {
			t.react.states = append(t.react.states, &slaReactState{cfg: r})
		}
	}
}

// forget starts the reactions of an operation anew: its configuration changed.
func (r *slaReact) forget(id int) {
	for i, s := range r.states {
		if s.cfg.SLA == id {
			r.states[i] = &slaReactState{cfg: s.cfg}
		}
	}
}

// step takes one reading and reports whether the reaction changed state.
func (s *slaReactState) step(v int) bool {
	e := slaElements[s.cfg.Element]
	upper, lower := s.cfg.thresholds()
	bad := func(v int) bool {
		switch {
		case e.event:
			return v != 0
		case e.low:
			return v < lower
		}
		return v > upper
	}
	good := func(v int) bool {
		switch {
		case e.event:
			return v == 0
		case bad(v):
			return false
		case e.low:
			return v >= upper
		}
		return v < lower || v == 0
	}
	s.vals = append(s.vals, v)
	if len(s.vals) > 16 {
		s.vals = s.vals[1:]
	}
	test := bad
	if s.occurred {
		test = good
	}
	last := func(n int) []int {
		if n > len(s.vals) {
			return nil
		}
		return s.vals[len(s.vals)-n:]
	}
	hit := false
	switch s.cfg.Type {
	case "immediate":
		hit = test(v)
	case "consecutive":
		l := last(s.cfg.X)
		hit = l != nil && !slices.ContainsFunc(l, func(v int) bool { return !test(v) })
	case "xOfy":
		n := 0
		for _, v := range s.vals[max(0, len(s.vals)-s.cfg.Y):] {
			if test(v) {
				n++
			}
		}
		hit = n >= s.cfg.X
	case "average":
		if l := last(s.cfg.X); l != nil {
			sum := 0
			for _, v := range l {
				sum += v
			}
			hit = test(sum / len(l))
		}
	}
	if hit {
		s.occurred = !s.occurred
	}
	return hit
}

// reactLocked runs an operation's reactions over a result, starts what they trigger, and
// returns what is to be reported. Caller holds t.mu.
func (t *Tracker) reactLocked(op *slaOp, res slaResult) []SLAReactEvent {
	var out []SLAReactEvent
	for _, s := range t.react.states {
		if s.cfg.SLA != op.cfg.ID {
			continue
		}
		v, ok := slaElements[s.cfg.Element].value(&res)
		if !ok || !s.step(v) {
			continue
		}
		s.changed = t.now()
		up, lo := s.cfg.thresholds()
		ev := SLAReactEvent{SLAReaction: s.cfg, Tag: op.cfg.Tag, Target: op.cfg.target(), VRF: op.cfg.VRF, Occurred: s.occurred, Value: v, Upper: up, Lower: lo}
		if s.occurred {
			s.count++
			if s.cfg.triggers() {
				for _, g := range t.react.triggers {
					if g.SLA == op.cfg.ID && t.triggerLocked(g.Target) {
						ev.Started = append(ev.Started, g.Target)
					}
				}
			}
		}
		out = append(out, ev)
	}
	return out
}

// triggerLocked starts a pending or finished operation. Caller holds t.mu.
func (t *Tracker) triggerLocked(id int) bool {
	op := t.slas[id]
	if op == nil || op.cancel == nil || op.st.State == "active" || op.st.State == "pending" && op.done != nil {
		return false // running, or waiting for its own start time
	}
	op.cancel()
	ctx, cancel := context.WithCancel(t.ctx)
	op.cancel, op.done = cancel, make(chan struct{})
	op.st.State = "active"
	go t.runOp(ctx, op, 0)
	return true
}

func (t *Tracker) fire(evs []SLAReactEvent) {
	for _, ev := range evs {
		if len(ev.Started) > 0 {
			t.log.Info("ip sla reaction started operations", "sla", ev.SLA, "react", ev.Element, "started", ev.Started)
		}
		if ev.traps() {
			t.log.Warn("ip sla threshold "+ev.state(), "sla", ev.SLA, "react", ev.Element, "value", ev.Value,
				"upper", ev.Upper, "lower", ev.Lower, "type", ev.Type, "target", ev.Target, "tag", ev.Tag)
		}
		if t.react.sink != nil {
			t.react.sink(ev)
		} else {
			slaReport(ev)
		}
	}
}

// snmpSLAHook is called for reactions with a trap while the SNMP agent runs.
var snmpSLAHook atomic.Pointer[func(SLAReactEvent)]

// slaReport hands an event to the alerts, the SNMP agent and the event manager.
func slaReport(ev SLAReactEvent) {
	if ev.traps() {
		if f := snmpSLAHook.Load(); f != nil {
			(*f)(ev)
		}
		sev := sevWarning
		if !ev.Occurred {
			sev = sevInfo
		}
		callHome.note(chPoint{Group: "ip-sla", Object: strconv.Itoa(ev.SLA) + " " + ev.Element, VRF: ev.VRF, Severity: sev, Text: ev.text()})
	}
	if ev.Action != "" && ev.Action != "none" {
		eem.slaReaction(ev)
	}
}

func (e SLAReactEvent) text() string {
	s := fmt.Sprintf("IP SLA %d (%s): %s %s", e.SLA, e.Target, e.Element, e.state())
	if !slaElements[e.Element].event {
		s += fmt.Sprintf(", value %d (thresholds %d and %d)", e.Value, e.Upper, e.Lower)
	}
	return s
}

// Reactions reports every reaction, by operation.
func (t *Tracker) Reactions() []SLAReactionStatus {
	out := []SLAReactionStatus{}
	if t == nil {
		return out
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.react.states {
		st := SLAReactionStatus{SLAReaction: s.cfg, Occurred: s.occurred, Changed: s.changed, Count: s.count, Read: len(s.vals) > 0}
		st.ShownUpper, st.ShownLower = s.cfg.thresholds()
		if st.Read {
			st.Value = s.vals[len(s.vals)-1]
		}
		out = append(out, st)
	}
	slices.SortStableFunc(out, func(a, b SLAReactionStatus) int { return a.SLA - b.SLA })
	return out
}
