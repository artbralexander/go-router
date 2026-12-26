package main

// Steering one clock by measured offsets (ptpDisc), without I/O: the system clock or the
// clock of a network card behind ptpSteer. The rule that matters most is what it does with a
// wrong master: a clock is stepped once, when it has never been right; after that it is only
// ever slewed, and a master that is far off is not followed until the operator says so.

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// ptpSteer changes a clock. Step adds d nanoseconds; Freq sets the correction of the clock's
// rate in parts per billion, positive is faster.
type ptpSteer interface {
	Step(d float64) error
	Freq(ppb float64) error
	MaxPPB() float64
}

const (
	ptpJump        = 128e6 // ns, as NTP's step threshold: further off than this is not slewed
	ptpSlewMax     = 500e3 // ppb: a clock in use never runs further off than this
	ptpEarliest    = 1767225600 * int64(1e9)
	ptpBadSamples  = 3 // so many in a row make a jump of the master, fewer are noise
	ptpLockSamples = 8
	ptpSettling    = 5 * time.Minute
)

type ptpDiscState int

const (
	ptpFree      ptpDiscState = iota // nothing to follow
	ptpMeasuring                     // offsets are known, the clock is not to be changed
	ptpAcquiring
	ptpFreqLocked
	ptpLocked
	ptpHoldover
)

// String is the state as Cisco's "show ptp clock running" names it.
func (s ptpDiscState) String() string {
	return [...]string{"FREERUN", "MEASURING", "ACQUIRING", "FREQ_LOCKED", "PHASE_ALIGNED", "HOLDOVER"}[s]
}

// ptpServoClass is what is expected of a kind of time stamp.
type ptpServoClass struct {
	Kp, Ki   float64 // for one sample a second
	Span     float64 // seconds over which the first frequency is estimated
	Step     float64 // ns: the first correction is a step from here on
	LockAt   float64 // ns: below this the phase is aligned
	NoiseMin float64 // ns: a sample this far from the last ones is never an outlier
	Settle   float64 // seconds of following until the frequency counts for the mean
	Mean     float64 // seconds that the mean frequency looks back: the one for holdover
}

var (
	ptpServoHW = ptpServoClass{Kp: 0.7, Ki: 0.3, Span: 1, Step: 20e3, LockAt: 5e3, NoiseMin: 2e3, Settle: 30, Mean: 30}
	ptpServoSW = ptpServoClass{Kp: 0.1, Ki: 0.003, Span: 4, Step: 100e3, LockAt: 1e6, NoiseMin: 500e3, Settle: 120, Mean: 300}
)

type ptpDisc struct {
	steer ptpSteer
	class ptpServoClass
	// allow says why the clock may not be changed ("": it may). off is the offset that
	// steady samples have shown for the given time.
	allow func(off float64, steady time.Duration) string

	state   ptpDiscState
	why     string // of MEASURING, and of a master that is not followed
	err     string // the clock could not be changed
	settled bool   // the clock was right once: no step any more (see mayStep)

	master   ptpClockID // the grandmaster that the samples come from, and its class
	class0   uint8
	setBy    ptpClockID // the grandmaster that the clock was set by last, and the best class so far
	setClass uint8
	setAt    time.Time

	force   bool      // the operator allows one step...
	until   time.Time // ... until then (zero: whenever)
	refused bool      // the master is too far off

	base     float64 // ppb, the frequency found so far
	setPPB   float64 // what the clock has now
	steered  float64 // seconds of following since the last acquisition
	mean     float64 // ppb, of base over a longer time: base itself moves with the noise of the samples
	known    bool    // mean is good for something
	points   [][2]float64
	origin   int64 // local time of the first point
	bad      int
	outliers int
	good     int

	offset  float64 // the last sample
	noise   float64 // running mean of the change between samples
	lastAt  int64
	since   time.Time // steady since
	Steps   int
	Refused int // how often a master was refused
	Dropped int // outliers
}

func newPTPDisc(s ptpSteer, class ptpServoClass) *ptpDisc { return &ptpDisc{steer: s, class: class} }

// mayStep: a clock that was right is not stepped. But one that has only followed clocks which
// say themselves that nobody has set them (class 248 and up) was not right yet: a boundary
// clock that starts up is such a master until it has the time of its own. Another grandmaster
// may step it if it has a real source, or soon after the start.
func (d *ptpDisc) mayStep(now time.Time) bool {
	return !d.settled || d.force ||
		d.setClass >= ptpClassOwn && d.master != d.setBy && (d.class0 < ptpClassOwn || now.Sub(d.setAt) < ptpSettling)
}

// right notes that the clock has the time of the present grandmaster.
func (d *ptpDisc) right(now time.Time) {
	if !d.settled {
		d.settled, d.setAt, d.setClass = true, now, 255
	}
	d.setBy, d.setClass = d.master, min(d.setClass, d.class0)
}

func (d *ptpDisc) maxPPB() float64 {
	m := d.steer.MaxPPB()
	if m <= 0 || m > ptpSlewMax {
		m = ptpSlewMax
	}
	return m
}

func (d *ptpDisc) setFreq(ppb float64) {
	m := d.maxPPB()
	ppb = min(max(ppb, -m), m)
	if err := d.steer.Freq(ppb); err != nil {
		d.err = err.Error()
		return
	}
	d.setPPB, d.err = ppb, ""
}

// restart forgets the samples: another master, or a gap. The frequency stays.
func (d *ptpDisc) restart() {
	d.points, d.bad, d.outliers, d.good, d.noise, d.lastAt = nil, 0, 0, 0, 0, 0
	d.refused, d.why, d.since = false, "", time.Time{}
	if d.state != ptpFree && d.state != ptpMeasuring {
		d.hold()
	}
}

// hold keeps the clock running at the frequency found so far.
func (d *ptpDisc) hold() {
	if d.state == ptpFree || d.state == ptpMeasuring {
		return
	}
	if d.state != ptpHoldover && d.known {
		d.base = d.mean
	}
	d.state = ptpHoldover
	if d.setPPB != d.base { // the part that was correcting the phase ends here
		d.setFreq(d.base)
	}
}

// free ends the discipline: nobody is followed any more, and nobody expects this clock to be right.
func (d *ptpDisc) free() {
	d.restart()
	d.state = ptpFree
}

// sample takes an offset (this clock minus the master, ns) measured at the clock's own time
// at. It reports whether the clock was stepped: older time stamps are void then.
func (d *ptpDisc) sample(off float64, at int64, now time.Time) (stepped bool) {
	prev, first := d.offset, d.lastAt == 0
	d.offset = off
	gap := time.Duration(at - d.lastAt)
	if !first && (gap <= 0 || gap > time.Minute) { // the clock was set by somebody, or the stream broke off
		d.restart()
		first = true
	}
	d.lastAt = at
	if first || math.Abs(off-prev) > ptpJump {
		d.since = now
	}
	if d.since.IsZero() {
		d.since = now
	}
	if d.force && !d.until.IsZero() && now.After(d.until) {
		d.force = false
	}
	if d.allow != nil {
		if why := d.allow(off, now.Sub(d.since)); why != "" {
			if d.state != ptpMeasuring {
				d.hold()
				d.state, d.points = ptpMeasuring, nil
			}
			d.why = why
			return false
		}
	}
	if d.state == ptpMeasuring {
		d.state = ptpAcquiring
	}
	if math.Abs(off) > ptpJump && !d.mayStep(now) {
		if d.bad++; d.bad >= ptpBadSamples || d.state != ptpLocked {
			if !d.refused {
				d.refused = true
				d.Refused++
				d.hold()
				if d.state == ptpFree || d.state == ptpAcquiring {
					d.state = ptpHoldover
				}
				d.points = nil
			}
			d.why = fmt.Sprintf("the master is %s away from this clock, over the limit of %s: not followed (\"ptp clock step\" accepts its time once)",
				ptpDuration(off), ptpDuration(ptpJump))
		}
		return false
	}
	d.bad = 0
	if math.Abs(off) > ptpJump && (d.state == ptpLocked || d.state == ptpFreqLocked) {
		d.state, d.points = ptpAcquiring, nil // accepted before it was refused
	}
	if d.refused { // it came back by itself, or the operator accepts it
		d.refused, d.points = false, nil
		d.force = d.force && math.Abs(off) > ptpJump
	}
	d.why = ""

	if d.state == ptpLocked || d.state == ptpFreqLocked {
		change := math.Abs(off - prev)
		if limit := max(8*d.noise, d.class.NoiseMin); d.state == ptpLocked && change > limit && d.outliers < ptpBadSamples {
			d.outliers++
			d.Dropped++
			d.offset = prev // it says nothing: not kept to compare with
			return false
		}
		d.outliers = 0
		d.noise += (change - d.noise) / 16
		if d.steerPI(off, gap); d.state == ptpLocked {
			d.right(now)
		}
		return false
	}

	// not following yet: find the frequency first
	d.state = ptpAcquiring
	if len(d.points) == 0 {
		d.origin = at
	}
	d.points = append(d.points, [2]float64{float64(at-d.origin) / 1e9, off})
	if n := len(d.points); n < 3 && !d.force || float64(at-d.origin)/1e9 < d.class.Span {
		return false
	}
	slope, off, spread := ptpLine(d.points)
	d.noise = spread
	d.points = nil
	d.base -= slope
	// what a few noisy samples say of the frequency is believed only where it cannot be the noise
	if d.known && math.Abs(d.base-d.mean) < 4*spread/d.class.Span {
		d.base = d.mean
	}
	d.steered = 0
	if m := d.maxPPB(); math.Abs(d.base) > m {
		d.base = min(max(d.base, -m), m)
	}
	d.setFreq(d.base)
	d.good = 0
	if d.err != "" {
		return false
	}
	if math.Abs(off) > d.class.Step && d.mayStep(now) {
		if err := d.steer.Step(-off); err != nil {
			d.err = err.Error()
			return false
		}
		d.Steps++
		d.offset, d.lastAt = 0, 0
		stepped = true
	}
	d.right(now)
	d.force = false
	d.state = ptpFreqLocked
	return stepped
}

// steerPI is a proportional-integral controller: the integral part is the frequency error,
// the proportional part takes the phase error away. Samples that come faster than one a
// second count for less each; slower ones never for more than the interval allows.
func (d *ptpDisc) steerPI(off float64, gap time.Duration) {
	t := min(max(gap.Seconds(), 1.0/128), 16)
	kp, ki := d.class.Kp*math.Pow(t, -0.3), d.class.Ki*math.Pow(t, 0.4)
	kp, ki = min(kp, 0.7/t), min(ki, 0.3/t)
	next := d.base - ki*off
	ppb := next - kp*off
	if m := d.maxPPB(); math.Abs(ppb) < m && math.Abs(next) < m { // else it would wind up
		d.base = next
	}
	d.setFreq(ppb)
	if d.steered += t; d.steered > d.class.Settle {
		w := d.class.Mean
		if !d.known { // the plain mean at first
			w = min(d.steered-d.class.Settle, w)
			d.known = w > d.class.Mean/5
		}
		d.mean += (d.base - d.mean) * min(1, t/w)
	}
	switch a := math.Abs(off); {
	case a <= d.class.LockAt:
		if d.good++; d.good >= ptpLockSamples {
			d.state = ptpLocked
		}
	case a > 10*d.class.LockAt || d.state != ptpLocked:
		d.good, d.state = 0, ptpFreqLocked
	}
}

// ptpLine lays a line through (seconds, ns) by medians (Theil and Sen), so that a few packets that
// were held up somewhere do not move it: the slope in ppb, where the line is at the last point, and
// the mean distance of the points from it.
func ptpLine(p [][2]float64) (slope, last, spread float64) {
	every := len(p)/64 + 1 // enough pairs to choose from
	var v []float64
	for i := 0; i < len(p); i += every {
		for j := i + every; j < len(p); j += every {
			if dx := p[j][0] - p[i][0]; dx > 0 {
				v = append(v, (p[j][1]-p[i][1])/dx)
			}
		}
	}
	slope = ptpMedian(v)
	end := p[len(p)-1][0]
	v = v[:0]
	for _, q := range p {
		v = append(v, q[1]+slope*(end-q[0]))
	}
	last = ptpMedian(v)
	for _, x := range v {
		spread += math.Abs(x-last) / float64(len(v))
	}
	return slope, last, spread
}

// ptpMedian sorts v; 0 for none.
func ptpMedian(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	return (v[(len(v)-1)/2] + v[len(v)/2]) / 2
}

// ptpDuration writes nanoseconds for people.
func ptpDuration(ns float64) string {
	if math.Abs(ns) > math.MaxInt64/2 {
		return "over 100 years"
	}
	d := time.Duration(math.Abs(ns))
	switch {
	case d >= time.Second:
		d = d.Round(time.Millisecond)
	case d >= time.Millisecond:
		d = d.Round(time.Microsecond)
	}
	return d.String()
}
