package main

// Current rates and queue delays of the classes for "show policy-map interface": tc has
// only counters, so a rate is the difference between two looks.

import "time"

const (
	qosRateLeast = time.Second // a shorter interval says little
	qosRateFresh = 10 * time.Second
	qosRateOld   = 5 * time.Minute
)

type qosSample struct {
	at      time.Time
	bytes   map[string]uint64 // class ID -> sent
	current map[string]uint64 // class ID -> bit/s, from the look before
	over    time.Duration     // between the two
}

// qosRateBook has the last look at every device. The runtime's mu guards it.
type qosRateBook struct{ dev map[string]qosSample }

// look takes a device's counters and returns the rates since the last look.
func (b *qosRateBook) look(dev string, now time.Time, bytes map[string]uint64) (map[string]uint64, time.Duration) {
	if b.dev == nil {
		b.dev = map[string]qosSample{}
	}
	last, ok := b.dev[dev]
	d := now.Sub(last.at)
	switch {
	case ok && d < qosRateLeast:
		return last.current, last.over // asked again at once: the same answer
	case !ok || d > qosRateOld:
		b.dev[dev] = qosSample{at: now, bytes: bytes}
		return nil, 0
	}
	rate := map[string]uint64{}
	for id, n := range bytes {
		if was, ok := last.bytes[id]; ok && n >= was { // less: the queue was made again
			rate[id] = uint64(float64(n-was) * 8 / d.Seconds())
		}
	}
	b.dev[dev] = qosSample{now, bytes, rate, d}
	return rate, d
}

// stale says whether some device was not looked at lately.
func (b *qosRateBook) stale(devs map[string]*qosTCPlan, now time.Time) bool {
	for dev := range devs {
		if s, ok := b.dev[dev]; !ok || now.Sub(s.at) > qosRateFresh {
			return true
		}
	}
	return false
}

// reportNow is report with rates of the last seconds: when nobody has asked for a while it
// looks twice, a second apart.
func (rt *qosRuntime) reportNow(c *Config) qosReport {
	rt.mu.Lock()
	stale := rt.rates.stale(rt.plans, time.Now())
	rt.mu.Unlock()
	if stale {
		rt.mu.Lock()
		for dev := range rt.plans {
			rt.rates.look(dev, time.Now(), qosSentBytes(qosTCStats(dev, "class"), qosTCStats(dev, "qdisc")))
		}
		rt.mu.Unlock()
		time.Sleep(qosRateLeast + 50*time.Millisecond)
	}
	return rt.report(c)
}

func qosSentBytes(classes, qdiscs []qosTCStat) map[string]uint64 {
	out := map[string]uint64{}
	for _, s := range classes {
		out[s.Handle] = s.Bytes
	}
	for _, s := range qdiscs {
		if s.Root && s.Kind == "cake" {
			out[s.Handle] = s.Bytes
		}
	}
	return out
}

// qosCakeTin is a class of cake's own; ours have one tin or its default three.
type qosCakeTin struct {
	AvgDelay uint64 `json:"avg_delay_us"`
	Marks    uint64 `json:"ecn_mark"`
}

// fill adds rate, delay and marks. leaf is the class's discipline, nil when it has none.
func (qv *qosQueueView) fill(id string, rates map[string]uint64, over time.Duration, leaf *qosTCStat) {
	if over > 0 {
		qv.CurrentBps, qv.CurrentOver = rates[id], over.Seconds()
	}
	if qv.CurrentBps > 0 && qv.Backlog > 0 {
		qv.DelayMs, qv.DelayFrom = float64(qv.Backlog)*8000/float64(qv.CurrentBps), "estimated"
	}
	if leaf == nil {
		return
	}
	qv.ECNMarks = leaf.ECN + leaf.Marked
	if len(leaf.Tins) > 0 {
		var us uint64
		for _, t := range leaf.Tins {
			us = max(us, t.AvgDelay)
			qv.ECNMarks += t.Marks
		}
		qv.DelayMs, qv.DelayFrom = float64(us)/1000, "measured"
	}
}
