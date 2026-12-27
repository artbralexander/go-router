package main

// What an "ip sla" operation remembers: hourly statistics ("show ip sla statistics
// aggregated") and, when "history lives-kept" turns it on, its latest results one by one
// ("show ip sla history").

import (
	"sort"
	"time"
)

// SLAHour is one hour of an operation.
type SLAHour struct {
	Start         time.Time  `json:"start"`
	Operations    int        `json:"operations"`
	Successes     int        `json:"successes"` // within the threshold or not
	OverThreshold int        `json:"over_threshold"`
	Timeouts      int        `json:"timeouts"`
	NoConnection  int        `json:"no_connection"`
	Errors        int        `json:"errors"` // every other failure
	RTT           SLAAgg     `json:"rtt_us"`
	Jitter        *SLAJitter `json:"jitter,omitempty"`
}

// SLAHistoryEntry is one result.
type SLAHistoryEntry struct {
	Start  time.Time `json:"start"`
	Code   string    `json:"code"`
	RTT    int64     `json:"rtt_us"`
	Detail string    `json:"detail,omitempty"`
	Path   []SLAHop  `json:"path,omitempty"`
}

// SLAHop is one router on the way of a path-echo operation.
type SLAHop struct {
	TTL  int    `json:"ttl"`
	Addr string `json:"addr,omitempty"` // "": no answer
	RTT  int64  `json:"rtt_us"`
}

// SLAAggregated is an operation in "show ip sla statistics aggregated".
type SLAAggregated struct {
	ID     int       `json:"id"`
	Type   string    `json:"type"`
	Target string    `json:"target"`
	Hours  []SLAHour `json:"hours"` // newest first
}

// SLAHistory is an operation in "show ip sla history".
type SLAHistory struct {
	ID      int               `json:"id"`
	Type    string            `json:"type"`
	Target  string            `json:"target"`
	Entries []SLAHistoryEntry `json:"entries"` // newest first
}

type slaKeep struct {
	hours []SLAHour // oldest first
	hist  []SLAHistoryEntry
}

// rttAgg is the round trip times of one result.
func (res slaResult) rttAgg() SLAAgg {
	if res.jitter != nil {
		return res.jitter.RTT
	}
	var a SLAAgg
	if res.code == slaOK || res.code == slaOverThreshold {
		a.add(res.rtt.Microseconds())
	}
	return a
}

// note keeps one result. Caller holds the tracker's lock.
func (op *slaOp) note(start time.Time, res slaResult) {
	op.st.Latest, op.st.Path, op.st.RTT = res.jitter, res.path, res.rttAgg()
	k := &op.keep
	h := start.Truncate(time.Hour)
	if n := len(k.hours); n == 0 || !k.hours[n-1].Start.Equal(h) {
		k.hours = append(k.hours, SLAHour{Start: h})
		if over := len(k.hours) - op.cfg.hours(); over > 0 {
			k.hours = append([]SLAHour(nil), k.hours[over:]...)
		}
	}
	x := &k.hours[len(k.hours)-1]
	x.Operations++
	switch res.code {
	case slaOK:
		x.Successes++
	case slaOverThreshold:
		x.Successes++
		x.OverThreshold++
	case slaTimeout:
		x.Timeouts++
	case slaNoConnection:
		x.NoConnection++
	default:
		x.Errors++
	}
	x.RTT.merge(res.rttAgg())
	if res.jitter != nil {
		if x.Jitter == nil {
			x.Jitter = &SLAJitter{}
		}
		x.Jitter.merge(res.jitter)
	}
	if op.cfg.LivesKept == 0 {
		return
	}
	switch op.cfg.HistoryFilter {
	case "all":
	case "overThreshold":
		if res.code != slaOverThreshold {
			return
		}
	case "failures":
		if res.code == slaOK || res.code == slaOverThreshold {
			return
		}
	default:
		return
	}
	k.hist = append(k.hist, SLAHistoryEntry{Start: start, Code: res.code, RTT: res.rtt.Microseconds(), Detail: res.err, Path: res.path})
	if over := len(k.hist) - op.cfg.buckets()*op.cfg.LivesKept; over > 0 {
		k.hist = append([]SLAHistoryEntry(nil), k.hist[over:]...)
	}
}

// Aggregated reports the hourly statistics of every operation.
func (t *Tracker) Aggregated() []SLAAggregated {
	out := []SLAAggregated{}
	if t == nil {
		return out
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, op := range t.slas {
		a := SLAAggregated{ID: op.cfg.ID, Type: op.cfg.Type, Target: op.cfg.target(), Hours: []SLAHour{}}
		for i := len(op.keep.hours) - 1; i >= 0; i-- {
			h := op.keep.hours[i]
			if h.Jitter != nil {
				j := *h.Jitter
				h.Jitter = &j
			}
			a.Hours = append(a.Hours, h)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SLAHistories reports the kept results of the operations that keep any.
func (t *Tracker) SLAHistories() []SLAHistory {
	out := []SLAHistory{}
	if t == nil {
		return out
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, op := range t.slas {
		if op.cfg.LivesKept == 0 {
			continue
		}
		h := SLAHistory{ID: op.cfg.ID, Type: op.cfg.Type, Target: op.cfg.target(), Entries: []SLAHistoryEntry{}}
		for i := len(op.keep.hist) - 1; i >= 0; i-- {
			h.Entries = append(h.Entries, op.keep.hist[i])
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
