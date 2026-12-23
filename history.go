package main

// History graphs (docs/monitoring.md#history): a built-in store of what the router
// measured, so that "what happened last night" can be answered on a router that sends
// its counters nowhere. This file has the configuration and the store; history_collect.go
// reads the values, history_file.go saves them, history_unit.go is the unit and the API,
// cli_history.go draws the text graphs and webui/history.js the ones of the web UI.
//
// The store is a set of round-robin levels. Every series has the same ones, indexed by
// wall clock time, so that a value needs no timestamp and a series no length: memory is
// fixed, histSeriesBytes for each series. Values are 16-bit floating point numbers
// (histEncode): a graph needs no more.

import (
	"fmt"
	"math"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// HistoryConfig is "history" in the configuration; nil records nothing.
type HistoryConfig struct {
	// MaxSeries bounds the memory (default histDefaultSeries).
	MaxSeries int `json:"max_series,omitempty"`
	// SaveInterval is how often the history is written to disk, in minutes. 0, the
	// default, never writes it: it is then lost at a restart.
	SaveInterval int `json:"save_interval,omitempty"`
	// ExcludeInterfaces are names or patterns (* and ?) of interfaces not to record.
	ExcludeInterfaces []string `json:"exclude_interfaces,omitempty"`
}

const (
	histDefaultSeries = 1000
	histMinSeries     = 50
	histMaxSeries     = 10000
	histMinSave       = 30 // minutes: each save writes the whole file
	histMaxSave       = 10080
)

func (h *HistoryConfig) validate() error {
	if h == nil {
		return nil
	}
	if h.MaxSeries != 0 && (h.MaxSeries < histMinSeries || h.MaxSeries > histMaxSeries) {
		return fmt.Errorf("history: max-series must be %d to %d", histMinSeries, histMaxSeries)
	}
	if h.SaveInterval != 0 && (h.SaveInterval < histMinSave || h.SaveInterval > histMaxSave) {
		return fmt.Errorf("history: save-interval must be %d to %d minutes", histMinSave, histMaxSave)
	}
	for _, p := range h.ExcludeInterfaces {
		if _, err := path.Match(p, ""); err != nil || p == "" {
			return fmt.Errorf("history: exclude interface %q: not a name or pattern", p)
		}
	}
	return nil
}

func (h *HistoryConfig) maxSeries() int {
	if h == nil || h.MaxSeries == 0 {
		return histDefaultSeries
	}
	return h.MaxSeries
}

func (h *HistoryConfig) excluded(ifname string) bool {
	return slices.ContainsFunc(h.ExcludeInterfaces, func(p string) bool { ok, _ := path.Match(p, ifname); return ok })
}

// ---------------------------------------------------------------- metrics

// histMetric describes what a series can hold.
type histMetric struct {
	Name  string `json:"name"`
	Group string `json:"group"` // the kind of object
	Unit  string `json:"unit"`
	Help  string `json:"help"`
	// offset is added before a value is stored: the encoding has no sign.
	offset float64
}

var histMetrics = []histMetric{
	{Name: "cpu", Group: "system", Unit: "%", Help: "CPU use"},
	{Name: "memory", Group: "system", Unit: "%", Help: "Memory in use"},
	{Name: "conntrack", Group: "system", Unit: "connections", Help: "Tracked connections"},
	{Name: "temperature", Group: "sensor", Unit: "C", Help: "Temperature", offset: 100},
	{Name: "rx-bps", Group: "interface", Unit: "bit/s", Help: "Input rate"},
	{Name: "tx-bps", Group: "interface", Unit: "bit/s", Help: "Output rate"},
	{Name: "rx-pps", Group: "interface", Unit: "packets/s", Help: "Input packets"},
	{Name: "tx-pps", Group: "interface", Unit: "packets/s", Help: "Output packets"},
	{Name: "errors", Group: "interface", Unit: "packets/s", Help: "Input and output errors"},
	{Name: "drops", Group: "interface", Unit: "packets/s", Help: "Input and output drops"},
	{Name: "bgp-up", Group: "bgp", Unit: "up", Help: "BGP session established"},
	{Name: "bgp-prefixes", Group: "bgp", Unit: "prefixes", Help: "Prefixes received from the neighbor"},
	{Name: "adjacencies", Group: "igp", Unit: "neighbors", Help: "OSPF or IS-IS adjacencies up"},
	{Name: "routes", Group: "routes", Unit: "routes", Help: "Selected routes in the table"},
	{Name: "sla-rtt", Group: "ip-sla", Unit: "ms", Help: "Round trip time"},
	{Name: "sla-loss", Group: "ip-sla", Unit: "%", Help: "Failed probes"},
	{Name: "uplink-up", Group: "uplink", Unit: "up", Help: "WAN uplink healthy"},
	{Name: "dhcp-leases", Group: "dhcp", Unit: "leases", Help: "Active DHCP leases of the pool"},
}

func histMetricOf(name string) *histMetric {
	for i := range histMetrics {
		if histMetrics[i].Name == name {
			return &histMetrics[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------- values

// A stored value is a floating point number without a sign in 16 bits: 6 bits of
// exponent, 10 of mantissa. 0 means "nothing recorded", 1 is zero. It holds 2^-16 to
// 2^47 with an error of at most 0.05 %, and whole numbers up to 2048 exactly.
const (
	histGap     uint16 = 0
	histZero    uint16 = 1
	histExpBias        = 27
)

func histEncode(v float64) uint16 {
	if math.IsNaN(v) {
		return histGap
	}
	if v < 1.0/65536 {
		return histZero // and what is below zero
	}
	fr, exp := math.Frexp(v) // v = fr * 2^exp, 0.5 <= fr < 1
	m := int(math.Round(fr * 2048))
	if m == 2048 {
		m, exp = 1024, exp+1
	}
	// v = m * 2^(exp-11), 1024 <= m < 2048
	e := exp - 11 + histExpBias
	switch {
	case e < 1:
		return histZero
	case e > 63:
		return 0xffff
	}
	return uint16(e<<10 | (m - 1024))
}

func histDecode(c uint16) float64 {
	switch c {
	case histGap:
		return math.NaN()
	case histZero:
		return 0
	}
	return math.Ldexp(float64(1024+int(c&1023)), int(c>>10)-histExpBias)
}

// ---------------------------------------------------------------- store

// histLevel is one resolution.
type histLevel struct {
	step int64 // seconds
	n    int   // buckets
}

var histLevels = [...]histLevel{
	{10, 360},   // an hour
	{60, 1440},  // a day
	{600, 4464}, // 31 days
}

func (l histLevel) span() time.Duration { return time.Duration(l.step*int64(l.n)) * time.Second }

// histSeriesBytes is the memory of one series: the average of every bucket, and the
// highest value where a bucket covers more than one sample.
var histSeriesBytes = func() int {
	n := 0
	for i, l := range histLevels {
		n += 2 * l.n
		if i > 0 {
			n += 2 * l.n
		}
	}
	return n
}()

type histKey struct{ Metric, Object, VRF string }

func (k histKey) less(o histKey) bool {
	if k.Metric != o.Metric {
		return slices.IndexFunc(histMetrics, func(m histMetric) bool { return m.Name == k.Metric }) <
			slices.IndexFunc(histMetrics, func(m histMetric) bool { return m.Name == o.Metric })
	}
	if k.VRF != o.VRF {
		return k.VRF < o.VRF
	}
	return k.Object < o.Object
}

type histSeries struct {
	key   histKey
	label string // what the object is: an SLA's target, a neighbor's description
	vrf   string // of an interface: it may change, so it is not part of the key
	seen  int64  // when it last got a value
	avg   [len(histLevels)][]uint16
	max   [len(histLevels)][]uint16 // nil for the first level
	// the open bucket of each level
	sum [len(histLevels)]float64
	top [len(histLevels)]float64
	cnt [len(histLevels)]int
}

func newHistSeries(k histKey) *histSeries {
	s := &histSeries{key: k}
	for i, l := range histLevels {
		s.avg[i] = make([]uint16, l.n)
		if i > 0 {
			s.max[i] = make([]uint16, l.n)
		}
	}
	return s
}

// inVRF is the VRF to select the series by.
func (s *histSeries) inVRF() string {
	if s.vrf != "" {
		return s.vrf
	}
	return s.key.VRF
}

// histEvent is a change of state, drawn as a mark.
type histEvent struct {
	Time   int64  `json:"time"`
	Kind   string `json:"kind"` // start, link, bgp, uplink, ip-sla, clock
	Object string `json:"object,omitempty"`
	VRF    string `json:"vrf,omitempty"`
	Up     bool   `json:"up"`
	Text   string `json:"text"`
}

const histMaxEvents = 1000

type histStore struct {
	mu      sync.Mutex
	limit   int
	series  map[histKey]*histSeries
	last    [len(histLevels)]int64 // number of the newest bucket: Unix time / step
	time    int64                  // of the newest samples; 0: nothing recorded
	events  []histEvent
	refused map[histKey]bool // series there was no room for
}

func newHistStore(limit int) *histStore {
	return &histStore{limit: limit, series: map[histKey]*histSeries{}, refused: map[histKey]bool{}}
}

// begin makes room for the samples taken at t. The buckets in between stay empty. When
// t is before the newest samples (the clock was set back) what is newer is dropped: the
// same time is recorded again.
func (st *histStore) begin(t int64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for i, l := range histLevels {
		cur := t / l.step
		if st.time != 0 && cur == st.last[i] {
			continue
		}
		from, to := st.last[i]+1, cur
		if cur < st.last[i] {
			from, to = cur, st.last[i]
		}
		if st.time == 0 || to-from >= int64(l.n) {
			from, to = 0, int64(l.n)-1
		}
		for _, s := range st.series {
			for b := from; b <= to; b++ {
				s.avg[i][b%int64(l.n)] = histGap
				if i > 0 {
					s.max[i][b%int64(l.n)] = histGap
				}
			}
			s.sum[i], s.top[i], s.cnt[i] = 0, 0, 0
		}
		st.last[i] = cur
	}
	st.time = t
	st.events = slices.DeleteFunc(st.events, func(e histEvent) bool { return e.Time > t+histLevels[0].step })
	oldest := t - int64(histLevels[len(histLevels)-1].span()/time.Second)
	for k, s := range st.series {
		s.seen = min(s.seen, t)
		if s.seen < oldest {
			delete(st.series, k) // nothing left of it
		}
	}
	clear(st.refused)
}

// histSample is one value of one series.
type histSample struct {
	Key   histKey
	Label string
	VRF   string  // of an interface
	Value float64 // the average since the last sample
	Max   float64 // the highest value since then, if that is known and higher
}

// add records samples in the bucket begin opened.
func (st *histStore) add(samples []histSample) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, x := range samples {
		if math.IsNaN(x.Value) || math.IsInf(x.Value, 0) {
			continue
		}
		s := st.series[x.Key]
		if s == nil {
			if len(st.series) >= st.limit && !st.evict() {
				st.refused[x.Key] = true
				continue
			}
			s = newHistSeries(x.Key)
			st.series[x.Key] = s
		}
		s.label, s.vrf, s.seen = x.Label, x.VRF, st.time
		off := 0.0
		if m := histMetricOf(x.Key.Metric); m != nil {
			off = m.offset
		}
		v, top := x.Value+off, max(x.Value, x.Max)+off
		for i, l := range histLevels {
			s.sum[i] += v
			s.cnt[i]++
			if s.cnt[i] == 1 || top > s.top[i] {
				s.top[i] = top
			}
			b := st.last[i] % int64(l.n)
			s.avg[i][b] = histEncode(s.sum[i] / float64(s.cnt[i]))
			if i > 0 {
				s.max[i][b] = histEncode(s.top[i])
			}
		}
	}
}

// evict drops the series that has been without values the longest, if there is one that
// is no longer recorded. Caller holds mu.
func (st *histStore) evict() bool {
	var old *histSeries
	for _, s := range st.series {
		if st.time-s.seen > 600 && (old == nil || s.seen < old.seen) {
			old = s
		}
	}
	if old == nil {
		return false
	}
	delete(st.series, old.key)
	return true
}

// setLimit changes the number of series; what is above it goes, the longest unseen first.
func (st *histStore) setLimit(n int) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.limit = n
	if len(st.series) <= n {
		return
	}
	all := st.sorted()
	slices.SortStableFunc(all, func(a, b *histSeries) int { return int(b.seen - a.seen) })
	for _, s := range all[n:] {
		delete(st.series, s.key)
	}
}

func (st *histStore) sorted() []*histSeries {
	all := make([]*histSeries, 0, len(st.series))
	for _, s := range st.series {
		all = append(all, s)
	}
	slices.SortFunc(all, func(a, b *histSeries) int {
		switch {
		case a.key.less(b.key):
			return -1
		case b.key.less(a.key):
			return 1
		}
		return 0
	})
	return all
}

func (st *histStore) event(e histEvent) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.events) >= histMaxEvents {
		st.events = slices.Delete(st.events, 0, len(st.events)-histMaxEvents+1)
	}
	st.events = append(st.events, e)
}

// ---------------------------------------------------------------- queries

// HistorySeriesInfo names a series.
type HistorySeriesInfo struct {
	Metric string `json:"metric"`
	Group  string `json:"group"`
	Unit   string `json:"unit"`
	Object string `json:"object,omitempty"`
	VRF    string `json:"vrf,omitempty"`
	Label  string `json:"label,omitempty"`
	Seen   int64  `json:"last_seen"`
}

func (s *histSeries) info() HistorySeriesInfo {
	i := HistorySeriesInfo{Metric: s.key.Metric, Object: s.key.Object, VRF: s.inVRF(), Label: s.label, Seen: s.seen}
	if m := histMetricOf(s.key.Metric); m != nil {
		i.Group, i.Unit = m.Group, m.Unit
	}
	return i
}

// histSelect chooses series; an empty field is not looked at.
type histSelect struct {
	Metrics []string
	Group   string
	Object  string
	VRF     *string // "" is the global table
}

func (q histSelect) match(s *histSeries) bool {
	if len(q.Metrics) > 0 && !slices.Contains(q.Metrics, s.key.Metric) {
		return false
	}
	if q.Group != "" {
		if m := histMetricOf(s.key.Metric); m == nil || m.Group != q.Group {
			return false
		}
	}
	if q.VRF != nil && *q.VRF != s.inVRF() {
		return false
	}
	return q.Object == "" || q.Object == s.key.Object
}

func (st *histStore) list(q histSelect) []HistorySeriesInfo {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := []HistorySeriesInfo{}
	for _, s := range st.sorted() {
		if q.match(s) {
			out = append(out, s.info())
		}
	}
	return out
}

// histValue is a value in an answer; one that is not there is null.
type histValue float64

func (v histValue) MarshalJSON() ([]byte, error) {
	if f := float64(v); !math.IsNaN(f) && !math.IsInf(f, 0) {
		return fmt.Appendf(nil, "%.6g", f), nil
	}
	return []byte("null"), nil
}

func (v *histValue) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*v = histValue(math.NaN())
		return nil
	}
	var f float64
	if _, err := fmt.Sscan(string(b), &f); err != nil {
		return err
	}
	*v = histValue(f)
	return nil
}

// HistoryData are the values of a time range: Avg[i] and Max[i] belong to the Step
// seconds from Start + i*Step on.
type HistoryData struct {
	Start  int64               `json:"start"`
	Step   int64               `json:"step"`
	Count  int                 `json:"count"`
	Series []HistoryDataSeries `json:"series"`
	Events []histEvent         `json:"events"`
}

type HistoryDataSeries struct {
	HistorySeriesInfo
	Avg []histValue `json:"avg"`
	Max []histValue `json:"max"`
}

// histLevelFor is the finest level that reaches back to from.
func histLevelFor(newest, from int64) int {
	for i, l := range histLevels {
		if from > newest-l.step*int64(l.n) {
			return i
		}
	}
	return len(histLevels) - 1
}

// query reads [from, to) in at most points steps. step, when not 0, is the least width
// of a step; it is rounded up to what the level has.
func (st *histStore) query(q histSelect, from, to int64, points int, step int64) HistoryData {
	st.mu.Lock()
	defer st.mu.Unlock()
	from = max(from, 0)
	lvl := histLevelFor(st.time, from)
	l := histLevels[lvl]
	first, end := from/l.step, (to+l.step-1)/l.step
	// what the level cannot hold is not asked for bucket by bucket
	if end-first > 2*int64(l.n) {
		first = end - 2*int64(l.n)
	}
	k := max(1, (step+l.step-1)/l.step)
	for points > 0 && (end-first+k-1)/k > int64(points) {
		k++
	}
	first -= first % k // the same instants whatever the range: a graph does not shimmer
	d := HistoryData{Start: first * l.step, Step: k * l.step, Series: []HistoryDataSeries{}, Events: []histEvent{}}
	d.Count = int((end - first + k - 1) / k)
	if d.Count < 0 {
		d.Count = 0
	}
	oldest := max(st.last[lvl]-int64(l.n)+1, 0)
	for _, s := range st.sorted() {
		if !q.match(s) {
			continue
		}
		off := 0.0
		if m := histMetricOf(s.key.Metric); m != nil {
			off = m.offset
		}
		x := HistoryDataSeries{HistorySeriesInfo: s.info(), Avg: make([]histValue, d.Count), Max: make([]histValue, d.Count)}
		tops := s.max[lvl]
		if tops == nil {
			tops = s.avg[lvl]
		}
		for i := range d.Count {
			sum, n, top := 0.0, 0, math.Inf(-1)
			for b := first + int64(i)*k; b < first+int64(i+1)*k; b++ {
				if st.time == 0 || b < oldest || b > st.last[lvl] || s.avg[lvl][b%int64(l.n)] == histGap {
					continue
				}
				sum += histDecode(s.avg[lvl][b%int64(l.n)])
				top = max(top, histDecode(tops[b%int64(l.n)]))
				n++
			}
			x.Avg[i], x.Max[i] = histValue(math.NaN()), histValue(math.NaN())
			if n > 0 {
				x.Avg[i], x.Max[i] = histValue(sum/float64(n)-off), histValue(top-off)
			}
		}
		d.Series = append(d.Series, x)
	}
	for _, e := range st.events {
		if e.Time >= from && e.Time < to {
			d.Events = append(d.Events, e)
		}
	}
	return d
}

// matchEvent tells which events belong into the graphs of a group: those of its own
// objects, and a restart into all.
func (q histSelect) matchEvent(e histEvent) bool {
	if q.Group == "events" { // no metric has this group: events alone
		return true
	}
	if e.Kind == "start" || e.Kind == "clock" {
		return true
	}
	kind := map[string]string{"interface": "link", "bgp": "bgp", "uplink": "uplink", "ip-sla": "ip-sla"}[q.Group]
	for _, m := range q.Metrics {
		if x := histMetricOf(m); x != nil && kind == "" {
			kind = map[string]string{"interface": "link", "bgp": "bgp", "uplink": "uplink", "ip-sla": "ip-sla"}[x.Group]
		}
	}
	if kind != "" && kind != e.Kind || kind == "" && (q.Group != "" || len(q.Metrics) > 0) {
		return false
	}
	return (q.Object == "" || q.Object == e.Object) && (q.VRF == nil || *q.VRF == e.VRF)
}

// ---------------------------------------------------------------- clock

// histClock decides whether the clock can be believed. The store is indexed by time, and
// a router without a battery-backed clock starts in the past until NTP has set it: what
// was saved would all be "newer" than now and be thrown away. So when the clock is well
// behind the newest values, or jumps far ahead while running, nothing is recorded for a
// while; if it stays that way it is taken as right.
type histClock struct {
	have     bool
	wall     time.Time
	mono     time.Duration
	jumped   bool
	since    time.Duration // when the doubt began
	doubting bool
}

const (
	histBack  = 10 * time.Minute
	histAhead = 24 * time.Hour
	histDoubt = 15 * time.Minute
)

// ok takes the time and a clock that only runs forward, and the time of the newest values.
func (g *histClock) ok(wall time.Time, mono time.Duration, newest int64) bool {
	if g.have && wall.Sub(g.wall)-(mono-g.mono) > histAhead {
		g.jumped = true
	}
	g.have, g.wall, g.mono = true, wall, mono
	last := time.Unix(newest, 0)
	if wall.Sub(last) < histAhead {
		g.jumped = false
	}
	// values from before 2025 were recorded with a clock that had not been set
	if newest == 0 || last.Year() < 2025 || (last.Sub(wall) <= histBack && !g.jumped) {
		g.doubting, g.jumped = false, false
		return true
	}
	if !g.doubting {
		g.doubting, g.since = true, mono
	}
	if mono-g.since < histDoubt {
		return false
	}
	g.doubting, g.jumped = false, false
	return true
}

// histRange reads a time range: "90m", "6h", "7d", "1w".
func histRange(s string) (time.Duration, error) {
	unit := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}
	if len(s) > 1 {
		if u := unit[strings.ToLower(s[len(s)-1:])]; u != 0 {
			var n int
			if _, err := fmt.Sscanf(s[:len(s)-1]+"|", "%d|", &n); err == nil && n > 0 && n <= 100000 {
				return time.Duration(n) * u, nil
			}
		}
	}
	return 0, fmt.Errorf("range %q: a number with m, h, d or w", s)
}
