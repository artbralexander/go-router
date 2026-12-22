package main

// The engine, the unit and the API of the history (history.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type histEngine struct {
	mu        sync.Mutex
	cfg       *HistoryConfig
	st        *histStore
	loaded    bool // the saved file was looked at
	savedAt   time.Time
	savedMono time.Duration // when the last attempt was
	savedSize int
	saveErr   string
	held      bool // the clock is in doubt: nothing is recorded
	saving    sync.Mutex
}

var history = &histEngine{}

var histStart = time.Now()

// histMono runs forward whatever is done to the clock.
func histMono() time.Duration { return time.Since(histStart) }

func (e *histEngine) configure(c *HistoryConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg = c
	if c == nil {
		e.st, e.loaded, e.savedAt, e.savedSize, e.saveErr, e.held = nil, false, time.Time{}, 0, "", false
		return
	}
	if e.st == nil {
		e.st, e.savedMono = newHistStore(c.maxSeries()), histMono()
		return
	}
	e.st.setLimit(c.maxSeries())
}

func (e *histEngine) store() (*histStore, *HistoryConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st, e.cfg
}

// load reads the saved history once, before anything is recorded.
func (e *histEngine) load() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil || e.cfg.SaveInterval == 0 || e.loaded || e.st.time != 0 {
		return
	}
	e.loaded = true
	st, err := loadHistory(historyFile, e.cfg.maxSeries())
	switch {
	case err == nil:
		e.st = st
		if fi, err := os.Stat(historyFile); err == nil {
			e.savedAt, e.savedSize = fi.ModTime(), int(fi.Size())
		}
		slog.Info("history: loaded from disk", "series", len(st.series), "until", time.Unix(st.time, 0).Format(time.RFC3339))
	case !errors.Is(err, fs.ErrNotExist):
		slog.Warn("history: the saved history cannot be used, starting with an empty one", "file", historyFile, "err", err)
	}
}

// save writes the history if that is configured.
func (e *histEngine) save() {
	e.saving.Lock()
	defer e.saving.Unlock()
	// only now: "clear history" may have replaced the store while this waited
	st, c := e.store()
	if st == nil || c == nil || c.SaveInterval == 0 {
		return
	}
	st.mu.Lock()
	empty := st.time == 0
	st.mu.Unlock()
	if empty {
		return // nothing recorded yet: keep what is there
	}
	n, err := st.save(historyFile)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.savedMono = histMono()
	if err != nil {
		if e.saveErr == "" {
			slog.Warn("history: cannot be saved, trying again at the next save-interval", "file", historyFile, "err", err)
		}
		e.saveErr = err.Error()
		return
	}
	e.savedAt, e.savedSize, e.saveErr = time.Now(), n, ""
}

func (e *histEngine) saveDue() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg != nil && e.cfg.SaveInterval != 0 && histMono()-e.savedMono >= time.Duration(e.cfg.SaveInterval)*time.Minute
}

// run records until ctx ends. Samples are taken when a ten-second step of the clock is
// over, and belong to that step.
func (e *histEngine) run(ctx context.Context, r *Router) error {
	e.load()
	rd := newHistReader(r)
	var clk histClock
	step := time.Duration(histLevels[0].step) * time.Second
	first := true
	for {
		wait := step - time.Duration(time.Now().UnixNano())%step
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		rd.readVPP(3 * time.Second)
		// a configuration change replaces what is read; it rarely takes long
		locked := false
		for i := 0; i < 20 && !locked; i++ {
			if locked = r.stateMu.TryRLock(); !locked {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(200 * time.Millisecond):
				}
			}
		}
		if !locked {
			continue
		}
		samples, events := rd.read()
		r.stateMu.RUnlock()
		e.record(&clk, time.Now(), histMono(), samples, events, first)
		first = false
		if e.saveDue() {
			e.save()
		}
	}
}

// record stores what was read at the time now.
func (e *histEngine) record(clk *histClock, now time.Time, mono time.Duration, samples []histSample, events []histEvent, first bool) {
	st, _ := e.store()
	if st == nil {
		return
	}
	st.mu.Lock()
	newest := st.time
	st.mu.Unlock()
	// the step that just ended; Round(0) leaves out the monotonic clock
	at := now.Round(0).Add(-time.Duration(histLevels[0].step) * time.Second / 2)
	ok := clk.ok(at, mono, newest)
	e.mu.Lock()
	was := e.held
	e.held = !ok
	e.mu.Unlock()
	if !ok {
		if !was {
			slog.Warn("history: the clock does not fit what is recorded, waiting for it to be set", "clock", at.Format(time.RFC3339),
				"newest", time.Unix(newest, 0).Format(time.RFC3339))
		}
		return
	}
	if d := newest - at.Unix(); newest != 0 && d > 60 {
		st.event(histEvent{Time: at.Unix(), Kind: "clock", Up: true, Text: "The clock was set back by " + (time.Duration(d) * time.Second).String()})
	}
	st.begin(at.Unix())
	st.add(samples)
	if first {
		st.event(histEvent{Time: at.Unix(), Kind: "start", Up: true, Text: "The recording started, version " + version})
	}
	for _, x := range events {
		x.Time = min(x.Time, at.Unix()+histLevels[0].step)
		st.event(x)
	}
}

// ---------------------------------------------------------------- unit

func (r *Router) historyUnit() *unit {
	u := &unit{name: "history", class: classUpdate,
		spec: func(c *Config) any {
			if c.History == nil {
				return nil
			}
			return *c.History
		},
		start: func(c *Config) error {
			history.configure(c.History)
			r.onStop("history", func() {
				history.save()
				if r.ctx == nil || r.ctx.Err() == nil { // removed, not a restart of the router
					history.configure(nil)
				}
			})
			if r.super == nil || r.ctx == nil {
				return nil
			}
			r.launch("history", "history", func(ctx context.Context) error { return history.run(ctx, r) })
			return nil
		}}
	u.update = func(_, c *Config) error { history.configure(c.History); return nil }
	return u
}

// ---------------------------------------------------------------- API

// HistoryStatus is GET /api/history.
type HistoryStatus struct {
	Configured   bool           `json:"configured"`
	Series       int            `json:"series"`
	MaxSeries    int            `json:"max_series"`
	Refused      int            `json:"refused"` // series there is no room for
	MemoryBytes  int            `json:"memory_bytes"`
	MemoryMax    int            `json:"memory_max_bytes"`
	Oldest       int64          `json:"oldest,omitempty"`
	Newest       int64          `json:"newest,omitempty"`
	ClockHeld    bool           `json:"clock_held"`
	SaveInterval int            `json:"save_interval"` // minutes, 0 for never
	SavedAt      time.Time      `json:"saved_at,omitzero"`
	SavedBytes   int            `json:"saved_bytes,omitempty"`
	SaveError    string         `json:"save_error,omitempty"`
	Levels       []HistoryLevel `json:"levels"`
	Metrics      []histMetric   `json:"metrics"`
	Counts       map[string]int `json:"counts"` // series by metric
}

type HistoryLevel struct {
	Step int64 `json:"step"`
	Span int64 `json:"span"`
}

func (e *histEngine) status() HistoryStatus {
	s := HistoryStatus{Metrics: histMetrics, Counts: map[string]int{}}
	for _, l := range histLevels {
		s.Levels = append(s.Levels, HistoryLevel{l.step, int64(l.span() / time.Second)})
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil || e.st == nil {
		return s
	}
	s.Configured, s.SaveInterval, s.SavedAt, s.SavedBytes, s.SaveError, s.ClockHeld = true, e.cfg.SaveInterval, e.savedAt, e.savedSize, e.saveErr, e.held
	st := e.st
	st.mu.Lock()
	defer st.mu.Unlock()
	s.Series, s.MaxSeries, s.Refused, s.Newest = len(st.series), st.limit, len(st.refused), st.time
	s.MemoryBytes, s.MemoryMax = s.Series*histSeriesBytes, st.limit*histSeriesBytes
	for k := range st.series {
		s.Counts[k.Metric]++
	}
	// the oldest value of any series, in the coarsest level
	i := len(histLevels) - 1
	l := histLevels[i]
	for b := max(st.last[i]-int64(l.n)+1, 0); b <= st.last[i] && s.Oldest == 0; b++ {
		for _, x := range st.series {
			if x.avg[i][b%int64(l.n)] != histGap {
				s.Oldest = b * l.step
				break
			}
		}
	}
	return s
}

const (
	histMaxPoints = 5000
	histMaxAnswer = 200 // series in one answer
)

// histQuery reads the parameters that choose series.
func histQuery(q url.Values) (histSelect, error) {
	sel := histSelect{Group: q.Get("group"), Object: q.Get("object")}
	for _, m := range strings.Split(q.Get("metric"), ",") {
		if m == "" {
			continue
		}
		if histMetricOf(m) == nil {
			return sel, fmt.Errorf("unknown metric %q", m)
		}
		sel.Metrics = append(sel.Metrics, m)
	}
	if n := q.Get("interface"); n != "" {
		if sel.Object = linuxName(n); sel.Group == "" && len(sel.Metrics) == 0 {
			sel.Group = "interface"
		}
	}
	if sel.Group == "interface" && sel.Object != "" {
		sel.Object = linuxName(sel.Object)
	}
	if q.Has("vrf") {
		v := q.Get("vrf")
		if v == "default" {
			v = ""
		}
		sel.VRF = &v
	}
	return sel, nil
}

func (e *histEngine) data(q url.Values, now time.Time) (HistoryData, error) {
	st, _ := e.store()
	if st == nil {
		return HistoryData{}, errHistOff
	}
	sel, err := histQuery(q)
	if err != nil {
		return HistoryData{}, err
	}
	if n := len(st.list(sel)); n > histMaxAnswer {
		return HistoryData{}, fmt.Errorf("%d series match, at most %d are answered: choose a metric, object or vrf", n, histMaxAnswer)
	}
	num := func(name string, def, lo, hi int64) (int64, error) {
		s := q.Get(name)
		if s == "" {
			return def, nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < lo || v > hi {
			return 0, fmt.Errorf("%s: a number from %d to %d", name, lo, hi)
		}
		return v, nil
	}
	const forever = 1 << 40
	to, err := num("to", now.Unix(), 1, forever)
	if err != nil {
		return HistoryData{}, err
	}
	span := time.Hour
	if s := q.Get("range"); s != "" {
		if span, err = histRange(s); err != nil {
			return HistoryData{}, err
		}
	}
	from, err := num("from", to-int64(span/time.Second), 0, forever)
	if err != nil {
		return HistoryData{}, err
	}
	if from >= to {
		return HistoryData{}, errors.New("from must be before to")
	}
	points, err := num("points", 400, 1, histMaxPoints)
	if err != nil {
		return HistoryData{}, err
	}
	step, err := num("step", 0, 0, 31*86400)
	if err != nil {
		return HistoryData{}, err
	}
	d := st.query(sel, from, to, int(points), step)
	events := []histEvent{}
	for _, x := range d.Events {
		if sel.matchEvent(x) {
			events = append(events, x)
		}
	}
	d.Events = events
	return d, nil
}

var errHistOff = errors.New("history is not configured")

// clear forgets everything, also on disk.
func (e *histEngine) clear() error {
	e.saving.Lock()
	defer e.saving.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil {
		return errHistOff
	}
	e.st, e.saveErr, e.savedAt, e.savedSize, e.held = newHistStore(e.cfg.maxSeries()), "", time.Time{}, 0, false
	if err := os.Remove(historyFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func registerHistoryAPI(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, err error) {
		code := http.StatusBadRequest
		if errors.Is(err, errHistOff) {
			code = http.StatusNotFound
		}
		http.Error(w, err.Error(), code)
	}
	mux.HandleFunc("GET /api/history", func(w http.ResponseWriter, _ *http.Request) { js(w, history.status()) })
	mux.HandleFunc("GET /api/history/series", func(w http.ResponseWriter, req *http.Request) {
		sel, err := histQuery(req.URL.Query())
		if err != nil {
			fail(w, err)
			return
		}
		st, _ := history.store()
		if st == nil {
			fail(w, errHistOff)
			return
		}
		js(w, st.list(sel))
	})
	mux.HandleFunc("GET /api/history/data", func(w http.ResponseWriter, req *http.Request) {
		d, err := history.data(req.URL.Query(), time.Now())
		if err != nil {
			fail(w, err)
			return
		}
		js(w, d)
	})
	mux.Handle("POST /api/history/clear", localOnly(func(w http.ResponseWriter, _ *http.Request) {
		if err := history.clear(); err != nil {
			fail(w, err)
			return
		}
		js(w, map[string]bool{"cleared": true})
	}))
}
