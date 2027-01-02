package main

// Intrusion detection: the unit, the API and the metrics. See docs/intrusion-detection.md.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"
)

func (r *Router) utdUnit() *unit {
	return &unit{name: "utd", class: classUpdate,
		spec: func(c *Config) any {
			if !c.utdOn() {
				return nil
			}
			vrfs := map[string]string{}
			for _, s := range c.UTD.Engine.Threat.Updates {
				vrfs[s.Name] = c.utdSourceVRF(s.ListSource)
			}
			return struct {
				UTD    *UTDConfig
				Script string
				VRFs   map[string]string
			}{c.UTD, utdScript(c, utdThreads(c.UTD.Engine, utdRT.os.CPUs())), vrfs}
		},
		start: func(c *Config) error {
			if r.super == nil || r.ctx == nil {
				return nil
			}
			r.onStop("utd", utdRT.stop)
			if err := utdRT.start(c); err != nil {
				return r.optional("utd", err)
			}
			r.launch("utd", "utd", utdRT.run)
			return nil
		},
		update: func(_, c *Config) error { return utdRT.update(c) },
	}
}

// ---------------------------------------------------------------- API

// UTDStatus is the answer of /api/utd.
type UTDStatus struct {
	// State: off, no signatures, starting, running, overloaded, reporting
	// only (protection with signatures chosen for detection), waiting (to start again),
	// stopping, not running
	State      string   `json:"state"`
	Reason     string   `json:"reason,omitempty"`
	Effect     string   `json:"effect,omitempty"` // on the traffic, when the engine does not run
	Mode       string   `json:"threat,omitempty"` // detection or protection
	Policy     string   `json:"policy,omitempty"`
	FailClose  bool     `json:"fail_close"`
	Interfaces []string `json:"interfaces"` // "all" for every one
	Warnings   []string `json:"warnings"`

	Engine     UTDEngineStatus    `json:"engine"`
	Signatures UTDSignatureStatus `json:"signatures"`
	Sets       []UTDSetStatus     `json:"sets"`
	Traffic    UTDTrafficStatus   `json:"traffic"`
	Events     utdEventCounts     `json:"events"`
}

// UTDEngineStatus is the process.
type UTDEngineStatus struct {
	Version       string   `json:"version,omitempty"`
	PID           int      `json:"pid,omitempty"`
	Since         string   `json:"since,omitempty"` // inspecting since
	Restarts      int      `json:"restarts"`        // that nobody asked for
	LastExit      string   `json:"last_exit,omitempty"`
	LastExitTime  string   `json:"last_exit_time,omitempty"`
	NextStartIn   int      `json:"next_start_in_seconds,omitempty"`
	Threads       int      `json:"cpu_threads,omitempty"`
	MemoryMB      int      `json:"memory_mb"`
	MemoryLimitMB int      `json:"memory_limit_mb,omitempty"`
	MachineMB     int      `json:"machine_memory_mb,omitempty"`
	AvailableMB   int      `json:"machine_available_mb,omitempty"`
	Output        []string `json:"output,omitempty"` // the engine's last lines
}

// UTDSignatureStatus is what the engine looks for.
type UTDSignatureStatus struct {
	InUse    int    `json:"in_use"`
	Drop     int    `json:"drop"`    // of them with the action drop
	Refused  int    `json:"refused"` // by the engine, left out
	Since    string `json:"since,omitempty"`
	NeedMB   int    `json:"estimated_memory_mb"`
	Checking bool   `json:"checking"`
	Loading  bool   `json:"loading"`
	Problem  string `json:"problem,omitempty"` // why newer ones are not used
}

// UTDSetStatus is a configured signature set.
type UTDSetStatus struct {
	ListStatus
	File    string `json:"file,omitempty"`
	Chosen  int    `json:"chosen"`  // by policy, class and signature lines
	Drop    int    `json:"drop"`    // of them with the action drop
	Helpers int    `json:"helpers"` // of them only there because others need them
}

// UTDTrafficStatus counts since the table was made.
type UTDTrafficStatus struct {
	Packets         uint64            `json:"packets"` // of the inspected interfaces
	Bytes           uint64            `json:"bytes"`
	InspectedBytes  uint64            `json:"inspected_bytes"`
	MissedBytes     uint64            `json:"missed_bytes"` // at least: the engine was up and did not see them
	OverloadSeconds uint64            `json:"overload_seconds"`
	Engine          map[string]uint64 `json:"engine"` // counters by their name in the engine
}

func utdTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func (u *utdRuntime) status(c *Config) UTDStatus {
	st := UTDStatus{State: "off", Interfaces: []string{}, Warnings: append([]string{}, utdWarnings(c)...), Sets: []UTDSetStatus{}}
	st.Traffic.Engine = map[string]uint64{}
	if why := utdMissing(c.UTD); why != "" {
		st.Reason = why
		return st
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.on {
		st.State, st.Reason = "not running", "it could not be started (show processes)"
		return st
	}
	now := u.now()
	t := u.cfg.UTD.Engine.Threat
	st.Mode, st.Policy, st.FailClose = cmp.Or(t.Mode, utdDetection), t.policy(), u.setup.FailClose
	if st.Interfaces = slices.Clone(u.cfg.UTD.Interfaces); u.cfg.UTD.AllInterfaces {
		st.Interfaces = []string{"all"}
	}
	e := &st.Engine
	e.Version, e.Restarts, e.LastExit, e.Threads, e.MemoryLimitMB = u.version, u.restarts, u.lastExit, u.setup.Threads, u.setup.LimitMB
	if u.version == "?" {
		e.Version = ""
	}
	e.MachineMB, e.AvailableMB = u.os.Memory()
	if e.LastExit != "" {
		e.LastExitTime = utdTime(u.lastExitT)
	}
	switch {
	case u.proc == nil && u.good.Rules == 0 && u.checking:
		st.State, st.Reason = "starting", "the engine checks the signatures"
	case u.proc == nil && u.idle == "no signatures":
		st.State, st.Reason = "no signatures", u.problem
		if len(u.updates()) == 0 {
			st.Reason = "no \"signature update\" is configured"
		} else if st.Reason == "" {
			st.Reason = "none are loaded yet, or the configuration chooses none"
			for _, s := range u.updates() {
				if x := u.sets[s.Name]; x != nil && x.err != "" {
					st.Reason = "signature set " + s.Name + ": " + x.err
					break
				}
			}
		}
	case u.proc == nil && u.idle != "":
		st.State, st.Reason = "not running", u.idle
	case u.proc == nil:
		st.State, st.Reason = "waiting", u.lastExit
		if d := u.nextStart.Sub(now); d > 0 {
			e.NextStartIn = int(d.Seconds()) + 1
		}
	case !u.stopping.IsZero():
		st.State, st.Reason = "stopping", u.stopWhy
	case u.procSetup != u.setupKey():
		st.State, st.Reason = "stopping", "its configuration has changed"
	case u.ready.IsZero():
		st.State, st.Reason = "starting", fmt.Sprintf("the engine loads %d signatures, for %s", u.procN, now.Sub(u.started).Round(time.Second))
	case u.overload:
		st.State, st.Reason = "overloaded", "more traffic than the engine can inspect"
	case u.setup.Protect && !u.procProt:
		st.State, st.Reason = "reporting only", "the signatures in use were chosen for detection; those that drop are being prepared"
		if u.problem != "" {
			st.Reason = "the signatures in use were chosen for detection, and new ones are not used: " + u.problem
		}
	default:
		st.State = "running"
	}
	if u.ready.IsZero() || st.State == "stopping" {
		st.Effect = u.uninspected()
	}
	if u.proc != nil {
		e.PID, e.MemoryMB, e.Since, e.Output = u.proc.PID(), u.proc.MemoryMB(), utdTime(u.ready), u.proc.Output()
		for i := range e.Output {
			e.Output[i] = printable(e.Output[i])
		}
	}
	st.Signatures = UTDSignatureStatus{InUse: u.good.Rules, Drop: u.good.Drops, Refused: u.good.Refused, Since: utdTime(u.good.Time),
		Checking: u.checking, Loading: u.reloading, Problem: u.problem}
	if u.good.Rules > 0 {
		st.Signatures.NeedMB = utdNeedMB(u.good.Rules)
	}
	if e.MachineMB > 0 && u.setup.LimitMB > e.MachineMB*3/4 {
		st.Warnings = append(st.Warnings, fmt.Sprintf("memory-limit %d leaves little of the machine's %d MB to the router", u.setup.LimitMB, e.MachineMB))
	}
	if n := st.Signatures.NeedMB; n > 0 && e.MachineMB > 0 && n > e.MachineMB/2 {
		st.Warnings = append(st.Warnings, fmt.Sprintf("the signatures in use need about %d of the machine's %d MB: choose fewer", n, e.MachineMB))
	}
	for _, s := range u.updates() {
		x := UTDSetStatus{File: s.File, ListStatus: ListStatus{Name: s.Name, State: "never loaded"}}
		if s.File == "" {
			x.ListStatus = u.lists.status(s.Name)
		}
		if h := u.sets[s.Name]; h != nil {
			if s.File != "" {
				x.Entries, x.Skipped, x.BadLine, x.Error, x.Bytes = h.Known, h.Skipped, h.Bad, h.err, int(h.size)
				x.LastChange = utdTime(h.mtime)
				switch {
				case h.loaded && h.err != "":
					x.State = "stale"
				case h.loaded:
					x.State = "ok"
				}
			}
			x.Chosen, x.Drop, x.Helpers = h.Used, h.Drops, h.Helpers
		}
		st.Sets = append(st.Sets, x)
	}
	_, st.Events = u.events.newest(0)
	tr := &u.stats
	st.Traffic = UTDTrafficStatus{Packets: tr.SeenPackets - tr.zero[0], Bytes: tr.SeenBytes - tr.zero[1], InspectedBytes: tr.get("decoder.bytes"), MissedBytes: tr.missed + tr.missedPast,
		OverloadSeconds: tr.full, Engine: map[string]uint64{}}
	for n := range utdCounterNames {
		if v := tr.get(n); v != 0 {
			st.Traffic.Engine[n] = v
		}
	}
	return st
}

// again reads signature sets now; force accepts a small list, and lets the engine stop for
// the check where the memory does not suffice for both.
func (u *utdRuntime) again(name string, force bool) (int, error) {
	u.mu.Lock()
	if !u.on {
		u.mu.Unlock()
		return 0, errors.New("intrusion detection is not active (show utd engine standard status)")
	}
	n := 0
	for _, s := range u.updates() {
		if s.File != "" && (name == "" || name == s.Name) {
			if x := u.sets[s.Name]; x != nil {
				x.tried = ""
			}
			n++
		}
	}
	u.fileAt, u.failed, u.retry, u.pause = time.Time{}, "", time.Time{}, u.pause || force
	u.touch()
	u.mu.Unlock()
	u.poke()
	m, err := u.lists.refresh(name, force)
	if n += m; n > 0 {
		return n, nil
	}
	return 0, err
}

func (u *utdRuntime) clearCounters() {
	u.events.mu.Lock()
	u.events.counts = utdEventCounts{}
	u.events.mu.Unlock()
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stats.clear()
}

func registerUTDAPI(mux *apiMux, cfg func() *Config) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/utd", func(w http.ResponseWriter, _ *http.Request) { js(w, utdRT.status(cfg())) })
	mux.HandleFunc("GET /api/utd/events", func(w http.ResponseWriter, req *http.Request) {
		n, err := strconv.Atoi(cmp.Or(req.URL.Query().Get("limit"), strconv.Itoa(utdMaxEvents)))
		if err != nil || n < 1 {
			http.Error(w, "limit: a number from 1", http.StatusBadRequest)
			return
		}
		out, _ := utdRT.events.newest(min(n, utdMaxEvents))
		js(w, out)
	})
	mux.HandleFunc("GET /api/utd/signatures", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		id := 0
		if s := q.Get("id"); s != "" {
			n, err := strconv.ParseUint(s, 10, 32)
			if err != nil || n == 0 {
				http.Error(w, "id: a signature ID", http.StatusBadRequest)
				return
			}
			id = int(n)
		}
		text, err := os.ReadFile(utdRT.goodFile())
		if !cfg().utdOn() || errors.Is(err, os.ErrNotExist) {
			text, err = nil, nil
		}
		if err != nil {
			http.Error(w, fileError(err), http.StatusInternalServerError)
			return
		}
		var out UTDSignatures
		out.Signatures, out.More = findUTDRules(text, id, q.Get("class"), q.Get("contains"), utdMaxShown)
		js(w, out)
	})
	mux.HandleFunc("POST /api/utd/clear", func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Query().Get("what") {
		case "events":
			utdRT.events.clear()
		case "statistics":
			utdRT.clearCounters()
		default:
			http.Error(w, "what: events or statistics", http.StatusBadRequest)
			return
		}
		js(w, apiOK{OK: true})
	})
	mux.HandleFunc("POST /api/utd/update", func(w http.ResponseWriter, req *http.Request) {
		n, err := utdRT.again(req.URL.Query().Get("name"), req.URL.Query().Get("force") == "true")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		js(w, map[string]int{"reading": n})
	})
}

const utdMaxShown = 1000

// UTDSignatures is the answer of /api/utd/signatures.
type UTDSignatures struct {
	Signatures []UTDSignature `json:"signatures"`
	More       bool           `json:"more"` // than utdMaxShown match
}

// ---------------------------------------------------------------- metrics

func (p *promWriter) utd(s *UTDStatus) {
	if s == nil || s.State == "off" {
		return
	}
	up := 0.0
	if s.State == "running" || s.State == "overloaded" || s.State == "reporting only" {
		up = 1
	}
	p.m("bgprouter_utd_up", "gauge", "1 while the intrusion detection engine inspects traffic", up)
	p.m("bgprouter_utd_restarts_total", "counter", "Times the engine ended without being asked to", float64(s.Engine.Restarts))
	p.m("bgprouter_utd_memory_bytes", "gauge", "Memory of the engine", float64(s.Engine.MemoryMB)*(1<<20))
	p.m("bgprouter_utd_signatures", "gauge", "Signatures in use", float64(s.Signatures.InUse))
	p.m("bgprouter_utd_alerts_total", "counter", "Alerts, dropped packets included", float64(s.Events.Alerts))
	p.m("bgprouter_utd_drops_total", "counter", "Alerts whose packet was dropped", float64(s.Events.Dropped))
	p.m("bgprouter_utd_traffic_bytes_total", "counter", "Traffic of the inspected interfaces", float64(s.Traffic.Bytes))
	p.m("bgprouter_utd_inspected_bytes_total", "counter", "Traffic that the engine has read", float64(s.Traffic.InspectedBytes))
	p.m("bgprouter_utd_missed_bytes_total", "counter", "Traffic that the running engine did not keep up with, at least", float64(s.Traffic.MissedBytes))
}
