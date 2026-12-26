package main

// The unit "ptp", its status and API (docs/ptp.md).

import (
	"cmp"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

// PTPStatus is GET /api/ptp.
type PTPStatus struct {
	Boundary   bool              `json:"boundary"`
	Domain     int               `json:"domain"`
	ClockID    string            `json:"clock_identity"`
	State      string            `json:"state"` // FREERUN, MEASURING, ACQUIRING, FREQ_LOCKED, PHASE_ALIGNED, HOLDOVER
	Why        string            `json:"why,omitempty"`
	SetsClock  bool              `json:"sets_system_clock"`      // PTP owns the system clock
	ClockNote  string            `json:"system_clock,omitempty"` // why it does not
	OffsetNS   float64           `json:"offset_ns"`              // of the leading clock from the master
	DelayNS    float64           `json:"mean_path_delay_ns"`     //
	Steps      int               `json:"steps_removed"`          //
	Priority1  int               `json:"priority1"`              //
	Priority2  int               `json:"priority2"`              //
	LocalPrio  int               `json:"local_priority"`         //
	Persist    int               `json:"persist_seconds"`        //
	Changes    int               `json:"master_changes"`         //
	Parent     *PTPForeignStatus `json:"parent,omitempty"`       // the master that is followed
	Properties PTPTimeProperties `json:"time_properties"`        //
	Ports      []PTPPortStatus   `json:"ports"`                  //
	Clocks     []PTPClockStatus  `json:"clocks"`                 //
}

// PTPTimeProperties is the time that this clock gives out.
type PTPTimeProperties struct {
	UTCOffset          int    `json:"utc_offset"`
	UTCValid           bool   `json:"utc_offset_valid"`
	Leap59             bool   `json:"leap59"`
	Leap61             bool   `json:"leap61"`
	TimeTraceable      bool   `json:"time_traceable"`
	FrequencyTraceable bool   `json:"frequency_traceable"`
	PTPTimescale       bool   `json:"ptp_timescale"`
	Source             string `json:"time_source"`
}

// PTPForeignStatus is a master that a port hears.
type PTPForeignStatus struct {
	Port       string `json:"port"`
	PortID     string `json:"port_identity"`
	Address    string `json:"address,omitempty"`
	GM         string `json:"grandmaster"`
	Class      int    `json:"class"`
	Accuracy   string `json:"accuracy"`
	Variance   int    `json:"variance"`
	Priority1  int    `json:"priority1"`
	Priority2  int    `json:"priority2"`
	Steps      int    `json:"steps_removed"`
	Priority   int    `json:"source_priority,omitempty"`
	Qualified  bool   `json:"qualified"`
	TimeSource string `json:"time_source"`
}

// PTPPortStatus is a clock port.
type PTPPortStatus struct {
	Name       string             `json:"name"`
	Number     int                `json:"number,omitempty"`
	Role       string             `json:"role"` // master, slave, dynamic
	Profile    string             `json:"profile"`
	State      string             `json:"state"`
	Why        string             `json:"why,omitempty"`
	Transport  string             `json:"transport,omitempty"`
	Unicast    bool               `json:"unicast"`
	Interface  string             `json:"interface,omitempty"`
	VRF        string             `json:"vrf,omitempty"`
	PeerDelay  bool               `json:"peer_delay"`
	LocalPrio  int                `json:"local_priority"`
	Sync       int                `json:"sync_interval"`
	Announce   int                `json:"announce_interval"`
	DelayReq   int                `json:"delay_req_interval"`
	Timeout    int                `json:"announce_timeout"`
	Asymmetry  int                `json:"delay_asymmetry_ns"`
	Peers      []string           `json:"peers,omitempty"` // the configured addresses
	Stamps     string             `json:"time_stamps,omitempty"`
	StampsNote string             `json:"time_stamps_note,omitempty"`
	DelayNS    float64            `json:"path_delay_ns"`
	In         map[string]uint64  `json:"received"`
	Out        map[string]uint64  `json:"sent"`
	Ignored    uint64             `json:"ignored"`
	Bad        uint64             `json:"malformed"`
	Limited    uint64             `json:"rate_limited"`
	NoStamp    uint64             `json:"without_time_stamp"`
	SendErrors uint64             `json:"send_errors"`
	SendError  string             `json:"send_error,omitempty"`
	Foreign    []PTPForeignStatus `json:"foreign_masters,omitempty"`
	TwoPeers   bool               `json:"several_peers,omitempty"` // peer delay with more than one neighbor
}

// PTPClockStatus is a clock that PTP reads or sets.
type PTPClockStatus struct {
	Name     string  `json:"name"` // system, ptp0
	Leads    bool    `json:"leads"`
	State    string  `json:"state"`
	Why      string  `json:"why,omitempty"`
	Error    string  `json:"error,omitempty"`
	OffsetNS float64 `json:"offset_ns"`
	FreqPPB  float64 `json:"frequency_ppb"`
	Steps    int     `json:"steps"`
	Refused  int     `json:"masters_refused"`
	Dropped  int     `json:"samples_dropped"`
}

func (f *ptpForeign) status(now time.Time) PTPForeignStatus {
	x := PTPForeignStatus{Port: f.port.name, PortID: f.src.String(), GM: f.ds.GM.String(), Class: int(f.ds.Quality.Class),
		Accuracy: ptpAccuracyText(f.ds.Quality.Accuracy), Variance: int(f.ds.Quality.Variance), Priority1: int(f.ds.P1), Priority2: int(f.ds.P2),
		Steps: int(f.ds.Steps), Priority: f.prio, Qualified: f.good(now), TimeSource: ptpTimeSourceText(f.source)}
	if f.from.IsValid() {
		x.Address = f.from.String()
	}
	return x
}

func ptpCounts(m map[uint8]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for t, n := range m {
		out[orStr(ptpTypeNames[t], "other")] += n
	}
	return out
}

func (r *ptpRun) status() PTPStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, pl := r.eng, r.plan
	if e == nil {
		return PTPStatus{}
	}
	owner := r.sys.ownedByPTP()
	e.mu.Lock()
	defer e.mu.Unlock()
	now := r.now()
	st := PTPStatus{Boundary: pl.Boundary, Domain: int(pl.Clock.Domain), ClockID: e.id.String(), State: r.lead.Disc.state.String(), Why: r.lead.Disc.why,
		SetsClock: owner, Priority1: int(pl.Clock.Priority1), Priority2: int(pl.Clock.Priority2), LocalPrio: int(pl.Clock.LocalPrio),
		Persist: int(pl.Clock.Persist / time.Second), Changes: e.Changes, Ports: []PTPPortStatus{}, Clocks: []PTPClockStatus{}}
	if f := e.parent; f != nil {
		x := f.status(now)
		st.Parent, st.Steps, st.DelayNS, st.OffsetNS = &x, x.Steps+1, f.port.delay, r.lead.Disc.offset
	}
	if !owner {
		switch d := r.bases[ptpSystem].Disc; {
		case !pl.Steer:
			st.ClockNote = "not set by PTP: \"clock protocol ptp\" is not configured"
		case d.why != "":
			st.ClockNote = "not set by PTP: " + d.why
		default:
			st.ClockNote = "not set by PTP: there is no master to follow"
		}
	}
	if len(e.ports) > 0 {
		flags, utc, source := e.timeProperties(e.ports[0])
		on := func(f uint16) bool { return flags&f != 0 }
		st.Properties = PTPTimeProperties{UTCOffset: int(utc), UTCValid: on(ptpFlagUTCValid), Leap59: on(ptpFlagLeap59), Leap61: on(ptpFlagLeap61),
			TimeTraceable: on(ptpFlagTimeTraceable), FrequencyTraceable: on(ptpFlagFreqTraceable), PTPTimescale: on(ptpFlagPTPTimescale), Source: ptpTimeSourceText(source)}
	}
	for _, q := range pl.Ports {
		x := PTPPortStatus{Name: q.Name, Role: [...]string{"dynamic", "master", "slave"}[q.Cfg.Role], Profile: "default", State: "Disabled", Why: q.Why,
			Transport: q.Transport, Unicast: q.Cfg.Unicast, Interface: q.Iface, VRF: q.VRF, PeerDelay: q.Cfg.P2P, LocalPrio: int(q.Cfg.LocalPrio),
			Sync: int(q.Cfg.Sync), Announce: int(q.Cfg.Announce), DelayReq: int(q.Cfg.DelayReq), Timeout: q.Cfg.Timeout, Asymmetry: int(q.Cfg.Asymmetry),
			In: map[string]uint64{}, Out: map[string]uint64{}}
		if q.Cfg.Telecom {
			x.Profile = ptpTelecom
		}
		for _, s := range q.Cfg.Sources {
			x.Peers = append(x.Peers, s.Addr.String())
		}
		for _, d := range q.Cfg.Dests {
			x.Peers = append(x.Peers, d.String())
		}
		if i := slices.IndexFunc(r.ports, func(p *ptpPortRun) bool { return p.pl.Name == q.Name }); i >= 0 && q.Why == "" {
			p, ep := r.ports[i], e.ports[i]
			x.Number, x.State, x.Why = i+1, ep.state.String(), p.err
			x.In, x.Out, x.Ignored, x.Bad, x.Limited, x.NoStamp = ptpCounts(ep.In), ptpCounts(ep.Out), ep.Ignored, ep.Bad, ep.Limited+p.dropped, ep.NoStamp
			x.SendErrors, x.SendError, x.DelayNS = p.sendBad, p.sendErr, ep.delay
			x.TwoPeers = !ep.peers.IsZero() && now.Sub(ep.peers) < 10*time.Second
			if p.conn != nil {
				if x.Stamps, x.StampsNote = "hardware ("+p.hw+")", ""; p.hw == "" {
					x.Stamps, x.StampsNote = "software", p.noHW
				}
			}
			for _, f := range ep.foreign {
				x.Foreign = append(x.Foreign, f.status(now))
			}
		}
		st.Ports = append(st.Ports, x)
	}
	for n, b := range r.bases {
		d := b.Disc
		st.Clocks = append(st.Clocks, PTPClockStatus{Name: n, Leads: b.ptpTimebase == r.lead && e.parent != nil, State: d.state.String(), Why: d.why, Error: d.err,
			OffsetNS: d.offset, FreqPPB: d.setPPB, Steps: d.Steps, Refused: d.Refused, Dropped: d.Dropped})
	}
	slices.SortFunc(st.Clocks, func(a, b PTPClockStatus) int { return cmp.Compare(b.Name, a.Name) })
	return st
}

// ptpUnit runs the clock. It is updated in place: the frequency and the owner of the system
// clock stay with any change of ports.
func (r *Router) ptpUnit() *unit {
	const name = "ptp"
	u := &unit{name: name, class: classUpdate, deps: []string{"interfaces", "firewall"},
		spec: func(c *Config) any {
			if c.PTP == nil {
				return nil
			}
			return planPTP(c)
		}}
	apply := func(run *ptpRun, c *Config) {
		pl := planPTP(c)
		for _, p := range pl.Ports {
			if p.Why != "" {
				slog.Warn("ptp: clock port not used", "proto", "ptp", "port", p.Name, "why", p.Why)
			}
		}
		run.apply(pl)
	}
	u.start = func(c *Config) error {
		run := newPTPRun(r.sysClock(), ptpKernel)
		apply(run, c)
		r.ptp.Store(run)
		r.onStop(name, func() { r.ptp.Store(nil) })
		if r.super == nil || r.ctx == nil {
			return nil
		}
		r.launch(name, name, run.run)
		return nil
	}
	u.update = func(_, c *Config) error {
		if run := r.ptp.Load(); run != nil {
			apply(run, c)
		}
		return nil
	}
	return u
}

// coppPeers are the clocks that control plane policing lets through: the configured ones and
// the masters that are heard.
func (r *ptpRun) coppPeers() (out []coppPeer) {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eng == nil {
		return nil
	}
	add := func(a netip.Addr) {
		if a.IsValid() {
			out = append(out, coppPeer{addr: a, port: ptpEventPort}, coppPeer{addr: a, port: ptpGeneralPort})
		}
	}
	for _, p := range r.ports {
		for _, s := range p.pl.Cfg.Sources {
			add(s.Addr)
		}
		for _, d := range p.pl.Cfg.Dests {
			add(d)
		}
	}
	r.eng.mu.Lock()
	defer r.eng.mu.Unlock()
	for _, p := range r.eng.ports {
		for _, f := range p.foreign {
			add(f.from)
		}
	}
	return out
}

func (r *Router) registerPTPAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/ptp", func(w http.ResponseWriter, _ *http.Request) {
		run := r.ptp.Load()
		if run == nil {
			http.Error(w, "ptp is not configured", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(run.status())
	})
	mux.Handle("POST /api/ptp/step", localOnly(func(w http.ResponseWriter, req *http.Request) {
		run := r.ptp.Load()
		if run == nil {
			http.Error(w, "ptp is not configured", http.StatusNotFound)
			return
		}
		if err := run.step(); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		_, user := requestPrivilege(req)
		slog.Warn("ptp: the master's time is accepted once", "proto", "ptp", "by", user)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode("ok")
	}))
}

func (st *PTPStatus) metrics(p *promWriter) {
	p.m("bgprouter_ptp_aligned", "gauge", "1 while the clock has the time of a PTP master", b2f(st.State == ptpLocked.String()))
	p.m("bgprouter_ptp_sets_system_clock", "gauge", "1 while PTP sets the system clock", b2f(st.SetsClock))
	if st.Parent != nil {
		p.m("bgprouter_ptp_offset_seconds", "gauge", "Last offset from the PTP master", st.OffsetNS/1e9)
		p.m("bgprouter_ptp_path_delay_seconds", "gauge", "Mean path delay to the PTP master", st.DelayNS/1e9)
	}
	p.m("bgprouter_ptp_master_changes_total", "counter", "How often another PTP master was chosen, or none", float64(st.Changes))
	for _, k := range st.Clocks {
		p.m("bgprouter_ptp_clock_steps_total", "counter", "Steps of a clock by PTP", float64(k.Steps), "clock", k.Name)
		p.m("bgprouter_ptp_masters_refused_total", "counter", "PTP masters that were not followed because their time is too far away", float64(k.Refused), "clock", k.Name)
	}
}
