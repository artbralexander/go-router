package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Reachability tracking, IOS style: "ip sla" probes measure a target, "track"
// objects turn a probe, an interface, a route or a list of other objects into an
// up/down state with optional hold-down delays, and clients (static routes, and
// later multi-WAN and VRRP) subscribe to a track object's changes.
//
// The engine (Tracker) owns the probes and the objects. Probe results and the
// periodic evaluation change an object's state under t.mu; the changes are then
// handed to subscribers by one dispatcher goroutine, in order, never with t.mu
// held, so a subscriber may call back into the Tracker.
// ============================================================================

// IPSLAConfig is one "ip sla N" operation.
type IPSLAConfig struct {
	ID int `json:"id"`
	// Type is "icmp-echo", "tcp-connect", "http-get", "udp-echo", "udp-jitter",
	// "icmp-jitter", "path-echo", "dns", "ethernet-delay" or "ethernet-loss".
	Type string `json:"type"`
	// Target is the address probed, the URL for http-get, the name for dns.
	Target string `json:"target"`
	Port   int    `json:"port,omitempty"` // tcp-connect, udp-echo, udp-jitter
	// SourceIP and SourceInterface choose where the probe leaves from; VRF the table it uses.
	SourceIP        string `json:"source_ip,omitempty"`
	SourceInterface string `json:"source_interface,omitempty"`
	VRF             string `json:"vrf,omitempty"`
	// Frequency in seconds (default 60), Timeout and Threshold in milliseconds (default 5000).
	Frequency int `json:"frequency,omitempty"`
	Timeout   int `json:"timeout,omitempty"`
	Threshold int `json:"threshold,omitempty"`
	// Schedule starts the operation; without it the operation is configured but idle.
	Schedule *IPSLASchedule `json:"schedule,omitempty"`
	// what only some types have, the tag and the history (sla_config.go)
	SLAOptions
}

// IPSLASchedule is "ip sla schedule N life L start-time S".
type IPSLASchedule struct {
	// Life is how long the operation runs, in seconds; 0 is forever. The IOS
	// command's default, when "life" is left out, is 3600.
	Life int `json:"life,omitempty"`
	// Start is "now", "pending" (the default: never starts) or "after" (StartAfter seconds).
	Start      string `json:"start,omitempty"`
	StartAfter int    `json:"start_after,omitempty"`
}

// TrackConfig is one "track N" object.
type TrackConfig struct {
	ID int `json:"id"`
	// Type is "ip-sla", "interface", "ip-route", "ethernet-cfm" or "list".
	Type string `json:"type"`
	// ip-sla: the operation, and "reachability" (OK or over threshold is up, the
	// default) or "state" (only OK is up).
	SLA     int    `json:"ip_sla,omitempty"`
	SLAMode string `json:"sla_mode,omitempty"`
	// interface: up while the link's line protocol is up.
	Interface string `json:"interface,omitempty"`
	// ip-route: up while the VRF's RIB has a usable route covering Route.
	Route string `json:"route,omitempty"`
	VRF   string `json:"vrf,omitempty"`
	// ethernet-cfm: up while the remote MEP is heard, or with MPID 0 while the service has
	// no defect (cfm_engine.go).
	CFMDomain  string `json:"cfm_domain,omitempty"`
	CFMService string `json:"cfm_service,omitempty"`
	CFMMPID    int    `json:"cfm_mpid,omitempty"`
	// list: "and" or "or" over Objects.
	ListOp  string            `json:"list_op,omitempty"`
	Objects []TrackListObject `json:"objects,omitempty"`
	// DelayUp and DelayDown hold a change back for that many seconds; a change
	// that does not last that long is never reported.
	DelayUp   int `json:"delay_up,omitempty"`
	DelayDown int `json:"delay_down,omitempty"`
}

// TrackListObject is one "object N [not]" of a list track.
type TrackListObject struct {
	ID  int  `json:"id"`
	Not bool `json:"not,omitempty"`
}

const (
	slaDefaultFrequency = 60
	slaDefaultTimeout   = 5000
	slaDefaultThreshold = 5000
	slaDefaultLife      = 3600
)

func (s IPSLAConfig) frequency() time.Duration {
	if s.Ethernet != nil {
		return s.Ethernet.aggregate()
	}
	if s.Frequency == 0 {
		return slaDefaultFrequency * time.Second
	}
	return time.Duration(s.Frequency) * time.Second
}

// timeout defaults to 5 s, or what the frequency leaves when that is shorter.
func (s IPSLAConfig) timeout() time.Duration {
	if s.Ethernet != nil {
		return s.Ethernet.timeout()
	}
	if s.Timeout == 0 {
		return min(slaDefaultTimeout*time.Millisecond, max(s.frequency()-s.stream(), time.Millisecond))
	}
	return time.Duration(s.Timeout) * time.Millisecond
}

// threshold defaults to 5 s, or the timeout when that is shorter.
func (s IPSLAConfig) threshold() time.Duration {
	if s.Threshold == 0 {
		return min(slaDefaultThreshold*time.Millisecond, s.timeout())
	}
	return time.Duration(s.Threshold) * time.Millisecond
}

// check validates one operation on its own.
func (s IPSLAConfig) check() error {
	if s.ID < 1 || s.ID > 2147483647 {
		return fmt.Errorf("ip sla %d: id must be 1-2147483647", s.ID)
	}
	where := fmt.Sprintf("ip sla %d", s.ID)
	var v6 bool
	switch s.Type {
	case "icmp-echo", "tcp-connect":
		a, err := netip.ParseAddr(s.Target)
		if err != nil || a.IsUnspecified() || a.Zone() != "" {
			return fmt.Errorf("%s: bad target address %q", where, s.Target)
		}
		v6 = a.Is6()
		if s.Type == "tcp-connect" && (s.Port < 1 || s.Port > 65535) {
			return fmt.Errorf("%s: tcp-connect needs a port 1-65535", where)
		}
		if s.Type == "icmp-echo" && s.Port != 0 {
			return fmt.Errorf("%s: icmp-echo has no port", where)
		}
	case "http-get":
		u, err := parseHTTPProbeURL(s.Target)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if a, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil {
			v6 = a.Is6()
		}
		if s.Port != 0 {
			return fmt.Errorf("%s: give the port in the URL", where)
		}
	case slaEthDelay, slaEthLoss:
		if err := s.checkEthernet(where); err != nil {
			return err
		}
	case "":
		return fmt.Errorf("%s: no operation type (icmp-echo, tcp-connect, http get, udp-echo, udp-jitter, icmp-jitter, path-echo, dns, twamp, twamp-light or ethernet y1731)", where)
	default:
		var err error
		if v6, err = s.checkType(where); err != nil {
			return err
		}
	}
	if err := s.checkOptions(where); err != nil {
		return err
	}
	if s.SourceIP != "" {
		a, err := netip.ParseAddr(s.SourceIP)
		if err != nil || a.Is6() != v6 && s.Type != "http-get" {
			return fmt.Errorf("%s: bad source address %q", where, s.SourceIP)
		}
	}
	if s.SourceInterface != "" {
		if err := validIfname(s.SourceInterface); err != nil {
			return fmt.Errorf("%s: source-interface: %w", where, err)
		}
	}
	if s.Frequency < 0 || s.Frequency > 604800 {
		return fmt.Errorf("%s: frequency must be 1-604800 seconds", where)
	}
	if s.Timeout < 0 || s.Timeout > 604800000 {
		return fmt.Errorf("%s: timeout must be 0-604800000 ms", where)
	}
	if s.Threshold < 0 || s.Threshold > 2147483647 {
		return fmt.Errorf("%s: threshold out of range", where)
	}
	if s.stream() > 0 && s.stream()+s.timeout() > s.frequency() {
		return fmt.Errorf("%s: the packets take %d ms and the timeout is %d ms: together they must not exceed the frequency (%d s)", where,
			s.stream().Milliseconds(), s.timeout().Milliseconds(), int(s.frequency().Seconds()))
	}
	if s.timeout() > s.frequency() {
		return fmt.Errorf("%s: timeout (%d ms) must not exceed the frequency (%d s)", where, s.timeout().Milliseconds(), int(s.frequency().Seconds()))
	}
	if s.threshold() > s.timeout() {
		return fmt.Errorf("%s: threshold (%d ms) must not exceed the timeout (%d ms)", where, s.threshold().Milliseconds(), s.timeout().Milliseconds())
	}
	if sc := s.Schedule; sc != nil {
		if sc.Life < 0 || sc.Life > 2147483647 {
			return fmt.Errorf("%s: schedule life out of range", where)
		}
		switch sc.Start {
		case "", "pending", "now":
			if sc.StartAfter != 0 {
				return fmt.Errorf("%s: start_after needs start \"after\"", where)
			}
		case "after":
			if sc.StartAfter < 0 || sc.StartAfter > 86399 {
				return fmt.Errorf("%s: start-time after must be 00:00:00-23:59:59", where)
			}
		default:
			return fmt.Errorf("%s: schedule start must be now, pending or after", where)
		}
	}
	return nil
}

// check validates one track object on its own.
func (t TrackConfig) check() error {
	if t.ID < 1 || t.ID > 1000 {
		return fmt.Errorf("track %d: id must be 1-1000", t.ID)
	}
	where := fmt.Sprintf("track %d", t.ID)
	if t.DelayUp < 0 || t.DelayUp > 180 || t.DelayDown < 0 || t.DelayDown > 180 {
		return fmt.Errorf("%s: delays must be 0-180 seconds", where)
	}
	only := func(ok bool, what string) error {
		if !ok {
			return fmt.Errorf("%s: %s does not apply to a %s track", where, what, t.Type)
		}
		return nil
	}
	var err error
	switch t.Type {
	case "ip-sla":
		if t.SLA < 1 {
			return fmt.Errorf("%s: no ip sla operation", where)
		}
		if t.SLAMode != "" && t.SLAMode != "reachability" && t.SLAMode != "state" {
			return fmt.Errorf("%s: mode must be reachability or state", where)
		}
		err = only(t.Interface == "" && t.Route == "" && t.VRF == "" && t.ListOp == "" && len(t.Objects) == 0, "interface, route, vrf or list")
	case "interface":
		if err := validIfname(t.Interface); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		err = only(t.SLA == 0 && t.SLAMode == "" && t.Route == "" && t.VRF == "" && t.ListOp == "" && len(t.Objects) == 0, "ip sla, route, vrf or list")
	case "ip-route":
		if _, perr := netip.ParsePrefix(t.Route); perr != nil {
			return fmt.Errorf("%s: bad route %q", where, t.Route)
		}
		err = only(t.SLA == 0 && t.SLAMode == "" && t.Interface == "" && t.ListOp == "" && len(t.Objects) == 0, "ip sla, interface or list")
	case "list":
		if t.ListOp != "and" && t.ListOp != "or" {
			return fmt.Errorf("%s: list must be boolean and or boolean or", where)
		}
		seen := map[int]bool{}
		for _, o := range t.Objects {
			if o.ID == t.ID {
				return fmt.Errorf("%s: a list cannot contain itself", where)
			}
			if seen[o.ID] {
				return fmt.Errorf("%s: object %d listed twice", where, o.ID)
			}
			seen[o.ID] = true
		}
		err = only(t.SLA == 0 && t.SLAMode == "" && t.Interface == "" && t.Route == "" && t.VRF == "", "ip sla, interface, route or vrf")
	case "ethernet-cfm":
		if t.CFMDomain == "" || t.CFMService == "" || t.CFMMPID < 0 || t.CFMMPID > cfmMaxMPID {
			return fmt.Errorf("%s: needs a domain, a service and a MEP ID of at most %d", where, cfmMaxMPID)
		}
		err = only(t.SLA == 0 && t.SLAMode == "" && t.Interface == "" && t.Route == "" && t.VRF == "" && t.ListOp == "" && len(t.Objects) == 0, "ip sla, interface, route, vrf or list")
	case "":
		return fmt.Errorf("%s: no type", where)
	default:
		return fmt.Errorf("%s: unknown type %q", where, t.Type)
	}
	return err
}

// validateTracking checks the probes and track objects together: the objects they
// name must exist, and lists must not go round.
func validateTracking(c *Config) error {
	slas := map[int]bool{}
	vrfs := map[string]bool{}
	for _, v := range c.VRFs {
		vrfs[v.Name] = true
	}
	for _, s := range c.IPSLA {
		if err := s.check(); err != nil {
			return err
		}
		if slas[s.ID] {
			return fmt.Errorf("ip sla %d configured twice", s.ID)
		}
		slas[s.ID] = true
		if s.VRF != "" && !vrfs[s.VRF] {
			return fmt.Errorf("ip sla %d: vrf %s is not defined", s.ID, s.VRF)
		}
	}
	tracks := map[int]*TrackConfig{}
	for i := range c.Tracks {
		t := &c.Tracks[i]
		if err := t.check(); err != nil {
			return err
		}
		if tracks[t.ID] != nil {
			return fmt.Errorf("track %d configured twice", t.ID)
		}
		tracks[t.ID] = t
		if t.Type == "ip-sla" && !slas[t.SLA] {
			return fmt.Errorf("track %d: ip sla %d is not configured", t.ID, t.SLA)
		}
		if t.VRF != "" && !vrfs[t.VRF] {
			return fmt.Errorf("track %d: vrf %s is not defined", t.ID, t.VRF)
		}
	}
	// lists name existing objects, without a cycle
	state := map[int]int{} // 1 visiting, 2 done
	var visit func(id int, path []int) error
	visit = func(id int, path []int) error {
		switch state[id] {
		case 1:
			return fmt.Errorf("track lists go round: %v", append(path, id))
		case 2:
			return nil
		}
		state[id] = 1
		for _, o := range tracks[id].Objects {
			if tracks[o.ID] == nil {
				return fmt.Errorf("track %d: object %d is not configured", id, o.ID)
			}
			if err := visit(o.ID, append(path, id)); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for _, t := range c.Tracks {
		if err := visit(t.ID, nil); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- engine

// SLA return codes, as IOS prints them.
const (
	slaUnknown       = "Unknown"
	slaOK            = "OK"
	slaTimeout       = "Timeout"
	slaOverThreshold = "Over threshold"
	slaNoConnection  = "No connection"
	slaHTTPError     = "HTTP error"
	slaError         = "Error"
	slaVerifyError   = "Verify error"
	slaDNSError      = "DNS query error"
)

// slaResult is what one probe found.
type slaResult struct {
	rtt  time.Duration
	code string // slaOK, slaTimeout, slaNoConnection, slaHTTPError or slaError
	err  string // detail for the log and "show ip sla statistics"

	jitter *SLAJitter // udp-jitter, icmp-jitter
	path   []SLAHop   // path-echo
}

// slaProber runs one probe; it returns within cfg.timeout().
type slaProber func(ctx context.Context, cfg IPSLAConfig) slaResult

// SLAStatus is one operation in "show ip sla statistics".
type SLAStatus struct {
	ID        int       `json:"id"`
	Type      string    `json:"type"`
	Target    string    `json:"target"`
	VRF       string    `json:"vrf,omitempty"`
	State     string    `json:"state"` // pending, active, finished
	LatestRTT int64     `json:"latest_rtt_ms"`
	Code      string    `json:"latest_code"`
	Detail    string    `json:"latest_detail,omitempty"`
	Start     time.Time `json:"latest_start,omitzero"`
	Successes uint64    `json:"successes"`
	Failures  uint64    `json:"failures"`
	Frequency int       `json:"frequency"`
	Timeout   int       `json:"timeout_ms"`
	Threshold int       `json:"threshold_ms"`
	// LifeLeft is seconds left, -1 forever.
	LifeLeft int64 `json:"life_left"`

	Tag     string     `json:"tag,omitempty"`
	Port    int        `json:"port,omitempty"`
	Latest  *SLAJitter `json:"latest,omitempty"` // of the last operation: packets, jitter, loss
	Path    []SLAHop   `json:"path,omitempty"`   // path-echo: the last operation's hops
	Changes int        `json:"changes"`          // how often the return code changed
	RTT     SLAAgg     `json:"rtt_us"`           // over the last operation's packets
}

// TrackStatus is one object in "show track".
type TrackStatus struct {
	TrackConfig
	Up         bool      `json:"up"`
	Changes    int       `json:"changes"`
	LastChange time.Time `json:"last_change,omitzero"`
	// Pending is the state a delay is holding back, and when it will be reported.
	Pending   string    `json:"pending,omitempty"`
	PendingAt time.Time `json:"pending_at,omitzero"`
	// For ip-sla tracks: the operation's latest result.
	SLACode string `json:"sla_code,omitempty"`
	SLARTT  int64  `json:"sla_rtt_ms,omitempty"`
	// TrackedBy names the clients.
	TrackedBy []string `json:"tracked_by,omitempty"`
}

type slaOp struct {
	cfg     IPSLAConfig
	st      SLAStatus
	cancel  func()
	done    chan struct{}
	started time.Time // when the operation went active
	// results since the history last read them, and what it read then (history_collect.go)
	hist slaHist
	held slaReading
	keep slaKeep // hourly statistics and history (sla_stats.go)
}

type trackObj struct {
	cfg        TrackConfig
	up         bool // the state clients see
	unknown    bool // the kernel has not said yet what it watches: up says nothing
	changes    int
	lastChange time.Time
	pending    bool      // a change against up is being held back
	pendSince  time.Time // since when the raw state differs from up
	slaCode    string
	slaRTT     time.Duration
}

type trackSub struct {
	id  int
	who string
	cb  func(up bool)
}

type trackEvent struct {
	sub *trackSub
	up  bool
}

// Tracker runs the "ip sla" operations and the "track" objects.
type Tracker struct {
	mu sync.Mutex
	// evalMu orders Evaluate calls: each reads links and routes before taking mu, so
	// two at once (the poller and a probe result) could otherwise apply an older
	// reading after a newer one and report a spurious down and up.
	evalMu sync.Mutex
	ctx    context.Context
	slas   map[int]*slaOp
	tracks map[int]*trackObj
	subs   []*trackSub

	// what the objects watch; tests replace them
	prober slaProber
	link   func(name string) (exists, up bool)
	links  late[string, bool] // its answers: a slow kernel holds up no other object (late.go)
	rib    func(vrf string) *MainRIB
	now    func() time.Time

	qmu   sync.Mutex
	queue []trackEvent
	qsig  chan struct{}
	kick  chan struct{}
	log   *slog.Logger

	react slaReact // reactions and triggers (sla_react.go)
}

// trackPoll is how often interface and route objects and the delays are looked at.
var trackPoll = time.Second

func newTracker(ctx context.Context, rib func(vrf string) *MainRIB) *Tracker {
	t := &Tracker{ctx: ctx, slas: map[int]*slaOp{}, tracks: map[int]*trackObj{},
		prober: runSLAProbe, link: linkOperUp, rib: rib, now: time.Now,
		qsig: make(chan struct{}, 1), kick: make(chan struct{}, 1), log: slog.With("proto", "track")}
	go t.dispatch()
	go t.poll()
	return t
}

// dispatch hands state changes to subscribers, in order, without t.mu held.
func (t *Tracker) dispatch() {
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-t.qsig:
		}
		for {
			t.qmu.Lock()
			q := t.queue
			t.queue = nil
			t.qmu.Unlock()
			if len(q) == 0 {
				break
			}
			for _, ev := range q {
				func() {
					defer recoverInput("track subscriber "+ev.sub.who, nil)
					ev.sub.cb(ev.up)
				}()
			}
		}
	}
}

func (t *Tracker) poll() {
	tk := time.NewTicker(trackPoll)
	defer tk.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-tk.C:
		case <-t.kick:
		}
		t.Evaluate()
	}
}

// Subscribe calls cb with every change of track id's state, from the dispatcher
// goroutine. who names the client in "show track". The callback is not called
// for the state at the time of subscribing: read it with Up. A track that is not
// configured is down; one that is removed while up reports down.
func (t *Tracker) Subscribe(id int, who string, cb func(up bool)) (cancel func()) {
	s := &trackSub{id: id, who: who, cb: cb}
	t.mu.Lock()
	t.subs = append(t.subs, s)
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		t.subs = slices.DeleteFunc(t.subs, func(x *trackSub) bool { return x == s })
		t.mu.Unlock()
	}
}

// Up reports the state of a track object; one that is not configured is down.
func (t *Tracker) Up(id int) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	o := t.tracks[id]
	return o != nil && o.up
}

// Down reports whether track id is known to be down: not when nothing has been measured yet.
func (t *Tracker) Down(id int) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	o := t.tracks[id]
	return o != nil && !o.up && !o.unknown && !o.pending && (o.cfg.Type != "ip-sla" || o.slaCode != "" && o.slaCode != slaUnknown)
}

// Configured reports whether track id exists.
func (t *Tracker) Configured(id int) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tracks[id] != nil
}

// emit queues a change for the subscribers of id. Caller holds t.mu.
func (t *Tracker) emit(id int, up bool) {
	var evs []trackEvent
	for _, s := range t.subs {
		if s.id == id {
			evs = append(evs, trackEvent{s, up})
		}
	}
	if len(evs) == 0 {
		return
	}
	t.qmu.Lock()
	t.queue = append(t.queue, evs...)
	t.qmu.Unlock()
	select {
	case t.qsig <- struct{}{}:
	default:
	}
}

// Configure replaces the operations and objects. An operation or object whose
// configuration did not change keeps running with its state and statistics.
func (t *Tracker) Configure(slas []IPSLAConfig, tracks []TrackConfig) {
	t.mu.Lock()
	var stops []*slaOp
	want := map[int]IPSLAConfig{}
	for _, s := range slas {
		want[s.ID] = s
	}
	for id, op := range t.slas {
		if w, ok := want[id]; !ok || !jsonEqual(w, op.cfg) {
			stops = append(stops, op)
			delete(t.slas, id)
			t.react.forget(id)
		}
	}
	for _, s := range slas {
		if t.slas[s.ID] == nil {
			t.slas[s.ID] = t.newOp(s)
		}
	}
	wantT := map[int]TrackConfig{}
	for _, c := range tracks {
		wantT[c.ID] = c
	}
	for id, o := range t.tracks {
		if w, ok := wantT[id]; !ok || !jsonEqual(w, o.cfg) {
			if o.up && !ok {
				t.emit(id, false)
			}
			if ok && sameTrackSource(w, o.cfg) {
				o.cfg = w // only the delays changed: keep the state
				continue
			}
			delete(t.tracks, id)
			if ok && o.up {
				// a new definition starts down like any new object; say so
				t.emit(id, false)
			}
		}
	}
	for _, c := range tracks {
		if t.tracks[c.ID] == nil {
			t.tracks[c.ID] = &trackObj{cfg: c}
		}
	}
	t.mu.Unlock()
	for _, op := range stops {
		op.stop()
	}
	t.mu.Lock()
	for _, op := range t.slas {
		if op.cancel == nil {
			t.startOp(op)
		}
	}
	t.mu.Unlock()
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

// sameTrackSource: the two definitions watch the same thing, the delays aside.
func sameTrackSource(a, b TrackConfig) bool {
	a.DelayUp, a.DelayDown, b.DelayUp, b.DelayDown = 0, 0, 0, 0
	return jsonEqual(a, b)
}

func (t *Tracker) newOp(s IPSLAConfig) *slaOp {
	op := &slaOp{cfg: s}
	op.st = SLAStatus{ID: s.ID, Type: s.Type, Target: s.target(), VRF: s.VRF, Tag: s.Tag, Port: s.Port, State: "pending", Code: slaUnknown,
		Frequency: int(s.frequency().Seconds()), Timeout: int(s.timeout().Milliseconds()), Threshold: int(s.threshold().Milliseconds())}
	return op
}

// startOp launches an operation's goroutine if its schedule starts it. Caller holds t.mu.
func (t *Tracker) startOp(op *slaOp) {
	sc := op.cfg.Schedule
	if sc == nil || sc.Start == "" || sc.Start == "pending" {
		op.cancel = func() {}
		return
	}
	ctx, cancel := context.WithCancel(t.ctx)
	op.cancel, op.done = cancel, make(chan struct{})
	delay := time.Duration(0)
	if sc.Start == "after" {
		delay = time.Duration(sc.StartAfter) * time.Second
	}
	go t.runOp(ctx, op, delay)
}

func (op *slaOp) stop() {
	if op.cancel != nil {
		op.cancel()
	}
	if op.done != nil {
		<-op.done
	}
}

func (t *Tracker) runOp(ctx context.Context, op *slaOp, delay time.Duration) {
	defer close(op.done)
	defer recoverInput(fmt.Sprintf("ip sla %d", op.cfg.ID), nil)
	if delay > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
	t.mu.Lock()
	op.started = t.now()
	op.st.State = "active"
	t.mu.Unlock()
	life := op.cfg.life()
	var end <-chan time.Time
	if life > 0 {
		lt := time.NewTimer(life)
		defer lt.Stop()
		end = lt.C
	}
	tk := time.NewTicker(op.cfg.frequency())
	defer tk.Stop()
	for {
		start := t.now()
		pctx, cancel := context.WithTimeout(ctx, op.cfg.probeTime())
		res := t.prober(pctx, op.cfg)
		cancel()
		if ctx.Err() != nil {
			return
		}
		t.record(op, start, res)
		select {
		case <-ctx.Done():
			return
		case <-end:
			t.mu.Lock()
			op.st.State = "finished"
			t.mu.Unlock()
			return
		case <-tk.C:
		}
	}
}

// record stores one probe's result and re-evaluates the objects at once.
func (t *Tracker) record(op *slaOp, start time.Time, res slaResult) {
	if res.code == slaOK && res.rtt > op.cfg.threshold() {
		res.code = slaOverThreshold
	}
	t.mu.Lock()
	if t.slas[op.cfg.ID] != op {
		t.mu.Unlock()
		return // replaced meanwhile
	}
	prev := op.st.Code
	op.st.Start, op.st.Code, op.st.Detail = start, res.code, res.err
	op.st.LatestRTT = res.rtt.Milliseconds()
	if res.code == slaOK || res.code == slaOverThreshold {
		op.st.Successes++
	} else {
		op.st.Failures++
	}
	op.hist.add(res)
	op.note(start, res)
	if prev != res.code {
		op.st.Changes++
	}
	fired := t.reactLocked(op, res)
	t.mu.Unlock()
	t.fire(fired)
	if prev != res.code {
		t.log.Info("ip sla return code changed", "sla", op.cfg.ID, "target", op.cfg.target(), "code", res.code, "detail", res.err)
	}
	t.Evaluate()
}

// Evaluate looks at every object again and reports the changes that are due.
func (t *Tracker) Evaluate() {
	t.evalMu.Lock()
	defer t.evalMu.Unlock()
	// read the links and RIBs before taking t.mu: they take their own locks
	t.mu.Lock()
	var ifs []string
	var routes, cfms []TrackConfig
	for _, o := range t.tracks {
		switch o.cfg.Type {
		case "interface":
			ifs = append(ifs, o.cfg.Interface)
		case "ip-route":
			routes = append(routes, o.cfg)
		case "ethernet-cfm":
			cfms = append(cfms, o.cfg)
		}
	}
	link := t.link
	t.mu.Unlock()
	t.links.forget(func(n string) bool { return slices.Contains(ifs, n) }, func(bool) {})
	linkUp := map[string]bool{}
	for _, n := range ifs {
		up, ok := t.links.ask(n, func() bool { _, up := link(n); return up })
		if ok {
			linkUp[n] = up
		}
	}
	routeUp := map[int]bool{}
	for _, c := range routes {
		routeUp[c.ID] = t.routeReachable(c)
	}
	cfmUp := map[int]bool{}
	for _, c := range cfms {
		cfmUp[c.ID] = cfmRT.trackUp(c)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	ids := make([]int, 0, len(t.tracks))
	for id := range t.tracks {
		ids = append(ids, id)
	}
	// lists after their members: the members' new states count at once
	done := map[int]bool{}
	var eval func(id int)
	eval = func(id int) {
		if done[id] {
			return
		}
		done[id] = true
		o := t.tracks[id]
		if o == nil {
			return
		}
		var raw bool
		o.unknown = false
		switch o.cfg.Type {
		case "ip-sla":
			o.slaCode, o.slaRTT = slaUnknown, 0
			if op := t.slas[o.cfg.SLA]; op != nil {
				o.slaCode, o.slaRTT = op.st.Code, time.Duration(op.st.LatestRTT)*time.Millisecond
			}
			raw = o.slaCode == slaOK || o.slaCode == slaOverThreshold && o.cfg.SLAMode != "state"
		case "interface":
			known := false
			if raw, known = linkUp[o.cfg.Interface]; !known {
				raw, o.unknown = o.up, true
			}
		case "ip-route":
			raw = routeUp[id]
		case "ethernet-cfm":
			raw = cfmUp[id]
		case "list":
			raw = o.cfg.ListOp == "and"
			for _, m := range o.cfg.Objects {
				eval(m.ID)
				v := false
				if mo := t.tracks[m.ID]; mo != nil {
					if mo.unknown {
						o.unknown = true
						continue
					}
					v = mo.up
				}
				if m.Not {
					v = !v
				}
				if o.cfg.ListOp == "and" {
					raw = raw && v
				} else {
					raw = raw || v
				}
			}
			if o.unknown = o.unknown && raw == (o.cfg.ListOp == "and"); o.unknown {
				raw = o.up // the others do not decide it, and "not" would make up of this one
			}
		}
		t.step(id, o, raw, now)
	}
	sort.Ints(ids)
	for _, id := range ids {
		eval(id)
	}
}

// step moves an object toward raw, honouring its delays. Caller holds t.mu.
func (t *Tracker) step(id int, o *trackObj, raw bool, now time.Time) {
	if raw == o.up {
		o.pending = false
		return
	}
	if !o.pending {
		o.pending, o.pendSince = true, now
	}
	delay := o.cfg.DelayDown
	if raw {
		delay = o.cfg.DelayUp
	}
	if now.Sub(o.pendSince) < time.Duration(delay)*time.Second {
		return
	}
	o.up, o.pending = raw, false
	o.changes++
	o.lastChange = now
	state := "down"
	if raw {
		state = "up"
	}
	t.log.Info("track state changed", "track", id, "state", state)
	t.emit(id, raw)
}

// routeReachable: the VRF's RIB has a selected route that covers the prefix and
// forwards (a Null0, unreachable or prohibit route does not count).
func (t *Tracker) routeReachable(c TrackConfig) bool {
	if t.rib == nil {
		return false
	}
	m := t.rib(c.VRF)
	if m == nil {
		return false
	}
	p, err := netip.ParsePrefix(c.Route)
	if err != nil {
		return false
	}
	r, ok := m.covering(p.Masked())
	return ok && r.Type == "" && r.Proto != ""
}

// Status reports every operation, sorted by number.
func (t *Tracker) SLAStatus() []SLAStatus {
	if t == nil {
		return []SLAStatus{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	out := []SLAStatus{}
	for _, op := range t.slas {
		st := op.st
		st.LifeLeft = -1
		if sc := op.cfg.Schedule; sc != nil && sc.Life > 0 {
			st.LifeLeft = int64(sc.Life)
			if !op.started.IsZero() {
				st.LifeLeft = max(0, int64(sc.Life)-int64(now.Sub(op.started).Seconds()))
			}
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// TrackStatus reports every object, sorted by number.
func (t *Tracker) TrackStatus() []TrackStatus {
	if t == nil {
		return []TrackStatus{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []TrackStatus{}
	for id, o := range t.tracks {
		st := TrackStatus{TrackConfig: o.cfg, Up: o.up, Changes: o.changes, LastChange: o.lastChange}
		if o.pending {
			st.Pending = "down"
			d := o.cfg.DelayDown
			if !o.up {
				st.Pending, d = "up", o.cfg.DelayUp
			}
			st.PendingAt = o.pendSince.Add(time.Duration(d) * time.Second)
		}
		if o.cfg.Type == "ip-sla" {
			st.SLACode, st.SLARTT = o.slaCode, o.slaRTT.Milliseconds()
		}
		for _, s := range t.subs {
			if s.id == id {
				st.TrackedBy = append(st.TrackedBy, s.who)
			}
		}
		sort.Strings(st.TrackedBy)
		st.TrackedBy = slices.Compact(st.TrackedBy)
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Close stops every operation.
func (t *Tracker) Close() {
	t.Configure(nil, nil)
}

// covering returns the most specific selected route that covers all of p.
func (m *MainRIB) covering(p netip.Prefix) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fam := 0
	if p.Addr().Is6() {
		fam = 1
	}
	for bits := p.Bits(); bits >= 0; bits-- {
		if m.nlen[fam][bits] == 0 {
			continue
		}
		q, err := p.Addr().Prefix(bits)
		if err != nil {
			continue
		}
		if e := m.table[q]; e != nil && e.sel != nil {
			if e.sel.Proto == protoPPPoE && p.Bits() != 0 && e.carrier == nil {
				continue // counts for "ip route 0.0.0.0/0" only (pppoe_route.go)
			}
			return *e.sel, true
		}
	}
	return Route{}, false
}
