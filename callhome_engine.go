package main

// The alert engine (docs/monitoring.md#alerts). It turns readings of the router's
// state (callhome_collect.go) into few messages:
//
//   - a problem is reported once it has lasted hold-time, with the time it started,
//     and its end once that has lasted as long;
//   - something that keeps going down and up is one problem ("flapping"), and each
//     further report waits twice as long for quiet, up to 30 minutes, until an hour has
//     passed without a problem;
//   - alerts wait group-delay for others and leave in one message per destination, and
//     what exceeds the rate limit goes into the next message: nothing is lost by it;
//   - a destination that cannot be reached keeps its alerts, up to chMaxQueue, and is
//     tried again until it can: an outage of the uplink is reported when it is over.
//
// tick does all of that with the time and the reading it is given, so the tests run it
// without waiting. Only the deliveries run beside it.

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AlertEvent is one alert, as the history shows it and a webhook gets it.
type AlertEvent struct {
	ID       string    `json:"id"`
	Group    string    `json:"group"`
	Object   string    `json:"object"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"` // problem, recovered or event
	Time     time.Time `json:"time"`   // when it happened, not when it was sent
	Since    time.Time `json:"since,omitzero"`
	Duration int64     `json:"duration_seconds,omitempty"` // recovered: how long it lasted
	Count    int       `json:"count,omitempty"`            // how often it happened, if more than once
	Text     string    `json:"text"`
	VRF      string    `json:"vrf,omitempty"`
	Iface    string    `json:"interface,omitempty"`

	sev int
}

const (
	chProblem   = "problem"
	chRecovered = "recovered"
	chEvent     = "event"

	chMaxQueue   = 200             // alerts kept for one destination
	chMaxBatch   = 50              // alerts in one message
	chMaxStates  = 4096            // conditions followed
	chNeverGood  = 2 * time.Minute // a new or booting neighbor gets this long to come up
	chFlapWindow = 10 * time.Minute
	chFlapCount  = 5
	chMaxQuiet   = 30 * time.Minute
	chRetryMin   = 10 * time.Second
	chRetryMax   = 5 * time.Minute
	chGiveUp     = 5 // refusals (not failures to connect) before a message is dropped
	chHistory    = 200
	chBurst      = 10
)

// chState follows one condition.
type chState struct {
	c     chCond
	bad   bool
	good  bool      // has been good
	since time.Time // of bad or good
	downs []time.Time
	// reported problem
	firing  bool
	sev     int
	started time.Time
	count   int
	level   int // reports without an hour of quiet between them
}

// chPoint is something that happened, reported by the code that did it.
type chPoint struct {
	Group, Object, VRF, Interface string
	Severity                      int
	Text                          string
	at                            time.Time
}

// chRepeat holds back repetitions of the same point event.
type chRepeat struct {
	last    chPoint
	first   time.Time // of the ones held back
	count   int
	next    time.Time
	level   int
	touched time.Time
}

// chReceiver is one destination of a profile: its webhook or its e-mail addresses.
type chReceiver struct {
	profile, kind string
	q             []AlertEvent
	first         time.Time // when the oldest alert of the queue was queued
	lost          int       // dropped from a full queue since the last message
	tokens        float64
	refilled      time.Time
	busy          bool
	attempts      int
	refusals      int
	next          time.Time
	rec           *AlertDelivery // the message being tried
	st            AlertReceiverStatus
}

// AlertDelivery is a message in the delivery history.
type AlertDelivery struct {
	Time     time.Time `json:"time"` // first attempt
	Done     time.Time `json:"done,omitzero"`
	Profile  string    `json:"profile"`
	Type     string    `json:"type"` // http or email
	Alerts   int       `json:"alerts"`
	Oldest   time.Time `json:"oldest_alert"`
	Subject  string    `json:"subject"`
	Attempts int       `json:"attempts"`
	Result   string    `json:"result"` // sent, retrying, failed
	Error    string    `json:"error,omitempty"`
}

// AlertReceiverStatus is a destination in "show call-home".
type AlertReceiverStatus struct {
	Profile     string    `json:"profile"`
	Type        string    `json:"type"`
	Destination string    `json:"destination"` // without the secret part
	Queued      int       `json:"queued"`
	Sent        uint64    `json:"messages_sent"`
	Alerts      uint64    `json:"alerts_sent"`
	Failures    uint64    `json:"failed_attempts"`
	GivenUp     uint64    `json:"messages_given_up"`
	Dropped     uint64    `json:"alerts_dropped"`
	LastSent    time.Time `json:"last_sent,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
	NextTry     time.Time `json:"next_try,omitzero"`
}

type chEngine struct {
	mu         sync.Mutex
	cfg        *CallHomeConfig
	host       string
	states     map[string]*chState
	repeats    map[string]*chRepeat
	recvs      map[string]*chReceiver
	events     []AlertEvent
	deliveries []*AlertDelivery
	seq        int
	epoch      string
	limited    uint64 // messages the rate limit held back

	points chan chPoint
	on     atomic.Bool
	log    atomic.Pointer[[]*regexp.Regexp]
	// send delivers one message; tests replace it
	send func(ctx context.Context, m chMessage) error
	// spawn runs a delivery beside the engine (e.mu is held); tests collect them
	spawn func(func())
	now   func() time.Time
	ctx   context.Context
}

func newCHEngine() *chEngine {
	return &chEngine{states: map[string]*chState{}, repeats: map[string]*chRepeat{}, recvs: map[string]*chReceiver{},
		points: make(chan chPoint, 256), send: chSend, spawn: func(f func()) { go f() }, ctx: context.Background(), now: time.Now,
		epoch: strconv.FormatInt(time.Now().Unix(), 36)}
}

var callHome = newCHEngine()

// chSelf marks the engine's own log lines, which never become alerts.
const chSelf = "call-home:"

// configure takes a configuration (nil: none). Destinations that stay keep their queue
// and statistics, conditions their state.
func (e *chEngine) configure(k *CallHomeConfig, host string, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if k == nil {
		e.on.Store(false)
		e.log.Store(nil)
		e.cfg = nil
		clear(e.states)
		clear(e.repeats)
		clear(e.recvs)
		e.events, e.deliveries = nil, nil
		for len(e.points) > 0 {
			<-e.points
		}
		return
	}
	e.cfg, e.host = k, host
	want := map[string]bool{}
	var res []*regexp.Regexp
	for i := range k.Profiles {
		p := &k.Profiles[i]
		if p.Inactive {
			continue
		}
		if s := p.subscription("syslog"); s != nil {
			if re, err := regexp.Compile(s.Pattern); err == nil {
				res = append(res, re)
			}
		}
		add := func(kind, dest string) {
			key := p.Name + "/" + kind
			want[key] = true
			rv := e.recvs[key]
			if rv == nil {
				rv = &chReceiver{profile: p.Name, kind: kind, tokens: chBurst, refilled: now}
				rv.st = AlertReceiverStatus{Profile: p.Name, Type: kind}
				e.recvs[key] = rv
			}
			rv.st.Destination = dest
			rv.next, rv.refusals = time.Time{}, 0 // the change may be what was missing
		}
		if p.webhook() {
			add("http", p.HTTP.Server)
		}
		if len(p.Email) > 0 {
			add("email", strings.Join(p.Email, ", "))
		}
	}
	for key := range e.recvs {
		if !want[key] {
			delete(e.recvs, key)
		}
	}
	if len(res) > 0 {
		e.log.Store(&res)
	} else {
		e.log.Store(nil)
	}
	e.on.Store(true)
}

// note reports something that happened. It never blocks and may be called with locks
// held; without call-home it does nothing.
func (e *chEngine) note(p chPoint) {
	if !e.on.Load() {
		return
	}
	p.at = e.now()
	select {
	case e.points <- p:
	default: // hundreds of events within a second: the first ones tell the story
	}
}

// tapLog sees every log line the hub writes, with the hub's lock held (syslog.go).
func (e *chEngine) tapLog(lvl slog.Level, line string) {
	res := e.log.Load()
	if res == nil {
		return
	}
	msg := eemLineMsg(line)
	name := msg
	if v, ok := strings.CutPrefix(msg, `msg="`); ok {
		name, _, _ = strings.Cut(v, `"`)
	} else if v, ok := strings.CutPrefix(msg, "msg="); ok {
		name, _, _ = strings.Cut(v, " ")
	}
	if strings.HasPrefix(name, chSelf) {
		return
	}
	if slices.ContainsFunc(*res, func(re *regexp.Regexp) bool { return re.MatchString(msg) }) {
		e.note(chPoint{Group: "syslog", Object: chClip(name), Severity: severityOf(lvl), Text: chClip(msg)})
	}
}

// chQuiet is how long to wait for quiet after n reports without an hour of quiet
// between them.
func chQuiet(hold time.Duration, n int) time.Duration {
	if n <= 1 {
		return hold
	}
	return min(max(hold, chRetryMin)<<min(n-1, 12), max(chMaxQuiet, hold))
}

func chRecent(ts []time.Time, now time.Time, d time.Duration) []time.Time {
	return slices.DeleteFunc(ts, func(t time.Time) bool { return now.Sub(t) > d })
}

// tick advances the engine to now with a reading of the state (ok false: none could be
// taken).
func (e *chEngine) tick(now time.Time, s chSnapshot, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil {
		return
	}
	if ok {
		e.observe(now, s)
	}
	for len(e.points) > 0 {
		e.happened(now, <-e.points)
	}
	e.repeated(now)
	e.pump(now)
}

func (e *chEngine) observe(now time.Time, s chSnapshot) {
	seen := map[string]bool{}
	for _, c := range s.Conds {
		if e.cfg.excluded(c.Group, c.Object) {
			continue
		}
		key := c.Group + " " + c.Object
		seen[key] = true
		st := e.states[key]
		if st == nil {
			if c.Discovered && c.Bad || len(e.states) >= chMaxStates {
				continue // never seen up: an unused port, a neighbor that is still coming up
			}
			st = &chState{bad: c.Bad, since: now}
			e.states[key] = st
		} else if n := st.missed(c); n > 0 {
			st.count += n
			for range min(n, chFlapCount) {
				st.downs = append(st.downs, now)
			}
			if !c.Bad {
				st.since = now
			}
		}
		e.step(now, st, c)
	}
	for key, st := range e.states {
		if seen[key] {
			continue
		}
		if e.cfg.excluded(st.c.Group, st.c.Object) {
			delete(e.states, key)
			continue
		}
		if st.c.Discovered && s.Scopes[st.c.Scope] {
			c := st.c // it was there, and what it was found in still is
			c.Bad, c.Problem = true, c.Gone
			e.step(now, st, c)
			continue
		}
		if st.firing {
			e.emit(AlertEvent{Group: st.c.Group, Object: st.c.Object, sev: st.sev, Status: chRecovered, Time: now, Since: st.started,
				Duration: int64(now.Sub(st.started).Seconds()), Count: st.count, VRF: st.c.VRF, Iface: st.c.Interface,
				Text: "No longer watched (shut down or removed from the configuration): " + st.c.Problem}, now)
		}
		delete(e.states, key)
	}
}

// missed is how often the condition was bad and good again since the last reading.
func (st *chState) missed(c chCond) int {
	if c.Downs > st.c.Downs {
		n := c.Downs - st.c.Downs
		if c.Bad && !st.bad {
			n-- // step counts the one that is seen
		}
		return n
	}
	if !c.Bad && !st.bad && c.Epoch != st.c.Epoch {
		return 1
	}
	return 0
}

// step takes the current reading of a condition.
func (e *chEngine) step(now time.Time, st *chState, c chCond) {
	if c.Bad != st.bad {
		st.bad, st.since = c.Bad, now
		if c.Bad {
			st.downs = append(st.downs, now)
			st.count++
		}
	} else if c.Bad && st.count == 0 {
		st.count = 1
	}
	st.c = c
	st.good = st.good || !c.Bad
	st.downs = chRecent(st.downs, now, chFlapWindow)
	if !st.firing && !st.bad && now.Sub(st.since) > time.Hour {
		st.level = 0
	}
	hold := e.cfg.hold()
	ev := AlertEvent{Group: c.Group, Object: c.Object, sev: c.Severity, VRF: c.VRF, Iface: c.Interface}
	switch {
	case !st.firing && st.bad:
		wait := hold
		if !st.good && slices.Contains([]string{"bgp", "wan", "track"}, c.Group) {
			wait = max(hold, chNeverGood) // it may still be coming up
		}
		if now.Sub(st.since) < wait && len(st.downs) < chFlapCount {
			return
		}
		ev.Text = c.Problem
	case !st.firing && len(st.downs) >= chFlapCount: // up at the moment
	case !st.firing:
		if len(st.downs) == 0 {
			st.count = 0 // what is over long ago does not count for the next problem
		}
		return
	case st.bad && c.Severity < st.sev: // it got worse
		st.sev = c.Severity
		ev.Status, ev.Time, ev.Text, ev.Count = chProblem, now, c.Problem, st.count
		e.emit(ev, now)
		return
	case !st.bad && now.Sub(st.since) >= chQuiet(hold, st.level):
		st.firing = false
		ev.sev, ev.Status, ev.Time, ev.Since, ev.Count = st.sev, chRecovered, st.since, st.started, st.count
		ev.Duration = max(int64(st.since.Sub(st.started).Seconds()), 0)
		ev.Text = c.Good + ", after " + chDuration(st.since.Sub(st.started))
		if st.count > 1 {
			ev.Text += fmt.Sprintf(" and %d interruptions", st.count)
		}
		st.count, st.downs = 0, nil
		e.emit(ev, now)
		return
	default:
		return
	}
	// a new problem
	st.firing, st.sev, st.started = true, c.Severity, st.since
	if len(st.downs) >= chFlapCount {
		st.started = st.downs[0]
		what := c.Problem
		if !st.bad {
			what = c.Good
		}
		ev.Text = fmt.Sprintf("Flapping, down %d times in %d minutes; now: %s", len(st.downs), int(chFlapWindow.Minutes()), what)
	}
	st.level++
	ev.Status, ev.Time, ev.Count = chProblem, st.started, st.count
	e.emit(ev, now)
}

func chDuration(d time.Duration) string {
	d = max(d, 0).Round(time.Second)
	if d >= 24*time.Hour {
		return fmt.Sprintf("%dd%dh", d/(24*time.Hour), d%(24*time.Hour)/time.Hour)
	}
	return d.String()
}

// happened takes a point event: the first is reported at once, repetitions are
// gathered.
func (e *chEngine) happened(now time.Time, p chPoint) {
	if e.cfg.excluded(p.Group, p.Object) {
		return
	}
	key := p.Group + " " + p.Object
	r := e.repeats[key]
	if r == nil {
		if len(e.repeats) >= chMaxStates {
			return
		}
		r = &chRepeat{}
		e.repeats[key] = r
	}
	if r.count == 0 {
		r.first = p.at
	}
	r.last, r.touched = p, now
	r.count++
}

func (e *chEngine) repeated(now time.Time) {
	for _, key := range sortedKeys(e.repeats) {
		r := e.repeats[key]
		if r.count == 0 {
			if now.Sub(r.touched) > time.Hour {
				delete(e.repeats, key)
			}
			continue
		}
		if now.Before(r.next) {
			continue
		}
		p := r.last
		ev := AlertEvent{Group: p.Group, Object: p.Object, sev: p.Severity, Status: chEvent, Time: p.at, Text: p.Text, VRF: p.VRF, Iface: p.Interface}
		if r.count > 1 {
			ev.Count, ev.Since = r.count, r.first
			ev.Text += fmt.Sprintf(" (the last of %d such events since %s)", r.count, r.first.In(sysLocation()).Format("15:04:05"))
		}
		r.level++
		r.next = now.Add(chQuiet(max(e.cfg.hold(), chRetryMin), r.level))
		r.count = 0
		e.emit(ev, now)
	}
}

// emit records an alert and queues it for the profiles that subscribed to it.
func (e *chEngine) emit(ev AlertEvent, now time.Time) {
	e.seq++
	ev.ID, ev.Severity = e.epoch+"-"+strconv.Itoa(e.seq), logLevels[ev.sev]
	if ev.Count == 1 {
		ev.Count = 0
	}
	e.events = append(e.events, ev)
	if len(e.events) > chHistory {
		e.events = slices.Delete(e.events, 0, len(e.events)-chHistory)
	}
	for i := range e.cfg.Profiles {
		p := &e.cfg.Profiles[i]
		s := p.subscription(ev.Group)
		if p.Inactive || s == nil || ev.sev > s.severity() {
			continue
		}
		if s.Pattern != "" {
			if re, err := regexp.Compile(s.Pattern); err != nil || !re.MatchString(ev.Text) {
				continue
			}
		}
		for _, kind := range []string{"http", "email"} {
			if rv := e.recvs[p.Name+"/"+kind]; rv != nil {
				rv.queue(ev, now)
			}
		}
	}
	// the way out may be back: do not sit out the rest of a long pause
	if ev.Status == chRecovered && slices.Contains([]string{"wan", "interface", "bgp", "igp", "track"}, ev.Group) {
		for _, rv := range e.recvs {
			if soon := now.Add(5 * time.Second); rv.attempts > 0 && rv.next.After(soon) {
				rv.next = soon
			}
		}
	}
}

func (rv *chReceiver) queue(ev AlertEvent, now time.Time) {
	if len(rv.q) == 0 {
		rv.first = now
	}
	rv.q = append(rv.q, ev)
	rv.trim()
}

// trim drops the oldest alerts beyond the bound and counts them; the next message
// says so.
func (rv *chReceiver) trim() {
	if n := len(rv.q) - chMaxQueue; n > 0 {
		rv.q = slices.Delete(rv.q, 0, n)
		rv.lost += n
		rv.st.Dropped += uint64(n)
	}
}

// pump starts the deliveries that are due.
func (e *chEngine) pump(now time.Time) {
	rate := float64(orInt(e.cfg.RateLimit, chDefaultRate))
	for _, key := range sortedKeys(e.recvs) {
		rv := e.recvs[key]
		rv.tokens = min(rv.tokens+now.Sub(rv.refilled).Hours()*rate, min(rate, chBurst))
		rv.refilled = now
		if rv.busy || len(rv.q) == 0 || now.Before(rv.next) {
			continue
		}
		if rv.attempts == 0 {
			if now.Sub(rv.first) < e.cfg.groupDelay() {
				continue
			}
			if rv.tokens < 1 {
				e.limited++
				rv.next = now.Add(time.Duration((1 - rv.tokens) / rate * float64(time.Hour)))
				continue
			}
			rv.tokens--
		}
		i := slices.IndexFunc(e.cfg.Profiles, func(p CHProfile) bool { return p.Name == rv.profile })
		if i < 0 {
			continue
		}
		n := min(len(rv.q), chMaxBatch)
		batch := slices.Clone(rv.q[:n])
		rv.q = slices.Delete(rv.q, 0, n)
		rv.busy = true
		rv.attempts++
		m := chMessage{Cfg: e.cfg, Profile: e.cfg.Profiles[i], Kind: rv.kind, Host: e.host, Alerts: batch, Lost: rv.lost, Now: now}
		if rv.rec == nil {
			rv.rec = &AlertDelivery{Time: now, Profile: rv.profile, Type: rv.kind}
			e.deliveries = append(e.deliveries, rv.rec)
			if len(e.deliveries) > chHistory {
				e.deliveries = slices.Delete(e.deliveries, 0, len(e.deliveries)-chHistory)
			}
		}
		rv.rec.Alerts, rv.rec.Oldest, rv.rec.Subject = n, batch[0].Time, m.subject()
		rv.rec.Attempts, rv.rec.Result = rv.attempts, "sending"
		ctx, send := e.ctx, e.send
		e.spawn(func() {
			cctx, cancel := context.WithTimeout(ctx, chSendTimeout)
			defer cancel()
			err := send(cctx, m)
			e.done(key, rv, batch, m.Lost, err)
		})
	}
}

// done takes the result of a delivery.
func (e *chEngine) done(key string, rv *chReceiver, batch []AlertEvent, lost int, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	rv.busy = false
	if e.recvs[key] != rv || rv.rec == nil {
		return // removed meanwhile
	}
	rec := rv.rec
	if err == nil {
		if rv.attempts > 1 {
			slog.Info(chSelf+" destination reachable again", "profile", rv.profile, "type", rv.kind, "attempts", rv.attempts, "alerts", len(batch))
		}
		rec.Done, rec.Result, rec.Error = now, "sent", ""
		rv.rec, rv.attempts, rv.refusals, rv.next = nil, 0, 0, time.Time{}
		rv.first = now // alerts that came meanwhile wait for company again
		rv.lost -= lost
		rv.st.Sent++
		rv.st.Alerts += uint64(len(batch))
		rv.st.LastSent = now
		return
	}
	msg := chClip(err.Error())
	rv.st.Failures++
	rv.st.LastError, rv.st.LastErrorAt = msg, now
	rec.Error = msg
	refused, retryAfter := chRefusal(err)
	if refused {
		rv.refusals++
	}
	if rv.refusals >= chGiveUp {
		slog.Warn(chSelf+" destination refuses the message, dropped", "profile", rv.profile, "type", rv.kind, "err", msg, "alerts", len(batch))
		rec.Done, rec.Result = now, "failed"
		rv.rec, rv.attempts, rv.refusals, rv.next, rv.first = nil, 0, 0, time.Time{}, now
		rv.st.GivenUp++
		return
	}
	if rv.attempts == 1 && e.ctx.Err() == nil {
		slog.Warn(chSelf+" delivery failed, trying again", "profile", rv.profile, "type", rv.kind, "err", msg)
	}
	rec.Result = "retrying"
	rv.q = append(batch, rv.q...)
	rv.trim()
	rv.next = now.Add(max(min(chRetryMin<<min(rv.attempts-1, 10), chRetryMax), min(retryAfter, time.Hour)))
}

// run reads the state and drives the engine until ctx ends.
func (e *chEngine) run(ctx context.Context, read func(now time.Time) (chSnapshot, bool)) error {
	e.mu.Lock()
	e.ctx = ctx
	for _, rv := range e.recvs {
		rv.busy = false
	}
	e.mu.Unlock()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		now := time.Now()
		s, ok := read(now)
		e.tick(now, s, ok)
	}
}

// ---------------------------------------------------------------- status

// AlertActive is a problem that was reported, or is waiting for hold-time.
type AlertActive struct {
	Group    string    `json:"group"`
	Object   string    `json:"object"`
	Severity string    `json:"severity"`
	State    string    `json:"state"` // reported, recovering or pending
	Since    time.Time `json:"since"`
	Count    int       `json:"count"`
	Text     string    `json:"text"`
}

// AlertStatus is GET /api/call-home.
type AlertStatus struct {
	Configured  bool                  `json:"configured"`
	HoldTime    int                   `json:"hold_time"`
	GroupDelay  int                   `json:"group_delay"`
	RateLimit   int                   `json:"rate_limit"`
	Sender      string                `json:"sender,omitempty"`
	VRF         string                `json:"vrf,omitempty"`
	Source      string                `json:"source_interface,omitempty"`
	MailServers []string              `json:"mail_servers,omitempty"`
	Watched     int                   `json:"watched"` // conditions followed
	RateLimited uint64                `json:"rate_limited"`
	Profiles    []AlertProfileStatus  `json:"profiles"`
	Receivers   []AlertReceiverStatus `json:"receivers"`
	Active      []AlertActive         `json:"active"`
}

type AlertProfileStatus struct {
	Name     string   `json:"name"`
	Active   bool     `json:"active"`
	Groups   []string `json:"alert_groups"`
	Problems []string `json:"problems,omitempty"`
}

func (e *chEngine) status() AlertStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := AlertStatus{Profiles: []AlertProfileStatus{}, Receivers: []AlertReceiverStatus{}, Active: []AlertActive{}}
	k := e.cfg
	if k == nil {
		return st
	}
	st.Configured, st.HoldTime, st.GroupDelay, st.RateLimit = true, int(k.hold().Seconds()), int(k.groupDelay().Seconds()), orInt(k.RateLimit, chDefaultRate)
	st.Sender, st.VRF, st.Source, st.Watched, st.RateLimited = chSender(k, e.host), k.VRF, k.Source, len(e.states), e.limited
	for _, m := range k.serversByPriority() {
		st.MailServers = append(st.MailServers, fmt.Sprintf("%s port %d, %s", m.Address, m.port(), map[string]string{"": "STARTTLS", "tls": "TLS", "none": "not encrypted"}[m.Secure]))
	}
	for i := range k.Profiles {
		p := &k.Profiles[i]
		ps := AlertProfileStatus{Name: p.Name, Active: !p.Inactive, Groups: []string{}, Problems: k.problems(p)}
		for _, s := range p.Groups {
			g := s.Group + " (" + orStr(s.Severity, chSeverityOf(s.Group)) + ")"
			ps.Groups = append(ps.Groups, g)
		}
		st.Profiles = append(st.Profiles, ps)
	}
	for _, key := range sortedKeys(e.recvs) {
		rv := e.recvs[key]
		s := rv.st
		s.Queued = len(rv.q)
		if rv.busy && rv.rec != nil {
			s.Queued += rv.rec.Alerts
		}
		if rv.attempts > 0 {
			s.NextTry = rv.next
		}
		st.Receivers = append(st.Receivers, s)
	}
	for _, s := range e.states {
		a := AlertActive{Group: s.c.Group, Object: s.c.Object, Severity: logLevels[s.c.Severity], Since: s.since, Count: max(s.count, 1), Text: s.c.Problem}
		switch {
		case s.firing && s.bad:
			a.State, a.Since = "reported", s.started
		case s.firing:
			a.State, a.Since, a.Text = "recovering", s.started, s.c.Good
		case s.bad:
			a.State = "pending"
		default:
			continue
		}
		st.Active = append(st.Active, a)
	}
	slices.SortFunc(st.Active, func(a, b AlertActive) int { return strings.Compare(a.Group+" "+a.Object, b.Group+" "+b.Object) })
	return st
}

// AlertHistory is GET /api/call-home/history, oldest first.
type AlertHistory struct {
	Alerts     []AlertEvent    `json:"alerts"`
	Deliveries []AlertDelivery `json:"deliveries"`
}

func (e *chEngine) history() AlertHistory {
	e.mu.Lock()
	defer e.mu.Unlock()
	h := AlertHistory{Alerts: append([]AlertEvent{}, e.events...), Deliveries: []AlertDelivery{}}
	for _, d := range e.deliveries {
		h.Deliveries = append(h.Deliveries, *d)
	}
	return h
}

// forget is "clear call-home alerts": what was only discovered and is missing (a
// neighbor that will not come back) is no longer waited for. Problems of what is
// configured stay: they end when they are solved or excluded.
func (e *chEngine) forget() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for key, s := range e.states {
		if s.bad && s.c.Discovered {
			delete(e.states, key)
			n++
		}
	}
	return n
}

// drop is "clear call-home queue".
func (e *chEngine) drop() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, rv := range e.recvs {
		n += len(rv.q)
		rv.q, rv.lost = nil, 0
		if !rv.busy {
			if rv.rec != nil {
				rv.rec.Result, rv.rec.Done = "cleared", time.Now()
			}
			rv.rec, rv.attempts, rv.refusals, rv.next = nil, 0, 0, time.Time{}
		}
	}
	return n
}
