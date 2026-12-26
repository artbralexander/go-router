package main

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// The tunnels that start at this router: which path option is tried when, make-before-break
// and reoptimization. Everything runs under TE.mu, driven by headTick and by the events of
// the RSVP engine.

var errTENoTopology = errors.New("no topology yet: no IGP has traffic engineering neighbors")

const (
	teSetupTimeout = 30 * time.Second
	teRetry        = 10 * time.Second
	teRetryFast    = time.Second
	teOldKept      = 5 * time.Second  // after a move, until every route has the new label
	teAvoidFor     = 10 * time.Second // as IOS's topology holddown for signalling errors
	teHistory      = 10
)

type teTunnel struct {
	conf   teTunConf
	cur    *tePath
	next   *tePath // being set up
	old    []*tePath
	retry  time.Time
	reopt  time.Time                // the next periodic look for a better path
	move   string                   // why the path must be chosen again, although there is one
	avoid  map[netip.Addr]time.Time // links that refused or failed, until when
	reason string                   // why it is down, or did not move
	since  time.Time                // up or down
	ups    int
	hist   []TETunnelEvent
}

// tePath is one path of a tunnel.
type tePath struct {
	lsp   *rsvpLSP
	steps []teStep
	view  *teView
	pref  int
	cost  uint64
	lock  bool
	setup time.Time
	end   time.Time // of an old one
	conf  TETunnel
	// skipped is why the options before this one were passed over
	skipped error
}

// TETunnelEvent is one line of a tunnel's history.
type TETunnelEvent struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

func (x *teTunnel) note(now time.Time, f string, a ...any) {
	x.hist = append(x.hist, TETunnelEvent{now, fmt.Sprintf(f, a...)})
	if n := len(x.hist); n > teHistory {
		x.hist = slices.Clone(x.hist[n-teHistory:])
	}
}

func (x *teTunnel) paths() []*tePath {
	out := slices.Clone(x.old)
	for _, p := range []*tePath{x.cur, x.next} {
		if p != nil {
			out = append(out, p)
		}
	}
	return out
}

// syncTunnels follows the configuration. Caller holds mu.
func (t *TE) syncTunnels(now time.Time, pathsNew bool) {
	want := map[string]teTunConf{}
	if t.conf != nil {
		for _, c := range t.conf.Tunnels {
			want[c.Name] = c
		}
	}
	for _, n := range slices.Sorted(maps.Keys(t.tunnels)) {
		x := t.tunnels[n]
		c, ok := want[n]
		if !ok || c.Problem != "" || c.Tail != x.conf.Tail || c.ID != x.conf.ID {
			for _, p := range x.paths() {
				t.eng.Tear(now, p.lsp)
			}
			if !ok {
				delete(t.tunnels, n)
				continue
			}
			if x.cur != nil {
				x.since = now
				x.note(now, "down: the configuration changed")
			}
			x.cur, x.next, x.old, x.retry = nil, nil, nil, time.Time{}
		} else if pathsNew || !slices.Equal(c.Options, x.conf.Options) || !jsonEqual(teSignalled(c.TETunnel), teSignalled(x.conf.TETunnel)) {
			x.retry, x.move = time.Time{}, "the configuration changed"
			if x.next != nil {
				t.eng.Tear(now, x.next.lsp)
				x.next = nil
			}
		}
		x.conf, x.reason = c, c.Problem
	}
	for n, c := range want {
		if t.tunnels[n] == nil {
			t.tunnels[n] = &teTunnel{conf: c, reason: c.Problem, since: now, avoid: map[netip.Addr]time.Time{}}
		}
	}
}

// teSignalled is the part of the settings that a path carries, whichever option it is.
func teSignalled(c TETunnel) TETunnel {
	c.Autoroute, c.ARMetric, c.Options = false, nil, nil
	return c
}

// topologyChanged lets tunnels that wait for a path look again, and those whose path has a
// link that nobody advertises any more look for another one.
func (t *TE) topologyChanged() {
	for _, x := range t.tunnels {
		if x.cur != nil && x.next == nil && x.move == "" && t.costNow(x) == ^uint64(0) {
			x.move, x.retry = "a link of the path is gone from the topology", time.Unix(1, 0)
		}
		if x.cur == nil && x.next == nil && x.retry.After(time.Time{}) {
			x.retry = time.Unix(1, 0) // at the next tick
		}
	}
}

// headTick does what is due for every tunnel. Caller holds mu.
func (t *TE) headTick(now time.Time) {
	for _, n := range slices.Sorted(maps.Keys(t.tunnels)) {
		x := t.tunnels[n]
		x.old = slices.DeleteFunc(x.old, func(p *tePath) bool {
			if now.Before(p.end) {
				return false
			}
			t.eng.Tear(now, p.lsp)
			return true
		})
		for a, end := range x.avoid {
			if now.After(end) {
				delete(x.avoid, a)
			}
		}
		if x.next != nil && now.Sub(x.next.setup) > teSetupTimeout {
			p := x.next
			x.next = nil
			t.eng.Tear(now, p.lsp)
			x.reason = "no answer to the path message"
			x.note(now, "option %d: no answer within %s", p.pref, teSetupTimeout)
			x.retry = now.Add(teRetry)
		}
		if x.conf.Problem != "" || x.next != nil || now.Before(x.retry) {
			continue
		}
		switch {
		case x.cur == nil:
			t.setup(now, x)
		case x.move != "":
			why := x.move
			x.move = ""
			t.better(now, x, true, why)
		case t.conf != nil && t.conf.Reopt > 0 && now.After(x.reopt):
			x.reopt = now.Add(t.conf.Reopt)
			if !x.cur.lock {
				t.better(now, x, false, "a better path")
			}
		}
	}
}

// find runs the path options in their order and returns the first that has a path.
// Caller holds mu.
func (t *TE) find(x *teTunnel) (*tePath, error) {
	setup, _ := x.conf.prio()
	r := teRequest{To: x.conf.Tail, Bytes: uint64(x.conf.Kbps) * 125, Setup: setup, Affinity: x.conf.affinity(), IGP: x.conf.Metric == "igp",
		Avoid: map[netip.Addr]bool{}, Own: map[netip.Addr]uint64{}}
	for a := range x.avoid {
		r.Avoid[a] = true
	}
	for _, i := range t.eng.ifs { // the IGP may not have noticed yet
		if !i.Up {
			r.Avoid[i.addr()] = true
		}
	}
	if x.cur != nil && !x.cur.lsp.Repair {
		for _, s := range x.cur.steps {
			r.Own[s.Out] = x.cur.lsp.Rate
		}
	}
	var first error
	for _, o := range x.conf.Options {
		q := r
		if o.Explicit != "" {
			hops, ok := t.conf.Paths[o.Explicit]
			if !ok || len(hops) == 0 {
				first = errors.Join(first, fmt.Errorf("option %d: explicit path %s has no hops", o.Pref, o.Explicit))
				continue
			}
			q.Hops = hops
		}
		v, steps, c, err := t.cspf(q)
		if err != nil {
			first = errors.Join(first, fmt.Errorf("option %d: %w", o.Pref, err))
			continue
		}
		return &tePath{steps: steps, view: v, pref: o.Pref, cost: c.metric, lock: o.Lockdown, conf: teSignalled(x.conf.TETunnel), skipped: first}, nil
	}
	return nil, first
}

// newLSPID gives out the LSP IDs. RFC 3209 wants them to differ within a tunnel; here they
// differ within the router, because freeRtr tells the paths of a head apart by the LSP ID
// alone. Caller holds mu.
func (t *TE) newLSPID() uint16 {
	used := map[uint16]bool{0: true}
	for _, x := range t.tunnels {
		for _, p := range x.paths() {
			used[p.lsp.Sender.LSP] = true
		}
	}
	for t.lspID++; used[t.lspID]; t.lspID++ {
	}
	return t.lspID
}

// signal sends the Path message of a new path. Caller holds mu.
func (t *TE) signal(now time.Time, x *teTunnel, p *tePath) bool {
	setup, hold := x.conf.prio()
	a := x.conf.affinity()
	attr := rsvpAttr{Setup: setup, Hold: hold, Flags: rsvpAttrSE, Name: x.conf.Name}
	if a.Mask != 0xffff || a.Value != 0 {
		attr.HasAffinity, attr.InclAll, attr.ExclAny = true, a.Value&a.Mask, a.Mask&^a.Value
	}
	if x.conf.FRR {
		attr.Flags |= rsvpAttrProtect | rsvpAttrRecord
	}
	id := t.newLSPID()
	rid := t.conf.Router
	if v := p.view; v != nil && t.conf.RID[v.Proto].IsValid() {
		rid = t.conf.RID[v.Proto]
	}
	p.lsp = &rsvpLSP{Session: rsvpSession{x.conf.Tail, x.conf.ID, addrToU32(rid)}, Sender: rsvpSender{rid, id}, Attr: attr,
		Rate: uint64(x.conf.Kbps) * 125, record: x.conf.Record || x.conf.FRR, fastRR: x.conf.FRR}
	p.setup = now
	x.next = p
	if !t.eng.Signal(now, p.lsp, p.steps) {
		x.next = nil
		return false
	}
	return true
}

func (t *TE) setup(now time.Time, x *teTunnel) {
	p, err := t.find(x)
	if err != nil {
		if x.reason != err.Error() {
			x.note(now, "%s", err)
		}
		x.reason, x.retry = err.Error(), now.Add(teRetry)
		return
	}
	if !t.signal(now, x, p) {
		x.reason, x.retry = "the first link has no room for it", now.Add(teRetryFast)
		return
	}
	if x.next != nil {
		x.reason = "waiting for the reservation"
	}
	x.reopt = now
	if t.conf.Reopt > 0 {
		x.reopt = now.Add(t.conf.Reopt)
	}
}

// better sets up another path next to the one in use, if there is one: always when that
// must go (its settings or a link changed), else only for a real gain.
func (t *TE) better(now time.Time, x *teTunnel, must bool, why string) {
	p, err := t.find(x)
	if err != nil {
		if must {
			x.reason = "keeps its old path: " + err.Error()
			x.move, x.retry = why, now.Add(teRetry)
		}
		return
	}
	same := slices.Equal(p.steps, x.cur.steps) && jsonEqual(p.conf, x.cur.conf)
	if same && !x.cur.lsp.Repair {
		x.cur.pref, x.cur.lock, x.reason = p.pref, p.lock, ""
		if must && p.skipped != nil { // say why a better option that was just typed is not used
			x.reason = p.skipped.Error()
			x.note(now, "stays on option %d: %s", p.pref, x.reason)
		}
		return
	}
	if !must && p.pref >= x.cur.pref && !(p.pref == x.cur.pref && p.cost < t.costNow(x)) {
		return
	}
	if !t.signal(now, x, p) {
		x.move, x.retry = why, now.Add(teRetry)
		return
	}
	x.note(now, "moves: %s", why)
}

// costNow is the present metric of the path in use.
func (t *TE) costNow(x *teTunnel) uint64 {
	for _, v := range t.topology() {
		if v.Proto != x.cur.view.Proto || v.Area != x.cur.view.Area {
			continue
		}
		var sum uint64
		cur := v.Self
		for _, s := range x.cur.steps {
			n := v.Nodes[cur]
			if n == nil {
				return ^uint64(0)
			}
			i := slices.IndexFunc(n.Links, func(l teLink) bool { return l.Local == s.Out })
			if i < 0 {
				return ^uint64(0)
			}
			sum += n.Links[i].metric(x.conf.Metric == "igp")
			cur = s.Node
		}
		return sum
	}
	return ^uint64(0)
}

// headEvent is called by the engine about a path that starts here. Caller holds mu; the
// engine is in the middle of its work, so nothing here may call it.
func (t *TE) headEvent(l *rsvpLSP, ev rsvpEvent) {
	now := t.clock()
	var x *teTunnel
	for _, y := range t.tunnels {
		if slices.ContainsFunc(y.paths(), func(p *tePath) bool { return p.lsp == l }) {
			x = y
		}
	}
	if x == nil {
		return
	}
	next := x.next != nil && x.next.lsp == l
	switch ev.Kind {
	case "up":
		if !next {
			return
		}
		if x.cur != nil {
			x.cur.end = now.Add(teOldKept)
			x.old = append(x.old, x.cur)
		} else {
			x.since = now
			x.ups++
			t.log.Info("tunnel up", "tunnel", x.conf.Name, "to", x.conf.Tail)
		}
		x.cur, x.next, x.reason, x.move = x.next, nil, "", ""
		x.note(now, "up over option %d", x.cur.pref)
	case "error", "down":
		text := "torn down by the next hop"
		if ev.Err != nil {
			text = ev.Err.String()
			t.blame(now, x, l, *ev.Err)
		}
		if ev.Err != nil && ev.Err.Code == rsvpErrNotify {
			if x.cur != nil && x.cur.lsp == l {
				x.move, x.retry = "the path was repaired around a failed link", now.Add(teRetryFast)
				x.note(now, "%s", text)
			}
			return
		}
		switch {
		case next:
			p := x.next
			x.next = nil
			p.end = now // torn down at the next tick
			x.old = append(x.old, p)
			x.reason = text
			x.note(now, "option %d: %s", p.pref, text)
			x.retry = now.Add(teRetryFast)
			if x.cur != nil && x.move == "" {
				x.move = "the new path failed"
			}
		case x.cur != nil && x.cur.lsp == l:
			p := x.cur
			x.cur, x.since = nil, now
			p.end = now
			x.old = append(x.old, p)
			x.reason = text
			x.note(now, "down: %s", text)
			t.log.Warn("tunnel down", "tunnel", x.conf.Name, "to", x.conf.Tail, "why", text)
			if x.next == nil {
				x.retry = now
			}
		}
	}
	t.kick()
}

// blame avoids the link an error is about for a while: the IGP may tell of its state
// later, or not at all.
func (t *TE) blame(now time.Time, x *teTunnel, l *rsvpLSP, err rsvpError) {
	if err.Code != rsvpErrAdmission && err.Code != rsvpErrRouting && err.Code != rsvpErrNotify {
		return
	}
	var p *tePath
	for _, y := range x.paths() {
		if y.lsp == l {
			p = y
		}
	}
	if p == nil || p.view == nil {
		return
	}
	// the error comes from the router before the link
	at := p.view.find(err.Node)
	from := p.view.Self
	for _, s := range p.steps {
		if from == at {
			x.avoid[s.Out] = now.Add(teAvoidFor)
			return
		}
		from = s.Node
	}
}
