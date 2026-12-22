package main

// The configuration synchronisation engine: both routers run it. Every few seconds, and
// right after a change, each tells the other the state of its items (cfgsync_store.go);
// the router whose changes count then sends them, and the other applies them with
// changeConfig, like any other change. Rules that hold throughout:
//
//   - nothing that was configured on the receiving router and never reached the other is
//     overwritten without an operator's "force";
//   - the receiver decides which sections it accepts, and applies a transfer whole or
//     not at all;
//   - during a confirmed commit on either router nothing is sent;
//   - no lock is held across a call to the peer that the peer's call back would need.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	csProto   = 1
	csPoll    = 5 * time.Second
	csSettle  = 1500 * time.Millisecond
	csMaxWait = 10 * time.Second
	csHistory = 20
)

// csHello is one router's view, sent with every state exchange.
type csHello struct {
	Proto    int                    `json:"proto"`
	Node     string                 `json:"node"`
	Host     string                 `json:"host"`
	Version  string                 `json:"version"`
	Source   bool                   `json:"source"`
	Trial    bool                   `json:"trial,omitempty"`
	Sections []string               `json:"sections"`
	Items    map[string]csItemState `json:"items"`
	// Config is the hash of the whole configuration: a change the peer refused is tried
	// again when anything there was changed, also in a part that is not shared.
	Config string `json:"config,omitempty"`

	snap *csSnap
}

// csApply asks the peer to take items over.
type csApply struct {
	Node    string            `json:"node"`
	Host    string            `json:"host"`
	Version string            `json:"version"`
	Texts   map[string]string `json:"texts"`
	// Expect are the peer's own hashes the decision was made on.
	Expect map[string]string `json:"expect"`
	Seq    map[string]uint64 `json:"seq"`
	// Auth are the items whose change counts although the receiver is the source.
	Auth []string `json:"auth,omitempty"`
	Save bool     `json:"save,omitempty"`
	// Manual: an operator asked for it; Force: also where the receiver loses a change.
	Manual  bool   `json:"manual,omitempty"`
	Force   bool   `json:"force,omitempty"`
	DryRun  bool   `json:"dry_run,omitempty"`
	User    string `json:"user,omitempty"`
	Comment string `json:"comment,omitempty"`
}

// Kinds of failure. Only "busy" is tried again by itself; the others wait until either
// router's configuration changes.
const (
	csErrBusy       = "busy"
	csErrUnreadable = "unreadable"
	csErrInvalid    = "invalid"
	csErrApply      = "apply"
	csErrRefused    = "refused"
)

// csResult answers csApply, and is what push and pull report.
type csResult struct {
	Kind      string            `json:"kind,omitempty"` // "" when it worked
	Error     string            `json:"error,omitempty"`
	Bad       map[string]string `json:"bad,omitempty"` // unreadable items
	Items     []string          `json:"items,omitempty"`
	Changes   []unitChange      `json:"changes,omitempty"`
	Diff      []string          `json:"diff,omitempty"`
	Revision  int               `json:"revision,omitempty"`
	Saved     bool              `json:"saved,omitempty"`
	SaveError string            `json:"save_error,omitempty"`
	DryRun    bool              `json:"dry_run,omitempty"`
	Skipped   map[string]string `json:"skipped,omitempty"`
}

type csGet struct {
	Items []string `json:"items"`
}

type csTexts struct {
	Texts map[string]string `json:"texts"`
}

type csSave struct {
	Items map[string]string `json:"items"` // item -> hash both have
}

// CfgSyncEvent is one line of the history.
type CfgSyncEvent struct {
	Time   time.Time `json:"time"`
	What   string    `json:"what"` // sent, received, failed, conflict, ...
	Items  []string  `json:"items,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

type cfgSync struct {
	r      *Router
	st     *csStore
	call   func(ctx context.Context, path string, in, out any) error
	source func() bool
	cfg    atomic.Pointer[CfgSyncConfig]
	kick   chan struct{}
	op     sync.Mutex // one exchange, push or pull at a time; the loop only tries it
	apply1 sync.Mutex // one transfer from the peer at a time
	// pushing: a transfer to the peer is under way; one from the peer must wait, or the
	// routers would swap configurations
	pushing atomic.Bool
	auth    atomic.Uint64 // failed authentications on the listener
	listen  func() string // state of the listener, "" when it listens

	mu        sync.Mutex
	peer      *csHello
	peerAt    time.Time
	peerErr   string
	state     string
	detail    string
	refused   string               // what the peer refused last (key), not tried again
	refusal   string               // and why
	unread    map[string]csRefusal // items the peer's version cannot read
	saveTried string
	events    []CfgSyncEvent
}

type csRefusal struct{ hash, version, config, why string }

func newCfgSync(r *Router, cfg *CfgSyncConfig, st *csStore) *cfgSync {
	e := &cfgSync{r: r, st: st, kick: make(chan struct{}, 1), unread: map[string]csRefusal{}, state: "starting"}
	e.cfg.Store(cfg)
	e.source = func() bool { return cfgSyncSource(r, e.cfg.Load()) }
	e.listen = func() string { return "" }
	return e
}

// cfgSyncSource tells whether this router's changes are the ones to copy.
func cfgSyncSource(r *Router, s *CfgSyncConfig) bool {
	if s == nil {
		return false
	}
	switch s.Source {
	case csSourceLocal:
		return true
	case csSourcePeer:
		return false
	}
	h := r.haState()
	h.mu.Lock()
	m := h.vrrp
	h.mu.Unlock()
	return m.groupMaster(s.Group)
}

func (e *cfgSync) poke() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

func (e *cfgSync) event(what string, items []string, detail string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if n := len(e.events); n > 0 && e.events[n-1].What == what && e.events[n-1].Detail == detail && what != "sent" && what != "received" {
		return
	}
	items = slices.Sorted(slices.Values(items))
	e.events = append(e.events, CfgSyncEvent{Time: time.Now(), What: what, Items: items, Detail: detail})
	if len(e.events) > csHistory {
		e.events = slices.Delete(e.events, 0, len(e.events)-csHistory)
	}
}

func (e *cfgSync) setState(state, detail string) {
	e.mu.Lock()
	was, wasDetail := e.state, e.detail
	e.state, e.detail = state, detail
	e.mu.Unlock()
	if was == state && wasDetail == detail {
		return
	}
	switch state {
	case "conflict", "refused", "error":
		slog.Warn("config sync: needs attention", "state", state, "detail", detail)
		e.event(state, nil, detail)
	default:
		if was != state {
			slog.Info("config sync", "state", state, "detail", detail)
		}
	}
}

// ---------------------------------------------------------------- this router's view

var errCSBusy = errors.New("this router's configuration is being changed")

// hello takes this router's state. It never waits long for a running change: the change
// may be waiting for this very component to stop.
func (e *cfgSync) hello(ctx context.Context) (*csHello, error) {
	cm := cfgMgr(e.r.cfgPath)
	for i := 0; !cm.mu.TryLock(); i++ {
		if i == 40 {
			return nil, errCSBusy
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer cm.mu.Unlock()
	return e.helloLocked(cm), nil
}

func (e *cfgSync) helloLocked(cm *cfgManager) *csHello {
	c := e.r.config()
	src, trial := e.source(), cm.trialInfo() != nil
	snap, items := e.st.observe(c, src, trial)
	host := c.Hostname
	if host == "" {
		host = "router-id " + c.RouterID
	}
	h := &csHello{Proto: csProto, Node: e.st.node(), Host: host, Version: version, Source: src, Trial: trial,
		Sections: e.cfg.Load().sections(), Items: map[string]csItemState{}, Config: snap.all, snap: snap}
	for item, s := range items {
		if slices.Contains(h.Sections, csItemSection(item)) {
			h.Items[item] = s
		}
	}
	return h
}

// csRow is one item of both routers.
type csRow struct {
	item        string
	status      string
	missed      bool
	here, there csItemState
}

func csRows(here, there *csHello) []csRow {
	var out []csRow
	for item, a := range here.Items {
		sec := csItemSection(item)
		if !slices.Contains(there.Sections, sec) {
			out = append(out, csRow{item: item, status: csNotIncluded, here: a})
			continue
		}
		b, ok := there.Items[item]
		if !ok {
			out = append(out, csRow{item: item, status: csOnlyHere, here: a})
			continue
		}
		st, missed := csCompare(a, b, here.Version == there.Version)
		out = append(out, csRow{item, st, missed, a, b})
	}
	for item, b := range there.Items {
		if _, ok := here.Items[item]; !ok && slices.Contains(here.Sections, csItemSection(item)) {
			out = append(out, csRow{item: item, status: csOnlyThere, there: b})
		}
	}
	slices.SortFunc(out, func(a, b csRow) int { return strings.Compare(a.item, b.item) })
	return out
}

// meet takes in the peer's state: whose it is, and what both agree on already.
func (e *cfgSync) meet(here, there *csHello) error {
	if there.Proto != csProto {
		return fmt.Errorf("the peer %s runs version %s, which synchronises with protocol %d; this one uses %d: upgrade the older one",
			there.Host, there.Version, there.Proto, csProto)
	}
	if there.Node == "" || there.Node == here.Node {
		return errors.New("the peer has this router's own identity: the peer address leads back to this router, or one disk is a copy of the other (\"clear redundancy config-sync\" gives it a new identity)")
	}
	there.Host, there.Version = csClean(there.Host), csClean(there.Version)
	for item := range there.Items {
		if csClean(item) != item {
			delete(there.Items, item)
		}
	}
	if e.st.pair(there.Node) {
		slog.Warn("config sync: the peer is another router than before: the configurations are compared from scratch", "peer", there.Host)
		for item, s := range here.Items {
			s.Seq, s.Dirty, s.Auth = 0, false, false
			here.Items[item] = s
		}
	}
	e.mu.Lock()
	e.peer, e.peerAt, e.peerErr = there, time.Now(), ""
	e.mu.Unlock()
	if !here.Trial && !there.Trial {
		texts, seq := map[string]string{}, map[string]uint64{}
		for item, a := range here.Items {
			if b, ok := there.Items[item]; ok && a.Hash == b.Hash && slices.Contains(there.Sections, csItemSection(item)) {
				texts[item], seq[item] = here.snap.parts.items[item], max(a.Seq, b.Seq, 1)
			}
		}
		e.st.agree(texts, seq)
	}
	return nil
}

// csClean makes a name from the peer safe to log and print.
func csClean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), 80)]
}

// exchange swaps states with the peer.
func (e *cfgSync) exchange(ctx context.Context) (here, there *csHello, err error) {
	if here, err = e.hello(ctx); err != nil {
		return nil, nil, err
	}
	there = &csHello{}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err = e.call(cctx, "state", here, there); err == nil {
		err = e.meet(here, there)
	}
	if err != nil {
		e.mu.Lock()
		e.peerErr = err.Error()
		e.mu.Unlock()
		return nil, nil, err
	}
	return here, there, nil
}

// ---------------------------------------------------------------- the loop

func (e *cfgSync) run(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var last *Config
	var lastSrc bool
	var settle, first, next time.Time
	for {
		kicked := false
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-e.kick:
			kicked = true
		}
		now := time.Now()
		if c, src := e.r.config(), e.source(); c != last || src != lastSrc || kicked {
			// several lines typed in a row become one transfer
			if first.IsZero() {
				first = now
			}
			last, lastSrc, settle, next = c, src, now.Add(csSettle), time.Time{}
		}
		if now.Before(settle) && now.Sub(first) < csMaxWait || now.Before(next) {
			if now.Before(settle) {
				t.Reset(time.Until(settle) + 10*time.Millisecond)
			}
			continue
		}
		t.Reset(time.Second)
		first, next = time.Time{}, now.Add(csPoll)
		if e.op.TryLock() {
			e.round(ctx)
			e.op.Unlock()
		}
	}
}

// round is one exchange with what follows from it. Called with op held.
func (e *cfgSync) round(ctx context.Context) {
	here, there, err := e.exchange(ctx)
	if err != nil {
		var says csPeerSays
		switch {
		case ctx.Err() != nil || errors.Is(err, errCSBusy):
		case errors.As(err, &says):
			e.setState("waiting", "the peer cannot answer now, it is tried again: "+string(says))
		default:
			e.setState("peer-down", err.Error())
		}
		return
	}
	rows := csRows(here, there)
	vrrp := e.cfg.Load().Source == ""
	var send, conflicts, strays, never, lost []string
	inSync := true
	for _, w := range rows {
		switch w.status {
		case csInSync, csOnlyHere, csOnlyThere, csNotIncluded:
			continue
		}
		inSync = false
		switch {
		case w.status == csConflict:
			conflicts = append(conflicts, w.item)
		case w.status == csHere && (here.Source || !w.missed && w.here.Auth || w.missed && vrrp):
			send = append(send, w.item)
		case w.status == csThere && (there.Source || !w.missed && w.there.Auth || w.missed && vrrp):
			// the peer sends it
		case w.status == csNever && here.Source && w.there.Empty, w.status == csNever && there.Source && w.here.Empty:
			if here.Source {
				send = append(send, w.item)
			}
		case w.status == csNever:
			never = append(never, w.item)
		case w.missed:
			lost = append(lost, w.item)
		default:
			strays = append(strays, w.item)
		}
	}
	if inSync {
		e.setState("in-sync", "")
		e.shareSave(ctx, here, there, rows)
		return
	}
	switch {
	case here.Trial:
		e.setState("held", "a confirmed commit is on trial on this router: nothing is copied until it is confirmed")
		return
	case there.Trial:
		e.setState("held", "a confirmed commit is on trial on the peer: nothing is copied until it is confirmed")
		return
	case e.cfg.Load().Manual:
		e.setState("manual", "there are differences; \"config sync manual\" is set: \"redundancy config-sync push\" or \"pull\" copies them")
		return
	case here.Source && there.Source:
		e.setState("conflict", "both routers are the source of the configuration (both VRRP master, or both \"config sync source local\"): nothing is copied")
		return
	}
	if len(send) > 0 {
		if done := e.autoPush(ctx, here, there, rows, send); !done {
			return
		}
	}
	var why []string
	add := func(items []string, f string) {
		if len(items) > 0 {
			why = append(why, fmt.Sprintf(f, strings.Join(items, ", ")))
		}
	}
	add(conflicts, "changed on both routers: %s")
	add(never, "different on the two routers, and never synchronised: %s")
	add(strays, "changed on the router that is not the source: %s")
	add(lost, "copied earlier, but lost by the source in a restart because it was not saved: %s")
	if len(why) > 0 {
		e.setState("conflict", strings.Join(why, "; ")+". Compare with \"show redundancy config-sync diff\", then choose with \"redundancy config-sync push\" (this router's) or \"pull\" (the peer's)")
		return
	}
	switch {
	case len(send) > 0:
		// sent: the next exchange says whether anything is left
		e.poke()
	case !here.Source && !there.Source:
		e.setState("pending", "neither router is the source at the moment")
	default:
		e.mu.Lock()
		st := e.state
		e.mu.Unlock()
		if st != "refused" {
			e.setState("pending", "the peer has changes to send")
		}
	}
}

// autoPush sends what the source changed. It reports false when the state is already set
// to why it could not.
func (e *cfgSync) autoPush(ctx context.Context, here, there *csHello, rows []csRow, items []string) bool {
	left := slices.DeleteFunc(slices.Clone(items), func(i string) bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		u, ok := e.unread[i]
		if ok && u.hash == here.Items[i].Hash && u.version == there.Version && u.config == there.Config {
			return true
		}
		delete(e.unread, i)
		return false
	})
	unreadable := func() bool {
		e.mu.Lock()
		var why []string
		for _, i := range items {
			if u, ok := e.unread[i]; ok {
				why = append(why, fmt.Sprintf("section %s: %s", i, u.why))
			}
		}
		e.mu.Unlock()
		if len(why) == 0 {
			return true
		}
		slices.Sort(why)
		e.setState("refused", fmt.Sprintf("the peer (version %s; this router: %s) cannot read: %s", there.Version, here.Version, strings.Join(why, "; ")))
		return false
	}
	for len(left) > 0 {
		req := e.request(here, there, left)
		key := there.Node + there.Version + here.Config + there.Config
		for _, i := range slices.Sorted(slices.Values(left)) {
			key += "|" + i + "=" + here.Items[i].Hash + ">" + there.Items[i].Hash
		}
		e.mu.Lock()
		again := e.refused == key
		refusal := e.refusal
		e.mu.Unlock()
		if again {
			e.setState("refused", refusal)
			return false
		}
		res, err := e.send(ctx, req)
		if err != nil {
			if ctx.Err() == nil {
				e.setState("peer-down", err.Error())
			}
			return false
		}
		switch res.Kind {
		case "":
			e.sent(req, res)
			return unreadable()
		case csErrBusy:
			e.setState("waiting", "the peer cannot take the change now, it is tried again: "+res.Error)
			return false
		case csErrUnreadable:
			n := len(left)
			e.mu.Lock()
			for i, why := range res.Bad {
				if j := slices.Index(left, i); j >= 0 {
					e.unread[i] = csRefusal{here.Items[i].Hash, there.Version, there.Config, why}
					left = slices.Delete(left, j, j+1)
				}
			}
			e.mu.Unlock()
			if len(left) < n {
				continue
			}
		}
		why := fmt.Sprintf("the peer refused %s: %s. Its configuration is unchanged; it is tried again when either router's configuration changes", strings.Join(left, ", "), res.Error)
		e.mu.Lock()
		e.refused, e.refusal = key, why
		e.mu.Unlock()
		e.setState("refused", why)
		return false
	}
	return unreadable()
}

func (e *cfgSync) request(here, there *csHello, items []string) *csApply {
	req := &csApply{Node: here.Node, Host: here.Host, Version: here.Version, Texts: map[string]string{}, Expect: map[string]string{}, Seq: map[string]uint64{}, Save: true}
	for _, i := range items {
		a, b := here.Items[i], there.Items[i]
		req.Texts[i], req.Expect[i], req.Seq[i] = here.snap.parts.items[i], b.Hash, max(a.Seq, b.Seq)+1
		if a.Auth || !a.Dirty && a.Seq > b.Seq {
			req.Auth = append(req.Auth, i)
		}
		if a.Saved != a.Hash {
			req.Save = false // not saved here: not saved there
		}
	}
	if l, ok := cfgMgr(e.r.cfgPath).arch.latest(); ok {
		req.User = l.User
		req.Comment = fmt.Sprintf("revision %d of %s", l.ID, here.Host)
		if l.Comment != "" {
			req.Comment += ": " + l.Comment
		}
	}
	return req
}

func (e *cfgSync) send(ctx context.Context, req *csApply) (*csResult, error) {
	e.pushing.Store(true)
	defer e.pushing.Store(false)
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	res := &csResult{}
	err := e.call(cctx, "apply", req, res)
	return res, err
}

func (e *cfgSync) sent(req *csApply, res *csResult) {
	e.st.agree(req.Texts, req.Seq)
	items := csKeys(req.Texts)
	rev := 0
	if l, ok := cfgMgr(e.r.cfgPath).arch.latest(); ok {
		rev = l.ID
	}
	e.st.setLast(CfgSyncLast{Time: time.Now(), Direction: "sent", User: req.User, Items: items, Revision: rev})
	detail := fmt.Sprintf("revision %d on the peer", res.Revision)
	if res.SaveError != "" {
		detail += "; not saved there: " + res.SaveError
	}
	e.event("sent", items, detail)
	slog.Info("config sync: copied to the peer", "sections", strings.Join(items, ", "), "peer_revision", res.Revision, "saved", res.Saved)
	if res.SaveError != "" {
		slog.Warn("config sync: the peer could not save the change", "err", res.SaveError)
	}
}

// shareSave has the peer save what both routers run once it is saved here.
func (e *cfgSync) shareSave(ctx context.Context, here, there *csHello, rows []csRow) {
	if !here.Source || there.Source || here.Trial || there.Trial || e.cfg.Load().Manual {
		return
	}
	req := csSave{Items: map[string]string{}}
	key := ""
	for _, w := range rows {
		if w.status == csInSync && w.here.Hash == w.there.Hash && w.here.Saved == w.here.Hash && w.there.Saved != w.there.Hash {
			req.Items[w.item] = w.here.Hash
			key += w.item + w.here.Hash + w.there.Saved
		}
	}
	if len(req.Items) == 0 || key == e.saveTried {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var res csResult
	if err := e.call(cctx, "save", req, &res); err != nil || res.Kind == csErrBusy {
		return // the next exchange tries again
	}
	e.saveTried = key
	if res.Error != "" {
		slog.Warn("config sync: the peer could not save the configuration", "err", res.Error)
		e.event("error", csKeys(req.Items), "the peer could not save: "+res.Error)
		return
	}
	e.event("saved", csKeys(req.Items), "on the peer too")
}

func csKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ---------------------------------------------------------------- applying here

// applyHere makes the texts this router's. user and comment go into the revision.
func (e *cfgSync) applyHere(texts, expect map[string]string, seq map[string]uint64, user, comment string, dry bool) csResult {
	res := csResult{Items: csKeys(texts), DryRun: dry}
	fail := func(kind string, err error) csResult {
		res.Kind, res.Error = kind, err.Error()
		return res
	}
	run := e.r.config()
	have := newCSSnap(run)
	for item := range texts {
		if h, ok := have.hash[item]; ok && h != expect[item] {
			return fail(csErrBusy, fmt.Errorf("section %s was changed in the meantime", item))
		}
	}
	cfg, err := csMerge(run, texts)
	var un *csUnreadable
	if errors.As(err, &un) {
		res.Bad = un.items
		return fail(csErrUnreadable, err)
	}
	if err != nil {
		return fail(csErrInvalid, err)
	}
	before, after := runningText(run), runningText(cfg)
	res.Diff = contextualDiff(before, after, false)
	if why := needsFullRestart(run, cfg); why != "" {
		return fail(csErrRefused, errors.New("it would restart the router: "+why))
	}
	if dry {
		res.Changes = e.r.planConfig(cfg)
		return res
	}
	out, err := e.r.changeConfig(cfg, nil, changeMeta{Source: "config-sync", User: user, Session: "config-sync", Comment: comment, Base: configHash(before)})
	res.Changes, res.Revision = out.Changes, out.Revision
	if err != nil {
		if c := cfgErrorCode(err); c == http.StatusConflict || c == http.StatusLocked {
			return fail(csErrBusy, err)
		}
		return fail(csErrApply, fmt.Errorf("it could not be applied and was rolled back: %w", err))
	}
	e.st.agree(texts, seq)
	return res
}

// saveShared writes items of the running configuration into the startup configuration,
// and nothing else: what the operator of this router has not saved stays unsaved.
func (e *cfgSync) saveShared(want map[string]string) error {
	cm := cfgMgr(e.r.cfgPath)
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.trialInfo() != nil {
		return &cfgError{code: http.StatusConflict, msg: "a confirmed commit is on trial"}
	}
	run := e.r.config()
	snap := newCSSnap(run)
	texts := map[string]string{}
	for item, h := range want {
		if snap.hash[item] != h {
			return &cfgError{code: http.StatusConflict, msg: "section " + item + " was changed in the meantime"}
		}
		texts[item] = snap.parts.items[item]
	}
	start, err := loadConfig(cm.path)
	if err != nil {
		return fmt.Errorf("the startup configuration does not load: %w", err)
	}
	merged, err := csMerge(start, texts)
	if err != nil {
		return fmt.Errorf("in the startup configuration: %w", err)
	}
	text := runningText(merged)
	if err := cm.save([]byte(text)); err != nil {
		return err
	}
	if text == runningText(run) {
		setPending(nil)
		if l, ok := cm.arch.latest(); ok && l.Hash == configHash(text) {
			if err := cm.arch.markSaved(l.ID); err != nil {
				slog.Warn("configuration archive: cannot mark the saved revision", "err", err)
			}
		}
	}
	e.st.observe(run, e.source(), false)
	return nil
}

// ---------------------------------------------------------------- requests from the peer

func (e *cfgSync) onState(ctx context.Context, there *csHello) (*csHello, error) {
	here, err := e.hello(ctx)
	if err != nil {
		return nil, err
	}
	if err := e.meet(here, there); err != nil {
		e.mu.Lock()
		e.peerErr = err.Error()
		e.mu.Unlock()
		// it still gets this router's state, and so the same explanation
	}
	return here, nil
}

// allowed refuses anything outside the sections this router synchronises.
func (e *cfgSync) allowed(items []string) error {
	secs := e.cfg.Load().sections()
	for _, i := range items {
		if !slices.Contains(secs, csItemSection(i)) {
			return fmt.Errorf("section %.40q is not synchronised on this router", csItemSection(i))
		}
	}
	return nil
}

func (e *cfgSync) onApply(ctx context.Context, req *csApply) csResult {
	fail := func(kind, f string, a ...any) csResult {
		return csResult{Kind: kind, Error: fmt.Sprintf(f, a...)}
	}
	if len(req.Texts) == 0 {
		return fail(csErrInvalid, "nothing to apply")
	}
	req.Host, req.User, req.Comment = csClean(req.Host), csClean(req.User), csClean(req.Comment)
	if err := e.allowed(csKeys(req.Texts)); err != nil {
		slog.Warn("config sync: refused a transfer", "from", req.Host, "err", err)
		return fail(csErrRefused, "%v", err)
	}
	if e.pushing.Load() {
		return fail(csErrBusy, "both routers are sending at the same time")
	}
	if !e.apply1.TryLock() {
		return fail(csErrBusy, "another transfer is being applied")
	}
	defer e.apply1.Unlock()
	here, err := e.hello(ctx)
	if err != nil {
		return fail(csErrBusy, "%v", err)
	}
	if req.Node == here.Node || req.Node == "" {
		return fail(csErrRefused, "it comes from this router itself")
	}
	if here.Trial {
		return fail(csErrBusy, "a confirmed commit is on trial on %s", here.Host)
	}
	for item := range req.Texts {
		mine, ok := here.Items[item]
		if !ok {
			continue // applyHere names it
		}
		if !req.Force && (mine.Dirty || mine.Seq == 0 && !mine.Empty) && mine.Hash != configHash(req.Texts[item]) {
			return fail(csErrRefused, "section %s was changed on %s", item, here.Host)
		}
		if !req.Force && mine.Seq >= req.Seq[item] && mine.Seq > 0 {
			return fail(csErrBusy, "section %s was synchronised in the meantime", item)
		}
		if !req.Manual && here.Source && !slices.Contains(req.Auth, item) {
			return fail(csErrBusy, "%s is the source of the configuration now", here.Host)
		}
	}
	user := "config-sync:" + req.Host
	if req.User != "" {
		user += " (" + req.User + ")"
	}
	res := e.applyHere(req.Texts, req.Expect, req.Seq, user, req.Comment, req.DryRun)
	if res.Kind != "" {
		if res.Kind != csErrBusy && !req.DryRun {
			slog.Error("config sync: a change from the peer was refused; the running configuration is unchanged", "from", req.Host,
				"sections", strings.Join(res.Items, ", "), "err", res.Error)
			e.event("failed", res.Items, "from the peer: "+res.Error)
		}
		return res
	}
	if req.DryRun {
		return res
	}
	if req.Save {
		if err := e.saveShared(hashesOf(req.Texts)); err != nil {
			res.SaveError = err.Error()
		} else {
			res.Saved = true
		}
	}
	e.st.setLast(CfgSyncLast{Time: time.Now(), Direction: "received", User: req.User, Items: res.Items, Revision: res.Revision})
	e.event("received", res.Items, fmt.Sprintf("revision %d", res.Revision))
	slog.Info("config sync: took over the peer's configuration", "from", req.Host, "user", req.User, "sections", strings.Join(res.Items, ", "),
		"revision", res.Revision, "saved", res.Saved)
	return res
}

func hashesOf(texts map[string]string) map[string]string {
	out := map[string]string{}
	for i, t := range texts {
		out[i] = configHash(t)
	}
	return out
}

func (e *cfgSync) onGet(ctx context.Context, req *csGet) (*csTexts, error) {
	if err := e.allowed(req.Items); err != nil {
		return nil, err
	}
	here, err := e.hello(ctx)
	if err != nil {
		return nil, err
	}
	out := &csTexts{Texts: map[string]string{}}
	for _, i := range req.Items {
		if t, ok := here.snap.parts.items[i]; ok {
			out.Texts[i] = t
		}
	}
	return out, nil
}

func (e *cfgSync) onSave(req *csSave) csResult {
	if err := e.allowed(csKeys(req.Items)); err != nil {
		return csResult{Kind: csErrRefused, Error: err.Error()}
	}
	if err := e.saveShared(req.Items); err != nil {
		if cfgErrorCode(err) == http.StatusConflict {
			return csResult{Kind: csErrBusy, Error: err.Error()}
		}
		return csResult{Kind: csErrInvalid, Error: err.Error()}
	}
	slog.Info("config sync: saved, as on the peer", "sections", strings.Join(csKeys(req.Items), ", "))
	return csResult{Saved: true}
}

// ---------------------------------------------------------------- the operator

// begin takes the engine for a command.
func (e *cfgSync) begin(ctx context.Context) error {
	for i := 0; !e.op.TryLock(); i++ {
		if i == 100 {
			return &cfgError{code: http.StatusConflict, msg: "a synchronisation is running; try again"}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}

// choose lists the rows a command is about: every difference, or those of a section.
func (e *cfgSync) choose(rows []csRow, section string) ([]csRow, map[string]string, error) {
	if section != "" {
		if csFindSection(section) == nil {
			return nil, nil, fmt.Errorf("no section %q", section)
		}
		if err := e.allowed([]string{section}); err != nil {
			return nil, nil, fmt.Errorf("%w: \"config sync include %s\" on both routers adds it", err, section)
		}
	}
	skipped := map[string]string{}
	var out []csRow
	for _, w := range rows {
		if section != "" && csItemSection(w.item) != section {
			continue
		}
		switch w.status {
		case csInSync:
		case csOnlyHere, csOnlyThere, csNotIncluded:
			skipped[w.item] = w.status
		default:
			out = append(out, w)
		}
	}
	return out, skipped, nil
}

// copyNow is "redundancy config-sync push|pull [section S] [force] [dry-run]".
func (e *cfgSync) copyNow(ctx context.Context, pull bool, section string, force, dry bool, user string) (csResult, error) {
	if err := e.begin(ctx); err != nil {
		return csResult{}, err
	}
	defer e.op.Unlock()
	here, there, err := e.exchange(ctx)
	if err != nil {
		return csResult{}, err
	}
	for _, h := range []*csHello{here, there} {
		if h.Trial && !dry {
			return csResult{}, &cfgError{code: http.StatusConflict, msg: "a confirmed commit is on trial on " + h.Host + ": confirm it or roll it back first"}
		}
	}
	// after a change of peer or with equal texts the state just changed: look again
	if here, there, err = e.exchange(ctx); err != nil {
		return csResult{}, err
	}
	rows, skipped, err := e.choose(csRows(here, there), section)
	if err != nil {
		return csResult{}, &cfgError{code: http.StatusBadRequest, msg: err.Error()}
	}
	if len(rows) == 0 {
		return csResult{Skipped: skipped, DryRun: dry}, nil
	}
	var items, lost []string
	for _, w := range rows {
		items = append(items, w.item)
		st, target := w.status, w.there
		if pull {
			target = w.here
			switch st {
			case csHere:
				st = csThere
			case csThere:
				st = csHere
			}
		}
		if csLoses(st, target) {
			lost = append(lost, w.item)
		}
	}
	loser := there.Host
	if pull {
		loser = here.Host
	}
	if len(lost) > 0 && !force && !dry {
		return csResult{}, &cfgError{code: http.StatusConflict, msg: fmt.Sprintf("this would overwrite what was configured on %s in: %s. Look at \"show redundancy config-sync diff\"; \"force\" overwrites it (it stays in the archive there), \"section NAME\" copies one section",
			loser, strings.Join(lost, ", "))}
	}
	var res csResult
	if pull {
		var got csTexts
		if err := e.call(ctx, "get", csGet{Items: items}, &got); err != nil {
			return csResult{}, err
		}
		expect, seq := map[string]string{}, map[string]uint64{}
		for _, w := range rows {
			t, ok := got.Texts[w.item]
			if !ok || configHash(t) != w.there.Hash {
				return csResult{}, &cfgError{code: http.StatusConflict, msg: "the peer's configuration changed in the meantime; try again"}
			}
			expect[w.item], seq[w.item] = w.here.Hash, max(w.here.Seq, w.there.Seq)+1
		}
		texts := map[string]string{}
		for _, i := range items {
			texts[i] = got.Texts[i]
		}
		res = e.applyHere(texts, expect, seq, user, "config sync: pulled from "+there.Host, dry)
		if res.Kind == "" && !dry {
			e.st.setLast(CfgSyncLast{Time: time.Now(), Direction: "received", User: user, Items: items, Revision: res.Revision})
			e.event("received", items, fmt.Sprintf("pulled by %s, revision %d", user, res.Revision))
		}
	} else {
		req := e.request(here, there, items)
		req.Manual, req.Force, req.DryRun, req.User = true, force || dry, dry, user
		r, err := e.send(ctx, req)
		if err != nil {
			return csResult{}, err
		}
		res = *r
		if res.Kind == "" && !dry {
			e.sent(req, r)
		}
	}
	res.Items, res.Skipped = items, skipped
	if dry {
		if len(lost) > 0 {
			res.SaveError = "" // nothing was done
			res.Skipped["!"] = fmt.Sprintf("needs force: it overwrites what was configured on %s in %s", loser, strings.Join(lost, ", "))
		}
		return res, nil
	}
	if res.Kind == "" {
		e.mu.Lock()
		e.refused = ""
		for _, i := range items {
			delete(e.unread, i)
		}
		e.mu.Unlock()
		e.round(ctx) // the peer learns that both agree
	}
	return res, nil
}

// diff lists what turns this router's shared configuration into the peer's.
func (e *cfgSync) diff(ctx context.Context, section string) ([]string, error) {
	if err := e.begin(ctx); err != nil {
		return nil, err
	}
	defer e.op.Unlock()
	here, there, err := e.exchange(ctx)
	if err != nil {
		return nil, err
	}
	rows, _, err := e.choose(csRows(here, there), section)
	if err != nil {
		return nil, &cfgError{code: http.StatusBadRequest, msg: err.Error()}
	}
	var items []string
	for _, w := range rows {
		items = append(items, w.item)
	}
	if len(items) == 0 {
		return []string{}, nil
	}
	var got csTexts
	if err := e.call(ctx, "get", csGet{Items: items}, &got); err != nil {
		return nil, err
	}
	out := []string{}
	for _, w := range rows {
		out = append(out, fmt.Sprintf("! section %s: %s", w.item, w.status))
		d := contextualDiff(here.snap.parts.items[w.item], got.Texts[w.item], false)
		if len(d) == 0 {
			d = []string{"! only the order of the lines differs"}
		}
		out = append(out, d...)
	}
	return out, nil
}
