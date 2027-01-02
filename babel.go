package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"maps"
	"math"
	"math/rand"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// The Babel routing protocol (RFC 8966), one instance per routing table for IPv4 and IPv6
// together. The configuration is in babel_config.go, the messages in babel_msg.go, the
// sockets in babel_linux.go, the links and their costs in babel_link.go.
//
// Why there is no loop: a route is used only if its neighbor is nearer to the origin than
// this router ever was, by what this router itself has advertised (the feasibility
// distance in r.src). send, the only place that writes updates, lowers that distance before
// the update leaves, and choose, the only place that selects routes, asks feasible. When no
// route is feasible although some are known, the origin is asked for a new sequence number.
//
// What waits to be sent is a set of prefixes, not messages: the update is made from the
// table when the packet is written, so it can never be older than the route in use.
// ============================================================================

const (
	babelScanEvery  = 2 * time.Second
	babelCoarse     = time.Second // routes, sources and hold times are looked at this often
	babelSourceGC   = 3 * time.Minute
	babelHops       = 64
	babelAckTries   = 4
	babelAckWait    = 500 * time.Millisecond
	babelPerAck     = 25 // urgent updates in a packet that asks for an acknowledgment
	babelUrgentIn   = 100 * time.Millisecond
	babelRequestIn  = 2 * time.Second
	babelRequests   = 4  // the first and three repetitions
	babelTriggerBy  = 64 // a metric that changes by less waits for the next regular update
	babelAuthForget = 5 * time.Minute
)

type babelConn interface {
	Send(dst netip.AddrPort, b []byte) error
	// Recv returns when the packet arrived and whether it was sent to the group.
	Recv(b []byte) (n int, from netip.AddrPort, group bool, at time.Time, err error)
	Close() error
}

type babelRoute struct {
	nbr      *babelNbr
	id       babelID
	seqno    uint16
	ref      uint16 // the metric the neighbor advertised
	nh       netip.Addr
	interval time.Duration
	expire   time.Time
	asked    bool // for an update before it expires

	// the smoothed metric (appendix A.3): last held since at, when it was smooth
	last   uint16
	smooth float64
	at     time.Time
}

func (t *babelRoute) metric() uint16 { return babelAdd(t.ref, t.nbr.cost) }

func babelAdd(a, b uint16) uint16 {
	if a == babelInfinity || b == babelInfinity {
		return babelInfinity
	}
	return uint16(min(uint32(a)+uint32(b), babelInfinity))
}

// settle brings the smoothed metric up to now.
func (t *babelRoute) settle(now time.Time, over time.Duration) float64 {
	m := t.metric()
	if m == babelInfinity { // what comes after is a new route
		t.smooth, t.last, t.at = babelInfinity, m, time.Time{}
		return t.smooth
	}
	if t.at.IsZero() {
		t.smooth, t.last, t.at = float64(m), m, now
		return t.smooth
	}
	if dt := now.Sub(t.at); dt > 0 {
		t.smooth = float64(t.last) + (t.smooth-float64(t.last))*math.Exp(-float64(dt)/float64(over))
	}
	t.last, t.at = m, now
	return t.smooth
}

type babelLocal struct {
	Kind   string // connected, default or the redistributed protocol
	Metric uint16
}

type babelEntry struct {
	routes map[*babelNbr]*babelRoute
	local  *babelLocal
	sel    *babelRoute
	was    *babelRoute // sel when choose was last done: whoever deletes a route clears sel
	since  time.Time
	// what the neighbors were told last, by an update that matters: a different origin or
	// metric is a reason for a triggered update
	toldID     babelID
	toldMetric uint16
	told       bool
	unsettled  bool // a better route waits for its smoothed metric
	// a lost prefix is unreachable until no neighbor can still send packets for it here
	hold    time.Time
	gen     int
	waiting map[*babelIf]int // acknowledgments still missing for the retraction
}

type babelKey struct {
	p  netip.Prefix
	id babelID
}

type babelSrc struct {
	seqno, metric uint16
	used          time.Time
}

// babelReq is a sequence number asked for.
type babelReq struct {
	seqno uint16
	from  map[*babelNbr]bool // on whose behalf
	own   bool
	tries int
	next  time.Time
}

type babelAckItem struct {
	p   netip.Prefix
	gen int
}

// babelAckWaitFor is an urgent packet that some neighbors have not acknowledged yet.
type babelAckWaitFor struct {
	i     *babelIf
	nbrs  map[*babelNbr]bool
	items []babelAckItem
	tries int
	next  time.Time
}

type babelRx struct {
	i     *babelIf
	conn  babelConn
	from  netip.AddrPort
	group bool
	at    time.Time
	data  []byte
}

// Babel is a running instance.
type Babel struct {
	mu   sync.Mutex
	cfg  *babelRun
	vrf  string
	mrib *MainRIB
	bfd  *BFD
	pol  *routePolicy
	log  *slog.Logger

	id    babelID
	seqno uint16

	ifs   map[string]*babelIf
	table map[netip.Prefix]*babelEntry
	src   map[babelKey]*babelSrc
	reqs  map[babelKey]*babelReq
	acks  map[uint16]*babelAckWaitFor
	nonce uint16

	rx   chan babelRx
	kick chan struct{}

	started              bool
	live                 *liveState // babel_live.go
	quiet                bool       // just started, see startQuiet
	quietUntil, quietEnd time.Time
	lastScan, nextCoarse time.Time
	rescan               time.Time                 // before the next regular scan: the kernel has not answered yet
	links                late[string, []babelLink] // babel_late.go
	opens                late[babelOpenKey, babelOpened]
	linkGen              int // link events so far that concerned an interface
	warned               map[string]bool
	epoch                time.Time // of the timestamps

	stats struct{ SeqnoRequests, SeqnoForwarded, Unfeasible, Switches uint64 }

	// replaced by tests
	now  func() time.Time
	rng  func(int64) int64
	scan func(names []string) []babelLink
	open func(d *babelLink) (babelConn, error)
	sync bool // connections deliver by calling receive; no goroutines
}

func newBabel(vrf string, cfg *babelRun, mrib *MainRIB) *Babel {
	r := &Babel{cfg: cfg, vrf: vrf, mrib: mrib, log: slog.With("proto", "babel"),
		ifs: map[string]*babelIf{}, table: map[netip.Prefix]*babelEntry{}, src: map[babelKey]*babelSrc{},
		reqs: map[babelKey]*babelReq{}, acks: map[uint16]*babelAckWaitFor{}, warned: map[string]bool{},
		rx: make(chan babelRx, 1024), kick: make(chan struct{}, 1),
		now: time.Now, rng: rand.Int63n, scan: func(names []string) []babelLink { return babelScan(vrf, names) }, open: openBabelSocket}
	if vrf != "" {
		r.log = r.log.With("vrf", vrf)
	}
	return r
}

// setID picks the router-id and the first sequence number. The neighbors remember, for some
// minutes, how near this router was to its prefixes under which number, and refuse lower
// numbers. Therefore the numbers begin with the time of day in seconds, which is higher
// after a restart, and without a configured router-id a new one makes a new origin, which
// has no past at all (also when the clock has none).
func (r *Babel) setID() {
	if id, err := parseBabelID(r.cfg.Conf.RouterID); err == nil {
		r.id = id
	} else {
		for !r.id.valid() {
			crand.Read(r.id[:])
		}
	}
	r.seqno = uint16(r.now().Unix())
	r.nonce = uint16(r.rng(1 << 16))
}

func (r *Babel) setPolicy(p *routePolicy) {
	r.mu.Lock()
	r.pol = p
	r.mu.Unlock()
}

// Run is the instance's main loop.
func (r *Babel) Run(ctx context.Context) error {
	ch := r.mrib.Subscribe()
	defer r.mrib.Unsubscribe(ch)
	r.mu.Lock()
	r.begin()
	next := r.work()
	r.mu.Unlock()
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		t.Reset(max(next.Sub(r.now()), 0))
		select {
		case <-ctx.Done():
			r.mu.Lock()
			r.goodbye()
			r.mu.Unlock()
			return nil
		case p := <-r.rx:
			r.mu.Lock()
			r.receive(p)
		case <-ch:
			r.mu.Lock()
			r.updateLocal()
		case <-r.kick:
			r.mu.Lock()
		case <-t.C:
			r.mu.Lock()
		}
		next = r.work()
		r.mu.Unlock()
	}
}

// wake makes the loop look at its timers again.
func (r *Babel) wake() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *Babel) begin() {
	r.quietUntil = time.Time{}
	if !r.takeOver() { // babel_live.go
		r.epoch = r.now().Add(-time.Hour)
		r.setID()
		r.quiet = true
	}
	r.started = true
	r.watchIfaces()
	r.updateLocal()
}

// babelQuiet is how long a starting router listens before it uses or announces a route, and
// babelQuietMax how long interfaces that come up later can draw that out.
const babelQuiet, babelQuietMax = 2 * time.Second, 6 * time.Second

// startQuiet begins the quiet time when an interface opens. A router that crashed has
// forgotten how near it has claimed to be to each prefix, so the feasibility condition does
// not protect it, and neighbors that have not noticed the crash still send packets through
// it: a route learned now could lead back here through them, or through others behind them.
// RFC 8966 has the neighbors forget the router when its Hello numbers jump, but says nothing
// about what the router does until they have. So it repeats, often enough to survive
// losses, that it is new and that nothing it said before holds, and waits.
func (r *Babel) startQuiet(now time.Time) {
	if !r.quiet {
		return
	}
	if r.quietUntil.IsZero() {
		r.quietEnd = now.Add(babelQuietMax)
	}
	if r.quietUntil = now.Add(babelQuiet); r.quietUntil.After(r.quietEnd) {
		r.quietUntil = r.quietEnd
	}
}

func (r *Babel) endQuiet() {
	r.quiet = false
	for p, e := range r.table {
		r.choose(p, e)
	}
}

// work does what is due and returns when to call again.
func (r *Babel) work() time.Time {
	now := r.now()
	if !r.started {
		return now.Add(babelCoarse)
	}
	if now.Sub(r.lastScan) >= babelScanEvery || !r.rescan.IsZero() && !now.Before(r.rescan) {
		r.watchIfaces()
	}
	if !now.Before(r.nextCoarse) {
		r.nextCoarse = now.Add(babelCoarse)
		r.coarse(now)
		r.liveTick(now) // babel_live.go
	}
	next := r.nextCoarse
	if !r.rescan.IsZero() && r.rescan.Before(next) {
		next = r.rescan
	}
	if r.quiet && !r.quietUntil.IsZero() {
		if !now.Before(r.quietUntil) {
			r.endQuiet()
		} else if r.quietUntil.Before(next) {
			next = r.quietUntil
		}
	}
	for _, i := range r.sortedIfs() {
		r.ifTimers(i, now)
	}
	r.reqTimers(now)
	r.ackTimers(now)
	for _, i := range r.sortedIfs() {
		r.flush(i, now)
		if d := i.deadline(); d.Before(next) {
			next = d
		}
	}
	for _, q := range r.reqs {
		if q.next.Before(next) {
			next = q.next
		}
	}
	for _, a := range r.acks {
		if a.next.Before(next) {
			next = a.next
		}
	}
	return next
}

func (r *Babel) sortedIfs() []*babelIf {
	out := make([]*babelIf, 0, len(r.ifs))
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		out = append(out, r.ifs[n])
	}
	return out
}

// goodbye retracts everything and closes the sockets.
func (r *Babel) goodbye() {
	r.started = false
	for _, i := range r.sortedIfs() {
		if i.conn != nil {
			r.sendAll(i, func(p *babelPacker) {
				p.tlv(babelUpdate, []byte{0, 0, 0, 0}, be16s(i.updateCS(), r.seqno, babelInfinity))
			})
		}
		r.closeIf(i)
	}
	r.opens.forget(nil, babelOpened.drop)
}

// shutdown releases what a stopped instance still holds. The table goes too: a supervised
// restart begins from nothing.
func (r *Babel) shutdown() {
	r.mu.Lock()
	r.goodbye()
	clear(r.table)
	clear(r.src)
	clear(r.reqs)
	clear(r.acks)
	l := r.live
	r.live = nil
	r.mu.Unlock()
	r.mrib.Flush("babel")
	l.done(r.mrib) // dv_live.go
}

func (r *Babel) reconfigure(cfg *babelRun) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.cfg
	r.cfg = cfg
	if !r.started {
		return
	}
	clear(r.warned)
	r.watchIfaces()
	r.updateLocal()
	for p, e := range r.table {
		for n, t := range e.routes {
			if !r.permitted(false, n.i, p) {
				delete(e.routes, n)
				if e.sel == t {
					e.sel = nil
				}
			}
		}
		r.choose(p, e)
		if e.sel != nil && old.distance() != cfg.distance() {
			r.install(p, e)
		}
	}
	for _, i := range r.ifs {
		i.full = true // retracts what is not to be advertised any more
		r.soon(i, babelUrgentIn)
		for _, n := range i.nbrs { // what was refused before
			if n.cost != babelInfinity {
				r.uni(n).all = true
				r.uniSoon(n)
			}
			if !cfg.bfdOn(i.conf) {
				n.stopBFD()
			}
		}
	}
	r.wake()
}

// ---- the table

func (r *Babel) entry(p netip.Prefix) *babelEntry {
	e := r.table[p]
	if e == nil {
		e = &babelEntry{routes: map[*babelNbr]*babelRoute{}}
		r.table[p] = e
	}
	return e
}

// feasible is the condition of section 3.5.1: nearer than this router has ever claimed to be.
func (r *Babel) feasible(p netip.Prefix, id babelID, seqno, ref uint16) bool {
	s := r.src[babelKey{p, id}]
	return ref == babelInfinity || s == nil || seqnoLess(s.seqno, seqno) || s.seqno == seqno && ref < s.metric
}

// seqnoLess is a < b modulo 2^16.
func seqnoLess(a, b uint16) bool { return a != b && (b-a)&0x8000 == 0 }

// usable: a feasible route with a finite metric.
func (r *Babel) usable(p netip.Prefix, t *babelRoute) bool {
	return t.metric() != babelInfinity && r.feasible(p, t.id, t.seqno, t.ref)
}

// current is what the prefix is advertised with.
func (r *Babel) current(e *babelEntry) (id babelID, seqno, metric uint16, ok bool) {
	switch {
	case e == nil || r.quiet:
	case e.local != nil:
		return r.id, r.seqno, e.local.Metric, true
	case e.sel != nil:
		return e.sel.id, e.sel.seqno, e.sel.metric(), true
	}
	return id, 0, babelInfinity, false
}

// choose selects the route of a prefix and tells whoever must know. It must run after
// every change to the prefix's routes, their neighbors' costs or its own origin.
func (r *Babel) choose(p netip.Prefix, e *babelEntry) {
	if r.quiet {
		return // endQuiet comes back
	}
	now := r.now()
	var best *babelRoute
	e.unsettled = false
	if e.local == nil {
		if e.sel != nil && r.usable(p, e.sel) {
			best = e.sel
		}
		for _, t := range r.sortedRoutes(e) {
			if t == best || !r.usable(p, t) {
				continue
			}
			over := 3 * t.nbr.i.par.Hello
			switch {
			case best == nil:
				best = t
			case t.metric() >= best.metric():
			case e.sel == nil || best != e.sel || t.settle(now, over) < best.settle(now, over):
				best = t
			default:
				e.unsettled = true
			}
		}
		for _, t := range e.routes {
			t.settle(now, 3*t.nbr.i.par.Hello)
		}
	}
	old := e.was
	if best != old {
		e.since = now
		if best != nil && old != nil {
			r.stats.Switches++
		}
	}
	e.sel, e.was = best, best
	if best != nil && old != nil && best.nbr.i != old.nbr.i {
		// split horizon kept the route from the one link, and does so now on the other
		for _, i := range []*babelIf{old.nbr.i, best.nbr.i} {
			if i.par.Split {
				i.pending[p] = i.pending[p] // not urgent, unless it is already
				r.soon(i, babelUrgentIn)
			}
		}
	}
	id, _, metric, have := r.current(e)
	switch {
	case have:
		e.hold, e.waiting = time.Time{}, nil
		if best != nil {
			r.install(p, e)
		} else {
			r.mrib.Delete("babel", p)
		}
		if !e.told || e.toldID != id {
			r.tell(p, e, true)
		} else if d := int(metric) - int(e.toldMetric); max(d, -d) >= babelTriggerBy {
			r.tell(p, e, false)
		}
	case e.told:
		r.lost(p, e, now)
	case e.hold.IsZero() && len(e.routes) == 0:
		r.mrib.Delete("babel", p)
		delete(r.table, p)
		return
	}
	if e.local != nil {
		return
	}
	// a route that is better, or the only one, but that might lead back here: ask its origin
	// for a sequence number that proves that it does not
	for _, t := range r.sortedRoutes(e) {
		if m := t.metric(); m < metric && !r.feasible(p, t.id, t.seqno, t.ref) {
			r.ask(p, t)
		}
	}
}

// sortedRoutes keeps the choice between equals the same whatever the order of the map.
func (r *Babel) sortedRoutes(e *babelEntry) []*babelRoute {
	out := make([]*babelRoute, 0, len(e.routes))
	for _, t := range e.routes {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b *babelRoute) int {
		if c := a.nbr.addr.Compare(b.nbr.addr); c != 0 {
			return c
		}
		return a.nbr.i.Index - b.nbr.i.Index
	})
	return out
}

// tell queues a triggered update on every interface; an urgent one is acknowledged.
func (r *Babel) tell(p netip.Prefix, e *babelEntry, urgent bool) {
	e.toldID, _, e.toldMetric, e.told = r.current(e)
	for _, i := range r.ifs {
		i.pending[p] = urgent || i.pending[p]
		r.soon(i, babelUrgentIn)
	}
}

// lost retracts a prefix. Until the neighbors have it, or forget by themselves, packets for
// it must not follow a shorter prefix: a neighbor that still sends them here could be on
// that way (section 3.5.4).
func (r *Babel) lost(p netip.Prefix, e *babelEntry, now time.Time) {
	r.tell(p, e, true)
	e.gen++
	e.since = now
	e.waiting = map[*babelIf]int{}
	for _, i := range r.ifs {
		if i.reachable() > 0 && i.sent[p] {
			e.waiting[i] = e.gen
			if t := now.Add(babelHoldFor(i.par.Update)); t.After(e.hold) {
				e.hold = t
			}
		}
	}
	if len(e.waiting) == 0 {
		r.release(p, e)
		return
	}
	if p.Bits() > 0 {
		r.mrib.Set(&Route{Prefix: p, Proto: "babel", Type: "unreachable", Distance: babelHoldDist})
	} else {
		r.mrib.Delete("babel", p)
	}
}

// release ends the hold time.
func (r *Babel) release(p netip.Prefix, e *babelEntry) {
	e.hold, e.waiting = time.Time{}, nil
	if e.sel == nil {
		r.mrib.Delete("babel", p)
		if len(e.routes) == 0 && e.local == nil {
			delete(r.table, p)
		}
	}
}

// babelHoldFor is how long a route lives without being repeated.
func babelHoldFor(interval time.Duration) time.Duration { return interval * 7 / 2 }

func (r *Babel) install(p netip.Prefix, e *babelEntry) {
	t := e.sel
	rt := &Route{Prefix: p, NextHop: t.nh, Ifindex: t.nbr.i.Index, Proto: "babel", Distance: r.cfg.distance(), Metric: uint32(t.metric())}
	if t.nh.Is4() {
		// an unnumbered link: no route leads to the neighbor's address
		rt.Onlink = !slices.ContainsFunc(t.nbr.i.V4, func(q netip.Prefix) bool { return q.Contains(t.nh) })
	}
	r.mrib.Set(rt)
}

// babelHeld reports the unreachable route that stands in for a prefix just lost: it is no
// route to redistribute or leak.
func (r *Route) babelHeld() bool { return r.Proto == "babel" && r.Type != "" }

func babelMartian(p netip.Prefix) bool {
	a := p.Addr()
	return a.IsMulticast() || a.IsLoopback() || a.Is6() && a.IsLinkLocalUnicast() || a.Is4In6()
}

// learn takes an update from a neighbor (section 3.5.3).
func (r *Babel) learn(n *babelNbr, u *babelTLV) {
	p := u.Prefix
	if babelMartian(p) {
		return
	}
	metric := u.Metric
	if u.ID == r.id || !r.permitted(false, n.i, p) {
		metric = babelInfinity // our own, back from a neighbor
	}
	e := r.table[p]
	var t *babelRoute
	if e != nil {
		t = e.routes[n]
	}
	if metric == babelInfinity {
		if t != nil {
			delete(e.routes, n)
			if e.sel == t {
				e.sel = nil
			}
			r.choose(p, e)
		}
		return
	}
	ok := r.feasible(p, u.ID, u.Seqno, metric)
	if !ok {
		r.stats.Unfeasible++
		if t != nil && e.sel == t && t.id == u.ID {
			// the route in use is still free of loops; keep it until the origin has answered,
			// or it expires
			r.askFor(n, p, u.ID)
			return
		}
	}
	if t == nil {
		e = r.entry(p)
		t = &babelRoute{nbr: n}
		e.routes[n] = t
	}
	t.id, t.seqno, t.ref, t.nh = u.ID, u.Seqno, metric, u.NextHop
	t.interval = time.Duration(u.Interval) * 10 * time.Millisecond
	t.expire, t.asked = r.now().Add(babelHoldFor(t.interval)), false
	r.choose(p, e)
	r.answerWaiting(p, u.ID, u.Seqno)
}

func (r *Babel) retractAll(n *babelNbr) {
	for p, e := range r.table {
		if t := e.routes[n]; t != nil {
			delete(e.routes, n)
			if e.sel == t {
				e.sel = nil
			}
			r.choose(p, e)
		}
	}
}

// recost chooses again after a neighbor's cost has changed.
func (r *Babel) recost(n *babelNbr) {
	for p, e := range r.table {
		if e.routes[n] != nil {
			r.choose(p, e)
		}
	}
}

// coarse does what needs no precise time: expiry, hold times, smoothing.
func (r *Babel) coarse(now time.Time) {
	for p, e := range r.table {
		again := e.unsettled
		for n, t := range e.routes {
			if !now.Before(t.expire) {
				delete(e.routes, n)
				if e.sel == t {
					e.sel = nil
				}
				again = true
			} else if e.sel == t && !t.asked && t.expire.Sub(now) < t.interval {
				t.asked = true // two updates were lost (section 3.8.2.3)
				r.uni(n).ask[p] = true
				r.uniSoon(n)
			}
		}
		if again {
			r.choose(p, e)
		}
		if !e.hold.IsZero() && !now.Before(e.hold) {
			r.release(p, e)
		}
	}
	for _, i := range r.ifs {
		for a, st := range i.auth {
			if now.Sub(st.seenAt) >= babelAuthForget {
				delete(i.auth, a)
			}
		}
	}
	keep := babelSourceGC
	for _, i := range r.ifs {
		keep = max(keep, babelHoldFor(i.par.Update)) // a neighbor may use what we said for so long
	}
	for k, s := range r.src {
		if e := r.table[k.p]; now.Sub(s.used) >= keep && (e == nil || e.sel == nil || e.sel.id != k.id) {
			delete(r.src, k)
		}
	}
}

// updateLocal recomputes the prefixes this router originates: the subnets of its
// interfaces, what it redistributes and the default route.
func (r *Babel) updateLocal() {
	if !r.started {
		return
	}
	want := map[netip.Prefix]babelLocal{}
	c := &r.cfg.Conf
	for p, rt := range r.mrib.RedistSet("babel", c.Redistribute) {
		if babelMartian(p) {
			continue
		}
		o := c.RedistOptions[rt.Proto]
		if x, ok := igpApply(rt, o.Metric, 0, o.RouteMap, r.pol, uint32(c.DefaultMetric)); ok && x.Metric < babelInfinity {
			want[p] = babelLocal{rt.Proto, uint16(x.Metric)}
		}
	}
	for _, a := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		p := netip.PrefixFrom(a, 0)
		if x, ok := igpDefault(c.DefaultInfo, ribDefault(r.mrib, p, "babel"), p, r.pol); ok && x.Metric < babelInfinity {
			want[p] = babelLocal{"default", uint16(x.Metric)}
		}
	}
	for _, i := range r.ifs {
		for _, p := range slices.Concat(i.V4, i.V6) {
			want[p.Masked()] = babelLocal{"connected", 0}
		}
	}
	for p, l := range want {
		e := r.entry(p)
		if e.local != nil && *e.local == l {
			continue
		}
		e.local = &l
		r.choose(p, e)
	}
	for p, e := range r.table {
		if _, ok := want[p]; e.local != nil && !ok {
			e.local = nil
			r.choose(p, e)
		}
	}
}

// permitted applies the distribute lists of a direction: those for every interface and
// those for this one must all permit the prefix. A list nobody defined filters nothing.
func (r *Babel) permitted(out bool, i *babelIf, p netip.Prefix) bool {
	for _, f := range r.cfg.Conf.Filters {
		if f.Out != out || f.Interface != "" && f.Interface != i.Name || r.pol == nil {
			continue
		}
		lists := r.pol.pl
		if p.Addr().Is6() {
			lists = r.pol.pl6
		}
		if _, ok := lists[f.Prefix]; ok && !r.pol.PrefixListPermits(f.Prefix, p) {
			return false
		}
	}
	return true
}

// ---- sequence number requests

// ask asks the neighbor of an unfeasible route for one that is feasible.
func (r *Babel) ask(p netip.Prefix, t *babelRoute) { r.askFor(t.nbr, p, t.id) }

func (r *Babel) askFor(n *babelNbr, p netip.Prefix, id babelID) {
	s := r.src[babelKey{p, id}]
	if s == nil {
		return
	}
	k, want := babelKey{p, id}, s.seqno+1
	q := r.reqs[k]
	if q == nil || seqnoLess(q.seqno, want) {
		old := q
		q = &babelReq{seqno: want, from: map[*babelNbr]bool{}, next: r.now().Add(babelRequestIn)}
		if old != nil {
			q.from = old.from
		}
		r.reqs[k] = q
	} else if q.own {
		return // already under way
	}
	q.own = true
	r.stats.SeqnoRequests++
	r.request(n, p, id, q.seqno, babelHops)
}

func (r *Babel) request(n *babelNbr, p netip.Prefix, id babelID, seqno uint16, hops byte) {
	r.uni(n).reqs[babelKey{p, id}] = babelSeqnoAsk{seqno, hops}
	r.uniSoon(n)
}

// reqTimers repeats this router's own requests, to every neighbor that knows a route.
func (r *Babel) reqTimers(now time.Time) {
	for k, q := range r.reqs {
		if now.Before(q.next) {
			continue
		}
		q.tries++
		e := r.table[k.p]
		if !q.own || q.tries >= babelRequests || e == nil || e.local != nil {
			delete(r.reqs, k)
			continue
		}
		q.next = now.Add(babelRequestIn << q.tries)
		sent := false
		_, _, metric, _ := r.current(e)
		for _, t := range r.sortedRoutes(e) {
			if t.id == k.id && t.metric() != babelInfinity && (t == e.sel || t.metric() < metric && !r.feasible(k.p, t.id, t.seqno, t.ref)) {
				r.stats.SeqnoRequests++
				r.request(t.nbr, k.p, k.id, q.seqno, babelHops)
				sent = true
			}
		}
		if !sent {
			delete(r.reqs, k)
		}
	}
}

// answerWaiting passes an update on that somebody asked for (section 3.8.1.2).
func (r *Babel) answerWaiting(p netip.Prefix, id babelID, seqno uint16) {
	k := babelKey{p, id}
	q := r.reqs[k]
	if q == nil || seqnoLess(seqno, q.seqno) {
		return
	}
	cur, have, _, ok := r.current(r.table[p])
	if ok && cur == id && seqnoLess(have, q.seqno) {
		return // the route in use does not have the number yet
	}
	delete(r.reqs, k)
	if !ok {
		return
	}
	for n := range q.from {
		if r.nbrAlive(n) {
			r.uni(n).pending[p] = true
			r.uniSoon(n)
		}
	}
}

// seqnoRequest handles a neighbor's request (section 3.8.1.2).
func (r *Babel) seqnoRequest(n *babelNbr, u *babelTLV) {
	p := u.Prefix
	e := r.table[p]
	id, seqno, _, ok := r.current(e)
	if !ok {
		return
	}
	if id != u.ID || !seqnoLess(seqno, u.Seqno) {
		r.uni(n).pending[p] = true
		r.uniSoon(n)
		return
	}
	if id == r.id {
		r.seqno++
		// for everybody: others wait for the same number, and forward it
		for _, i := range r.ifs {
			i.pending[p] = i.pending[p] // not urgent, unless it is already
			r.soon(i, babelUrgentIn)
		}
		r.uni(n).pending[p] = true
		r.uniSoon(n)
		return
	}
	if u.Hop < 2 {
		return
	}
	k := babelKey{p, u.ID}
	if q := r.reqs[k]; q != nil && !seqnoLess(q.seqno, u.Seqno) {
		q.from[n] = true
		return // asked for already
	}
	var to *babelRoute
	for _, t := range r.sortedRoutes(e) {
		if t.nbr == n || t.metric() == babelInfinity {
			continue
		}
		better := func() bool {
			a, b := r.usable(p, t), r.usable(p, to)
			return a && !b || a == b && t.metric() < to.metric()
		}
		if to == nil || better() {
			to = t
		}
	}
	if to == nil {
		return
	}
	q := &babelReq{seqno: u.Seqno, from: map[*babelNbr]bool{n: true}, next: r.now().Add(babelRequestIn)}
	if old := r.reqs[k]; old != nil {
		q.own, q.tries = old.own, old.tries
		maps.Copy(q.from, old.from)
	}
	r.reqs[k] = q
	r.stats.SeqnoForwarded++
	r.request(to.nbr, p, u.ID, u.Seqno, u.Hop-1)
}

// ---- receiving

func (r *Babel) receive(p babelRx) {
	i := p.i
	if r.ifs[i.Name] != i || i.conn == nil || i.conn != p.conn {
		return // closed meanwhile
	}
	from := p.from.Addr().WithZone("")
	if from == i.LL {
		return
	}
	if !from.Is6() || !from.IsLinkLocalUnicast() || p.from.Port() != babelPort {
		r.bad(i, from, "not from a link-local address and port 6696")
		return
	}
	m, err := parseBabel(p.data, from)
	if err != nil {
		r.bad(i, from, err.Error())
		return
	}
	if why := r.authentic(i, from, p.group, m); why != "" {
		if why != "challenge" {
			r.bad(i, from, why)
		}
		return
	}
	i.rxPackets++
	if m.Bad > 0 {
		i.rxBadTLVs += uint64(m.Bad)
		r.log.Debug("malformed TLVs left out", "if", i.Name, "from", from, "count", m.Bad, "first", hex.EncodeToString(m.Odd))
	}
	hello := m.find(babelHello)
	n := i.nbrs[from]
	if n == nil {
		if hello == nil {
			return // a router begins with a Hello
		}
		if len(i.nbrs) >= 1024 {
			r.bad(i, from, "too many neighbors")
			return
		}
		n = r.newNbr(i, from)
	}
	n.heard = r.now()
	at := r.stamp(p.at)
	for k := range m.TLVs {
		u := &m.TLVs[k]
		if i.nbrs[from] != n {
			n = i.nbrs[from] // it has restarted, says its Hello
		}
		switch u.Type {
		case babelAckReq:
			q := r.uni(n)
			q.acks, q.due = append(q.acks, u.Opaque), r.now()
		case babelAck:
			r.acknowledged(n, u.Opaque)
		case babelHello:
			r.helloFrom(n, u, at)
		case babelIHU:
			if u.Wildcard || u.Addr == i.LL {
				r.ihuFrom(n, u, hello, at)
			}
		case babelUpdate:
			if u.Wildcard {
				r.retractAll(n)
			} else {
				r.learn(n, u)
			}
		case babelRouteReq:
			q := r.uni(n)
			if u.Wildcard {
				q.full = true
			} else {
				q.pending[u.Prefix] = true
			}
			r.uniSoon(n)
		case babelSeqnoReq:
			r.seqnoRequest(n, u)
		}
	}
}

func (r *Babel) bad(i *babelIf, from netip.Addr, why string) {
	i.rxBad++
	r.log.Debug("packet ignored", "if", i.Name, "from", from, "why", why)
}

// ---- authentication (RFC 8967)

// babelAuthState is what is known about the packet counter of a neighbor. It is kept apart
// from the neighbors, which come and go with their Hellos.
type babelAuthState struct {
	index           []byte
	known           bool
	pc              [2]uint32 // unicast and group packets may overtake each other
	nonce           []byte
	nonceUntil      time.Time
	asked, answered time.Time
	seenAt          time.Time
}

func (i *babelIf) authMode() string {
	if i.conf.AuthMode != "" {
		return i.conf.AuthMode
	}
	return babelHMACSHA256
}

// authentic decides about a packet; it returns why the packet is refused.
func (r *Babel) authentic(i *babelIf, from netip.Addr, group bool, m *babelMsg) string {
	if i.conf.KeyChain == "" {
		return ""
	}
	if len(m.MACs) == 0 && i.conf.AuthOptional {
		return ""
	}
	if len(m.MACs) == 0 {
		return "not authenticated"
	}
	dst := i.LL
	if group {
		dst = babelGroup
	}
	c, _ := lookupKeyChain(i.conf.KeyChain)
	good := slices.ContainsFunc(c.Keys, func(k KeyChainKey) bool {
		_, ok := c.acceptKey(k.ID, time.Now())
		return ok && k.KeyString != "" && m.verified(i.authMode(), k.KeyString, netip.AddrPortFrom(from, babelPort), netip.AddrPortFrom(dst, babelPort))
	})
	if !good {
		return "wrong key"
	}
	now := r.now()
	pc := m.find(babelPC)
	if pc == nil {
		return "no packet counter"
	}
	a := i.auth[from]
	if a == nil {
		if len(i.auth) >= 1024 {
			return "too many neighbors"
		}
		a = &babelAuthState{}
		i.auth[from] = a
	}
	a.seenAt = now
	kind := 0
	if group {
		kind = 1
	}
	if q := m.find(babelChallenge); q != nil && !group && now.Sub(a.answered) >= 300*time.Millisecond {
		a.answered = now
		r.sendNow(i, from, func(p *babelPacker) { p.tlv(babelChallengeRep, q.Data) })
	}
	if rep := m.find(babelChallengeRep); rep != nil && len(a.nonce) > 0 && now.Before(a.nonceUntil) && bytes.Equal(rep.Data, a.nonce) {
		a.nonce, a.known, a.index, a.pc = nil, true, bytes.Clone(pc.Data), [2]uint32{pc.PC, pc.PC}
		return ""
	}
	if !a.known || !bytes.Equal(a.index, pc.Data) {
		if now.Sub(a.asked) >= 300*time.Millisecond {
			a.asked, a.nonce, a.nonceUntil = now, make([]byte, 16), now.Add(30*time.Second)
			crand.Read(a.nonce)
			r.sendNow(i, from, func(p *babelPacker) { p.tlv(babelChallenge, a.nonce) })
		}
		return "challenge"
	}
	if pc.PC <= a.pc[kind] {
		return "old packet counter"
	}
	a.pc[kind] = pc.PC
	return ""
}

// sign is the authentication of the next packet; ok is false when the interface must
// authenticate and has no valid key.
func (r *Babel) sign(i *babelIf) (s *babelSign, ok bool) {
	if i.conf.KeyChain == "" {
		return nil, true
	}
	c, _ := lookupKeyChain(i.conf.KeyChain)
	k, valid := c.sendKey(time.Now())
	if !valid || k.KeyString == "" {
		if w := "key " + i.Name; !r.warned[w] {
			r.warned[w] = true
			r.log.Warn("no valid key: nothing is sent on this interface", "if", i.Name, "key-chain", i.conf.KeyChain)
		}
		return nil, false
	}
	if i.pc++; i.pc == 0 || i.index == nil {
		i.index, i.pc = make([]byte, 10), 1
		crand.Read(i.index)
	}
	return &babelSign{i.authMode(), k.KeyString, i.index, i.pc}, true
}

// ---- interfaces

type babelIf struct {
	babelLink
	conf    BabelIface
	par     babelParams
	passive bool
	conn    babelConn
	stopped atomic.Bool
	why     string // why the interface does not run

	nbrs map[netip.Addr]*babelNbr
	auth map[netip.Addr]*babelAuthState

	helloSeq   uint16
	hellos     int
	burst      int // Hellos still to be sent in quick succession
	nextHello  time.Time
	nextUpdate time.Time

	pending map[netip.Prefix]bool // updates to send to the group; true: urgent
	full    bool                  // the whole table
	wantAll bool                  // ask everybody for their table
	flushAt time.Time
	sent    map[netip.Prefix]bool // advertised here with a finite metric

	index []byte
	pc    uint32

	rxPackets, txPackets, rxBad, rxBadTLVs uint64
}

func (i *babelIf) reachable() (n int) {
	for _, x := range i.nbrs {
		if x.cost != babelInfinity {
			n++
		}
	}
	return
}

// cs is a time on the wire: centiseconds, at least 1.
func babelCS(d time.Duration) uint16 {
	return uint16(min(max(d/(10*time.Millisecond), 1), babelInfinity-1))
}

func (i *babelIf) updateCS() uint16 { return babelCS(i.par.Update) }

func (i *babelIf) deadline() time.Time {
	d := i.nextHello
	min := func(t time.Time) {
		if !t.IsZero() && t.Before(d) {
			d = t
		}
	}
	if i.conn == nil {
		return time.Unix(1<<40, 0)
	}
	min(i.nextUpdate)
	min(i.flushAt)
	for _, n := range i.nbrs {
		min(n.q.due)
		min(n.mc.until)
		min(n.uc.until)
		if n.txcost != babelInfinity {
			min(n.ihuUntil)
		}
	}
	return d
}

// watchIfaces follows the interfaces: which exist, are up and belong to the protocol.
func (r *Babel) watchIfaces() {
	now := r.now()
	r.lastScan, r.rescan = now, time.Time{}
	seen := map[string]bool{}
	changed := false
	for _, d := range r.lookIfaces() {
		if !d.Up {
			continue
		}
		seen[d.Name] = true
		conf, passive := r.cfg.Ifaces[d.Name], r.cfg.passive(&d)
		i := r.ifs[d.Name]
		if i != nil && (i.Index != d.Index || i.LL != d.LL || i.conn != nil && passive || i.authKind() != (&babelIf{conf: conf}).authKind()) {
			if i.LL == d.LL && i.conn != nil && i.Index == d.Index {
				r.sendAll(i, func(p *babelPacker) {
					p.tlv(babelUpdate, []byte{0, 0, 0, 0}, be16s(i.updateCS(), r.seqno, babelInfinity))
				})
			}
			r.closeIf(i)
			i = nil
		}
		if i == nil {
			i = &babelIf{nbrs: map[netip.Addr]*babelNbr{}, auth: map[netip.Addr]*babelAuthState{},
				pending: map[netip.Prefix]bool{}, sent: map[netip.Prefix]bool{}, helloSeq: uint16(r.rng(1 << 16))}
			r.ifs[d.Name] = i
			r.log.Info("interface added", "if", d.Name)
			changed = true
		}
		if !i.babelLink.equal(&d) {
			changed = true
			i.full = true // the next hop may be another
			r.soon(i, babelUrgentIn)
		}
		par := conf.params(d.Wireless)
		if par != i.par && i.conn != nil {
			i.nextHello = now // a longer interval must be announced at once (section 3.4.1)
			i.nextUpdate = now
		}
		i.babelLink, i.conf, i.par, i.passive = d, conf, par, passive
		for _, n := range i.nbrs {
			r.setCost(n)
		}
		i.why = ""
		switch {
		case i.conn != nil:
		case passive:
			i.why = "passive"
		case !d.LL.IsValid():
			i.why = "no IPv6 link-local address"
		default:
			c, err := r.openIface(d)
			if errors.Is(err, errNotYet) {
				i.why = "waiting for the kernel"
				break
			}
			if err != nil {
				i.why = err.Error()
				if w := "open " + d.Name; !r.warned[w] {
					r.warned[w] = true
					r.log.Warn("socket not ready, will retry", "if", d.Name, "err", err)
				}
				break
			}
			i.conn = c
			i.stopped.Store(false)
			if !r.sync {
				go r.recvLoop(i, c)
			}
			i.burst, i.nextHello, i.nextUpdate = 2, now, now.Add(i.par.Update)
			i.full, i.wantAll = true, true
			r.startQuiet(now)
			r.soon(i, babelUrgentIn)
		}
	}
	for n, i := range r.ifs {
		if !seen[n] {
			r.log.Info("interface removed", "if", n)
			r.closeIf(i)
			changed = true
		}
	}
	r.lateIfaces(now)
	if changed {
		r.updateLocal()
	}
}

// authKind changes when the neighbors have to be admitted again.
func (i *babelIf) authKind() string {
	if i.conf.KeyChain == "" {
		return ""
	}
	return i.authMode()
}

func (r *Babel) closeIf(i *babelIf) {
	if i.conn != nil {
		i.stopped.Store(true)
		lateClose(i.conn)
		i.conn = nil
	}
	delete(r.ifs, i.Name)
	for _, n := range i.nbrs {
		n.cost, n.rxcost, n.txcost = babelInfinity, babelInfinity, babelInfinity // no route moves to the next one
	}
	for _, n := range i.nbrs {
		r.dropNbr(n)
	}
	for p, e := range r.table {
		if e.waiting[i] != 0 {
			r.ackedBy(p, e, i, e.waiting[i])
		}
	}
}

func (r *Babel) recvLoop(i *babelIf, c babelConn) {
	buf := make([]byte, 65536)
	for {
		n, from, group, at, err := c.Recv(buf)
		if err != nil {
			if !i.stopped.Load() {
				r.log.Warn("receive failed, reopening the socket", "if", i.Name, "err", err)
				r.mu.Lock()
				if i.conn == c {
					lateClose(c)
					i.conn = nil // watchIfaces opens another
				}
				r.mu.Unlock()
			}
			return
		}
		select {
		case r.rx <- babelRx{i: i, conn: c, from: from, group: group, at: at, data: slices.Clone(buf[:n])}:
		default: // the main loop is behind: updates are repeated, urgent ones until acknowledged
		}
	}
}
