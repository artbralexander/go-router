package main

import (
	"maps"
	"net/netip"
	"slices"
	"time"
)

// DUAL (RFC 7868 section 3): which neighbors lead to a destination without a loop. This
// file knows nothing of packets, interfaces or time; eigrp.go feeds it and carries out
// what it asks for, and the tests wire many of these engines into a network.
//
// Why there are no loops. Every neighbor k believes some distance of this router, the last
// one it was sent. The feasible distance (fd) is never above what any neighbor believes,
// and only a neighbor that reports less than fd is used. So along a chain of successors
// the feasible distances fall strictly, and a chain that falls cannot close. A passive
// route keeps this by lowering fd with the distance and never raising it. To raise it, the
// route goes active: the neighbors are sent the new distance in a query, and once every
// one has replied, all believe that distance, so fd may be it. If the way through the
// successor has become even longer meanwhile and nothing below fd is left, another round
// begins.
//
// A distance is one number. The external bit is above every metric, so an internal route
// is always shorter than an external one, and no other rule is needed for the two kinds.

// ePeer names a neighbor; the zero value is this router itself.
type ePeer struct {
	If   string
	Addr netip.Addr
}

func (p ePeer) compare(o ePeer) int {
	if c := p.Addr.Compare(o.Addr); c != 0 {
		return c
	}
	if p.If < o.If {
		return -1
	}
	return int(btou(p.If > o.If))
}

// ePath is one way to a destination.
type ePath struct {
	rt   eRoute // as the neighbor reported it (after the inbound filters and offsets)
	rd   uint64 // the neighbor's distance
	vec  eVec   // with the link to the neighbor added
	dist uint64
	kind string // for a path of this router: connected, summary, or the protocol redistributed
}

// eWait is an outstanding query.
type eWait struct {
	since time.Time // of the query, or of the last sign that the neighbor works on it
	sia   int       // SIA-QUERY messages sent
	asked bool      // the last one is not answered
}

// eDest is one destination in the topology table.
type eDest struct {
	prefix netip.Prefix
	paths  map[ePeer]*ePath
	succ   ePeer  // the successor, when dist is finite
	gone   bool   // the adjacency with it ended; set until there is a successor again
	fd     uint64 // feasible distance
	dist   uint64 // the distance neighbors are told
	rep    ePath  // what they are told: the successor's path at that time
	since  time.Time

	active  bool
	origin  string // why it went active, for the show commands
	waiting map[ePeer]*eWait
	owed    map[ePeer]bool // whose queries wait for the end of this computation
}

type eQuery struct {
	to ePeer
	p  netip.Prefix
}

type dual struct {
	dests map[netip.Prefix]*eDest
	peers func() []ePeer // the neighbors that take part: adjacent and no stubs
	now   func() time.Time

	// what is to be done, collected until the owner takes it
	queries []eQuery
	replies []eQuery
	dirty   map[netip.Prefix]bool // the distance, the state or the paths changed
}

func newDual(peers func() []ePeer, now func() time.Time) *dual {
	return &dual{dests: map[netip.Prefix]*eDest{}, dirty: map[netip.Prefix]bool{}, peers: peers, now: now}
}

func (d *dual) dest(p netip.Prefix) *eDest {
	e := d.dests[p]
	if e == nil {
		e = &eDest{prefix: p, paths: map[ePeer]*ePath{}, fd: eigrpInfDist, dist: eigrpInfDist, since: d.now()}
		d.dests[p] = e
	}
	return e
}

func (e *eDest) via(p ePeer) uint64 {
	if h := e.paths[p]; h != nil {
		return h.dist
	}
	return eigrpInfDist
}

// best finds the least distance, and among the neighbors that offer it a feasible one: the
// successor of before if it is one.
func (e *eDest) best() (dist uint64, by ePeer, feasible bool) {
	dist = eigrpInfDist
	for _, h := range e.paths {
		dist = min(dist, h.dist)
	}
	if dist >= eigrpInfDist {
		return eigrpInfDist, ePeer{}, false
	}
	for k, h := range e.paths {
		if h.dist != dist || h.rd >= e.fd {
			continue
		}
		if k == e.succ && e.dist < eigrpInfDist {
			return dist, k, true
		}
		if !feasible || k.compare(by) < 0 {
			by, feasible = k, true
		}
	}
	return dist, by, feasible
}

// set records a neighbor's path (nil: it has none) without drawing conclusions.
func (e *eDest) set(from ePeer, h *ePath) {
	if h == nil || h.dist >= eigrpInfDist {
		delete(e.paths, from)
	} else {
		e.paths[from] = h
	}
}

// What an event is, besides the change of a path.
const (
	dualUpdate = iota
	dualQuery
	dualReply
)

// event is the state machine: from's path to p is h now.
func (d *dual) event(kind int, from ePeer, p netip.Prefix, h *ePath) {
	e := d.dests[p]
	if e == nil {
		if h == nil || h.dist >= eigrpInfDist {
			if kind == dualQuery {
				d.replies = append(d.replies, eQuery{from, p}) // nothing known: unreachable
			}
			return
		}
		e = d.dest(p)
	}
	before := e.via(from)
	e.set(from, h)
	d.dirty[p] = true
	if e.active {
		switch {
		case kind == dualQuery && from == e.succ && !e.gone:
			// it lost its way too: it gets its answer when this router has one
			e.owed[from] = true
			e.origin = "Successor Origin"
		case kind == dualQuery:
			d.replies = append(d.replies, eQuery{from, p})
		case kind == dualReply:
			delete(e.waiting, from)
		}
		if from == e.succ && e.via(from) > before && kind != dualQuery {
			e.origin = "Multiple Origins"
		}
		if len(e.waiting) == 0 {
			d.finish(e)
		}
		return
	}
	d.passive(e, kind == dualQuery, from)
}

// passive looks for the successor again after a change to a passive route.
func (d *dual) passive(e *eDest, query bool, from ePeer) {
	dist, by, ok := e.best()
	switch {
	case ok:
		e.take(by, dist)
	case dist >= eigrpInfDist && e.dist >= eigrpInfDist:
		// not reachable before and not now
	case query && from == e.succ && !e.gone:
		d.start(e, map[ePeer]bool{from: true}, "Successor Origin")
		return
	default:
		d.start(e, nil, "Local origin")
	}
	if query {
		d.replies = append(d.replies, eQuery{from, e.prefix})
	}
	d.tidy(e)
}

// take makes a feasible neighbor the successor.
func (e *eDest) take(by ePeer, dist uint64) {
	e.succ, e.gone, e.dist, e.rep = by, false, dist, *e.paths[by]
	e.fd = min(e.fd, dist)
}

// tidy forgets a destination nobody can reach.
func (d *dual) tidy(e *eDest) {
	if !e.active && len(e.paths) == 0 && e.dist >= eigrpInfDist {
		delete(d.dests, e.prefix)
	}
}

// start begins a diffusing computation: every neighbor that takes part is asked, except the
// successor whose own query is the cause (it waits for this router).
func (d *dual) start(e *eDest, owed map[ePeer]bool, origin string) {
	if e.active = true; owed == nil {
		owed = map[ePeer]bool{}
	}
	e.since, e.origin, e.owed = d.now(), origin, owed
	d.round(e)
}

func (d *dual) round(e *eDest) {
	// the distance through the successor as it is now becomes what everybody is told
	e.dist, e.rep = eigrpInfDist, ePath{rt: eRoute{Prefix: e.prefix, Vec: eigrpUnreachable, Ext: e.rep.rt.Ext, X: e.rep.rt.X}, vec: eigrpUnreachable}
	if h := e.paths[e.succ]; h != nil {
		e.dist, e.rep = h.dist, *h
	}
	e.fd = e.dist
	e.waiting = map[ePeer]*eWait{}
	for _, k := range d.peers() {
		if !e.owed[k] {
			e.waiting[k] = &eWait{since: d.now()}
			d.queries = append(d.queries, eQuery{k, e.prefix})
		}
	}
	if len(e.waiting) == 0 {
		d.finish(e)
	}
}

// finish ends a computation once every neighbor has replied.
func (d *dual) finish(e *eDest) {
	d.dirty[e.prefix] = true
	dist, by, ok := e.best()
	if !ok && (dist < eigrpInfDist || e.dist < eigrpInfDist) {
		// the way through the successor became longer during the computation: the neighbors
		// have to hear that before anything longer can be used
		d.round(e)
		return
	}
	if ok {
		e.take(by, dist)
	}
	e.active, e.waiting, e.since = false, nil, d.now()
	for _, k := range slices.SortedFunc(maps.Keys(e.owed), ePeer.compare) {
		d.replies = append(d.replies, eQuery{k, e.prefix})
	}
	e.owed = nil
	d.tidy(e)
}

// peerDown forgets a neighbor: its paths, and what it was asked or owed.
func (d *dual) peerDown(k ePeer) {
	keep := func(q eQuery) bool { return q.to == k }
	d.queries, d.replies = slices.DeleteFunc(d.queries, keep), slices.DeleteFunc(d.replies, keep)
	for p, e := range d.dests {
		if e.active {
			e.forsake(k)
			delete(e.owed, k)
			_, asked := e.waiting[k]
			delete(e.waiting, k)
			had := e.paths[k] != nil
			e.set(k, nil)
			if had {
				d.dirty[p] = true
			}
			if asked && len(e.waiting) == 0 {
				d.finish(e)
			}
			continue
		}
		if e.paths[k] != nil {
			d.event(dualUpdate, k, p, nil)
		}
		e.forsake(k)
	}
}

// forsake: a neighbor that is gone is no successor any more. If it comes back and asks while
// the route is active, it must get its answer at once: it leads nowhere from here, and may
// itself be among those that this router waits for.
func (e *eDest) forsake(k ePeer) {
	e.gone = e.gone || e.succ == k
}

// feasible lists the neighbors that may carry traffic to a passive destination, the
// successor first: those within variance times the distance that report less than fd. While
// the route is active only the successor is left, if it still has a way.
func (e *eDest) feasible(variance, paths int) []ePeer {
	if e.dist >= eigrpInfDist {
		return nil
	}
	out := []ePeer{e.succ}
	if e.paths[e.succ] == nil || e.gone {
		return nil // lost during the computation
	}
	if e.active {
		return out
	}
	ext := e.dist & eigrpExternal
	limit := ext | min((e.dist&^eigrpExternal)*uint64(max(variance, 1)), eigrpExternal-1)
	var more []ePeer
	for k, h := range e.paths {
		if k != e.succ && k.Addr.IsValid() && h.rd < e.fd && h.dist <= limit {
			more = append(more, k)
		}
	}
	slices.SortFunc(more, func(a, b ePeer) int {
		if x, y := e.paths[a].dist, e.paths[b].dist; x != y {
			return 1 - 2*int(btou(x < y))
		}
		return a.compare(b)
	})
	out = append(out, more...)
	return out[:min(len(out), max(paths, 1))]
}
