package main

// EIGRP across a live upgrade (dv_live.go): the neighbors, what each was told and what waits
// for its acknowledgment, and DUAL's table with the feasible distances and the computations
// under way. DUAL keeps its promise because every neighbor believes the same distance of this
// router as before, and the new process knows which.

import (
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"
)

type liveEIGRP struct {
	AS     uint32                 `json:"as"`
	RID    netip.Addr             `json:"rid"`
	Metric eMetric                `json:"metric"`
	Stub   uint16                 `json:"stub,omitempty"`
	Seq    uint32                 `json:"seq"`
	Ifs    []liveEIf              `json:"ifs"`
	Nbrs   []liveENbr             `json:"nbrs"`
	Dests  []liveEDest            `json:"dests"`
	Local  []liveEPath            `json:"local,omitempty"`
	Summed map[netip.Prefix]uint8 `json:"summed,omitempty"`
	Links  map[int]liveEVec       `json:"links,omitempty"`
}

// liveEVec is an eVec, whose JSON form leaves something out.
type liveEVec [7]uint64

func toLiveEVec(v eVec) liveEVec {
	return liveEVec{v.Delay, v.BW, uint64(v.MTU), uint64(v.Hops), uint64(v.Rel), uint64(v.Load), uint64(v.Tag)}
}

func (v liveEVec) vec() eVec {
	return eVec{Delay: v[0], BW: v[1], MTU: uint32(v[2]), Hops: uint8(v[3]), Rel: uint8(v[4]), Load: uint8(v[5]), Tag: uint8(v[6])}
}

type liveERoute struct {
	P   netip.Prefix `json:"p"`
	NH  netip.Addr   `json:"nh,omitzero"`
	V   liveEVec     `json:"v"`
	Ext bool         `json:"ext,omitempty"`
	X   eExt         `json:"x,omitzero"`
	RID uint32       `json:"rid,omitempty"`
}

func toLiveERoute(r eRoute) liveERoute {
	return liveERoute{r.Prefix, r.NextHop, toLiveEVec(r.Vec), r.Ext, r.X, r.RID}
}

func (r liveERoute) route() eRoute {
	return eRoute{Prefix: r.P, NextHop: r.NH, Vec: r.V.vec(), Ext: r.Ext, X: r.X, RID: r.RID}
}

// liveEPath is a path; By counts from 1 in Nbrs, 0 is this router itself.
type liveEPath struct {
	By   int        `json:"by,omitempty"`
	Rt   liveERoute `json:"rt"`
	RD   uint64     `json:"rd,omitempty"`
	Vec  liveEVec   `json:"vec"`
	Dist uint64     `json:"dist"`
	Kind string     `json:"kind,omitempty"`
}

func toLiveEPath(by int, h *ePath) liveEPath {
	return liveEPath{by, toLiveERoute(h.rt), h.rd, toLiveEVec(h.vec), h.dist, h.kind}
}

func (h liveEPath) path() ePath {
	return ePath{rt: h.Rt.route(), rd: h.RD, vec: h.Vec.vec(), dist: h.Dist, kind: h.Kind}
}

type liveEIf struct {
	If   dvIface    `json:"if"`
	Src  netip.Addr `json:"src"`
	Link liveEVec   `json:"link"`
}

type liveEOut struct {
	Op    uint8     `json:"op"`
	Flags uint32    `json:"flags,omitempty"`
	Seq   uint32    `json:"seq"`
	TLVs  []byte    `json:"tlvs,omitempty"`
	Tries int       `json:"tries,omitempty"`
	First time.Time `json:"first,omitzero"`
}

type liveENbr struct {
	If      string         `json:"if"`
	Addr    netip.Addr     `json:"addr"`
	Handle  int            `json:"handle"`
	Up      bool           `json:"up"`
	GotInit bool           `json:"got_init"`
	InitSeq uint32         `json:"init_seq"`
	LastSeq uint32         `json:"last_seq"`
	Created time.Time      `json:"created"`
	UpSince time.Time      `json:"up_since,omitzero"`
	Hold    time.Duration  `json:"hold"`
	SRTT    time.Duration  `json:"srtt"`
	RTO     time.Duration  `json:"rto"`
	Retrans uint64         `json:"retrans,omitempty"`
	Version [4]uint8       `json:"version"`
	Wide    bool           `json:"wide,omitempty"`
	Stub    uint16         `json:"stub,omitempty"`
	IsStub  bool           `json:"is_stub,omitempty"`
	In      []liveERoute   `json:"in,omitempty"`
	Sent    []liveERoute   `json:"sent,omitempty"`
	Asks    []netip.Prefix `json:"asks,omitempty"`
	Q       []liveEOut     `json:"q,omitempty"`
}

type liveEWait struct {
	Nbr   int       `json:"nbr"`
	Since time.Time `json:"since"`
	SIA   int       `json:"sia,omitempty"`
	Asked bool      `json:"asked,omitempty"`
}

type liveEDest struct {
	P       netip.Prefix `json:"p"`
	Paths   []liveEPath  `json:"paths,omitempty"`
	Succ    int          `json:"succ"` // as By; -1: a neighbor that is no longer there
	Gone    bool         `json:"gone,omitempty"`
	FD      uint64       `json:"fd"`
	Dist    uint64       `json:"dist"`
	Rep     liveEPath    `json:"rep"`
	Since   time.Time    `json:"since"`
	Active  bool         `json:"active,omitempty"`
	Origin  string       `json:"origin,omitempty"`
	Waiting []liveEWait  `json:"waiting,omitempty"`
	Owed    []int        `json:"owed,omitempty"`
}

// handOver ends the instance without a word to the neighbors, and returns its state.
// The BFD sessions stay: BFD hands them over itself, after the protocols.
func (r *EIGRP) handOver() any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		return nil
	}
	for range 10 { // to the end of what is under way, so that only packets wait
		r.flush()
		if len(r.d.dirty)+len(r.d.queries)+len(r.d.replies) == 0 {
			break
		}
	}
	for _, i := range r.ifs {
		if i.conn != nil {
			r.hello(i) // the holding time begins anew
		}
	}
	r.started = false
	for _, i := range r.ifs {
		i.stopped.Store(true)
		i.conn = nil // it ends with the process; nothing leaves any more, whatever happens
	}
	if len(r.d.dirty)+len(r.d.queries)+len(r.d.replies) > 0 {
		return nil
	}
	return r.liveState()
}

func (r *EIGRP) liveState() *liveEIGRP {
	s := &liveEIGRP{AS: uint32(r.cfg.AF.AS), RID: r.rid(), Metric: r.m, Stub: r.cfg.AF.stubFlags(), Seq: r.seq,
		Summed: r.summed, Links: map[int]liveEVec{}}
	for k, v := range r.links {
		s.Links[k] = toLiveEVec(v)
	}
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		i := r.ifs[n]
		s.Ifs = append(s.Ifs, liveEIf{i.dvIface, i.src, toLiveEVec(i.link)})
	}
	ix := map[ePeer]int{{}: 0}
	for _, n := range r.sortedNbrs() {
		l := liveENbr{If: n.If, Addr: n.Addr, Handle: n.handle, Up: n.up, GotInit: n.gotInit, InitSeq: n.initSeq, LastSeq: n.lastSeq,
			Created: n.created, UpSince: n.upSince, Hold: n.hold, SRTT: n.srtt, RTO: n.rto, Retrans: n.retrans,
			Version: n.version, Wide: n.wide, Stub: n.stub, IsStub: n.isStub}
		for _, rt := range n.in {
			l.In = append(l.In, toLiveERoute(rt))
		}
		for p, a := range n.sent {
			a.rt.Prefix = p
			l.Sent = append(l.Sent, toLiveERoute(a.rt))
		}
		for p := range n.asks {
			l.Asks = append(l.Asks, p)
		}
		for _, o := range n.q {
			l.Q = append(l.Q, liveEOut{o.op, o.flags, o.seq, o.tlvs, o.tries, o.first})
		}
		s.Nbrs = append(s.Nbrs, l)
		ix[n.ePeer] = len(s.Nbrs)
	}
	for p, e := range r.d.dests {
		l := liveEDest{P: p, Succ: -1, Gone: e.gone, FD: e.fd, Dist: e.dist, Rep: toLiveEPath(0, &e.rep), Since: e.since, Active: e.active, Origin: e.origin}
		if k, ok := ix[e.succ]; ok {
			l.Succ = k
		}
		for k, h := range e.paths {
			l.Paths = append(l.Paths, toLiveEPath(ix[k], h))
		}
		for k, w := range e.waiting {
			l.Waiting = append(l.Waiting, liveEWait{ix[k], w.since, w.sia, w.asked})
		}
		for k := range e.owed {
			l.Owed = append(l.Owed, ix[k])
		}
		s.Dests = append(s.Dests, l)
	}
	for _, h := range r.local {
		s.Local = append(s.Local, toLiveEPath(0, h))
	}
	return s
}

// takeOver goes on with the state of the previous process. It reports whether it could.
func (r *EIGRP) takeOver() bool {
	return r.live.restore(r.now(), r.log, r.setLive, r.reset)
}

func (r *EIGRP) setLive(raw []byte) error {
	s := &liveEIGRP{}
	if err := json.Unmarshal(raw, s); err != nil {
		return err
	}
	if err := errors.Join(liveFit("the autonomous system", s.AS, uint32(r.cfg.AF.AS)), liveFit("the router ID", s.RID, r.rid()),
		liveFit("the metric", s.Metric, r.m), liveFit("the stub setting", s.Stub, r.cfg.AF.stubFlags())); err != nil {
		return err
	}
	now := r.now()
	at := func(t time.Time) time.Time { return liveTime(now, t) }
	r.seq = s.Seq
	for k, v := range s.Links {
		r.links[k] = v.vec()
	}
	for _, l := range s.Ifs {
		conf, passive, ok := r.cfg.iface(&l.If)
		if !ok {
			continue
		}
		r.ifs[l.If.Name] = &eIf{dvIface: l.If, conf: conf, passive: passive, src: l.Src, link: l.Link.vec(), static: r.staticOn(&l.If)}
	}
	peers := []ePeer{{}}
	for _, l := range s.Nbrs {
		k := ePeer{l.If, l.Addr}
		peers = append(peers, k)
		i := r.ifs[l.If]
		if i == nil {
			return errors.New("interface " + l.If + " does not run the protocol any more")
		}
		// The holding time begins when this router can hear it again. What it sent to the group
		// out of turn meanwhile is lost, so cr is false: it repeats that for this router alone.
		n := &eNbr{ePeer: k, i: i, handle: l.Handle, up: l.Up, gotInit: l.GotInit, initSeq: l.InitSeq, lastSeq: l.LastSeq,
			created: at(l.Created), upSince: at(l.UpSince), hold: l.Hold, expires: now.Add(l.Hold), srtt: l.SRTT, rto: l.RTO, retrans: l.Retrans,
			version: l.Version, wide: l.Wide, stub: l.Stub, isStub: l.IsStub,
			in: map[netip.Prefix]eRoute{}, sent: map[netip.Prefix]eAdv{}, asks: map[netip.Prefix]bool{}}
		for _, rt := range l.In {
			n.in[rt.P] = rt.route()
		}
		for _, rt := range l.Sent {
			n.sent[rt.P] = eAdv{rt.route()}
		}
		for _, p := range l.Asks {
			n.asks[p] = true
		}
		for _, o := range l.Q {
			n.q = append(n.q, &eOut{op: o.Op, flags: o.Flags, seq: o.Seq, tlvs: o.TLVs, tries: o.Tries, first: at(o.First), next: now})
		}
		r.handles = max(r.handles, l.Handle+1)
		r.nbrs[k] = n
	}
	for _, l := range s.Dests {
		e := &eDest{prefix: l.P, paths: map[ePeer]*ePath{}, gone: l.Gone, fd: l.FD, dist: l.Dist, rep: l.Rep.path(), since: at(l.Since), active: l.Active, origin: l.Origin}
		if l.Succ >= 0 {
			e.succ = peers[l.Succ]
		} else {
			e.succ, e.gone = ePeer{If: "-"}, true
		}
		for _, h := range l.Paths {
			x := h.path()
			e.paths[peers[h.By]] = &x
		}
		if l.Active {
			e.waiting, e.owed = map[ePeer]*eWait{}, map[ePeer]bool{}
			for _, w := range l.Waiting {
				e.waiting[peers[w.Nbr]] = &eWait{since: at(w.Since), sia: w.SIA, asked: w.Asked}
			}
			for _, k := range l.Owed {
				e.owed[peers[k]] = true
			}
		}
		r.d.dests[l.P] = e
		r.d.dirty[l.P] = true // writes it to the RIB, and tells a neighbor what it was not told
	}
	for _, l := range s.Local {
		x := l.path()
		r.local[l.Rt.P] = &x
	}
	maps.Copy(r.summed, s.Summed)
	up := 0
	for _, n := range r.sortedNbrs() {
		r.reevaluate(n) // the same, unless this version judges otherwise
		if n.up {
			up++
			r.watchBFD(n)
		}
	}
	r.log.Info("live upgrade: going on", "neighbors", up, "prefixes", len(s.Dests))
	return nil
}

// liveTick ends the takeover.
func (r *EIGRP) liveTick(now time.Time) {
	if r.live == nil {
		return
	}
	waiting := false
	for _, i := range r.ifs {
		waiting = waiting || i.conn == nil && !i.passive
	}
	if r.live.over(now, waiting) {
		r.live.done(r.mrib)
		r.live = nil
	}
}
