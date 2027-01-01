package main

// Babel across a live upgrade (dv_live.go): the router-id and sequence number, every route
// with its origin, the feasibility distances, the neighbors with their Hello history, and the
// acknowledgments still missing. The new process knows how near the old one has claimed to be
// to each prefix, so the feasibility condition holds and it needs no quiet time (startQuiet).

import (
	"encoding/json"
	"errors"
	"net/netip"
	"time"
)

type liveBabel struct {
	ID    babelID        `json:"id"`
	Seqno uint16         `json:"seqno"`
	Nonce uint16         `json:"nonce"`
	Epoch time.Time      `json:"epoch"`
	Ifs   []liveBIf      `json:"ifs"`
	Nbrs  []liveBNbr     `json:"nbrs,omitempty"`
	Table []liveBEntry   `json:"table"`
	Src   []liveBSrc     `json:"src,omitempty"`
	Reqs  []liveBReq     `json:"reqs,omitempty"`
	Acks  []liveBAckWait `json:"acks,omitempty"`
}

type liveBIf struct {
	Link     babelLink             `json:"link"`
	HelloSeq uint16                `json:"hello_seq"`
	Hellos   int                   `json:"hellos"`
	Pending  map[netip.Prefix]bool `json:"pending,omitempty"`
	Sent     []netip.Prefix        `json:"sent,omitempty"`
	Index    []byte                `json:"index,omitempty"`
	PC       uint32                `json:"pc,omitempty"`
	Auth     []liveBAuth           `json:"auth,omitempty"`
}

// liveBAuth is the packet counter of a neighbor.
type liveBAuth struct {
	Addr   netip.Addr `json:"addr"`
	Index  []byte     `json:"index"`
	PC     [2]uint32  `json:"pc"`
	SeenAt time.Time  `json:"seen"`
}

type liveBHist struct {
	Known    bool          `json:"known,omitempty"`
	Got      uint16        `json:"got,omitempty"`
	Next     uint16        `json:"next,omitempty"`
	Interval time.Duration `json:"interval,omitempty"`
	Waits    bool          `json:"waits,omitempty"` // for another Hello
}

type liveBNbr struct {
	If       string        `json:"if"`
	Addr     netip.Addr    `json:"addr"`
	Since    time.Time     `json:"since"`
	Heard    time.Time     `json:"heard"`
	MC       liveBHist     `json:"mc"`
	UC       liveBHist     `json:"uc"`
	RxCost   uint16        `json:"rxcost"`
	TxCost   uint16        `json:"txcost"`
	Cost     uint16        `json:"cost"`
	IHUUntil time.Time     `json:"ihu_until"`
	HisTx    uint32        `json:"his_tx,omitempty"`
	HisRx    uint32        `json:"his_rx,omitempty"`
	Stamped  bool          `json:"stamped,omitempty"`
	RTT      time.Duration `json:"rtt,omitempty"`
	RTTs     int           `json:"rtts,omitempty"`
	Penalty  int           `json:"penalty,omitempty"`
}

type liveBRoute struct {
	Nbr      int           `json:"nbr"` // in Nbrs
	ID       babelID       `json:"id"`
	Seqno    uint16        `json:"seqno"`
	Ref      uint16        `json:"ref"`
	NH       netip.Addr    `json:"nh"`
	Interval time.Duration `json:"interval"`
	Expire   time.Time     `json:"expire"`
	Asked    bool          `json:"asked,omitempty"`
	Last     uint16        `json:"last,omitempty"`
	Smooth   float64       `json:"smooth,omitempty"`
	At       time.Time     `json:"at,omitzero"`
}

type liveBEntry struct {
	P          netip.Prefix   `json:"p"`
	Routes     []liveBRoute   `json:"routes,omitempty"`
	Local      *babelLocal    `json:"local,omitempty"`
	Sel        int            `json:"sel"` // in Routes, -1 without
	Since      time.Time      `json:"since"`
	ToldID     babelID        `json:"told_id,omitzero"`
	ToldMetric uint16         `json:"told_metric,omitempty"`
	Told       bool           `json:"told,omitempty"`
	Unsettled  bool           `json:"unsettled,omitempty"`
	Hold       time.Time      `json:"hold,omitzero"`
	Gen        int            `json:"gen,omitempty"`
	Waiting    map[string]int `json:"waiting,omitempty"` // by interface
}

type liveBSrc struct {
	P      netip.Prefix `json:"p"`
	ID     babelID      `json:"id"`
	Seqno  uint16       `json:"seqno"`
	Metric uint16       `json:"metric"`
	Used   time.Time    `json:"used"`
}

type liveBReq struct {
	P     netip.Prefix `json:"p"`
	ID    babelID      `json:"id"`
	Seqno uint16       `json:"seqno"`
	From  []int        `json:"from,omitempty"`
	Own   bool         `json:"own,omitempty"`
	Tries int          `json:"tries,omitempty"`
	Next  time.Time    `json:"next"`
}

type liveBAckItem struct {
	P   netip.Prefix `json:"p"`
	Gen int          `json:"gen,omitempty"`
}

type liveBAckWait struct {
	Nonce uint16         `json:"nonce"`
	If    string         `json:"if"`
	Nbrs  []int          `json:"nbrs"`
	Items []liveBAckItem `json:"items"`
}

// handOver ends the instance without a word to the neighbors, and returns its state.
// The BFD sessions stay: BFD hands them over itself, after the protocols.
func (r *Babel) handOver() any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started || r.quiet {
		return nil // nothing was announced yet: the next one begins as this one did
	}
	now := r.now()
	for _, i := range r.sortedIfs() { // what waits, and the Hello that the neighbors count on
		if !i.flushAt.IsZero() {
			i.flushAt = now
		}
		for _, n := range i.nbrs {
			if !n.q.due.IsZero() {
				n.q.due = now
			}
		}
		r.flush(i, now)
		if i.conn != nil {
			r.sayHello(i, now)
		}
	}
	r.started = false
	s := r.liveState()
	for _, i := range r.ifs {
		i.stopped.Store(true)
		i.conn = nil // it ends with the process; nothing leaves any more, whatever happens
	}
	return s
}

func (r *Babel) liveState() *liveBabel {
	s := &liveBabel{ID: r.id, Seqno: r.seqno, Nonce: r.nonce, Epoch: r.epoch}
	ix := map[*babelNbr]int{}
	hist := func(h babelHist) liveBHist {
		return liveBHist{h.known, h.got, h.next, h.interval, !h.until.IsZero()}
	}
	for _, i := range r.sortedIfs() {
		l := liveBIf{Link: i.babelLink, HelloSeq: i.helloSeq, Hellos: i.hellos, Pending: i.pending, Sent: babelSorted(i.sent), Index: i.index, PC: i.pc}
		for a, st := range i.auth {
			if st.known {
				l.Auth = append(l.Auth, liveBAuth{a, st.index, st.pc, st.seenAt})
			}
		}
		s.Ifs = append(s.Ifs, l)
		for a, n := range i.nbrs {
			if n.bfdDown {
				continue // unusable, and its BFD session begins anew: so does the neighbor
			}
			ix[n] = len(s.Nbrs)
			s.Nbrs = append(s.Nbrs, liveBNbr{If: i.Name, Addr: a, Since: n.since, Heard: n.heard, MC: hist(n.mc), UC: hist(n.uc),
				RxCost: n.rxcost, TxCost: n.txcost, Cost: n.cost, IHUUntil: n.ihuUntil, HisTx: n.hisTx, HisRx: n.hisRx, Stamped: n.stamped,
				RTT: n.rtt, RTTs: n.rtts, Penalty: n.penalty})
		}
	}
	for p, e := range r.table {
		l := liveBEntry{P: p, Local: e.local, Sel: -1, Since: e.since, ToldID: e.toldID, ToldMetric: e.toldMetric, Told: e.told, Unsettled: e.unsettled, Hold: e.hold, Gen: e.gen}
		for _, t := range r.sortedRoutes(e) {
			k, ok := ix[t.nbr]
			if !ok {
				continue
			}
			if t == e.sel {
				l.Sel = len(l.Routes)
			}
			l.Routes = append(l.Routes, liveBRoute{k, t.id, t.seqno, t.ref, t.nh, t.interval, t.expire, t.asked, t.last, t.smooth, t.at})
		}
		for i, gen := range e.waiting {
			if l.Waiting == nil {
				l.Waiting = map[string]int{}
			}
			l.Waiting[i.Name] = gen
		}
		s.Table = append(s.Table, l)
	}
	for k, x := range r.src {
		s.Src = append(s.Src, liveBSrc{k.p, k.id, x.seqno, x.metric, x.used})
	}
	known := func(m map[*babelNbr]bool) (out []int) {
		for n := range m {
			if k, ok := ix[n]; ok {
				out = append(out, k)
			}
		}
		return out
	}
	for k, q := range r.reqs {
		s.Reqs = append(s.Reqs, liveBReq{k.p, k.id, q.seqno, known(q.from), q.own, q.tries, q.next})
	}
	for nonce, a := range r.acks {
		l := liveBAckWait{Nonce: nonce, If: a.i.Name, Nbrs: known(a.nbrs)}
		for _, x := range a.items {
			l.Items = append(l.Items, liveBAckItem{x.p, x.gen})
		}
		s.Acks = append(s.Acks, l)
	}
	return s
}

// takeOver goes on with the state of the previous process. It reports whether it could.
func (r *Babel) takeOver() bool {
	return r.live.restore(r.now(), r.log, r.setLive, func() {
		r.id, r.quiet = babelID{}, true
		clear(r.ifs)
		clear(r.table)
		clear(r.src)
		clear(r.reqs)
		clear(r.acks)
	})
}

func (r *Babel) setLive(raw []byte) error {
	s := &liveBabel{}
	if err := json.Unmarshal(raw, s); err != nil {
		return err
	}
	if !s.ID.valid() {
		return errors.New("no router-id")
	}
	if id, err := parseBabelID(r.cfg.Conf.RouterID); err == nil && id != s.ID {
		return errors.New("the router-id is another")
	}
	now := r.now()
	at := func(t time.Time) time.Time { return liveTime(now, t) }
	r.id, r.seqno, r.nonce, r.epoch = s.ID, s.Seqno, s.Nonce, at(s.Epoch)
	for _, l := range s.Ifs {
		conf, ok := r.cfg.Ifaces[l.Link.Name]
		if !ok {
			return errors.New("interface " + l.Link.Name + " does not run the protocol any more")
		}
		i := &babelIf{babelLink: l.Link, conf: conf, par: conf.params(l.Link.Wireless), passive: r.cfg.passive(&l.Link),
			nbrs: map[netip.Addr]*babelNbr{}, auth: map[netip.Addr]*babelAuthState{}, pending: map[netip.Prefix]bool{}, sent: map[netip.Prefix]bool{},
			helloSeq: l.HelloSeq, hellos: l.Hellos, index: l.Index, pc: l.PC, why: "taken over"}
		for p, urgent := range l.Pending {
			i.pending[p] = urgent
		}
		for _, p := range l.Sent {
			i.sent[p] = true
		}
		for _, a := range l.Auth {
			i.auth[a.Addr] = &babelAuthState{known: true, index: a.Index, pc: a.PC, seenAt: at(a.SeenAt)}
		}
		r.ifs[i.Name] = i
	}
	var nbrs []*babelNbr
	// Nobody heard the Hellos that came while no socket was open: the neighbor is not to blame,
	// and the next one is due from when there is one (liveTick).
	hist := func(h liveBHist) babelHist {
		out := babelHist{known: h.Known, got: h.Got, next: h.Next, interval: h.Interval, away: h.Known}
		if h.Waits {
			out.until = now.Add(h.Interval * 3 / 2)
		}
		return out
	}
	for _, l := range s.Nbrs {
		i := r.ifs[l.If]
		n := &babelNbr{i: i, addr: l.Addr, since: at(l.Since), heard: at(l.Heard), mc: hist(l.MC), uc: hist(l.UC), rxcost: l.RxCost, txcost: l.TxCost,
			cost: l.Cost, ihuUntil: at(l.IHUUntil), hisTx: l.HisTx, hisRx: l.HisRx, stamped: l.Stamped,
			rtt: l.RTT, hasRTT: l.RTTs > 0, rtts: l.RTTs, penalty: l.Penalty,
			q: babelQueue{ask: map[netip.Prefix]bool{}, reqs: map[babelKey]babelSeqnoAsk{}, pending: map[netip.Prefix]bool{}}}
		if t := now.Add(3 * i.par.Hello); n.ihuUntil.Before(t) {
			n.ihuUntil = t
		}
		i.nbrs[l.Addr] = n
		nbrs = append(nbrs, n)
	}
	for _, x := range s.Src {
		r.src[babelKey{x.P, x.ID}] = &babelSrc{x.Seqno, x.Metric, at(x.Used)}
	}
	for _, l := range s.Table {
		e := r.entry(l.P)
		e.local, e.since, e.toldID, e.toldMetric, e.told = l.Local, at(l.Since), l.ToldID, l.ToldMetric, l.Told
		e.unsettled, e.hold, e.gen = l.Unsettled, at(l.Hold), l.Gen
		for k, x := range l.Routes {
			t := &babelRoute{nbr: nbrs[x.Nbr], id: x.ID, seqno: x.Seqno, ref: x.Ref, nh: x.NH, interval: x.Interval, expire: at(x.Expire), asked: x.Asked,
				last: x.Last, smooth: x.Smooth, at: at(x.At)}
			e.routes[t.nbr] = t
			if k == l.Sel {
				e.sel, e.was = t, t
			}
		}
		for ifn, gen := range l.Waiting {
			if e.waiting == nil {
				e.waiting = map[*babelIf]int{}
			}
			e.waiting[r.ifs[ifn]] = gen
		}
	}
	of := func(l []int) map[*babelNbr]bool {
		m := map[*babelNbr]bool{}
		for _, k := range l {
			m[nbrs[k]] = true
		}
		return m
	}
	for _, x := range s.Reqs {
		r.reqs[babelKey{x.P, x.ID}] = &babelReq{seqno: x.Seqno, from: of(x.From), own: x.Own, tries: x.Tries, next: at(x.Next)}
	}
	for _, x := range s.Acks {
		a := &babelAckWaitFor{i: r.ifs[x.If], nbrs: of(x.Nbrs), next: now.Add(babelAckWait)}
		if a.i == nil || len(a.nbrs) == 0 {
			continue
		}
		for _, y := range x.Items {
			a.items = append(a.items, babelAckItem{y.P, y.Gen})
		}
		r.acks[x.Nonce] = a
	}
	for p, e := range r.table {
		for i := range e.waiting {
			if i == nil || e.hold.IsZero() {
				return errors.New("prefix " + p.String() + " waits for nobody")
			}
		}
	}
	// From here on nothing fails.
	r.quiet = false
	for p, e := range r.table {
		if !e.hold.IsZero() && p.Bits() > 0 {
			r.mrib.Set(&Route{Prefix: p, Proto: "babel", Type: "unreachable", Distance: babelHoldDist})
		}
		for _, t := range r.sortedRoutes(e) {
			if !r.permitted(false, t.nbr.i, p) { // as after a change of the configuration
				delete(e.routes, t.nbr)
				if e.sel == t {
					e.sel = nil
				}
			}
		}
		r.choose(p, e) // writes the route
	}
	for _, n := range nbrs {
		r.syncBFD(n)
	}
	r.log.Info("live upgrade: going on", "neighbors", len(nbrs), "prefixes", len(s.Table))
	return nil
}

// liveTick ends the takeover.
func (r *Babel) liveTick(now time.Time) {
	if r.live == nil {
		return
	}
	waiting := false
	for _, i := range r.sortedIfs() {
		if i.conn != nil || i.passive || !i.LL.IsValid() {
			continue
		}
		waiting = true
		for _, n := range i.nbrs {
			for _, h := range []*babelHist{&n.mc, &n.uc} {
				if t := now.Add(h.interval * 3 / 2); h.away && !h.until.IsZero() && h.until.Before(t) {
					h.until = t
				}
			}
			if t := now.Add(3 * i.par.Hello); n.ihuUntil.Before(t) {
				n.ihuUntil = t
			}
		}
	}
	// Started anew it does not know what it has claimed to be: the old routes could be part of
	// a loop, as after a crash (babelDropLeftovers).
	if r.live.fresh || r.live.over(now, waiting) {
		r.live.done(r.mrib)
		r.live = nil
	}
}
