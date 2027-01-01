package main

import (
	"cmp"
	"maps"
	"math/bits"
	"net/netip"
	"slices"
	"time"
)

// Babel's neighbors: Hellos and their history, IHUs, round-trip times and the cost of the
// link (RFC 8966 section 3.4 and appendix A, RFC 9616), and writing what waits for them.

// babelHist is the history of a neighbor's multicast or unicast Hellos (appendix A.1).
type babelHist struct {
	known    bool
	got      uint16 // the last 16, the newest in the highest bit
	next     uint16 // the sequence number expected
	interval time.Duration
	until    time.Time // when the next one counts as lost
	away     bool      // nobody listened here (babel_live.go): the next one says how many were not lost
}

// hello notes one that arrived; restarted is true when it does not continue the history.
func (h *babelHist) hello(seqno uint16, interval time.Duration, now time.Time) (restarted bool) {
	if h.known {
		d := int(int16(seqno - h.next))
		switch {
		case d > 16 || d < -16:
			return true
		case d > 0 && h.away:
		case d < 0: // it sends less often than we thought: these were not lost
			h.got <<= -d
		default:
			h.got >>= d
		}
	}
	h.known, h.away = true, false
	h.got, h.next = h.got>>1|0x8000, seqno+1
	if interval > 0 {
		h.interval, h.until = interval, now.Add(interval*3/2)
	}
	return false
}

func (h *babelHist) tick(now time.Time) (lost bool) {
	for !h.until.IsZero() && !now.Before(h.until) {
		h.got >>= 1
		h.next++
		lost = true
		if h.got == 0 {
			h.until = time.Time{}
			break
		}
		h.until = h.until.Add(h.interval)
	}
	return lost
}

type babelSeqnoAsk struct {
	seqno uint16
	hops  byte
}

// babelQueue is what waits to be sent to one neighbor.
type babelQueue struct {
	due     time.Time
	acks    []uint16
	all     bool // ask for its table
	ask     map[netip.Prefix]bool
	reqs    map[babelKey]babelSeqnoAsk
	pending map[netip.Prefix]bool // updates it has asked for
	full    bool                  // it asked for the table
	dumped  time.Time
}

type babelNbr struct {
	i     *babelIf
	addr  netip.Addr
	since time.Time
	heard time.Time

	mc, uc   babelHist
	rxcost   uint16
	txcost   uint16
	ihuUntil time.Time
	cost     uint16
	ihuDue   bool

	hisTx, hisRx uint32 // timestamps: its last Hello was sent and received then
	stamped      bool
	rtt          time.Duration
	hasRTT       bool
	rtts         int // samples taken, up to babelRTTFirst
	penalty      int // what the round-trip time adds to the cost now

	q       babelQueue
	bfdStop func()
	bfdDown bool
}

func (r *Babel) uni(n *babelNbr) *babelQueue { return &n.q }

func (r *Babel) nbrAlive(n *babelNbr) bool { return r.ifs[n.i.Name] == n.i && n.i.nbrs[n.addr] == n }

func (r *Babel) newNbr(i *babelIf, from netip.Addr) *babelNbr {
	n := &babelNbr{i: i, addr: from, since: r.now(), rxcost: babelInfinity, txcost: babelInfinity, cost: babelInfinity,
		q: babelQueue{ask: map[netip.Prefix]bool{}, reqs: map[babelKey]babelSeqnoAsk{}, pending: map[netip.Prefix]bool{}}}
	i.nbrs[from] = n
	i.burst = max(i.burst, 2)
	r.helloSoon(i)
	return n
}

func (r *Babel) dropNbr(n *babelNbr) {
	n.stopBFD()
	if n.cost != babelInfinity {
		r.log.Info("neighbor down", "if", n.i.Name, "nbr", n.addr)
	}
	n.cost = babelInfinity
	delete(n.i.nbrs, n.addr)
	r.retractAll(n)
	for _, q := range r.reqs {
		delete(q.from, n)
	}
	for k, a := range r.acks {
		if delete(a.nbrs, n); len(a.nbrs) == 0 {
			delete(r.acks, k) // it has not said that it knows: the hold time runs out
		}
	}
}

func (n *babelNbr) stopBFD() {
	if n.bfdStop != nil {
		n.bfdStop()
		n.bfdStop = nil
	}
	n.bfdDown = false
}

func (r *Babel) syncBFD(n *babelNbr) {
	if r.bfd == nil || n.cost == babelInfinity || n.bfdStop != nil || !r.cfg.bfdOn(n.i.conf) {
		return
	}
	var was bool
	// was is set before the first call gets r.mu. Of a session that is up already the end
	// must count.
	n.bfdStop, was = r.bfd.watch(n.addr, n.i.LL, n.i.Name, false, "", func(up bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if n.bfdStop == nil || !r.started || !r.nbrAlive(n) || up == was {
			return
		}
		was = up
		if n.bfdDown = !up; !up {
			r.log.Warn("bfd down", "if", n.i.Name, "nbr", n.addr)
		}
		r.setCost(n)
		r.wake()
	})
}

func (r *Babel) helloFrom(n *babelNbr, u *babelTLV, at uint32) {
	h := &n.mc
	if u.Flags&babelHelloUnicast != 0 {
		h = &n.uc
	}
	now := r.now()
	interval := time.Duration(u.Interval) * 10 * time.Millisecond
	if h.hello(u.Seqno, interval, now) {
		// it has restarted: nothing of before holds
		from, i := n.addr, n.i
		r.log.Info("neighbor restarted", "if", i.Name, "nbr", from)
		r.dropNbr(n)
		n = r.newNbr(i, from)
		n.heard = now
		h = &n.mc
		if u.Flags&babelHelloUnicast != 0 {
			h = &n.uc
		}
		h.hello(u.Seqno, interval, now)
	}
	if len(u.Stamps) > 0 {
		n.hisTx, n.hisRx, n.stamped = u.Stamps[0], at, true
	}
	r.setCost(n)
}

const babelStampMax = 180_000_000 // 3 minutes in microseconds: older timestamps say nothing

func (r *Babel) ihuFrom(n *babelNbr, u, hello *babelTLV, at uint32) {
	if u.Metric == babelInfinity && n.txcost != babelInfinity { // it has forgotten us: two Hellos bring it back
		n.i.burst = max(n.i.burst, 2)
		r.helloSoon(n.i)
	}
	n.txcost = u.Metric
	n.ihuUntil = r.now().Add(babelHoldFor(time.Duration(max(u.Interval, 1)) * 10 * time.Millisecond))
	if len(u.Stamps) >= 2 && hello != nil && len(hello.Stamps) > 0 {
		here, there := at-u.Stamps[0], hello.Stamps[0]-u.Stamps[1]
		if here < babelStampMax && there <= here {
			n.sampleRTT(time.Duration(here-there) * time.Microsecond)
		}
	}
	r.setCost(n)
}

// The first packets on a link can wait for seconds, for the handshake of a WireGuard tunnel
// for example. In an average that begins with such a time it would count for a minute, so
// the lowest of the first samples is taken, and the average begins there.
const babelRTTFirst = 8

func (n *babelNbr) sampleRTT(d time.Duration) {
	switch {
	case n.rtts == 0:
		n.rtt = d
	case n.rtts < babelRTTFirst:
		n.rtt = min(n.rtt, d)
	default:
		n.rtt = (n.rtt*836 + d*164) / 1000 // RFC 9616 section 4.1
	}
	n.hasRTT, n.rtts = true, min(n.rtts+1, babelRTTFirst)
}

// rttPenalty maps the round-trip time to a cost (RFC 9616 section 3.3). Small changes are
// left out: every change of the cost is a change of all the routes.
func (n *babelNbr) rttPenalty() int {
	p := &n.i.par
	v := 0
	switch {
	case !n.hasRTT || p.Penalty == 0 || n.rtt <= p.RTTMin:
	case n.rtt >= p.RTTMax:
		v = p.Penalty
	default:
		v = int(int64(p.Penalty) * int64(n.rtt-p.RTTMin) / int64(p.RTTMax-p.RTTMin))
	}
	if d := v - n.penalty; v == 0 || v == p.Penalty || max(d, -d) > p.Penalty/16 {
		n.penalty = v
	}
	return n.penalty
}

// linkCost computes the cost of receiving from the neighbor and of the link (appendix A.2).
func (n *babelNbr) linkCost() (rx, cost uint16) {
	p := &n.i.par
	if p.Type != babelWireless { // 2 of the last 3 Hellos
		if bits.OnesCount16(n.mc.got>>13) < 2 && bits.OnesCount16(n.uc.got>>13) < 2 {
			return babelInfinity, babelInfinity
		}
		return p.Cost, n.txcost
	}
	// ETX: the share of Hellos received, recent ones counting more, as babeld computes it
	got := n.mc.got
	if got == 0 {
		got = n.uc.got
	}
	if got&0xfff0 == 0 {
		return babelInfinity, babelInfinity
	}
	a := (uint32(got)&0x8000)>>2 + (uint32(got)&0x4000)>>1 + uint32(got)&0x3fff + 1
	rx = uint16(min(uint32(p.Cost)*0x8000/a, babelInfinity-1))
	if n.txcost == babelInfinity {
		return rx, babelInfinity
	}
	return rx, uint16(min(uint32(max(n.txcost, 256))*0x8000/a, babelInfinity-1))
}

// setCost recomputes a neighbor's cost and does what follows from a change.
func (r *Babel) setCost(n *babelNbr) {
	rx, cost := n.linkCost()
	if cost != babelInfinity {
		cost = uint16(min(uint32(cost)+uint32(n.rttPenalty()), babelInfinity-1))
	}
	if n.bfdDown {
		cost = babelInfinity
	}
	if (rx == babelInfinity) != (n.rxcost == babelInfinity) {
		n.ihuDue = true
		r.helloSoon(n.i)
	}
	old := n.cost
	n.rxcost, n.cost = rx, cost
	if cost == old {
		r.syncBFD(n)
		return
	}
	switch {
	case old == babelInfinity:
		r.log.Info("neighbor up", "if", n.i.Name, "nbr", n.addr, "cost", cost)
		n.since = r.now()
		n.q.all = true
		r.uniSoon(n)
		r.syncBFD(n)
	case cost == babelInfinity:
		r.log.Info("neighbor down", "if", n.i.Name, "nbr", n.addr)
		n.since = r.now()
	}
	r.recost(n)
}

// ---- timers

func (r *Babel) jitter(from, to time.Duration) time.Duration {
	return from + time.Duration(r.rng(int64(to-from)+1))
}

// soon has an interface's waiting updates sent within d.
func (r *Babel) soon(i *babelIf, d time.Duration) {
	if t := r.now().Add(r.jitter(d/10, d)); i.flushAt.IsZero() || t.Before(i.flushAt) {
		i.flushAt = t
	}
}

func (r *Babel) uniSoon(n *babelNbr) {
	if t := r.now().Add(r.jitter(5*time.Millisecond, 30*time.Millisecond)); n.q.due.IsZero() || t.Before(n.q.due) {
		n.q.due = t
	}
}

func (r *Babel) helloSoon(i *babelIf) {
	if t := r.now().Add(r.jitter(10*time.Millisecond, min(i.par.Hello/10, 200*time.Millisecond)+20*time.Millisecond)); t.Before(i.nextHello) {
		i.nextHello = t
	}
}

func (r *Babel) ifTimers(i *babelIf, now time.Time) {
	if i.conn == nil {
		return
	}
	for _, n := range i.nbrs {
		a, b := n.mc.tick(now), n.uc.tick(now)
		if a || b {
			if n.mc.got == 0 && n.uc.got == 0 {
				r.dropNbr(n)
				continue
			}
			r.setCost(n)
		}
		if n.txcost != babelInfinity && !now.Before(n.ihuUntil) {
			n.txcost = babelInfinity
			r.setCost(n)
		}
	}
	if !now.Before(i.nextUpdate) {
		i.full = true
		i.flushAt = now
		i.nextUpdate = now.Add(r.jitter(i.par.Update*3/4, i.par.Update))
	}
	if !now.Before(i.nextHello) {
		r.sayHello(i, now)
	}
}

// sayHello sends a Hello, with an IHU to every neighbor when one is due. A packet with
// timestamps of the neighbor needs one of its own, so each packet begins with a Hello.
func (r *Babel) sayHello(i *babelIf, now time.Time) {
	i.nextHello = now.Add(r.jitter(i.par.Hello*3/4, i.par.Hello))
	often := i.burst > 0 || i.par.Type == babelWireless || i.par.Penalty > 0 || i.hellos%3 == 0
	i.hellos++
	if r.quiet {
		i.nextHello = now.Add(r.jitter(100*time.Millisecond, 200*time.Millisecond))
	}
	if i.burst > 0 {
		i.burst--
		if i.burst > 0 {
			r.helloSoon(i)
		}
	}
	r.sendAll(i, func(p *babelPacker) {
		p.head = func(p *babelPacker) {
			p.hello(i.helloSeq, babelCS(i.par.Hello))
			i.helloSeq++
		}
		p.room(0)
		for _, a := range slices.SortedFunc(maps.Keys(i.nbrs), netip.Addr.Compare) {
			n := i.nbrs[a]
			if !often && !n.ihuDue {
				continue
			}
			n.ihuDue = false
			var stamps []uint32
			if n.stamped {
				stamps = []uint32{n.hisTx, n.hisRx}
			}
			p.ihu(a, n.rxcost, babelCS(3*i.par.Hello), stamps)
		}
		if r.quiet && r.quietUntil.Sub(now) > 50*time.Millisecond { // not where it could overtake the first updates
			p.tlv(babelUpdate, []byte{0, 0, 0, 0}, be16s(i.updateCS(), r.seqno, babelInfinity))
		}
	})
}

// ---- sending

func (r *Babel) stamp(t time.Time) uint32 { return uint32(t.Sub(r.epoch).Microseconds()) }

// sendAll writes packets to the group.
func (r *Babel) sendAll(i *babelIf, f func(*babelPacker)) { r.send(i, babelGroup, f) }

// sendNow writes packets to one neighbor.
func (r *Babel) sendNow(i *babelIf, to netip.Addr, f func(*babelPacker)) { r.send(i, to, f) }

func (r *Babel) send(i *babelIf, to netip.Addr, f func(*babelPacker)) {
	if i.conn == nil {
		return
	}
	p := &babelPacker{max: max(i.MTU-48, 512)}
	if i.conf.KeyChain != "" {
		p.max -= babelSignSize
	}
	f(p)
	dst := netip.AddrPortFrom(to, babelPort)
	for _, k := range p.finish() {
		s, ok := r.sign(i)
		if !ok {
			return
		}
		if err := i.conn.Send(dst, k.seal(r.stamp(r.now()), s, netip.AddrPortFrom(i.LL, babelPort), dst)); err != nil {
			r.log.Debug("send failed", "if", i.Name, "to", to, "err", err)
			continue
		}
		i.txPackets++
	}
}

// announce makes the update of a prefix for an interface. force: say something in any
// case. direct: a neighbor has asked for this prefix, split horizon does not matter.
func (r *Babel) announce(i *babelIf, p netip.Prefix, force, direct bool) (u babelOut, ok bool) {
	e := r.table[p]
	// The sequence number of a retraction means nothing in RFC 8966, but babeld opens its entry
	// for a new router-id with it: with 0, half of all later numbers would look older to it.
	u = babelOut{Prefix: p, ID: r.id, Seqno: r.seqno, Metric: babelInfinity, Interval: i.updateCS()}
	if p.Addr().Is4() && len(i.V4) > 0 {
		u.NextHop4 = i.V4[0].Addr()
	}
	id, seqno, metric, have := r.current(e)
	if have && !direct && i.par.Split && e.local == nil && e.sel.nbr.i == i || have && !r.permitted(true, i, p) {
		have = false
	}
	if !have {
		if !force && !i.sent[p] {
			return u, false
		}
		if !direct {
			delete(i.sent, p)
		}
		return u, true
	}
	i.sent[p] = true
	u.ID, u.Seqno, u.Metric = id, seqno, metric
	if id != r.id { // the feasibility distance (section 3.7.3)
		k := babelKey{p, id}
		s := r.src[k]
		if s == nil {
			s = &babelSrc{seqno, metric, time.Time{}}
			r.src[k] = s
		} else if seqnoLess(s.seqno, seqno) {
			s.seqno, s.metric = seqno, metric
		} else if s.seqno == seqno {
			s.metric = min(s.metric, metric)
		}
		s.used = r.now()
	}
	return u, true
}

// babelCmp orders prefixes: IPv4 first, then by address and length.
func babelCmp(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) }

func babelSorted(m map[netip.Prefix]bool) []netip.Prefix {
	return slices.SortedFunc(maps.Keys(m), babelCmp)
}

// flush sends what is due on an interface. A sequence number request goes after the update of
// its prefix: a neighbor that still routes through this router when the request arrives has to
// pass it to another neighbor than the one it will use, and babeld then takes the request for
// under way, however often it is repeated, although the origin never gets it.
func (r *Babel) flush(i *babelIf, now time.Time) {
	if i.conn == nil {
		return
	}
	var due []*babelNbr
	for _, a := range slices.SortedFunc(maps.Keys(i.nbrs), netip.Addr.Compare) {
		n := i.nbrs[a]
		if n.q.due.IsZero() || now.Before(n.q.due) {
			continue
		}
		due = append(due, n)
		for k := range n.q.reqs {
			if i.pending[k.p] {
				i.flushAt = now
			}
		}
	}
	r.flushGroup(i, now)
	for _, n := range due {
		r.flushTo(n, now)
	}
}

// flushGroup sends the updates that are due to all neighbors on an interface.
func (r *Babel) flushGroup(i *babelIf, now time.Time) {
	if i.flushAt.IsZero() || now.Before(i.flushAt) {
		return
	}
	i.flushAt = time.Time{}
	todo, urgent := map[netip.Prefix]bool{}, []netip.Prefix{}
	if i.full {
		for p := range r.table {
			todo[p] = true
		}
		for p := range i.sent {
			todo[p] = true
		}
	}
	for p, u := range i.pending {
		if u {
			urgent = append(urgent, p)
			delete(todo, p)
		} else {
			todo[p] = true
		}
	}
	all := i.wantAll
	i.full, i.wantAll = false, false
	clear(i.pending)
	slices.SortFunc(urgent, babelCmp)
	for part := range slices.Chunk(urgent, babelPerAck) {
		var items []babelAckItem
		var outs []babelOut
		for _, p := range part {
			gen := 0
			if e := r.table[p]; e != nil {
				gen = e.gen
			}
			if u, ok := r.announce(i, p, false, false); ok {
				outs = append(outs, u)
				items = append(items, babelAckItem{p, gen})
			} else if e := r.table[p]; e != nil && e.waiting[i] == gen && gen != 0 {
				r.ackedBy(p, e, i, gen) // nobody here was told of the route
			}
		}
		if len(outs) == 0 {
			continue
		}
		w := &babelAckWaitFor{i: i, nbrs: map[*babelNbr]bool{}, items: items, next: now.Add(babelAckWait)}
		for _, n := range i.nbrs {
			if n.cost != babelInfinity {
				w.nbrs[n] = true
			}
		}
		r.nonce++
		nonce := r.nonce
		r.sendAll(i, func(p *babelPacker) {
			if len(w.nbrs) > 0 {
				p.tlv(babelAckReq, be16s(0, nonce, babelCS(babelAckWait/2)))
				r.acks[nonce] = w
			}
			for _, u := range outs {
				p.update(u)
			}
		})
	}
	if len(todo) == 0 && !all {
		return
	}
	r.sendAll(i, func(p *babelPacker) {
		if all {
			p.routeRequest(netip.Prefix{})
		}
		for _, x := range babelSorted(todo) {
			if u, ok := r.announce(i, x, false, false); ok {
				p.update(u)
			}
		}
	})
}

func (r *Babel) flushTo(n *babelNbr, now time.Time) {
	q, i := &n.q, n.i
	q.due = time.Time{}
	dump := false
	if q.full {
		if t := q.dumped.Add(2 * time.Second); now.Before(t) {
			q.due = t // not dropped: the neighbor asks once
		} else {
			q.full, q.dumped, dump = false, now, true
		}
	}
	r.sendNow(i, n.addr, func(p *babelPacker) {
		for _, a := range q.acks {
			p.tlv(babelAck, be16s(a))
		}
		if q.all {
			p.routeRequest(netip.Prefix{})
		}
		for _, x := range babelSorted(q.ask) {
			p.routeRequest(x)
		}
		for _, k := range slices.SortedFunc(maps.Keys(q.reqs), func(a, b babelKey) int {
			return cmp.Or(babelCmp(a.p, b.p), slices.Compare(a.id[:], b.id[:]))
		}) {
			p.seqnoRequest(k.p, k.id, q.reqs[k].seqno, q.reqs[k].hops)
		}
		for _, x := range babelSorted(q.pending) {
			u, _ := r.announce(i, x, true, true)
			p.update(u)
		}
		if dump {
			for _, x := range slices.SortedFunc(maps.Keys(r.table), babelCmp) {
				if u, ok := r.announce(i, x, false, false); ok && !q.pending[x] {
					p.update(u)
				}
			}
		}
	})
	q.acks, q.all = nil, false
	clear(q.ask)
	clear(q.reqs)
	clear(q.pending)
}

// ---- acknowledgments

func (r *Babel) acknowledged(n *babelNbr, nonce uint16) {
	a := r.acks[nonce]
	if a == nil || !a.nbrs[n] {
		return
	}
	delete(a.nbrs, n)
	if len(a.nbrs) > 0 {
		return
	}
	delete(r.acks, nonce)
	for _, x := range a.items {
		if e := r.table[x.p]; e != nil && x.gen != 0 && e.waiting[a.i] == x.gen {
			r.ackedBy(x.p, e, a.i, x.gen)
		}
	}
}

// ackedBy: nobody on the interface uses this router for the prefix any more.
func (r *Babel) ackedBy(p netip.Prefix, e *babelEntry, i *babelIf, gen int) {
	if e.waiting[i] != gen {
		return
	}
	delete(e.waiting, i)
	if len(e.waiting) == 0 && !e.hold.IsZero() {
		r.release(p, e)
	}
}

// ackTimers repeats urgent updates to the neighbors that have not acknowledged them.
func (r *Babel) ackTimers(now time.Time) {
	for nonce, a := range r.acks {
		if now.Before(a.next) {
			continue
		}
		if a.tries++; a.tries >= babelAckTries {
			delete(r.acks, nonce)
			continue
		}
		a.next = now.Add(babelAckWait)
		for n := range a.nbrs {
			r.sendNow(a.i, n.addr, func(p *babelPacker) {
				p.tlv(babelAckReq, be16s(0, nonce, babelCS(babelAckWait/2)))
				for _, x := range a.items {
					if e := r.table[x.p]; e != nil && x.gen != 0 && x.gen != e.gen {
						continue // a newer update is under way
					}
					u, _ := r.announce(a.i, x.p, true, false)
					p.update(u)
				}
			})
		}
	}
}
