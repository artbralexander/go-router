package main

import (
	"bytes"
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// EIGRP neighbors and the reliable transport (RFC 7868 section 5.2 and 5.3).
//
// A neighbor begins pending: it is sent an empty update with the INIT flag, by unicast. Its
// acknowledgment shows that both directions work; then it is up and gets the whole table.
//
// Updates, queries and replies are delivered in order: every neighbor has a queue of which
// only the first packet is under way. When all neighbors of a link have empty queues and
// get the same packet it goes to the group once; otherwise each gets its own by unicast.
// So this router never needs the conditional receive mode, but it follows it when others do.

const (
	eigrpRetries  = 16
	eigrpFirstRTO = time.Second
	eigrpMinRTO   = 200 * time.Millisecond
	eigrpMaxRTO   = 5 * time.Second
)

// eOut is a packet in a neighbor's queue.
type eOut struct {
	op    uint8
	flags uint32
	seq   uint32
	tlvs  []byte
	tries int
	first time.Time
	next  time.Time // when it is sent again
}

type eNbr struct {
	ePeer
	i       *eIf
	handle  int
	up      bool
	gotInit bool   // its INIT flag was seen for this adjacency
	initSeq uint32 // of the INIT it was sent
	created time.Time
	upSince time.Time
	hold    time.Duration
	expires time.Time

	in   map[netip.Prefix]eRoute // what it advertised, before any filter
	sent map[netip.Prefix]eAdv   // what it was told
	asks map[netip.Prefix]bool   // its queries from before this side was up, to be answered then

	lastSeq uint32
	cr      bool // the next packet with the CR flag is for this router
	q       []*eOut
	srtt    time.Duration
	rto     time.Duration
	retrans uint64

	version [4]uint8
	wide    bool // understands TLVs of version 2.0
	stub    uint16
	isStub  bool
	bfdStop func()
}

func (n *eNbr) stopBFD() {
	if n.bfdStop != nil {
		n.bfdStop()
		n.bfdStop = nil
	}
}

func (r *EIGRP) sortedNbrs() []*eNbr {
	return slices.SortedFunc(maps.Values(r.nbrs), func(a, b *eNbr) int { return a.compare(b.ePeer) })
}

// askable lists the neighbors that take part in diffusing computations.
func (r *EIGRP) askable() (out []ePeer) {
	for _, n := range r.sortedNbrs() {
		if n.up && !n.isStub {
			out = append(out, n.ePeer)
		}
	}
	return out
}

func (r *EIGRP) nbrDown(n *eNbr, why string, tell bool) {
	if r.nbrs[n.ePeer] != n {
		return
	}
	r.log.Info("neighbor down", "nbr", n.Addr, "if", n.If, "reason", why)
	if tell {
		r.sendGoodbye(n.i, n.Addr)
	}
	n.stopBFD()
	delete(r.nbrs, n.ePeer)
	r.d.peerDown(n.ePeer)
}

// ---- sending

// sign is the authentication of an interface's packets; ok is false when it must
// authenticate and has no valid key.
func (r *EIGRP) sign(i *eIf) (s eigrpSign, ok bool) {
	c := &i.conf
	switch {
	case c.AuthMode == "":
		return s, true // a key chain without a mode does nothing, as on IOS
	case c.AuthMode == "hmac-sha-256":
		return eigrpSign{Type: eigrpAuthSHA, Key: c.Key, Src: i.src}, true
	}
	chain, found := lookupKeyChain(c.KeyChain)
	k, valid := chain.sendKey(time.Now())
	if !found || !valid {
		if w := "key " + i.Name; !r.warned[w] {
			r.warned[w] = true
			r.log.Warn("no valid key: nothing is sent on this interface", "if", i.Name, "key-chain", c.KeyChain)
		}
		return s, false
	}
	return eigrpSign{Type: eigrpAuthMD5, KeyID: uint32(k.ID), Key: k.KeyString, All: r.cfg.Named}, true
}

// authentic reports why a packet is not accepted, "" when it is.
func (r *EIGRP) authentic(i *eIf, from netip.Addr, p *ePacket, raw []byte) string {
	c := &i.conf
	switch {
	case c.AuthMode == "" && p.Auth.Type != 0:
		return "authenticated, but the interface has no authentication"
	case c.AuthMode == "":
		return ""
	case c.AuthMode == "hmac-sha-256":
		if !p.Auth.verify(raw, eigrpSign{Type: eigrpAuthSHA, Key: c.Key, Src: from}) {
			return "missing or wrong authentication"
		}
		return ""
	case p.Auth.Type != eigrpAuthMD5:
		return "missing or different authentication"
	}
	chain, ok := lookupKeyChain(c.KeyChain)
	if !ok {
		return "key chain " + c.KeyChain + " is not defined"
	}
	k, ok := chain.acceptKey(int(p.Auth.KeyID), time.Now())
	if !ok || !p.Auth.verify(raw, eigrpSign{Type: eigrpAuthMD5, Key: k.KeyString}) {
		return "wrong key or digest"
	}
	return ""
}

func (r *EIGRP) transmit(i *eIf, to netip.Addr, op uint8, flags, seq, ack uint32, tlvs []byte) {
	if i.conn == nil {
		return
	}
	s, ok := r.sign(i)
	if !ok {
		return
	}
	b := encodeEIGRP(op, flags, seq, ack, uint16(r.cfg.AF.AS), tlvs, s)
	if err := i.conn.Send(i.src, to, b); err != nil {
		r.log.Debug("send failed", "if", i.Name, "to", to, "err", err)
		return
	}
	switch {
	case op == eigrpHello && ack != 0:
		i.tx[0]++
	case int(op) < len(i.tx):
		i.tx[op]++
	}
	if op != eigrpHello {
		if to.IsValid() {
			i.ucast++
		} else {
			i.mcast++
		}
	}
}

// helloTo sends hellos: to the group, or to each configured neighbor.
func (r *EIGRP) helloTo(i *eIf, tlvs []byte) {
	if len(i.static) == 0 {
		r.transmit(i, netip.Addr{}, eigrpHello, 0, 0, 0, tlvs)
	}
	for _, a := range i.static {
		r.transmit(i, a, eigrpHello, 0, 0, 0, tlvs)
	}
}

func (r *EIGRP) hello(i *eIf) {
	tlvs := eigrpParamTLV(r.m.K, i.conf.hold())
	v := []byte{1, 0, 1, 2}
	if r.m.Wide {
		v = []byte{1, 0, 2, 0}
	}
	tlvs = append(tlvs, eigrpTLV(eigrpTLVVersion, v)...)
	if f := r.cfg.AF.stubFlags(); f != 0 {
		tlvs = append(tlvs, eigrpTLV(eigrpTLVStub, []byte{byte(f >> 8), byte(f)})...)
	}
	r.helloTo(i, tlvs)
}

var eigrpGoodbyeK = [6]uint8{255, 255, 255, 255, 255, 0}

// sendGoodbye ends an adjacency at once: every K value is 255, the form all versions know.
func (r *EIGRP) sendGoodbye(i *eIf, to netip.Addr) {
	tlvs := eigrpParamTLV(eigrpGoodbyeK, i.conf.hold())
	if to.IsValid() {
		r.transmit(i, to, eigrpHello, 0, 0, 0, tlvs)
	} else {
		r.helloTo(i, tlvs)
	}
}

func (r *EIGRP) nextSeq() uint32 {
	if r.seq++; r.seq == 0 {
		r.seq = 1
	}
	return r.seq
}

// sendAll sends each neighbor of a link its payloads: once to the group when they are the
// same for all and nobody is behind, else by unicast.
func (r *EIGRP) sendAll(l []*eNbr, op uint8, payload func(*eNbr) [][]byte) {
	all := make([][][]byte, len(l))
	some, same := false, true
	for k, n := range l {
		all[k] = payload(n)
		some = some || len(all[k]) > 0
		same = same && len(n.q) == 0 && slices.EqualFunc(all[k], all[0], bytes.Equal)
	}
	if !some {
		return
	}
	i := l[0].i
	onLink := 0
	for _, n := range r.nbrs { // a pending neighbor would get it out of order
		onLink += int(btou(n.i == i))
	}
	if same && i.conn != nil && len(l) > 1 && onLink == len(l) && len(i.static) == 0 && len(all[0]) == 1 {
		o := eOut{op: op, seq: r.nextSeq(), tlvs: all[0][0], tries: 1, first: r.now()}
		for _, n := range l {
			c := o
			c.next = r.now().Add(n.rto)
			n.q = append(n.q, &c)
		}
		r.transmit(i, netip.Addr{}, op, 0, o.seq, 0, o.tlvs)
		return
	}
	for k, n := range l {
		for _, b := range all[k] {
			n.q = append(n.q, &eOut{op: op, seq: r.nextSeq(), tlvs: b})
		}
	}
}

func (r *EIGRP) pumpAll() {
	for _, n := range r.sortedNbrs() {
		r.pump(n)
	}
}

// pump sends the first packet of a queue, or sends it again when its time has come.
func (r *EIGRP) pump(n *eNbr) {
	if len(n.q) == 0 || n.i.conn == nil { // taken over, the socket is still to come
		return
	}
	o, now := n.q[0], r.now()
	if o.tries > 0 && now.Before(o.next) {
		return
	}
	if o.tries >= eigrpRetries {
		r.nbrDown(n, "retry limit exceeded", true)
		r.wake()
		return
	}
	if o.tries++; o.tries == 1 {
		o.first = now
	} else {
		n.retrans++
		n.i.resent++
		n.rto = min(n.rto*3/2, eigrpMaxRTO)
	}
	o.next = now.Add(n.rto)
	r.transmit(n.i, n.Addr, o.op, o.flags, o.seq, n.lastSeq, o.tlvs)
}

func (r *EIGRP) acked(n *eNbr, seq uint32) {
	if len(n.q) == 0 || n.q[0].tries == 0 || n.q[0].seq != seq {
		return
	}
	o := n.q[0]
	n.q = n.q[1:]
	if o.tries == 1 {
		rtt := r.now().Sub(o.first)
		if n.srtt == 0 {
			n.srtt = rtt
		} else {
			n.srtt += (rtt - n.srtt) / 8
		}
	}
	n.rto = min(max(6*n.srtt, eigrpMinRTO), eigrpMaxRTO)
	if o.flags&eigrpFlagInit != 0 && !n.up {
		r.nbrUp(n)
	}
}

// nbrUp: both directions work. The neighbor gets the whole table; the last packet says so.
func (r *EIGRP) nbrUp(n *eNbr) {
	n.up, n.upSince = true, r.now()
	r.log.Info("neighbor up", "nbr", n.Addr, "if", n.If)
	if ps := slices.SortedFunc(maps.Keys(n.asks), comparePrefix); len(ps) > 0 {
		for _, b := range r.tell(n, ps, r.summariesOf(n.i), true) {
			n.q = append(n.q, &eOut{op: eigrpReply, seq: r.nextSeq(), tlvs: b})
		}
		clear(n.asks)
	}
	out := r.tell(n, slices.SortedFunc(maps.Keys(r.d.dests), comparePrefix), r.summariesOf(n.i), false)
	if len(out) == 0 {
		out = [][]byte{nil}
	}
	for k, b := range out {
		o := &eOut{op: eigrpUpdate, seq: r.nextSeq(), tlvs: b}
		if k == len(out)-1 {
			o.flags = eigrpFlagEOT
		}
		n.q = append(n.q, o)
	}
	r.watchBFD(n)
}

func (r *EIGRP) watchBFD(n *eNbr) {
	if r.bfd == nil || n.bfdStop != nil || !r.cfg.bfdOn(n.i.conf) {
		return
	}
	n.bfdStop = r.bfd.Watch(n.Addr, n.i.src, n.If, false, "", func(up bool) {
		if up {
			return
		}
		r.mu.Lock()
		if r.started { // else another process goes on (eigrp_live.go)
			r.nbrDown(n, "BFD peer down", false)
		}
		r.mu.Unlock()
		r.wake()
	})
}

// ---- receiving

func (r *EIGRP) refuse(i *eIf, from netip.Addr, why string) {
	i.bad++
	i.lastBad = why + " from " + from.String()
	if k := i.Name + " " + i.lastBad; !r.warned[k] && len(r.warned) < 1000 {
		r.warned[k] = true
		r.log.Warn("packets ignored", "if", i.Name, "from", from, "reason", why)
		return
	}
	r.log.Debug("packet ignored", "if", i.Name, "from", from, "reason", why)
}

func (r *EIGRP) receive(x eRx) {
	i := x.i
	if !r.started || r.ifs[i.Name] != i || i.passive || i.owns(x.from) {
		return
	}
	var p *ePacket
	err := error(nil)
	func() {
		defer recoverInput("eigrp packet", &err)
		p, err = parseEIGRP(x.data, r.v6)
	}()
	if err != nil {
		r.refuse(i, x.from, err.Error())
		return
	}
	if p.AS != uint16(r.cfg.AF.AS) || p.VRID != 0 {
		r.log.Debug("packet of another autonomous system", "if", i.Name, "from", x.from, "as", p.AS)
		return
	}
	if len(i.static) > 0 && !slices.Contains(i.static, x.from) {
		r.log.Debug("packet of a neighbor that is not configured", "if", i.Name, "from", x.from)
		return
	}
	if r.v6 && !x.from.IsLinkLocalUnicast() {
		r.refuse(i, x.from, "the source is no link-local address")
		return
	}
	if !r.v6 && !i.onLink(x.from) {
		r.refuse(i, x.from, "not on a common subnet")
		return
	}
	if why := r.authentic(i, x.from, p, x.data); why != "" {
		r.refuse(i, x.from, why)
		return
	}
	switch {
	case p.Op == eigrpHello && p.Ack != 0:
		i.rx[0]++
	case int(p.Op) < len(i.rx):
		i.rx[p.Op]++
	}
	n := r.nbrs[ePeer{i.Name, x.from}]
	if n != nil {
		n.expires = r.now().Add(n.hold)
		if p.Ack != 0 {
			r.acked(n, p.Ack)
		}
	}
	if p.Op == eigrpHello {
		if p.Ack == 0 {
			r.gotHello(i, x.from, n, p)
		}
		return
	}
	if n == nil || p.Seq == 0 {
		return // no adjacency: its hello comes first
	}
	r.reliable(n, p)
}

// onLink: the address is in a subnet of the interface, or the interface has none (a /32).
func (i *eIf) onLink(a netip.Addr) bool {
	if _, ok := i.subnetOf(a); ok {
		return true
	}
	return slices.ContainsFunc(i.V4, func(p netip.Prefix) bool { return p.Bits() == 32 && p.Addr() == i.src })
}

func (r *EIGRP) gotHello(i *eIf, from netip.Addr, n *eNbr, p *ePacket) {
	if n != nil && p.HasSeq {
		n.cr = !slices.Contains(p.SeqFor, i.src)
	}
	bye := p.HasParam && [5]uint8(p.K[:5]) == [5]uint8(eigrpGoodbyeK[:5]) || p.Term && (len(p.TermFor) == 0 || slices.Contains(p.TermFor, i.src))
	switch {
	case bye:
		if n != nil {
			r.nbrDown(n, "the neighbor said goodbye", false)
		}
		return
	case !p.HasParam:
		return
	case p.K != r.m.K:
		if n != nil {
			r.nbrDown(n, "K-value mismatch", true)
		}
		r.refuse(i, from, "K-value mismatch")
		return
	}
	wide := r.m.Wide && p.Version[2] >= 2
	if n != nil && (n.isStub != p.IsStub || n.stub != p.Stub || n.wide != wide && p.Version != [4]uint8{}) {
		r.nbrDown(n, "the neighbor's settings changed", true)
		n = nil
	}
	hold := time.Duration(max(p.Hold, 1)) * time.Second
	if n == nil {
		n = &eNbr{ePeer: ePeer{i.Name, from}, i: i, handle: r.handles, created: r.now(), wide: wide, stub: p.Stub, isStub: p.IsStub,
			in: map[netip.Prefix]eRoute{}, sent: map[netip.Prefix]eAdv{}, asks: map[netip.Prefix]bool{}, rto: eigrpFirstRTO}
		r.handles++
		r.nbrs[n.ePeer] = n
		r.log.Info("neighbor found", "nbr", from, "if", i.Name)
		r.hello(i) // it may not have heard this router yet
		n.initSeq = r.nextSeq()
		n.q = []*eOut{{op: eigrpUpdate, flags: eigrpFlagInit, seq: n.initSeq}}
	}
	n.hold, n.expires, n.version = hold, r.now().Add(hold), p.Version
}

// reliable takes an update, query or reply: in order, once, acknowledged.
func (r *EIGRP) reliable(n *eNbr, p *ePacket) {
	first := p.Flags&eigrpFlagInit != 0 && p.Flags&eigrpFlagRS == 0
	if !first && !n.gotInit && (p.Ack == 0 || int32(p.Ack-n.initSeq) < 0) {
		// Of the adjacency that this router lost and the neighbor still believes in. Its
		// routes must not count in the new one: the neighbor makes them worse without
		// asking, once it has begun again too, and the old distance would give a loop.
		// The neighbor sends everything again when it has this router's INIT. freeRtr does
		// so without an INIT of its own; the acknowledgment in the packet then tells that
		// it was sent afterwards (that some acknowledgment came does not: packets overtake).
		return
	}
	if p.Flags&eigrpFlagCR != 0 {
		if !n.cr {
			return // it comes again by unicast, after what is still missing
		}
		n.cr = false
	}
	ack := func() { r.transmit(n.i, n.Addr, eigrpHello, 0, 0, p.Seq, nil) }
	if n.lastSeq != 0 && (p.Seq == n.lastSeq || !first && int32(p.Seq-n.lastSeq) < 0) {
		ack() // its acknowledgment was lost
		return
	}
	if first {
		if n.gotInit || n.lastSeq != 0 || n.up && p.Ack == 0 {
			// it began again without this router noticing (without an acknowledgment, although
			// it has sent one: of an adjacency whose INIT never arrived)
			i, from := n.i, n.Addr
			old := *n
			r.nbrDown(n, "peer restarted", false)
			r.gotHello(i, from, nil, &ePacket{HasParam: true, K: r.m.K, Hold: uint16(old.hold / time.Second), Version: old.version, IsStub: old.isStub, Stub: old.stub})
			n = r.nbrs[ePeer{i.Name, from}]
			// Another INIT only when it has to begin again too. Two routers that answer
			// every INIT with an INIT never stop.
			switch {
			case !old.up: // this router's is on its way, and nothing was told since
				n.initSeq, n.q = old.initSeq, old.q
			case p.Ack != 0 && int32(p.Ack-old.initSeq) >= 0: // it answers this router's
				n.initSeq, n.q = old.initSeq, nil
				defer r.nbrUp(n)
			}
		}
		n.gotInit = true
	}
	n.lastSeq = p.Seq
	ack()
	if p.Bad > 0 {
		r.refuse(n.i, n.Addr, "malformed route")
	}
	for _, rt := range p.Routes {
		if rt.NextHop.IsValid() {
			if _, near := n.i.subnetOf(rt.NextHop); !near && !(r.v6 && rt.NextHop.IsLinkLocalUnicast()) || n.i.owns(rt.NextHop) {
				rt.NextHop = netip.Addr{}
			}
		}
		if rt.NextHop == n.Addr {
			rt.NextHop = netip.Addr{}
		}
		r.gotRoute(n, p.Op, rt)
	}
}

func (r *EIGRP) gotRoute(n *eNbr, op uint8, rt eRoute) {
	q := rt.Prefix
	active := rt.Active
	rt.Active = false
	if rt.Vec.reachable() {
		n.in[q] = rt
	} else {
		delete(n.in, q)
	}
	h := r.evaluate(n, q)
	e := r.d.dests[q]
	switch op {
	case eigrpUpdate:
		r.d.event(dualUpdate, n.ePeer, q, h)
	case eigrpQuery:
		r.d.event(dualQuery, n.ePeer, q, h)
	case eigrpReply:
		r.d.event(dualReply, n.ePeer, q, h)
	case eigrpSIAQuery:
		if e == nil || !e.active || !e.owed[n.ePeer] {
			r.d.event(dualQuery, n.ePeer, q, h)
			e = r.d.dests[q]
		} else {
			r.d.event(dualUpdate, n.ePeer, q, h)
		}
		if e != nil && e.active && e.owed[n.ePeer] && n.up { // still working on it
			a := r.advert(n, q, r.summariesOf(n.i)).rt
			a.Active = true
			n.q = append(n.q, &eOut{op: eigrpSIAReply, seq: r.nextSeq(), tlvs: encodeERoute(a, n.wide)})
		}
	case eigrpSIAReply:
		if !active {
			r.d.event(dualReply, n.ePeer, q, h)
			return
		}
		r.d.event(dualUpdate, n.ePeer, q, h)
		if e != nil && e.active && e.waiting[n.ePeer] != nil {
			w := e.waiting[n.ePeer]
			w.asked, w.since = false, r.now()
		}
	}
}

// ---- timers

func (r *EIGRP) tick() {
	now := r.now()
	if now.Sub(r.lastScan) >= eigrpScanEvery {
		r.watchIfaces()
	}
	for _, i := range r.ifs {
		if i.conn != nil && !now.Before(i.nextHello) {
			r.hello(i)
			every := i.conf.hello()
			i.nextHello = now.Add(every - time.Duration(r.rng(int64(every/10)+1)))
		}
	}
	for _, n := range r.sortedNbrs() {
		if !now.Before(n.expires) {
			r.nbrDown(n, "holding time expired", true)
		}
	}
	r.stuck(now)
	r.liveTick(now) // eigrp_live.go
}

// stuck looks after active routes (section 4.4.1): a neighbor that does not reply within
// half the active time is asked whether it still works on it, three times at most.
func (r *EIGRP) stuck(now time.Time) {
	limit := 3 * time.Minute
	if t := r.cfg.AF.ActiveTime; t != nil {
		limit = time.Duration(*t) * time.Minute
	}
	if limit == 0 {
		return
	}
	bad := map[ePeer]netip.Prefix{}
	for p, e := range r.d.dests {
		if !e.active {
			continue
		}
		for k, w := range e.waiting {
			n := r.nbrs[k]
			if n == nil || now.Sub(w.since) < limit/2 {
				continue
			}
			if w.asked || w.sia >= 3 {
				bad[k] = p
				continue
			}
			w.sia++
			w.asked, w.since = true, now
			a := r.advert(n, p, r.summariesOf(n.i)).rt
			a.Active = true
			n.q = append(n.q, &eOut{op: eigrpSIAQuery, seq: r.nextSeq(), tlvs: encodeERoute(a, n.wide)})
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(bad), ePeer.compare) {
		r.log.Warn("route stuck in active, resetting the neighbor", "prefix", bad[k], "nbr", k.Addr, "if", k.If)
		r.nbrDown(r.nbrs[k], "stuck in active", true)
	}
}

// clearNbrs is "clear ip eigrp neighbors": those that match go and come back.
func (r *EIGRP) clearNbrs(addr netip.Addr, ifn string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := 0
	for _, n := range r.sortedNbrs() {
		if (!addr.IsValid() || n.Addr == addr) && cmp.Or(ifn, n.If) == n.If {
			r.nbrDown(n, "manually cleared", true)
			k++
		}
	}
	r.wake()
	return k
}
