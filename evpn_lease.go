package main

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// What a designated forwarder leaves behind when its daemon dies or stands still. The
// kernel goes on forwarding on its ports, while the other VTEPs of the segment elect a new
// forwarder: two at once are a loop on a single-active segment, and every broadcast twice
// on an all-active one. So what only the forwarder may do goes through a gate in the
// port's classifier, which closes by itself. There are two ways to lose a daemon, and the
// other VTEPs notice them at very different speeds:
//
//   - The process ends. The kernel closes its TCP sessions at once, BGP neighbors drop its
//     EVPN routes (they are never kept by graceful restart: grFwdFamily), and another VTEP
//     takes over within milliseconds. No timer is that short. The gate is therefore a tail
//     call through a program array that only this process holds: when the last file
//     descriptor of such a map closes, the kernel empties it, whatever ended the process.
//     A program that finds no program to call drops the frame. A new forwarder also waits
//     mhLostMargin when the old one is gone.
//   - The process stands still (stopped, starved, a deadlock). Its sessions stay up until a
//     neighbor's timer ends them, up to minutes later, and it is right to go on forwarding
//     until then, because nobody else does. The gate has an end, a time of the kernel's
//     monotonic clock that this file keeps moving: it is before the earliest moment at
//     which a neighbor may give this router up. That follows from what was really sent, and
//     from the timers in use: BGP hold time, BFD, the dead interval or hold time of the
//     IGPs, LDP with MPLS.
//
// A gate that ran out is not opened just because the daemon runs again. Others may have
// taken over, and the routes here are from before: the segments go through doubt first.
//
// The gateways between VXLAN and MPLS (evpn_multisite.go) are forwarders of the same kind,
// for whole bridge domains, and go through the same gate.
//
// A planned stop needs neither: it takes the segments' links down first (leaveSegments).

const (
	// between the loss of the forwarder and taking over: its kernel empties the program
	// array from a work queue, after the TCP sessions are closed: within a few milliseconds,
	// but on a machine whose memory or disk is overloaded 100 ms were not enough
	mhLostMargin = 150 * time.Millisecond
	// without a neighbor that could give this router up
	leaseMax = 3 * time.Minute
	// a new gate, before the first renewal
	leaseFirst = 3 * time.Second
	// how long the segments wait for a BGP session after the gate ran out
	doubtMax = time.Minute
	// the routes of a VTEP that disappears are withdrawn one by one: if the last one goes
	// this long after the segment's, the two have nothing to do with each other
	sharerLeaves = 10 * time.Second
)

// leaseLast is when some timer of others was last fed by this router.
type leaseLast struct {
	at    time.Time     // the last message
	wait  time.Duration // what the neighbor waits after it
	every time.Duration // how often messages go
	who   string
}

// end is when the lease must be over: earlier than the neighbor's timer by a twentieth,
// for clocks that differ, but late enough for the next message of a daemon that runs.
func (l leaseLast) end() time.Time {
	margin := l.wait / 20
	if room := (l.wait - l.every) / 2; room < margin {
		margin = max(room, 0)
	}
	return l.at.Add(l.wait - margin)
}

type leaseEnd struct {
	t   time.Time
	why string
}

// leaseWatch asks the protocols. One that is busy keeps its last answer: if it hangs, the
// lease ends with what it sent last.
type leaseWatch struct {
	r    *Router
	mpls bool
	last map[string]leaseEnd
}

// ask runs read under a lock of the protocol, if it can be had now.
func (w *leaseWatch) ask(name string, locked bool, read func() []leaseLast) {
	if !locked {
		return
	}
	delete(w.last, name)
	for _, l := range read() {
		if e := l.end(); w.last[name].t.IsZero() || e.Before(w.last[name].t) {
			w.last[name] = leaseEnd{e, l.who}
		}
	}
}

func (w *leaseWatch) end(now time.Time) leaseEnd {
	r := w.r
	if w.last == nil {
		w.last = map[string]leaseEnd{}
	}
	if r.bgp != nil {
		w.ask("bgp", true, r.bgp.leaseLast)
	}
	if b := r.bfd; b != nil {
		b.mu.Lock() // never held for long
		w.ask("bfd", true, b.leaseLast)
		b.mu.Unlock()
	}
	if o := r.ospf; o != nil {
		ok := o.mu.TryLock()
		w.ask("ospf", ok, o.leaseLast)
		if ok {
			o.mu.Unlock()
		}
	}
	for name, o := range map[string]*OSPF6{"ospfv3": r.ospf6, "ospfv3 ipv4": r.ospf6v4} {
		if o != nil {
			ok := o.mu.TryLock()
			w.ask(name, ok, o.leaseLast)
			if ok {
				o.mu.Unlock()
			}
		}
	}
	if s := r.isis; s != nil {
		ok := s.mu.TryLock()
		w.ask("isis", ok, s.leaseLast)
		if ok {
			s.mu.Unlock()
		}
	}
	if l := r.ldp; l != nil && w.mpls {
		ok := l.mu.TryLock()
		w.ask("ldp", ok, l.leaseLast)
		if ok {
			l.mu.Unlock()
		}
	}
	out := leaseEnd{now.Add(leaseMax), "no neighbor watches this router"}
	for _, e := range w.last {
		if e.t.Before(out.t) {
			out = e
		}
	}
	return out
}

// ---------------------------------------------------------------- the protocols

// leaseBase makes times of the monotonic clock fit an atomic integer.
var leaseBase = time.Now()

// sentStamp is the time of a session's last message.
type sentStamp struct{ v atomic.Int64 }

func (s *sentStamp) set(t time.Time) { s.v.Store(int64(t.Sub(leaseBase))) }
func (s *sentStamp) get() time.Time  { return leaseBase.Add(time.Duration(s.v.Load())) }

// keepaliveEvery is the interval of the KEEPALIVE messages of a session.
func (s *session) keepaliveEvery() time.Duration {
	if k := time.Duration(s.peer.cfg.Keepalive) * time.Second; k > 0 && k < s.hold {
		return k
	}
	return s.hold / 3
}

func (b *BGP) leaseLast() (out []leaseLast) {
	for _, p := range b.peerMap() {
		p.mu.Lock()
		s := p.est
		p.mu.Unlock()
		if s != nil && s.hold > 0 && s.sent.v.Load() != 0 {
			out = append(out, leaseLast{s.sent.get(), s.hold, s.keepaliveEvery(), "BGP hold time of " + p.name()})
		}
	}
	return out
}

// evHeard is what a session has received since it came up.
type evHeard struct{ any, eor atomic.Bool }

// speaksEVPN: sessions that carry EVPN routes are up, and have delivered them. That a session
// is established proves little: right after a restart the kernel still has the routes of
// before, TCP works for a moment, and the neighbor, whose IGP has dropped this router, never
// says another word. So the End-of-RIB must have come, or from a neighbor that sends none,
// or is itself restarting and holds it back, at least one message.
func (b *BGP) speaksEVPN() bool {
	up := false
	for _, p := range b.peerMap() {
		p.mu.Lock()
		s := p.est
		p.mu.Unlock()
		if s == nil || !s.families[famEVPN] {
			continue
		}
		owes := s.grPeer && (s.grRecv == nil || !s.grRecv.GRRestarted)
		if !s.heard.any.Load() || owes && !s.heard.eor.Load() {
			return false
		}
		up = true
	}
	return up
}

// Caller holds b.mu, as with all that follow.
func (b *BFD) leaseLast() (out []leaseLast) {
	for _, s := range b.sessions {
		if s.state != bfdUp || s.sentAt.IsZero() || s.remoteDemandActive() {
			continue
		}
		every := max(time.Duration(min(s.opTx, s.advTx)), time.Duration(s.remoteMinRx)) * time.Microsecond
		out = append(out, leaseLast{s.sentAt, every * time.Duration(s.mult), every, "BFD with " + s.key.peer.String()})
	}
	return out
}

func (o *OSPF) leaseLast() (out []leaseLast) {
	for _, i := range o.ifaces {
		if len(i.nbrs) > 0 && !i.helloAt.IsZero() {
			every := o.helloFor(i)
			out = append(out, leaseLast{i.helloAt.Add(-every), o.deadFor(i), every, "OSPF dead interval on " + i.ifc.Name})
		}
	}
	return out
}

func (o *OSPF6) leaseLast() (out []leaseLast) {
	for _, i := range o.ifaces {
		if len(i.nbrs) > 0 && !i.helloAt.IsZero() {
			every := o.helloFor(i)
			out = append(out, leaseLast{i.helloAt.Add(-every), o.deadFor(i), every, "OSPFv3 dead interval on " + i.ifc.Name})
		}
	}
	return out
}

func (s *ISIS) leaseLast() (out []leaseLast) {
	for _, c := range s.circuits {
		if len(c.adjs) == 0 {
			continue
		}
		add := func(next time.Time, every time.Duration) {
			if !next.IsZero() {
				out = append(out, leaseLast{next.Add(-every), time.Duration(c.holdTime()) * time.Second, every, "IS-IS hold time on " + c.ifc.Name})
			}
		}
		if !c.lan {
			add(c.p2pHelloAt, c.helloInt)
			continue
		}
		for n := 1; n <= 2; n++ {
			if c.hasLevel(n) && c.ls[n] != nil {
				// the interval was a shorter one if this router has just stopped being the DIS
				add(c.ls[n].helloAt, c.helloInt)
			}
		}
	}
	return out
}

func (l *LDP) leaseLast() (out []leaseLast) {
	hello := min(time.Duration(orDefault(l.cfg.HelloInterval, 5))*time.Second, time.Duration(orDefault(l.cfg.HelloHoldtime, 15))*time.Second/3+1)
	for k, a := range l.adjs {
		if i := l.ifaces[k.iface]; i != nil && a.hold > 0 && !i.next.IsZero() {
			out = append(out, leaseLast{i.next.Add(-hello), a.hold, hello, "LDP hello hold time on " + k.iface})
		}
	}
	for _, s := range l.sessions {
		if s.state == "operational" && s.hold > 0 {
			out = append(out, leaseLast{s.lastTx, s.hold, s.keepalive, "LDP session with " + s.peer.String()})
		}
	}
	return out
}

// ---------------------------------------------------------------- renewing

// leasePoke tells that a BGP message was sent. If the daemon stopped just after one, the
// lease would otherwise end by the message before, a whole keepalive interval too early.
var leasePoke = make(chan struct{}, 1)

func pokeLease() {
	select {
	case leasePoke <- struct{}{}:
	default:
	}
}

// lease runs beside the engine, which may be busy for longer than BFD allows.
func (m *evpnMH) lease(done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case <-time.After(m.renew(time.Now())):
		case <-leasePoke:
			// at once: the daemon may stop right after the message. Then a pause, as a table
			// that is sent is many messages
			m.renew(time.Now())
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// renew moves the end of the gate and returns when to do it again.
func (m *evpnMH) renew(now time.Time) time.Duration {
	if m.watch == nil || m.dp == nil || !m.hasSegs.Load() && !m.e.ms.leased.Load() {
		m.leaseEnd.Store(nil)
		m.e.ms.beat.Store(nil)
		return time.Second
	}
	// What was sent is read before the look at the clock: a daemon that stops in between has
	// an end from before, not one from a message it sent when it ran again.
	end := m.watch(now)
	if n := m.e.now(); n.After(now) {
		now = n
	}
	if old := m.leaseEnd.Load(); old != nil && now.After(old.t) {
		// before the gate opens again
		m.e.mu.Lock()
		m.lapsed(now, old)
		m.run()
		m.e.mu.Unlock()
	}
	if s := m.e.ms; s.leased.Load() {
		if b := s.beat.Load(); b != nil && now.Sub(*b) >= gwStill {
			m.e.mu.Lock()
			s.stood(now)
			m.e.mu.Unlock()
		}
		s.beat.Store(&now)
	}
	m.leaseEnd.Store(&end)
	if err := m.dp.SetLease(end.t); err != nil {
		if !m.leaseBad {
			m.e.log.Error("evpn: the time until which this router may forward for segments and as a gateway cannot be set, so it stops", "err", err)
		}
		m.leaseBad = true
	} else {
		m.leaseBad = false
	}
	return min(max(end.t.Sub(now)/4, 5*time.Millisecond), 250*time.Millisecond)
}

// lapsed: the daemon stood still for longer than the neighbors wait. Caller holds EVPN.mu.
func (m *evpnMH) lapsed(now time.Time, old *leaseEnd) {
	warn := m.lapseAt != old.t
	m.lapseAt = old.t
	if warn && len(m.segs) > 0 {
		m.e.log.Warn("ethernet segments: this router stood still, its ports stopped forwarding for them", "expected", old.why,
			"late", now.Sub(old.t).Round(time.Millisecond))
	}
	// Also if no other VTEP is known now: BGP may have noticed first that its session is gone,
	// and dropped the routes of the one that has taken over.
	for _, s := range m.segs {
		s.doubt = mhDoubt{max(s.Wait, 1), now, now, now.Add(doubtMax)}
		if !s.Single {
			// The server spreads its frames over all VTEPs of the segment, also to one that
			// has lost its sessions and with them its routes. As after a start, it gets the
			// link back when this router can forward again.
			m.still = s.doubt
		}
	}
	m.e.ms.lapse(now, old, warn)
}

// mhDoubt is a time in which this router does not know what the other VTEPs do: they may have
// taken over while it stood still, or it has just started. A segment takes part again as if it
// had just come up, once BGP and the IGP have been up for the wait time (speaks): a session that is still there after it is one that the neighbor did not end,
// or a new one with its routes. Two VTEPs that both stood still, on one hypervisor say, are not
// kept waiting for long if there is no session.
type mhDoubt struct {
	wait             int // seconds
	since, from, lim time.Time
}

// joinAfterBGP: the start-up delay is a guess of how long BGP takes. A segment that comes
// up before it has routes is a trap for the server, and on a single-active one this
// router would believe that it is alone, and make a loop.
func (m *evpnMH) joinAfterBGP(after time.Time) {
	wait := 1
	for _, s := range m.segs {
		wait = max(wait, s.Wait)
	}
	now := m.e.now()
	m.still = mhDoubt{wait, now, now, after.Add(doubtMax)}
}

// adjacent tells whether an IGP that has interfaces to speak on has a neighbor that it heard
// after since. The kernel's routes of before a restart carry this router's BGP sessions, but
// the others have no route back to its address until the IGP is up: they do not count it as a
// VTEP, and would go on forwarding beside it. used: there is such an interface, or it is not
// known yet.
func (o *OSPF) adjacent(since time.Time) (used, ok bool) {
	used = o.ctx == nil || o.asking
	for _, i := range o.ifaces {
		if i.passive || i.sham != nil {
			continue
		}
		used = true
		for _, n := range i.nbrs {
			ok = ok || n.state == nbrFull && n.last.After(since)
		}
	}
	return used, ok
}

func (o *OSPF6) adjacent(since time.Time) (used, ok bool) {
	used = o.ctx == nil || o.asking
	for _, i := range o.ifaces {
		if i.passive || i.virtual() {
			continue
		}
		used = true
		for _, n := range i.nbrs {
			ok = ok || n.state == nbrFull && n.last.After(since)
		}
	}
	return used, ok
}

func (s *ISIS) adjacent(since time.Time) (used, ok bool) {
	used = s.ctx == nil || s.asking
	for _, c := range s.circuits {
		if c.passive {
			continue
		}
		used = true
		for _, a := range c.adjs {
			ok = ok || a.state == adjUp && a.last.After(since)
		}
	}
	return used, ok
}

// igpReady returns a function that tells whether one of the IGPs has a neighbor, or none is
// in use. One that is busy has the answer of before.
// c is the configuration at the start: an IGP that has not begun yet is in use.
func (r *Router) igpReady(c *Config) func(since time.Time) bool {
	type answer struct{ used, ok bool }
	last, begun := map[string]answer{}, map[string]bool{}
	conf := map[string]bool{"ospf": c.OSPF != nil, "ospfv3": c.ospf6In("", false) != nil, "ospfv3 ipv4": c.ospf6In("", true) != nil, "isis": c.ISIS != nil}
	missing := func(name string) {
		if delete(last, name); conf[name] && !begun[name] {
			last[name] = answer{used: true}
		}
	}
	return func(since time.Time) bool {
		ask := func(name string, mu interface {
			TryLock() bool
			Unlock()
		}, f func(time.Time) (bool, bool)) {
			if mu.TryLock() {
				used, ok := f(since)
				mu.Unlock()
				last[name], begun[name] = answer{used, ok}, true
			}
		}
		if o := r.ospf; o != nil {
			ask("ospf", &o.mu, o.adjacent)
		} else {
			missing("ospf")
		}
		for name, o := range map[string]*OSPF6{"ospfv3": r.ospf6, "ospfv3 ipv4": r.ospf6v4} {
			if o != nil {
				ask(name, &o.mu, o.adjacent)
			} else {
				missing(name)
			}
		}
		if s := r.isis; s != nil {
			ask("isis", &s.mu, s.adjacent)
		} else {
			missing("isis")
		}
		used := false
		for _, a := range last {
			if a.ok {
				return true
			}
			used = used || a.used
		}
		return !used
	}
}

// speaksVXLAN tells whether the other VTEPs and this one know of each other by now.
func (r *Router) speaksVXLAN(c *Config) func(since time.Time) bool {
	igp := r.igpReady(c)
	return func(since time.Time) bool { return r.bgp.speaksEVPN() && igp(since) }
}

// speaksMPLS: with labels it takes a label switched path too, and LDP comes up after the IGP.
// An LDP that is busy has the answer of before.
func (r *Router) speaksMPLS(c *Config) func(since time.Time) bool {
	last, igp := false, r.igpReady(c)
	return func(since time.Time) bool {
		if l := r.ldp; l == nil {
			last = true // the labels come from BGP
		} else if l.mu.TryLock() {
			last = l.ctx != nil && len(l.ifaces) == 0
			for _, s := range l.sessions {
				last = last || s.state == "operational"
			}
			l.mu.Unlock()
		}
		return last && r.bgp.speaksEVPN() && igp(since)
	}
}

// reaches: this router can take over a segment from another VTEP, which is no use without a
// way to the others that need it. If no other serves the segment there is nothing to lose.
func (m *evpnMH) reaches(s *mhSeg) bool {
	if m.e.mpls == nil {
		return true
	}
	cands, _ := m.peersOf(s.ESI)
	return len(cands) == 0 || m.e.mpls.reaches(s)
}

// waits is for segs: is the doubt still there?
func (d *mhDoubt) waits(m *evpnMH, segs []*mhSeg, now time.Time, at func(time.Time)) bool {
	if d.lim.IsZero() {
		return false
	}
	if now.Before(d.lim) && (!m.speaks(d.since) || slices.ContainsFunc(segs, func(s *mhSeg) bool { return !m.reaches(s) })) {
		d.from = now
	}
	end := d.from.Add(time.Duration(d.wait) * time.Second)
	if !now.Before(end) {
		*d = mhDoubt{}
		return false
	}
	at(end)
	at(now.Add(time.Second)) // a session tells nobody here that it is up
	return true
}

// sharers are the VTEPs whose flooded frames must not go to an all-active segment, because
// they have served it themselves: those that announce it, and those that did when they
// disappeared altogether. The kernel of a VTEP whose daemon has died still floods into the
// tunnels what the segment sends it, and here it would go back to the segment. Once such a
// VTEP announces itself again without the segment, its port is down, and its frames count.
func (m *evpnMH) sharers(s *mhSeg) []netip.Addr {
	now := m.e.now()
	_, all := m.peersOf(s.ESI)
	for _, a := range s.with {
		if !slices.Contains(all, a) {
			if s.gone == nil {
				s.gone = map[netip.Addr]time.Time{}
			}
			s.gone[a] = now
		}
	}
	s.with = slices.Clone(all)
	for a, at := range s.gone {
		here := false
		for _, v := range m.e.vnis {
			here = here || v.floods[a] > 0
		}
		switch {
		case slices.Contains(s.with, a):
			delete(s.gone, a)
		case !here:
			all = append(all, a)
		case now.Sub(at) > sharerLeaves:
			delete(s.gone, a) // it has only left the segment
		}
	}
	slices.SortFunc(all, netip.Addr.Compare)
	return all
}

// ---------------------------------------------------------------- the programs

const (
	evGateSlot   = -56 // stack: a key
	evGateName   = "bgpr_evpn_ok"
	fnTailCall   = 12
	bpfMapProgs  = 3 // BPF_MAP_TYPE_PROG_ARRAY
	evGateLeaseV = 8 // the lease: one u64, nanoseconds of the monotonic clock
)

// evGatePass is the program behind the gate.
func evGatePass() *bpfAsm {
	a := newBPFAsm()
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// evGate ends the program with a pass if the daemon lives and its lease is not over, and
// goes on after it otherwise. r6 is the context; r8 is used.
func evGate(a *bpfAsm, lease, progs int) {
	shut := a.unique("shut")
	a.st(bpfW, rFP, evGateSlot, 0)
	a.ldMapFD(r1, lease)
	a.movX(r2, rFP)
	a.addK(r2, evGateSlot)
	a.call(fnMapLookup)
	a.jK(bpfJEQ, r0, 0, shut)
	a.ldx(bpfDW, r8, r0, 0)
	a.call(fnKtimeGetNS)
	a.jX(bpfJGE, r0, r8, shut)
	a.movX(r1, r6)
	a.ldMapFD(r2, progs)
	a.movK(r3, 0)
	a.call(fnTailCall) // returns only when there is nothing to call
	a.label(shut)
}
