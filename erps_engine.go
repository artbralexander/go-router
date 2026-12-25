package main

import (
	"errors"
	"fmt"
	"time"
)

// The state machine of Ethernet ring protection (ITU-T G.8032 (03/2020), version 2), one
// per instance of a ring. The numbers in the comments are the rows of its table 10-2.
//
// A ring port of an instance is blocked or not. In every state the nodes together keep at
// least one port of the ring blocked: an engine that starts blocks a port before anything
// else, and unblocks it only when it has heard that somebody else blocks one.
//
// The engine is pure: erps_run.go gives it the link states, the frames and the time.

type erpsState string

const (
	erpsInit    erpsState = "Init"
	erpsIdle    erpsState = "Idle"
	erpsProtect erpsState = "Protection"
	erpsManual  erpsState = "Manual Switch"
	erpsForced  erpsState = "Forced Switch"
	erpsPending erpsState = "Pending"

	erpsRepeat = 5 * time.Second
	erpsBurst  = 3
	erpsStale  = 100 * time.Millisecond // longer than a message needs around a ring
	erpsNews   = 200 * time.Millisecond
)

// erpsHost is what an engine works on. Its calls come with the runtime's lock held.
type erpsHost interface {
	Send(i *erpsInst, port int, m *rapsMsg)
	// Block says what a ring port lets through: ordinary frames, and R-APS messages of
	// others that pass. It must take effect before the call returns.
	Block(i *erpsInst, port int, traffic, raps bool)
	Flush(i *erpsInst)
	Changed(i *erpsInst, why string)
}

type erpsSide struct {
	exists  bool // an open ring's end has one port
	down    bool // the link, or what watches it, has failed
	since   time.Time
	failed  bool // after the hold-off time
	blocked bool
	raps    bool // R-APS of others is blocked

	node mac6 // of the last R-APS message (10.1.10)
	bpr  int
	have bool

	heard time.Time
	rx    uint64
}

type erpsCommand struct {
	kind uint8 // rapsFS or rapsMS, 0 none
	port int
}

type erpsInst struct {
	key    string
	node   mac6
	owner  bool // of the ring protection link
	nbr    bool // its neighbor
	rpl    int  // the port to that link
	open   bool // a sub-ring without a virtual channel
	revert bool
	guardT time.Duration
	hold   time.Duration
	wtrT   time.Duration

	state  erpsState
	since  time.Time
	sides  [2]erpsSide
	cmd    erpsCommand
	acted  [2]bool // failures the state machine has acted on
	tx     *rapsMsg
	next   time.Time
	guard  time.Time // until when the timers run, zero: they do not
	wtr    time.Time
	wtb    time.Time
	news   time.Time // when a node that started tells the ring to forget its addresses
	other  mac6      // another owner was heard (defect FOP-PM)
	otherT time.Time

	switches, flushes, txN, guarded, badN uint64
	now                                   time.Time
}

type erpsEngine struct{ h erpsHost }

func (i *erpsInst) wtbT() time.Duration { return i.guardT + 5*time.Second }

func (i *erpsInst) anyBlocked() bool {
	return i.sides[0].exists && i.sides[0].blocked || i.sides[1].exists && i.sides[1].blocked
}

func (i *erpsInst) anyFailed() bool { return i.sides[0].failed || i.sides[1].failed }

func (i *erpsInst) localFail() bool {
	return i.state == erpsProtect && (i.acted[0] || i.acted[1])
}

// set brings the ports to what is wanted: those to be blocked first.
func (e *erpsEngine) set(i *erpsInst, want [2]bool) {
	was := [2]bool{i.sides[0].blocked, i.sides[1].blocked}
	for _, block := range []bool{true, false} {
		for p := range i.sides {
			if s := &i.sides[p]; s.exists && want[p] == block && s.blocked != block {
				s.blocked = block
				e.apply(i, p)
			}
		}
	}
	if want[0] && !was[0] || want[1] && !was[1] { // 10.1.10
		i.sides[0].have, i.sides[1].have = false, false
	}
}

func (e *erpsEngine) apply(i *erpsInst, p int) {
	s := &i.sides[p]
	s.raps = s.blocked && (!i.open || i.cmd.kind == rapsFS || i.localFail()) // 10.1.14
	e.h.Block(i, p, s.blocked, s.raps)
}

func (e *erpsEngine) block(i *erpsInst, p int) {
	w := [2]bool{i.sides[0].blocked, i.sides[1].blocked}
	w[p] = true
	e.set(i, w)
}

// unblock opens the ports for which f is true.
func (e *erpsEngine) unblock(i *erpsInst, f func(p int) bool) {
	w := [2]bool{i.sides[0].blocked, i.sides[1].blocked}
	for p := range w {
		w[p] = w[p] && !f(p)
	}
	e.set(i, w)
}

// oneBlock opens one port of a node that blocks both without a failure: the other one is
// enough for the ring, and with both this node would be cut off until the owner reverts, which
// a ring that is non-revertive never does.
func (e *erpsEngine) oneBlock(i *erpsInst) {
	if i.anyFailed() || !i.sides[0].exists || !i.sides[1].exists || !i.sides[0].blocked || !i.sides[1].blocked {
		return
	}
	keep := 0
	if i.owner || i.nbr {
		keep = i.rpl
	}
	e.unblock(i, func(p int) bool { return p != keep })
	i.news = i.now
}

func (i *erpsInst) healthy(p int) bool { return !i.sides[p].failed }
func (i *erpsInst) notRPL(p int) bool  { return p != i.rpl && !i.sides[p].failed }

func (e *erpsEngine) flush(i *erpsInst) {
	i.flushes++
	e.h.Flush(i)
}

// send begins to send a message, at once three times and then every five seconds.
func (e *erpsEngine) send(i *erpsInst, req uint8, rb, dnf bool) {
	bpr := 0
	if i.sides[1].exists && i.sides[1].blocked && !i.sides[0].blocked {
		bpr = 1
	}
	m := &rapsMsg{Request: req, RB: rb, DNF: dnf, BPR: bpr, Node: i.node}
	if i.tx != nil && *i.tx == *m {
		return
	}
	i.tx, i.next = m, i.now.Add(erpsRepeat)
	e.burst(i, m, erpsBurst)
}

func (e *erpsEngine) burst(i *erpsInst, m *rapsMsg, n int) {
	for range n {
		for p := range i.sides {
			if i.sides[p].exists {
				i.txN++
				e.h.Send(i, p, m)
			}
		}
	}
}

// topology tells a ring that something changed behind one of its nodes (10.1.11).
func (e *erpsEngine) topology(i *erpsInst, now time.Time, tell bool) {
	i.now = now
	e.flush(i)
	if tell {
		e.burst(i, &rapsMsg{Request: rapsEvent, Node: i.node}, erpsBurst)
	}
}

func (e *erpsEngine) enter(i *erpsInst, s erpsState, why string) {
	if i.cmd.kind == rapsMS && s != erpsManual || i.cmd.kind == rapsFS && s != erpsForced {
		i.cmd = erpsCommand{} // a higher request makes the ring forget it (10.1.9)
	}
	if s != erpsProtect {
		i.acted = [2]bool{}
	}
	was := i.state
	if s != was {
		i.state, i.since = s, i.now
	}
	for p := range i.sides { // whether others' R-APS pass depends on the request too
		if i.sides[p].exists && i.sides[p].blocked {
			e.apply(i, p)
		}
	}
	if s != was {
		i.switches++
		e.h.Changed(i, why)
	}
}

// start is row 1. The failures known so far follow.
func (e *erpsEngine) start(i *erpsInst, now time.Time) {
	i.now, i.state, i.since = now, erpsInit, now
	i.guard, i.wtr, i.wtb, i.tx, i.cmd, i.acted = time.Time{}, time.Time{}, time.Time{}, nil, erpsCommand{}, [2]bool{}
	p := 0
	if i.owner || i.nbr {
		p = i.rpl
	}
	if !i.sides[p].exists {
		p = 1 - p
	}
	i.sides[p].blocked, i.sides[1-p].blocked = true, false
	for q := range i.sides {
		if i.sides[q].exists {
			e.apply(i, q)
		}
	}
	e.enter(i, erpsPending, "the instance starts")
	e.send(i, rapsNR, false, false)
	// Messages that were on their way before the start may say that a port is blocked which is
	// not any more. The answers to a second message are new.
	i.guard = now.Add(erpsStale)
	i.next = i.guard
	// G.8032 starts the wait-to-restore timer here. But until it ends the node with the highest
	// ID keeps its port blocked beside the protection link, so a ring that starts would be in two
	// parts for minutes. The protection link is blocked already: the owner only has to wait
	// long enough to hear about a failure, which is repeated every five seconds.
	e.startTimer(i, &i.wtb, i.wtbT())
	// The block may have moved here from another place, and nothing of the above makes the others
	// forget where they saw their addresses: the owner's next message even says that nothing moved.
	i.news = now.Add(erpsNews)
	e.settle(i)
}

// settle lets the state machine see the failures it has not acted on.
func (e *erpsEngine) settle(i *erpsInst) {
	if i.state == erpsForced || i.state == erpsInit { // 48, 49
		return
	}
	f := [2]bool{i.sides[0].failed, i.sides[1].failed}
	switch {
	case f == i.acted:
	case i.anyFailed():
		e.localSF(i)
	default:
		e.clearSF(i)
	}
}

// localSF: 5, 19, 33, 61.
func (e *erpsEngine) localSF(i *erpsInst) {
	i.wtr, i.wtb = time.Time{}, time.Time{}
	f := [2]bool{i.sides[0].failed, i.sides[1].failed}
	had := i.acted != [2]bool{}
	i.acted, i.cmd = f, erpsCommand{}
	already := !had
	for p := range f {
		if f[p] && !i.sides[p].blocked {
			already = false
			e.block(i, p)
		}
	}
	e.enter(i, erpsProtect, "a ring port failed")
	e.send(i, rapsSF, false, already)
	e.unblock(i, i.healthy)
	if !already {
		e.flush(i)
	}
}

// clearSF: 6, 20, 34, 62.
func (e *erpsEngine) clearSF(i *erpsInst) {
	i.acted = [2]bool{}
	if i.state != erpsProtect {
		return
	}
	i.guard = i.now.Add(i.guardT)
	e.enter(i, erpsPending, "the ring port recovered")
	e.oneBlock(i)
	e.send(i, rapsNR, false, false)
	if i.owner && i.revert {
		i.wtr = i.now.Add(i.wtrT)
	}
}

// link reports whether a ring port works.
func (e *erpsEngine) link(i *erpsInst, p int, down bool, now time.Time) {
	s := &i.sides[p]
	if !s.exists || s.down == down {
		return
	}
	i.now = now
	s.down, s.since = down, now
	if down && i.hold > 0 {
		return // tick looks again
	}
	s.failed = down
	e.settle(i)
}

// receive takes an R-APS message that arrived on a ring port.
func (e *erpsEngine) receive(i *erpsInst, p int, m *rapsMsg, now time.Time) {
	i.now = now
	s := &i.sides[p]
	if !s.exists || m.Node == i.node { // our own, around the ring
		return
	}
	s.heard = now
	s.rx++
	if m.Request == rapsEvent {
		e.flush(i)
		return
	}
	if now.Before(i.guard) {
		i.guarded++
		return
	}
	if m.Request == rapsNR && m.RB && i.owner { // two owners: neither gives in
		if i.other != m.Node || now.Sub(i.otherT) > time.Minute {
			i.other = m.Node
			e.h.Changed(i, "another node owns the ring protection link: "+mac6Text(m.Node))
		}
		i.otherT = now
		return
	}
	e.learn(i, p, m)
	e.remote(i, m)
	e.settle(i)
}

// learn is the flush logic (10.1.10).
func (e *erpsEngine) learn(i *erpsInst, p int, m *rapsMsg) {
	s, o := &i.sides[p], &i.sides[1-p]
	if m.Request == rapsNR && !m.RB {
		s.have = false
		return
	}
	if s.have && s.node == m.Node && s.bpr == m.BPR {
		return
	}
	s.have, s.node, s.bpr = true, m.Node, m.BPR
	if i.open {
		o.have = false
	} else if o.have && o.node == m.Node && o.bpr == m.BPR {
		return
	}
	if !m.DNF {
		e.flush(i)
	}
}

func (i *erpsInst) stopTimers() { i.wtr, i.wtb = time.Time{}, time.Time{} }

func (e *erpsEngine) startTimer(i *erpsInst, t *time.Time, d time.Duration) {
	if i.owner && i.revert && t.IsZero() {
		*t = i.now.Add(d)
	}
}

// remote is a request of another node, if nothing here is more important.
func (e *erpsEngine) remote(i *erpsInst, m *rapsMsg) {
	from := " (" + mac6Text(m.Node) + ")"
	if i.cmd.kind == rapsFS {
		return
	}
	if m.Request == rapsFS { // 4, 18, 32, 46, 60
		if i.state == erpsForced {
			return
		}
		i.stopTimers()
		e.unblock(i, func(int) bool { return true })
		i.tx = nil
		e.enter(i, erpsForced, "forced switch at another node"+from)
		return
	}
	if i.anyFailed() && i.state != erpsForced {
		return
	}
	switch m.Request {
	case rapsSF:
		switch i.state {
		case erpsIdle, erpsManual, erpsPending: // 7, 35, 63
			i.stopTimers()
			e.unblock(i, i.healthy)
			i.tx = nil
			e.enter(i, erpsProtect, "failure at another node"+from)
		}
	case rapsMS:
		switch i.state {
		case erpsIdle, erpsPending: // 8, 64
			i.stopTimers()
			e.unblock(i, i.healthy)
			i.tx = nil
			e.enter(i, erpsManual, "manual switch at another node"+from)
		case erpsManual: // 36
			if i.anyBlocked() {
				i.guard = i.now.Add(i.guardT)
				e.enter(i, erpsPending, "two manual switches"+from)
				e.send(i, rapsNR, false, false)
				e.startTimer(i, &i.wtb, i.wtbT())
			}
		}
	case rapsNR:
		if i.state == erpsPending && !m.RB && slicesCompareMAC(m.Node, i.node) > 0 {
			// 71. G.8032 has the owner ignore this while its timers run. But when it blocks the port
			// of a failure that is over, and another node has just started and blocks one too, the
			// ring would be in two parts until the timer ends. One of the two blocks is enough.
			e.unblock(i, i.healthy)
			i.tx = nil
			return
		}
		if i.cmd.kind == rapsMS || !i.wtr.IsZero() || !i.wtb.IsZero() {
			return
		}
		if m.RB {
			e.ringBlocked(i, from)
			return
		}
		higher := slicesCompareMAC(m.Node, i.node) > 0
		switch i.state {
		case erpsIdle: // 15
			if i.owner { // a node has started: tell it at once, not within five seconds
				if i.tx != nil && i.tx.RB && i.next.Sub(i.now) < erpsRepeat-erpsStale/2 {
					i.next = i.now.Add(erpsRepeat)
					e.burst(i, i.tx, 1)
				}
				return
			}
			if !i.nbr && higher {
				e.unblock(i, i.healthy)
				i.tx = nil
			}
		case erpsProtect: // 29
			e.enter(i, erpsPending, "the failure is over"+from)
			e.startTimer(i, &i.wtr, i.wtrT)
		case erpsManual, erpsForced: // 43, 57
			e.enter(i, erpsPending, "the switch was cleared"+from)
			e.startTimer(i, &i.wtb, i.wtbT())
		}
	}
}

func slicesCompareMAC(a, b mac6) int {
	for n := range a {
		if a[n] != b[n] {
			return int(a[n]) - int(b[n])
		}
	}
	return 0
}

// ringBlocked: the owner blocks the ring protection link again (14, 28, 42, 56, 70).
func (e *erpsEngine) ringBlocked(i *erpsInst, from string) {
	switch i.state {
	case erpsIdle:
		e.unblock(i, i.notRPLof())
		i.tx = nil
		return
	case erpsProtect, erpsManual, erpsForced: // and then the row of the state it leads to
		e.enter(i, erpsPending, "the ring protection link is blocked"+from)
	}
	if i.nbr {
		e.block(i, i.rpl)
		e.unblock(i, i.notRPL)
	} else {
		e.unblock(i, i.healthy)
	}
	i.tx = nil
	e.enter(i, erpsIdle, "the ring protection link is blocked"+from)
}

// notRPLof is notRPL, or every port of a node that is not at the ring protection link.
func (i *erpsInst) notRPLof() func(p int) bool {
	if i.nbr || i.owner {
		return i.notRPL
	}
	return i.healthy
}

// revertNow: 58, 66, 68.
func (e *erpsEngine) revertNow(i *erpsInst, why string) {
	i.stopTimers()
	was := i.sides[i.rpl].blocked
	e.block(i, i.rpl)
	e.send(i, rapsNR, true, was)
	e.unblock(i, i.notRPL)
	if !was {
		e.flush(i)
	}
	e.enter(i, erpsIdle, why)
}

// command is an operator's forced (rapsFS) or manual (rapsMS) switch away from a port.
func (e *erpsEngine) command(i *erpsInst, kind uint8, p int, now time.Time) error {
	i.now = now
	if p < 0 || p > 1 || !i.sides[p].exists {
		return errors.New("the ring has no such port here")
	}
	to, what := erpsForced, "forced switch"
	if kind == rapsMS {
		to, what = erpsManual, "manual switch"
		if i.anyFailed() || i.state != erpsIdle && i.state != erpsPending {
			return fmt.Errorf("a request of higher priority is in effect (state %s)", i.state)
		}
	}
	if i.cmd == (erpsCommand{kind, p}) {
		return nil
	}
	i.stopTimers()
	was := i.sides[p].blocked
	i.cmd = erpsCommand{kind, p}
	e.block(i, p) // 3, 9, 17, 31, 45, 59, 65
	other := i.sides[1-p].blocked && i.state == erpsForced
	e.send(i, kind, false, was)
	if !other {
		e.unblock(i, func(q int) bool { return q != p })
	}
	if !was {
		e.flush(i)
	}
	e.enter(i, to, what+" here")
	return nil
}

// clear ends a command of this node, or makes the owner go back to normal at once.
func (e *erpsEngine) clear(i *erpsInst, now time.Time) error {
	i.now = now
	switch {
	case i.cmd.kind != 0: // 30, 44
		i.cmd = erpsCommand{}
		i.guard = now.Add(i.guardT)
		e.enter(i, erpsPending, "the switch was cleared")
		e.oneBlock(i)
		e.send(i, rapsNR, false, false)
		e.startTimer(i, &i.wtb, i.wtbT())
		e.settle(i)
		return nil
	case i.owner && i.state == erpsPending && !i.anyFailed():
		e.revertNow(i, "cleared by the operator")
		return nil
	case i.owner && i.state == erpsIdle:
		return nil
	}
	return errors.New("nothing to clear: no forced or manual switch was made here, and only the owner of the ring protection link in state Pending can go back to normal")
}

// tick runs the timers and returns when it wants to be called again.
func (e *erpsEngine) tick(i *erpsInst, now time.Time) time.Time {
	i.now = now
	for p := range i.sides {
		if s := &i.sides[p]; s.exists && s.down && !s.failed && !now.Before(s.since.Add(i.hold)) {
			s.failed = true
			e.settle(i)
		}
	}
	if !i.guard.IsZero() && !now.Before(i.guard) {
		i.guard = time.Time{}
	}
	switch {
	case !i.wtr.IsZero() && !now.Before(i.wtr):
		i.wtr = time.Time{}
		if i.state == erpsPending {
			e.revertNow(i, "the wait-to-restore time is over")
		}
	case !i.wtb.IsZero() && !now.Before(i.wtb):
		i.wtb = time.Time{}
		if i.state == erpsPending {
			e.revertNow(i, "the wait-to-block time is over")
		}
	}
	if !i.news.IsZero() && !now.Before(i.news) {
		i.news = time.Time{}
		e.topology(i, now, true)
	}
	if i.tx != nil && !now.Before(i.next) {
		i.next = now.Add(erpsRepeat)
		e.burst(i, i.tx, 1)
	}
	next := now.Add(time.Second)
	sooner := func(t time.Time) {
		if !t.IsZero() && t.Before(next) {
			next = t
		}
	}
	sooner(i.guard)
	sooner(i.wtr)
	sooner(i.wtb)
	sooner(i.news)
	if i.tx != nil {
		sooner(i.next)
	}
	for p := range i.sides {
		if s := &i.sides[p]; s.down && !s.failed {
			sooner(s.since.Add(i.hold))
		}
	}
	return next
}
