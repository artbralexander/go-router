package main

// "bgp suppress-fib-pending": a route learned from a neighbor is advertised only once
// packets for it are forwarded, so that nobody sends traffic to a router that would drop
// it. The RIB knows what became of each prefix:
//
//	fibOK       installed, or nothing will ever be installed on purpose: the prefix is
//	            forwarded by another protocol, by a table-map's choice, or the FIB
//	            skipped it because it cannot do better (errFIBSkipped)
//	fibPending  on its way: VPP writes in the background, or a VPN route waits for a
//	            label switched path (errFIBPending). What the neighbors were told stays
//	fibFailed   the kernel or VPP refused it: withdrawn until a retry succeeds
//
// Without the command none of this is tracked. The kernel answers each write, so on the
// kernel dataplane a route is never pending, only installed or refused.

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
)

type fibState uint8

const (
	fibOK fibState = iota
	fibPending
	fibFailed
)

// errFIBPending is errFIBSkipped for a route that will be programmed later.
var errFIBPending = fmt.Errorf("%w yet", errFIBSkipped)

// asyncFIB is a FIB that programs in the background (VPP).
type asyncFIB interface {
	// fibState is the state of an installed route.
	fibState(r *Route) fibState
	// onWritten registers f (nil: none), which is told after each batch of writes which
	// prefixes were in it. It must not take the RIB's lock: that may be held by somebody
	// who waits for the writer.
	onWritten(f func([]netip.Prefix))
}

// fibTrack is the RIB's part.
type fibTrack struct {
	fibLater map[netip.Prefix]struct{} // the FIB answered errFIBPending; under MainRIB.mu

	fibMu      sync.Mutex
	fibOn      bool
	fibChanged map[netip.Prefix]struct{} // may have another state than when last asked
	fibSig     chan struct{}
}

// TrackFIB turns the tracking on or off.
func (m *MainRIB) TrackFIB(on bool) {
	m.fibMu.Lock()
	same := m.fibOn == on
	m.fibOn, m.fibChanged = on, nil
	m.fibMu.Unlock()
	if same {
		return
	}
	m.mu.Lock()
	fib := m.fib
	m.mu.Unlock()
	if a, ok := fib.(asyncFIB); ok {
		if on {
			a.onWritten(m.fibNote)
		} else {
			a.onWritten(nil)
		}
	}
}

// fibNote records that the state of prefixes in the FIB may have changed.
func (m *MainRIB) fibNote(ps []netip.Prefix) {
	m.fibMu.Lock()
	defer m.fibMu.Unlock()
	if !m.fibOn {
		return
	}
	if m.fibChanged == nil {
		m.fibChanged = map[netip.Prefix]struct{}{}
	}
	for _, p := range ps {
		m.fibChanged[p] = struct{}{}
	}
	select {
	case m.fibSig <- struct{}{}:
	default:
	}
}

func (m *MainRIB) noteFIB(p netip.Prefix) { m.fibNote([]netip.Prefix{p}) }

// fibAnswer records what the FIB said when it refused p. Caller holds mu.
func (m *MainRIB) fibAnswer(p netip.Prefix, later bool) {
	if !later {
		delete(m.fibLater, p)
		return
	}
	if m.fibLater == nil {
		m.fibLater = map[netip.Prefix]struct{}{}
	}
	m.fibLater[p] = struct{}{}
}

// FIBState is the state of p as far as BGP is concerned.
func (m *MainRIB) FIBState(p netip.Prefix) fibState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fibStateOf(p)
}

func (m *MainRIB) fibStateOf(p netip.Prefix) fibState {
	e := m.table[p]
	if m.fib == nil || e == nil || e.sel == nil || e.sel.Proto != "bgp" {
		return fibOK
	}
	if _, bad := m.failed[p]; bad {
		return fibFailed
	}
	if e.inst == nil {
		if _, later := m.fibLater[p]; later {
			return fibPending
		}
		return fibOK // skipped on purpose
	}
	if a, ok := m.fib.(asyncFIB); ok {
		return a.fibState(e.inst)
	}
	return fibOK
}

// takeFIBChanges returns the prefixes to ask about again.
func (m *MainRIB) takeFIBChanges() []netip.Prefix {
	m.fibMu.Lock()
	defer m.fibMu.Unlock()
	out := slices.Collect(maps.Keys(m.fibChanged))
	m.fibChanged = nil
	return out
}

// ---------------------------------------------------------------- BGP

func (b *BGP) fibTracked(n nlri) bool {
	return b.cfg != nil && b.cfg.SuppressFIBPending && b.mrib != nil && (n.Fam == famIPv4 || n.Fam == famIPv6)
}

// fibFollow records the state of n after its best path was handed to the RIB. Caller
// holds mu.
func (b *BGP) fibFollow(n nlri, d *bgpDest) {
	d.fib = fibOK
	if b.fibTracked(n) && d.best != nil && !d.best.isLocal() {
		d.fib = b.mrib.FIBState(n.Prefix)
	}
}

// fibGate says what the state of n means for advertising it: leave things as they are
// (hold), or withdraw it (drop). Caller holds mu.
func (b *BGP) fibGate(n nlri) (hold, drop bool) {
	if !b.fibTracked(n) {
		return false, false
	}
	d := b.dests[n]
	if d == nil || d.best == nil || d.best.isLocal() {
		return false, false
	}
	return d.fib == fibPending, d.fib == fibFailed
}

// fibScan advertises or withdraws the routes whose state changed. It returns how many.
func (b *BGP) fibScan() int {
	ps := b.mrib.takeFIBChanges()
	changed := 0
	for len(ps) > 0 { // a full table must not hold the lock for long
		n := min(len(ps), 1024)
		changed += b.fibAsk(ps[:n])
		ps = ps[n:]
	}
	return changed
}

func (b *BGP) fibAsk(ps []netip.Prefix) (changed int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range ps {
		n := prefixNLRI(p)
		d := b.dests[n]
		if d == nil {
			continue
		}
		old := d.fib
		if b.fibFollow(n, d); d.fib == old || d.best == nil {
			continue
		}
		changed++
		b.notifyBest(n, d)
		for s := range b.sessions {
			b.exportTo(s, n, d.best)
		}
	}
	return changed
}

func (b *BGP) fibLoop(ctx context.Context) {
	if b.mrib == nil {
		return
	}
	b.mu.Lock()
	b.mrib.TrackFIB(b.cfg.SuppressFIBPending)
	b.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.mrib.fibSig:
			b.fibScan()
		}
	}
}

// fibPendingCount counts the routes held back or withdrawn because of their state.
// Caller holds mu.
func (b *BGP) fibPendingCount() (pending, failed int) {
	for _, d := range b.dests {
		switch d.fib {
		case fibPending:
			pending++
		case fibFailed:
			failed++
		}
	}
	return
}
