package main

import (
	"maps"
	"net/netip"
	"sync"
)

// bdGates is what EVPN and the pseudowire manager tell each other about the bridge domains
// they share. It has its own lock, taken last; neither calls the other.
//
//   - closed: another gateway joins the VNI and the pseudowires, so the pseudowires here do
//     not forward (their peers hear it as the status "not forwarding"). The manager confirms
//     it, and only then may the VNI be joined;
//   - pes: PEs of the EVPN instance in the bridge domain. A pseudowire to one of them would
//     be a second way to the same place (RFC 8560 section 3.1);
//   - ready: which peers of the pseudowires could be reached, and which not (false).
type bdGates struct {
	mu      sync.Mutex
	manager bool // one runs
	bds     map[int]*bdGate
	kick    func() // the manager's
	wake    func() // EVPN's
}

type bdGate struct {
	closed, applied bool
	pes             map[netip.Addr]bool
	ready           map[netip.Addr]bool
}

func newBDGates() *bdGates { return &bdGates{bds: map[int]*bdGate{}} }

func (g *bdGates) of(bd int) *bdGate {
	b := g.bds[bd]
	if b == nil {
		b = &bdGate{}
		g.bds[bd] = b
	}
	return b
}

// call runs a function without the lock.
func (g *bdGates) call(changed bool, f *func()) {
	g.mu.Lock()
	h := *f
	g.mu.Unlock()
	if changed && h != nil {
		h()
	}
}

func (g *bdGates) set(bd int, closed bool) {
	g.mu.Lock()
	b := g.of(bd)
	changed := b.closed != closed
	b.closed = closed
	if !closed {
		b.applied = false
	}
	g.mu.Unlock()
	g.call(changed, &g.kick)
}

func (g *bdGates) setPEs(bd int, pes map[netip.Addr]bool) {
	g.mu.Lock()
	b := g.of(bd)
	changed := !maps.Equal(b.pes, pes)
	b.pes = pes
	g.mu.Unlock()
	g.call(changed, &g.kick)
}

// confirmed: no pseudowire of a closed bridge domain forwards.
func (g *bdGates) confirmed(bd int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.manager || g.of(bd).applied
}

// peers are those the pseudowires of a bridge domain lead to, and whether they could forward.
func (g *bdGates) peers(bd int) map[netip.Addr]bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.manager {
		return nil
	}
	return g.of(bd).ready // never changed, only replaced
}

// ---------------------------------------------------------------- the manager's side

// watch has EVPN told of changes.
func (g *bdGates) watch(wake func()) {
	g.mu.Lock()
	g.wake = wake
	g.mu.Unlock()
}

// attach says that a manager runs; kick asks it for a pass.
func (g *bdGates) attach(kick func()) {
	g.mu.Lock()
	g.manager, g.kick = kick != nil, kick
	for _, b := range g.bds {
		b.applied, b.ready = false, nil
	}
	g.mu.Unlock()
	g.call(true, &g.wake)
}

// view is the state for one pass of the manager.
func (g *bdGates) view() map[int]bdGate {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[int]bdGate{}
	for id, b := range g.bds {
		out[id] = *b
	}
	return out
}

// why says why a pseudowire does not forward.
func (b bdGate) why(peer netip.Addr) string {
	switch {
	case b.closed:
		return "another gateway joins the bridge domain to its vni (EVPN multi-site)"
	case b.pes[peer]:
		return "the peer is in the EVPN instance of the bridge domain (RFC 8560)"
	}
	return ""
}

// done reports a pass that used v.
func (g *bdGates) done(v map[int]bdGate, ready map[int]map[netip.Addr]bool) {
	g.mu.Lock()
	changed := false
	for id, b := range g.bds {
		applied := b.closed && v[id].closed
		changed = changed || applied != b.applied || !maps.Equal(ready[id], b.ready)
		b.applied, b.ready = applied, ready[id]
	}
	g.mu.Unlock()
	g.call(changed, &g.wake)
}
