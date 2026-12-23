package main

import "time"

// Conditional advertisement (FRR "neighbor X advertise-map A exist-map|non-exist-map C").
// Routes matching route-map A are sent to the neighbor only while route-map C does
// (exist-map) or does not (non-exist-map) match a route in the IPv4/IPv6 unicast BGP
// table. Other routes are unaffected. The condition is re-evaluated one second after
// the table changes (FRR polls every 60 s).

const condDelay = time.Second

// condMatches reports whether route-map name permits any best route of the unicast table.
func (b *BGP) condMatches(name string) bool {
	for n, d := range b.dests {
		if d.best == nil || (n.Fam != famIPv4 && n.Fam != famIPv6) {
			continue
		}
		if b.pol.Apply(name, &polRoute{n: n, a: d.best.Attrs.clone(), valid: d.best.valid()}) {
			return true
		}
	}
	return false
}

// evalCond updates s.condHold from the table and reports whether it changed.
// It does not resend anything. Caller holds mu.
func (b *BGP) evalCond(s *session) bool {
	c := &s.peer.cfg
	if c.AdvertiseMap == "" || c.ConditionMap == "" {
		changed := s.condHold
		s.condHold = false
		return changed
	}
	matched := b.condMatches(c.ConditionMap)
	hold := matched == (c.ConditionType == "non-exist")
	changed := hold != s.condHold
	s.condHold = hold
	return changed
}

// condRun re-evaluates every neighbor's condition and resends the unicast tables
// of those that flipped. Caller holds mu.
func (b *BGP) condRun() {
	for s := range b.sessions {
		if s.peer.cfg.AdvertiseMap == "" && !s.condHold {
			continue
		}
		if b.evalCond(s) {
			b.log.Info("conditional advertisement changed", "neighbor", s.peer.name(), "withheld", s.condHold)
			b.resendFamily(s, famIPv4)
			b.resendFamily(s, famIPv6)
		}
	}
}

// condSchedule arranges a condRun after a unicast change when any neighbor uses a
// condition. Caller holds mu.
func (b *BGP) condSchedule(n nlri) {
	if (n.Fam != famIPv4 && n.Fam != famIPv6) || b.condTimer != nil {
		return
	}
	for s := range b.sessions {
		if s.peer.cfg.AdvertiseMap != "" {
			b.condTimer = time.AfterFunc(condDelay, func() {
				b.mu.Lock()
				defer b.mu.Unlock()
				b.condTimer = nil
				b.condRun()
			})
			return
		}
	}
}
