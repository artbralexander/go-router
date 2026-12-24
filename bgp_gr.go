package main

import (
	"slices"
	"time"
)

// Graceful restart, helper side (RFC 4724). When a peer that advertised the
// capability with the forwarding bit set for a family goes away, its routes
// for that family stay in the RIB, marked stale, until the peer comes back and
// sends End-of-RIB, or the stale timer expires.

type staleState struct {
	timer *time.Timer
	fams  map[afiSafi]bool
	// long-lived graceful restart (bgp_llgr.go): the long-lived stale time per family,
	// and when a family in the long-lived phase runs out
	long  map[afiSafi]time.Duration
	until map[afiSafi]time.Time
}

func (x *bgpPath) staleOf(s *session) bool {
	return x.stale && s != nil && x.src != nil && x.src != s && x.src.peer == s.peer
}

func (b *BGP) staleTime(s *session) time.Duration {
	limit := time.Duration(orInt(b.cfg.StalePathTime, 360)) * time.Second
	if s.grTime > 0 && s.grTime < limit {
		return s.grTime
	}
	return limit
}

// startStale records that peer's routes in fams are stale and arms the timer.
// Caller holds b.mu.
func (b *BGP) startStale(s *session, fams map[afiSafi]bool) {
	p := s.peer
	if b.stale == nil {
		b.stale = map[*Peer]*staleState{}
	}
	st := &staleState{fams: fams}
	if old := b.stale[p]; old != nil {
		if old.timer != nil {
			old.timer.Stop()
		}
		for f := range old.fams {
			fams[f] = true
		}
		st.long, st.until = old.long, old.until // bgp_llgr.go
	}
	st.timer = time.AfterFunc(b.staleTime(s), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.stale[p] == st {
			b.grStaleExpired(p, st) // flush, or the long-lived phase (bgp_llgr.go)
		}
	})
	b.stale[p] = st
	b.log.Info("graceful restart: keeping stale routes", "peer", p.name(), "time", b.staleTime(s))
}

// endOfRIB flushes the routes of fam that the peer did not refresh.
func (b *BGP) endOfRIB(p *Peer, fam afiSafi) {
	if st := b.stale[p]; st != nil && st.fams[fam] {
		b.purgeStale(p, map[afiSafi]bool{fam: true})
	}
}

// purgeStale removes the stale paths of p in fams (nil = all) and updates the state.
func (b *BGP) purgeStale(p *Peer, fams map[afiSafi]bool) {
	for n, d := range b.dests {
		if fams != nil && !fams[n.Fam] {
			continue
		}
		for _, x := range slices.Clone(d.paths) { // several with ADD-PATH
			if x.stale && x.src != nil && x.src.peer == p {
				b.removePathID(n, x.src, x.rid)
			}
		}
	}
	st := b.stale[p]
	if st == nil {
		return
	}
	if fams == nil {
		st.fams = nil
	}
	for f := range fams {
		delete(st.fams, f)
	}
	for f := range st.until {
		if !st.fams[f] {
			delete(st.until, f) // bgp_llgr.go
		}
	}
	if len(st.fams) == 0 {
		if st.timer != nil {
			st.timer.Stop()
		}
		delete(b.stale, p)
	}
}

func orInt(v, d int) int {
	if v != 0 {
		return v
	}
	return d
}
