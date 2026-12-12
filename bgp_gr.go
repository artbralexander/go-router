package main

import "time"

// Graceful restart, helper side (RFC 4724). When a peer that advertised the
// capability with the forwarding bit set for a family goes away, its routes
// for that family stay in the RIB, marked stale, until the peer comes back and
// sends End-of-RIB, or the stale timer expires.

type staleState struct {
	timer *time.Timer
	fams  map[afiSafi]bool
}

func (x *bgpPath) staleOf(s *session) bool {
	return x.stale && s != nil && x.src != nil && x.src != s && x.src.peer == s.peer
}

// meshKeeps reports whether the VPN routes an overlay session learned stay, stale, when
// it goes down: the mesh keeps working while its anchors are away (site-cache hold). They
// leave when the sender's site does, because publish checks every path against the sites.
func (b *BGP) meshKeeps(s *session, fam afiSafi) bool {
	return b.mesh != nil && s.peer.cfg.overlay() && isVPN(fam) && b.mesh.cfg.WGMesh.siteCacheHold() > 0
}

func (b *BGP) staleTime(s *session) time.Duration {
	if s.peer.cfg.overlay() && b.mesh != nil {
		if hold := b.mesh.cfg.WGMesh.siteCacheHold(); hold > 0 {
			return hold
		}
	}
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
	if old := b.stale[p]; old != nil {
		old.timer.Stop()
		for f := range old.fams {
			fams[f] = true
		}
	}
	st := &staleState{fams: fams}
	st.timer = time.AfterFunc(b.staleTime(s), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.stale[p] == st {
			b.log.Info("graceful restart timer expired, flushing stale routes", "peer", p.addr)
			b.purgeStale(p, nil)
		}
	})
	b.stale[p] = st
	b.log.Info("graceful restart: keeping stale routes", "peer", p.addr, "time", b.staleTime(s))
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
		for _, x := range d.paths {
			if x.stale && x.src != nil && x.src.peer == p {
				b.removePathID(n, x.src, x.rid)
				break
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
	if len(st.fams) == 0 {
		st.timer.Stop()
		delete(b.stale, p)
	}
}

func orInt(v, d int) int {
	if v != 0 {
		return v
	}
	return d
}
