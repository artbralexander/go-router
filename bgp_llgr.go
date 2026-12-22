package main

// BGP long-lived graceful restart (RFC 9494), on top of graceful restart (bgp_gr.go,
// bgp_grrestart.go).
//
//   router bgp 65000
//    bgp graceful-restart
//    bgp long-lived-graceful-restart stale-time 86400
//
// IOS has no such command; this is FRR's syntax. With it, the OPEN carries the LLGR
// capability (code 71) for every family we send the graceful restart capability for, with
// our stale time and the same forwarding bits. The same number bounds how long we keep a
// neighbor's routes for it (IOS XR's "accept" time): when a neighbor that advertised LLGR
// goes away, its routes are kept as graceful restart stale routes for the restart time
// first, then as long-lived stale routes for min(its stale time, ours): they carry the
// LLGR_STALE community, lose to every other path, are only advertised to neighbors that
// sent the LLGR capability, and go when the neighbor's End-of-RIB arrives or the time runs
// out. Routes carrying NO_LLGR are deleted when the long-lived phase starts. A neighbor
// whose graceful restart time is 0 goes straight to the long-lived phase.

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"time"
)

const (
	commLLGRStale = 0xFFFF0006
	commNoLLGR    = 0xFFFF0007
	capLLGR       = 71
	llgrMaxTime   = 1<<24 - 1 // 24-bit seconds
)

// llgrFam is one family of the LLGR capability.
type llgrFam struct {
	Fwd  bool   // F bit: forwarding state kept
	Time uint32 // long-lived stale time, seconds
}

func encodeLLGRCap(fams []afiSafi, m map[afiSafi]llgrFam) []byte {
	var v []byte
	for _, f := range fams {
		e, ok := m[f]
		if !ok {
			continue
		}
		v = binary.BigEndian.AppendUint16(v, f.afi())
		var fl byte
		if e.Fwd {
			fl = 0x80
		}
		v = append(v, f.safi(), fl, byte(e.Time>>16), byte(e.Time>>8), byte(e.Time))
	}
	return append([]byte{capLLGR, byte(len(v))}, v...)
}

func decodeLLGRCap(cv []byte) map[afiSafi]llgrFam {
	m := map[afiSafi]llgrFam{}
	for t := cv; len(t) >= 7; t = t[7:] {
		m[mkFam(binary.BigEndian.Uint16(t), t[2])] = llgrFam{Fwd: t[3]&0x80 != 0, Time: uint32(t[4])<<16 | uint32(t[5])<<8 | uint32(t[6])}
	}
	return m
}

// llgrOpen adds the LLGR capability to an OPEN that carries graceful restart.
func (b *BGP) llgrOpen(o *bgpOpenMsg, fams []afiSafi) {
	if b.cfg.LLGRStaleTime <= 0 || o.GRTime == 0 {
		return
	}
	o.LLGR = map[afiSafi]llgrFam{}
	for _, f := range fams {
		o.LLGR[f] = llgrFam{Fwd: o.GRFams[f], Time: uint32(b.cfg.LLGRStaleTime)}
	}
}

// llgrPeer reports whether the neighbor of s sent the LLGR capability.
func (s *session) llgrPeer() bool { return s != nil && s.grRecv != nil && s.grRecv.LLGR != nil }

// llgrTime is how long the routes of wire family wf are kept in the long-lived phase:
// the neighbor's stale time, bounded by ours; 0 without LLGR.
func (b *BGP) llgrTime(s *session, wf afiSafi) time.Duration {
	if b.cfg.LLGRStaleTime <= 0 || !s.llgrPeer() || s.peer.cfg.GracefulRestartDisable {
		return 0
	}
	e, ok := s.grRecv.LLGR[wf]
	if !ok {
		return 0
	}
	return time.Duration(min(int(e.Time), b.cfg.LLGRStaleTime)) * time.Second
}

func (x *bgpPath) llgrStale() bool {
	return x.Attrs != nil && slices.Contains(x.Attrs.Communities, commLLGRStale)
}

// keepLLGRStale puts LLGR_STALE back on an exported long-lived stale route when outbound
// policy (set community without additive, no send-community) took it off: the receiver
// must know the route is stale (RFC 9494 4.3).
func keepLLGRStale(best *bgpPath, a *pathAttrs) *pathAttrs {
	if a == nil || !best.llgrStale() || slices.Contains(a.Communities, commLLGRStale) {
		return a
	}
	a.Communities = append(slices.Clone(a.Communities), commLLGRStale)
	return a
}

// keepOnDown reports whether x, from a session that ended, is kept as stale.
func (b *BGP) keepOnDown(s *session, fam afiSafi, x *bgpPath) bool {
	if !s.grRetain() {
		return false
	}
	wf := s.wireFamily(fam)
	return s.grFams[wf] || b.llgrTime(s, wf) > 0 && !slices.Contains(x.Attrs.Communities, commNoLLGR)
}

// startRetention starts graceful restart for the families kept: the restart-time phase for
// the families graceful restart covers, the long-lived phase at once for the others.
func (b *BGP) startRetention(s *session, kept map[afiSafi]bool) {
	gr, long := map[afiSafi]bool{}, map[afiSafi]time.Duration{}
	for f := range kept {
		wf := s.wireFamily(f)
		if t := b.llgrTime(s, wf); t > 0 {
			long[f] = t
		}
		if s.grFams[wf] && (s.grTime > 0 || long[f] == 0) {
			gr[f] = true
		}
	}
	if len(gr) > 0 {
		b.startStale(s, gr)
	}
	st := b.stale[s.peer]
	if st == nil {
		st = &staleState{fams: map[afiSafi]bool{}}
		if b.stale == nil {
			b.stale = map[*Peer]*staleState{}
		}
		b.stale[s.peer] = st
	}
	if st.long == nil {
		st.long = map[afiSafi]time.Duration{}
	}
	now := map[afiSafi]bool{}
	for f, t := range long {
		st.long[f] = t
		if !gr[f] {
			st.fams[f], now[f] = true, true
		}
	}
	if len(now) > 0 {
		b.enterLLGR(s.peer, st, now)
	}
}

// grStaleExpired ends the restart-time phase of p: families with a long-lived stale time
// move to the long-lived phase, the others are flushed. Caller holds b.mu.
func (b *BGP) grStaleExpired(p *Peer, st *staleState) {
	long, drop := map[afiSafi]bool{}, map[afiSafi]bool{}
	for f := range st.fams {
		if st.long[f] > 0 && st.until[f].IsZero() {
			long[f] = true
		} else if st.until[f].IsZero() {
			drop[f] = true
		}
	}
	if len(drop) > 0 {
		b.log.Info("graceful restart timer expired, flushing stale routes", "peer", p.name(), "families", famNames(drop))
		b.purgeStale(p, drop)
	}
	switch {
	case len(long) > 0:
		b.enterLLGR(p, st, long)
	case b.stale[p] == st:
		b.llgrArm(p, st) // only families already in the long-lived phase are left
	}
}

// enterLLGR starts the long-lived phase for fams of p. Caller holds b.mu.
func (b *BGP) enterLLGR(p *Peer, st *staleState, fams map[afiSafi]bool) {
	type ref struct {
		n nlri
		x *bgpPath
	}
	var refs []ref
	for n, d := range b.dests {
		if !fams[n.Fam] {
			continue
		}
		for _, x := range d.paths {
			if x.stale && x.src != nil && x.src.peer == p {
				refs = append(refs, ref{n, x})
			}
		}
	}
	dropped := 0
	for _, r := range refs {
		if slices.Contains(r.x.Attrs.Communities, commNoLLGR) {
			b.removePathID(r.n, r.x.src, r.x.rid)
			dropped++
			continue
		}
		if !r.x.llgrStale() {
			// a new path, not an edit in place: recompute exports only a best path that
			// changed, and the neighbors must learn the community
			np := *r.x
			np.Attrs = r.x.Attrs.clone()
			np.Attrs.Communities = append(np.Attrs.Communities, commLLGRStale)
			if d := b.dests[r.n]; d != nil {
				for i, x := range d.paths {
					if x == r.x {
						d.paths[i] = &np
					}
				}
			}
		}
		b.recompute(r.n)
	}
	if st.until == nil {
		st.until = map[afiSafi]time.Time{}
	}
	now := time.Now()
	for f := range fams {
		st.until[f] = now.Add(st.long[f])
	}
	b.log.Info("long-lived graceful restart: keeping stale routes", "peer", p.name(), "routes", len(refs)-dropped,
		"no_llgr_dropped", dropped, "families", famNames(fams))
	b.llgrArm(p, st)
}

// llgrArm sets the timer of p's long-lived phase to the first family that runs out.
func (b *BGP) llgrArm(p *Peer, st *staleState) {
	var first time.Time
	for _, t := range st.until {
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	if st.timer != nil {
		st.timer.Stop()
	}
	if first.IsZero() {
		return
	}
	st.timer = time.AfterFunc(time.Until(first), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.stale[p] != st {
			return
		}
		drop := map[afiSafi]bool{}
		for f, t := range st.until {
			if !time.Now().Before(t) {
				drop[f] = true
				delete(st.until, f)
			}
		}
		if len(drop) > 0 {
			b.log.Info("long-lived graceful restart: stale time expired, flushing", "peer", p.name(), "families", famNames(drop))
			b.purgeStale(p, drop)
		}
		if b.stale[p] == st {
			b.llgrArm(p, st)
		}
	})
}

// llgrKeepsOnReopen reports whether family f of a reopened neighbor stays in the
// long-lived phase: it must still keep its forwarding state (the LLGR F bit).
func (b *BGP) llgrKeepsOnReopen(s *session, st *staleState, f afiSafi) bool {
	if st.until[f].IsZero() || !s.llgrPeer() {
		return false
	}
	return s.grRecv.LLGR[s.wireFamily(f)].Fwd
}

// llgrNeighborStatus fills in the LLGR part of a neighbor's graceful restart status.
func (b *BGP) llgrNeighborStatus(s *session, g *BGPNeighborGR) {
	if o := s.grSent; o != nil && o.LLGR != nil {
		g.LLGRAdvertised, g.LLGRStaleTime = true, b.cfg.LLGRStaleTime
	}
	if s.llgrPeer() {
		g.LLGRReceived = true
		for _, e := range s.grRecv.LLGR {
			g.PeerLLGRStaleTime = max(g.PeerLLGRStaleTime, int(e.Time))
		}
	}
}

// llgrStaleStatus adds the families in the long-lived phase and their routes.
func (b *BGP) llgrStaleStatus(out map[*Peer]*BGPNeighborGR) {
	for p, st := range b.stale {
		g := out[p]
		if g == nil || len(st.until) == 0 {
			continue
		}
		fams := map[afiSafi]bool{}
		var left time.Duration
		for f, t := range st.until {
			fams[f] = true
			left = max(left, time.Until(t).Round(time.Second))
		}
		g.LLGRFamilies, g.LLGRExpiresIn = famNames(fams), left.String()
		for n, d := range b.dests {
			if !fams[n.Fam] {
				continue
			}
			for _, x := range d.paths {
				if x.stale && x.src != nil && x.src.peer == p && x.llgrStale() {
					g.LLGRRoutes++
				}
			}
		}
	}
}

// ---- grammar

func addLLGRGrammar(g map[string]*cliNode) {
	bgp := childNamed(g[modeBGP], "bgp")
	bgp.children = append(bgp.children,
		kw("long-lived-graceful-restart", "Long-lived graceful restart (RFC 9494)",
			kw("stale-time", "Time to keep a neighbor's routes after graceful restart, and the time we advertise",
				param("<1-16777215>", "Stale time in seconds").set(func(b *iosB, t []string) error {
					b.c.BGP.LLGRStaleTime = atoi(t[3])
					return nil
				}))))
}

func renderLLGR(w func(int, string, ...any), bg *BGPConfig) {
	if bg.LLGRStaleTime > 0 {
		w(1, "bgp long-lived-graceful-restart stale-time %d", bg.LLGRStaleTime)
	}
}

func (bg *BGPConfig) validateLLGR() error {
	if bg.LLGRStaleTime == 0 {
		return nil
	}
	if bg.LLGRStaleTime < 0 || bg.LLGRStaleTime > llgrMaxTime {
		return fmt.Errorf("bgp long-lived-graceful-restart stale-time must be 1-%d seconds", llgrMaxTime)
	}
	if !bg.GracefulRestart {
		return fmt.Errorf("bgp long-lived-graceful-restart needs bgp graceful-restart (RFC 9494 sends both capabilities)")
	}
	return nil
}

// llgrFamNames lists the families of an LLGR capability with their times.
func llgrFamNames(m map[afiSafi]llgrFam) []string {
	var out []string
	for f, e := range m {
		s := fmt.Sprintf("%s %ds", f, e.Time)
		if e.Fwd {
			s += " F"
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
