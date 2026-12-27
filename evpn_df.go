package main

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/netip"
	"slices"
	"time"
)

// Designated forwarder election (RFC 7432 section 8.5, RFC 8584, RFC 9785): who sends
// broadcasts to an Ethernet segment, and on a single-active segment who forwards at all.
//
//	modulo             the VTEP number (VNI mod n), in the order of their addresses
//	hrw                the highest hash of VNI, segment and VTEP address: the loss of a VTEP
//	                   moves only its own VNIs
//	preference         the highest (or lowest) configured number
//
// The VTEPs of a segment must use the same algorithm; if they do not, all fall back to the
// modulo. Two options come with an algorithm:
//
//   - "Don't Preempt" (non-revertive): a VTEP that comes back does not take the role from
//     the one that has it. It announces that one's preference as its own, without the DP
//     bit, which loses the tie; when it is next in line anyway, it announces its configured
//     preference again (RFC 9785 section 4.3).
//   - AC-influenced (access-driven): a VTEP counts for a VNI only while it advertises an
//     Ethernet A-D route for the segment in that VNI. Without it, a VTEP that lacks the VNI
//     can be elected for it, and nobody forwards.

const (
	dfAlgHRW    = 1 // RFC 8584 section 3.2
	dfAlgLowest = 3 // RFC 9785

	// bits of the community's bitmap, which is bits 24 to 39 of the community
	dfCapDP = 1 << 39
	dfCapAC = 1 << 38
)

// dfCandidate is a VTEP of a segment as its Ethernet segment route describes it.
type dfCandidate struct {
	Addr netip.Addr
	Alg  uint8
	Pref uint16
	DP   bool // do not preempt
	AC   bool // wants the AC-influenced election
	NoAC bool // has no Ethernet A-D route for the VNI in question
}

func (c dfCandidate) prefers() bool { return c.Alg == dfAlgPref || c.Alg == dfAlgLowest }

func dfElectionEC(c dfCandidate) uint64 {
	v := uint64(ecDFElection)<<48 | uint64(c.Alg&0x1f)<<40
	if c.AC {
		v |= dfCapAC
	}
	if c.prefers() {
		v |= uint64(c.Pref)
		if c.DP {
			v |= dfCapDP
		}
	}
	return v
}

// dfFromEC reads the algorithm and its options. Without the community, or with two that
// contradict each other, a VTEP uses the default algorithm.
func dfFromEC(cs []uint64) (out dfCandidate) {
	found := false
	for _, c := range cs {
		if uint16(c>>48) != ecDFElection {
			continue
		}
		x := dfCandidate{Alg: uint8(c>>40) & 0x1f, AC: c&dfCapAC != 0}
		if x.prefers() {
			x.Pref, x.DP = uint16(c), c&dfCapDP != 0
		}
		if found && x != out {
			return dfCandidate{}
		}
		found, out = true, x
	}
	return out
}

func dfAlgName(a uint8) string {
	switch a {
	case dfAlgModulo:
		return "modulo"
	case dfAlgHRW:
		return "hrw"
	case dfAlgPref:
		return "preference"
	case dfAlgLowest:
		return "lowest-preference"
	}
	return fmt.Sprint(a)
}

// better: a wins over b under a preference algorithm.
func (a dfCandidate) better(b dfCandidate) bool {
	switch {
	case a.Pref != b.Pref:
		return (a.Pref > b.Pref) == (a.Alg == dfAlgPref)
	case a.DP != b.DP:
		return a.DP
	}
	return a.Addr.Less(b.Addr)
}

// hrwWeight is Wrand of RFC 8584 section 3.2.
func hrwWeight(a netip.Addr, esi esiID, tag uint32) uint32 {
	const mul, add, mask = 1103515245, 12345, 1<<31 - 1
	b := a.AsSlice()
	si := uint64(binary.BigEndian.Uint32(b[len(b)-4:]) & mask)
	d := uint64(crc32.ChecksumIEEE(append(binary.BigEndian.AppendUint32(nil, tag), esi[:]...)) & mask)
	return uint32((mul*((mul*si+add)^d) + add) & mask)
}

// electDF says which candidate is the designated forwarder for a VNI, and by which rule.
// tag is the VNI's number in the election. cands must not be empty.
func electDF(cands []dfCandidate, esi esiID, tag uint32) (winner dfCandidate, rule string) {
	cs := slices.Clone(cands)
	slices.SortFunc(cs, func(a, b dfCandidate) int { return a.Addr.Compare(b.Addr) })
	differ := func(f func(a, b dfCandidate) bool) bool {
		return slices.ContainsFunc(cs, func(c dfCandidate) bool { return f(c, cs[0]) })
	}
	alg, why := cs[0].Alg, ""
	switch {
	case differ(func(a, b dfCandidate) bool { return a.Alg != b.Alg }):
		alg, why = dfAlgModulo, " (the VTEPs announce different algorithms)"
	case differ(func(a, b dfCandidate) bool { return a.AC != b.AC }):
		alg, why = dfAlgModulo, " (not all VTEPs announce access-driven)"
	case cs[0].AC:
		in := slices.DeleteFunc(slices.Clone(cs), func(c dfCandidate) bool { return c.NoAC })
		if len(in) > 0 && len(in) < len(cs) {
			why = fmt.Sprintf(" (%d of %d VTEPs have the VNI)", len(in), len(cs))
			cs = in
		}
	}
	switch alg {
	case dfAlgHRW:
		win, w := cs[0], hrwWeight(cs[0].Addr, esi, tag)
		for _, c := range cs[1:] {
			if x := hrwWeight(c.Addr, esi, tag); x > w { // the lowest address of equals
				win, w = c, x
			}
		}
		return win, fmt.Sprintf("hrw: highest of %d hashes", len(cs)) + why
	case dfAlgPref, dfAlgLowest:
		win := cs[0]
		for _, c := range cs[1:] {
			if c.better(win) {
				win = c
			}
		}
		word := map[uint8]string{dfAlgPref: "highest", dfAlgLowest: "lowest"}[alg]
		rule = fmt.Sprintf("%s preference %d", word, win.Pref)
		same, dp := 0, 0
		for _, c := range cs {
			if c.Pref == win.Pref {
				same++
				dp += int(b2i(c.DP))
			}
		}
		if same > 1 {
			rule = fmt.Sprintf("equal preference %d, lowest address", win.Pref)
			if win.DP && dp < same {
				rule = fmt.Sprintf("equal preference %d, not preempted", win.Pref)
			}
		}
		return win, rule + why
	}
	i := int(tag % uint32(len(cs)))
	return cs[i], fmt.Sprintf("modulo: %d mod %d VTEPs = %d", tag, len(cs), i) + why
}

// ---------------------------------------------------------------- this VTEP

// self is this VTEP as its Ethernet segment route describes it.
func (m *evpnMH) self(s *mhSeg) dfCandidate {
	c := dfCandidate{Addr: m.e.vtep, Alg: s.Alg, Pref: s.Pref, AC: s.AC}
	if s.NonRev && c.prefers() {
		c.DP = true
		if s.inUse {
			c.Pref, c.DP = s.usePref, false
		}
	}
	return c
}

// yield decides the preference a non-revertive VTEP announces. arrived: its segment has
// just come up.
func (m *evpnMH) yield(s *mhSeg, cands []dfCandidate, arrived bool) {
	was, wasPref := s.inUse, s.usePref
	defer func() {
		if s.inUse != was || s.inUse && s.usePref != wasPref {
			m.e.log.Info("designated forwarder: announced preference", "segment", s.ID, "preference", m.self(s).Pref, "configured", s.Pref)
		}
	}()
	me := dfCandidate{Addr: m.e.vtep, Alg: s.Alg, Pref: s.Pref, DP: true}
	if !s.NonRev || !me.prefers() {
		s.inUse = false
		return
	}
	if !arrived && !s.inUse {
		return // it announces its own, whoever comes later
	}
	var ref dfCandidate
	if s.inUse && !arrived {
		ref = m.self(s)
	}
	for _, c := range cands {
		if c.Alg == s.Alg && (!ref.Addr.IsValid() || c.better(ref)) {
			ref = c
		}
	}
	s.inUse = false
	if ref.Addr.IsValid() && ref.Addr != m.e.vtep && ref.DP && (me.Pref == ref.Pref || me.better(ref)) {
		s.inUse, s.usePref = true, ref.Pref
	}
}

// hasEVI: a VTEP has sent an Ethernet A-D route for the segment in a VNI.
func (m *evpnMH) hasEVI(esi esiID, vtep netip.Addr, vni uint32) bool {
	for n := range m.index[esi] {
		if r := m.routes[n]; r.typ == evpnEthAD && r.vni != 0 && r.vtep == vtep && slices.Contains(r.uses(), vni) {
			return true
		}
	}
	return false
}

// role is what the route per VNI says that this VTEP is for a segment, in the flags of the
// Layer 2 Attributes community (RFC 8214). Single-active: primary or backup. On an
// all-active segment all are primary, and receivers ignore the backup flag: here it marks
// the designated forwarder. VTEPs that do not know this use never seem to be one.
func (m *evpnMH) role(s *mhSeg, vni uint32) uint16 {
	d := s.df[vni]
	switch {
	case !s.Single && d.DF:
		return l2AttrP | l2AttrB
	case !s.Single || d.DF:
		return l2AttrP
	case !d.Winner.IsValid():
		return 0
	}
	cands, _ := m.peersOf(s.ESI)
	cands = append(cands, m.self(s))
	cands = slices.DeleteFunc(cands, func(c dfCandidate) bool { return c.Addr == d.Winner })
	if next, _ := electDF(cands, s.ESI, s.tag(vni)); next.Addr == m.e.vtep {
		return l2AttrB // it would be the forwarder without the winner
	}
	return 0
}

// claimed: another VTEP of the segment still says that it is the designated forwarder. It
// says so until its port is shut.
func (m *evpnMH) claimed(s *mhSeg, cands []dfCandidate, vni uint32) bool {
	is := uint16(l2AttrP | l2AttrB)
	if s.Single {
		is = l2AttrP
	}
	for n := range m.index[s.ESI] {
		r := m.routes[n]
		if r.typ == evpnEthAD && r.vni != 0 && r.role&(l2AttrP|l2AttrB) == is && slices.Contains(r.uses(), vni) && m.others(cands, r.vtep) {
			return true
		}
	}
	return false
}

// elect runs the election for every segment and VNI and reports whether one changed, the
// roles won and lost on single-active segments, and when to look again.
func (m *evpnMH) elect() (changed bool, flips []mhKey, next time.Duration) {
	now := m.e.now()
	soon := func(t time.Time) bool {
		d := t.Sub(now)
		if d > 0 && (next == 0 || d < next) {
			next = d
		}
		return d <= 0
	}
	for _, s := range m.segs {
		cands, _ := m.peersOf(s.ESI)
		doubt := s.up && s.doubt.waits(m, []*mhSeg{s}, now, func(t time.Time) { soon(t) }) // evpn_lease.go
		if doubt {
			s.stood, s.inUse = false, false
		} else if s.up {
			// a non-revertive VTEP hears of the others before it says anything
			if s.stood || !s.NonRev || len(cands) > 0 || !now.Before(s.waitEnd) {
				m.yield(s, cands, !s.stood)
				if !s.stood {
					s.stood, s.stoodAt = true, now
				}
			}
		} else {
			s.stood, s.inUse, s.doubt = false, false, mhDoubt{}
		}
		if len(cands) > 0 {
			s.waitEnd = time.Time{} // heard of the others: losing them later is no reason to wait
		}
		staged, in := m.stage(s, cands, now, soon)
		self := m.self(s)
		df := map[uint32]mhDF{}
		for vni := range s.Access {
			var d mhDF
			old := s.df[vni]
			bridged := m.e.vnis[vni] != nil
			careful := s.Single && bridged
			switch {
			case !s.up:
				d.Why = orStr(m.hold, "port-channel "+s.Port+" is down or has no LACP partner")
			case doubt && len(cands) == 0:
				d.Why = "this router stood still: waiting to hear whether another VTEP has taken over"
			case len(cands) == 0 && now.Before(s.waitEnd), careful && !in && len(staged) == 0:
				d.Why = "waiting to hear of other VTEPs (df-election wait-time)"
			default:
				all := append(slices.Clone(cands), self)
				if doubt {
					all = cands
				} else if careful {
					if all = slices.Clone(staged); in {
						all = append(all, self)
					}
				}
				if s.AC && bridged {
					for i := range all {
						all[i].NoAC = all[i].Addr != m.e.vtep && !m.hasEVI(s.ESI, all[i].Addr, vni)
					}
				}
				w, rule := electDF(all, s.ESI, s.tag(vni))
				d = mhDF{DF: w.Addr == m.e.vtep, Winner: w.Addr, Why: rule}
				claimed := m.claimed(s, cands, vni)
				there := claimed || m.others(cands, old.Winner) || !old.Winner.IsValid() && len(cands) > 0
				if bridged && d.DF && !old.DF && (there || careful && old.Winner.IsValid() && old.Winner != m.e.vtep) {
					// the VTEP that has the role must stop first: two at once make a loop, or on an
					// all-active segment every broadcast twice. One that is lost has stopped by now,
					// or is about to (evpn_lease.go). One that is busy takes longer than the margin
					// to hear of it: its own route says when it has stopped.
					if d.gain = old.gain; d.gain.IsZero() {
						d.gain = now.Add(mhLostMargin)
						if there {
							d.gain = now.Add(mhGainMargin)
						}
					}
					if !soon(d.gain) || claimed && !soon(d.gain.Add(mhClaimMax)) {
						d.DF, d.Winner, d.Why = false, old.Winner, "taking over: "+rule
					} else {
						d.gain = time.Time{}
					}
				}
			}
			if old.DF != d.DF || old.Winner != d.Winner || old.Why != d.Why {
				changed = true
				if old.DF != d.DF {
					m.e.log.Info("designated forwarder", "segment", s.ID, "vni", vni, "df", d.DF, "winner", d.Winner, "reason", d.Why)
					if careful {
						flips = append(flips, mhKey{s.ESI, vni})
					}
				}
			}
			df[vni] = d
		}
		changed = changed || len(df) != len(s.df)
		s.df = df
	}
	return changed, flips, next
}

// others: a is still a VTEP of the segment, other than this one.
func (m *evpnMH) others(cands []dfCandidate, a netip.Addr) bool {
	return a != m.e.vtep && slices.ContainsFunc(cands, func(c dfCandidate) bool { return c.Addr == a })
}
