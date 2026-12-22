package main

// Large sets of addresses as sorted, merged ranges: what an address list
// (addrlist.go) keeps in memory and what is written into an nftables interval set
// (nftset.go). 32 bytes per range; a lookup is a binary search.

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sort"
)

// ip128 is an address as a number; IPv4 addresses use the low 32 bits.
type ip128 struct{ hi, lo uint64 }

func ipNum(a netip.Addr) ip128 {
	if a.Is4() {
		b := a.As4()
		return ip128{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return ip128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func (x ip128) addr(v6 bool) netip.Addr {
	if !v6 {
		return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, uint32(x.lo))))
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], x.hi)
	binary.BigEndian.PutUint64(b[8:], x.lo)
	return netip.AddrFrom16(b)
}

func (x ip128) less(y ip128) bool { return x.hi < y.hi || x.hi == y.hi && x.lo < y.lo }

func (x ip128) cmp(y ip128) int {
	switch {
	case x.less(y):
		return -1
	case x == y:
		return 0
	}
	return 1
}

// next and prev wrap around at the ends; callers check for the last and first address.
func (x ip128) next() ip128 {
	if x.lo++; x.lo == 0 {
		x.hi++
	}
	return x
}

func (x ip128) prev() ip128 {
	if x.lo == 0 {
		x.hi--
	}
	x.lo--
	return x
}

func ipLast(v6 bool) ip128 {
	if v6 {
		return ip128{^uint64(0), ^uint64(0)}
	}
	return ip128{0, 1<<32 - 1}
}

// ipSpan is a range, both ends included.
type ipSpan struct{ lo, hi ip128 }

func prefixSpan(p netip.Prefix) ipSpan {
	p = p.Masked()
	s := ipSpan{lo: ipNum(p.Addr())}
	host := p.Addr().BitLen() - p.Bits()
	s.hi = s.lo
	if host >= 64 {
		s.hi.lo = ^uint64(0)
		if host > 64 {
			s.hi.hi |= ^uint64(0) >> (128 - host)
		}
	} else {
		s.hi.lo |= 1<<host - 1
	}
	return s
}

// text is the range as nftables and the show commands write it.
func (s ipSpan) text(v6 bool) string {
	lo, hi := s.lo.addr(v6), s.hi.addr(v6)
	if lo == hi {
		return lo.String()
	}
	if ps := rangePrefixes(lo, hi); len(ps) == 1 {
		return ps[0].String()
	}
	return lo.String() + "-" + hi.String()
}

// mergeSpans sorts ranges and joins those that overlap or touch, in place.
func mergeSpans(in []ipSpan, v6 bool) []ipSpan {
	slices.SortFunc(in, func(a, b ipSpan) int { return a.lo.cmp(b.lo) })
	last := ipLast(v6)
	out := in[:0]
	for _, s := range in {
		if n := len(out); n > 0 {
			p := &out[n-1]
			if p.hi == last || !p.hi.next().less(s.lo) {
				if p.hi.less(s.hi) {
					p.hi = s.hi
				}
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

// spansFind looks an address up in merged ranges.
func spansFind(ss []ipSpan, a ip128) (int, bool) {
	i := sort.Search(len(ss), func(i int) bool { return !ss[i].hi.less(a) })
	return i, i < len(ss) && !a.less(ss[i].lo)
}

func spansContain(ss []ipSpan, a ip128) bool { _, ok := spansFind(ss, a); return ok }

// spansOverlap tells whether merged ranges share an address with s.
func spansOverlap(ss []ipSpan, s ipSpan) bool {
	i := sort.Search(len(ss), func(i int) bool { return !ss[i].hi.less(s.lo) })
	return i < len(ss) && !s.hi.less(ss[i].lo)
}

// subtractSpans removes the ranges cut from the ranges a; both are merged.
func subtractSpans(a, cut []ipSpan) []ipSpan {
	if len(cut) == 0 {
		return a
	}
	out := make([]ipSpan, 0, len(a))
	j := 0
	for _, s := range a {
		for j < len(cut) && cut[j].hi.less(s.lo) {
			j++
		}
		whole := true
		for k := j; k < len(cut) && !s.hi.less(cut[k].lo); k++ {
			if s.lo.less(cut[k].lo) {
				out = append(out, ipSpan{s.lo, cut[k].lo.prev()})
			}
			if !cut[k].hi.less(s.hi) {
				whole = false // nothing is left behind the cut
				break
			}
			s.lo = cut[k].hi.next()
		}
		if whole {
			out = append(out, s)
		}
	}
	return out
}

// diffSpans lists the ranges only in old and only in cur; both are merged.
func diffSpans(old, cur []ipSpan) (gone, added []ipSpan) {
	i, j := 0, 0
	for i < len(old) || j < len(cur) {
		switch {
		case j == len(cur) || i < len(old) && old[i].lo.less(cur[j].lo):
			gone = append(gone, old[i])
			i++
		case i == len(old) || cur[j].lo.less(old[i].lo):
			added = append(added, cur[j])
			j++
		default:
			if old[i] != cur[j] {
				gone, added = append(gone, old[i]), append(added, cur[j])
			}
			i, j = i+1, j+1
		}
	}
	return gone, added
}

// ipSet is a set of addresses of both families. It is not changed once built.
type ipSet struct{ v4, v6 []ipSpan }

func (s *ipSet) spans(v6 bool) []ipSpan {
	switch {
	case s == nil:
		return nil
	case v6:
		return s.v6
	}
	return s.v4
}

func (s *ipSet) contains(a netip.Addr) bool {
	a = a.Unmap()
	return spansContain(s.spans(a.Is6()), ipNum(a))
}

func (s *ipSet) len() int {
	if s == nil {
		return 0
	}
	return len(s.v4) + len(s.v6)
}

func (s *ipSet) add(sp ipSpan, v6 bool) {
	if v6 {
		s.v6 = append(s.v6, sp)
	} else {
		s.v4 = append(s.v4, sp)
	}
}

func (s *ipSet) addPrefix(p netip.Prefix) { s.add(prefixSpan(p), p.Addr().Is6()) }

func (s *ipSet) merge() {
	s.v4 = slices.Clip(mergeSpans(s.v4, false))
	s.v6 = slices.Clip(mergeSpans(s.v6, true))
}

// addresses is how many addresses the IPv4 ranges hold.
func (s *ipSet) addresses4() uint64 {
	var n uint64
	for _, r := range s.spans(false) {
		n += r.hi.lo - r.lo.lo + 1
	}
	return n
}
