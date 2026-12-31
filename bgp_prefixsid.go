package main

// BGP prefix SIDs for segment routing with MPLS (RFC 8669). A labeled unicast route
// carries a label index in the BGP Prefix-SID attribute, and every router on the way
// gives the prefix the label "start of its global block + index". The label then is the
// same everywhere, also after a restart, as with the SIDs of an IGP. See
// docs/segment-routing.md.
//
// The attribute only says which label a router should take for itself: a neighbor still
// learns the label from the route (RFC 8277), and the outgoing label is still the one the
// neighbor sent. Without the attribute, with an index that does not fit the global block
// or that two prefixes claim, the router takes a dynamic label (bgp_labels.go). So an
// error costs the stable label, never the path.
//
// Which prefix has which label is decided here, with BGP's lock held, from the last
// result of the segment routing manager (sr.go), which is read without a lock. The labels
// lie in the global block, which that manager holds as a whole; it also writes their
// entries (SR.setBGP), so that an index the IGPs use can never get two entries. When the
// IGPs' SIDs or the block change, it signals bgpTell, and SIDReview looks again.
//
// The attribute itself is shared with SRv6 services (srv6_bgp.go), which use other TLVs.

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	psidLabelIndex = 1 // Label-Index TLV
	psidSRGB       = 3 // Originator SRGB TLV

	labelIndexMax = 1048560 // of "set label-index"
)

// ---------------------------------------------------------------- the attribute

func psidTLV(typ byte, v []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{typ}, uint16(len(v))), v...)
}

func encodeLabelIndex(i uint32) []byte {
	return psidTLV(psidLabelIndex, binary.BigEndian.AppendUint32([]byte{0, 0, 0}, i))
}

func encodeOriginatorSRGB(bs ...SRBlock) []byte {
	v := []byte{0, 0}
	for _, b := range bs {
		n := b.size()
		v = append(v, byte(b.Lo>>16), byte(b.Lo>>8), byte(b.Lo), byte(n>>16), byte(n>>8), byte(n))
	}
	return psidTLV(psidSRGB, v)
}

// luPrefixSID checks the attribute of a labeled unicast route (RFC 8669 section 6): it
// must have a Label-Index TLV, and that and the Originator SRGB TLV must have a length
// that is possible. Of several TLVs of one of these types the first counts, the others
// are dropped. What this router does not know stays.
func luPrefixSID(v []byte) ([]byte, error) {
	var out []byte
	var bad error
	index, srgb := false, false
	err := prefixSIDTLVs(v, func(typ byte, tlv, val []byte) {
		switch {
		case typ == psidLabelIndex && index, typ == psidSRGB && srgb:
			return
		case typ == psidLabelIndex:
			if index = true; len(val) != 7 {
				bad = fmt.Errorf("a Label-Index TLV of %d bytes", len(val))
			}
		case typ == psidSRGB:
			if srgb = true; len(val) < 8 || (len(val)-2)%6 != 0 {
				bad = fmt.Errorf("an Originator SRGB TLV of %d bytes", len(val))
			}
		}
		out = append(out, tlv...)
	})
	switch {
	case err != nil:
		return nil, err
	case bad != nil:
		return nil, bad
	case !index:
		return nil, fmt.Errorf("no Label-Index TLV")
	}
	return out, nil
}

// labelIndex is the label index of a route.
func (a *pathAttrs) labelIndex() (i uint32, ok bool) {
	if a == nil || len(a.PrefixSID) == 0 {
		return 0, false
	}
	_ = prefixSIDTLVs(a.PrefixSID, func(typ byte, _, val []byte) {
		if typ == psidLabelIndex && !ok && len(val) == 7 {
			i, ok = binary.BigEndian.Uint32(val[3:]), true
		}
	})
	return i, ok
}

// originSRGB is the global block of the router that originated a route, for show.
func (a *pathAttrs) originSRGB() (out []SRBlock) {
	if a == nil || len(a.PrefixSID) == 0 {
		return nil
	}
	seen := false
	_ = prefixSIDTLVs(a.PrefixSID, func(typ byte, _, val []byte) {
		if typ != psidSRGB || seen || len(val) < 8 {
			return
		}
		seen = true
		for v := val[2:]; len(v) >= 6; v = v[6:] {
			lo, n := srGet3(v), srGet3(v[3:])
			if n > 0 {
				out = append(out, SRBlock{lo, lo + n - 1})
			}
		}
	})
	return out
}

// stripPrefixSID takes TLVs out of the attribute. a must be a copy.
func (a *pathAttrs) stripPrefixSID(types ...byte) {
	if len(a.PrefixSID) == 0 {
		return
	}
	var keep []byte
	_ = prefixSIDTLVs(a.PrefixSID, func(typ byte, tlv, _ []byte) {
		if !slices.Contains(types, typ) {
			keep = append(keep, tlv...)
		}
	})
	a.PrefixSID = keep
}

// hasMPLSSID reports whether the attribute has a TLV of this file.
func (a *pathAttrs) hasMPLSSID() (has bool) {
	if a == nil || len(a.PrefixSID) == 0 {
		return false
	}
	_ = prefixSIDTLVs(a.PrefixSID, func(typ byte, _, _ []byte) { has = has || typ == psidLabelIndex || typ == psidSRGB })
	return has
}

// setLabelIndex is "set label-index". a must be a copy.
func (a *pathAttrs) setLabelIndex(i uint32) {
	a.stripPrefixSID(psidLabelIndex)
	a.PrefixSID = append(encodeLabelIndex(i), a.PrefixSID...)
}

// ---------------------------------------------------------------- who may send it

// sidDomain reports whether a neighbor is in this router's segment routing domain, for
// the routes of a family: internal and confederation neighbors, unless "neighbor X
// prefix-sid disable", and others with "neighbor X prefix-sid" (RFC 8669 section 5: not
// across the border of the AS unless configured).
func (p *Peer) sidDomain(f afiSafi) bool {
	switch p.cfg.afOptions(f).PrefixSID {
	case "enable":
		return true
	case "disable":
		return false
	}
	return p.ibgp || p.confed
}

// sidIn is what stays of the attribute of a received route: nothing from outside of the
// domain, and no label index on a route without a label. Caller holds mu.
func (b *BGP) sidIn(s *session, n nlri, a *pathAttrs, extra []byte) *pathAttrs {
	if a == nil || len(a.PrefixSID) == 0 || n.Fam != famIPv4 && n.Fam != famIPv6 {
		return a
	}
	lu := len(extra) == 3
	switch {
	case lu && s.peer.sidDomain(n.Fam):
		s.sidIgnored = false
		return a
	case !lu && !a.hasMPLSSID():
		return a
	case lu:
		a = a.clone()
		a.PrefixSID = nil
		if !s.sidIgnored {
			s.sidIgnored = true
			b.log.Warn("prefix SIDs from a neighbor outside of the segment routing domain are ignored (neighbor ... prefix-sid accepts them)", "peer", s.peer.name())
		}
	default:
		a = a.clone()
		a.stripPrefixSID(psidLabelIndex, psidSRGB)
	}
	return b.intern(a)
}

// sidOut prepares the attribute of a route that goes to s: only labeled unicast has a
// label index, only the domain gets it, and a route that starts here gets the index that
// this router has for the prefix. Caller holds mu; a is a copy.
func (b *BGP) sidOut(s *session, best *bgpPath, a *pathAttrs) {
	fam := best.NLRI.Fam
	if fam != famIPv4 && fam != famIPv6 {
		return
	}
	if !s.wireFamily(fam).labeled() {
		if a.hasMPLSSID() {
			a.stripPrefixSID(psidLabelIndex, psidSRGB)
		}
		return
	}
	if !s.peer.sidDomain(fam) {
		a.PrefixSID = nil
		return
	}
	if !best.isLocal() || !b.sidOn(fam) {
		return
	}
	ps := b.sr.current()
	if ps == nil {
		return
	}
	if _, has := a.labelIndex(); !has {
		i, ok := b.sidIndex(best.NLRI, best)
		if !ok {
			return
		}
		a.setLabelIndex(i)
	}
	if len(a.originSRGB()) == 0 {
		a.PrefixSID = append(a.PrefixSID, encodeOriginatorSRGB(ps.Global)...)
	}
}

// ---------------------------------------------------------------- which label

// bgpSIDs is what BGP knows about the label indexes of its best paths. Guarded by BGP.mu.
type bgpSIDs struct {
	of     map[nlri]bgpSID
	byIdx  map[uint32]map[nlri]bool
	warned map[string]time.Time
}

// bgpSID is the index of one prefix and what became of it.
type bgpSID struct {
	Index   uint32
	Label   uint32 // of the global block; 0: a dynamic label is used, Problem says why
	Problem string
	block   SRBlock // the global block it was judged with
}

// SetSR gives the instance the segment routing manager. Call it before the instance runs.
func (b *BGP) SetSR(s *SR) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sr = s
}

// sidOn reports whether "segment-routing mpls" is on in the address family.
func (b *BGP) sidOn(f afiSafi) bool {
	return b.vrf == "" && b.sr != nil && b.cfg.afOptions(f).SegmentRoutingMPLS
}

// sidIndex is the label index of a best path: the one in its attributes, or for a route
// that starts here the one configured for the prefix, or that the IGP uses which the
// route came from. Caller holds mu.
func (b *BGP) sidIndex(n nlri, best *bgpPath) (uint32, bool) {
	if best == nil || best.importKey != "" || n.Fam != famIPv4 && n.Fam != famIPv6 || !b.sidOn(n.Fam) {
		return 0, false
	}
	if i, ok := best.Attrs.labelIndex(); ok || best.src != nil {
		return i, ok
	}
	if i, ok := b.sr.current().connected(n.Prefix); ok && !b.origFwd[n] {
		return i, true
	}
	i, ok := b.sr.res.Load().index[n.Prefix]
	return i, ok
}

// sidManySame is how many prefixes may claim one index before the conflict is told for all
// of them together: a route-map that gives a whole table one index must cost neither a
// comparison of all with all nor a log line for each.
const (
	sidManySame = 16
	sidManyText = "many prefixes have it"
)

// sidJudge decides whether the index of n gives its label. Caller holds mu.
func (b *BGP) sidJudge(n nlri, i uint32) bgpSID {
	st := bgpSID{Index: i}
	ps := b.sr.current()
	if ps == nil {
		st.Problem = "segment routing does not run (segment-routing mpls)"
		return st
	}
	if st.block = ps.Global; i >= ps.Global.size() {
		st.Problem = "outside the global block " + ps.Global.String()
		return st
	}
	if o, taken := b.sr.res.Load().owner[i]; taken && o != (srSIDKey{p: n.Prefix}) {
		st.Problem = o.String() + " of the IGP has it already"
		return st
	}
	if len(b.sids.byIdx[i]) > sidManySame {
		st.Problem = sidManyText
		return st
	}
	if len(b.sids.byIdx[i]) > 1 {
		var others []nlri
		for o := range b.sids.byIdx[i] {
			if o != n {
				others = append(others, o)
			}
		}
		o := slices.MinFunc(others, func(x, y nlri) int {
			return cmp.Or(x.Prefix.Addr().Compare(y.Prefix.Addr()), cmp.Compare(x.Prefix.Bits(), y.Prefix.Bits()))
		})
		st.Problem = o.Prefix.String() + " has it too"
		return st
	}
	st.Label = ps.Global.Lo + i
	return st
}

// sidSet notes the best path of n and returns the label of the global block it gets, or
// 0, and the other prefixes whose label may change with it. Caller holds mu.
func (b *BGP) sidSet(n nlri, best *bgpPath) (uint32, []nlri) {
	old, had := b.sids.of[n]
	i, ok := b.sidIndex(n, best)
	if !had && !ok {
		return 0, nil
	}
	var others []nlri
	if had && (!ok || i != old.Index) {
		m := b.sids.byIdx[old.Index]
		if delete(m, n); len(m) == 0 {
			delete(b.sids.byIdx, old.Index)
		} else if len(m) == 1 {
			others = slices.AppendSeq(others, maps.Keys(m)) // it has the index alone again
		}
	}
	if !ok {
		delete(b.sids.of, n)
		return 0, others
	}
	if b.sids.of == nil {
		b.sids.of, b.sids.byIdx = map[nlri]bgpSID{}, map[uint32]map[nlri]bool{}
	}
	if !had || i != old.Index {
		m := b.sids.byIdx[i]
		if m == nil {
			m = map[nlri]bool{}
			b.sids.byIdx[i] = m
		}
		if len(m) == 1 {
			others = slices.AppendSeq(others, maps.Keys(m)) // had it alone until now
		}
		m[n] = true
	}
	st := b.sidJudge(n, i)
	b.sids.of[n] = st
	if st.Problem != "" && st.Problem != old.Problem {
		b.sidWarn(n, st)
	}
	return st.Label, others
}

// sidWarn logs a conflict, the same one not more than once an hour. Caller holds mu.
func (b *BGP) sidWarn(n nlri, st bgpSID) {
	k := fmt.Sprintf("%s %d %s", n.Prefix, st.Index, st.Problem)
	if st.Problem == sidManyText {
		k = fmt.Sprintf("%d %s", st.Index, st.Problem)
	}
	now := time.Now()
	if t, ok := b.sids.warned[k]; ok && now.Sub(t) < time.Hour {
		return
	}
	if b.sids.warned == nil || len(b.sids.warned) >= 1000 {
		b.sids.warned = map[string]time.Time{}
	}
	b.sids.warned[k] = now
	b.log.Warn("prefix SID not used, the prefix gets a dynamic label", "prefix", n.Prefix, "index", st.Index, "reason", st.Problem)
}

// sidOthers gives prefixes their labels again after a change of another prefix with the
// same index, and tells the neighbors. Caller holds mu.
func (b *BGP) sidOthers(ns []nlri) {
	for _, n := range ns {
		b.sidAgain(n)
	}
}

// sidAgain decides again about one prefix, and advertises it again when that changed
// anything. Caller holds mu.
func (b *BGP) sidAgain(n nlri) {
	d := b.dests[n]
	if d == nil || d.best == nil {
		return
	}
	old, had := b.sids.of[n]
	b.labelFollow(n, d.best)
	if st, has := b.sids.of[n]; had == has && st == old {
		return
	}
	for s := range b.sessions {
		if w := s.wireFamily(n.Fam); w.labeled() && s.families[w] {
			b.exportTo(s, n, d.best)
		}
	}
}

// SIDReview decides again about every prefix that has an index or may have one, after
// the segment routing manager's result changed.
func (b *BGP) SIDReview() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.sidOn(famIPv4) && !b.sidOn(famIPv6) {
		return
	}
	ns := slices.Collect(maps.Keys(b.sids.of))
	for n := range b.origFwd {
		if _, ok := b.sids.of[n]; !ok {
			ns = append(ns, n)
		}
	}
	b.sidOthers(ns)
}

// sidScan is SIDReview over the whole table, when the option was turned on or off.
// Caller holds mu.
func (b *BGP) sidScan() {
	for _, n := range slices.Collect(maps.Keys(b.dests)) {
		if n.Fam == famIPv4 || n.Fam == famIPv6 {
			b.sidAgain(n)
		}
	}
}

// runSIDReview follows the segment routing manager until ctx ends.
func (b *BGP) runSIDReview(ctx context.Context) error {
	for {
		b.SIDReview()
		select {
		case <-ctx.Done():
			return nil
		case <-b.sr.bgpTell:
		}
	}
}

// ---------------------------------------------------------------- configuration

// bgpSR reports whether BGP takes labels from the global block.
func (c *Config) bgpSR() bool {
	return c.BGP != nil && (c.BGP.afOptions(famIPv4).SegmentRoutingMPLS || c.BGP.afOptions(famIPv6).SegmentRoutingMPLS)
}

// ---------------------------------------------------------------- status

// SIDStatus lists the prefix SIDs of BGP's best paths, for "show segment-routing mpls".
func (b *BGP) SIDStatus() []srSIDStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]srSIDStatus, 0, len(b.sids.of))
	for n, st := range b.sids.of {
		x := srSIDStatus{Prefix: n.Prefix, Index: st.Index, Label: st.Label, Proto: "bgp", Node: "local", Problem: st.Problem, Used: st.Label != 0}
		if d := b.dests[n]; d != nil && d.best != nil {
			if d.best.src != nil {
				x.Node = d.best.src.peer.name()
			} else {
				x.Local = !b.origFwd[n]
			}
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(x, y srSIDStatus) int {
		return cmp.Or(cmp.Compare(x.Index, y.Index), x.Prefix.Addr().Compare(y.Prefix.Addr()), cmp.Compare(x.Prefix.Bits(), y.Prefix.Bits()))
	})
	return out
}

// addBGPSIDs adds BGP's prefix SIDs and their conflicts to the status.
func (s *SR) addBGPSIDs(st *SRStatus, sids []srSIDStatus) {
	if st.State == "disabled" {
		return
	}
	for _, x := range sids {
		if x.Label != 0 {
			if e, ok := s.installed(x.Label); ok {
				x.Paths = slices.Clone(e.Paths)
			}
		}
		if x.Problem != "" {
			st.Problems = append(st.Problems, fmt.Sprintf("bgp: %s index %d of %s: %s", x.Prefix, x.Index, x.Node, x.Problem))
		}
		st.SIDs = append(st.SIDs, x)
	}
}

// BGPRouteSID is the BGP prefix SID of a route.
type BGPRouteSID struct {
	Index uint32 `json:"label_index"`
	// SRGB is the global block of the router that originated the route, if it says so.
	SRGB []SRBlock `json:"originator_srgb,omitempty"`
	// Label is the best path's label from this router's global block, 0 for none.
	Label   uint32 `json:"label,omitempty"`
	Problem string `json:"problem,omitempty"` // why there is none
}

// routeSID is the label index of a path, for the API.
func routeSID(a *pathAttrs) *BGPRouteSID {
	i, ok := a.labelIndex()
	if !ok {
		return nil
	}
	return &BGPRouteSID{Index: i, SRGB: a.originSRGB()}
}

// addSID fills in what became of the best path's index. Caller holds mu.
func (b *BGP) addSID(st *BGPRouteStatus, n nlri) {
	x, ok := b.sids.of[n]
	if !ok {
		return
	}
	if st.PrefixSID == nil {
		st.PrefixSID = &BGPRouteSID{Index: x.Index}
	}
	st.PrefixSID.Label, st.PrefixSID.Problem = x.Label, x.Problem
}

func (s *BGPRouteSID) lines() []string {
	l := fmt.Sprintf("sr-label index 0x%X (%d)", s.Index, s.Index)
	if s.Label != 0 {
		l += fmt.Sprintf(", local label %d", s.Label)
	}
	out := []string{l}
	if len(s.SRGB) > 0 {
		out = append(out, "Originator SRGB: "+strings.ReplaceAll(blockNames(s.SRGB), ",", ", "))
	}
	if s.Problem != "" {
		out = append(out, "Label index not used: "+s.Problem)
	}
	return out
}

// ---------------------------------------------------------------- in the label table

// setBGP takes the entries of BGP's labels in the global block. Run writes them.
func (s *SR) setBGP(m map[uint32]lfibEntry) {
	s.mu.Lock()
	same := maps.EqualFunc(s.bgp, m, func(a, b lfibEntry) bool { return a.equal(b) && a.FEC == b.FEC })
	s.bgp = m
	s.mu.Unlock()
	if !same {
		s.kick()
	}
}

// withBGP adds BGP's entries to those of the IGPs, which keep every label they have.
// Caller holds mu.
func (s *SR) withBGP(res *srResult, table map[uint32]lfibEntry) map[uint32]lfibEntry {
	ps := s.params.Load()
	if ps == nil || len(s.bgp) == 0 {
		return table
	}
	out := maps.Clone(table)
	for l, e := range s.bgp {
		if l < ps.Global.Lo || l > ps.Global.Hi {
			continue // the block moved: BGP will notice
		}
		if o, taken := res.owner[l-ps.Global.Lo]; taken && o != (srSIDKey{p: e.FEC}) {
			continue
		}
		if _, have := out[l]; !have {
			out[l] = e
		}
	}
	return out
}

// tellBGP has BGP look at its label indexes again when what it judges them by changed.
func (s *SR) tellBGP(ps, oldPS *srParams, res, old *srResult) {
	if ps == oldPS && old != nil && maps.Equal(res.owner, old.owner) && maps.Equal(res.index, old.index) {
		return
	}
	select {
	case s.bgpTell <- struct{}{}:
	default:
	}
}

// bgpSettled reports whether the labels that BGP had before a restart would be back by
// now: before that, sweep must not delete them.
func (s *SR) bgpSettled(up time.Duration) bool {
	return !s.bgpOn.Load() || up >= mplsOldKept && (s.bgpWaits == nil || !s.bgpWaits())
}

// sidEntry is the label table entry of a binding in the global block.
func sidEntry(rib interface {
	TransportColor(netip.Addr, uint32) []PathNH
}, x bgpLocalLabel, lo int) (lfibEntry, bool) {
	e := lfibEntry{Label: x.Label, FEC: x.N.Prefix, Proto: "bgp"}
	if x.Own {
		e.Paths = []lfibPath{{Ifindex: lo}}
	} else {
		e.Paths = swapPaths(rib, x)
	}
	return e, len(e.Paths) > 0
}
