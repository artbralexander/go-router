package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
)

// Segment routing policies whose segments are SRv6 SIDs. They are policies like those of
// labels: the same configuration, candidate paths from BGP, preferences and weights
// (srte.go). What differs is in this file: what makes a segment list valid, where a dynamic
// path gets its SID from, and what the result is, a list of SIDs instead of neighbors and
// labels. The SRv6 runtime puts the result into the kernel (srv6_policy.go).
//
// A policy has one data plane. That of a configured policy is SRv6 when it says so ("srv6",
// "binding-sid srv6"); otherwise the best candidate path whose segments tell decides.

// srte6Net is what the computation needs to know of SRv6.
type srte6Net struct {
	st    *srv6State
	nodes []srv6TopoNode
	off   string // why no policy over SRv6 can be up
	// reach says why packets to a SID elsewhere cannot leave ("" when they can)
	reach func(sid netip.Addr) string
}

// srte6Result is the active path of a policy over SRv6.
type srte6Result struct {
	Lists []srv6Encap
	// Plain says why packets without a service SID cannot take the policy; "" when they can.
	Plain string
}

func (a *srte6Result) equal(b *srte6Result) bool {
	return a.Plain == b.Plain && slices.EqualFunc(a.Lists, b.Lists, func(x, y srv6Encap) bool { return x.Weight == y.Weight && slices.Equal(x.Segs, y.Segs) })
}

// ---------------------------------------------------------------- topology

// srv6TopoNode is another router of the SR domain as an IGP describes it.
type srv6TopoNode struct {
	ID    string
	Hosts map[netip.Addr]uint32 // its host prefixes with their metrics
	Locs  []srv6TopoLoc
	Adj   []srv6TopoSID // of its adjacencies
}

type srv6TopoLoc struct {
	Prefix netip.Prefix
	Algo   uint8
	End    srv6TopoSID
}

type srv6TopoSID struct {
	SID      netip.Addr
	Behavior uint16
}

// setTopology replaces what an IGP knows of the other routers' SIDs. It never blocks: an
// IGP calls it with its lock held.
func (s *srv6Node) setTopology(who string, ns []srv6TopoNode) {
	if s == nil || grExiting.Load() {
		return
	}
	s.mu.Lock()
	old, had := s.topo[who]
	same := had && reflect.DeepEqual(old, ns)
	s.topo[who] = ns
	f := s.onTopo
	s.mu.Unlock()
	if !same && f != nil {
		f()
	}
}

// dropTopology forgets an IGP that stopped.
func (s *srv6Node) dropTopology(who string) {
	if s == nil || grExiting.Load() {
		return
	}
	s.mu.Lock()
	delete(s.topo, who)
	f := s.onTopo
	s.mu.Unlock()
	if f != nil {
		f()
	}
}

// topology lists the routers of all IGPs.
func (s *srv6Node) topology() (out []srv6TopoNode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, who := range slices.Sorted(maps.Keys(s.topo)) {
		out = append(out, s.topo[who]...)
	}
	return out
}

// ---------------------------------------------------------------- segments

func (g srteSeg) isSID() bool { return g.SID.IsValid() }

// dataplane is "srv6" or "mpls" by the first segment of the lists, "" when none tells.
func (c *srteCand) dataplane() string {
	for _, l := range c.Lists {
		for _, g := range l.Segs {
			if g.isSID() {
				return "srv6"
			}
			return "mpls"
		}
	}
	return ""
}

// dataplane is that of a policy; its candidate paths are sorted.
func (p *srtePolicyIn) dataplane() string {
	if p.SRv6 {
		return "srv6"
	}
	for i := range p.Cands {
		if d := p.Cands[i].dataplane(); d != "" {
			return d
		}
	}
	return "mpls"
}

// mixed says why a segment list does not fit a data plane.
func (l *srteList) mixed(plane string) string {
	labels, sids := 0, 0
	for _, g := range l.Segs {
		if g.isSID() {
			sids++
		} else {
			labels++
		}
	}
	switch {
	case labels > 0 && sids > 0:
		return "it mixes labels and SRv6 SIDs: a segment list has one data plane (RFC 9256 section 5.1)"
	case plane == "srv6" && labels > 0:
		return "its segments are labels, and the policy is one of SRv6"
	case plane == "mpls" && sids > 0:
		return "its segments are SRv6 SIDs, and the policy is one of MPLS"
	}
	return ""
}

func (n *srte6Net) known(sid netip.Addr) bool {
	for _, l := range n.st.Locators {
		if l.Prefix.Contains(sid) {
			return true
		}
	}
	for i := range n.nodes {
		for _, l := range n.nodes[i].Locs {
			if l.Prefix.Contains(sid) {
				return true
			}
		}
	}
	return false
}

// own is this router's SID that an address selects.
func (n *srte6Net) own(sid netip.Addr) (*srv6SID, *srv6Loc) {
	for i := range n.st.Locators {
		l := &n.st.Locators[i]
		if !l.Prefix.Contains(sid) {
			continue
		}
		var best *srv6SID
		for j := range n.st.SIDs {
			if x := &n.st.SIDs[j]; x.Match.Contains(sid) && (best == nil || x.Match.Bits() > best.Match.Bits()) {
				best = x
			}
		}
		return best, l
	}
	return nil, nil
}

// resolve checks a segment list and leaves out the first segments that are this router.
func (n *srte6Net) resolve(l *srteList) ([]netip.Addr, string) {
	var out []netip.Addr
	first := true
	for i, g := range l.Segs {
		if !sidAddr(g.SID) {
			return nil, fmt.Sprintf("segment %d, %s, cannot be a SID", i+1, g.SID)
		}
		x, loc := n.own(g.SID)
		if first {
			if loc != nil {
				switch {
				case x == nil || !x.Installed:
					return nil, fmt.Sprintf("segment %d, %s, is in this router's locator %s, which has no such SID", i+1, g.SID, loc.Name)
				case (x.Behavior == sidEnd || x.Behavior == sidUN) && x.SID == g.SID:
					continue // our own node SID
				case !slices.Contains([]uint16{sidEndX, sidUA, sidUN}, x.Behavior):
					return nil, fmt.Sprintf("segment %d, %s, is an %s of this router, which leads nowhere else", i+1, g.SID, x.Name)
				}
			}
			first = false
		}
		if !l.Trust && !n.known(g.SID) {
			return nil, fmt.Sprintf("segment %d, %s, is in no locator that this router knows (\"no topology-check\" in the segment list trusts it)", i+1, g.SID)
		}
		// that the first can be reached is a must; for the others it means that the IGP
		// still has their router
		if out = append(out, g.SID); loc == nil && (len(out) == 1 || !l.Trust) {
			if why := n.reach(g.SID); why != "" {
				return out, fmt.Sprintf("segment %d, %s, is not reachable: %s", i+1, g.SID, why)
			}
		}
	}
	switch {
	case len(out) == 0:
		return nil, "the path ends at this router"
	case len(out) > srv6PolSegs:
		return out, fmt.Sprintf("%d segments, at most %d are possible", len(out), srv6PolSegs)
	}
	return out, ""
}

// sidUnwraps reports whether a packet without a routing header leaves its outer header at a
// SID with the behavior: the kind that delivers packets, or one with USD.
func sidUnwraps(b uint16) bool {
	return !(b >= sidEnd && b <= 8 || b >= sidUN && b <= 46 || b >= sidUA && b <= 55 || b == sidEndB6 || b == sidEndB6Red)
}

// plain says why an IP packet cannot be sent on segs alone: the last one must take the
// outer header off.
func (n *srte6Net) plain(segs []netip.Addr) string {
	last := segs[len(segs)-1]
	behavior, known := uint16(0), false
	if x, _ := n.own(last); x != nil {
		behavior, known = x.Behavior, true
	}
	for i := range n.nodes {
		for _, l := range n.nodes[i].Locs {
			if l.End.SID == last {
				behavior, known = l.End.Behavior, true
			}
		}
		for _, a := range n.nodes[i].Adj {
			if a.SID == last {
				behavior, known = a.Behavior, true
			}
		}
	}
	if known && !sidUnwraps(behavior) {
		return fmt.Sprintf("the last segment, %s, is an %s, which does not decapsulate", last, sidBehaviorName(behavior))
	}
	return ""
}

// end finds the SID that a dynamic path to the end point leads to: the End SID, in the
// locator of the algorithm, of the router that has the address.
func (n *srte6Net) end(a netip.Addr, algo uint8) (netip.Addr, string) {
	for _, l := range n.st.Locators {
		if l.Prefix.Contains(a) {
			return netip.Addr{}, "the end point is this router"
		}
	}
	var who *srv6TopoNode
	best := uint32(0)
	for i := range n.nodes {
		x := &n.nodes[i]
		if slices.ContainsFunc(x.Locs, func(l srv6TopoLoc) bool { return l.Prefix.Contains(a) && l.End.SID.IsValid() }) {
			who = x
			break
		}
		// a border router repeats the prefixes of others with a higher metric
		if m, ok := x.Hosts[a]; ok && len(x.Locs) > 0 && (who == nil || m < best) {
			who, best = x, m
		}
	}
	if who == nil {
		return netip.Addr{}, fmt.Sprintf("no IGP knows a router with a locator and the address %s", a)
	}
	for _, l := range who.Locs {
		if l.Algo == algo && l.End.SID.IsValid() {
			return l.End.SID, ""
		}
	}
	if algo != 0 {
		return netip.Addr{}, fmt.Sprintf("router %s announces no End SID in a locator of algorithm %d", who.ID, algo)
	}
	return netip.Addr{}, fmt.Sprintf("router %s announces no End SID", who.ID)
}

// evaluate is srteNet.evaluate for a policy over SRv6.
func (n *srte6Net) evaluate(end netip.Addr, c *srteCand) (*srte6Result, []SRSegmentListStatus, string) {
	if c.Problem != "" {
		return nil, nil, c.Problem
	}
	lists := c.Lists
	if c.Dynamic {
		if c.Algo == 0 && c.Metric != "" && c.Metric != "igp" {
			return nil, nil, srteNoMetric(c.Metric)
		}
		sid, why := n.end(end, c.Algo)
		if why != "" {
			return nil, nil, why
		}
		lists = []srteList{{Segs: []srteSeg{{SID: sid}}}}
	}
	if len(lists) == 0 {
		return nil, nil, "no segment list"
	}
	out := &srte6Result{}
	var st []SRSegmentListStatus
	for _, l := range lists {
		s := SRSegmentListStatus{Name: l.Name, Weight: max(l.Weight, 1), Problem: cmp.Or(l.Problem, l.mixed("srv6"))}
		if s.Problem == "" && len(l.Segs) == 0 {
			s.Problem = "it has no segments"
		}
		if s.Problem == "" {
			var segs []netip.Addr
			segs, s.Problem = n.resolve(&l)
			s.SIDs = segs
			if s.Problem == "" && len(out.Lists) == srv6PolLists {
				s.Problem = fmt.Sprintf("at most %d segment lists of a path can be used", srv6PolLists)
			}
			if s.Problem == "" {
				out.Lists = append(out.Lists, srv6Encap{s.Weight, segs})
				out.Plain = cmp.Or(out.Plain, n.plain(segs))
			}
		} else {
			for _, g := range l.Segs {
				if g.isSID() {
					s.SIDs = append(s.SIDs, g.SID)
				}
			}
		}
		st = append(st, s)
	}
	if len(out.Lists) == 0 {
		why := st[0].Problem
		if len(st) > 1 {
			why = "no segment list is valid"
		}
		return nil, st, why
	}
	return out, st, ""
}

// ---------------------------------------------------------------- binding SIDs

// srte6Bind is the binding SID a candidate path or a policy asks for.
type srte6Bind struct {
	SID     netip.Addr // this one
	Locator string     // or one of this locator
	Any     bool       // or one of any locator
	Problem string
}

func (b srte6Bind) wanted() bool { return b != srte6Bind{} }

// bind checks a wanted binding SID. taken are those of the policies before this one.
func (n *srte6Net) bind(k srteKey, b srte6Bind, taken map[netip.Addr]srteKey) (srte6Bind, string) {
	if b.Problem != "" {
		return b, b.Problem
	}
	if b.Any && !b.SID.IsValid() {
		i := slices.IndexFunc(n.st.Locators, func(l srv6Loc) bool { return l.Algo == 0 })
		if i < 0 {
			return b, "no locator for a binding SID"
		}
		b.Locator, b.Any = n.st.Locators[i].Name, false
	}
	if b.Locator != "" {
		if _, ok := srv6FindLoc(n.st.Locators, b.Locator); !ok {
			return b, fmt.Sprintf("binding SID: locator %s is not defined or has no prefix", b.Locator)
		}
		return b, ""
	}
	x, l := n.own(b.SID)
	if l == nil {
		return b, fmt.Sprintf("binding SID %s is in no locator of this router", b.SID)
	}
	fn := l.funcOf(b.SID)
	lo, hi := l.dynamic()
	switch {
	case l.sid(fn) != b.SID:
		return b, fmt.Sprintf("binding SID %s has more than the locator %s and a function of %d bits", b.SID, l.Name, l.Func)
	case fn == 0 || !l.USID && fn == sidFuncEnd:
		return b, fmt.Sprintf("binding SID %s is the SID of this router", b.SID)
	case l.USID && fn < lo:
		return b, fmt.Sprintf("binding SID %s: a micro-SID below %#x is another router's", b.SID, lo)
	case fn >= lo && fn <= hi:
		return b, fmt.Sprintf("binding SID %s: the functions %#x-%#x are given out by the router itself", b.SID, lo, hi)
	case taken[b.SID].Endpoint.IsValid() && taken[b.SID] != k:
		return b, fmt.Sprintf("binding SID %s belongs to another policy", b.SID)
	case x != nil && x.Behavior != sidUN && x.Owner != srv6PolicyOwner(k):
		return b, fmt.Sprintf("binding SID %s belongs to %s", b.SID, x.Owner)
	}
	taken[b.SID] = k
	return b, ""
}
