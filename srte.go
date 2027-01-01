package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Segment routing policies (RFC 9256). A policy is a colour and an end point; its candidate
// paths come from the configuration and from BGP (bgp_srpolicy.go). srteCompute takes all
// of them with the label table segment routing has computed, and gives each policy its
// active path, down to neighbors, interfaces and labels. It is a pure function. SR.Run
// calls it whenever the label table changes, fast reroute included, so a policy follows
// its first segment as fast as a packet with that label would.
//
// Who uses a policy: BGP and VPN routes with its colour and with its end point as the
// next hop (srte_rib.go), and packets that arrive with its binding SID.

// srteKey names a policy.
type srteKey struct {
	Color    uint32     `json:"color"`
	Endpoint netip.Addr `json:"end_point"`
}

func (k srteKey) compare(o srteKey) int {
	return cmp.Or(cmp.Compare(k.Color, o.Color), k.Endpoint.Compare(o.Endpoint))
}

// The origins of a candidate path in the order of RFC 9256 section 2.4.
const (
	srteFromBGP    = 20
	srteFromConfig = 30
)

// srteNode is the originator of a candidate path.
type srteNode struct {
	AS uint32
	ID netip.Addr
}

func (n srteNode) compare(o srteNode) int { return cmp.Or(cmp.Compare(n.AS, o.AS), n.ID.Compare(o.ID)) }

func (n srteNode) String() string {
	if !n.ID.IsValid() {
		return ""
	}
	return fmt.Sprintf("%d:%s", n.AS, n.ID)
}

// srteSeg is one segment: a label, the link to a neighbor, or an SRv6 SID.
type srteSeg struct {
	Label uint32
	Adj   netip.Addr
	SID   netip.Addr
}

type srteList struct {
	Name    string
	Weight  uint32
	Segs    []srteSeg
	Trust   bool   // SIDs outside of the known locators are used too
	Problem string // it cannot be used at all, whatever the network looks like
}

// srteCand is a candidate path.
type srteCand struct {
	Pref   uint32
	Origin uint8
	Node   srteNode // the originator; empty for our own
	Disc   uint32   // discriminator
	Name   string
	BSID   uint32
	Bind6  srte6Bind // the same over SRv6 (srte_srv6.go)
	NeedID bool      // the path is not valid without its binding SID (S flag, RFC 9830 2.4.2)
	Lists  []srteList

	Dynamic bool
	Metric  string
	Algo    uint8
	Problem string // as in srteList
}

// srteBetter orders the candidate paths of a policy: RFC 9256 section 2.9, without the
// rule that prefers the path in use, so that the choice does not depend on the past.
func srteBetter(a, b *srteCand) int {
	return cmp.Or(cmp.Compare(b.Pref, a.Pref), cmp.Compare(b.Origin, a.Origin), a.Node.compare(b.Node), cmp.Compare(b.Disc, a.Disc))
}

// srtePolicyIn is a policy with everything known about it.
type srtePolicyIn struct {
	srteKey
	Name    string
	Down    string // shut down
	WantID  uint32 // binding-sid of the configuration
	Want6   srte6Bind
	SRv6    bool // it says that it is a policy over SRv6
	Problem string
	Cands   []srteCand
}

// srteState is the outcome of a computation; it never changes once stored.
type srteState struct {
	fwd map[srteKey][]PathNH // of the policies that are up
	v6  []srv6PolicyWant     // the policies over SRv6, for its runtime (srv6_policy.go)
	pol []SRPolicyStatus
}

// srteNet is what srteCompute needs to know of segment routing.
type srteNet struct {
	ps    *srParams
	views []*srView
	res   *srResult
	table map[uint32]lfibEntry // the label table as it forwards now
	off   string               // why no policy can be up
	v6    *srte6Net            // policies over SRv6 (srte_srv6.go)
}

func srteNoMetric(m string) string {
	return "metric type " + m + " needs a flexible algorithm with that metric (constraints, segments, algorithm)"
}

// sid is the label of an end point's prefix SID in an algorithm (0: the ordinary one).
func (n *srteNet) sid(end netip.Addr, algo uint8) (uint32, bool) {
	p := netip.PrefixFrom(end, end.BitLen())
	for _, s := range n.res.sids {
		if s.Prefix == p && s.Algo == algo && s.Problem == "" && (s.Used || algo != 0) {
			return s.Label, true
		}
	}
	return 0, false
}

// adjacency is the label of the link to the neighbor with address a. first says that the
// packet is still here, so that only this router's links count.
func (n *srteNet) adjacency(a netip.Addr, first bool) (uint32, bool) {
	for _, v := range n.views {
		for _, o := range v.Adjs {
			if o.NextHop.WithZone("").Unmap() == a {
				return o.Label, true
			}
		}
		if first {
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(v.Nodes)) {
			for _, l := range v.Nodes[id].Links {
				if l.Remote == a && len(l.Labels) > 0 {
					return l.Labels[0], true
				}
			}
		}
	}
	return 0, false
}

// resolve turns a segment list into paths: the first segment that leaves this router
// says where to, the others are labels under its own.
func (n *srteNet) resolve(segs []srteSeg) ([]PathNH, []uint32, string) {
	var labels []uint32
	first := true // the packet is still here
	for _, s := range segs {
		l := s.Label
		if s.Adj.IsValid() {
			var ok bool
			if l, ok = n.adjacency(s.Adj, first); !ok {
				if first {
					return nil, nil, fmt.Sprintf("no adjacency SID of this router for neighbor %s", s.Adj)
				}
				return nil, nil, fmt.Sprintf("no router advertises an adjacency SID for the address %s", s.Adj)
			}
		}
		if first {
			if e, ok := n.table[l]; ok && len(e.Paths) == 1 && !e.Paths[0].NextHop.IsValid() {
				continue // our own SID
			}
			first = false
		}
		labels = append(labels, l)
	}
	if len(labels) == 0 {
		return nil, nil, "the path ends at this router"
	}
	if len(labels) > srteMaxLabels {
		return nil, labels, fmt.Sprintf("%d labels, at most %d are possible", len(labels), srteMaxLabels)
	}
	e, ok := n.table[labels[0]]
	if !ok {
		return nil, labels, fmt.Sprintf("label %d, the first segment, is not in segment routing's label table", labels[0])
	}
	var out []PathNH
	for _, p := range e.Paths {
		if p.Untagged || !p.NextHop.IsValid() {
			continue // the neighbor would not know what to do with the labels
		}
		out = append(out, PathNH{Addr: p.NextHop, Ifindex: p.Ifindex, Labels: slices.Concat(p.Out, labels[1:])})
	}
	if len(out) == 0 {
		return nil, labels, fmt.Sprintf("no neighbor on the way to label %d does segment routing", labels[0])
	}
	return out, labels, ""
}

// evaluate works out where the candidate path sends packets, or why it cannot be used.
func (n *srteNet) evaluate(end netip.Addr, c *srteCand) ([]PathNH, []SRSegmentListStatus, string) {
	if c.Problem != "" {
		return nil, nil, c.Problem
	}
	lists := c.Lists
	if c.Dynamic {
		if c.Algo == 0 && c.Metric != "" && c.Metric != "igp" {
			return nil, nil, srteNoMetric(c.Metric)
		}
		l, ok := n.sid(end, c.Algo)
		if !ok {
			what := "no prefix SID"
			if c.Algo != 0 {
				what = fmt.Sprintf("no prefix SID of algorithm %d", c.Algo)
			}
			return nil, nil, fmt.Sprintf("%s is known for %s", what, end)
		}
		lists = []srteList{{Segs: []srteSeg{{Label: l}}}}
	}
	if len(lists) == 0 {
		return nil, nil, "no segment list"
	}
	var out []PathNH
	var shares []float64
	var st []SRSegmentListStatus
	for _, l := range lists {
		w := max(l.Weight, 1)
		s := SRSegmentListStatus{Name: l.Name, Weight: w, Problem: cmp.Or(l.Problem, l.mixed("mpls"))}
		if s.Problem == "" && len(l.Segs) == 0 {
			s.Problem = "it has no segments"
		}
		if s.Problem == "" {
			var ps []PathNH
			ps, s.Labels, s.Problem = n.resolve(l.Segs)
			for _, p := range ps {
				if i := slices.IndexFunc(out, func(x PathNH) bool {
					return x.Addr == p.Addr && x.Ifindex == p.Ifindex && slices.Equal(x.Labels, p.Labels)
				}); i >= 0 {
					shares[i] += float64(w) / float64(len(ps))
				} else if len(out) < maxNextHops {
					out, shares = append(out, p), append(shares, float64(w)/float64(len(ps)))
				}
			}
		}
		st = append(st, s)
	}
	if len(out) == 0 {
		why := st[0].Problem
		if len(st) > 1 {
			why = "no segment list is valid"
		}
		return nil, st, why
	}
	if slices.Max(shares) != slices.Min(shares) {
		for i, w := range bwWeights(shares) { // bgp_linkbw.go
			out[i].Weight = w
		}
	}
	return out, st, ""
}

// srteCompute decides every policy. sid gives a policy its binding SID: the wanted label,
// or a dynamic one for 0; an error says why not.
func srteCompute(n *srteNet, in []srtePolicyIn, sid func(srteKey, uint32) (uint32, string)) *srteState {
	st := &srteState{fwd: map[srteKey][]PathNH{}}
	taken := map[netip.Addr]srteKey{}
	for _, p := range in {
		slices.SortStableFunc(p.Cands, func(a, b srteCand) int { return srteBetter(&a, &b) })
		s := SRPolicyStatus{srteKey: p.srteKey, Name: p.Name, Dataplane: p.dataplane()}
		over6 := s.Dataplane == "srv6"
		why := cmp.Or(p.Down, p.Problem)
		if over6 && n.v6 == nil {
			why = cmp.Or(why, "segment-routing srv6 is not configured")
		} else if over6 {
			why = cmp.Or(why, n.v6.off)
		} else {
			why = cmp.Or(why, n.off)
		}
		want6 := srv6PolicyWant{srteKey: p.srteKey, Name: p.Name}
		if why == "" && len(p.Cands) == 0 {
			why = "no candidate path"
		}
		for i := range p.Cands {
			c := &p.Cands[i]
			cs := SRCandidateStatus{Preference: c.Pref, Origin: "configuration", Discriminator: c.Disc, Originator: c.Node.String(), Name: c.Name, Dynamic: c.Dynamic, Metric: c.Metric, Algorithm: c.Algo}
			if c.Origin == srteFromBGP {
				cs.Origin = "bgp"
			}
			if over6 {
				want6.choose(n.v6, &p, c, &cs, &s, why, taken)
				s.Candidates = append(s.Candidates, cs)
				continue
			}
			var hops []PathNH
			var label uint32
			if hops, cs.Lists, cs.Problem = n.evaluate(p.Endpoint, c); why != "" {
				hops = nil
			}
			if len(hops) > 0 && !s.Up {
				want := c.BSID
				if want == 0 && c.Origin == srteFromConfig {
					want = p.WantID
				}
				var bad string
				if label, bad = sid(p.srteKey, want); bad != "" && c.NeedID {
					cs.Problem = bad + ", and the path must not be used without it"
					hops = nil
				} else if s.BindingProblem = bad; bad != "" {
					label = 0
				}
			}
			cs.Valid = len(hops) > 0
			if cs.Valid && !s.Up {
				s.Up, cs.Active, s.BindingSID, s.Paths = true, true, label, hops
				st.fwd[p.srteKey] = hops
			}
			s.Candidates = append(s.Candidates, cs)
		}
		if !s.Up {
			s.Problem = cmp.Or(why, "no candidate path is valid")
			if why == "" && len(s.Candidates) == 1 {
				s.Problem = s.Candidates[0].Problem
			}
		}
		if over6 && p.Endpoint.IsValid() {
			st.v6 = append(st.v6, want6)
		}
		st.pol = append(st.pol, s)
	}
	return st
}

// ---------------------------------------------------------------- the manager's part

const labelOwnerSRPolicy = "sr-policy"

// srteMaxBGP limits the candidate paths from BGP that are looked at: every one is computed
// again whenever the network changes.
const srteMaxBGP = 2000

// srteManager holds the policies inside SR. The configuration and BGP's candidates are
// guarded by SR.mu, the rest belongs to SR.Run alone, but for the state, which anybody
// may load.
type srteManager struct {
	conf  []srtePolicyIn
	bgp   map[string]srteBGPCand // by NLRI
	over  int                    // candidates beyond the limit
	state atomic.Pointer[srteState]

	ids   map[srteKey]uint32 // binding SIDs held
	since map[srteKey]time.Time
	up    map[srteKey]bool

	dynamic map[uint32]bool // which of ids are not from a configuration
	free    []uint32        // to be given back once the table no longer has them
	seq     uint64
	v6      []srv6PolicyWant // what the last computation gave for SRv6
}

// srteBGPCand is a candidate path from BGP.
type srteBGPCand struct {
	srteKey
	srteCand
	At uint64 // the order of arrival, for the limit
}

// compileSRTE turns the configuration into candidate paths.
func compileSRTE(t *SRTEConfig) []srtePolicyIn {
	if t == nil {
		return nil
	}
	var out []srtePolicyIn
	for _, p := range t.Policies {
		x := srtePolicyIn{Name: p.Name, WantID: p.BindingSID, SRv6: p.SRv6 != nil || p.BindingSID6 != ""}
		x.Want6.SID, _ = netip.ParseAddr(p.BindingSID6)
		if p.SRv6 != nil && p.BindingSID6 == "" {
			x.Want6.Locator = p.SRv6.Locator
		}
		x.Color = p.Color
		x.Endpoint, _ = netip.ParseAddr(p.Endpoint)
		if p.Shutdown {
			x.Down = "shut down"
		}
		if !x.Endpoint.IsValid() {
			x.Problem = "it has no colour and end point"
		}
		for _, c := range p.Paths {
			y := srteCand{Pref: c.Preference, Origin: srteFromConfig, Disc: c.Preference, Dynamic: c.Dynamic, Metric: c.Metric, Algo: c.Algorithm}
			if !c.Dynamic && c.Algorithm != 0 {
				y.Problem = "constraints need a dynamic path: a segment list says itself which SIDs it uses"
			}
			for _, r := range c.Lists {
				l := srteList{Name: r.List, Weight: r.Weight}
				if s := t.list(r.List); s == nil {
					l.Problem = "the segment list is not configured"
				} else {
					l.Trust = s.NoTopologyCheck
					for _, g := range s.Segments {
						a, _ := netip.ParseAddr(g.Adjacency)
						sid, _ := netip.ParseAddr(g.SID)
						l.Segs = append(l.Segs, srteSeg{g.Label, a, sid})
					}
				}
				y.Lists = append(y.Lists, l)
			}
			x.Cands = append(x.Cands, y)
		}
		out = append(out, x)
	}
	return out
}

// setPolicies takes the configured policies.
func (s *SR) setPolicies(ps []srtePolicyIn) {
	s.mu.Lock()
	s.pol.conf = ps
	s.mu.Unlock()
	s.kick()
}

// setBGPPolicy adds, replaces or (nil) removes a candidate path from BGP. It only takes
// SR.mu: BGP calls it with its own lock held.
func (s *SR) setBGPPolicy(key string, c *srteBGPCand) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.pol.bgp[key]
	if c == nil && !had {
		return
	}
	if c == nil {
		delete(s.pol.bgp, key)
	} else {
		if s.pol.bgp == nil {
			s.pol.bgp = map[string]srteBGPCand{}
		}
		s.pol.seq++
		c.At = s.pol.seq
		if had {
			c.At = old.At
		}
		s.pol.bgp[key] = *c
	}
	s.kick()
}

// clearBGPPolicies forgets BGP's candidate paths, when BGP stops.
func (s *SR) clearBGPPolicies() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.pol.bgp = nil
	s.mu.Unlock()
	s.kick()
}

// policies merges the candidates of the configuration and of BGP. Caller holds mu.
func (s *SR) policies() []srtePolicyIn {
	out := slices.Clone(s.pol.conf)
	at := map[srteKey]int{}
	for i := range out {
		out[i].Cands = slices.Clone(out[i].Cands)
		if out[i].Endpoint.IsValid() {
			at[out[i].srteKey] = i
		}
	}
	cands := slices.Collect(maps.Values(s.pol.bgp))
	slices.SortFunc(cands, func(a, b srteBGPCand) int { return cmp.Compare(a.At, b.At) })
	s.pol.over = max(0, len(cands)-srteMaxBGP)
	cands = cands[:len(cands)-s.pol.over]
	slices.SortStableFunc(cands, func(a, b srteBGPCand) int { return a.srteKey.compare(b.srteKey) })
	for _, c := range cands {
		i, ok := at[c.srteKey]
		if !ok {
			i = len(out)
			at[c.srteKey] = i
			out = append(out, srtePolicyIn{srteKey: c.srteKey, Name: fmt.Sprintf("bgp_c_%d_ep_%s", c.Color, c.Endpoint)})
		}
		out[i].Cands = append(out[i].Cands, c.srteCand)
	}
	return out
}

// bindingSID takes a policy's label. A label of the local block is there for the taking;
// one of the global block means something else on every router.
func (s *SR) bindingSID(ps *srParams, used map[uint32]bool) func(srteKey, uint32) (uint32, string) {
	holder := make(map[uint32]srteKey, len(s.pol.ids))
	for k, l := range s.pol.ids {
		holder[l] = k
	}
	return func(k srteKey, want uint32) (uint32, string) {
		have := s.pol.ids[k]
		if have != 0 && !used[have] && (want == have || want == 0 && s.pol.dynamic[have]) {
			used[have] = true
			return have, ""
		}
		l, dyn := want, false
		switch {
		case want == 0:
			var ok bool
			if l, ok = s.labels.AllocFor(labelOwnerSRPolicy, fmt.Sprint(k)); !ok {
				return 0, "out of labels"
			}
			dyn = true
		case used[want] || holder[want].Endpoint.IsValid() && holder[want] != k:
			return 0, fmt.Sprintf("binding SID %d belongs to another policy", want)
		case want >= ps.Global.Lo && want <= ps.Global.Hi:
			return 0, fmt.Sprintf("binding SID %d is in the global block", want)
		case ps.HasLocal && want >= ps.Local.Lo && want <= ps.Local.Hi:
		case !s.labels.Reserve(labelOwnerSRPolicy, want):
			o, _ := s.labels.Owner(want)
			return 0, fmt.Sprintf("binding SID %d belongs to %s", want, cmp.Or(o, "somebody else"))
		}
		if have != 0 && have != l {
			s.pol.free = append(s.pol.free, have)
		}
		if s.pol.ids == nil {
			s.pol.ids, s.pol.dynamic = map[srteKey]uint32{}, map[uint32]bool{}
		}
		s.pol.ids[k] = l
		if used[l] = true; dyn {
			s.pol.dynamic[l] = true
		}
		return l, ""
	}
}

// runPolicies computes the policies on the label table that is about to be written, and
// returns the table with their binding SIDs, and whether routes have to be looked at
// again. Only Run calls it; caller holds mu.
func (s *SR) runPolicies(table map[uint32]lfibEntry, v6 *srte6Net) (map[uint32]lfibEntry, bool) {
	old := s.pol.state.Load()
	in := s.policies()
	if len(in) == 0 && (old == nil || len(old.pol) == 0 && len(s.pol.ids) == 0) {
		s.pol.v6 = nil
		return table, false
	}
	n := &srteNet{v6: v6, ps: s.params.Load(), res: s.res.Load(), table: table, views: s.sortedViews()}
	switch {
	case s.conf == nil:
		n.off = "segment-routing mpls is not configured"
	case n.ps == nil:
		n.off = "segment routing waits for its label block"
	case s.noPush.Load():
		n.off = "the kernel does not forward MPLS"
	case len(n.views) == 0:
		n.off = "no IGP runs segment routing"
	}
	used := map[uint32]bool{}
	st := srteCompute(n, in, s.bindingSID(n.ps, used))
	for k, l := range s.pol.ids { // a policy that is down keeps its label
		if !used[l] && !slices.ContainsFunc(in, func(p srtePolicyIn) bool { return p.srteKey == k }) {
			delete(s.pol.ids, k)
			s.pol.free = append(s.pol.free, l)
		}
	}
	now := time.Now()
	since, up := map[srteKey]time.Time{}, map[srteKey]bool{}
	out := table
	if len(used) > 0 {
		out = maps.Clone(table)
	}
	for i := range st.pol {
		p := &st.pol[i]
		if was, known := s.pol.up[p.srteKey]; known && was == p.Up {
			since[p.srteKey] = s.pol.since[p.srteKey]
		} else {
			since[p.srteKey] = now
			switch {
			case p.Up:
				s.log.Info("policy up", "policy", p.Name, "color", p.Color, "end_point", p.Endpoint)
			case known:
				s.log.Warn("policy down: its traffic takes the IGP's path", "policy", p.Name, "color", p.Color, "end_point", p.Endpoint, "reason", p.Problem)
			}
		}
		up[p.srteKey] = p.Up
		p.since = since[p.srteKey]
		if p.BindingSID != 0 {
			e := lfibEntry{Label: p.BindingSID, FEC: netip.PrefixFrom(p.Endpoint, p.Endpoint.BitLen()), Proto: "sr-policy"}
			for _, h := range p.Paths {
				e.Paths = append(e.Paths, lfibPath{NextHop: h.Addr, Ifindex: h.Ifindex, Out: h.Labels})
			}
			out[p.BindingSID] = e
		}
	}
	s.pol.since, s.pol.up = since, up
	s.pol.state.Store(st)
	s.pol.v6 = st.v6 // for Run to hand over
	return out, old == nil && len(st.fwd) > 0 || old != nil && !old.sameForwarding(st)
}

func (a *srteState) sameForwarding(b *srteState) bool {
	return maps.EqualFunc(a.fwd, b.fwd, func(x, y []PathNH) bool {
		return slices.EqualFunc(x, y, func(p, q PathNH) bool {
			return p.Addr == q.Addr && p.Ifindex == q.Ifindex && p.Weight == q.Weight && slices.Equal(p.Labels, q.Labels)
		})
	})
}

// freeBindings gives back the labels that are out of the table now.
func (s *SR) freeBindings(free []uint32) {
	for _, l := range free {
		s.labels.Free(labelOwnerSRPolicy, l)
	}
}

// policyPaths is the RIB's lookup: where a policy sends packets, while it is up. It takes
// no lock.
func (s *SR) policyPaths(color uint32, end netip.Addr) []PathNH {
	st := s.pol.state.Load()
	if st == nil {
		return nil
	}
	return st.fwd[srteKey{color, end}]
}

// ---------------------------------------------------------------- status

// SRPolicyStatus is a policy.
type SRPolicyStatus struct {
	srteKey
	Name           string              `json:"name,omitempty"`
	Dataplane      string              `json:"data_plane,omitempty"` // mpls or srv6
	Up             bool                `json:"up"`
	Problem        string              `json:"problem,omitempty"` // why it is down
	Since          string              `json:"since,omitempty"`   // how long it is up or down
	BindingSID     uint32              `json:"binding_sid,omitempty"`
	BindingProblem string              `json:"binding_sid_problem,omitempty"`
	Paths          []PathNH            `json:"paths,omitempty"`
	SRv6           *SRv6PolicyStatus   `json:"srv6,omitempty"` // of a policy over SRv6
	Candidates     []SRCandidateStatus `json:"candidate_paths,omitempty"`

	since time.Time
}

// SRCandidateStatus is a candidate path of a policy.
type SRCandidateStatus struct {
	Preference    uint32                `json:"preference"`
	Origin        string                `json:"origin"` // configuration or bgp
	Originator    string                `json:"originator,omitempty"`
	Discriminator uint32                `json:"discriminator"`
	Name          string                `json:"name,omitempty"`
	Active        bool                  `json:"active,omitempty"`
	Valid         bool                  `json:"valid"`
	Problem       string                `json:"problem,omitempty"`
	Dynamic       bool                  `json:"dynamic,omitempty"`
	Metric        string                `json:"metric,omitempty"`
	Algorithm     uint8                 `json:"algorithm,omitempty"`
	Lists         []SRSegmentListStatus `json:"segment_lists,omitempty"`
}

// SRSegmentListStatus is a segment list as labels or SIDs.
type SRSegmentListStatus struct {
	Name    string       `json:"name,omitempty"`
	Weight  uint32       `json:"weight"`
	Labels  []uint32     `json:"labels,omitempty"`
	SIDs    []netip.Addr `json:"sids,omitempty"` // of a policy over SRv6
	Problem string       `json:"problem,omitempty"`
}

// SRPoliciesStatus is /api/segment-routing/policies.
type SRPoliciesStatus struct {
	Policies []SRPolicyStatus `json:"policies"`
	Ignored  int              `json:"bgp_paths_over_limit,omitempty"`
}

// Policies returns the policies, those of the configuration first.
func (s *SR) Policies(now time.Time) SRPoliciesStatus {
	out := SRPoliciesStatus{Policies: []SRPolicyStatus{}}
	if s == nil {
		return out
	}
	s.mu.Lock()
	out.Ignored = s.pol.over
	s.mu.Unlock()
	st := s.pol.state.Load()
	if st == nil {
		return out
	}
	for _, p := range st.pol {
		p.Since = strings.TrimSpace(now.Sub(p.since).Round(time.Second).String())
		p.Paths = slices.Clone(p.Paths)
		out.Policies = append(out.Policies, p)
	}
	s.srv6.Load().state().addPolicies(out.Policies)
	return out
}
