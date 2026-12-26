package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
)

// Segment routing with MPLS (RFC 8660): from what the IGPs know to labels. Each IGP
// publishes a srView after every SPF run; srCompute turns the views and the
// configuration into the label table and the labels to push. It is a pure function,
// so every rule here is tested without a router.
//
// The view is also the interface for what builds on segment routing (TI-LFA, SR
// policies): the topology with each node's global block, prefix SIDs and adjacency
// SIDs, and this router's own adjacencies.

// srNode is one router of an IGP's topology.
type srNode struct {
	ID       string     `json:"id"` // system ID or router ID
	Name     string     `json:"name,omitempty"`
	RouterID netip.Addr `json:"router_id,omitzero"`
	SR       bool       `json:"segment_routing"`
	SRGB     []SRBlock  `json:"global_block,omitempty"`
	SRLB     []SRBlock  `json:"local_block,omitempty"`
	Algos    []uint8    `json:"algorithms,omitempty"`
	Cost     uint32     `json:"cost"`          // of the shortest path to it
	Pseudo   bool       `json:"lan,omitempty"` // a LAN, not a router
	Links    []srLink   `json:"links,omitempty"`
}

// srLink is one link of a node, with the adjacency SIDs the node gave it.
type srLink struct {
	To       string   `json:"to"`
	Metric   uint32   `json:"metric"`
	Labels   []uint32 `json:"adjacency_sids,omitempty"`
	Topology uint16   `json:"topology,omitempty"` // of IS-IS: 2 for the IPv6 topology's link (RFC 5120)
	// Remote is the neighbor's address on the link, where the IGP tells it.
	Remote netip.Addr `json:"remote_address,omitzero"`
}

// srOwnAdj is an adjacency SID of this router.
type srOwnAdj struct {
	Label   uint32     `json:"label"`
	Node    string     `json:"neighbor"`
	NextHop netip.Addr `json:"next_hop"`
	Ifindex int        `json:"ifindex"`
	Iface   string     `json:"interface"`
}

// srAdvert is a prefix SID and the reachable node that advertises it.
type srAdvert struct {
	srPrefixSID
	Node string
	Cost uint32 // to the prefix through that node
}

// srPrefix is a prefix of the IGP with its own shortest paths.
type srPrefix struct {
	Paths   []PathNH // empty for Local
	Local   bool     // attached to this router
	Adverts []srAdvert
	Owners  []string // the nodes that advertise the prefix as attached to them
}

// srView is what one IGP knows. It never changes once published.
type srView struct {
	Proto    string
	Distance uint8
	Self     string
	Nodes    map[string]*srNode
	NbrNode  map[netip.Addr]string // a next hop (srNH) to its node
	Prefixes map[netip.Prefix]*srPrefix
	// Flex holds the prefixes that have a SID of a flexible algorithm this router takes
	// part in, with that algorithm's paths; FlexAlgos is for show (flexalgo.go).
	Flex      map[uint8]map[netip.Prefix]*srPrefix
	FlexAlgos []FlexAlgoStatus
	Adjs      []srOwnAdj
	Mapping   []srMapping // of the mapping servers in reach; nil when they are ignored
	Ifaces    []string    // where labelled packets arrive
	Problem   string      // why SIDs cannot be advertised or used
}

// srNH is a next hop as a label lookup key: a link-local address only names a neighbor
// together with its interface.
func srNH(p PathNH) netip.Addr {
	a := p.Addr.Unmap()
	if a.Is6() && a.IsLinkLocalUnicast() && a.Zone() == "" && p.Ifindex != 0 {
		return a.WithZone(strconv.Itoa(p.Ifindex))
	}
	return a
}

func explicitNullFor(p netip.Prefix) uint32 {
	if p.Addr().Is6() {
		return 2
	}
	return ldpExplicitNull
}

// out is the label neighbor nh expects on packets for prefix p with SID index i:
// implicit null when it asked for penultimate hop popping. ok is false when the
// neighbor does not run segment routing or has no room for the index.
func (v *srView) out(p netip.Prefix, pr *srPrefix, i uint32, mapped bool, nh netip.Addr) (uint32, bool) {
	n := v.Nodes[v.NbrNode[nh]]
	if n == nil || !n.SR || len(n.SRGB) == 0 {
		return 0, false
	}
	for _, a := range pr.Adverts {
		if a.Node != n.ID || a.Index != i || a.Absolute {
			continue
		}
		switch {
		case !a.NoPHP:
			return ldpImplicitNull, true
		case a.ExplNull:
			return explicitNullFor(p), true
		}
		return srLabelOf(n.SRGB, i)
	}
	if mapped && slices.Contains(pr.Owners, n.ID) {
		return ldpImplicitNull, true
	}
	return srLabelOf(n.SRGB, i)
}

// addMapping adds the entries of a mapping server.
func (v *srView) addMapping(node string, pref uint8, ms []srMapping) {
	for _, m := range ms {
		m.Node, m.Pref = node, pref
		if !slices.Contains(v.Mapping, m) {
			v.Mapping = append(v.Mapping, m)
		}
	}
}

func (v *srView) sortMapping() {
	slices.SortFunc(v.Mapping, func(a, b srMapping) int {
		return cmp.Or(cmp.Compare(a.Node, b.Node), a.Prefix.Addr().Compare(b.Prefix.Addr()), a.Prefix.Bits()-b.Prefix.Bits(), cmp.Compare(a.Index, b.Index))
	})
}

// mapped returns the index the mapping servers give p: the highest preference, then
// the lowest server ID (RFC 8661). Preference 0 is never used.
func (v *srView) mapped(p netip.Prefix) (srMapping, uint32, bool) {
	var best srMapping
	var index uint32
	found := false
	for _, m := range v.Mapping {
		i, ok := m.find(p)
		if !ok || m.Pref == 0 {
			continue
		}
		if !found || cmp.Or(cmp.Compare(best.Pref, m.Pref), cmp.Compare(m.Node, best.Node), cmp.Compare(i, index)) < 0 {
			best, index, found = m, i, true
		}
	}
	return best, index, found
}

// srSIDStatus is one prefix SID and what became of it.
type srSIDStatus struct {
	Prefix  netip.Prefix `json:"prefix"`
	Algo    uint8        `json:"algorithm,omitempty"` // a flexible algorithm
	Index   uint32       `json:"index"`
	Label   uint32       `json:"label,omitempty"` // of the global block
	Proto   string       `json:"protocol"`
	Node    string       `json:"node"`
	Local   bool         `json:"local,omitempty"`
	Mapped  bool         `json:"mapping_server,omitempty"`
	Used    bool         `json:"used"` // outgoing packets for the prefix use this SID
	Problem string       `json:"problem,omitempty"`
	Flags   string       `json:"flags,omitempty"`
	Paths   []lfibPath   `json:"paths,omitempty"`
}

// srResult is the outcome of a computation; it never changes once stored.
type srResult struct {
	lfib      map[uint32]lfibEntry
	labels    ldpLabels // prefix -> next hop (srNH) -> label to push
	sids      []srSIDStatus
	conflicts []string
}

func srFlagText(s srPrefixSID) string {
	var out []byte
	for _, f := range []struct {
		on bool
		c  byte
	}{{s.Readv, 'R'}, {s.Node, 'N'}, {s.NoPHP, 'P'}, {s.ExplNull, 'E'}, {s.Mapped, 'M'}} {
		if f.on {
			out = append(out, f.c)
		}
	}
	return string(out)
}

type srCandidate struct {
	v      *srView
	p      netip.Prefix
	pr     *srPrefix
	ad     srAdvert
	mapped bool
	rank   int   // among the SIDs of the prefix
	algo   uint8 // a flexible algorithm's SID
}

// candidates lists the SIDs of a view: per prefix the best path's first. A node that
// advertises several SIDs for a prefix is ignored for it by the IGPs already.
func (v *srView) candidates() []srCandidate {
	var out []srCandidate
	for p, pr := range v.Prefixes {
		var ads []srAdvert
		for _, a := range pr.Adverts {
			if !a.Absolute && a.Algo == 0 {
				ads = append(ads, a)
			}
		}
		slices.SortFunc(ads, func(a, b srAdvert) int {
			return cmp.Or(cmp.Compare(a.Cost, b.Cost), cmp.Compare(a.Index, b.Index), cmp.Compare(a.Node, b.Node))
		})
		seen := map[uint32]bool{}
		for _, a := range ads {
			if !seen[a.Index] {
				out = append(out, srCandidate{v: v, p: p, pr: pr, ad: a, rank: len(seen)})
				seen[a.Index] = true
			}
		}
		if len(ads) == 0 { // an advertised SID always wins over a mapping (RFC 8661)
			if m, i, ok := v.mapped(p); ok {
				out = append(out, srCandidate{v: v, p: p, pr: pr, mapped: true,
					ad: srAdvert{srPrefixSID: srPrefixSID{Index: i, Mapped: true}, Node: m.Node}})
			}
		}
	}
	for algo, ps := range v.Flex {
		for p, pr := range ps {
			seen := map[uint32]bool{}
			for _, a := range pr.Adverts { // sorted: the best path's first
				if !seen[a.Index] {
					out = append(out, srCandidate{v: v, p: p, pr: pr, ad: a, rank: len(seen), algo: algo})
					seen[a.Index] = true
				}
			}
		}
	}
	return out
}

// srSIDKey is what an index stands for: a prefix in one algorithm.
type srSIDKey struct {
	p    netip.Prefix
	algo uint8
}

func (k srSIDKey) String() string {
	if k.algo != 0 {
		return fmt.Sprintf("%s algorithm %d", k.p, k.algo)
	}
	return k.p.String()
}

// srCompute decides which prefix has which label (RFC 8660 section 2.5), and builds the
// label table and the labels to push. ldp is LDP's label lookup, for paths through
// neighbors without segment routing (RFC 8661 section 3), or nil. lo is the ifindex of
// the loopback, where labels that end here are popped.
func srCompute(ps *srParams, views []*srView, ldp func(netip.Prefix, netip.Addr) (uint32, bool), lo int) *srResult {
	res := &srResult{lfib: map[uint32]lfibEntry{}, labels: ldpLabels{}}
	if ps == nil {
		return res
	}
	var cands []srCandidate
	for _, v := range views {
		cands = append(cands, v.candidates()...)
	}
	// who keeps a SID several prefixes want: the protocol with the lower administrative
	// distance, IPv4 before IPv6, the shorter and then the lower prefix
	slices.SortFunc(cands, func(a, b srCandidate) int {
		return cmp.Or(cmp.Compare(a.v.Distance, b.v.Distance), cmp.Compare(a.v.Proto, b.v.Proto),
			cmp.Compare(famIndex(a.p.Addr().Is6()), famIndex(b.p.Addr().Is6())), cmp.Compare(a.p.Bits(), b.p.Bits()),
			a.p.Addr().Compare(b.p.Addr()), cmp.Compare(a.algo, b.algo), cmp.Compare(a.rank, b.rank))
	})
	owner := map[uint32]srSIDKey{}
	used := map[srSIDKey]uint32{}
	for _, c := range cands {
		i := c.ad.Index
		key := srSIDKey{c.p, c.algo}
		st := srSIDStatus{Prefix: c.p, Algo: c.algo, Index: i, Proto: c.v.Proto, Node: c.ad.Node, Local: c.pr.Local, Mapped: c.mapped, Flags: srFlagText(c.ad.srPrefixSID)}
		problem := func(f string, a ...any) {
			st.Problem = fmt.Sprintf(f, a...)
			res.conflicts = append(res.conflicts, fmt.Sprintf("%s: %s index %d of %s: %s", c.v.Proto, key, i, c.ad.Node, st.Problem))
		}
		if i >= ps.Global.size() {
			problem("outside the global block %s", ps.Global)
			res.sids = append(res.sids, st)
			continue
		}
		st.Label = ps.Global.Lo + i
		if o, taken := owner[i]; taken && o != key {
			problem("%s has it already", o)
			res.sids = append(res.sids, st)
			continue
		}
		_, again := owner[i]
		owner[i] = key
		if u, ok := used[key]; !ok {
			used[key], st.Used = i, c.algo == 0 // nothing is sent into a flexible algorithm by itself
		} else if u == i {
			st.Used = !again && c.algo == 0
		} else {
			problem("the prefix also has index %d, which packets sent from here use", u)
		}
		// the labels to push, for every neighbor: a static route or a backup path may use
		// another one than the shortest path
		if c.algo == 0 && used[key] == i && !c.pr.Local {
			for nh := range c.v.NbrNode {
				if nh.Is6() != c.p.Addr().Is6() {
					continue
				}
				if l, ok := c.v.out(c.p, c.pr, i, c.mapped, nh); ok {
					if res.labels[c.p] == nil {
						res.labels[c.p] = map[netip.Addr]uint32{}
					}
					if _, have := res.labels[c.p][nh]; !have {
						res.labels[c.p][nh] = l
					}
				}
			}
		}
		if again {
			continue // the label forwards along the paths of the better protocol
		}
		e := lfibEntry{Label: st.Label, FEC: c.p, Proto: "sr", Algo: c.algo}
		if c.pr.Local {
			e.Paths = []lfibPath{{Ifindex: lo}}
		}
		for _, h := range c.pr.Paths {
			np := lfibPath{NextHop: h.Addr, Ifindex: h.Ifindex}
			l, ok := c.v.out(c.p, c.pr, i, c.mapped, srNH(h))
			if !ok && c.algo != 0 {
				continue // without the label the packet would leave the algorithm's path
			}
			if !ok && ldp != nil {
				l, ok = ldp(c.p, h.Addr.Unmap())
			}
			switch {
			case !ok:
				np.Untagged = true // as LDP: "No Label"
			case l != ldpImplicitNull:
				np.Out = []uint32{l}
			}
			e.Paths = append(e.Paths, np)
		}
		st.Paths = e.Paths
		if len(e.Paths) > 0 {
			res.lfib[e.Label] = e
		}
		res.sids = append(res.sids, st)
	}
	for _, v := range views {
		for _, a := range v.Adjs {
			p := netip.PrefixFrom(a.NextHop.WithZone(""), a.NextHop.BitLen())
			res.lfib[a.Label] = lfibEntry{Label: a.Label, FEC: p, Proto: "sr", Paths: []lfibPath{{NextHop: a.NextHop, Ifindex: a.Ifindex}}}
		}
	}
	return res
}

func (r *srResult) sameLabels(o *srResult) bool {
	return maps.EqualFunc(r.labels, o.labels, func(a, b map[netip.Addr]uint32) bool { return maps.Equal(a, b) })
}

// ---------------------------------------------------------------- for later users

// nodeSIDs returns the prefix SIDs that name a node (the N flag), lowest index first.
func (v *srView) nodeSIDs(node string) []srSIDStatus {
	var out []srSIDStatus
	for p, pr := range v.Prefixes {
		for _, a := range pr.Adverts {
			if a.Node == node && a.srPrefixSID.Node && !a.Absolute && a.Algo == 0 && !a.Readv {
				out = append(out, srSIDStatus{Prefix: p, Index: a.Index, Proto: v.Proto, Node: node, Flags: srFlagText(a.srPrefixSID)})
			}
		}
	}
	slices.SortFunc(out, func(a, b srSIDStatus) int { return cmp.Compare(a.Index, b.Index) })
	return out
}
