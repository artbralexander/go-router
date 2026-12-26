package main

import (
	"maps"
	"net/netip"
)

// Segment routing in the RIB. LDP and segment routing both answer "which label does
// the neighbor at this next hop want for this prefix"; the RIB asks one function,
// composed here. LDP's label is used where it has one, segment routing's otherwise, or
// the other way round with "sr-label-preferred", as on IOS XE. Everything that asks
// the RIB for labels (IP routes, BGP next hops, the VPNs' transport) follows.

type rlabeler = func(fec netip.Prefix, nexthop netip.Addr) (uint32, bool)

type srLabelers struct {
	ldp, sr rlabeler
	prefer  [2]bool // sr-label-preferred for IPv4, IPv6
}

func (l srLabelers) compose() rlabeler {
	switch {
	case l.sr == nil:
		return l.ldp
	case l.ldp == nil:
		return l.sr
	}
	return func(fec netip.Prefix, nh netip.Addr) (uint32, bool) {
		first, second := l.ldp, l.sr
		if l.prefer[famIndex(fec.Addr().Is6())] {
			first, second = second, first
		}
		if v, ok := first(fec, nh); ok {
			return v, true
		}
		return second(fec, nh)
	}
}

// SetSRLabeler installs segment routing's label lookup, or removes it (nil). As
// SetLabeler's, it is called with the RIB locked and must not block.
func (m *MainRIB) SetSRLabeler(f rlabeler, prefer [2]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.srl.sr, m.srl.prefer = f, prefer
	m.labeler = m.srl.compose()
}

// Fast reroute of labelled packets. The RIB switches a route to its repair path when a
// link or a neighbor fails (rib_pic.go), and with it the packets this router labels. What
// arrives with the prefix SID's label is forwarded by the label table, which follows the
// IGP's next SPF run; until then repaired puts the RIB's paths into it.

// onSwitch names the function that hears of every switch to or from repair paths.
func (m *MainRIB) onSwitch(f func()) {
	if m != nil {
		m.mu.Lock()
		m.switched = f
		m.mu.Unlock()
	}
}

// Repaired returns the routes of OSPF and IS-IS that do not forward as their protocol
// says, because paths have failed: each as it forwards now.
func (m *MainRIB) Repaired() map[netip.Prefix]*Route {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.npic == 0 || len(m.deadIf)+len(m.deadNb) == 0 {
		return nil
	}
	var out map[netip.Prefix]*Route
	for _, proto := range []string{"ospf", "ospf6", "isis"} {
		for p, r := range m.selSet[proto] {
			if e := m.table[p]; r.guarded() && e.act != nil && e.act != r {
				if out == nil {
					out = map[netip.Prefix]*Route{}
				}
				out[p] = e.act
			}
		}
	}
	return out
}

// repaired is the label table of res with the paths of the routes in now. A label whose
// prefix belongs to another protocol in the RIB keeps its own paths, and so does one of a
// flexible algorithm: the repair path may use links that the algorithm leaves out.
func (res *srResult) repaired(now map[netip.Prefix]*Route, ldp rlabeler) map[uint32]lfibEntry {
	if len(now) == 0 {
		return res.lfib
	}
	out := maps.Clone(res.lfib)
	for _, s := range res.sids {
		r := now[s.Prefix]
		e, ok := res.lfib[s.Label]
		if r == nil || !ok || s.Local || !s.Used || s.Algo != 0 || r.Proto != s.Proto || e.FEC != s.Prefix {
			continue
		}
		e.Paths = nil
		for _, h := range r.paths() {
			np := lfibPath{NextHop: h.Addr, Ifindex: h.Ifindex}
			l, ok := res.labels[s.Prefix][srNH(h)]
			if !ok && ldp != nil {
				l, ok = ldp(s.Prefix, h.Addr.Unmap())
			}
			switch {
			case !ok:
				np.Untagged = true
			case l != ldpImplicitNull:
				np.Out = []uint32{l}
			}
			e.Paths = append(e.Paths, np)
		}
		out[s.Label] = e
	}
	return out
}
