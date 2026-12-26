package main

// SRv6 locators of flexible algorithms in IS-IS (RFC 9350 section 14.2, RFC 9352). Packets
// to a SID follow the paths of the algorithm its locator belongs to, without any label or
// header saying so: all routers on the way have a route to the locator that was computed
// with the algorithm.
//
//   - Such a locator is in the SRv6 Locator TLV only. In the ordinary IPv6 reachability it
//     would attract packets along the ordinary shortest path (RFC 9352 section 5).
//   - It is announced while this router takes part in the algorithm: nobody else could
//     reach it, and the SIDs of adjacencies have to be in a locator that is announced.
//   - A router that takes part installs the routes also when it has no locator, or only
//     segment routing with MPLS: the others count on it, for both data planes share one
//     statement of who takes part (RFC 9350 section 11.1).
//   - Border routers pass locators on in the other level's Locator TLV, with the metric of
//     the algorithm. The M flag of the definition has no meaning for them (section 13.1).

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// srv6FlexParams are the parameters of flexible algorithms on a router whose segment
// routing is SRv6: the links' attributes, no SIDs.
func (s *ISIS) srv6FlexParams() *srParams {
	st := s.srv6Node().state()
	if st == nil {
		return nil
	}
	return &srParams{Delay: st.Links.Delay, SRLG: st.Links.SRLG}
}

// usable are the locators without those a node announces for several algorithms in one
// topology, which are all ignored (RFC 9352 section 7.2).
func (x *isisSRv6Info) usable() (out []isisLocator) {
	type key struct {
		mt uint16
		p  netip.Prefix
	}
	algo, clash := map[key]uint8{}, map[key]bool{}
	for _, l := range x.Locators {
		k := key{l.MT, l.Prefix}
		if a, ok := algo[k]; ok && a != l.Algo {
			clash[k] = true
		}
		algo[k] = l.Algo
	}
	for _, l := range x.Locators {
		if !clash[key{l.MT, l.Prefix}] {
			out = append(out, l)
		}
	}
	return out
}

// srv6Announced are the locators this router announces at a level.
func (s *ISIS) srv6Announced(lv *isisLevel) (out []srv6Loc) {
	for _, l := range s.srv6Locators() {
		if l.Algo == 0 || lv.flex.has(l.Algo) {
			out = append(out, l)
		}
	}
	return out
}

// srv6Own reports whether p is a locator of this router, announced or not.
func (s *ISIS) srv6Own(p netip.Prefix) bool {
	st := s.srv6Node().state()
	return st != nil && slices.ContainsFunc(st.Locators, func(l srv6Loc) bool { return l.Prefix == p })
}

// isisPassLocator is a locator TLV's entry for a locator of the other level. The attribute
// flags are a must here: they say that the prefix is not this router's own.
func isisPassLocator(p netip.Prefix, algo uint8, metric uint32, down bool) []byte {
	b := binary.BigEndian.AppendUint32(nil, metric)
	flags := byte(0)
	if down {
		flags = 0x80
	}
	a := p.Addr().As16()
	b = append(b, flags, algo, byte(p.Bits()))
	b = append(b, a[:(p.Bits()+7)/8]...)
	return append(b, 3, isisSubPfxAttr, 1, isisAttrR)
}

// flexPassLocators are the entries for the locators of the other level. Its End SIDs stay
// there.
func (s *ISIS) flexPassLocators(lv *isisLevel) (out [][]byte) {
	o := s.lv[3-lv.n]
	if o == nil || lv.n == 1 && !s.cfg.LeakL2L1 {
		return nil
	}
	for _, a := range lv.flex.active() {
		if !o.flex.has(a) {
			continue
		}
		locs := o.flex.algos[a].locs
		for _, p := range slices.SortedFunc(maps.Keys(locs), comparePrefix) {
			r := locs[p]
			m, ok := r.metric, true
			if lv.n == 1 {
				m, ok = s.isisLeakPermits(p, r.metric)
			} else {
				ok = r.rank == 0 // what came down does not go up again
			}
			if !ok || m > isisMaxPathMetric || !s.flexLocAgreed(p, a) || s.srv6Own(p) {
				continue
			}
			out = append(out, isisPassLocator(p, a, m, lv.n == 1))
		}
	}
	return out
}

// flexLocators adds a node's locators of an algorithm, which v is the way to, to the
// result. mt is the topology that was computed.
func (s *ISIS) flexLocators(r *flexResult, algo uint8, n *isisFlexNode, name string, dist uint32, paths []PathNH, mt uint16) {
	if s.multiTopology() && mt != mtIPv6 {
		return
	}
	for _, l := range n.srv6.usable() {
		if l.Algo != algo || l.MT != mt || l.Metric > isisMaxPathMetric || !sidAddr(l.Prefix.Addr()) {
			continue
		}
		rank := 0
		if l.Down {
			rank = 1
		}
		cost := flexAdd(dist, l.Metric)
		flexOfferTo(r.locs, l.Prefix, flexRoute{metric: cost, rank: rank, paths: paths, adverts: []srAdvert{{Node: name, Cost: cost}}})
	}
}

// flexLocAlgos says which algorithm each locator of the level belongs to, 0 when the
// routers do not agree. Algorithms this router does not run count too.
func (s *ISIS) flexLocAlgos(lv *isisLevel, nodes map[isisNode]*isisFlexNode) map[netip.Prefix]uint8 {
	out := map[netip.Prefix]uint8{}
	for id, n := range nodes {
		if id[6] != 0 || id.sys() != s.sys && s.srVertex(lv, id) == nil {
			continue
		}
		for _, l := range n.srv6.usable() {
			if l.Algo < flexAlgoMin {
				continue
			}
			if a, ok := out[l.Prefix]; ok && a != l.Algo {
				out[l.Prefix] = 0
			} else {
				out[l.Prefix] = l.Algo
			}
		}
	}
	return out
}

// flexLocAgreed reports whether p is a locator of the algorithm wherever it is announced.
func (s *ISIS) flexLocAgreed(p netip.Prefix, algo uint8) bool {
	ok := true
	s.eachLevel(func(lv *isisLevel) {
		if a, has := lv.flexLocs[p]; has && a != algo {
			ok = false
		}
	})
	return ok
}

// flexLocRoutes are the routes to locators, for the RIB; locUnused then says for each
// locator without one why. A locator that is in the ordinary reachability too keeps that
// route: routers without SRv6 have no other (RFC 9352 section 5). One that is in several
// algorithms gets none, for the routers would not agree on it. merged are the ordinary
// routes.
func (s *ISIS) flexLocRoutes(merged map[netip.Prefix]*Route) map[netip.Prefix]*Route {
	s.locUnused = map[netip.Prefix]string{}
	found := map[netip.Prefix]*Route{}
	for _, n := range []int{2, 1} { // level 1 goes first unless it only has it from level 2
		lv := s.lv[n]
		if lv == nil {
			continue
		}
		for _, a := range lv.flex.active() {
			for p, r := range lv.flex.algos[a].locs {
				switch {
				case n == 1 && r.rank > 0 && found[p] != nil:
				case s.srv6Own(p):
					s.locUnused[p] = "it is a locator of this router"
				case !s.flexLocAgreed(p, a):
					s.locUnused[p] = "it is announced for several algorithms"
				case merged[p] != nil:
					s.locUnused[p] = "it is announced as an ordinary prefix too"
				default:
					x := &Route{Prefix: p, NextHop: r.paths[0].Addr, Ifindex: r.paths[0].Ifindex, Proto: "isis", Distance: s.distance(p), Metric: r.metric}
					if len(r.paths) > 1 {
						x.Alt = r.paths[1:]
					}
					found[p] = x
				}
			}
		}
	}
	return found
}

// FlexStatus is the state of the flexible algorithms for "show isis flex-algo", with the
// names of the routers. It works without segment routing with MPLS, whose status has the
// same otherwise (srPublish).
func (s *ISIS) FlexStatus() SRIGPStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := SRIGPStatus{Proto: "isis", Self: s.sys.String(), Ready: true}
	if s.flexOn() == nil {
		return g
	}
	names := map[string]bool{}
	s.eachLevel(func(lv *isisLevel) {
		g.Flex = append(g.Flex, s.flexLevelStatus(lv)...)
		for id := range lv.tree {
			if n := id.sys(); id[6] == 0 && !names[n.String()] {
				names[n.String()] = true
				g.Nodes = append(g.Nodes, srNode{ID: n.String(), Name: s.name(n)})
			}
		}
	})
	slices.SortFunc(g.Nodes, func(a, b srNode) int { return cmp.Compare(a.ID, b.ID) })
	return g
}

// addSRv6Flex adds the flexible algorithms of an IGP that runs them for SRv6 only.
func (st *SRStatus) addSRv6Flex(g SRIGPStatus) {
	i := slices.IndexFunc(st.IGPs, func(x SRIGPStatus) bool { return x.Proto == g.Proto })
	switch {
	case len(g.Flex) == 0:
	case i < 0:
		st.IGPs = append(st.IGPs, g)
	case len(st.IGPs[i].Flex) == 0:
		x := &st.IGPs[i]
		x.Flex = g.Flex
		if len(x.Nodes) == 0 {
			x.Self, x.Ready, x.Nodes = g.Self, g.Ready, g.Nodes
		}
	}
}

func (s *ISIS) flexLevelStatus(lv *isisLevel) []FlexAlgoStatus {
	out := lv.flex.status("level-"+string(rune('0'+lv.n)), s.sys.String(), &s.cfg.FlexAlgoIGP)
	for i := range out {
		for j := range out[i].Locators {
			out[i].Locators[j].Unused = s.locUnused[out[i].Locators[j].Prefix]
		}
	}
	return out
}

// srv6LocatorProblems says which locators of an algorithm IS-IS does not announce.
func (s *ISIS) srv6LocatorProblems() (out []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.srv6Locators() {
		if l.Algo == 0 {
			continue
		}
		s.eachLevel(func(lv *isisLevel) {
			if lv.flex.has(l.Algo) {
				return
			}
			why := fmt.Sprintf("router isis has no \"flex-algo %d\"", l.Algo)
			if slices.ContainsFunc(s.cfg.FlexAlgos, func(f FlexAlgoConfig) bool { return f.Algorithm == int(l.Algo) }) {
				why = "flexible algorithms do not run"
				if lv.flex != nil {
					why = lv.flex.algos[l.Algo].reason
				}
				if s.style == "narrow" {
					why = "metric-style narrow has no room for flexible algorithms"
				}
			}
			out = append(out, fmt.Sprintf("locator %s is not announced at level-%d: %s", l.Name, lv.n, why))
		})
	}
	return out
}
