package main

import (
	"encoding/binary"
	"maps"
	"math/bits"
	"net/netip"
	"sort"
	"time"
)

type isisNodeInfo struct {
	nbrs     map[isisNode]uint32
	prefixes map[netip.Prefix]reachInfo
	overload bool
	att      bool
	srv6     *isisSRv6Info // srv6_isis.go
	mt       isisMTInfo    // what it says about the IPv6 topology (isis_mt.go)
}

// parseNodes groups the live LSP fragments of a level per node and extracts
// adjacencies and prefixes (wide and narrow encodings).
func (s *ISIS) parseNodes(lv *isisLevel) map[isisNode]*isisNodeInfo {
	nodes := map[isisNode]*isisNodeInfo{}
	for id, l := range lv.lsdb {
		if l.remaining() == 0 {
			continue
		}
		var n isisNode
		copy(n[:], id[:7])
		ni := nodes[n]
		if ni == nil {
			ni = &isisNodeInfo{nbrs: map[isisNode]uint32{}, prefixes: map[netip.Prefix]reachInfo{}}
			nodes[n] = ni
		}
		if id[7] == 0 {
			if l.flags()&0x04 != 0 {
				ni.overload = true
			}
			if l.flags()&0x08 != 0 {
				ni.att = true
			}
		}
		addNbr := func(nb isisNode, m uint32) {
			if old, ok := ni.nbrs[nb]; !ok || m < old {
				ni.nbrs[nb] = m
			}
		}
		addPfx := func(p netip.Prefix, m uint32, down bool) {
			if m > isisMaxPathMetric {
				return
			}
			if old, ok := ni.prefixes[p]; !ok || m < old.metric {
				ni.prefixes[p] = reachInfo{m, down}
			}
		}
		if ni.srv6 == nil {
			ni.srv6 = &isisSRv6Info{}
		}
		ni.srv6.add(l.tlvs(), s.name) // srv6_isis.go
		for _, t := range l.tlvs() {
			switch t.t {
			case tlvMTs, tlvMTISReach, tlvMTIPv6Reach:
				ni.mt.read(t, id[7] == 0) // isis_mt.go
			case tlvExtISReach:
				for v := t.v; len(v) >= 11; {
					m := uint32(v[7])<<16 | uint32(v[8])<<8 | uint32(v[9])
					sub := int(v[10])
					addNbr(isisNode(v[0:7]), m)
					if len(v) < 11+sub {
						break
					}
					v = v[11+sub:]
				}
			case tlvISReachOld:
				if len(t.v) < 1 {
					continue
				}
				for v := t.v[1:]; len(v) >= 11; v = v[11:] {
					if v[0]&0x80 == 0 {
						addNbr(isisNode(v[4:11]), uint32(v[0]&0x3f))
					}
				}
			case tlvIPIntReach, tlvIPExtReach:
				for v := t.v; len(v) >= 12; v = v[12:] {
					ones := bits.OnesCount32(binary.BigEndian.Uint32(v[8:12]))
					if bits.LeadingZeros32(^binary.BigEndian.Uint32(v[8:12])) != ones {
						continue // non-contiguous mask
					}
					p := netip.PrefixFrom(netip.AddrFrom4([4]byte(v[4:8])), ones).Masked()
					addPfx(p, uint32(v[0]&0x3f), v[0]&0x80 != 0)
				}
			case tlvExtIPReach:
				for v := t.v; len(v) >= 5; {
					m := binary.BigEndian.Uint32(v[0:4])
					ctl := v[4]
					nbits := int(ctl & 0x3f)
					nb := (nbits + 7) / 8
					if nbits > 32 || len(v) < 5+nb {
						break
					}
					var a [4]byte
					copy(a[:], v[5:5+nb])
					addPfx(netip.PrefixFrom(netip.AddrFrom4(a), nbits).Masked(), m, ctl&0x80 != 0)
					off := 5 + nb
					if ctl&0x40 != 0 && len(v) > off {
						off += 1 + int(v[off])
					}
					if len(v) < off {
						break
					}
					v = v[off:]
				}
			case tlvIPv6Reach:
				for v := t.v; len(v) >= 6; {
					m := binary.BigEndian.Uint32(v[0:4])
					flags, nbits := v[4], int(v[5])
					nb := (nbits + 7) / 8
					if nbits > 128 || len(v) < 6+nb {
						break
					}
					var a [16]byte
					copy(a[:], v[6:6+nb])
					addPfx(netip.PrefixFrom(netip.AddrFrom16(a), nbits).Masked(), m, flags&0x80 != 0)
					off := 6 + nb
					if flags&0x20 != 0 && len(v) > off {
						off += 1 + int(v[off])
					}
					if len(v) < off {
						break
					}
					v = v[off:]
				}
			}
		}
	}
	return nodes
}

// lanCircuit finds the circuit on which we are a member of the LAN with this pseudonode.
func (s *ISIS) lanCircuit(level int, pn isisNode) *isisCircuit {
	for _, c := range s.circuits {
		if c.lan && c.hasLevel(level) && c.ls[level].lanID == [7]byte(pn) && len(c.upAdjs(level)) > 0 {
			return c
		}
	}
	return nil
}

func (s *ISIS) nhVia(a *isisAdj, c *isisCircuit) isisNH {
	nh := isisNH{ifx: c.ifc.Index, ifname: c.ifc.Name}
	if len(a.ipv4) > 0 {
		nh.v4 = a.ipv4[0]
	}
	if len(a.ipv6) > 0 {
		nh.v6 = a.ipv6[0]
	}
	return nh
}

func mergeNHs(dst []isisNH, src []isisNH) []isisNH {
	for _, n := range src {
		dup := false
		for _, d := range dst {
			if d.v4 == n.v4 && d.v6 == n.v6 && d.ifx == n.ifx && d.circ == n.circ {
				dup = true
			}
		}
		if !dup {
			dst = append(dst, n)
		}
	}
	return dst
}

func (s *ISIS) maxPaths() int {
	if s.cfg.MaxPaths > 0 {
		return s.cfg.MaxPaths
	}
	return 8
}

func (s *ISIS) spf(lv *isisLevel) {
	lv.spfAt = timeNow()
	lv.spfRuns++
	lv.auto = nil
	lv.lfa = nil // each topology adds its alternates
	nodes := s.parseNodes(lv)
	s.srv6Learn(lv, nodes) // srv6_isis.go
	res := s.spfTree(lv, s.topoView(nodes, 0), 0)
	lv.tree6 = nil
	var res6 isisSPFResult
	if s.multiTopology() { // IPv6 has its own tree (isis_mt.go)
		res6 = s.spfTree(lv, s.topoView(nodes, mtIPv6), mtIPv6)
		res.merge(res6)
		lv.tree6 = res6.tree
	}
	oldLeak, oldRoutes := lv.leakUp, lv.routes
	lv.routes, lv.down, lv.tree, lv.leakUp = res.routes, res.down, res.tree, res.leak
	if lv.n == 1 {
		lv.attached = res.attached
		if !equalLeak(oldLeak, res.leak) && s.lv[2] != nil {
			s.lv[2].dirty = true
		}
	}
	if lv.n == 2 {
		att, att6 := s.l2Attached(), s.attachedIn(lv.tree6)
		if (att != lv.attached || att6 != lv.attached6) && s.lv[1] != nil {
			s.lv[1].dirty = true
		}
		lv.attached, lv.attached6 = att, att6
		if s.cfg.LeakL2L1 && s.lv[1] != nil && !sameRoutes(oldRoutes, res.routes) {
			s.lv[1].dirty = true
		}
	}
	s.srLevel(lv)                                                   // sr_isis.go
	s.flexLevel(lv)                                                 // flexalgo_isis.go
	s.fastReroute(lv, 0, res.nodes, res.tree, res.ends, res.routes) // igp_lfa_proto.go: TI-LFA needs the SIDs
	if res6.tree != nil {
		s.fastReroute(lv, mtIPv6, res6.nodes, res6.tree, res6.ends, res.routes)
	}
	s.teAutoLevel(lv, res.nodes, res.tree, res.ends, res.routes) // te_auto.go: over the repair paths
}

// isisSPFResult is what one topology's shortest path tree gives.
type isisSPFResult struct {
	nodes    map[isisNode]*isisNodeInfo
	tree     map[isisNode]*isisVertex
	ends     map[netip.Prefix]lfaEnds
	routes   map[netip.Prefix]*Route
	down     map[netip.Prefix]bool
	leak     map[netip.Prefix]uint32
	attached bool // Level 1: a reachable router has the attached bit
}

// spfTree computes the shortest path tree over nodes, the view of topology mt, and the
// routes that follow from it.
func (s *ISIS) spfTree(lv *isisLevel, nodes map[isisNode]*isisNodeInfo, mt uint16) (res isisSPFResult) {
	root := nodeOf(s.sys, 0)
	routes := map[netip.Prefix]*Route{}
	down := map[netip.Prefix]bool{}
	leak := map[netip.Prefix]uint32{}
	tree := map[isisNode]*isisVertex{}
	defer func() {
		res.tree, res.routes, res.down, res.leak = tree, routes, down, leak
	}()
	if nodes[root] == nil {
		return
	}
	tree[root] = &isisVertex{}
	for {
		var u isisNode
		var uv *isisVertex
		for n, v := range tree {
			if !v.done && (uv == nil || v.dist < uv.dist || (v.dist == uv.dist && nodeBefore(n, u))) {
				u, uv = n, v
			}
		}
		if uv == nil {
			break
		}
		uv.done = true
		ni := nodes[u]
		if ni == nil || (ni.overload && u != root) {
			continue
		}
		for nb, m := range ni.nbrs {
			nn := nodes[nb]
			if nn == nil || m == isisMaxLinkMetric {
				continue
			}
			if _, back := nn.nbrs[u]; !back {
				continue // two-way check
			}
			d := isisPathMetric(uv.dist, m)
			w := tree[nb]
			if w != nil && (w.done || d > w.dist) {
				continue
			}
			var nhs []isisNH
			switch {
			case u == root && nb[6] == 0:
				// point-to-point neighbor: every circuit at the cheapest cost
				for _, c := range s.circuits {
					if c.lan || !c.hasLevel(lv.n) || s.topoMetric(c, mt) != m {
						continue
					}
					for _, a := range c.topoAdjs(lv.n, mt) {
						if nodeOf(a.sys, 0) == nb {
							nhs = append(nhs, s.nhVia(a, c))
						}
					}
				}
			case u == root:
				// pseudonode of a LAN we are on: the next hop is chosen per member
				if c := s.lanCircuit(lv.n, nb); c != nil {
					nhs = []isisNH{{ifx: c.ifc.Index, ifname: c.ifc.Name, circ: c}}
				}
			case u[6] != 0 && len(uv.nhs) == 1 && uv.nhs[0].circ != nil:
				if nb == root {
					continue
				}
				c := uv.nhs[0].circ
				for _, a := range c.topoAdjs(lv.n, mt) {
					if nodeOf(a.sys, 0) == nb {
						nhs = []isisNH{s.nhVia(a, c)}
					}
				}
			default:
				nhs = uv.nhs
			}
			if len(nhs) == 0 {
				continue
			}
			if w != nil && d == w.dist {
				w.nhs = mergeNHs(w.nhs, nhs) // equal-cost path
				continue
			}
			tree[nb] = &isisVertex{dist: d, nhs: append([]isisNH(nil), nhs...), parent: u}
		}
	}
	type cand struct {
		ri    reachInfo
		paths []PathNH
		lfa   lfaEnds // igp_lfa_proto.go
	}
	cands := map[netip.Prefix]*cand{}
	for n, v := range tree {
		if n == root || !v.done || n[6] != 0 {
			continue
		}
		for p, ri := range nodes[n].prefixes {
			var paths []PathNH
			for _, nh := range v.nhs {
				a := nh.v4
				if p.Addr().Is6() {
					a = nh.v6
				}
				if a.IsValid() {
					paths = append(paths, PathNH{Addr: a, Ifindex: nh.ifx})
				}
			}
			if len(paths) == 0 {
				continue
			}
			cost := isisPathMetric(v.dist, ri.metric)
			o := cands[p]
			switch {
			case o == nil || (o.ri.down && !ri.down) || (o.ri.down == ri.down && cost < o.ri.metric):
				cands[p] = &cand{reachInfo{cost, ri.down}, paths, endAt(n, ri.metric)}
			case o.ri.down == ri.down && cost == o.ri.metric:
				o.lfa.join(endAt(n, ri.metric))
				for _, x := range paths {
					if !slicesContainsPath(o.paths, x) {
						o.paths = append(o.paths, x)
					}
				}
			}
		}
	}
	ends := map[netip.Prefix]lfaEnds{}
	for p, cd := range cands {
		ends[p] = cd.lfa
		sort.Slice(cd.paths, func(a, b int) bool {
			if cd.paths[a].Ifindex != cd.paths[b].Ifindex {
				return cd.paths[a].Ifindex < cd.paths[b].Ifindex
			}
			return cd.paths[a].Addr.Less(cd.paths[b].Addr)
		})
		if len(cd.paths) > s.maxPaths() {
			cd.paths = cd.paths[:s.maxPaths()]
		}
		routes[p] = &Route{Prefix: p, NextHop: cd.paths[0].Addr, Ifindex: cd.paths[0].Ifindex, Proto: "isis",
			Distance: s.distance(p), Metric: cd.ri.metric}
		if len(cd.paths) > 1 {
			routes[p].Alt = cd.paths[1:]
		}
		down[p] = cd.ri.down
		if !cd.ri.down {
			leak[p] = cd.ri.metric
		}
	}
	// Level-1 default route towards the closest attached Level-1/Level-2 router(s)
	if lv.n == 1 {
		var best []*isisVertex
		var at lfaEnds
		for n, v := range tree {
			if n == root || !v.done || n[6] != 0 || !nodes[n].att {
				continue
			}
			res.attached = true
			switch {
			case len(best) == 0 || v.dist < best[0].dist:
				best, at = []*isisVertex{v}, endAt(n, 0)
			case v.dist == best[0].dist:
				best = append(best, v)
				at.join(endAt(n, 0))
			}
		}
		if len(best) > 0 && s.rmask&2 == 0 && !s.cfg.IgnoreAttached {
			for _, p := range s.topoDefaults(mt) {
				var paths []PathNH
				for _, v := range best {
					for _, nh := range v.nhs {
						a := nh.v4
						if p.Addr().Is6() {
							a = nh.v6
						}
						if a.IsValid() && !slicesContainsPath(paths, PathNH{Addr: a, Ifindex: nh.ifx}) {
							paths = append(paths, PathNH{Addr: a, Ifindex: nh.ifx})
						}
					}
				}
				if _, have := routes[p]; have || len(paths) == 0 {
					continue
				}
				if len(paths) > s.maxPaths() {
					paths = paths[:s.maxPaths()]
				}
				routes[p] = &Route{Prefix: p, NextHop: paths[0].Addr, Ifindex: paths[0].Ifindex, Proto: "isis", Distance: s.distance(p), Metric: best[0].dist}
				if len(paths) > 1 {
					routes[p].Alt = paths[1:]
				}
				down[p], ends[p] = true, at
			}
		}
	}
	res.nodes, res.ends = nodes, ends
	return res
}

func slicesContainsPath(ps []PathNH, x PathNH) bool {
	for _, p := range ps {
		if p.Addr == x.Addr && p.Ifindex == x.Ifindex {
			return true
		}
	}
	return false
}

func lessNode(a, b isisNode) bool { return string(a[:]) < string(b[:]) }

func equalLeak(a, b map[netip.Prefix]uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for p, m := range a {
		if o, ok := b[p]; !ok || o != m {
			return false
		}
	}
	return true
}

func sameRoutes(a, b map[netip.Prefix]*Route) bool {
	if len(a) != len(b) {
		return false
	}
	for p, r := range a {
		if o, ok := b[p]; !ok || o.Metric != r.Metric {
			return false
		}
	}
	return true
}

// installRoutes merges the Level-1 and Level-2 results into the main RIB.
// A Level-1 route wins over a Level-2 route to the same prefix, unless it only
// exists because it was leaked down from Level 2.
func (s *ISIS) installRoutes() {
	merged := map[netip.Prefix]*Route{}
	if l2 := s.lv[2]; l2 != nil {
		for p, r := range l2.routes {
			merged[p] = r
		}
	}
	if l1 := s.lv[1]; l1 != nil {
		for p, r := range l1.routes {
			if _, ok := merged[p]; ok && l1.down[p] {
				continue
			}
			merged[p] = r
		}
	}
	locators := s.flexLocRoutes(merged) // srv6_flex.go
	s.tePublish()                       // te_isis.go
	routes := maps.Clone(merged)
	s.hold.keep(s.cfg.FastReroute.hold(), s.mrib.failures(), s.installed, routes, func(_ netip.Prefix, r *Route) uint32 { return r.Metric }, time.Now()) // igp_microloop.go
	s.installed = maps.Clone(routes)
	s.srPublish(merged, routes) // before the RIB asks for labels (sr_isis.go)
	s.summaryDiscards(routes)   // isis_summary.go
	for n := 1; n <= 2; n++ {   // the same routes through tunnels (te_auto.go)
		if lv := s.lv[n]; lv != nil {
			for p, r := range lv.auto {
				if merged[p] == lv.routes[p] && merged[p] != nil {
					routes[p] = r.teOver(routes[p])
				}
			}
		}
	}
	// last: they are no ordinary prefixes to the others above, and no failure of a link gives
	// them a repair path or a wait, which would leave the algorithm's paths
	for p, r := range locators {
		if routes[p] == nil {
			routes[p] = r
		}
	}
	s.mrib.Replace("isis", routes)
}

func sortedPrefixes(m map[netip.Prefix]*Route) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(m))
	for p := range m {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(a, b int) bool { return prefixLess(ps[a], ps[b]) })
	return ps
}
