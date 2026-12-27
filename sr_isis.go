package main

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
)

// Segment routing in IS-IS (RFC 8667): what this router adds to its LSPs, and what it
// reads from the others' LSPs for the SR manager (sr.go). The hooks in isis.go,
// isis_lsp.go and isis_spf.go are the calls to the functions below. The first three
// collect sub-TLVs for one place of the LSP each; another data plane of segment routing
// adds its own there.

// capabilityTLVs are the Router Capability TLVs of our LSPs (fragment 0).
func (s *ISIS) capabilityTLVs(lv *isisLevel) [][]byte {
	subs := s.srCapSubTLVs(lv)
	for _, x := range s.srv6Caps(lv) { // srv6_isis.go
		// both data planes name the algorithms, which may be said once (RFC 8667 3.2)
		if !slices.ContainsFunc(subs, func(o []byte) bool { return o[0] == x[0] }) {
			subs = append(subs, x)
		}
	}
	subs = append(subs, s.flexDefSubTLVs()...) // flexalgo_isis.go
	if len(subs) == 0 || !s.routerID.Is4() {
		return nil
	}
	return s.packCaps(subs)
}

// adjSubTLVs are the sub-TLVs of the extended IS reachability entry for adjs: the one
// neighbor of a point-to-point circuit, or every neighbor on a LAN. mt is the topology the
// entry belongs to: 0 (TLV 22) or mtIPv6 (TLV 222).
func (s *ISIS) adjSubTLVs(level int, c *isisCircuit, adjs []*isisAdj, mt uint16) [][]byte {
	// traffic engineering first: when the entry is split its attributes stay together (te_isis.go)
	out := s.teSubTLVs(level, c, adjs, mt)
	for _, x := range s.flexLinkSubTLVs(c, adjs) { // flexalgo_isis.go
		// both name the link by its addresses, which an entry has once
		if !slices.ContainsFunc(out, func(y []byte) bool { return y[0] == x[0] }) {
			out = append(out, x)
		}
	}
	out = append(out, s.srAdjSubTLVs(c, adjs, mt)...)
	for _, a := range adjs {
		out = append(out, s.srv6EndX(level, c, a, mt)...) // srv6_isis.go
	}
	return out
}

// prefixSubTLVs are the sub-TLVs of a prefix we advertise at level lv.
func (s *ISIS) prefixSubTLVs(lv *isisLevel, p netip.Prefix, ri reachInfo) []byte {
	if s.srOn() == nil {
		return nil
	}
	out := append(s.srPrefixAttr(lv, p), s.srPrefixSubTLVs(lv, p)...)
	room := 255 - 1 - 5 - (p.Bits()+7)/8 // of an entry that has a TLV to itself
	if p.Addr().Is6() {
		room -= 3 // its longer header, and the topology of TLV 237
	}
	return append(out, s.flexPrefixSubTLVs(lv, p, ri, room-len(out))...) // flexalgo_isis.go
}

// Prefix attribute flags (RFC 7794).
const (
	isisAttrX = 0x80 // redistributed
	isisAttrR = 0x40 // passed on from the other level
	isisAttrN = 0x20 // names one router
)

// srPrefixAttr says where a prefix comes from: a neighbor pops the label of a mapping
// server's SID only when the prefix is known to be the next router's own.
func (s *ISIS) srPrefixAttr(lv *isisLevel, p netip.Prefix) []byte {
	f := byte(isisAttrR)
	if _, ok := s.redist[p]; ok {
		f = isisAttrX
	}
	for _, c := range s.circuits {
		if c.ifc.Prefix == p || slices.Contains(c.ifc.secondaryNets(), p) ||
			slices.ContainsFunc(c.ifc.Addr6, func(a netip.Prefix) bool { return a.Masked() == p }) {
			f = 0
			if p.IsSingleIP() && !c.cfg.NoNodeSID {
				f = isisAttrN
			}
			break
		}
	}
	return []byte{isisSubPfxAttr, 1, f}
}

// appendISReach appends the entry for a neighbor, repeated when its sub-TLVs do not fit
// one (RFC 8667 2.2.2 allows the same adjacency in several TLVs).
func appendISReach(ents [][]byte, n [7]byte, m uint32, subs [][]byte) [][]byte {
	var cur []byte
	flush := func() {
		e := append(append([]byte(nil), n[:]...), byte(m>>16), byte(m>>8), byte(m), byte(len(cur)))
		ents = append(ents, append(e, cur...))
		cur = nil
	}
	for _, s := range subs {
		if len(cur)+len(s) > isisMaxSubTLVs && len(cur) > 0 {
			flush()
			for _, x := range subs { // the link's attributes are for every entry
				if repeatedSub(x) { // flexalgo_isis.go
					cur = append(cur, x...)
				}
			}
		}
		cur = append(cur, s...)
	}
	flush()
	return ents
}

// withPrefixSubs adds sub-TLVs to a prefix reachability entry made by appendIPReach or
// appendIPv6Reach.
func withPrefixSubs(e []byte, v6 bool, subs []byte) []byte {
	if len(subs) == 0 || len(e)+1+len(subs) > 255 {
		return e
	}
	if v6 {
		e[4] |= 0x20
	} else {
		e[4] |= 0x40
	}
	return append(append(e, byte(len(subs))), subs...)
}

// ---------------------------------------------------------------- origination

// srOn returns the parameters while this instance runs segment routing. Narrow metrics
// have no room for SIDs.
func (s *ISIS) srOn() *srParams {
	if !s.cfg.SR.on() || s.vrf != "" || s.style == "narrow" {
		return nil
	}
	return s.sr.current()
}

func (s *ISIS) srCapSubTLVs(lv *isisLevel) [][]byte {
	ps := s.srOn()
	if ps == nil {
		return nil
	}
	out := [][]byte{isisSRCap([]SRBlock{ps.Global}), appendTLV(nil, isisSubSRAlgo, append([]byte{0}, lv.flex.active()...))}
	if ps.HasLocal {
		out = append(out, isisSRLB(ps.Local))
	}
	return out
}

// srAdjs lists the adjacency SIDs of an adjacency: one per address family.
func (s *ISIS) srAdjs(c *isisCircuit, a *isisAdj) (out []srOwnAdj, keys []srAdjKey) {
	add := func(nh netip.Addr, v6 bool) {
		k := srAdjKey{"isis", c.ifc.Index, a.sys.String(), v6}
		if l, ok := s.sr.adjLabel(k); ok {
			out = append(out, srOwnAdj{Label: l, Node: a.sys.String(), NextHop: nh, Ifindex: c.ifc.Index, Iface: c.ifc.Name})
			keys = append(keys, k)
		}
	}
	if len(a.ipv4) > 0 {
		add(a.ipv4[0], false)
	}
	if len(a.ipv6) > 0 && (!s.multiTopology() || a.mt6 && c.v6()) { // or no link of the IPv6 topology
		add(a.ipv6[0], true)
	}
	return out, keys
}

// srAdjSubTLVs: with multi-topology the SIDs for IPv6 are in the IPv6 topology's entry;
// in transition they are in both, for the routers that read only one.
func (s *ISIS) srAdjSubTLVs(c *isisCircuit, adjs []*isisAdj, mt uint16) [][]byte {
	if s.srOn() == nil {
		return nil
	}
	var out [][]byte
	for _, a := range adjs {
		sids, _ := s.srAdjs(c, a)
		for _, x := range sids {
			if v6 := x.NextHop.Is6(); !v6 && mt == mtIPv6 || v6 && mt == 0 && s.multiTopology() {
				continue
			}
			out = append(out, isisAdjSID(srAdjSID{V6: x.NextHop.Is6(), Label: x.Label, Nbr: a.sys, LAN: c.lan}))
		}
	}
	return out
}

// srLocal returns the SID of a prefix attached to this router: the configured index,
// if the prefix is one of our addresses' or a redistributed connected one.
func (s *ISIS) srLocal(ps *srParams, p netip.Prefix) (srPrefixSID, bool) {
	i, ok := ps.connected(p)
	if !ok {
		return srPrefixSID{}, false
	}
	sid := srPrefixSID{Index: i, Node: p.IsSingleIP()}
	if ps.ExplicitNull[famIndex(p.Addr().Is6())] {
		sid.NoPHP, sid.ExplNull = true, true
	}
	for _, c := range s.circuits {
		if c.ifc.Prefix == p || slices.Contains(c.ifc.secondaryNets(), p) ||
			slices.ContainsFunc(c.ifc.Addr6, func(a netip.Prefix) bool { return a.Masked() == p }) {
			sid.Node = sid.Node && !c.cfg.NoNodeSID
			return sid, true
		}
	}
	if r, ok := s.redist[p]; ok && r.Proto == "connected" {
		sid.Readv = true
		return sid, true
	}
	return srPrefixSID{}, false
}

func (s *ISIS) srPrefixSubTLVs(lv *isisLevel, p netip.Prefix) []byte {
	ps := s.srOn()
	if ps == nil {
		return nil
	}
	if sid, ok := s.srLocal(ps, p); ok {
		return isisPrefixSID(sid)
	}
	// a prefix passed on from the other level keeps its SID. The penultimate router must
	// not pop: the packet has another hop to go (RFC 8667 2.1.2)
	if o := s.lv[3-lv.n]; o != nil && o.sr != nil {
		if a, ok := o.sr.best[p]; ok {
			sid := a.srPrefixSID
			sid.Readv, sid.NoPHP, sid.ExplNull = true, true, false
			return isisPrefixSID(sid)
		}
	}
	return nil
}

// srBindingTLVs are our mapping server entries.
func (s *ISIS) srBindingTLVs() [][]byte {
	ps := s.srOn()
	if ps == nil || !s.cfg.SR.AdvertiseMap {
		return nil
	}
	var out [][]byte
	for _, m := range ps.Mapping {
		out = append(out, isisBinding(m))
	}
	return out
}

// ---------------------------------------------------------------- reading the LSDB

// isisSRNode is what one router's LSPs of a level say.
type isisSRNode struct {
	info  isisSRInfo
	links []srLink
	sids  map[netip.Prefix][]srPrefixSID
	reach map[netip.Prefix]reachInfo
	maps  []srMapping
	owns  map[netip.Prefix]bool // the prefix attributes say: attached to the node itself
}

// isisSRLevel is the segment routing part of a level, renewed by every SPF run.
type isisSRLevel struct {
	nodes map[sysID]*isisSRNode
	lans  map[isisNode][]srLink
	best  map[netip.Prefix]srAdvert // per prefix the SID along the shortest path
}

// srTLV says how a TLV counts for this router's topologies (RFC 5120): those of the IPv6
// topology come back as the ordinary TLV they extend, with the topology.
func (s *ISIS) srTLV(t tlv) (tlv, uint16, bool) {
	switch t.t {
	case tlvIPv6Reach:
		return t, 0, !s.multiTopology()
	case tlvMTISReach, tlvMTIPv6Reach:
		if !s.mtOn() || len(t.v) < 2 || !hasMT(t.v[:2], mtIPv6) {
			return t, 0, false
		}
		if t.t == tlvMTISReach {
			return tlv{tlvExtISReach, t.v[2:]}, mtIPv6, true
		}
		return tlv{tlvIPv6Reach, t.v[2:]}, mtIPv6, true
	}
	return t, 0, true
}

// srTree is the shortest path tree for a family.
func (s *ISIS) srTree(lv *isisLevel, v6 bool) map[isisNode]*isisVertex {
	if v6 && s.multiTopology() {
		return lv.tree6
	}
	return lv.tree
}

// srVertex is a node in the trees: with multi-topology it may be in the IPv6 one only.
func (s *ISIS) srVertex(lv *isisLevel, n isisNode) *isisVertex {
	for _, tree := range []map[isisNode]*isisVertex{lv.tree, lv.tree6} {
		if v := tree[n]; v != nil && v.done {
			return v
		}
	}
	return nil
}

// read collects a node's TLVs, mt being the topology of links. The LSPs come from the
// network: every length is checked.
func (n *isisSRNode) read(t tlv, mt uint16) {
	defer recoverInput("isis segment routing", nil)
	v := t.v
	switch t.t {
	case tlvRouterCap:
		i, err := decodeISISRouterCap(v)
		if err != nil {
			return
		}
		if i.HasSRGB && !n.info.HasSRGB {
			n.info.HasSRGB, n.info.SRGB = true, i.SRGB
		}
		if n.info.SRLB == nil {
			n.info.SRLB = i.SRLB
		}
		if n.info.Algos == nil {
			n.info.Algos = i.Algos
		}
		if n.info.Pref == nil {
			n.info.Pref = i.Pref
		}
		if !n.info.RouterID.IsValid() {
			n.info.RouterID = i.RouterID
		}
	case tlvSRBinding:
		if m, ok := decodeISISBinding(v); ok {
			n.maps = append(n.maps, m)
		}
	case tlvExtISReach:
		for len(v) >= 11 && len(v) >= 11+int(v[10]) {
			l := srLink{To: isisNodeName(isisNode(v[:7])), Metric: srGet3(v[7:]), Topology: mt}
			for _, x := range parseTLVs(v[11 : 11+int(v[10])]) {
				if x.t == isisSubAdjSID || x.t == isisSubLANAdj {
					if a, ok := decodeISISAdjSID(x.t, x.v); ok {
						l.Labels, l.sids = append(l.Labels, a.Label), append(l.sids, a)
					}
				}
				// the neighbor's address (RFC 5305 section 3.3, RFC 6119 section 4.3)
				if a, ok := netip.AddrFromSlice(x.v); ok && (x.t == 8 && a.Is4() || x.t == 13 && a.Is6()) && !l.Remote.IsValid() {
					l.Remote = a
				}
			}
			n.links = append(n.links, l)
			v = v[11+int(v[10]):]
		}
	case tlvExtIPReach, tlvIPv6Reach:
		for {
			p, ri, subs, rest, ok := nextPrefixReach(v, t.t == tlvIPv6Reach)
			if !ok {
				return
			}
			v = rest
			if ri.metric > isisMaxPathMetric {
				continue
			}
			if old, have := n.reach[p]; !have || ri.metric < old.metric {
				n.reach[p] = ri
			}
			for _, x := range parseTLVs(subs) {
				if x.t == isisSubPfxAttr && len(x.v) > 0 && x.v[0]&(isisAttrX|isisAttrR) == 0 {
					if n.owns == nil {
						n.owns = map[netip.Prefix]bool{}
					}
					n.owns[p] = true
				}
				if x.t != isisSubPfxSID {
					continue
				}
				if sid, ok := decodeISISPrefixSID(x.v); ok && !slices.Contains(n.sids[p], sid) {
					n.sids[p] = append(n.sids[p], sid)
				}
			}
		}
	}
}

// isisNodeName is a node as srLink.To names it: the system ID, with the pseudonode's
// number for a LAN.
func isisNodeName(n isisNode) string {
	if n[6] == 0 {
		return n.sys().String()
	}
	return n.String()
}

// nextPrefixReach reads one entry of an extended IPv4 or an IPv6 reachability TLV with
// its sub-TLVs.
func nextPrefixReach(v []byte, v6 bool) (p netip.Prefix, ri reachInfo, subs, rest []byte, ok bool) {
	head, size := 5, 4
	if v6 {
		head, size = 6, 16
	}
	if len(v) < head {
		return
	}
	ri = reachInfo{metric: binary.BigEndian.Uint32(v), down: v[4]&0x80 != 0}
	n, has := int(v[4]&0x3f), v[4]&0x40 != 0
	if v6 {
		n, has = int(v[5]), v[4]&0x20 != 0
	}
	nb := (n + 7) / 8
	if n > 8*size || len(v) < head+nb {
		return
	}
	a := make([]byte, size)
	copy(a, v[head:head+nb])
	addr, _ := netip.AddrFromSlice(a)
	p = netip.PrefixFrom(addr, n).Masked()
	v = v[head+nb:]
	if has {
		if len(v) < 1 || len(v) < 1+int(v[0]) {
			return
		}
		subs, v = v[1:1+int(v[0])], v[1+int(v[0]):]
	}
	return p, ri, subs, v, true
}

func (s *ISIS) srRead(n *isisSRNode, l *isisLSP) {
	for _, t := range l.tlvs() {
		if x, mt, ok := s.srTLV(t); ok {
			n.read(x, mt)
		}
	}
}

// tiTopo gives TI-LFA (igp_tilfa.go) the SIDs of a level's routers in one topology.
func (s *ISIS) tiTopo(lv *isisLevel, a *lfaArea, mt uint16) *tiTopo {
	if lv.sr == nil || !s.sr.pushes() {
		return nil
	}
	t := newTITopo(len(a.idx))
	byID := map[string]int{}
	for k, i := range a.idx {
		n := k.(isisNode)
		t.ids[i], t.lan[i] = isisNodeName(n), n[6] != 0
		byID[t.ids[i]] = i
	}
	sids := [2]*tiSIDs{newTISIDs(), newTISIDs()}
	for k, i := range a.idx {
		r := lv.sr.nodes[k.(isisNode).sys()]
		if t.lan[i] || r == nil {
			continue
		}
		t.srgb[i] = r.info.SRGB
		for _, l := range r.links {
			to, ok := byID[l.To]
			if !ok || l.Topology != mt {
				continue
			}
			for _, x := range l.sids {
				ad := tiAdj{to: to, lan: -1, cost: l.Metric, label: x.Label, v6: x.V6, backup: x.Backup}
				if t.lan[to] {
					if ad.lan = to; !x.LAN {
						continue
					}
					if ad.to, ok = byID[x.Nbr.String()]; !ok {
						continue
					}
				}
				t.adjs[i] = append(t.adjs[i], ad)
			}
		}
		for p, l := range r.sids {
			v6 := p.Addr().Is6()
			if j := slices.IndexFunc(l, func(x srPrefixSID) bool { return x.Algo == 0 && !x.Absolute }); j >= 0 && v6 == (mt == mtIPv6) || j >= 0 && !s.multiTopology() {
				sids[famIndex(v6)].add(i, p.String(), l[j].Index, l[j].Node && !l[j].Readv && p.IsSingleIP())
			}
		}
	}
	for f := range sids {
		sids[f].into(t.sid[f])
	}
	return t
}

// srLevel reads the level's LSPs after an SPF run and picks the SID of each prefix. A
// change of what is passed on to the other level originates that level's LSP again.
func (s *ISIS) srLevel(lv *isisLevel) {
	old := lv.sr
	lv.sr = nil
	if s.srOn() != nil {
		lv.sr = &isisSRLevel{nodes: map[sysID]*isisSRNode{}, lans: map[isisNode][]srLink{}, best: map[netip.Prefix]srAdvert{}}
		for _, id := range s.sortedIDs(lv) { // the lowest fragment's advertisement counts
			l := lv.lsdb[id]
			if l.remaining() == 0 {
				continue
			}
			if id[6] != 0 { // a LAN: only who is on it
				n := &isisSRNode{sids: map[netip.Prefix][]srPrefixSID{}, reach: map[netip.Prefix]reachInfo{}}
				s.srRead(n, l)
				k := isisNode(id[:7])
				lv.sr.lans[k] = append(lv.sr.lans[k], n.links...)
				continue
			}
			n := lv.sr.nodes[sysOfLSP(id)]
			if n == nil {
				n = &isisSRNode{sids: map[netip.Prefix][]srPrefixSID{}, reach: map[netip.Prefix]reachInfo{}}
				lv.sr.nodes[sysOfLSP(id)] = n
			}
			s.srRead(n, l)
		}
		for p := range lv.routes {
			for _, a := range s.srAdverts(lv, p) {
				if b, ok := lv.sr.best[p]; !a.Absolute && a.Algo == 0 && (!ok || cmp.Or(cmp.Compare(a.Cost, b.Cost), cmp.Compare(a.Index, b.Index)) < 0) {
					lv.sr.best[p] = a
				}
			}
		}
	}
	if o := s.lv[3-lv.n]; o != nil && (lv.n == 1 || s.cfg.LeakL2L1) && !sameSIDs(old, lv.sr) {
		o.dirty = true
	}
}

func sameSIDs(a, b *isisSRLevel) bool {
	if a == nil || b == nil {
		return a == b
	}
	if len(a.best) != len(b.best) {
		return false
	}
	for p, x := range a.best {
		if y, ok := b.best[p]; !ok || x.srPrefixSID != y.srPrefixSID {
			return false
		}
	}
	return true
}

// srAdverts lists the SIDs reachable nodes of a level advertise for p.
func (s *ISIS) srAdverts(lv *isisLevel, p netip.Prefix) []srAdvert {
	var out []srAdvert
	for id, n := range lv.sr.nodes {
		sids := n.sids[p]
		v := s.srTree(lv, p.Addr().Is6())[nodeOf(id, 0)]
		if len(sids) == 0 || id == s.sys || v == nil || !v.done {
			continue
		}
		// several SIDs for one prefix and algorithm by one router: the first one counts
		i := slices.IndexFunc(sids, func(x srPrefixSID) bool { return x.Algo == 0 && !x.Absolute })
		if i >= 0 {
			out = append(out, srAdvert{srPrefixSID: sids[i], Node: id.String(), Cost: isisPathMetric(v.dist, n.reach[p].metric)})
		}
	}
	slices.SortFunc(out, func(a, b srAdvert) int { return cmp.Compare(a.Node, b.Node) })
	return out
}

// ---------------------------------------------------------------- the view

// srPublish hands the SR manager what this instance knows, before the routes go to the
// RIB: routes. merged are the same but for those that wait on their repair path
// (igp_microloop.go); it tells the level a prefix belongs to.
func (s *ISIS) srPublish(merged, routes map[netip.Prefix]*Route) {
	if s.sr == nil {
		return
	}
	ps := s.srOn()
	if ps == nil {
		if s.cfg.SR.on() && s.style == "narrow" && s.sr.current() != nil {
			s.sr.publish("isis", &srView{Proto: "isis", Distance: distISIS, Self: s.sys.String(),
				Problem: "metric-style narrow has no room for SIDs: use wide or transition"}, nil)
			return
		}
		s.sr.publish("isis", nil, nil)
		return
	}
	v := &srView{Proto: "isis", Distance: distISIS, Self: s.sys.String(), Nodes: map[string]*srNode{},
		NbrNode: map[netip.Addr]string{}, Prefixes: map[netip.Prefix]*srPrefix{}}
	s.eachLevel(func(lv *isisLevel) {
		if lv.sr == nil {
			return
		}
		for id, n := range lv.sr.nodes {
			t := s.srVertex(lv, nodeOf(id, 0))
			if t == nil {
				continue
			}
			x := v.Nodes[id.String()]
			if x == nil {
				x = &srNode{ID: id.String(), Name: s.name(id), RouterID: n.info.RouterID, Cost: t.dist}
				v.Nodes[x.ID] = x
			}
			if n.info.HasSRGB && !x.SR {
				x.SR, x.SRGB, x.SRLB, x.Algos = len(n.info.SRGB) > 0, n.info.SRGB, n.info.SRLB, n.info.Algos
			}
			x.Cost = min(x.Cost, t.dist)
			for _, l := range n.links {
				if !slices.ContainsFunc(x.Links, func(o srLink) bool {
					return o.To == l.To && o.Metric == l.Metric && o.Topology == l.Topology && slices.Equal(o.Labels, l.Labels)
				}) {
					x.Links = append(x.Links, l)
				}
			}
			for _, m := range n.maps {
				if id == s.sys || s.cfg.SR.IgnoreMap {
					continue
				}
				m.Node, m.Pref = x.ID, srDefaultPreference
				if n.info.Pref != nil {
					m.Pref = *n.info.Pref
				}
				if !slices.Contains(v.Mapping, m) {
					v.Mapping = append(v.Mapping, m)
				}
			}
		}
	})
	s.eachLevel(func(lv *isisLevel) {
		if lv.sr == nil {
			return
		}
		for k, ls := range lv.sr.lans {
			if t := s.srVertex(lv, k); t != nil && v.Nodes[isisNodeName(k)] == nil {
				v.Nodes[isisNodeName(k)] = &srNode{ID: isisNodeName(k), Pseudo: true, Cost: t.dist, Links: ls}
			}
		}
	})
	if s.cfg.SR.AdvertiseMap {
		for _, m := range ps.Mapping {
			m.Node = v.Self
			v.Mapping = append(v.Mapping, m)
		}
	}
	level := func(p netip.Prefix, r *Route) *isisLevel {
		if l1 := s.lv[1]; l1 != nil && l1.routes[p] == r {
			return l1
		}
		return s.lv[2]
	}
	for p, r := range merged {
		lv := level(p, r)
		if lv == nil || lv.sr == nil {
			continue
		}
		r = routes[p]
		pr := &srPrefix{Paths: r.paths(), Adverts: s.srAdverts(lv, p)}
		pr.guard(r)
		if len(v.Mapping) > 0 {
			for id, n := range lv.sr.nodes {
				if n.owns[p] {
					pr.Owners = append(pr.Owners, id.String())
				}
			}
			slices.Sort(pr.Owners)
		}
		if len(pr.Adverts) > 0 || len(v.Mapping) > 0 {
			v.Prefixes[p] = pr
		}
	}
	// our own prefixes: other routers may advertise them too (an anycast address)
	own := func(p netip.Prefix) {
		pr := &srPrefix{Local: true}
		if sid, ok := s.srLocal(ps, p); ok {
			pr.Adverts = []srAdvert{{srPrefixSID: sid, Node: v.Self}}
		}
		s.eachLevel(func(lv *isisLevel) {
			if lv.sr == nil {
				return
			}
			for _, a := range s.srAdverts(lv, p) {
				if !slices.ContainsFunc(pr.Adverts, func(o srAdvert) bool { return o.Node == a.Node }) {
					pr.Adverts = append(pr.Adverts, a)
				}
			}
		})
		if len(pr.Adverts) > 0 || len(v.Mapping) > 0 {
			v.Prefixes[p] = pr
		}
	}
	adjs := map[srAdjKey]bool{}
	for _, c := range s.circuits {
		own(c.ifc.Prefix)
		for _, p := range c.ifc.secondaryNets() {
			own(p)
		}
		for _, p := range c.ifc.Addr6 {
			own(p.Masked())
		}
		if c.passive {
			continue
		}
		v.Ifaces = append(v.Ifaces, c.ifc.Name)
		for _, a := range c.adjs {
			if a.state != adjUp {
				continue
			}
			for _, x := range a.ipv4 {
				v.NbrNode[x] = a.sys.String()
			}
			for _, x := range a.ipv6 {
				v.NbrNode[srNH(PathNH{Addr: x, Ifindex: c.ifc.Index})] = a.sys.String()
			}
			sids, keys := s.srAdjs(c, a)
			for i := range sids {
				if !adjs[keys[i]] { // a level 1 and a level 2 adjacency on a LAN share them
					adjs[keys[i]] = true
					v.Adjs = append(v.Adjs, sids[i])
				}
			}
		}
	}
	for p, r := range s.redist {
		if r.Proto == "connected" {
			own(p)
		}
	}
	s.flexView(v) // flexalgo_isis.go
	s.sr.publish("isis", v, adjs)
}

// srAttach follows the configuration of the instance. Caller holds s.mu.
func (s *ISIS) srAttach() {
	if s.cfg.SR.on() {
		s.sr.attach("isis", s.srChanged)
	} else {
		s.sr.detach("isis")
	}
}

// srChanged is called by the SR manager when its parameters changed.
func (s *ISIS) srChanged() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markDirty()
	s.markSPF()
}
