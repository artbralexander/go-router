package main

// SRv6 in IS-IS (RFC 9352): the router's locators with their End SIDs, an End.X SID for
// each adjacency, and what the other routers announce.
//
// A locator goes into two TLVs: the SRv6 Locator TLV, which carries the SIDs, and the
// ordinary IPv6 reachability TLV, so that routers without SRv6 on the way forward packets
// to it. Routes are computed from the second one, and from the first only when a router
// leaves the second out (RFC 9352 section 5). Locators of a flexible algorithm are in the
// first one only; srv6_flex.go has the routes to them.
//
// The SIDs come from the SRv6 runtime (srv6.go): IS-IS tells it the adjacencies, and
// announces an End.X SID once the kernel has it. The locators others announce are part of
// the SR domain and close its border (srv6_guard.go).

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

const (
	tlvSRv6Locator = 27

	capSubNodeMSD = 23
	capSubSRv6    = 25

	locSubEnd      = 5
	nbrSubEndX     = 43
	nbrSubLANEndX  = 44
	sidSubStruct   = 1
	msdSRv6MaxSL   = 41
	msdSRv6MaxEndD = 45

	// srv6MSD is the number of segments this router announces to handle in a packet's
	// routing header. The kernel takes more; this many are tested.
	srv6MSD = 10
)

// isisSID is a SID in an LSP.
type isisSID struct {
	SID      netip.Addr `json:"sid"`
	Behavior uint16     `json:"behavior"`
	Name     string     `json:"behavior_name"`
	// for the SID of an adjacency
	Neighbor string `json:"neighbor,omitempty"`
	Algo     uint8  `json:"algorithm,omitempty"`
	Weight   uint8  `json:"weight,omitempty"`
	Block    int    `json:"block_len,omitempty"`
	Node     int    `json:"node_len,omitempty"`
	Func     int    `json:"func_len,omitempty"`
	Arg      int    `json:"arg_len,omitempty"`
	flags    uint8
}

// isisLocator is a locator in an LSP.
type isisLocator struct {
	Prefix netip.Prefix `json:"prefix"`
	Metric uint32       `json:"metric"`
	Algo   uint8        `json:"algorithm"`
	Down   bool         `json:"down,omitempty"`
	MT     uint16       `json:"mt,omitempty"`
	SIDs   []isisSID    `json:"sids,omitempty"`
	flags  uint8
}

// isisSRv6Info is what a router says about SRv6 in its LSPs.
type isisSRv6Info struct {
	Capable  bool          `json:"srv6_capable"`
	Algos    []uint8       `json:"algorithms,omitempty"`
	MSD      map[uint8]int `json:"msd,omitempty"`
	Locators []isisLocator `json:"locators,omitempty"`
	Adj      []isisSID     `json:"adjacency_sids,omitempty"`
}

func (x *isisSRv6Info) empty() bool {
	return x == nil || !x.Capable && len(x.Locators) == 0 && len(x.Adj) == 0
}

// ---------------------------------------------------------------- encoding

func appendSIDStruct(b []byte, s srv6SID) []byte {
	return append(b, 6, sidSubStruct, 4, byte(s.Block), byte(s.Node), byte(s.Func), byte(s.Arg))
}

// isisSRv6Caps are the sub-TLVs of the Router Capability TLV about SRv6. algos are the
// flexible algorithms the router takes part in.
func isisSRv6Caps(algos ...uint8) [][]byte {
	return [][]byte{{capSubSRv6, 2, 0, 0}, isisAlgoSub(algos), {capSubNodeMSD, 4, msdSRv6MaxSL, srv6MSD, msdSRv6MaxEndD, srv6MSD}}
}

func isisAlgoSub(algos []uint8) []byte {
	return appendTLV(nil, isisSubSRAlgo, append([]byte{0}, algos...))
}

// isisLocatorEntry is one entry of the SRv6 Locator TLV.
func isisLocatorEntry(l srv6Loc, end *srv6SID) []byte {
	a := l.Prefix.Addr().As16()
	b := []byte{0, 0, 0, 0, 0, l.Algo, byte(l.Prefix.Bits())} // metric, flags, algorithm, size
	b = append(b, a[:(l.Prefix.Bits()+7)/8]...)
	if end == nil {
		return append(b, 0)
	}
	v := []byte{0}
	v = binary.BigEndian.AppendUint16(v, end.Behavior)
	v = append(v, end.SID.AsSlice()...)
	v = appendSIDStruct(v, *end)
	b = append(b, byte(len(v)+2))
	return appendTLV(b, locSubEnd, v)
}

// isisEndXSub is an End.X SID sub-TLV; lan names the neighbor on a broadcast circuit.
func isisEndXSub(s srv6SID, lan *sysID) []byte {
	var v []byte
	t := uint8(nbrSubEndX)
	if lan != nil {
		t, v = nbrSubLANEndX, append(v, lan[:]...)
	}
	v = append(v, 0, s.Algo, 0) // flags, algorithm, weight
	v = binary.BigEndian.AppendUint16(v, s.Behavior)
	v = append(v, s.SID.AsSlice()...)
	return appendTLV(nil, t, appendSIDStruct(v, s))
}

// ---------------------------------------------------------------- decoding

func parseSIDStruct(b []byte, s *isisSID) error {
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return fmt.Errorf("truncated SID sub-sub-TLV")
		}
		if v := b[2 : 2+int(b[1])]; b[0] == sidSubStruct && len(v) == 4 {
			if n := int(v[0]) + int(v[1]) + int(v[2]) + int(v[3]); n <= 128 {
				s.Block, s.Node, s.Func, s.Arg = int(v[0]), int(v[1]), int(v[2]), int(v[3])
			}
		}
		b = b[2+int(b[1]):]
	}
	return nil
}

// parseSIDTail reads behavior, SID and structure, which end each of the SID sub-TLVs.
func parseSIDTail(b []byte, s *isisSID) error {
	if len(b) < 19 || len(b) != 19+int(b[18]) {
		return fmt.Errorf("SRv6 SID of %d bytes", len(b))
	}
	s.Behavior = binary.BigEndian.Uint16(b)
	s.Name = sidBehaviorName(s.Behavior)
	s.SID = netip.AddrFrom16([16]byte(b[2:18]))
	return parseSIDStruct(b[19:], s)
}

func eachSubTLV(b []byte, f func(t uint8, v []byte)) error {
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return fmt.Errorf("truncated sub-TLV")
		}
		f(b[0], b[2:2+int(b[1])])
		b = b[2+int(b[1]):]
	}
	return nil
}

// parseLocatorTLV reads an SRv6 Locator TLV. An entry with an error ends it: what follows
// cannot be found any more.
func parseLocatorTLV(b []byte) (out []isisLocator, err error) {
	if len(b) < 2 {
		return nil, fmt.Errorf("SRv6 locator TLV of %d bytes", len(b))
	}
	mt := binary.BigEndian.Uint16(b) & 0x0fff
	for b = b[2:]; len(b) > 0; {
		if len(b) < 8 {
			return out, fmt.Errorf("truncated SRv6 locator")
		}
		bits := int(b[6])
		n := 7 + (bits+7)/8
		if bits < 1 || bits > 128 || len(b) < n+1 || len(b) < n+1+int(b[n]) {
			return out, fmt.Errorf("truncated SRv6 locator")
		}
		var a [16]byte
		copy(a[:], b[7:n])
		l := isisLocator{Prefix: netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked(), Metric: binary.BigEndian.Uint32(b),
			Down: b[4]&0x80 != 0, Algo: b[5], MT: mt, flags: b[4]}
		if err := eachSubTLV(b[n+1:n+1+int(b[n])], func(t uint8, v []byte) {
			if t != locSubEnd || len(v) < 1 {
				return
			}
			s := isisSID{flags: v[0]}
			// a SID outside its locator is ignored (RFC 9352 section 7.2)
			if parseSIDTail(v[1:], &s) == nil && l.Prefix.Contains(s.SID) {
				l.SIDs = append(l.SIDs, s)
			}
		}); err != nil {
			return out, err
		}
		out = append(out, l)
		b = b[n+1+int(b[n]):]
	}
	return out, nil
}

// parseEndX reads the End.X SIDs among the sub-TLVs of a neighbor. nbr is the neighbor of
// a point-to-point link.
func parseEndX(b []byte, nbr isisNode, name func(sysID) string) (out []isisSID) {
	_ = eachSubTLV(b, func(t uint8, v []byte) {
		s := isisSID{}
		switch {
		case t == nbrSubEndX && len(v) > 3:
			s.Neighbor = name(nbr.sys())
		case t == nbrSubLANEndX && len(v) > 9:
			s.Neighbor = name(sysID(v[:6]))
			v = v[6:]
		default:
			return
		}
		s.flags, s.Algo, s.Weight = v[0], v[1], v[2]
		if parseSIDTail(v[3:], &s) == nil {
			out = append(out, s)
		}
	})
	return out
}

func parseRouterCap(b []byte, x *isisSRv6Info) error {
	if len(b) < 5 {
		return fmt.Errorf("router capability TLV of %d bytes", len(b))
	}
	return eachSubTLV(b[5:], func(t uint8, v []byte) {
		switch t {
		case capSubSRv6:
			x.Capable = x.Capable || len(v) >= 2
		case isisSubSRAlgo:
			for _, a := range v {
				if !slices.Contains(x.Algos, a) {
					x.Algos = append(x.Algos, a)
				}
			}
		case capSubNodeMSD:
			for ; len(v) >= 2; v = v[2:] {
				if x.MSD == nil {
					x.MSD = map[uint8]int{}
				}
				x.MSD[v[0]] = int(v[1])
			}
		}
	})
}

// srv6Info collects what the TLVs of an LSP say about SRv6.
func (x *isisSRv6Info) add(ts []tlv, name func(sysID) string) {
	for _, t := range ts {
		switch t.t {
		case tlvRouterCap:
			_ = parseRouterCap(t.v, x)
		case tlvSRv6Locator:
			ls, _ := parseLocatorTLV(t.v)
			x.Locators = append(x.Locators, ls...)
		case tlvExtISReach, tlvMTISReach:
			v := t.v
			if t.t == tlvMTISReach { // its topology first
				v = v[min(2, len(v)):]
			}
			for ; len(v) >= 11 && len(v) >= 11+int(v[10]); v = v[11+int(v[10]):] {
				for _, e := range parseEndX(v[11:11+int(v[10])], isisNode(v[:7]), name) {
					if !slices.Contains(x.Adj, e) { // "transition" announces it in both topologies
						x.Adj = append(x.Adj, e)
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------- the instance

func (s *ISIS) srv6Node() *srv6Node {
	if s.srv6 == nil {
		return nil
	}
	return s.srv6()
}

// srv6Locators are the locators this router announces, as far as they are defined.
func (s *ISIS) srv6Locators() (out []srv6Loc) {
	st := s.srv6Node().state()
	if st == nil {
		return nil
	}
	for _, n := range s.cfg.SRv6Locators {
		if l, ok := srv6FindLoc(st.Locators, n); ok {
			out = append(out, l)
		}
	}
	return out
}

// srv6Key names an adjacency for the SID allocator.
func srv6AdjOwner(c *isisCircuit, a *isisAdj) string {
	return "adj:" + c.ifc.Name + ":" + fmt.Sprintf("%x", a.sys[:])
}

// srv6Adjacencies tells the runtime which adjacencies need End.X SIDs.
func (s *ISIS) srv6Adjacencies() {
	n := s.srv6Node()
	if n == nil {
		return
	}
	var l []srv6Adj
	if len(s.cfg.SRv6Locators) > 0 {
		for _, c := range s.circuits {
			for _, a := range c.adjs {
				if c.passive || a.state != adjUp || len(a.ipv6) == 0 || !a.ipv6[0].IsLinkLocalUnicast() {
					continue
				}
				x := srv6Adj{Iface: c.ifc.Name, Neighbor: a.ipv6[0].WithZone(""), Key: fmt.Sprintf("%x", a.sys[:])}
				// a neighbor of both levels on a LAN is two adjacencies, but one router
				if !slices.ContainsFunc(l, func(o srv6Adj) bool { return o.Iface == x.Iface && o.Key == x.Key }) {
					l = append(l, x)
				}
			}
		}
	}
	slices.SortFunc(l, func(a, b srv6Adj) int { return strings.Compare(a.Iface+" "+a.Key, b.Iface+" "+b.Key) })
	n.setAdjacencies("isis", s.cfg.SRv6Locators, l)
}

// srv6Topologies are the topologies the locators are in: that of IPv6. The SIDs of an
// adjacency must be announced in a topology of their locator (RFC 9352 section 8).
func (s *ISIS) srv6Topologies() []uint16 {
	switch {
	case s.multiTopology():
		return []uint16{mtIPv6}
	case s.mtOn(): // transition: both forms, like the prefixes (isis_mt.go)
		return []uint16{0, mtIPv6}
	}
	return []uint16{0}
}

// srv6EndX are the End.X sub-TLVs of an adjacency in topology mt.
func (s *ISIS) srv6EndX(level int, c *isisCircuit, a *isisAdj, mt uint16) (out [][]byte) {
	st := s.srv6Node().state()
	if st == nil || len(s.cfg.SRv6Locators) == 0 || s.lv[level] == nil || !slices.Contains(s.srv6Topologies(), mt) {
		return nil
	}
	owner, locs := srv6AdjOwner(c, a), s.srv6Announced(s.lv[level])
	for _, x := range st.SIDs {
		if l, ok := srv6FindLoc(locs, x.Locator); ok && x.Owner == owner && x.Installed {
			x.Algo = l.Algo
			var lan *sysID
			if c.lan {
				lan = &a.sys
			}
			out = append(out, isisEndXSub(x, lan))
		}
	}
	return out
}

// srv6Caps are our sub-TLVs of the Router Capability TLV (capabilityTLVs, sr_isis.go).
func (s *ISIS) srv6Caps(lv *isisLevel) [][]byte {
	algos := lv.flex.active()
	if len(s.srv6Announced(lv)) > 0 {
		return isisSRv6Caps(algos...)
	}
	if len(algos) > 0 { // it has no SID, but forwards to those of others
		return [][]byte{isisAlgoSub(algos)}
	}
	return nil
}

// srv6LocatorTLVs are the locator TLVs of our LSP.
func (s *ISIS) srv6LocatorTLVs(lv *isisLevel) (items [][]byte) {
	ls, ents := s.srv6Announced(lv), s.flexPassLocators(lv)
	if len(ls)+len(ents) == 0 || !s.routerID.Is4() {
		return nil
	}
	st := s.srv6Node().state()
	if st == nil { // SRv6 stops
		ls = nil
	}
	for _, l := range ls {
		var end *srv6SID
		for i := range st.SIDs {
			if x := &st.SIDs[i]; x.Installed && x.Owner == "end" && x.Locator == l.Name {
				end = x
			}
		}
		ents = append(ents, isisLocatorEntry(l, end))
	}
	for _, mt := range s.srv6Topologies() {
		items = append(items, packTLVs(tlvSRv6Locator, []byte{0, byte(mt)}, ents)...)
	}
	return items
}

// srv6Learn adds the locators of nodes that announce them in the locator TLV only, and
// reports all of them to the border of the SR domain.
func (s *ISIS) srv6Learn(lv *isisLevel, nodes map[isisNode]*isisNodeInfo) {
	n := s.srv6Node()
	if n == nil {
		return
	}
	nets := map[netip.Prefix]bool{}
	for id, ni := range nodes {
		if ni.srv6 == nil || id.sys() == s.sys {
			continue
		}
		for _, l := range ni.srv6.Locators { // all of them close the border
			if sidAddr(l.Prefix.Addr()) {
				nets[l.Prefix] = true
			}
		}
		for _, l := range ni.srv6.usable() {
			if !sidAddr(l.Prefix.Addr()) {
				continue
			}
			if l.Algo != 0 || l.Metric > isisMaxPathMetric {
				continue
			}
			in := ni.prefixes
			switch l.MT {
			case 0:
			case mtIPv6: // looked at with multi-topology only (topoView)
				if ni.mt.prefixes == nil {
					ni.mt.prefixes = map[netip.Prefix]reachInfo{}
				}
				in = ni.mt.prefixes
			default:
				continue
			}
			if _, has := in[l.Prefix]; !has {
				in[l.Prefix] = reachInfo{l.Metric, l.Down}
			}
		}
	}
	lv.srv6Nets, lv.srv6Topo = nets, s.srv6Topology(nodes)
	all := map[netip.Prefix]bool{}
	var topo []srv6TopoNode
	for _, o := range s.lv {
		if o != nil {
			maps.Copy(all, o.srv6Nets)
			topo = append(topo, o.srv6Topo...)
		}
	}
	n.setRemote("isis", slices.Collect(maps.Keys(all)))
	n.setTopology("isis", topo)
}

// srv6Topology is what policies need to know of the other routers of a level (srte_srv6.go).
func (s *ISIS) srv6Topology(nodes map[isisNode]*isisNodeInfo) (out []srv6TopoNode) {
	for id, ni := range nodes {
		if id.sys() == s.sys || id[6] != 0 || ni.srv6.empty() {
			continue
		}
		x := srv6TopoNode{ID: s.name(id.sys()), Hosts: map[netip.Addr]uint32{}}
		for _, ps := range []map[netip.Prefix]reachInfo{ni.prefixes, ni.mt.prefixes} {
			for p, r := range ps {
				if p.IsSingleIP() && !r.down { // else a router of the other level has it
					x.Hosts[p.Addr()] = r.metric
				}
			}
		}
		for _, l := range ni.srv6.usable() {
			t := srv6TopoLoc{Prefix: l.Prefix, Algo: l.Algo}
			if len(l.SIDs) > 0 {
				t.End = srv6TopoSID{l.SIDs[0].SID, l.SIDs[0].Behavior}
			}
			x.Locs = append(x.Locs, t)
		}
		for _, a := range ni.srv6.Adj {
			x.Adj = append(x.Adj, srv6TopoSID{a.SID, a.Behavior})
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b srv6TopoNode) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// srv6Changed: the runtime has other SIDs or locators now.
func (s *ISIS) srv6Changed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cfg.SRv6Locators)+len(s.cfg.FlexAlgos) > 0 {
		s.markDirty()
	}
	s.markSPF() // the border of a runtime that has just started needs the locators
}

func (s *ISIS) srv6Drop() {
	n := s.srv6Node()
	n.setAdjacencies("isis", nil, nil)
	n.setRemote("isis", nil)
	n.dropTopology("isis")
}

// ---------------------------------------------------------------- show

// isisSRv6Node is a router's SRv6 information in /api/isis/srv6.
type isisSRv6Node struct {
	Level  int    `json:"level"`
	System string `json:"system"`
	Name   string `json:"name"`
	Self   bool   `json:"self,omitempty"`
	isisSRv6Info
}

// SRv6Status lists what every router announces.
func (s *ISIS) SRv6Status() []isisSRv6Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []isisSRv6Node{}
	for _, lv := range s.lv {
		if lv == nil {
			continue
		}
		for n, ni := range s.parseNodes(lv) {
			if n[6] != 0 || ni.srv6.empty() {
				continue
			}
			id := n.sys()
			out = append(out, isisSRv6Node{Level: lv.n, System: fmt.Sprintf("%x.%x.%x", id[0:2], id[2:4], id[4:6]),
				Name: s.name(id), Self: id == s.sys, isisSRv6Info: *ni.srv6})
		}
	}
	slices.SortFunc(out, func(a, b isisSRv6Node) int {
		if a.Level != b.Level {
			return a.Level - b.Level
		}
		return strings.Compare(a.System, b.System)
	})
	for _, n := range out { // fragments come in the order of a map
		slices.SortFunc(n.Locators, func(a, b isisLocator) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
		slices.SortFunc(n.Adj, func(a, b isisSID) int { return a.SID.Compare(b.SID) })
	}
	return out
}

// describeSRv6 is the part of "show isis database detail" about a TLV.
func (s *ISIS) describeSRv6(t tlv) (out []string) {
	x := &isisSRv6Info{}
	x.add([]tlv{t}, s.name)
	if x.Capable {
		out = append(out, "Router Capability: SRv6")
	}
	for _, l := range x.Locators {
		y := fmt.Sprintf("SRv6 Locator: %s (Metric: %d, Algorithm: %d)", l.Prefix, l.Metric, l.Algo)
		if l.MT != 0 {
			y += " in " + mtName(l.MT)
		}
		if l.Down {
			y += " [down]"
		}
		out = append(out, y)
		for _, e := range l.SIDs {
			out = append(out, fmt.Sprintf("  SRv6 SID: %s %s", e.SID, e.Name))
		}
	}
	for _, e := range x.Adj {
		y := fmt.Sprintf("  SRv6 adjacency SID: %s %s to %s", e.SID, e.Name, e.Neighbor)
		if e.Algo != 0 {
			y += fmt.Sprintf(" (Algorithm: %d)", e.Algo)
		}
		out = append(out, y)
	}
	return out
}
