package main

// IS-IS multi-topology (RFC 5120, M-ISIS): IPv6 with a topology of its own, MT-ID 2, next
// to the standard one, MT-ID 0, which stays IPv4's. IOS syntax:
//
//	router isis
//	 address-family ipv6
//	  multi-topology              IPv6 uses only the IPv6 topology
//	  multi-topology transition   send both forms, compute one tree
//	interface Ethernet1
//	 isis ipv6 metric 30          the metric in the IPv6 topology (default: "isis metric")
//
// Without it there is one topology: IPv6 prefixes (TLV 236) follow the tree of the
// ordinary links, so a link without IPv6 on the shortest path loses IPv6 traffic.
//
// On the wire: hellos and the first LSP fragment list the topologies (TLV 229), links of
// the IPv6 topology are in TLV 222, its prefixes in TLV 237. A point-to-point link is in
// the topology when both ends have an IPv6 link-local address and announce MT 2; on a LAN
// every router announces its own link to the pseudonode, whose LSP knows no topologies.
// "transition" is for changing a network over router by router: such a router announces
// both forms, keeps computing one tree, and takes IPv6 prefixes from either form.

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

const (
	mtIPv6 = 2 // IPv6 unicast (RFC 5120 section 7.5)

	mtTransition = "transition"
)

// mtOn reports whether the router announces the IPv6 topology, multiTopology whether it
// computes one for IPv6.
func (s *ISIS) mtOn() bool          { return s.cfg.MultiTopology != "" }
func (s *ISIS) multiTopology() bool { return s.mtOn() && s.cfg.MultiTopology != mtTransition }

// v6 reports whether a circuit can carry IPv6, which puts it into the IPv6 topology.
func (c *isisCircuit) v6() bool { return c.ifc.LL.IsValid() }

// topoAdjs is upAdjs for the adjacencies that belong to topology mt.
func (c *isisCircuit) topoAdjs(level int, mt uint16) []*isisAdj {
	as := c.upAdjs(level)
	if mt == 0 {
		return as
	}
	var out []*isisAdj
	for _, a := range as {
		if a.mt6 && c.v6() {
			out = append(out, a)
		}
	}
	return out
}

func (s *ISIS) topoMetric(c *isisCircuit, mt uint16) uint32 {
	if mt == mtIPv6 {
		return c.metric6
	}
	return s.linkMetric(c)
}

// topoDefaults are the default routes that the attached bit of topology mt stands for.
func (s *ISIS) topoDefaults(mt uint16) []netip.Prefix {
	v4, v6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	switch {
	case mt == mtIPv6:
		return []netip.Prefix{v6}
	case s.multiTopology():
		return []netip.Prefix{v4}
	}
	return []netip.Prefix{v4, v6}
}

// ---- receiving

// isisMTInfo is what the LSPs of a node say about the IPv6 topology.
type isisMTInfo struct {
	nbrs     map[isisNode]uint32
	prefixes map[netip.Prefix]reachInfo
	overload bool
	att      bool
}

func hasMT(v []byte, mt uint16) bool {
	for ; len(v) >= 2; v = v[2:] {
		if binary.BigEndian.Uint16(v)&0x0fff == mt {
			return true
		}
	}
	return false
}

func (m *isisMTInfo) read(t tlv, first bool) {
	if t.t == tlvMTs {
		for v := t.v; first && len(v) >= 2; v = v[2:] {
			if x := binary.BigEndian.Uint16(v); x&0x0fff == mtIPv6 {
				m.overload, m.att = m.overload || x&0x8000 != 0, m.att || x&0x4000 != 0
			}
		}
		return
	}
	if !hasMT(t.v[:min(2, len(t.v))], mtIPv6) {
		return // a topology this router takes no part in
	}
	if m.nbrs == nil {
		m.nbrs, m.prefixes = map[isisNode]uint32{}, map[netip.Prefix]reachInfo{}
	}
	switch t.t {
	case tlvMTISReach:
		eachExtIS(t.v[2:], func(nb isisNode, metric uint32) {
			if old, ok := m.nbrs[nb]; !ok || metric < old {
				m.nbrs[nb] = metric
			}
		})
	case tlvMTIPv6Reach:
		eachIPv6Reach(t.v[2:], func(p netip.Prefix, ri reachInfo) {
			if old, ok := m.prefixes[p]; ri.metric <= isisMaxPathMetric && (!ok || ri.metric < old.metric) {
				m.prefixes[p] = ri
			}
		})
	}
}

// eachExtIS reads the entries of TLV 22 and, after its topology, of TLV 222.
func eachExtIS(v []byte, f func(isisNode, uint32)) {
	for len(v) >= 11 {
		f(isisNode(v[:7]), uint32(v[7])<<16|uint32(v[8])<<8|uint32(v[9]))
		n := 11 + int(v[10])
		if len(v) < n {
			return
		}
		v = v[n:]
	}
}

// eachIPv6Reach reads the entries of TLV 236 and, after its topology, of TLV 237.
func eachIPv6Reach(v []byte, f func(netip.Prefix, reachInfo)) {
	for len(v) >= 6 {
		bits := int(v[5])
		n := 6 + (bits+7)/8
		if bits > 128 || len(v) < n {
			return
		}
		var a [16]byte
		copy(a[:], v[6:n])
		f(netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked(), reachInfo{binary.BigEndian.Uint32(v), v[4]&0x80 != 0})
		if v[4]&0x20 != 0 && len(v) > n {
			n += 1 + int(v[n])
		}
		if len(v) < n {
			return
		}
		v = v[n:]
	}
}

// topoView is the database as topology mt sees it.
func (s *ISIS) topoView(nodes map[isisNode]*isisNodeInfo, mt uint16) map[isisNode]*isisNodeInfo {
	if !s.mtOn() {
		return nodes
	}
	out := make(map[isisNode]*isisNodeInfo, len(nodes))
	for id, n := range nodes {
		v := &isisNodeInfo{nbrs: n.nbrs, prefixes: map[netip.Prefix]reachInfo{}, overload: n.overload, att: n.att}
		out[id] = v
		take := func(from map[netip.Prefix]reachInfo, only4 bool) {
			for p, ri := range from {
				if only4 && !p.Addr().Is4() {
					continue
				}
				if o, ok := v.prefixes[p]; !ok || ri.metric < o.metric {
					v.prefixes[p] = ri
				}
			}
		}
		switch {
		case mt == mtIPv6:
			if id[6] == 0 { // a pseudonode has the members of its LAN in every topology
				v.nbrs, v.overload, v.att = n.mt.nbrs, n.mt.overload, n.mt.att
			}
			take(n.mt.prefixes, false)
		case s.multiTopology():
			take(n.prefixes, true)
		default: // transition
			take(n.prefixes, false)
			take(n.mt.prefixes, false)
		}
	}
	return out
}

// merge adds the other topology's routes; the two have no prefix in common.
func (r *isisSPFResult) merge(o isisSPFResult) {
	for p, x := range o.routes {
		r.routes[p] = x
	}
	for p, x := range o.down {
		r.down[p] = x
	}
	for p, x := range o.leak {
		r.leak[p] = x
	}
	r.attached = r.attached || o.attached
}

// ---- sending

// helloMTs is TLV 229 of the hellos on circuit c.
func (s *ISIS) helloMTs(c *isisCircuit) []byte {
	v := []byte{0, 0}
	if c.v6() {
		v = append(v, 0, mtIPv6)
	}
	return v
}

// mtTLV is TLV 229 of this router's LSP, with the overload and attached bits of MT 2.
func (s *ISIS) mtTLV(lv *isisLevel) []byte {
	var f byte
	if s.overloaded() {
		f |= 0x80
	}
	if l2 := s.lv[2]; lv.n == 1 && l2 != nil {
		tree := l2.tree
		if s.multiTopology() {
			tree = l2.tree6
		}
		if s.cfg.SetAttached || s.attachedIn(tree) {
			f |= 0x40
		}
	}
	return appendTLV(nil, tlvMTs, []byte{0, 0, f, mtIPv6})
}

// mtReach is the links and prefixes of the IPv6 topology; ip6 are the prefix entries.
func (s *ISIS) mtReach(lv *isisLevel, ip6 [][]byte) [][]byte {
	var links [][]byte
	add := func(n [7]byte, m uint32, subs [][]byte) {
		links = append(links, isisNbrEntries(n, m, subs)...) // with the End.X SIDs (srv6_isis.go)
	}
	for _, c := range s.circuits {
		if !c.hasLevel(lv.n) || c.passive || !c.v6() {
			continue
		}
		if c.lan {
			if id := c.ls[lv.n].lanID; id != ([7]byte{}) {
				add(id, c.metric6, s.srv6EndXs(c, lv.n, mtIPv6))
			}
			continue
		}
		for _, a := range c.topoAdjs(lv.n, mtIPv6) {
			add(nodeOf(a.sys, 0), c.metric6, s.srv6EndX(c, a, mtIPv6))
		}
	}
	head := []byte{0, mtIPv6}
	return append(packTLVs(tlvMTISReach, head, links), packTLVs(tlvMTIPv6Reach, head, ip6)...)
}

// ---- show

func mtNames(v []byte) string {
	var out []string
	for ; len(v) >= 2; v = v[2:] {
		x := binary.BigEndian.Uint16(v)
		n := mtName(x & 0x0fff)
		if x&0x8000 != 0 {
			n += " (overload)"
		}
		if x&0x4000 != 0 {
			n += " (attached)"
		}
		out = append(out, n)
	}
	return strings.Join(out, ", ")
}

func mtName(mt uint16) string {
	switch mt {
	case 0:
		return "ipv4-unicast"
	case mtIPv6:
		return "ipv6-unicast"
	case 3:
		return "ipv4-multicast"
	case 4:
		return "ipv6-multicast"
	}
	return "topology " + strconv.Itoa(int(mt))
}
