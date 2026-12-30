package main

// IS-IS's databases as BGP link state, one per level (RFC 9552; the shared part is in
// bgp_ls_db.go). Links and prefixes of other topologies than the standard one (RFC 5120,
// isis_mt.go) are reported with their MT-ID.

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"net/netip"
	"slices"
)

type lsISISDB struct {
	sys   sysID
	level int
	lsps  []isisLSP
}

// linkState copies the database of one level; nil when the router does not run it. The
// lock is held for the copy only.
func (s *ISIS) linkState(level int) lsDB {
	s.mu.Lock()
	defer s.mu.Unlock()
	lv := s.lv[level]
	if lv == nil {
		return nil
	}
	d := &lsISISDB{sys: s.sys, level: level, lsps: make([]isisLSP, 0, len(lv.lsdb))}
	for _, l := range lv.lsdb {
		if l.remaining() > 0 && len(l.raw) >= 27 {
			d.lsps = append(d.lsps, *l) // an installed LSP never changes its bytes
		}
	}
	return d
}

func (d *lsISISDB) size() int { return len(d.lsps) }

func (d *lsISISDB) mark() uint64 {
	h := lsMix(uint64(d.level))
	for i := range d.lsps {
		l := &d.lsps[i]
		h += lsMix(binary.BigEndian.Uint64(l.id[:]), uint64(l.seq)<<16|uint64(l.checksum))
	}
	return h
}

// TLVs of an LSP that only link state looks at.
const (
	tlvTERouterID  = 134 // RFC 5305
	tlvTERouterID6 = 140 // RFC 6119
	tlvMTISReach   = 222 // RFC 5120, as the three below
	tlvMTs         = 229
	tlvMTIPReach   = 235
	tlvMTIPv6Reach = 237
)

type lsISISLink struct {
	nbr    isisNode
	mt     uint16
	metric uint32
	narrow bool
	subs   []tlv
}

type lsISISPrefix struct {
	p      netip.Prefix
	mt     uint16
	metric uint32
	down   bool
	narrow bool
	subs   []tlv
}

type lsISISNode struct {
	flags    uint8
	name     string
	areas    [][]byte
	mts      []byte // as in TLV 229
	id4, id6 []netip.Addr
	links    []lsISISLink
	prefixes []lsISISPrefix
	wide     bool // has wide links: the narrow ones say the same again
	wideIP   bool
	sr       lsISISNodeSR
}

func (d *lsISISDB) nodes() map[isisNode]*lsISISNode {
	nodes := map[isisNode]*lsISISNode{}
	// in the order of the fragments: every router must read what is said twice the same way
	slices.SortFunc(d.lsps, func(a, b isisLSP) int { return bytes.Compare(a.id[:], b.id[:]) })
	for i := range d.lsps {
		l := &d.lsps[i]
		id := isisNode(l.id[:7])
		n := nodes[id]
		if n == nil {
			n = &lsISISNode{}
			nodes[id] = n
		}
		n.read(l)
	}
	return nodes
}

func (n *lsISISNode) read(l *isisLSP) {
	defer recoverInput("isis lsp", nil)
	if l.id[7] == 0 {
		if l.flags()&0x04 != 0 {
			n.flags |= lsNodeOverload
		}
		if l.flags()&0x78 != 0 { // attached, by any of the four metrics
			n.flags |= lsNodeAttached
		}
	}
	for _, t := range l.tlvs() {
		v, mt := t.v, uint16(0)
		switch t.t {
		case tlvMTISReach, tlvMTIPReach, tlvMTIPv6Reach:
			if len(v) < 2 {
				continue
			}
			v, mt = v[2:], binary.BigEndian.Uint16(v)&0x0fff
		}
		switch t.t {
		case tlvHostname:
			if len(v) > 0 {
				n.name = string(v)
			}
		case tlvAreaAddr:
			for ; len(v) >= 1 && len(v) >= 1+int(v[0]); v = v[1+int(v[0]):] {
				n.areas = append(n.areas, v[1:1+int(v[0])])
			}
		case tlvMTs:
			n.mts = append(n.mts, v[:len(v)/2*2]...)
		case tlvTERouterID:
			if len(v) == 4 {
				n.id4 = append(n.id4, addr4(v))
			}
		case tlvTERouterID6:
			if len(v) == 16 {
				n.id6 = append(n.id6, netip.AddrFrom16([16]byte(v)))
			}
		case tlvRouterCap:
			n.sr.capability(v)
		case tlvSRBinding:
			n.sr.binding(v)
		case tlvSRv6Locator:
			n.sr.locators(v)
		case tlvExtISReach, tlvMTISReach:
			for len(v) >= 11 && len(v) >= 11+int(v[10]) {
				end := 11 + int(v[10])
				n.links = append(n.links, lsISISLink{nbr: isisNode(v[:7]), mt: mt,
					metric: uint32(v[7])<<16 | uint32(v[8])<<8 | uint32(v[9]), subs: parseTLVs(v[11:end])})
				n.wide = true
				v = v[end:]
			}
		case tlvISReachOld:
			for v = v[min(1, len(v)):]; len(v) >= 11; v = v[11:] {
				if v[0]&0x80 == 0 {
					n.links = append(n.links, lsISISLink{nbr: isisNode(v[4:11]), metric: uint32(v[0] & 0x3f), narrow: true})
				}
			}
		case tlvIPIntReach, tlvIPExtReach:
			for ; len(v) >= 12; v = v[12:] {
				mask := binary.BigEndian.Uint32(v[8:12])
				if ones := bits.OnesCount32(mask); bits.LeadingZeros32(^mask) == ones {
					n.prefixes = append(n.prefixes, lsISISPrefix{p: netip.PrefixFrom(addr4(v[4:8]), ones).Masked(),
						metric: uint32(v[0] & 0x3f), down: v[0]&0x80 != 0, narrow: true})
				}
			}
		case tlvExtIPReach, tlvMTIPReach:
			n.wideIP = n.readPrefixes(v, mt, false) || n.wideIP
		case tlvIPv6Reach, tlvMTIPv6Reach:
			n.readPrefixes(v, mt, true)
		}
	}
}

// readPrefixes reads the wide encodings: metric, control octet, for IPv6 the prefix length,
// the prefix and, when the control octet says so, sub-TLVs.
func (n *lsISISNode) readPrefixes(v []byte, mt uint16, v6 bool) (any bool) {
	for len(v) >= 6 || !v6 && len(v) >= 5 {
		p := lsISISPrefix{mt: mt, metric: binary.BigEndian.Uint32(v), down: v[4]&0x80 != 0}
		ctl, plen, sub, off := v[4], int(v[4]&0x3f), byte(0x40), 5
		if v6 {
			plen, sub, off = int(v[5]), 0x20, 6
		}
		nb := (plen + 7) / 8
		if len(v) < off+nb || !v6 && plen > 32 || plen > 128 {
			return any
		}
		if v6 {
			var a [16]byte
			copy(a[:], v[off:off+nb])
			p.p = netip.PrefixFrom(netip.AddrFrom16(a), plen).Masked()
		} else {
			var a [4]byte
			copy(a[:], v[off:off+nb])
			p.p = netip.PrefixFrom(netip.AddrFrom4(a), plen).Masked()
		}
		v = v[off+nb:]
		if ctl&sub != 0 {
			if len(v) < 1 || len(v) < 1+int(v[0]) {
				return any
			}
			p.subs, v = parseTLVs(v[1:1+int(v[0])]), v[1+int(v[0]):]
		}
		n.prefixes = append(n.prefixes, p)
		any = true
	}
	return any
}

func isisDesc(n isisNode, as uint32) *lsNodeDesc {
	d := &lsNodeDesc{AS: as, ID: n[:]}
	if n[6] == 0 {
		d.ID = n[:6]
	}
	return d
}

// reports tells whether n has a link to nbr in topology mt.
func (n *lsISISNode) reports(nbr isisNode, mt uint16) bool {
	for _, l := range n.links {
		if l.nbr == nbr && (l.mt == mt || nbr[6] != 0) { // a pseudonode has no topologies
			return true
		}
	}
	return false
}

func (d *lsISISDB) objects(o lsOrigin) map[nlri][]byte {
	c := newLSObjects(o)
	nodes := d.nodes()
	root := nodeOf(d.sys, 0)
	if nodes[root] == nil {
		return c.m
	}
	// Overloaded routers carry no traffic for others, but flooding goes through them, so
	// what is behind them is current: they count for this purpose.
	reach := lsReach(root, func(n isisNode) []isisNode {
		var out []isisNode
		if x := nodes[n]; x != nil {
			for _, l := range x.links {
				out = append(out, l.nbr)
			}
		}
		return out
	})
	for id := range reach {
		n := nodes[id]
		if n == nil {
			continue
		}
		local := isisDesc(id, o.AS)
		c.node(local, append(isisNodeTLVs(n), n.sr.flex.tlvs(o.Proto)...))
		var links lsISISLinks
		for _, l := range n.links {
			peer := nodes[l.nbr]
			if l.narrow && n.wide || peer == nil {
				continue
			}
			mt := l.mt
			if id[6] != 0 { // what a LAN's members say about it decides (RFC 5120 section 7.1)
				if !peer.reports(id, 0) {
					continue
				}
			} else if l.nbr[6] != 0 && !peer.reports(id, 0) || l.nbr[6] == 0 && !peer.reports(id, mt) {
				continue
			}
			desc, attr := isisLinkTLVs(l)
			attr = append(attr, n.sr.endX(l.subs)...)
			for _, a := range n.id4 {
				attr = append(attr, lsAddrTLV(lsTLVLocalID4, a))
			}
			for _, a := range n.id6 {
				attr = append(attr, lsAddrTLV(lsTLVLocalID6, a))
			}
			for _, a := range peer.id4 {
				attr = append(attr, lsAddrTLV(lsTLVRemoteID4, a))
			}
			for _, a := range peer.id6 {
				attr = append(attr, lsAddrTLV(lsTLVRemoteID6, a))
			}
			links.add(l.nbr, append(desc, lsMT(mt)...), l.metric, attr)
		}
		for _, l := range links {
			c.link(local, isisDesc(l.nbr, o.AS), l.desc, l.metric, l.attr)
		}
		reached := map[netip.Prefix]bool{}
		for _, p := range n.prefixes {
			if p.narrow && n.wideIP {
				continue
			}
			attr := isisPrefixTLVs(p)
			if p.mt == 0 {
				attr = append(attr, n.sr.ranges[p.p]...)
				reached[p.p] = true
			}
			c.prefix(local, p.p, lsMT(p.mt), p.metric, attr)
		}
		// without a metric it is only the first prefix of a mapping server's range, and
		// does not say that the prefix can be reached here (RFC 9085 section 2.3.5)
		for p, t := range n.sr.ranges {
			if !reached[p] {
				c.prefix(local, p, nil, 0, t)
			}
		}
		n.sr.srv6Objects(c, local)
	}
	return c.m
}

// lsISISLinks are the links of a node, each once. A router repeats an entry when its
// sub-TLVs do not fit one (RFC 8667 section 2.2.2), so the SIDs of entries that look the
// same belong together. Parallel links without addresses look the same too: the lowest
// metric counts, and with equal ones the SIDs of both lead to the neighbor.
type lsISISLinks []lsISISLinkObject

type lsISISLinkObject struct {
	nbr        isisNode
	metric     uint32
	desc, attr []lsTLV
}

func (ls *lsISISLinks) add(nbr isisNode, desc []lsTLV, metric uint32, attr []lsTLV) {
	same := func(a, b lsTLV) bool { return compareLSTLV(a, b) == 0 }
	i := slices.IndexFunc(*ls, func(o lsISISLinkObject) bool { return o.nbr == nbr && slices.EqualFunc(o.desc, desc, same) })
	if i < 0 {
		*ls = append(*ls, lsISISLinkObject{nbr, metric, desc, attr})
		return
	}
	switch o := &(*ls)[i]; {
	case metric < o.metric:
		o.metric, o.attr = metric, attr
	case metric == o.metric:
		for _, t := range attr {
			if slices.Contains([]uint16{lsTLVAdjSID, lsTLVLANAdjSID, lsTLVEndX, lsTLVLANEndXISIS}, t.T) && !slices.ContainsFunc(o.attr, func(x lsTLV) bool { return same(x, t) }) {
				o.attr = append(o.attr, t)
			}
		}
	}
}

// lsMT is the topology descriptor, which the standard topology does not have.
func lsMT(mt uint16) []lsTLV {
	if mt == 0 {
		return nil
	}
	return []lsTLV{{lsTLVMTID, binary.BigEndian.AppendUint16(nil, mt)}}
}

func isisNodeTLVs(n *lsISISNode) []lsTLV {
	// the flags are always there, so that a consumer can tell "nothing to say" from an
	// attribute that was discarded on the way (section 8.2.2)
	out := []lsTLV{{lsTLVNodeFlags, []byte{n.flags}}}
	if len(n.mts) > 0 {
		out = append(out, lsTLV{lsTLVMTID, n.mts})
	}
	if n.name != "" {
		out = append(out, lsTLV{lsTLVNodeName, []byte(n.name)})
	}
	for _, a := range n.areas {
		out = append(out, lsTLV{lsTLVISISArea, a})
	}
	for _, a := range n.id4 {
		out = append(out, lsAddrTLV(lsTLVLocalID4, a))
	}
	for _, a := range n.id6 {
		out = append(out, lsAddrTLV(lsTLVLocalID6, a))
	}
	// SR: capabilities, algorithms, local block and MSD, from the router capability TLV 242
	return append(out, n.sr.attrs...)
}

// isisLinkSubTLVs maps sub-TLVs of IS reachability to the attribute's TLVs of the same form.
// SR: the adjacency SIDs have another form, see isisLSLinkSR.
var isisLinkSubTLVs = map[uint8]struct {
	to   uint16
	size int
}{3: {lsTLVAdminGroup, 4}, 9: {lsTLVMaxBW, 4}, 10: {lsTLVMaxResvBW, 4}, 11: {lsTLVUnresvBW, 32}, 20: {lsTLVProtection, 2}}

// isisLinkTLVs are a link's descriptors and attributes. Link identifiers describe a link
// only when it has no addresses (section 5.2.2).
func isisLinkTLVs(l lsISISLink) (desc, attr []lsTLV) {
	attr = []lsTLV{lsMetric24(l.metric)}
	if l.narrow {
		attr = []lsTLV{{lsTLVIGPMetric, []byte{byte(l.metric)}}}
	}
	var ids []lsTLV
	for _, s := range l.subs {
		if m, ok := isisLinkSubTLVs[s.t]; ok && len(s.v) == m.size {
			attr = append(attr, lsTLV{m.to, s.v})
			continue
		}
		if t, ok := isisLSLinkSR(s); ok {
			attr = append(attr, t)
			continue
		}
		switch {
		case s.t == 4 && len(s.v) == 8:
			ids = append(ids, lsTLV{lsTLVLinkIDs, s.v})
		case s.t == 6 && len(s.v) == 4:
			desc = append(desc, lsTLV{lsTLVIf4, s.v})
		case s.t == 8 && len(s.v) == 4:
			desc = append(desc, lsTLV{lsTLVNbr4, s.v})
		case (s.t == 12 || s.t == 13) && len(s.v) == 16 && !netip.AddrFrom16([16]byte(s.v)).IsLinkLocalUnicast():
			desc = append(desc, lsTLV{lsTLVIf6 + uint16(s.t-12), s.v})
		case s.t == 18 && len(s.v) == 3:
			attr = append(attr, lsTLV{lsTLVTEMetric, append([]byte{0}, s.v...)})
		}
	}
	if len(desc) == 0 {
		return ids, attr
	}
	return desc, append(attr, ids...)
}

func isisPrefixTLVs(p lsISISPrefix) []lsTLV {
	var out []lsTLV
	if p.metric <= isisMaxPathMetric { // a larger one is there for other purposes than reaching it (RFC 5305 section 4)
		out = append(out, lsU32(lsTLVPrefixMetric, p.metric))
	}
	var f uint8
	if p.down {
		f = lsPfxDown
	}
	out = append(out, lsTLV{lsTLVPrefixFlags, []byte{f}})
	// SR: prefix SIDs, attribute flags and the source router
	out = append(out, isisLSPrefixSR(p.subs)...)
	for _, s := range p.subs {
		switch {
		case s.t == 1 && len(s.v) > 0 && len(s.v)%4 == 0:
			out = append(out, lsTLV{lsTLVRouteTag, s.v})
		case s.t == 2 && len(s.v) > 0 && len(s.v)%8 == 0:
			out = append(out, lsTLV{lsTLVExtTag, s.v})
		}
	}
	return out
}
