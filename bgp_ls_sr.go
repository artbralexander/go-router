package main

// Segment routing with MPLS in BGP link state (RFC 9085): what the IGPs say about SIDs as
// TLVs of the BGP-LS attribute, and those TLVs as text. The places where they go in are
// marked "SR:" in bgp_ls_isis.go and bgp_ls_ospf.go. OSPFv3 is in bgp_ls_sr6.go.
//
// Flags are the ones of the protocol the object comes from (sections 2.2.1, 2.3.1), so they
// are copied, and their names depend on the protocol of the NLRI. What an IGP itself has to
// ignore (a SID whose flags contradict its length, a block of no labels) is left out.

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	lsTLVNodeMSD   = 266 // RFC 8814
	lsTLVLinkMSD   = 267
	lsTLVSRCap     = 1034
	lsTLVSRAlgo    = 1035
	lsTLVSRLB      = 1036
	lsTLVSRMSPref  = 1037
	lsTLVAdjSID    = 1099
	lsTLVLANAdjSID = 1100
	lsTLVPrefixSID = 1158
	lsTLVRange     = 1159
	lsTLVSIDLabel  = 1161 // inside 1034 and 1036
	lsTLVPfxAttr   = 1170
	lsTLVSourceID  = 1171
	lsTLVSourceRID = 1174 // OSPF
)

func init() {
	for t, n := range map[uint16]string{
		lsTLVNodeMSD: "node_msd", lsTLVLinkMSD: "link_msd", lsTLVSRCap: "sr_capabilities", lsTLVSRAlgo: "sr_algorithms",
		lsTLVSRLB: "sr_local_block", lsTLVSRMSPref: "srms_preference", lsTLVAdjSID: "adjacency_sid", lsTLVLANAdjSID: "lan_adjacency_sid",
		lsTLVPrefixSID: "prefix_sid", lsTLVRange: "prefix_sid_range", lsTLVPfxAttr: "prefix_attributes",
		lsTLVSourceID: "source_router_id", lsTLVSourceRID: "source_ospf_router_id",
	} {
		lsFieldNames[t] = n
	}
}

// lsSRBlocks makes TLV 1034 or 1036 from blocks: the first labels are labels, never indexes.
func lsSRBlocks(t uint16, flags byte, rs []SRBlock) lsTLV {
	v := []byte{flags, 0}
	for _, r := range rs {
		v = append(v, srLabel3(r.size())...)
		v = appendLSTLV(v, lsTLVSIDLabel, srLabel3(r.Lo))
	}
	return lsTLV{t, v}
}

// lsSIDTLV puts a SID behind the four fixed octets that 1099, 1100 and 1158 start with. vl
// are the V and L flags of the protocol: both set for a label, both clear for an index.
func lsSIDTLV(t uint16, flags, vl, second byte, nbr, sid []byte) (lsTLV, bool) {
	if f := flags & vl; f == vl && len(sid) != 3 || f == 0 && len(sid) != 4 || f != vl && f != 0 {
		return lsTLV{}, false
	}
	return lsTLV{t, slices.Concat([]byte{flags, second, 0, 0}, nbr, sid)}, true
}

// lsRangeTLV is a mapping server's entry.
func lsRangeTLV(flags byte, size []byte, sid lsTLV) lsTLV {
	return lsTLV{lsTLVRange, appendLSTLV([]byte{flags, 0, size[0], size[1]}, sid.T, sid.V)}
}

func lsMSD(t uint16, v []byte) (lsTLV, bool) { return lsTLV{t, v}, len(v) > 0 && len(v)%2 == 0 }

// lsSortSIDs orders prefix SIDs by algorithm: FRR keeps only the first one, which should be
// the one of the shortest paths.
func lsSortSIDs(ts []lsTLV) []lsTLV {
	slices.SortStableFunc(ts, func(a, b lsTLV) int {
		if a.T != lsTLVPrefixSID || b.T != lsTLVPrefixSID {
			return cmp.Compare(a.T, b.T)
		}
		return cmp.Compare(a.V[1], b.V[1])
	})
	return ts
}

// ---------------------------------------------------------------- IS-IS (RFC 8667)

// lsISISNodeSR collects the segment routing sub-TLVs of a node's router capability TLVs. Of
// several the first one counts, in the order of the fragments.
type lsISISNodeSR struct {
	attrs  []lsTLV
	ranges map[netip.Prefix][]lsTLV
	flex   lsFlexDefs    // bgp_ls_flex.go
	locs   []isisLocator // bgp_ls_srv6.go
}

func (n *lsISISNodeSR) add(t lsTLV) {
	if !slices.ContainsFunc(n.attrs, func(o lsTLV) bool { return o.T == t.T }) {
		n.attrs = append(n.attrs, t)
	}
}

func (n *lsISISNodeSR) capability(v []byte) {
	if len(v) < 5 {
		return
	}
	for _, s := range parseTLVs(v[5:]) {
		switch s.t {
		case isisSubSRCap, isisSubSRLB:
			if len(s.v) == 0 {
				continue
			}
			if rs, ok := decodeISISRanges(s.v); ok && len(rs) > 0 {
				t := uint16(lsTLVSRCap)
				if s.t == isisSubSRLB {
					t = lsTLVSRLB
				}
				n.add(lsSRBlocks(t, s.v[0], rs))
			}
		case isisSubSRAlgo:
			if len(s.v) > 0 {
				n.add(lsTLV{lsTLVSRAlgo, s.v})
			}
		case isisSubSRMSPref:
			if len(s.v) == 1 {
				n.add(lsTLV{lsTLVSRMSPref, s.v})
			}
		case 23: // RFC 8491
			if t, ok := lsMSD(lsTLVNodeMSD, s.v); ok {
				n.add(t)
			}
		case capSubSRv6:
			if len(s.v) >= 2 {
				n.add(lsSRv6Cap(s.v))
			}
		case isisSubFAD:
			if v[4]&1 == 0 && len(s.v) >= 4 { // a definition does not leave the level (RFC 9350 section 5.1)
				n.flex.add(s.v, isisSubs(s.v[4:]), true)
			}
		}
	}
}

// binding reads a SID/Label Binding TLV: a range of a mapping server.
func (n *lsISISNodeSR) binding(v []byte) {
	m, ok := decodeISISBinding(v)
	if !ok {
		return
	}
	nb := (int(v[4]) + 7) / 8
	for _, s := range parseTLVs(v[5+nb:]) {
		if sid, ok := isisLSPrefixSID(s); ok {
			if n.ranges == nil {
				n.ranges = map[netip.Prefix][]lsTLV{}
			}
			if len(n.ranges[m.Prefix]) == 0 { // the first one counts
				n.ranges[m.Prefix] = []lsTLV{lsRangeTLV(v[0], v[2:4], sid)}
			}
			return
		}
	}
}

func isisLSPrefixSID(s tlv) (lsTLV, bool) {
	if s.t != isisSubPfxSID || len(s.v) < 2 {
		return lsTLV{}, false
	}
	return lsSIDTLV(lsTLVPrefixSID, s.v[0], 0x0c, s.v[1], nil, s.v[2:])
}

// isisLSLinkSR is what a sub-TLV of IS reachability says about segment routing.
func isisLSLinkSR(s tlv) (lsTLV, bool) {
	switch {
	case s.t == isisSubAdjSID && len(s.v) > 2:
		return lsSIDTLV(lsTLVAdjSID, s.v[0], 0x30, s.v[1], nil, s.v[2:])
	case s.t == isisSubLANAdj && len(s.v) > 8:
		return lsSIDTLV(lsTLVLANAdjSID, s.v[0], 0x30, s.v[1], s.v[2:8], s.v[8:])
	case s.t == 15: // RFC 8491
		return lsMSD(lsTLVLinkMSD, s.v)
	}
	return lsTLV{}, false
}

// isisLSPrefixSR is the same for the sub-TLVs of a prefix.
func isisLSPrefixSR(subs []tlv) []lsTLV {
	var out []lsTLV
	for _, s := range subs {
		if t, ok := isisLSPrefixSID(s); ok {
			out = append(out, t)
		}
		switch {
		case s.t == isisSubPfxAttr && len(s.v) > 0:
			out = append(out, lsTLV{lsTLVPfxAttr, s.v})
		case s.t == 11 && len(s.v) == 4, s.t == 12 && len(s.v) == 16: // RFC 7794
			out = append(out, lsTLV{lsTLVSourceID, s.v})
		case s.t == isisSubFAPM && len(s.v) == 5:
			out = lsFlexMetric(out, s.v[0], 0, s.v[1:])
		}
	}
	return lsSortSIDs(out)
}

// ---------------------------------------------------------------- OSPFv2 (RFC 8665)

type lsOSPFSRLink struct {
	typ      uint8
	id, data uint32
	attrs    []lsTLV
}

// lsOSPFSR is what the opaque LSAs say about segment routing. The keys are those of
// sr_ospf.go.
type lsOSPFSR struct {
	nodes  map[ospfSRScope][]lsTLV
	flex   map[ospfSRScope]*lsFlexDefs
	links  map[ospfSRScope][]lsOSPFSRLink
	pfx    map[ospfSRKey][]lsTLV
	ranges map[ospfSRKey]lsTLV
}

func (d *lsOSPFDB) segmentRouting() *lsOSPFSR {
	s := &lsOSPFSR{nodes: map[ospfSRScope][]lsTLV{}, flex: map[ospfSRScope]*lsFlexDefs{}, links: map[ospfSRScope][]lsOSPFSRLink{},
		pfx: map[ospfSRKey][]lsTLV{}, ranges: map[ospfSRKey]lsTLV{}}
	var ls []*ospfLSA
	for i := range d.lsas {
		if isSROpaque(d.lsas[i].lsaKey) {
			ls = append(ls, &d.lsas[i])
		}
	}
	// of several LSAs for one thing the one with the lowest ID counts (RFC 7684, RFC 7770)
	slices.SortFunc(ls, func(a, b *ospfLSA) int { return cmp.Compare(a.ID, b.ID) })
	for _, l := range ls {
		s.read(l)
	}
	for sc, f := range s.flex {
		s.nodes[sc] = append(s.nodes[sc], f.tlvs(lsProtoOSPF)...)
	}
	return s
}

func (s *lsOSPFSR) read(l *ospfLSA) {
	defer recoverInput("ospf segment routing", nil)
	sc := ospfSRScope{area: l.Area, as: l.Type == lsaOpaqueAS, adv: l.Adv}
	ts, ok := parseOTLVs(l.body())
	if !ok {
		return
	}
	switch uint8(l.ID >> 24) {
	case ospfOpaqueRI:
		if s.flex[sc] == nil {
			s.flex[sc] = &lsFlexDefs{}
		}
		s.nodes[sc] = lsOSPFNode(s.nodes[sc], s.flex[sc], l.body(), false)
	case ospfOpaqueLink:
		for _, t := range ts {
			if t.t == ospfTLVLink && len(t.v) >= 12 {
				if x, ok := ospfLSLink(t.v); ok {
					s.links[sc] = append(s.links[sc], x)
				}
				return // one per LSA (RFC 7684 section 3)
			}
		}
	case ospfOpaquePfx:
		for _, t := range ts {
			s.prefixTLV(sc, t)
		}
	}
}

// lsOSPFNode adds what a router information LSA says to have: of things said twice the first
// counts. v6 is for OSPFv3, whose LSA can have SRv6 capabilities as well.
func lsOSPFNode(have []lsTLV, flex *lsFlexDefs, body []byte, v6 bool) []lsTLV {
	i, err := decodeOSPFRI(body)
	if err != nil {
		return have
	}
	add := func(t lsTLV) {
		if !slices.ContainsFunc(have, func(o lsTLV) bool { return o.T == t.T }) {
			have = append(have, t)
		}
	}
	if len(i.SRGB) > 0 {
		add(lsSRBlocks(lsTLVSRCap, 0, i.SRGB))
	}
	if len(i.Algos) > 0 {
		add(lsTLV{lsTLVSRAlgo, i.Algos})
	}
	if len(i.SRLB) > 0 {
		add(lsSRBlocks(lsTLVSRLB, 0, i.SRLB))
	}
	if i.Pref != nil {
		add(lsTLV{lsTLVSRMSPref, []byte{*i.Pref}})
	}
	ts, _ := parseOTLVs(body)
	for _, t := range ts {
		switch {
		case t.t == riNodeMSD: // RFC 8476
			if m, ok := lsMSD(lsTLVNodeMSD, t.v); ok {
				add(m)
			}
		case t.t == riSRv6Caps && v6 && len(t.v) >= 2:
			add(lsSRv6Cap(t.v))
		case t.t == ospfTLVFAD && len(t.v) >= 4:
			if subs, ok := parseOTLVs(t.v[4:]); ok {
				flex.add(t.v, subs, false)
			}
		}
	}
	return have
}

func ospfLSLink(v []byte) (lsOSPFSRLink, bool) {
	x := lsOSPFSRLink{typ: v[0], id: binary.BigEndian.Uint32(v[4:]), data: binary.BigEndian.Uint32(v[8:])}
	subs, ok := parseOTLVs(v[12:])
	if !ok {
		return x, false
	}
	for _, s := range subs {
		var t lsTLV
		ok := false
		switch {
		case s.t == ospfSubAdjSID && len(s.v) > 4 && s.v[2] == 0: // s.v[2]: the topology
			t, ok = lsSIDTLV(lsTLVAdjSID, s.v[0], 0x60, s.v[3], nil, s.v[4:])
		case s.t == ospfSubLANAdj && len(s.v) > 8 && s.v[2] == 0:
			t, ok = lsSIDTLV(lsTLVLANAdjSID, s.v[0], 0x60, s.v[3], s.v[4:8], s.v[8:])
		case s.t == 6: // RFC 8476
			t, ok = lsMSD(lsTLVLinkMSD, s.v)
		}
		if ok {
			x.attrs = append(x.attrs, t)
		}
	}
	return x, true
}

func (s *lsOSPFSR) prefixTLV(sc ospfSRScope, t otlv) {
	v := t.v
	var bits int
	var addr, rest []byte
	switch {
	case t.t == ospfTLVPrefix && len(v) >= 8 && v[2] == 0: // v[2]: IPv4 unicast
		bits, addr, rest = int(v[1]), v[4:8], v[8:]
	case t.t == ospfTLVPfxRange && len(v) >= 12 && v[1] == 0:
		bits, addr, rest = int(v[0]), v[8:12], v[12:]
	default:
		return
	}
	subs, ok := parseOTLVs(rest)
	if !ok || bits > 32 {
		return
	}
	k := ospfSRKey{ospfSRScope: sc, p: netip.PrefixFrom(addr4(addr), bits).Masked()}
	var out []lsTLV
	for _, x := range subs {
		switch {
		case x.t == ospfSubPfxSID && len(x.v) > 4 && x.v[2] == 0:
			if sid, ok := lsSIDTLV(lsTLVPrefixSID, x.v[0], 0x0c, x.v[3], nil, x.v[4:]); ok {
				out = append(out, sid)
			}
		case x.t == 4 && len(x.v) == 4: // RFC 9084
			out = append(out, lsTLV{lsTLVSourceRID, x.v})
		case x.t == 5 && (len(x.v) == 4 || len(x.v) == 16):
			out = append(out, lsTLV{lsTLVSourceID, x.v})
		case x.t == ospfSubFAPM && len(x.v) == 8:
			out = lsFlexMetric(out, x.v[0], x.v[1], x.v[4:])
		}
	}
	if t.t == ospfTLVPrefix {
		k.rt = v[0]
		if s.pfx[k] == nil {
			s.pfx[k] = lsSortSIDs(append(out, lsTLV{lsTLVPfxAttr, v[3:4]}))
		}
		return
	}
	for _, x := range out {
		if _, have := s.ranges[k]; !have && x.T == lsTLVPrefixSID && v[2]|v[3] != 0 {
			s.ranges[k] = lsRangeTLV(v[4], v[2:4], x)
		}
	}
}

func (s *lsOSPFSR) nodeTLVs(area, rid uint32) []lsTLV {
	if t := s.nodes[ospfSRScope{area: area, adv: rid}]; t != nil {
		return t
	}
	return s.nodes[ospfSRScope{as: true, adv: rid}]
}

func (s *lsOSPFSR) linkTLVs(area, rid uint32, l routerLink) []lsTLV {
	for _, x := range s.links[ospfSRScope{area: area, adv: rid}] {
		if x.typ == l.Type && x.id == l.ID && x.data == l.Data {
			return x.attrs
		}
	}
	return nil
}

// prefixTLVs are those of the extended prefix advertisement that belongs to a prefix: of
// the same router and scope, and of its route type or of an unspecified one.
func (s *lsOSPFSR) prefixTLVs(sc ospfSRScope, rt uint8, p netip.Prefix) []lsTLV {
	if t := s.pfx[ospfSRKey{sc, rt, p}]; t != nil {
		return t
	}
	return s.pfx[ospfSRKey{sc, ospfRTAny, p}]
}

// mappings reports the ranges of mapping servers. Such an advertisement says nothing about
// the kind of route the prefixes are, so the NLRI has no route type, and without a metric
// it does not claim that the prefix can be reached (section 2.3.5).
func (s *lsOSPFSR) mappings(c *lsObjects, areas map[uint32]*lsOSPFArea, reachable map[uint32]bool) {
	for k, t := range s.ranges {
		node := &lsNodeDesc{AS: c.o.AS, ID: lsRouterID(k.adv)}
		if !k.as {
			a := areas[k.area]
			if a == nil || !a.reach[lsOSPFVertex{rid: k.adv}] {
				continue
			}
			node = a.desc(lsOSPFVertex{rid: k.adv}, c.o.AS)
		} else if !reachable[k.adv] {
			continue
		}
		c.prefix(node, k.p, nil, 0, []lsTLV{t})
	}
}

// ---------------------------------------------------------------- as text

func lsFlagLetters(f byte, names string) string {
	var out []string
	for i, n := range strings.Fields(names) {
		if f&(0x80>>i) != 0 && n != "-" {
			out = append(out, n)
		}
	}
	return cmp.Or(strings.Join(out, ","), "none")
}

func lsSIDText(b []byte) (string, bool) {
	switch len(b) {
	case 3:
		return fmt.Sprintf("label %d", srGet3(b)&mplsLabelMax), true
	case 4:
		return fmt.Sprintf("index %d", binary.BigEndian.Uint32(b)), true
	}
	return "", false
}

func lsBlocksText(v []byte) (string, bool) {
	var out []string
	for v = v[2:]; len(v) > 0; {
		if len(v) < 10 || binary.BigEndian.Uint16(v[3:]) != lsTLVSIDLabel || binary.BigEndian.Uint16(v[5:]) != 3 {
			return "", false
		}
		r, ok := srRange(srGet3(v), srGet3(v[7:])&mplsLabelMax)
		if !ok {
			return "", false
		}
		out, v = append(out, r.String()), v[10:]
	}
	return strings.Join(out, " "), len(out) > 0
}

// lsSRValue explains the segment routing TLVs of an object of protocol proto; false: it is
// another TLV, or not of its form.
func lsSRValue(proto uint8, t uint16, v []byte) (string, bool) {
	isis := proto == lsProtoISIS1 || proto == lsProtoISIS2
	flags := func(f byte, isisNames, ospf string) string {
		if isis {
			return " flags " + lsFlagLetters(f, isisNames)
		}
		return " flags " + lsFlagLetters(f, ospf)
	}
	switch t {
	case lsTLVNodeMSD, lsTLVLinkMSD:
		if len(v) == 0 || len(v)%2 != 0 {
			return "", false
		}
		var out []string
		for x := range slices.Chunk(v, 2) {
			out = append(out, fmt.Sprintf("type-%d:%d", x[0], x[1]))
		}
		return strings.Join(out, " "), true
	case lsTLVSRCap, lsTLVSRLB:
		if len(v) < 12 {
			return "", false
		}
		s, ok := lsBlocksText(v)
		if ok && isis && t == lsTLVSRCap {
			s += " flags " + lsFlagLetters(v[0], "I V")
		}
		return s, ok
	case lsTLVSRAlgo:
		var out []string
		for _, a := range v {
			out = append(out, strconv.Itoa(int(a)))
		}
		return strings.Join(out, " "), len(v) > 0
	case lsTLVSRMSPref:
		if len(v) != 1 {
			return "", false
		}
		return strconv.Itoa(int(v[0])), true
	case lsTLVAdjSID:
		if len(v) < 4 {
			return "", false
		}
		s, ok := lsSIDText(v[4:])
		return s + fmt.Sprintf(" weight %d", v[1]) + flags(v[0], "F B V L S P", "B V L G P"), ok
	case lsTLVLANAdjSID:
		n := 4
		if isis {
			n = 6
		}
		if len(v) < 4+n {
			return "", false
		}
		nbr := ""
		if isis {
			nbr = sysID(v[4:10]).String()
		} else {
			nbr = addr4(v[4:8]).String()
		}
		s, ok := lsSIDText(v[4+n:])
		return s + fmt.Sprintf(" neighbor %s weight %d", nbr, v[1]) + flags(v[0], "F B V L S P", "B V L G P"), ok
	case lsTLVPrefixSID:
		if len(v) < 4 {
			return "", false
		}
		s, ok := lsSIDText(v[4:])
		return s + fmt.Sprintf(" algorithm %d", v[1]) + flags(v[0], "R N P E V L", "- NP M E V L"), ok
	case lsTLVRange:
		if len(v) < 4 {
			return "", false
		}
		subs, err := parseLSTLVs(v[4:])
		if err != nil {
			return "", false
		}
		s := fmt.Sprintf("size %d", binary.BigEndian.Uint16(v[2:])) + flags(v[0], "F M S D A", "IA")
		for _, x := range subs {
			if y, ok := lsSRValue(proto, x.T, x.V); ok && x.T == lsTLVPrefixSID {
				s += ": " + y
			}
		}
		return s, true
	case lsTLVPfxAttr:
		if len(v) == 0 {
			return "", false
		}
		switch {
		case isis:
			return lsFlagLetters(v[0], "X R N E A"), true
		case proto == lsProtoOSPF:
			return lsFlagLetters(v[0], "A N"), true
		case proto == lsProtoOSPF6:
			return lsFlagLetters(v[0], ospf6PfxNames), true
		}
	case lsTLVSourceID, lsTLVSourceRID:
		if a, ok := netip.AddrFromSlice(v); ok && (t == lsTLVSourceID || len(v) == 4) {
			return a.String(), true
		}
	}
	if s, ok := lsFlexValue(proto, t, v); ok {
		return s, true
	}
	return lsSRv6Value(proto, t, v)
}
