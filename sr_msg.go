package main

import (
	"encoding/binary"
	"errors"
	"maps"
	"net/netip"
	"slices"
)

// Segment routing on the wire: the IS-IS sub-TLVs of RFC 8667 and the OSPFv2 opaque
// LSAs of RFC 8665, 7684 and 7770. No build tags and no state: sr_isis.go and
// sr_ospf.go use these.

const srDefaultPreference = 128 // of a mapping server that announces none (RFC 8661)

// srPrefixSID is a Prefix-SID as both protocols carry it. An absolute label only means
// something at the router that advertised it.
type srPrefixSID struct {
	Index    uint32 // or the label
	Absolute bool
	NoPHP    bool // P (IS-IS), NP (OSPF): the penultimate router keeps a label
	ExplNull bool // E: and that label is explicit null
	Node     bool // N: the prefix names one router
	Readv    bool // R (IS-IS): passed on from another level or protocol
	Mapped   bool // M (OSPF): from a mapping server
	Algo     uint8
}

func srLabel3(v uint32) []byte { return []byte{byte(v >> 16), byte(v >> 8), byte(v)} }

func srGet3(b []byte) uint32 { return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]) }

// srRange makes a block from a range size and its first label; ok is false for one that
// is empty or not all labels.
func srRange(size, first uint32) (SRBlock, bool) {
	if size == 0 || first < mplsLabelMin || uint64(first)+uint64(size)-1 > mplsLabelMax {
		return SRBlock{}, false
	}
	return SRBlock{first, first + size - 1}, true
}

// srRangesUsable reports whether a list of blocks may be used: RFC 8660 2.3 has a
// router with overlapping blocks treated as one without any.
func srRangesUsable(rs []SRBlock) bool {
	for i, r := range rs {
		for _, o := range rs[:i] {
			if r.overlaps(o) {
				return false
			}
		}
	}
	return len(rs) > 0
}

// srLabelOf is the label index i stands for in a list of blocks (RFC 8660 2.4).
func srLabelOf(rs []SRBlock, i uint32) (uint32, bool) {
	for _, r := range rs {
		if i < r.size() {
			return r.Lo + i, true
		}
		i -= r.size()
	}
	return 0, false
}

// ---------------------------------------------------------------- IS-IS

const (
	tlvRouterCap    = 242
	tlvSRBinding    = 149
	isisSubSRCap    = 2  // of 242
	isisSubSRAlgo   = 19 // of 242
	isisSubSRLB     = 22 // of 242
	isisSubSRMSPref = 24 // of 242
	isisSubPfxSID   = 3  // of the prefix reachability TLVs and 149
	isisSubPfxAttr  = 4  // of the prefix reachability TLVs (RFC 7794)
	isisSubAdjSID   = 31 // of 22
	isisSubLANAdj   = 32 // of 22

	isisMaxSubTLVs = 244 // what an extended IS reachability entry has room for
)

// isisRouterCap is one Router Capability TLV. scope is its flags octet (S and D).
func isisRouterCap(rid netip.Addr, scope byte, subs ...[]byte) []byte {
	a := rid.As4()
	v := append(a[:], scope)
	for _, s := range subs {
		v = append(v, s...)
	}
	return appendTLV(nil, tlvRouterCap, v)
}

func isisSRRanges(v []byte, rs []SRBlock) []byte {
	for _, r := range rs {
		v = append(v, srLabel3(r.size())...)
		v = appendTLV(v, 1, srLabel3(r.Lo))
	}
	return v
}

func isisSRCap(rs []SRBlock) []byte {
	return appendTLV(nil, isisSubSRCap, isisSRRanges([]byte{0xc0}, rs)) // I and V: labels for IPv4 and IPv6
}

func isisSRLB(r SRBlock) []byte {
	return appendTLV(nil, isisSubSRLB, isisSRRanges([]byte{0}, []SRBlock{r}))
}

func isisPrefixSID(s srPrefixSID) []byte {
	var f byte
	for _, x := range []struct {
		on  bool
		bit byte
	}{{s.Readv, 0x80}, {s.Node, 0x40}, {s.NoPHP, 0x20}, {s.ExplNull, 0x10}, {s.Absolute, 0x0c}} {
		if x.on {
			f |= x.bit
		}
	}
	v := []byte{f, s.Algo}
	if s.Absolute {
		v = append(v, srLabel3(s.Index)...)
	} else {
		v = binary.BigEndian.AppendUint32(v, s.Index)
	}
	return appendTLV(nil, isisSubPfxSID, v)
}

func decodeISISPrefixSID(v []byte) (srPrefixSID, bool) {
	if len(v) < 5 {
		return srPrefixSID{}, false
	}
	f := v[0]
	s := srPrefixSID{Readv: f&0x80 != 0, Node: f&0x40 != 0, NoPHP: f&0x20 != 0, ExplNull: f&0x10 != 0, Algo: v[1]}
	switch {
	case f&0x0c == 0 && len(v) == 6:
		s.Index = binary.BigEndian.Uint32(v[2:])
	case f&0x0c == 0x0c && len(v) == 5:
		s.Index, s.Absolute = srGet3(v[2:])&mplsLabelMax, true
	default:
		return srPrefixSID{}, false // RFC 8667 2.1.1.1: other combinations are ignored
	}
	return s, true
}

// srAdjSID is an adjacency SID with a label.
type srAdjSID struct {
	V6     bool
	Backup bool
	Weight uint8
	Label  uint32
	Nbr    sysID // LAN: the neighbor (IS-IS)
	NbrRID uint32
	LAN    bool
}

func isisAdjSID(a srAdjSID) []byte {
	f := byte(0x30) // V and L: a label of this router
	if a.V6 {
		f |= 0x80
	}
	v := []byte{f, a.Weight}
	t := uint8(isisSubAdjSID)
	if a.LAN {
		t, v = isisSubLANAdj, append(v, a.Nbr[:]...)
	}
	return appendTLV(nil, t, append(v, srLabel3(a.Label)...))
}

func decodeISISAdjSID(t uint8, v []byte) (srAdjSID, bool) {
	a := srAdjSID{LAN: t == isisSubLANAdj}
	n := 2
	if a.LAN {
		n = 8
	}
	if len(v) != n+3 || v[0]&0x30 != 0x30 {
		return a, false // an index (V and L clear) is not used by the MPLS data plane here
	}
	a.V6, a.Backup, a.Weight = v[0]&0x80 != 0, v[0]&0x40 != 0, v[1]
	if a.LAN {
		copy(a.Nbr[:], v[2:8])
	}
	a.Label = srGet3(v[n:]) & mplsLabelMax
	return a, true
}

// isisSRInfo is what a Router Capability TLV says about segment routing.
type isisSRInfo struct {
	RouterID netip.Addr
	HasSRGB  bool
	SRGB     []SRBlock
	SRLB     []SRBlock
	Algos    []uint8
	Pref     *uint8
}

func decodeISISRanges(v []byte) ([]SRBlock, bool) {
	var out []SRBlock
	for v = v[1:]; len(v) > 0; {
		if len(v) < 5 || v[3] != 1 || len(v) < 5+int(v[4]) {
			return nil, false
		}
		size, l, sid := srGet3(v), int(v[4]), v[5:]
		if l != 3 {
			return nil, false // an index as the first label has no meaning here
		}
		r, ok := srRange(size, srGet3(sid)&mplsLabelMax)
		if !ok {
			return nil, false
		}
		out = append(out, r)
		v = sid[l:]
	}
	return out, true
}

func decodeISISRouterCap(v []byte) (i isisSRInfo, err error) {
	defer recoverInput("isis router capability", &err)
	if len(v) < 5 {
		return i, errors.New("short router capability")
	}
	i.RouterID = netip.AddrFrom4([4]byte(v[:4]))
	for _, s := range parseTLVs(v[5:]) {
		switch {
		case s.t == isisSubSRCap && len(s.v) > 0 && !i.HasSRGB: // the first one counts
			i.HasSRGB = true
			if rs, ok := decodeISISRanges(s.v); ok && srRangesUsable(rs) {
				i.SRGB = rs
			}
		case s.t == isisSubSRLB && len(s.v) > 0 && i.SRLB == nil:
			if rs, ok := decodeISISRanges(s.v); ok && srRangesUsable(rs) {
				i.SRLB = rs
			}
		case s.t == isisSubSRAlgo && i.Algos == nil:
			i.Algos = append([]uint8{}, s.v...)
		case s.t == isisSubSRMSPref && len(s.v) == 1:
			p := s.v[0]
			i.Pref = &p
		}
	}
	return i, nil
}

// isisBinding is a SID/Label Binding TLV with a prefix SID: a mapping server entry.
func isisBinding(m srMapping) []byte {
	f := byte(0)
	if m.Prefix.Addr().Is6() {
		f |= 0x80
	}
	if m.Attach {
		f |= 0x08
	}
	v := []byte{f, 0, byte(m.Range >> 8), byte(m.Range), byte(m.Prefix.Bits())}
	v = append(v, m.Prefix.Addr().AsSlice()[:(m.Prefix.Bits()+7)/8]...)
	return appendTLV(nil, tlvSRBinding, append(v, isisPrefixSID(srPrefixSID{Index: m.Index})...))
}

func decodeISISBinding(v []byte) (_ srMapping, ok bool) {
	defer recoverInput("isis sid binding", nil)
	if len(v) < 5 || v[0]&0x40 != 0 { // M: a mirror context, not a mapping
		return srMapping{}, false
	}
	size := 4
	if v[0]&0x80 != 0 {
		size = 16
	}
	n := int(v[4])
	nb := (n + 7) / 8
	if n > 8*size || len(v) < 5+nb {
		return srMapping{}, false
	}
	a := make([]byte, size)
	copy(a, v[5:5+nb])
	addr, _ := netip.AddrFromSlice(a)
	m := srMapping{Prefix: netip.PrefixFrom(addr, n).Masked(), Range: uint32(binary.BigEndian.Uint16(v[2:])), Attach: v[0]&0x08 != 0}
	for _, s := range parseTLVs(v[5+nb:]) {
		if s.t != isisSubPfxSID {
			continue
		}
		if sid, ok := decodeISISPrefixSID(s.v); ok && !sid.Absolute && sid.Algo == 0 && m.Range > 0 {
			m.Index = sid.Index
			return m, true
		}
	}
	return srMapping{}, false
}

// ---------------------------------------------------------------- OSPFv2

const (
	ospfOpaqueRI   = 4 // router information (RFC 7770)
	ospfOpaquePfx  = 7 // extended prefix (RFC 7684)
	ospfOpaqueLink = 8 // extended link (RFC 7684)

	ospfTLVSRAlgo   = 8 // of router information
	ospfTLVSRGB     = 9
	ospfTLVSRLB     = 14
	ospfTLVSRMSPref = 15
	ospfTLVPrefix   = 1 // of extended prefix
	ospfTLVPfxRange = 2
	ospfTLVLink     = 1 // of extended link
	ospfSubPfxSID   = 2 // of an extended prefix or range
	ospfSubAdjSID   = 2 // of an extended link
	ospfSubLANAdj   = 3
)

func ospfOpaqueID(typ uint8, instance uint32) uint32 { return uint32(typ)<<24 | instance&0xffffff }

// appendOTLV appends a TLV of an OSPF opaque LSA: 16 bit type and length, padded to
// four octets.
func appendOTLV(b []byte, t uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, t)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	b = append(b, v...)
	return append(b, make([]byte, (4-len(v)%4)%4)...)
}

type otlv struct {
	t uint16
	v []byte
}

// parseOTLVs splits TLVs; ok is false when a length runs past the end, which
// makes the whole LSA malformed (RFC 7684, 7770).
func parseOTLVs(b []byte) (out []otlv, ok bool) {
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, false
		}
		l := int(binary.BigEndian.Uint16(b[2:]))
		if 4+l > len(b) {
			return nil, false
		}
		out = append(out, otlv{binary.BigEndian.Uint16(b), b[4 : 4+l]})
		b = b[min(4+(l+3)&^3, len(b)):]
	}
	return out, true
}

// ospfSRInfo is what a router information LSA says about segment routing.
type ospfSRInfo struct {
	SRGB  []SRBlock
	SRLB  []SRBlock
	Algos []uint8
	Pref  *uint8
	Defs  []flexDef // flexible algorithms (flexalgo_ospf.go)
	SRv6  bool      // srv6_ospf6.go
	MSD   map[uint8]int
}

func ospfSRRange(t uint16, r SRBlock) []byte {
	return appendOTLV(nil, t, append(append(srLabel3(r.size()), 0), appendOTLV(nil, 1, srLabel3(r.Lo))...))
}

func encodeOSPFRI(i ospfSRInfo) []byte {
	b := appendOTLV(nil, ospfTLVSRAlgo, i.Algos)
	for _, r := range i.SRGB {
		b = append(b, ospfSRRange(ospfTLVSRGB, r)...)
	}
	for _, r := range i.SRLB {
		b = append(b, ospfSRRange(ospfTLVSRLB, r)...)
	}
	if i.Pref != nil {
		b = appendOTLV(b, ospfTLVSRMSPref, []byte{*i.Pref, 0, 0, 0})
	}
	for _, d := range i.Defs {
		b = append(b, ospfFlexDef(&d)...)
	}
	if i.SRv6 {
		b = appendOTLV(b, riSRv6Caps, []byte{0, 0, 0, 0})
	}
	if len(i.MSD) > 0 {
		var v []byte
		for _, t := range slices.Sorted(maps.Keys(i.MSD)) {
			v = append(v, t, byte(i.MSD[t]))
		}
		b = appendOTLV(b, riNodeMSD, v)
	}
	return b
}

func decodeOSPFRI(b []byte) (i ospfSRInfo, err error) {
	defer recoverInput("ospf router information", &err)
	ts, ok := parseOTLVs(b)
	if !ok {
		return i, errors.New("malformed router information LSA")
	}
	bad := false
	for _, t := range ts {
		switch t.t {
		case ospfTLVSRAlgo:
			if i.Algos == nil { // the first one counts
				i.Algos = append([]uint8{}, t.v...)
			}
		case ospfTLVSRGB, ospfTLVSRLB:
			r, ok := decodeOSPFRange(t.v)
			switch {
			case t.t == ospfTLVSRGB && !ok:
				bad = true
			case t.t == ospfTLVSRGB:
				i.SRGB = append(i.SRGB, r)
			case ok:
				i.SRLB = append(i.SRLB, r)
			}
		case ospfTLVSRMSPref:
			if len(t.v) == 4 && i.Pref == nil {
				p := t.v[0]
				i.Pref = &p
			}
		case riSRv6Caps:
			i.SRv6 = i.SRv6 || len(t.v) >= 2
		case riNodeMSD:
			if i.MSD == nil { // the first one counts
				i.MSD = map[uint8]int{}
				for v := t.v; len(v) >= 2; v = v[2:] {
					i.MSD[v[0]] = int(v[1])
				}
			}
		case ospfTLVFAD:
			if d, ok := decodeOSPFFlexDef(t.v); ok && !slices.ContainsFunc(i.Defs, func(x flexDef) bool { return x.Algo == d.Algo }) {
				i.Defs = append(i.Defs, d)
			}
		}
	}
	if bad || !srRangesUsable(i.SRGB) {
		i.SRGB = nil
	}
	if !srRangesUsable(i.SRLB) {
		i.SRLB = nil
	}
	return i, nil
}

func decodeOSPFRange(v []byte) (SRBlock, bool) {
	if len(v) < 4 {
		return SRBlock{}, false
	}
	subs, ok := parseOTLVs(v[4:])
	if !ok {
		return SRBlock{}, false
	}
	for _, s := range subs {
		if s.t == 1 && len(s.v) == 3 {
			return srRange(srGet3(v), srGet3(s.v)&mplsLabelMax)
		}
	}
	return SRBlock{}, false
}

func ospfPrefixSID(s srPrefixSID) []byte {
	var f byte
	for _, x := range []struct {
		on  bool
		bit byte
	}{{s.NoPHP, 0x40}, {s.Mapped, 0x20}, {s.ExplNull, 0x10}, {s.Absolute, 0x0c}} {
		if x.on {
			f |= x.bit
		}
	}
	v := []byte{f, 0, 0, s.Algo}
	if s.Absolute {
		v = append(v, srLabel3(s.Index)...)
	} else {
		v = binary.BigEndian.AppendUint32(v, s.Index)
	}
	return appendOTLV(nil, ospfSubPfxSID, v)
}

func decodeOSPFPrefixSID(v []byte) (srPrefixSID, bool) {
	if len(v) < 7 || v[2] != 0 { // v[2]: the topology; only the default one
		return srPrefixSID{}, false
	}
	f := v[0]
	s := srPrefixSID{NoPHP: f&0x40 != 0, Mapped: f&0x20 != 0, ExplNull: f&0x10 != 0, Algo: v[3]}
	switch {
	case f&0x0c == 0 && len(v) == 8:
		s.Index = binary.BigEndian.Uint32(v[4:])
	case f&0x0c == 0x0c && len(v) == 7:
		s.Index, s.Absolute = srGet3(v[4:])&mplsLabelMax, true
	default:
		return srPrefixSID{}, false
	}
	return s, true
}

// ospfExtPrefix is an Extended Prefix TLV with its SIDs, or (Range > 0) an Extended
// Prefix Range TLV.
type ospfExtPrefix struct {
	RouteType uint8 // 0 unspecified, 1 intra-area, 3 inter-area, 5 external, 7 NSSA
	Prefix    netip.Prefix
	Attached  bool
	Node      bool
	Range     uint32
	Inter     bool // of a range: it came from another area
	SIDs      []srPrefixSID
	FAPM      []ospfFAPM // metrics in flexible algorithms
}

func encodeOSPFExtPrefix(p ospfExtPrefix) []byte {
	a := p.Prefix.Addr().As4()
	var v []byte
	t := uint16(ospfTLVPrefix)
	if p.Range > 0 {
		f := byte(0)
		if p.Inter {
			f = 0x80
		}
		t, v = ospfTLVPfxRange, []byte{byte(p.Prefix.Bits()), 0, byte(p.Range >> 8), byte(p.Range), f, 0, 0, 0}
	} else {
		f := byte(0)
		if p.Attached {
			f |= 0x80
		}
		if p.Node {
			f |= 0x40
		}
		v = []byte{p.RouteType, byte(p.Prefix.Bits()), 0, f}
	}
	v = append(v, a[:]...)
	for _, s := range p.SIDs {
		v = append(v, ospfPrefixSID(s)...)
	}
	for _, m := range p.FAPM {
		v = append(v, ospfPrefixMetric(m)...)
	}
	return appendOTLV(nil, t, v)
}

func decodeOSPFExtPrefix(b []byte) (out []ospfExtPrefix, err error) {
	defer recoverInput("ospf extended prefix", &err)
	ts, ok := parseOTLVs(b)
	if !ok {
		return nil, errors.New("malformed extended prefix LSA")
	}
	for _, t := range ts {
		var p ospfExtPrefix
		var bits int
		var addr, rest []byte
		switch {
		case t.t == ospfTLVPrefix && len(t.v) >= 8 && t.v[2] == 0:
			p.RouteType, bits = t.v[0], int(t.v[1])
			p.Attached, p.Node = t.v[3]&0x80 != 0, t.v[3]&0x40 != 0
			addr, rest = t.v[4:8], t.v[8:]
		case t.t == ospfTLVPfxRange && len(t.v) >= 12 && t.v[1] == 0:
			bits, p.Range, p.Inter = int(t.v[0]), uint32(binary.BigEndian.Uint16(t.v[2:])), t.v[4]&0x80 != 0
			addr, rest = t.v[8:12], t.v[12:]
			if p.Range == 0 {
				continue
			}
		default:
			continue
		}
		subs, ok := parseOTLVs(rest)
		if !ok {
			return nil, errors.New("malformed extended prefix LSA")
		}
		if bits > 32 {
			continue
		}
		p.Prefix = netip.PrefixFrom(netip.AddrFrom4([4]byte(addr)), bits).Masked()
		for _, s := range subs {
			switch s.t {
			case ospfSubPfxSID:
				if sid, ok := decodeOSPFPrefixSID(s.v); ok {
					sid.Node = p.Node
					p.SIDs = append(p.SIDs, sid)
				}
			case ospfSubFAPM:
				if m, ok := decodeOSPFPrefixMetric(s.v); ok {
					p.FAPM = append(p.FAPM, m)
				}
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// ospfExtLink is an Extended Link TLV with its adjacency SIDs.
type ospfExtLink struct {
	Type     uint8 // of the link in the router LSA
	ID, Data uint32
	SIDs     []srAdjSID
	Attr     flexAttr   // to send, for flexible algorithms
	ASLA     []flexASLA // received (flexalgo_ospf.go)
}

func encodeOSPFExtLink(l ospfExtLink) []byte {
	v := []byte{l.Type, 0, 0, 0}
	v = binary.BigEndian.AppendUint32(v, l.ID)
	v = binary.BigEndian.AppendUint32(v, l.Data)
	if !l.Attr.empty() {
		v = append(v, ospfASLA(l.Attr)...)
	}
	for _, a := range l.SIDs {
		t, s := uint16(ospfSubAdjSID), []byte{0x60, 0, 0, a.Weight} // V and L: a label of this router
		if a.LAN {
			t, s = ospfSubLANAdj, binary.BigEndian.AppendUint32(s, a.NbrRID)
		}
		v = appendOTLV(v, t, append(s, srLabel3(a.Label)...))
	}
	return appendOTLV(nil, ospfTLVLink, v)
}

func decodeOSPFExtLink(b []byte) (l ospfExtLink, err error) {
	defer recoverInput("ospf extended link", &err)
	ts, ok := parseOTLVs(b)
	if !ok {
		return l, errors.New("malformed extended link LSA")
	}
	for _, t := range ts {
		if t.t != ospfTLVLink || len(t.v) < 12 {
			continue
		}
		l.Type, l.ID, l.Data = t.v[0], binary.BigEndian.Uint32(t.v[4:]), binary.BigEndian.Uint32(t.v[8:])
		subs, ok := parseOTLVs(t.v[12:])
		if !ok {
			return l, errors.New("malformed extended link LSA")
		}
		for _, s := range subs {
			if s.t == ospfSubASLA {
				if a, ok := decodeOSPFASLA(s.v); ok {
					l.ASLA = append(l.ASLA, a)
				}
				continue
			}
			n := 4
			if s.t == ospfSubLANAdj {
				n = 8
			}
			if s.t != ospfSubAdjSID && s.t != ospfSubLANAdj || len(s.v) != n+3 || s.v[0]&0x60 != 0x60 || s.v[2] != 0 {
				continue
			}
			a := srAdjSID{LAN: n == 8, Backup: s.v[0]&0x80 != 0, Weight: s.v[3], Label: srGet3(s.v[n:]) & mplsLabelMax}
			if a.LAN {
				a.NbrRID = binary.BigEndian.Uint32(s.v[4:])
			}
			l.SIDs = append(l.SIDs, a)
		}
		return l, nil // one per LSA (RFC 7684 section 3)
	}
	return l, errors.New("no extended link")
}
