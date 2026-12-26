package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Multicast in an EVPN, the wire formats of RFC 9251: selective multicast routes (type 6:
// a VTEP has receivers of a group), membership report and leave synch routes (types 7 and
// 8, between the VTEPs of an Ethernet segment), the multicast flags and the EVI-RT extended
// communities; and the kernel's messages for multicast entries of bridges and VXLAN
// devices. Portable, so tested on every platform.
//
// The key of each of these routes is its value without the last octets: the flags, and
// before them in type 8 four reserved octets and the maximum response time. Those travel
// beside the key as they came, so that a route reflector passes them on unchanged, and a
// route whose flags change stays the same route.

const (
	evpnSMET      = 6
	evpnJoinSync  = 7
	evpnLeaveSync = 8

	// flags of the three routes. IPv6 has one version less: its bit 1 is MLDv1, 2 is MLDv2
	mcV1      = 1
	mcV2      = 2
	mcV3      = 4
	mcExclude = 8

	ecMcastFlags = 0x0609
	mcProxyIGMP  = 1 << 32 // the flags field is octets 2 and 3 of the community
	mcProxyMLD   = 2 << 32
	ecEVIRT0     = 0x060a // route target of a two-octet AS
	ecEVIRT1     = 0x060b // of an IPv4 address
	ecEVIRT2     = 0x060c // of a four-octet AS
	ecEVIRT3     = 0x060d // of an IPv6 address: not one of ours
)

// mcTail is how many octets at the end of a route are not in its key.
func mcTail(typ uint8) int {
	if typ == evpnLeaveSync {
		return 6
	}
	return 1
}

func isMcastRoute(typ uint8) bool { return typ >= evpnSMET && typ <= evpnLeaveSync }

// mcParse reads the value of a type 6, 7 or 8 route without its tail.
func (r *evpnRoute) mcParse(v []byte) error {
	take := func(n int) []byte {
		if len(v) < n {
			return nil
		}
		b := v[:n]
		v = v[n:]
		return b
	}
	rd := take(8)
	if rd == nil {
		return errEVPN
	}
	copy(r.RD[:], rd)
	if r.Type != evpnSMET {
		esi := take(10)
		if esi == nil {
			return errEVPN
		}
		copy(r.ESI[:], esi)
	}
	tag := take(4)
	if tag == nil {
		return errEVPN
	}
	r.EthTag = binary.BigEndian.Uint32(tag)
	for _, a := range []*netip.Addr{&r.Src, &r.Grp, &r.IP} {
		x, n, err := readIP(v)
		if err != nil {
			return err
		}
		*a, v = x, v[n:]
	}
	if len(v) != 0 || !r.IP.IsValid() || r.Src.IsValid() && r.Grp.IsValid() && r.Src.BitLen() != r.Grp.BitLen() {
		return errEVPN
	}
	return nil
}

func (r *evpnRoute) mcKey() []byte {
	b := append([]byte(nil), r.RD[:]...)
	if r.Type != evpnSMET {
		b = append(b, r.ESI[:]...)
	}
	b = binary.BigEndian.AppendUint32(b, r.EthTag)
	b = appendIP(b, r.Src)
	b = appendIP(b, r.Grp)
	return appendIP(b, r.IP)
}

func (r *evpnRoute) mcTailBytes() []byte {
	if n := mcTail(r.Type); len(r.Tail) != n {
		return make([]byte, n)
	}
	return r.Tail
}

// mcFlags and mcRespTime read the tail; the time is in tenths of a second, as in a query.
func (r *evpnRoute) mcFlags() uint8 {
	if len(r.Tail) == 0 {
		return 0
	}
	return r.Tail[len(r.Tail)-1]
}

func (r *evpnRoute) mcRespTime() int {
	if len(r.Tail) != 6 {
		return 0
	}
	return int(r.Tail[4])
}

// mcLeaveNum is the synchronization number of a type 8 route: another one is another leave.
func (r *evpnRoute) mcLeaveNum() uint32 {
	if len(r.Tail) != 6 {
		return 0
	}
	return binary.BigEndian.Uint32(r.Tail)
}

func mcAddrText(a netip.Addr) string {
	if !a.IsValid() {
		return "[*]"
	}
	return fmt.Sprintf("[%d]:[%s]", a.BitLen(), a)
}

func (r *evpnRoute) mcString() string {
	s := fmt.Sprintf("RD %s [%d]:[%d]:", r.RD, r.Type, r.EthTag)
	if r.Type != evpnSMET {
		s += "[" + esiID(r.ESI).String() + "]:"
	}
	return s + mcAddrText(r.Src) + ":" + mcAddrText(r.Grp) + ":" + mcAddrText(r.IP)
}

// mcFlagsText names the versions and the filter mode of a route's flags.
func mcFlagsText(f uint8, v6 bool) string {
	names := []string{"IGMPv1", "IGMPv2", "IGMPv3"}
	if v6 {
		names = []string{"MLDv1", "MLDv2", "bit 2"}
	}
	s := ""
	for i, n := range names {
		if f&(1<<i) != 0 {
			if s != "" {
				s += "+"
			}
			s += n
		}
	}
	if s == "" {
		s = "none"
	}
	if f&mcExclude != 0 {
		s += " exclude"
	}
	return s
}

// mcFlagsOK tells whether flags can be right (RFC 9251 sections 9.7 and 10); a route with
// others counts as withdrawn. Reserved bits, and the filter mode where it means nothing,
// are ignored.
func mcFlagsOK(f uint8, src, grp netip.Addr) bool {
	if !grp.IsValid() {
		return !src.IsValid() // everything: the versions do not matter
	}
	if grp.Is4() {
		if src.IsValid() {
			return f&(mcV1|mcV2|mcV3) == mcV3
		}
		return f&(mcV2|mcV3) != 0
	}
	if f&mcV3 != 0 {
		return false
	}
	if src.IsValid() {
		return f&(mcV1|mcV2) == mcV2
	}
	return f&(mcV1|mcV2) != 0
}

// ---------------------------------------------------------------- extended communities

func mcastFlagsEC(igmp, mld bool) uint64 {
	c := uint64(ecMcastFlags) << 48
	if igmp {
		c |= mcProxyIGMP
	}
	if mld {
		c |= mcProxyMLD
	}
	return c
}

// mcastFlagsFrom: a community without a flag is malformed and is ignored.
func mcastFlagsFrom(cs []uint64) (igmp, mld bool) {
	for _, c := range cs {
		if uint16(c>>48) == ecMcastFlags {
			igmp, mld = igmp || c&mcProxyIGMP != 0, mld || c&mcProxyMLD != 0
		}
	}
	return igmp, mld
}

// eviRT names the route target of a VNI without being one: a synch route must not reach
// every VTEP of the VNI.
func eviRT(rt uint64) uint64 {
	t := uint64(ecEVIRT0)
	switch uint16(rt >> 48) {
	case ecTransIPv4RT:
		t = ecEVIRT1
	case ecTransAS4RT:
		t = ecEVIRT2
	}
	return t<<48 | rt&0xffffffffffff
}

// eviRTFrom is the route target that the one EVI-RT community of a route names.
func eviRTFrom(cs []uint64) (rt uint64, ok bool) {
	n := 0
	for _, c := range cs {
		t := uint64(0)
		switch uint16(c >> 48) {
		case ecEVIRT0:
			t = ecTransAS2RT
		case ecEVIRT1:
			t = ecTransIPv4RT
		case ecEVIRT2:
			t = ecTransAS4RT
		case ecEVIRT3:
		default:
			continue
		}
		n++
		rt, ok = t<<48|c&0xffffffffffff, t != 0
	}
	return rt, ok && n == 1
}

func mcExtCommString(c uint64) string {
	if uint16(c>>48) == ecMcastFlags {
		s := "Mcast-Flags:"
		igmp, mld := mcastFlagsFrom([]uint64{c})
		switch {
		case igmp && mld:
			return s + "IGMP-proxy+MLD-proxy"
		case igmp:
			return s + "IGMP-proxy"
		case mld:
			return s + "MLD-proxy"
		}
		return s + "none"
	}
	if rt, ok := eviRTFrom([]uint64{c}); ok {
		return "EVI-" + extCommString(rt)
	}
	return fmt.Sprintf("0x%016x", c)
}

// ---------------------------------------------------------------- kernel

const (
	rtmNewMDB = 84
	rtmDelMDB = 85
	rtmGetMDB = 86

	mdbaSetEntry      = 1
	mdbaSetEntryAttrs = 2
	mdbeAttrSource    = 1
	mdbeAttrRtprot    = 4
	mdbeAttrDst       = 5

	mdbaMDB          = 1
	mdbaMDBEntry     = 1
	mdbaMDBEntryInfo = 1
	mdbaEntrySource  = 4 // MDBA_MDB_EATTR_SOURCE
	mdbaEntryDst     = 6 // MDBA_MDB_EATTR_DST

	mdbPermanent = 1

	iflaBrMcastRouter    = 22
	iflaBrMcastSnooping  = 23
	iflaBrMcastUseIfaddr = 24
	iflaBrMcastQuerier   = 25
	iflaBrMcastIGMPVer   = 43
	iflaBrMcastMLDVer    = 44
	iflaBrportMcRouter   = 25
	brMcRouterOff        = 0
	brMcRouterAuto       = 1
	brMcRouterPermanent  = 2
	mdbEntryLen          = 28 // struct br_mdb_entry, padded
	brPortMsgLen         = 8  // struct br_port_msg
)

// mdbEntry is a multicast entry of a bridge port, or (Dst valid) of a VXLAN device. An
// unspecified group with Dst is the VXLAN device's entry for all other groups.
type mdbEntry struct {
	Grp, Src netip.Addr
	Dst      netip.Addr
}

// mdbMsg is the body of RTM_NEWMDB and RTM_DELMDB: dev is the bridge or the VXLAN device,
// port the bridge port or again the VXLAN device.
func mdbMsg(dev, port int, e mdbEntry) []byte {
	b := make([]byte, brPortMsgLen)
	b[0] = 7 // AF_BRIDGE
	binary.NativeEndian.PutUint32(b[4:], uint32(dev))
	x := make([]byte, mdbEntryLen)
	binary.NativeEndian.PutUint32(x, uint32(port))
	x[4] = mdbPermanent
	copy(x[8:], e.Grp.AsSlice())
	proto := uint16(0x0800)
	if e.Grp.Is6() {
		proto = 0x86dd
	}
	binary.BigEndian.PutUint16(x[24:], proto)
	b = rtattr(b, mdbaSetEntry, x)
	var a []byte
	if e.Src.IsValid() {
		a = rtattr(a, mdbeAttrSource, e.Src.AsSlice())
	}
	if e.Dst.IsValid() {
		a = rtattr(a, mdbeAttrDst, e.Dst.AsSlice())
	}
	if a != nil {
		b = rtattr(b, mdbaSetEntryAttrs|nlaFNested, a)
	}
	return b
}

// mdbParse reads the permanent entries of device dev from a message of an RTM_GETMDB dump,
// by port.
func mdbParse(b []byte, dev int, take func(port int, e mdbEntry)) {
	if len(b) < brPortMsgLen || int(binary.NativeEndian.Uint32(b[4:])) != dev {
		return
	}
	eachAttr(parseAttrs(b[brPortMsgLen:])[mdbaMDB], func(t uint16, entry []byte) {
		if t&^nlaFNested != mdbaMDBEntry {
			return
		}
		eachAttr(entry, func(t uint16, info []byte) {
			if t&^nlaFNested != mdbaMDBEntryInfo || len(info) < mdbEntryLen || info[4] != mdbPermanent {
				return
			}
			var e mdbEntry
			switch binary.BigEndian.Uint16(info[24:]) {
			case 0x0800:
				e.Grp = addr4(info[8:12])
			case 0x86dd:
				e.Grp = netip.AddrFrom16([16]byte(info[8:24]))
			default:
				return
			}
			at := parseAttrs(info[mdbEntryLen:])
			e.Src, _ = netip.AddrFromSlice(at[mdbaEntrySource])
			e.Dst, _ = netip.AddrFromSlice(at[mdbaEntryDst])
			take(int(binary.NativeEndian.Uint32(info)), e)
		})
	})
}

// eachAttr walks attributes of which several may have the same type.
func eachAttr(b []byte, f func(t uint16, v []byte)) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		f(binary.NativeEndian.Uint16(b[2:]), b[4:n])
		b = b[min((n+3)&^3, len(b)):]
	}
}
