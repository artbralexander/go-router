package main

// Netlink encodings of SRv6 (no build tags: the bytes are tested on every platform).
//
//   - Local SIDs are IPv6 routes with a "seg6local" lightweight tunnel: what the kernel
//     does with a packet to the SID.
//   - A VPN route points at the router's own SRv6 device (an ip6tnl in "external" mode)
//     with an "ip6" lightweight tunnel that names the outer destination, the SID. On the
//     wire that is H.Encaps.Red with a policy of one segment: an IPv6 header and nothing
//     else (RFC 8986 section 5.2). Why not the kernel's own "seg6" tunnel is explained in
//     docs/srv6.md: it takes packets past the forward chain of the firewall.
//   - "seg6" with a segment list is encoded too, for policies with more than one segment.

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strconv"
)

const (
	lwtunnelEncapIP6       = 4
	lwtunnelEncapSeg6      = 5
	lwtunnelEncapSeg6Local = 7

	lwtunnelIP6ID       = 1
	lwtunnelIP6Dst      = 2
	lwtunnelIP6Src      = 3
	lwtunnelIP6HopLimit = 4

	seg6IPTunnelSRH = 1

	seg6LocalAction   = 1
	seg6LocalSRH      = 2
	seg6LocalNH4      = 4
	seg6LocalNH6      = 5
	seg6LocalOIF      = 7
	seg6LocalVRFTable = 9
	seg6LocalCounters = 10
	seg6LocalFlavors  = 11

	seg6LocalCntPackets = 2
	seg6LocalCntBytes   = 3
	seg6LocalCntErrors  = 4

	seg6LocalFlvOp     = 1
	seg6LocalFlvBlock  = 2
	seg6LocalFlvNodeFn = 3
	seg6FlvNextCSID    = 1 << 4

	seg6ActEnd        = 1
	seg6ActEndX       = 2
	seg6ActEndDX2     = 4
	seg6ActEndDX6     = 5
	seg6ActEndDX4     = 6
	seg6ActEndDT6     = 7
	seg6ActEndDT4     = 8
	seg6ActEndB6Encap = 10
	seg6ActEndDT46    = 16
)

// Modes of the kernel's seg6 encapsulation.
const (
	seg6ModeInline = iota
	seg6ModeEncap
	seg6ModeL2Encap
	seg6ModeEncapRed
	seg6ModeL2EncapRed
)

// srv6Hop is the "seg6local" form of a local SID.
type srv6Action struct {
	Action   int
	VRFTable uint32     // End.DT4, End.DT6, End.DT46
	NextHop  netip.Addr // End.X, End.DX4, End.DX6
	OutIf    int        // End.DX2
	// NEXT-CSID (micro-SIDs): the lengths of the block and of what this SID consumes
	Block, NodeFn int
	Lists         string // End.B6.Encaps: the segment lists of its policy (srv6ListsText)
	SRH           string // End.B6.Encaps: the routing header it adds (a string, so that == works)
}

// seg6LocalEncap is the RTA_ENCAP payload of a local SID, with counters.
func seg6LocalEncap(a srv6Action) []byte {
	b := rtattr(nil, seg6LocalAction, nlU32(uint32(a.Action)))
	if a.SRH != "" {
		b = rtattr(b, seg6LocalSRH, []byte(a.SRH))
	}
	if a.VRFTable != 0 {
		b = rtattr(b, seg6LocalVRFTable, nlU32(a.VRFTable))
	}
	if a.NextHop.Is4() {
		b = rtattr(b, seg6LocalNH4, a.NextHop.AsSlice())
	} else if a.NextHop.Is6() {
		b = rtattr(b, seg6LocalNH6, a.NextHop.AsSlice())
	}
	if a.OutIf != 0 {
		b = rtattr(b, seg6LocalOIF, nlU32(uint32(a.OutIf)))
	}
	if a.Block != 0 {
		f := rtattr(nil, seg6LocalFlvOp, nlU32(seg6FlvNextCSID))
		f = rtattr(f, seg6LocalFlvBlock, []byte{byte(a.Block)})
		f = rtattr(f, seg6LocalFlvNodeFn, []byte{byte(a.NodeFn)})
		b = rtattr(b, seg6LocalFlavors|nlaFNested, f)
	}
	var c []byte
	for _, t := range []uint16{seg6LocalCntPackets, seg6LocalCntBytes, seg6LocalCntErrors} {
		c = rtattr(c, t, make([]byte, 8))
	}
	return rtattr(b, seg6LocalCounters|nlaFNested, c)
}

func rtmsg6(typ uint16, p netip.Prefix, table uint32) []byte {
	tb, scope := uint8(table), uint8(rtScopeUniverse)
	if table > 255 {
		tb = 0
	}
	if typ == rtmDelRoute {
		scope = rtScopeNowhere
	}
	body := []byte{afINET6, uint8(p.Bits()), 0, 0, tb, rtprotStatic, scope, rtnUnicast, 0, 0, 0, 0}
	body = rtattr(body, rtaDst, p.Addr().AsSlice())
	return rtattr(body, rtaTable, nlU32(table))
}

// seg6LocalMsg is the route of a local SID. oif is any device but the loopback, which
// would turn the route into a discard one.
func seg6LocalMsg(typ uint16, p netip.Prefix, table uint32, oif int, a srv6Action) []byte {
	b := rtmsg6(typ, p, table)
	if typ == rtmDelRoute {
		return b
	}
	if a.Lists != "" { // a policy's binding SID (srv6_policy.go)
		return append(b, seg6B6Attrs(srv6ListsOf(a.Lists), oif)...)
	}
	b = rtattr(b, rtaOif, nlU32(uint32(oif)))
	b = rtattr(b, rtaEncapType, binary.NativeEndian.AppendUint16(nil, lwtunnelEncapSeg6Local))
	return rtattr(b, rtaEncap|nlaFNested, seg6LocalEncap(a))
}

// srv6NeighMsg is the route that stands for an adjacency: a made-up address of the SID
// table, reached through the neighbor's link-local address. End.X looks its next hop up as
// an ordinary address, and a link-local one says nothing about the interface.
func srv6NeighMsg(typ uint16, a netip.Addr, table uint32, gw netip.Addr, oif int) []byte {
	b := rtmsg6(typ, netip.PrefixFrom(a, 128), table)
	if typ == rtmDelRoute {
		return b
	}
	b = rtattr(b, rtaGateway, gw.WithZone("").AsSlice())
	return rtattr(b, rtaOif, nlU32(uint32(oif)))
}

// srv6EncapIP6 is the RTA_ENCAP payload that puts a packet in an IPv6 header to a SID. For a
// path through the device of the SRv6 policies pol is the tunnel ID, which its program
// reads (srv6_policy_bpf.go), and the SID may be missing.
func srv6EncapIP6(src, sid netip.Addr, pol uint32) []byte {
	if !sid.IsValid() {
		sid = netip.IPv6Unspecified()
	}
	if !src.IsValid() { // the program has the source address
		src = netip.IPv6Unspecified()
	}
	b := rtattr(nil, lwtunnelIP6ID, binary.BigEndian.AppendUint64(nil, uint64(pol)))
	b = rtattr(b, lwtunnelIP6Dst, sid.AsSlice())
	b = rtattr(b, lwtunnelIP6Src, src.AsSlice())
	return rtattr(b, lwtunnelIP6HopLimit, []byte{64})
}

// srv6EncapAttrs appends the encapsulation attributes of a route or of one of its paths.
func srv6EncapAttrs(b []byte, src, sid netip.Addr, pol uint32) []byte {
	b = rtattr(b, rtaEncapType, binary.NativeEndian.AppendUint16(nil, lwtunnelEncapIP6))
	return rtattr(b, rtaEncap|nlaFNested, srv6EncapIP6(src, sid, pol))
}

// seg6Encap is the RTA_ENCAP payload of the kernel's own encapsulation with a segment
// list, segs in the order of travel (struct seg6_iptunnel_encap: the mode and the routing
// header of RFC 8754, which holds the list backwards).
func seg6Encap(mode int, segs []netip.Addr) []byte {
	return rtattr(nil, seg6IPTunnelSRH, append(binary.NativeEndian.AppendUint32(nil, uint32(mode)), srhBytes(segs)...))
}

// srhBytes is a routing header with all of segs.
func srhBytes(segs []netip.Addr) []byte {
	n := len(segs)
	b := []byte{0, byte(2 * n), srhType, byte(n - 1), byte(n - 1), 0, 0, 0}
	for i := n - 1; i >= 0; i-- {
		b = append(b, segs[i].AsSlice()...)
	}
	return b
}

// seg6Counters reads packets, bytes and errors from the route of a local SID.
func seg6Counters(route map[uint16][]byte) (c [3]uint64, ok bool) {
	cnt := parseAttrs(parseAttrs(route[rtaEncap])[seg6LocalCounters])
	for i, t := range []uint16{seg6LocalCntPackets, seg6LocalCntBytes, seg6LocalCntErrors} {
		if v := cnt[t]; len(v) == 8 {
			c[i], ok = binary.NativeEndian.Uint64(v), true
		}
	}
	return c, ok
}

// parseSRv6Route reads a route of the SID table from a dump: its destination and the
// counters of a local SID.
func parseSRv6Route(m []byte) (p netip.Prefix, c [3]uint64, ok bool) {
	if len(m) < 12 || m[0] != afINET6 {
		return p, c, false
	}
	a := parseAttrs(m[12:])
	if t := a[rtaTable]; len(t) != 4 || binary.NativeEndian.Uint32(t) != srv6Table {
		return p, c, false
	}
	dst := a[rtaDst]
	if len(dst) != 16 || m[1] > 128 {
		return p, c, false
	}
	c, _ = seg6Counters(a)
	return netip.PrefixFrom(netip.AddrFrom16([16]byte(dst)), int(m[1])), c, true
}

// parseSRv6Rules lists the input interfaces of "ip -6 -j rule show pref 960".
func parseSRv6Rules(out []byte) ([]string, error) {
	var rules []struct {
		Iif   string `json:"iif"`
		Table string `json:"table"`
	}
	if len(out) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(out, &rules); err != nil {
		return nil, err
	}
	var names []string
	for _, r := range rules {
		if r.Iif != "" && r.Table == strconv.Itoa(srv6Table) {
			names = append(names, r.Iif)
		}
	}
	return names, nil
}
