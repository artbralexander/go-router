package main

import (
	"encoding/binary"
	"net/netip"
)

// Portable rtnetlink message encoding (used by the Linux FIB; kept free of
// build tags so the exact bytes are unit-tested on every platform).

const (
	afINET  = 2
	afINET6 = 10
	afMPLS  = 28

	rtmNewRoute = 24
	rtmDelRoute = 25

	rtaDst       = 1
	rtaOif       = 4
	rtaGateway   = 5
	rtaMultipath = 9
	rtaTable     = 15
	rtaVia       = 18
	rtaEncapType = 21
	rtaEncap     = 22

	rtTableMain     = 254
	rtScopeUniverse = 0
	rtScopeNowhere  = 255
	rtnUnicast      = 1
	rtnhFOnlink     = 4
	rtprotStatic    = 4

	lwtunnelEncapMPLS = 1
	mplsIPTunnelDst   = 1
	nlaFNested        = 0x8000
)

func rtattr(b []byte, typ uint16, data []byte) []byte {
	l := 4 + len(data)
	h := make([]byte, 4)
	binary.NativeEndian.PutUint16(h[0:], uint16(l))
	binary.NativeEndian.PutUint16(h[2:], typ)
	b = append(b, h...)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func nlU32(v uint32) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}

func routeProto(p string) uint8 {
	switch p {
	case "bgp":
		return 186
	case "isis":
		return 187
	case "ospf":
		return 188
	case "dhcp":
		return 16 // RTPROT_DHCP
	}
	return rtprotStatic
}

// mplsLabelStack encodes labels as kernel MPLS label stack entries (label,
// bottom-of-stack on the last one, TTL 0 = inherit).
func mplsLabelStack(labels []uint32) []byte {
	var b []byte
	for i, l := range labels {
		v := l << 12
		if i == len(labels)-1 {
			v |= 1 << 8
		}
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// routeMsg builds an RTM_NEWROUTE/RTM_DELROUTE body for r in table.
func routeMsg(typ uint16, r *Route, table uint32) []byte {
	scope := uint8(rtScopeUniverse)
	if typ == rtmDelRoute {
		scope = rtScopeNowhere
	}
	family := uint8(afINET)
	if r.Prefix.Addr().Is6() {
		family = afINET6
	}
	tb := uint8(table)
	if table > 255 {
		tb = 0 // RT_TABLE_UNSPEC: RTA_TABLE carries it
	}
	var flags uint32
	if r.Onlink && typ == rtmNewRoute {
		flags |= rtnhFOnlink
	}
	// struct rtmsg
	body := []byte{family, uint8(r.Prefix.Bits()), 0, 0, tb, routeProto(r.Proto), scope, rtnUnicast}
	body = binary.NativeEndian.AppendUint32(body, flags)
	body = rtattr(body, rtaDst, r.Prefix.Addr().AsSlice())
	if table != rtTableMain {
		body = rtattr(body, rtaTable, nlU32(table))
	}
	if typ == rtmNewRoute {
		nh := r.NextHop.Unmap()
		if r.Prefix.Addr().Is6() && nh.Is4() {
			// IPv6 prefix via an IPv4 next hop (EVPN type-5 VTEP): IPv6 rejects
			// RTA_VIA, so use the IPv4-mapped address on-link, as FRR does (the
			// router MAC neighbor entry exists for it too)
			nh = netip.AddrFrom16(nh.As16())
		}
		if len(r.Alt) > 0 {
			body = rtattr(body, rtaMultipath, multipathNHs(r))
		} else {
			if nh.IsValid() {
				body = rtattr(body, rtaGateway, nh.AsSlice())
			}
			if r.Ifindex > 0 {
				body = rtattr(body, rtaOif, nlU32(uint32(r.Ifindex)))
			}
		}
		if len(r.Labels) > 0 {
			body = rtattr(body, rtaEncapType, binary.NativeEndian.AppendUint16(nil, lwtunnelEncapMPLS))
			body = rtattr(body, rtaEncap|nlaFNested, rtattr(nil, mplsIPTunnelDst, mplsLabelStack(r.Labels)))
		}
	}
	return body
}

// mplsRouteMsg builds "label L: pop and look up in the VRF device" (AF_MPLS).
func mplsRouteMsg(label uint32, vrfIdx int) []byte {
	body := []byte{afMPLS, 20, 0, 0, rtTableMain, routeProto("bgp"), rtScopeUniverse, rtnUnicast, 0, 0, 0, 0}
	body = rtattr(body, rtaDst, mplsLabelStack([]uint32{label}))
	return rtattr(body, rtaOif, nlU32(uint32(vrfIdx)))
}

// multipathNHs encodes the paths of an ECMP route as struct rtnexthop entries
// (length, flags, hops, ifindex) each followed by its RTA_GATEWAY.
func multipathNHs(r *Route) []byte {
	var out []byte
	for _, p := range r.paths() {
		gw := rtattr(nil, rtaGateway, p.Addr.Unmap().AsSlice())
		h := make([]byte, 8)
		binary.NativeEndian.PutUint16(h[0:], uint16(8+len(gw)))
		binary.NativeEndian.PutUint32(h[4:], uint32(p.Ifindex))
		out = append(append(out, h...), gw...)
	}
	return out
}
