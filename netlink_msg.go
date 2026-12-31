package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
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
	rtaMetrics   = 8
	rtaxMTU      = 2 // inside rtaMetrics
	rtaMultipath = 9
	rtaTable     = 15
	rtaVia       = 18
	rtaEncapType = 21
	rtaEncap     = 22

	rtTableMain     = 254
	rtScopeUniverse = 0
	rtScopeLink     = 253
	rtScopeNowhere  = 255
	rtnUnicast      = 1
	rtnBlackhole    = 6
	rtnUnreachable  = 7
	rtnProhibit     = 8
	rtnhFOnlink     = 4
	rtprotStatic    = 4

	rtaNewDst = 19

	rtprotLDP = 193 // the number FRR and iproute2 use for LDP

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
	case "babel":
		return 42 // RTPROT_BABEL
	case "ospf", "ospf6", ospf6IPv4: // as FRR: one number for both versions
		return 188
	case "rip":
		return 189
	case "ripng":
		return 190 // as FRR
	case "eigrp", "eigrp6":
		return 192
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
	if typ == rtmNewRoute && family == afINET && !r.NextHop.IsValid() && r.Ifindex > 0 && len(r.Alt) == 0 {
		scope = rtScopeLink // a route to an interface, without a gateway
	}
	// struct rtmsg
	body := []byte{family, uint8(r.Prefix.Bits()), 0, 0, tb, routeProto(r.Proto), scope, routeType(r.Type)}
	body = binary.NativeEndian.AppendUint32(body, flags)
	body = rtattr(body, rtaDst, r.Prefix.Addr().AsSlice())
	if table != rtTableMain {
		body = rtattr(body, rtaTable, nlU32(table))
	}
	if typ == rtmNewRoute && behindLocal(r.Prefix, table) {
		body = rtattr(body, rtaPriority, nlU32(1))
	}
	if r.Type != "" {
		return body // a discard route has no next hop; the delete must name the type too
	}
	if typ == rtmNewRoute {
		if m := routeMTU(r); m != 0 { // macsec_mtu.go
			body = rtattr(body, rtaMetrics|nlaFNested, rtattr(nil, rtaxMTU, nlU32(uint32(m))))
		}
		nh := r.NextHop.Unmap()
		if r.Prefix.Addr().Is6() && nh.Is4() {
			// IPv6 prefix via an IPv4 next hop (EVPN type-5 VTEP): IPv6 rejects
			// RTA_VIA, so use the IPv4-mapped address on-link, as FRR does (the
			// router MAC neighbor entry exists for it too)
			nh = netip.AddrFrom16(nh.As16())
		}
		if len(r.Alt) > 0 {
			// labels go inside each next hop
			return rtattr(body, rtaMultipath, multipathNHs(r))
		} else {
			if nh.IsValid() {
				body = gatewayAttr(body, r.Prefix.Addr(), nh)
			}
			if r.Ifindex > 0 {
				body = rtattr(body, rtaOif, nlU32(uint32(r.Ifindex)))
			}
		}
		if (r.SID.IsValid() || r.pol != 0) && r.SIDSrc.IsValid() { // srv6_msg.go
			return srv6EncapAttrs(body, r.SIDSrc, r.SID, r.pol)
		}
		if len(r.Labels) > 0 {
			body = rtattr(body, rtaEncapType, binary.NativeEndian.AppendUint16(nil, lwtunnelEncapMPLS))
			body = rtattr(body, rtaEncap|nlaFNested, rtattr(nil, mplsIPTunnelDst, mplsLabelStack(r.Labels)))
		}
	}
	return body
}

// behindLocal: an IPv4 host route in a VRF's table gets a metric, so that it comes after
// the route that makes the address the router's own. That one is in the same table, with
// metric 0. While another route for the address is found first, the kernel does not take
// the address for its own, and leaves out the subnet and broadcast routes of an interface
// that gets it, silently and for good. (In the main table there is a table before it, and
// IPv6 has metrics that do this.) A deletion without a metric matches any.
func behindLocal(p netip.Prefix, table uint32) bool {
	return p.IsSingleIP() && p.Addr().Is4() && table != rtTableMain
}

// routeType is the rtm_type of a static route's Type.
func routeType(t string) uint8 {
	switch t {
	case "blackhole":
		return rtnBlackhole
	case "unreachable":
		return rtnUnreachable
	case "prohibit":
		return rtnProhibit
	}
	return rtnUnicast
}

// gatewayAttr appends the next hop of a route to dst. An IPv4 destination with
// an IPv6 gateway (RFC 8950) needs RTA_VIA, which names the address family.
func gatewayAttr(b []byte, dst, gw netip.Addr) []byte {
	if dst.Is4() && gw.Is6() {
		return rtattr(b, rtaVia, append(binary.NativeEndian.AppendUint16(nil, afINET6), gw.AsSlice()...))
	}
	return rtattr(b, rtaGateway, gw.AsSlice())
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
	var flags byte
	if r.Onlink {
		flags = rtnhFOnlink
	}
	for _, p := range r.paths() {
		gw := p.Addr.Unmap()
		if r.Prefix.Addr().Is6() && gw.Is4() {
			gw = netip.AddrFrom16(gw.As16())
		}
		var attrs []byte
		if gw.IsValid() {
			attrs = gatewayAttr(nil, r.Prefix.Addr(), gw)
		}
		if len(p.Labels) > 0 {
			attrs = rtattr(attrs, rtaEncapType, binary.NativeEndian.AppendUint16(nil, lwtunnelEncapMPLS))
			attrs = rtattr(attrs, rtaEncap|nlaFNested, rtattr(nil, mplsIPTunnelDst, mplsLabelStack(p.Labels)))
		}
		if (p.SID.IsValid() || p.pol != 0) && r.SIDSrc.IsValid() { // srv6_msg.go
			attrs = srv6EncapAttrs(attrs, r.SIDSrc, p.SID, p.pol)
		}
		h := make([]byte, 8)
		binary.NativeEndian.PutUint16(h[0:], uint16(8+len(attrs)))
		if gw.IsValid() {
			h[2] = flags
		}
		if p.Weight > 1 {
			h[3] = p.Weight - 1 // rtnh_hops: the weight minus one
		}
		binary.NativeEndian.PutUint32(h[4:], uint32(p.Ifindex))
		out = append(append(out, h...), attrs...)
	}
	return out
}

// lfibMsg builds an AF_MPLS route for an incoming label: swap it for Out, or
// pop it when Out is empty, and send the packet to the next hop. A delete needs
// only the label.
func lfibMsg(label uint32, paths []lfibPath) []byte {
	body := []byte{afMPLS, 20, 0, 0, rtTableMain, rtprotLDP, rtScopeUniverse, rtnUnicast, 0, 0, 0, 0}
	body = rtattr(body, rtaDst, mplsLabelStack([]uint32{label}))
	nextHop := func(b []byte, p lfibPath) []byte {
		family := uint16(afINET)
		if p.NextHop.Is6() {
			family = afINET6
		}
		if p.NextHop.IsValid() { // without: pop, and into the device (an SR label that ends here)
			b = rtattr(b, rtaVia, append(binary.NativeEndian.AppendUint16(nil, family), p.NextHop.AsSlice()...))
		}
		if len(p.Out) > 0 {
			b = rtattr(b, rtaNewDst, mplsLabelStack(p.Out))
		}
		return b
	}
	switch len(paths) {
	case 0:
	case 1:
		body = nextHop(body, paths[0])
		if paths[0].Ifindex > 0 {
			body = rtattr(body, rtaOif, nlU32(uint32(paths[0].Ifindex)))
		}
	default:
		var nhs []byte
		for _, p := range paths {
			attrs := nextHop(nil, p)
			h := make([]byte, 8)
			binary.NativeEndian.PutUint16(h[0:], uint16(8+len(attrs)))
			binary.NativeEndian.PutUint32(h[4:], uint32(p.Ifindex))
			nhs = append(append(nhs, h...), attrs...)
		}
		body = rtattr(body, rtaMultipath, nhs)
	}
	return body
}

// parseLFIBRoute reads the label of an entry lfibMsg wrote, from a dump of the
// kernel's label table.
func parseLFIBRoute(b []byte) (uint32, bool) {
	if len(b) < 12 || b[0] != afMPLS || b[5] != rtprotLDP {
		return 0, false
	}
	d := parseAttrs(b[12:])[rtaDst]
	if len(d) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(d) >> 12, true
}

// parseAttrs splits a netlink attribute stream.
func parseAttrs(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		t := binary.NativeEndian.Uint16(b[2:4]) & 0x3fff
		if l < 4 || l > len(b) {
			break
		}
		out[t] = b[4:l]
		al := (l + 3) &^ 3
		if al > len(b) {
			break
		}
		b = b[al:]
	}
	return out
}

// linkKind finds IFLA_INFO_KIND inside the IFLA_LINKINFO of a link's attributes.
func linkKind(attrs []byte) string {
	const linkInfo, infoKind, typeMask = 18, 1, 0x3fff
	find := func(b []byte, want uint16) []byte {
		for len(b) >= 4 {
			n := int(binary.NativeEndian.Uint16(b))
			if n < 4 || n > len(b) {
				break
			}
			if binary.NativeEndian.Uint16(b[2:])&typeMask == want {
				return b[4:n]
			}
			b = b[min((n+3)&^3, len(b)):]
		}
		return nil
	}
	return strings.TrimRight(string(find(find(attrs, linkInfo), infoKind)), "\x00")
}

// The unreachable default of a VRF table. Without it, a lookup that finds no
// route in the VRF's table goes on to the next ip rule, the main table, and
// hosts in the VRF reach global destinations. The kernel's VRF documentation
// (Documentation/networking/vrf.rst) recommends this route with the highest
// metric short of the reserved ones, so that any default route the RIB installs
// (metric 0 for IPv4, 1024 for IPv6) wins over it. It carries protocol "boot",
// not one the RIB uses, so a RIB delete of a discard default never matches it.
const (
	vrfUnreachableMetric = 4278198272
	rtaPriority          = 6
	rtprotBoot           = 3
)

// setMasterMsg builds the RTM_NEWLINK body that puts a link into a master device. Master
// 0 must be sent too: it is what takes a link out, and leaving the attribute out changes
// nothing.
func setMasterMsg(ifindex, master int) []byte {
	return rtattr(ifInfoMsg(ifindex, 0, 0), iflaMaster, nlU32(uint32(master)))
}

// localRouteMsg builds the RTM_DELROUTE body for the route that makes an address the
// router's own on one device. The kernel adds it with the address, and again whenever the
// link comes up.
func localRouteMsg(a netip.Addr, ifindex int, table uint32) []byte {
	family := uint8(afINET)
	if a.Is6() {
		family = afINET6
	}
	tb := uint8(table)
	if table > 255 {
		tb = 0
	}
	const rtnLocal = 2
	body := []byte{family, uint8(a.BitLen()), 0, 0, tb, 0, rtScopeNowhere, rtnLocal, 0, 0, 0, 0}
	body = rtattr(body, rtaDst, a.AsSlice())
	body = rtattr(body, rtaTable, nlU32(table))
	return rtattr(body, rtaOif, nlU32(uint32(ifindex)))
}

// vrfUnreachableMsg builds the RTM_NEWROUTE/RTM_DELROUTE body of that route.
func vrfUnreachableMsg(typ uint16, table uint32, v6 bool) []byte {
	family, dst := uint8(afINET), netip.IPv4Unspecified()
	if v6 {
		family, dst = afINET6, netip.IPv6Unspecified()
	}
	tb := uint8(table)
	if table > 255 {
		tb = 0
	}
	scope := uint8(rtScopeUniverse)
	if typ == rtmDelRoute {
		scope = rtScopeNowhere
	}
	body := []byte{family, 0, 0, 0, tb, rtprotBoot, scope, rtnUnreachable, 0, 0, 0, 0}
	body = rtattr(body, rtaDst, dst.AsSlice())
	body = rtattr(body, rtaTable, nlU32(table))
	return rtattr(body, rtaPriority, nlU32(vrfUnreachableMetric))
}
