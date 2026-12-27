package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// The BGP routes of multicast VPNs (RFC 6514: SAFI 5, "mvpn"), one per VRF and, for a flow,
// per source and group. Every PE has one of type 1; a PE that wants a source of another
// site names that PE in a route of type 7; the PE of the source announces the flow with
// type 3, and the PEs that want it answer with type 4, which has the label to send it with.
//
// The key in nlri.EVPN (the field holds any family's opaque key) is the whole route: type,
// length and value. A route of a type that is not known here is passed on.

const (
	famMVPN4 = afiSafi(1<<8 | 5)
	famMVPN6 = afiSafi(2<<8 | 5)

	mvIntraASI  = 1 // Intra-AS I-PMSI A-D: a PE has the VPN
	mvInterASI  = 2
	mvSPMSI     = 3 // S-PMSI A-D: a flow
	mvLeaf      = 4 // Leaf A-D: a PE takes the flow of an S-PMSI route
	mvSource    = 5 // Source Active A-D
	mvSharedC   = 6 // Shared Tree Join
	mvSourceC   = 7 // Source Tree Join
	mvPMSILeaf  = 1 // PMSI tunnel attribute: leaf information required
	mvPMSIBasic = 5 // its length before the tunnel identifier

	// VRF Route Import: a PE's address and the number of its VRF. As a route target
	// (mvRouteTarget) it names that one VRF.
	ecVRFImport = 0x010b
	ecSourceAS  = 0x0009
	ecSourceAS4 = 0x0209
)

var errMVPN = errors.New("malformed mvpn route")

func isMVPN(f afiSafi) bool { return f == famMVPN4 || f == famMVPN6 }

func mvFamily(v6 bool) afiSafi {
	if v6 {
		return famMVPN6
	}
	return famMVPN4
}

// mvRoute is one route of types 1 and 3 to 7.
type mvRoute struct {
	Type   byte
	RD     routeDist
	AS     uint32     // types 6 and 7: the source AS
	S, G   netip.Addr // types 3 to 7; a wildcard (RFC 6625) is not valid
	Origin netip.Addr // types 1, 3 and 4: the PE
	Key    string     // type 4: the route it answers
}

func (r *mvRoute) nlri(v6 bool) nlri {
	var v []byte
	ip := func(a netip.Addr) {
		if !a.IsValid() {
			v = append(v, 0)
			return
		}
		v = append(append(v, byte(a.BitLen())), a.AsSlice()...)
	}
	switch r.Type {
	case mvIntraASI:
		v = append(append(v, r.RD[:]...), r.Origin.AsSlice()...)
	case mvSPMSI:
		v = append(v, r.RD[:]...)
		ip(r.S)
		ip(r.G)
		v = append(v, r.Origin.AsSlice()...)
	case mvLeaf:
		v = append([]byte(r.Key), r.Origin.AsSlice()...)
	case mvSource:
		v = append(v, r.RD[:]...)
		ip(r.S)
		ip(r.G)
	case mvSharedC, mvSourceC:
		v = binary.BigEndian.AppendUint32(append(v, r.RD[:]...), r.AS)
		ip(r.S)
		ip(r.G)
	}
	return nlri{Fam: mvFamily(v6), EVPN: string(append([]byte{r.Type, byte(len(v))}, v...))}
}

// decodeMVPNKey takes a route apart.
func decodeMVPNKey(fam afiSafi, k string) (_ *mvRoute, err error) {
	defer recoverInput("mvpn route", &err)
	if len(k) < 2 || int(k[1]) != len(k)-2 {
		return nil, errMVPN
	}
	r, b, bits := &mvRoute{Type: k[0]}, []byte(k[2:]), 32
	if fam == famMVPN6 {
		bits = 128
	}
	bad := false
	take := func(n int) []byte {
		if len(b) < n {
			bad = true
			return make([]byte, n)
		}
		v := b[:n]
		b = b[n:]
		return v
	}
	ip := func() (a netip.Addr) {
		switch n := int(take(1)[0]); n {
		case 0:
		case bits:
			a, _ = netip.AddrFromSlice(take(n / 8))
		default:
			bad = true
		}
		return a
	}
	pe := func() (a netip.Addr) {
		if len(b) != 4 && len(b) != 16 {
			bad = true
			return a
		}
		a, _ = netip.AddrFromSlice(take(len(b)))
		return a.Unmap()
	}
	rd := func() { copy(r.RD[:], take(8)) }
	switch r.Type {
	case mvIntraASI:
		rd()
		r.Origin = pe()
	case mvSPMSI:
		rd()
		r.S, r.G = ip(), ip()
		r.Origin = pe()
	case mvLeaf:
		h := take(2)
		r.Key = string(h) + string(take(int(h[1])))
		r.Origin = pe()
		if !bad && h[0] == mvSPMSI {
			if in, err := decodeMVPNKey(fam, r.Key); err != nil {
				bad = true
			} else {
				r.RD, r.S, r.G = in.RD, in.S, in.G
			}
		}
	case mvSource:
		rd()
		r.S, r.G = ip(), ip()
		bad = bad || !r.S.IsValid() || !r.G.IsValid()
	case mvSharedC, mvSourceC:
		rd()
		r.AS = binary.BigEndian.Uint32(take(4))
		r.S, r.G = ip(), ip()
		bad = bad || !r.S.IsValid() || !r.G.IsValid()
	default:
		return r, nil
	}
	if bad || len(b) != 0 {
		return nil, errMVPN
	}
	return r, nil
}

// decodeMVPNNLRI splits the routes of an UPDATE. A known type whose fields do not fit is
// left out: its length is right, so the others can be used (RFC 7606 section 5.4 has the
// same rule for types that are not known).
func decodeMVPNNLRI(fam afiSafi, b []byte) (out []nlri, err error) {
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return nil, errMVPN
		}
		k := string(b[:2+int(b[1])])
		b = b[len(k):]
		if _, err := decodeMVPNKey(fam, k); err == nil {
			out = append(out, nlri{Fam: fam, EVPN: k})
		}
	}
	return out, nil
}

func (r *mvRoute) String() string {
	any := func(a netip.Addr) string {
		if !a.IsValid() {
			return "*"
		}
		return a.String()
	}
	switch r.Type {
	case mvIntraASI:
		return fmt.Sprintf("[1][%s][%s]", r.RD, r.Origin)
	case mvSPMSI:
		return fmt.Sprintf("[3][%s][%s][%s][%s]", r.RD, any(r.S), any(r.G), r.Origin)
	case mvLeaf:
		if r.Key[0] == mvSPMSI {
			in := *r
			in.Type = mvSPMSI
			if k, err := decodeMVPNKey(mvFamily(r.G.Is6()), r.Key); err == nil {
				in.Origin = k.Origin
			}
			return fmt.Sprintf("[4]%s[%s]", in.String(), r.Origin)
		}
		return fmt.Sprintf("[4][%x][%s]", r.Key, r.Origin)
	case mvSource:
		return fmt.Sprintf("[5][%s][%s][%s]", r.RD, r.S, r.G)
	case mvSharedC, mvSourceC:
		return fmt.Sprintf("[%d][%s][%d][%s][%s]", r.Type, r.RD, r.AS, r.S, r.G)
	}
	return fmt.Sprintf("[%d]", r.Type)
}

func mvKeyString(n nlri) string {
	r, err := decodeMVPNKey(n.Fam, n.EVPN)
	if err != nil {
		return fmt.Sprintf("mvpn:%x", n.EVPN)
	}
	if r.Type == mvInterASI || r.Type == 0 || r.Type > mvSourceC {
		return fmt.Sprintf("[%d][%x]", r.Type, n.EVPN[2:])
	}
	return r.String()
}

// ---------------------------------------------------------------- communities, tunnels

// mvImportEC is the VRF Route Import community of a VRF.
func mvImportEC(pe netip.Addr, num uint16) uint64 {
	return ecVRFImport<<48 | uint64(addrToU32(pe))<<16 | uint64(num)
}

// mvRouteTarget is the route target with the same value.
func mvRouteTarget(pe netip.Addr, num uint16) uint64 {
	return ecTransIPv4RT<<48 | mvImportEC(pe, num)&(1<<48-1)
}

func mvImportOf(cs []uint64) (pe netip.Addr, num uint16, ok bool) {
	for _, c := range cs {
		if c>>48 == ecVRFImport {
			return u32ToAddr(uint32(c >> 16)), uint16(c), true
		}
	}
	return
}

func mvSourceASEC(as uint32) uint64 {
	if as > 0xffff {
		return ecSourceAS4<<48 | uint64(as)<<16
	}
	return ecSourceAS<<48 | uint64(as)<<32
}

func mvSourceASOf(cs []uint64) (uint32, bool) {
	for _, c := range cs {
		switch c >> 48 {
		case ecSourceAS:
			return uint32(uint16(c >> 32)), true
		case ecSourceAS4:
			return uint32(c >> 16), true
		}
	}
	return 0, false
}

// mvExtCommText is the text of the communities of multicast VPNs, "" for others.
func mvExtCommText(c uint64) string {
	switch c >> 48 {
	case ecVRFImport:
		return fmt.Sprintf("MVPN VRF:%s:%d", u32ToAddr(uint32(c>>16)), uint16(c))
	case ecSourceAS, ecSourceAS4:
		as, _ := mvSourceASOf([]uint64{c})
		return fmt.Sprintf("MVPN AS:%d:%d", as, uint32(c)&map[bool]uint32{true: 0xffff, false: 0xffffffff}[c>>48 == ecSourceAS4])
	}
	return ""
}

// mvPMSI is a PMSI tunnel attribute with ingress replication.
func mvPMSI(leaf bool, label uint32, pe netip.Addr) []byte {
	b := pmsiIngressReplication(label<<4, pe)
	if leaf {
		b[0] = mvPMSILeaf
	}
	return b
}

// mvTunnel reads one; other tunnel types and a PE address that is none are not usable.
func mvTunnel(b []byte) (leaf bool, label uint32, pe netip.Addr, ok bool) {
	if len(b) < mvPMSIBasic || b[1] != tunnelIngressR {
		return
	}
	pe, ok = pmsiEndpoint(b)
	return b[0]&mvPMSILeaf != 0, readLabel(b[2:]) >> 4, pe, ok
}

// rtsOf are the route targets among a route's communities.
func rtsOf(cs []uint64) (out []uint64) {
	for _, c := range cs {
		if isRouteTarget(c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

// ---------------------------------------------------------------- show bgp mvpn

func init() {
	famTitle[famMVPN4.String()] = "IPv4 MVPN"
	famTitle[famMVPN6.String()] = "IPv6 MVPN"
}

// bgpMVPNNode is "show bgp ipv4|ipv6 mvpn [summary]".
func bgpMVPNNode(fam afiSafi) *cliNode {
	return kw("mvpn", "Multicast VPN routes",
		kw("summary", "Summary of BGP neighbor status").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary(fam.String()) }),
	).do(func(c *cliCtx, _ []string) error { return c.showBGPMVPN(fam) })
}

func (c *cliCtx) showBGPMVPN(fam afiSafi) error {
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/rib", &rib); err != nil {
		return err
	}
	sys := c.bgpSystem()
	fmt.Fprintf(c.out, "BGP table version is 0, local router ID is %s, local AS %d\n", sys.RouterID, sys.ASN)
	fmt.Fprintln(c.out, "Status codes:  * valid, > best, i internal")
	fmt.Fprintln(c.out, "Route types:   [1] PE of the VPN  [3] flow  [4] receiver of a flow  [5] active source\n               [6] join toward an RP  [7] join toward a source")
	fmt.Fprintln(c.out)
	rows := slices.DeleteFunc(rib, func(r BGPRouteStatus) bool { return r.Family != fam.String() })
	slices.SortStableFunc(rows, func(a, b BGPRouteStatus) int { return strings.Compare(a.Prefix, b.Prefix) })
	w := c.tab()
	fmt.Fprintln(w, "   \tRoute\tNext Hop\tLabel\tExtended Communities")
	for _, r := range rows {
		fmt.Fprintf(w, " %s\t%s\t%s\t%s\t%s\n", bgpStatus(r, false), r.Prefix, r.NextHop, orDash(r.Labels), r.ExtComm)
	}
	w.Flush()
	if len(rows) == 0 {
		fmt.Fprintln(c.out, "No routes")
	}
	return nil
}
