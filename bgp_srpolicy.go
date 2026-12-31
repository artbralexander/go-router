package main

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Segment routing policies in BGP (SAFI 73, RFC 9830). A route is one candidate path of
// a policy: its key has the discriminator, the colour and the end point, and the Tunnel
// Encapsulation attribute the preference, the binding SID and the segment lists. This
// router takes them for itself and reflects them; it does not originate any.
//
// Who a route is for: the routers whose BGP identifier is in one of its route targets, or
// with NO_ADVERTISE and no route target, whoever gets it (section 4.2.2). The others only
// pass it on.

const (
	famSRPol4 = afiSafi(1<<8 | 73)
	famSRPol6 = afiSafi(2<<8 | 73)

	tunnelSRPolicy = 15

	// of RFC 9012, no part of a policy (section 2.3)
	srpSubColor  = 4
	srpSubEgress = 6

	srpSubPreference = 12
	srpSubBindingSID = 13
	srpSubENLP       = 14
	srpSubPriority   = 15
	srpSubSRv6BSID   = 20
	srpSubList       = 128
	srpSubPathName   = 129
	srpSubPolicyName = 130

	srpSegLabel  = 1 // type A
	srpSegWeight = 9
	srpSegSID    = 13 // type B

	srpDefaultPreference = 100
)

func isSRPolicy(f afiSafi) bool { return f == famSRPol4 || f == famSRPol6 }

var errSRPolicy = errors.New("malformed segment routing policy")

func srPolicyNLRI(disc uint32, k srteKey) nlri {
	fam := famSRPol4
	if k.Endpoint.Is6() {
		fam = famSRPol6
	}
	b := binary.BigEndian.AppendUint32(nil, disc)
	b = binary.BigEndian.AppendUint32(b, k.Color)
	return nlri{Fam: fam, EVPN: string(append(b, k.Endpoint.AsSlice()...))}
}

func decodeSRPolicyKey(n nlri) (disc uint32, k srteKey, ok bool) {
	b := []byte(n.EVPN)
	if want := 12 + 12*btoi(n.Fam == famSRPol6); len(b) != want {
		return 0, k, false
	}
	k.Color = binary.BigEndian.Uint32(b[4:])
	k.Endpoint, _ = netip.AddrFromSlice(b[8:])
	return binary.BigEndian.Uint32(b), k, true
}

func srPolicyKeyString(n nlri) string {
	d, k, ok := decodeSRPolicyKey(n)
	if !ok {
		return fmt.Sprintf("sr-policy:%x", n.EVPN)
	}
	return fmt.Sprintf("[%d][%d][%s]", d, k.Color, k.Endpoint)
}

// decodeSRPolicyNLRI takes the NLRI field apart. A wrong length leaves no way to find the
// next route.
func decodeSRPolicyNLRI(fam afiSafi, b []byte) ([]nlri, error) {
	size := 12 + 12*btoi(fam == famSRPol6)
	var out []nlri
	for len(b) > 0 {
		if int(b[0]) != size*8 || len(b) < 1+size {
			return nil, errSRPolicy
		}
		out = append(out, nlri{Fam: fam, EVPN: string(b[1 : 1+size])})
		b = b[1+size:]
	}
	return out, nil
}

func appendSRPolicyNLRI(b []byte, n nlri) []byte {
	return append(append(b, byte(len(n.EVPN)*8)), n.EVPN...)
}

// srPolicyAttr is what the attribute says of a candidate path.
type srPolicyAttr struct {
	Pref               uint32
	BSID               uint32
	Bind6              srte6Bind
	NeedID             bool
	PolicyName, PathNm string
	Lists              []srteList
	Problem            string // well formed, but not for this router to use
}

// decodeSRPolicyAttr reads the policy out of a Tunnel Encapsulation attribute. An error
// means that it is malformed (section 5: the route is treated as withdrawn). What is well
// formed but of no use here, such as segments of other types, is a Problem of its list.
func decodeSRPolicyAttr(v []byte) (_ *srPolicyAttr, err error) {
	defer recoverInput("sr policy", &err)
	tlvs, err := decodeTunnelEncap(v)
	if err != nil {
		return nil, err
	}
	var subs []tunnelSubTLV
	n := 0
	for _, t := range tlvs {
		if t.Type == tunnelSRPolicy {
			subs = t.Sub
			n++
		}
	}
	if n != 1 {
		return nil, errSRPolicy
	}
	p := &srPolicyAttr{Pref: srpDefaultPreference}
	seen := map[uint8]bool{}
	need6 := false
	for _, s := range subs {
		x := s.Value
		if s.Type != srpSubList {
			if seen[s.Type] {
				continue // the first one counts
			}
			seen[s.Type] = true
		}
		switch s.Type {
		case srpSubPreference:
			if len(x) != 6 {
				return nil, errSRPolicy
			}
			p.Pref = binary.BigEndian.Uint32(x[2:])
		case srpSubBindingSID:
			if len(x) != 2 && len(x) != 6 && len(x) != 18 {
				return nil, errSRPolicy
			}
			p.NeedID = x[0]&0x80 != 0 && len(x) > 2
			if len(x) == 6 {
				p.BSID = binary.BigEndian.Uint32(x[2:]) >> 12
			} else if len(x) == 18 && !seen[srpSubSRv6BSID] {
				p.Bind6 = srpBind6(x[2:])
			}
		case srpSubSRv6BSID: // section 2.4.3; it says more than the one above and counts instead
			if !srpSIDLen(x, 0x20) {
				return nil, errSRPolicy
			}
			need6 = x[0]&0x80 != 0
			p.Bind6 = srpBind6(x[2:])
		case srpSubPathName, srpSubPolicyName:
			if len(x) < 1 {
				return nil, errSRPolicy
			}
			if name := srpName(x[1:]); s.Type == srpSubPathName {
				p.PathNm = name
			} else {
				p.PolicyName = name
			}
		case srpSubList:
			l, err := decodeSRPolicyList(x)
			if err != nil {
				return nil, err
			}
			p.Lists = append(p.Lists, l)
		case srpSubENLP:
			// the packet goes without an Explicit NULL label, which the document leaves to
			// the head end
			if len(x) != 3 {
				return nil, errSRPolicy
			}
		case srpSubPriority:
			if len(x) != 2 {
				return nil, errSRPolicy
			}
		case srpSubColor, srpSubEgress:
		default: // section 4.2.2: not usable, as nobody here knows what it asks for
			p.Problem = cmp.Or(p.Problem, fmt.Sprintf("sub-TLV %d is not supported", s.Type))
		}
	}
	p.NeedID = p.NeedID || need6
	return p, nil
}

// srpSIDLen checks the length of a value with an SRv6 SID: 18, or 26 with the behavior and
// the structure of the SID, whose presence a flag tells (sections 2.4.3 and 2.4.4.2.2).
func srpSIDLen(v []byte, flag byte) bool {
	return len(v) == 18 && v[0]&flag == 0 || len(v) == 26 && v[0]&flag != 0
}

// srpBind6 is an SRv6 binding SID, with its behavior and structure if they are there. A SID
// of zeros leaves the choice to this router.
func srpBind6(x []byte) srte6Bind {
	a, _ := netip.AddrFromSlice(x[:16])
	b := srte6Bind{SID: a}
	if a.IsUnspecified() {
		b = srte6Bind{Any: true}
	} else if !sidAddr(a) {
		b.Problem = fmt.Sprintf("binding SID %s cannot be a SID", a)
	}
	if len(x) == 24 {
		switch v := binary.BigEndian.Uint16(x[16:]); v {
		case 0, sidEndB6, sidEndB6Red, sidOpaque:
		default:
			b.Problem = cmp.Or(b.Problem, fmt.Sprintf("binding SID %s: behavior %s is not supported", a, sidBehaviorName(v)))
		}
	}
	return b
}

// srpName is a name from outside, fit for a terminal.
func srpName(b []byte) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, string(b[:min(len(b), 64)]))
}

func decodeSRPolicyList(x []byte) (l srteList, err error) {
	if len(x) < 1 {
		return l, errSRPolicy
	}
	subs, err := decodeSubTLVs(x[1:])
	if err != nil {
		return l, err
	}
	l.Weight = 1
	verify := false // the V flag: this router must check that the SID exists
	bad := func(f string, a ...any) { l.Problem = cmp.Or(l.Problem, fmt.Sprintf(f, a...)) }
	weighed := false
	for _, s := range subs {
		v := s.Value
		switch s.Type {
		case srpSegWeight:
			if len(v) != 6 || weighed {
				return l, errSRPolicy
			}
			weighed = true
			if l.Weight = binary.BigEndian.Uint32(v[2:]); l.Weight == 0 {
				bad("its weight is 0")
			}
		case srpSegLabel:
			if len(v) != 6 {
				return l, errSRPolicy
			}
			label := binary.BigEndian.Uint32(v[2:]) >> 12
			if label < mplsLabelMin {
				bad("segment %d is the reserved label %d", len(l.Segs)+1, label)
			}
			l.Segs = append(l.Segs, srteSeg{Label: label})
		case srpSegSID: // the behavior and structure of the SID change nothing here
			if !srpSIDLen(v, 0x10) {
				return l, errSRPolicy
			}
			a, _ := netip.AddrFromSlice(v[2:18])
			if !sidAddr(a) {
				bad("segment %d, %s, cannot be a SID", len(l.Segs)+1, a)
			}
			verify = verify || v[0]&0x80 != 0
			l.Segs = append(l.Segs, srteSeg{SID: a})
		default:
			// a segment that is left out would make another path of it
			bad("segment type %d is not supported, only labels (type A) and SRv6 SIDs (type B)", s.Type)
		}
	}
	l.Trust = len(l.Segs) > 0 && l.Segs[0].isSID() && !verify
	return l, nil
}

// checkSRPolicy judges the attributes of an UPDATE with policies: "" or why its routes are
// treated as withdrawn (sections 4.2.1 and 5).
func checkSRPolicy(a *pathAttrs) string {
	if len(a.TunnelEncap) == 0 {
		return "TUNNEL_ENCAPSULATION is missing or malformed"
	}
	if _, err := decodeSRPolicyAttr(a.TunnelEncap); err != nil {
		return "TUNNEL_ENCAPSULATION: " + err.Error()
	}
	if !slices.ContainsFunc(a.ExtCommunities, func(c uint64) bool { return uint16(c>>48) == ecTransIPv4RT }) && !slices.Contains(a.Communities, commNoAdvertise) {
		return "a segment routing policy needs a route target with an IPv4 address or NO_ADVERTISE"
	}
	return ""
}

// srPolicyForUs reports whether this router is to use the route.
func srPolicyForUs(a *pathAttrs, id netip.Addr) bool {
	targets := 0
	for _, c := range a.ExtCommunities {
		if !isRouteTarget(c) {
			continue
		}
		targets++
		if uint16(c>>48) == ecTransIPv4RT && u32ToAddr(uint32(c>>16)) == id {
			return true
		}
	}
	return targets == 0 && slices.Contains(a.Communities, commNoAdvertise)
}

// srPolicyCandidate is what the manager gets of a best path, or nil when it is nothing for
// this router.
func (b *BGP) srPolicyCandidate(n nlri, best *bgpPath) *srteBGPCand {
	if best == nil || best.src == nil || !srPolicyForUs(best.Attrs, b.routerID) {
		return nil
	}
	disc, k, ok := decodeSRPolicyKey(n)
	p, err := decodeSRPolicyAttr(best.Attrs.TunnelEncap)
	if !ok || err != nil || k.Color == 0 {
		return nil
	}
	c := &srteBGPCand{srteKey: k, srteCand: srteCand{Pref: p.Pref, Origin: srteFromBGP, Disc: disc, Name: cmp.Or(p.PathNm, p.PolicyName),
		BSID: p.BSID, Bind6: p.Bind6, NeedID: p.NeedID, Lists: p.Lists, Problem: p.Problem}}
	c.Node = srteNode{b.cfg.ASN, best.src.remoteID}
	if o := best.Attrs.OriginatorID; o.IsValid() {
		c.Node.ID = o
	}
	if !best.src.peer.ibgp {
		c.Node.AS = best.src.peer.remoteAS()
	}
	if k.Endpoint.IsUnspecified() {
		c.Problem = "policies without an end point are not supported"
	}
	return c
}

// ---------------------------------------------------------------- show

func bgpSRPolicyNode(fam afiSafi) *cliNode {
	return kw("sr-policy", "Segment routing policies",
		kw("summary", "Summary of BGP neighbor status").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary(fam.String()) }),
	).do(func(c *cliCtx, _ []string) error { return c.showBGPSRPolicy(fam) })
}

func (c *cliCtx) showBGPSRPolicy(fam afiSafi) error {
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/rib", &rib); err != nil {
		return err
	}
	sys := c.bgpSystem()
	fmt.Fprintf(c.out, "BGP table version is 0, local router ID is %s, local AS %d\n", sys.RouterID, sys.ASN)
	fmt.Fprintln(c.out, "Status codes:  * valid, > best, i internal")
	fmt.Fprintln(c.out, "Routes:        [discriminator][color][end point]")
	fmt.Fprintln(c.out)
	rows := slices.DeleteFunc(rib, func(r BGPRouteStatus) bool { return r.Family != fam.String() })
	slices.SortStableFunc(rows, func(a, b BGPRouteStatus) int { return strings.Compare(a.Prefix, b.Prefix) })
	w := c.tab()
	fmt.Fprintln(w, "   \tRoute\tNext Hop\tFrom\tFor this router\tExtended Communities")
	for _, r := range rows {
		use := "no"
		if r.SRPolicy {
			use = "yes"
		}
		fmt.Fprintf(w, " %s\t%s\t%s\t%s\t%s\t%s\n", bgpStatus(r, false), r.Prefix, r.NextHop, r.From, use, orDash(r.ExtComm))
	}
	return w.Flush()
}
