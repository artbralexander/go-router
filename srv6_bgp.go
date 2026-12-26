package main

// BGP services over SRv6 (RFC 9252): VPNv4 and VPNv6 routes carry the SID of the egress
// router's VRF in the BGP Prefix-SID attribute, and packets go there in an IPv6 header.
//
// The part of the SID that differs from VRF to VRF, the function, travels in the label
// field of the NLRI ("transposition"), so that the routes of all VRFs can share one
// attribute. Label and attribute therefore belong together: a router that changes the next
// hop, and with it the label, cannot pass the attribute on.
//
// A route is sent this way to neighbors with "encapsulation-type srv6" in the VPN address
// family, and routes with SIDs are used from them only. SIDs do not leave the AS otherwise
// (RFC 9252 section 9): who knows a SID and can send to it is inside the VRF.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	attrPrefixSID = 40 // RFC 8669

	psidL3Service = 5 // SRv6 L3 Service TLV
	psidL2Service = 6 // SRv6 L2 Service TLV

	psidSubSID       = 1 // SRv6 SID Information sub-TLV
	psidSubStructure = 1 // SRv6 SID Structure sub-sub-TLV
)

// srv6Service is what a service TLV says about a route.
type srv6Service struct {
	SID      netip.Addr
	Behavior uint16
	// The SID structure; all zero when the sender gave none.
	Block, Node, Func, Arg, TransLen, TransOff int
}

func (s srv6Service) valid() bool { return s.SID.IsValid() }

// net is the part of the domain the SID lies in: its locator, if the sender says how long
// that is, or the SID alone.
func (s srv6Service) net() netip.Prefix {
	bits := 128
	if s.Block+s.Node >= 32 {
		bits = min(s.Block+s.Node, 128)
	}
	p, _ := s.SID.Prefix(bits)
	return p
}

// encodeSRv6L3 is the Prefix-SID attribute with one SRv6 L3 Service TLV.
func encodeSRv6L3(s srv6Service) []byte { return encodeSRv6(psidL3Service, s) }

// encodeSRv6 is a service TLV of either type.
func encodeSRv6(typ byte, s srv6Service) []byte {
	info := append([]byte{0}, s.SID.AsSlice()...)
	info = append(info, 0)
	info = binary.BigEndian.AppendUint16(info, s.Behavior)
	info = append(info, 0)
	if s.Block != 0 {
		info = append(info, psidSubStructure, 0, 6, byte(s.Block), byte(s.Node), byte(s.Func), byte(s.Arg), byte(s.TransLen), byte(s.TransOff))
	}
	sub := append([]byte{0, psidSubSID}, binary.BigEndian.AppendUint16(nil, uint16(len(info)))...)
	sub = append(sub, info...)
	return append(append([]byte{typ}, binary.BigEndian.AppendUint16(nil, uint16(len(sub)))...), sub...)
}

// prefixSIDTLVs splits the attribute. Types this router does not know are fine.
func prefixSIDTLVs(v []byte, f func(typ byte, tlv, val []byte)) error {
	for len(v) > 0 {
		if len(v) < 3 {
			return fmt.Errorf("truncated TLV header")
		}
		n := 3 + int(binary.BigEndian.Uint16(v[1:]))
		if len(v) < n {
			return fmt.Errorf("TLV %d is longer than the attribute", v[0])
		}
		f(v[0], v[:n], v[3:n])
		v = v[n:]
	}
	return nil
}

// decodeSRv6Service reads the value of a service TLV: the first SID in it. ok is false
// when it names none that can be used, which makes the route ineligible, not malformed.
func decodeSRv6Service(v []byte) (s srv6Service, ok bool, err error) {
	if len(v) < 1 {
		return s, false, fmt.Errorf("SRv6 service TLV without its reserved byte")
	}
	for v = v[1:]; len(v) > 0; {
		if len(v) < 3 {
			return s, false, fmt.Errorf("truncated SRv6 service sub-TLV")
		}
		typ, n := v[0], 3+int(binary.BigEndian.Uint16(v[1:]))
		if len(v) < n {
			return s, false, fmt.Errorf("SRv6 service sub-TLV %d is longer than its TLV", typ)
		}
		if b := v[3:n]; typ == psidSubSID && !ok {
			if s, ok, err = decodeSIDInfo(b); err != nil {
				return srv6Service{}, false, err
			}
		}
		v = v[n:]
	}
	return s, ok, nil
}

func decodeSIDInfo(b []byte) (s srv6Service, ok bool, err error) {
	if len(b) < 21 {
		return s, false, fmt.Errorf("SRv6 SID information of %d bytes", len(b))
	}
	s.SID = netip.AddrFrom16([16]byte(b[1:17]))
	s.Behavior = binary.BigEndian.Uint16(b[18:])
	ok = true
	seen := false
	for b = b[21:]; len(b) > 0; {
		if len(b) < 3 {
			return s, false, fmt.Errorf("truncated SRv6 SID sub-sub-TLV")
		}
		typ, n := b[0], 3+int(binary.BigEndian.Uint16(b[1:]))
		if len(b) < n {
			return s, false, fmt.Errorf("SRv6 SID sub-sub-TLV %d is longer than its sub-TLV", typ)
		}
		if typ == psidSubStructure && !seen {
			if n != 9 {
				return s, false, fmt.Errorf("SRv6 SID structure of %d bytes", n-3)
			}
			seen = true
			s.Block, s.Node, s.Func, s.Arg, s.TransLen, s.TransOff = int(b[3]), int(b[4]), int(b[5]), int(b[6]), int(b[7]), int(b[8])
			// RFC 9252 section 3.2.1: what does not add up makes the SID unusable
			if s.Block+s.Node+s.Func+s.Arg > 128 || s.TransLen > 24 || s.TransOff+s.TransLen > 128 || s.TransLen == 0 && s.TransOff != 0 {
				ok = false
			}
		}
		b = b[n:]
	}
	return s, ok, nil
}

// checkPrefixSID looks at a received attribute: errors in it, and whether they are in a
// service TLV.
func checkPrefixSID(v []byte) (service bool, err error) {
	var bad error
	if err := prefixSIDTLVs(v, func(typ byte, _, val []byte) {
		if (typ == psidL3Service || typ == psidL2Service) && bad == nil {
			_, _, bad = decodeSRv6Service(val)
		}
	}); err != nil {
		return false, err
	}
	return bad != nil, bad
}

// srv6L3 is the L3 service of a route's attributes. has says that there is one, which
// may be unusable (s not valid): such a route must not be taken for an MPLS one.
func (a *pathAttrs) srv6L3() (s srv6Service, has bool) { return a.srv6Service(psidL3Service) }

// srv6L2 is the same for the L2 service (EVPN).
func (a *pathAttrs) srv6L2() (s srv6Service, has bool) { return a.srv6Service(psidL2Service) }

func (a *pathAttrs) srv6Service(want byte) (s srv6Service, has bool) {
	if a == nil || len(a.PrefixSID) == 0 {
		return s, false
	}
	_ = prefixSIDTLVs(a.PrefixSID, func(typ byte, _, val []byte) {
		if typ == want && !has { // only the first one counts
			has = true
			if x, ok, err := decodeSRv6Service(val); ok && err == nil {
				s = x
			}
		}
	})
	return s, has
}

// stripSRv6 takes the service TLVs out of the attributes, which must be a copy.
func (a *pathAttrs) stripSRv6() {
	if len(a.PrefixSID) == 0 {
		return
	}
	var keep []byte
	_ = prefixSIDTLVs(a.PrefixSID, func(typ byte, tlv, _ []byte) {
		if typ != psidL3Service && typ != psidL2Service {
			keep = append(keep, tlv...)
		}
	})
	a.PrefixSID = keep
}

func appendPrefixSID(b []byte, a *pathAttrs) []byte {
	if len(a.PrefixSID) == 0 {
		return b
	}
	f := uint8(flagOptional | flagTransitive)
	if a.PrefixSIDPartial {
		f |= flagPartial
	}
	return appendAttr(b, f, attrPrefixSID, a.PrefixSID)
}

// ---------------------------------------------------------------- transposition

// transpose moves the function of the SID into a label. The label field has 20 bits, the
// function stands in the high ones.
func (s srv6Service) transpose() (srv6Service, uint32) {
	if s.Func == 0 || s.Func > 20 {
		s.TransLen, s.TransOff = 0, 0
		return s, labelImplicitNul
	}
	off := s.Block + s.Node
	fn := sidGetBits(s.SID, off, s.Func)
	s.SID = sidPutBits(s.SID, off, s.Func, 0)
	s.TransLen, s.TransOff = s.Func, off
	return s, fn << (20 - s.Func)
}

// restore puts what the label carries back into the SID.
func (s srv6Service) restore(label uint32) netip.Addr {
	switch {
	case s.TransLen == 0:
		return s.SID
	case s.TransLen > 20:
		return netip.Addr{} // more than the label of an IP VPN route holds
	}
	return sidPutBits(s.SID, s.TransOff, s.TransLen, label>>(20-s.TransLen))
}

// restoreField is restore for a label field of an EVPN route, all 24 bits of which can
// carry a part of the SID (RFC 9252 section 4).
func (s srv6Service) restoreField(field uint32) netip.Addr {
	switch {
	case s.TransLen == 0:
		return s.SID
	case s.TransLen > 24:
		return netip.Addr{}
	}
	return sidPutBits(s.SID, s.TransOff, s.TransLen, field&0xffffff>>(24-s.TransLen))
}

// sidFor reports whether a behavior delivers packets of the family to a VRF or a customer.
func sidFor(behavior uint16, v6 bool) bool {
	switch behavior {
	case sidEndDT4, sidEndDX4, sidUDT4, sidUDX4:
		return !v6
	case sidEndDT6, sidEndDX6, sidUDT6, sidUDX6:
		return v6
	case sidEndDT46, sidUDT46:
		return true
	}
	// Known ones that are something else are a mistake; for the others the registry may
	// have grown, and the egress router knows (RFC 9252 section 3.1).
	return sidNames[behavior] == "" || behavior == sidOpaque
}

// srv6RouteSID is the SID packets to a received VPN route go to. has is false for a route
// without an SRv6 service; an error says why one with it cannot be used.
func srv6RouteSID(best *bgpPath, v6 bool) (sid netip.Addr, has bool, err error) {
	s, has, err := best.Attrs.srv6L3For(v6)
	if !has || err != nil {
		return netip.Addr{}, has, err
	}
	ls := labelsFromField(best.extra)
	if s.TransLen > 0 && len(ls) != 1 {
		return netip.Addr{}, true, fmt.Errorf("the label field that holds the SID's function is not one label")
	}
	sid = s.SID
	if s.TransLen > 0 {
		sid = s.restore(ls[0])
	}
	if !sidAddr(sid) {
		return netip.Addr{}, true, fmt.Errorf("%s cannot be a SID", sid)
	}
	return sid, true, nil
}

// srv6L3For is srv6L3 with the reason why packets of a family cannot be sent there.
func (a *pathAttrs) srv6L3For(v6 bool) (s srv6Service, has bool, err error) {
	if s, has = a.srv6L3(); !has {
		return s, false, nil
	}
	if !s.valid() {
		return s, true, fmt.Errorf("no usable SID in the route")
	}
	if !sidFor(s.Behavior, v6) {
		return s, true, fmt.Errorf("the SID's behavior is %s", sidBehaviorName(s.Behavior))
	}
	return s, true, nil
}

// srv6FieldSID is srv6RouteSID for an EVPN route, with the label field of its L3 service.
func srv6FieldSID(a *pathAttrs, field uint32, v6 bool) (sid netip.Addr, has bool, err error) {
	s, has, err := a.srv6L3For(v6)
	if !has || err != nil {
		return netip.Addr{}, has, err
	}
	if sid = s.restoreField(field); !sidAddr(sid) {
		return netip.Addr{}, true, fmt.Errorf("%s cannot be a SID", sid)
	}
	return sid, true, nil
}

// sidAddr: an address that can be a SID at all.
func sidAddr(a netip.Addr) bool { return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() }

// ---------------------------------------------------------------- sessions

// srv6VPN reports whether VPN routes of the family are exchanged with their SIDs.
func (n *NeighborConfig) srv6VPN(f afiSafi) bool {
	return (isVPN(f) || f == famEVPN) && n.afOptions(f).SRv6
}

// srv6Accept refuses VPN routes with SIDs from neighbors in other ASes that are not
// configured for them: such a route would steer packets of this domain to any address.
func srv6Accept(s *session, n nlri, a *pathAttrs) bool {
	if !isVPN(n.Fam) && n.Fam != famEVPN || a == nil || len(a.PrefixSID) == 0 || s.peer.ibgp || s.peer.confed || s.peer.cfg.srv6VPN(n.Fam) {
		return true
	}
	_, l3 := a.srv6L3()
	_, l2 := a.srv6L2()
	return !l3 && !l2
}

// srv6Out prepares the attributes a route is advertised with to s; false means that it
// cannot be advertised there. Caller holds mu.
func (b *BGP) srv6Out(s *session, best *bgpPath, a *pathAttrs) bool {
	if len(best.Attrs.PrefixSID) == 0 {
		return true
	}
	fam := best.NLRI.Fam
	svc, has := best.Attrs.srv6L3()
	_, l2 := best.Attrs.srv6L2()
	if fam == famEVPN && l2 && best.src == nil {
		return s.peer.cfg.srv6VPN(fam) // nothing else tells how to reach the instance
	}
	if fam == famEVPN {
		has = has || l2
	}
	if !isVPN(fam) && fam != famEVPN || !has {
		if nextHopChanged(a, best) {
			a.stripSRv6()
		}
		return true
	}
	want := s.peer.cfg.srv6VPN(fam)
	if best.src != nil { // passed on: only as it is
		return !nextHopChanged(a, best) && (want || s.peer.ibgp || s.peer.confed)
	}
	if !want || !svc.valid() {
		a.stripSRv6() // the VRF's MPLS label is sent instead
		return true
	}
	if fam == famVPNv4 && !s.extNHVPN {
		if !s.noExtNHVPN {
			s.noExtNHVPN = true
			b.log.Warn("the neighbor does not offer IPv6 next hops for VPNv4 (RFC 8950), which SRv6 needs: VPNv4 routes with SIDs are not sent to it", "peer", s.peer.name())
		}
		return false
	}
	// The next hop is an address of this router in the SR domain.
	nh := s.local6
	if !nh.IsValid() {
		nh = svc.SID
	}
	if fam != famEVPN {
		svc, _ = svc.transpose()
	}
	a.NextHop, a.LinkLocal, a.PrefixSID = nh, netip.Addr{}, encodeSRv6L3(svc)
	return true
}

// srv6OutLabel is the label field of a route advertised with SIDs; ok is false for one
// without. nil means the route cannot be advertised.
func srv6OutLabel(a *pathAttrs, best *bgpPath) (label []byte, ok bool) {
	if _, sent := a.srv6L3(); !sent {
		return nil, false
	}
	if best.src != nil {
		if nextHopChanged(a, best) {
			return nil, true // a policy changed the next hop
		}
		return best.extra, true
	}
	svc, _ := best.Attrs.srv6L3()
	_, v := svc.transpose()
	return mplsLabelField(v, true), true
}

// evpnOutExtra is the part of an EVPN route after its key as it is advertised: a type 5
// route of a VRF has the VRF's label, or its SID and no label (RFC 9252 section 6.5).
func evpnOutExtra(a *pathAttrs, best *bgpPath) []byte {
	if best.src != nil || a == nil || best.NLRI.Fam != famEVPN || len(best.NLRI.EVPN) == 0 || best.NLRI.EVPN[0] != evpnIPPrefix {
		return best.extra
	}
	if _, sent := a.srv6L3(); !sent {
		return best.extra
	}
	r, err := evpnFromKey(best.NLRI.EVPN, best.extra)
	if err != nil {
		return best.extra
	}
	r.Labels = []uint32{evImplicitNull}
	_, extra := r.nlri()
	return extra
}

// offersExtNextHopVPN is offersExtNextHop for VPNv4.
func offersExtNextHopVPN(v []byte) bool {
	for ; len(v) >= 6; v = v[6:] {
		if binary.BigEndian.Uint16(v) == 1 && binary.BigEndian.Uint16(v[2:]) == 128 && binary.BigEndian.Uint16(v[4:]) == 2 {
			return true
		}
	}
	return false
}
