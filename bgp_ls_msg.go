package main

// BGP link state (RFC 9552, AFI 16388, SAFI 71) on the wire: the NLRI of nodes, links
// and prefixes, and the BGP-LS attribute (29) with their properties.
//
// A router that only passes link-state routes on must not judge what is in them:
// unknown NLRI types, unknown TLVs and odd values are kept and sent on byte for byte
// (sections 5.1 and 5.2). So the RIB holds both parts as they came:
//
//   - The key in nlri.EVPN (the field holds any family's opaque key) is the NLRI type
//     followed by the NLRI's value.
//   - pathAttrs.LinkState is the attribute's value.
//
// checkLSNLRI and checkLSAttr do the syntactic checks section 8.2.2 asks for, and no
// more. What the TLVs mean is only of interest to the show commands and the API
// (bgp_ls_show.go) and to the producer (bgp_ls_ospf.go, bgp_ls_ospf6.go, bgp_ls_isis.go).
//
// SRv6 SIDs, NLRI type 6 (RFC 9514), are in bgp_ls_srv6.go.
//
// SAFI 72, link state in VPNs, is not supported.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

const famLS = afiSafi(16388<<8 | 71)

const attrLinkState = 29 // optional non-transitive

// NLRI types.
const (
	lsNode    = 1
	lsLink    = 2
	lsPrefix4 = 3
	lsPrefix6 = 4
)

// Protocol IDs.
const (
	lsProtoISIS1  = 1
	lsProtoISIS2  = 2
	lsProtoOSPF   = 3
	lsProtoDirect = 4
	lsProtoStatic = 5
	lsProtoOSPF6  = 6
)

// TLVs of the NLRI: node, link and prefix descriptors.
const (
	lsTLVLocalNode  = 256
	lsTLVRemoteNode = 257

	lsTLVLinkIDs = 258 // local and remote link identifiers
	lsTLVIf4     = 259
	lsTLVNbr4    = 260
	lsTLVIf6     = 261
	lsTLVNbr6    = 262
	lsTLVMTID    = 263 // also in the attribute of a node

	lsTLVRouteType = 264
	lsTLVReach     = 265

	lsTLVAS       = 512
	lsTLVBGPLSID  = 513 // deprecated by RFC 9552
	lsTLVArea     = 514
	lsTLVRouterID = 515
)

// TLVs of the attribute.
const (
	lsTLVNodeFlags = 1024
	lsTLVNodeName  = 1026
	lsTLVISISArea  = 1027
	lsTLVLocalID4  = 1028
	lsTLVLocalID6  = 1029
	lsTLVRemoteID4 = 1030
	lsTLVRemoteID6 = 1031

	lsTLVAdminGroup = 1088
	lsTLVMaxBW      = 1089
	lsTLVMaxResvBW  = 1090
	lsTLVUnresvBW   = 1091
	lsTLVTEMetric   = 1092
	lsTLVProtection = 1093
	lsTLVMPLSMask   = 1094
	lsTLVIGPMetric  = 1095
	lsTLVSRLG       = 1096
	lsTLVOpaqueLink = 1097
	lsTLVLinkName   = 1098

	lsTLVPrefixFlags  = 1152
	lsTLVRouteTag     = 1153
	lsTLVExtTag       = 1154
	lsTLVPrefixMetric = 1155
	lsTLVForwardAddr  = 1156
	lsTLVOpaquePrefix = 1157
	lsTLVOpaqueNode   = 1025
)

// Node flags (1024) and IGP prefix flags (1152).
const (
	lsNodeOverload = 0x80
	lsNodeAttached = 0x40
	lsNodeExternal = 0x20
	lsNodeABR      = 0x10
	lsNodeRouter   = 0x08
	lsNodeV6       = 0x04

	lsPfxDown      = 0x80
	lsPfxNoUnicast = 0x40
	lsPfxLocal     = 0x20
	lsPfxPropagate = 0x10
)

// OSPF route types (264).
const (
	lsRouteIntra = 1
	lsRouteInter = 2
	lsRouteExt1  = 3
	lsRouteExt2  = 4
	lsRouteNSSA1 = 5
	lsRouteNSSA2 = 6
)

var errLS = errors.New("malformed link-state nlri")

type lsTLV struct {
	T uint16
	V []byte
}

// parseLSTLVs splits b into TLVs. Their lengths must add up to len(b) exactly.
func parseLSTLVs(b []byte) ([]lsTLV, error) {
	var out []lsTLV
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("truncated tlv header")
		}
		l := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return nil, fmt.Errorf("tlv %d is longer than what holds it", binary.BigEndian.Uint16(b))
		}
		out = append(out, lsTLV{binary.BigEndian.Uint16(b), b[4 : 4+l]})
		b = b[4+l:]
	}
	return out, nil
}

func appendLSTLV(b []byte, t uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, t)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

// compareLSTLV is the canonical order of the TLVs of an NLRI (section 5.1): by type,
// then length, then value.
func compareLSTLV(a, b lsTLV) int {
	if a.T != b.T {
		return int(a.T) - int(b.T)
	}
	if len(a.V) != len(b.V) {
		return len(a.V) - len(b.V)
	}
	return bytes.Compare(a.V, b.V)
}

// checkLSNLRI validates the value of an NLRI of type typ as section 8.2.2 asks. An
// error means that this NLRI is discarded; the rest of the message is still good.
func checkLSNLRI(typ uint16, b []byte) error {
	if (typ < lsNode || typ > lsPrefix6) && typ != lsSID {
		return nil // an opaque object: kept and passed on (section 5.2)
	}
	if len(b) < 9 {
		return errors.New("too short for a protocol and an identifier")
	}
	ts, err := parseLSTLVs(b[9:])
	if err != nil {
		return err
	}
	if !slices.IsSortedFunc(ts, compareLSTLV) {
		return errors.New("its tlvs are not in ascending order")
	}
	for _, t := range ts {
		if t.T != lsTLVLocalNode && t.T != lsTLVRemoteNode {
			continue
		}
		subs, err := parseLSTLVs(t.V)
		if err != nil {
			return fmt.Errorf("node descriptor: %w", err)
		}
		for i := 1; i < len(subs); i++ {
			if subs[i].T == subs[i-1].T {
				return fmt.Errorf("node descriptor: sub-tlv %d twice", subs[i].T)
			}
			if subs[i].T < subs[i-1].T {
				return errors.New("node descriptor: its sub-tlvs are not in ascending order")
			}
		}
	}
	return nil
}

// checkLSAttr validates a BGP-LS attribute: the lengths must add up. The order of its
// TLVs does not matter (section 5.1).
func checkLSAttr(b []byte) error {
	_, err := parseLSTLVs(b)
	return err
}

// decodeLSNLRI takes the NLRI field of MP_REACH_NLRI or MP_UNREACH_NLRI apart. Malformed
// NLRI that can be stepped over are left out, and why the first one was is returned in
// skipped. An error means that the field cannot be taken apart at all.
func decodeLSNLRI(b []byte, addPath bool) (out []nlri, ids []uint32, skipped lsSkipped, err error) {
	for len(b) > 0 {
		var id uint32
		if addPath {
			if len(b) < 4 {
				return nil, nil, skipped, errLS
			}
			id, b = binary.BigEndian.Uint32(b), b[4:]
		}
		if len(b) < 4 {
			return nil, nil, skipped, errLS
		}
		typ, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return nil, nil, skipped, errLS
		}
		v := b[4 : 4+l]
		b = b[4+l:]
		if e := checkLSNLRI(typ, v); e != nil {
			skipped.add(1, e.Error())
			continue
		}
		out = append(out, lsNLRI(typ, v))
		if addPath {
			ids = append(ids, id)
		}
	}
	return out, ids, skipped, nil
}

// lsSkipped counts NLRI that were discarded and says why the first one was.
type lsSkipped struct {
	n   int
	why string
}

func (s *lsSkipped) add(n int, why string) {
	if s.n == 0 {
		s.why = why
	}
	s.n += n
}

func lsNLRI(typ uint16, value []byte) nlri {
	return nlri{Fam: famLS, EVPN: string(append(binary.BigEndian.AppendUint16(nil, typ), value...))}
}

// lsKeyParts is the inverse of lsNLRI.
func lsKeyParts(n nlri) (typ uint16, value []byte) {
	if len(n.EVPN) < 2 {
		return 0, nil
	}
	return binary.BigEndian.Uint16([]byte(n.EVPN[:2])), []byte(n.EVPN[2:])
}

func appendLSNLRI(b []byte, n nlri) []byte {
	typ, v := lsKeyParts(n)
	return appendLSTLV(b, typ, v) // an NLRI has the shape of a TLV
}

// ---- encoding what this router originates

// lsNodeDesc describes a node: a router, or the pseudonode of a LAN.
type lsNodeDesc struct {
	AS      uint32
	Area    uint32
	HasArea bool   // OSPF, except for what comes from AS-scoped LSAs
	ID      []byte // IGP router ID, or that of a pseudonode
}

func (d *lsNodeDesc) encode() []byte {
	b := appendLSTLV(nil, lsTLVAS, binary.BigEndian.AppendUint32(nil, d.AS))
	if d.HasArea {
		b = appendLSTLV(b, lsTLVArea, binary.BigEndian.AppendUint32(nil, d.Area))
	}
	return appendLSTLV(b, lsTLVRouterID, d.ID)
}

// lsOrigin is what every NLRI of one protocol instance starts with.
type lsOrigin struct {
	Proto    uint8
	Instance uint64
	AS       uint32
}

func (o lsOrigin) nlri(typ uint16, local *lsNodeDesc, tlvs ...lsTLV) nlri {
	b := binary.BigEndian.AppendUint64([]byte{o.Proto}, o.Instance)
	b = appendLSTLV(b, lsTLVLocalNode, local.encode())
	slices.SortStableFunc(tlvs, compareLSTLV)
	for _, t := range tlvs {
		b = appendLSTLV(b, t.T, t.V)
	}
	return lsNLRI(typ, b)
}

// encodeLSAttr encodes an attribute, its TLVs in ascending order.
func encodeLSAttr(tlvs []lsTLV) []byte {
	tlvs = slices.Clone(tlvs)
	slices.SortStableFunc(tlvs, func(a, b lsTLV) int { return int(a.T) - int(b.T) })
	var b []byte
	for _, t := range tlvs {
		b = appendLSTLV(b, t.T, t.V)
	}
	return b
}

func lsU32(t uint16, v uint32) lsTLV { return lsTLV{t, binary.BigEndian.AppendUint32(nil, v)} }

func lsAddrTLV(t uint16, a netip.Addr) lsTLV { return lsTLV{t, a.AsSlice()} }

// lsReachTLV is the IP reachability descriptor of a prefix.
func lsReachTLV(p netip.Prefix) lsTLV { return lsTLV{lsTLVReach, appendPrefix(nil, p.Masked())} }

func lsPrefixType(p netip.Prefix) uint16 {
	if p.Addr().Is4() {
		return lsPrefix4
	}
	return lsPrefix6
}

// ---- hooks of the BGP code

// appendLinkState adds the BGP-LS attribute to an UPDATE.
func appendLinkState(b []byte, a *pathAttrs) []byte {
	if len(a.LinkState) == 0 {
		return b
	}
	return appendAttr(b, flagOptional, attrLinkState, a.LinkState)
}
