package main

// Segment routing over IPv6 in BGP link state (RFC 9514): SIDs as objects of their own, and
// what IS-IS and OSPFv3 say about locators, End.X SIDs and capabilities as TLVs of the
// attribute. Both IGPs' decoders give the same isisSID, so the encoding is shared; what is
// read from OSPFv3 is in bgp_ls_sr6.go.
//
// What the IGPs ignore is left out: a SID outside its locator, an adjacency's SID without a
// locator of its algorithm, a locator with an unreachable metric.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
)

const lsSID = 6 // NLRI type

const (
	lsTLVSID         = 518 // the descriptor of such an NLRI
	lsTLVSRv6Cap     = 1038
	lsTLVEndX        = 1106
	lsTLVLANEndXISIS = 1107
	lsTLVLANEndXOSPF = 1108
	lsTLVLocator     = 1162
	lsTLVBehavior    = 1250
	lsTLVPeerNodeSID = 1251 // of BGP egress peer engineering: shown, not made here
	lsTLVSIDStruct   = 1252
)

func init() {
	for t, n := range map[uint16]string{
		lsTLVSID: "srv6_sid", lsTLVSRv6Cap: "srv6_capabilities", lsTLVEndX: "srv6_endx_sid", lsTLVLANEndXISIS: "srv6_lan_endx_sid",
		lsTLVLANEndXOSPF: "srv6_lan_endx_sid", lsTLVLocator: "srv6_locator", lsTLVBehavior: "srv6_endpoint_behavior",
		lsTLVPeerNodeSID: "srv6_bgp_peer_node_sid", lsTLVSIDStruct: "srv6_sid_structure",
	} {
		lsFieldNames[t] = n
	}
}

func lsSRv6Cap(flags []byte) lsTLV { return lsTLV{lsTLVSRv6Cap, []byte{flags[0], flags[1], 0, 0}} }

// lsSIDStructure is the TLV about the parts of a SID; none when the router did not say.
func lsSIDStructure(s isisSID) []lsTLV {
	if s.Block+s.Node+s.Func+s.Arg == 0 {
		return nil
	}
	return []lsTLV{{lsTLVSIDStruct, []byte{byte(s.Block), byte(s.Node), byte(s.Func), byte(s.Arg)}}}
}

// lsEndX is the SID of an adjacency as an attribute of the link; nbr names the neighbor on
// a LAN.
func lsEndX(t uint16, s isisSID, nbr []byte) lsTLV {
	v := binary.BigEndian.AppendUint16(nil, s.Behavior)
	v = append(v, s.flags, s.Algo, s.Weight, 0)
	v = append(append(v, nbr...), s.SID.AsSlice()...)
	for _, x := range lsSIDStructure(s) {
		v = appendLSTLV(v, x.T, x.V)
	}
	return lsTLV{t, v}
}

func lsLocatorTLV(flags, algo uint8, metric uint32) lsTLV {
	return lsTLV{lsTLVLocator, binary.BigEndian.AppendUint32([]byte{flags, algo, 0, 0}, metric)}
}

// sid adds the object of a SID that belongs to a router itself.
func (c *lsObjects) sid(d *lsNodeDesc, desc []lsTLV, algo uint8, s isisSID) {
	v := append(binary.BigEndian.AppendUint16(nil, s.Behavior), s.flags, algo)
	c.add(c.o.nlri(lsSID, d, append([]lsTLV{lsAddrTLV(lsTLVSID, s.SID)}, desc...)...), 0, append(lsSIDStructure(s), lsTLV{lsTLVBehavior, v}))
}

// locator adds a locator to the object of its prefix. Without one that says how the prefix is
// reached, the object has no metric: it is a locator only (RFC 9514 section 5.1).
func (c *lsObjects) locator(d *lsNodeDesc, p netip.Prefix, desc []lsTLV, t lsTLV) {
	n := c.prefixKey(d, p, desc)
	attr := []lsTLV{t}
	if old, ok := c.m[n]; ok {
		have, _ := parseLSTLVs(old)
		c.m[n] = encodeLSAttr(append(have, attr...))
		return
	}
	c.add(n, 0, attr)
}

// ---------------------------------------------------------------- IS-IS (RFC 9352)

// locators reads an SRv6 Locator TLV. Of several for one prefix the first one counts.
func (n *lsISISNodeSR) locators(v []byte) {
	ls, _ := parseLocatorTLV(v) // what was read before an error is good
	for _, l := range ls {
		if l.Metric <= isisMaxPathMetric && !slices.ContainsFunc(n.locs, func(o isisLocator) bool { return o.Prefix == l.Prefix && o.MT == l.MT }) {
			n.locs = append(n.locs, l)
		}
	}
}

// endX are the SRv6 SIDs among the sub-TLVs of a link.
func (n *lsISISNodeSR) endX(subs []tlv) (out []lsTLV) {
	for _, x := range subs {
		t, size := uint16(lsTLVEndX), 0
		switch x.t {
		case nbrSubEndX:
		case nbrSubLANEndX:
			t, size = lsTLVLANEndXISIS, 6
		default:
			continue
		}
		if len(x.v) < size+3 {
			continue
		}
		nbr, v := x.v[:size], x.v[size:]
		s := isisSID{flags: v[0], Algo: v[1], Weight: v[2]}
		if parseSIDTail(v[3:], &s) == nil && slices.ContainsFunc(n.locs, func(l isisLocator) bool { return l.Algo == s.Algo && l.Prefix.Contains(s.SID) }) {
			out = append(out, lsEndX(t, s, nbr))
		}
	}
	return out
}

func (n *lsISISNodeSR) srv6Objects(c *lsObjects, local *lsNodeDesc) {
	for _, l := range n.locs {
		c.locator(local, l.Prefix, lsMT(l.MT), lsLocatorTLV(l.flags, l.Algo, l.Metric))
		for _, s := range l.SIDs {
			c.sid(local, lsMT(l.MT), l.Algo, s)
		}
	}
}

// ---------------------------------------------------------------- as text

// ospf6PfxNames are the prefix options of OSPFv3, from the highest bit on.
const ospf6PfxNames = "AC - N DN P - LA NU"

func lsStructureText(v []byte) (string, bool) {
	if len(v) != 4 {
		return "", false
	}
	return fmt.Sprintf("block %d node %d function %d argument %d", v[0], v[1], v[2], v[3]), true
}

// lsSRv6Value explains the SRv6 TLVs; false: it is another one, or not of its form.
func lsSRv6Value(proto uint8, t uint16, v []byte) (string, bool) {
	isis := proto == lsProtoISIS1 || proto == lsProtoISIS2
	switch t {
	case lsTLVSRv6Cap:
		if len(v) < 4 {
			return "", false
		}
		return "flags " + lsFlagLetters(v[0], "- O"), true
	case lsTLVEndX, lsTLVLANEndXISIS, lsTLVLANEndXOSPF:
		n := map[uint16]int{lsTLVLANEndXISIS: 6, lsTLVLANEndXOSPF: 4}[t]
		if len(v) < 6+n+16 {
			return "", false
		}
		subs, err := parseLSTLVs(v[6+n+16:])
		if err != nil {
			return "", false
		}
		s := fmt.Sprintf("%s behavior %s", netip.AddrFrom16([16]byte(v[6+n:6+n+16])), sidBehaviorName(binary.BigEndian.Uint16(v)))
		switch n {
		case 4:
			s += " neighbor " + addr4(v[6:10]).String()
		case 6:
			s += " neighbor " + sysID(v[6:12]).String()
		}
		s += fmt.Sprintf(" algorithm %d weight %d flags %s", v[3], v[4], lsFlagLetters(v[2], "B S P"))
		for _, x := range subs {
			if y, ok := lsStructureText(x.V); ok && x.T == lsTLVSIDStruct {
				s += " " + y
			}
		}
		return s, true
	case lsTLVLocator:
		if len(v) < 8 {
			return "", false
		}
		names := ospf6PfxNames
		if isis {
			names = "D"
		}
		return fmt.Sprintf("algorithm %d metric %d flags %s", v[1], binary.BigEndian.Uint32(v[4:]), lsFlagLetters(v[0], names)), true
	case lsTLVBehavior:
		if len(v) != 4 {
			return "", false
		}
		s := fmt.Sprintf("%s algorithm %d", sidBehaviorName(binary.BigEndian.Uint16(v)), v[3])
		if v[2] != 0 { // none are defined
			s += " flags 0x" + hex.EncodeToString(v[2:3])
		}
		return s, true
	case lsTLVPeerNodeSID:
		if len(v) != 12 {
			return "", false
		}
		return fmt.Sprintf("AS %d router %s weight %d flags %s", binary.BigEndian.Uint32(v[4:]), addr4(v[8:]), v[1], lsFlagLetters(v[0], "B S P")), true
	case lsTLVSIDStruct:
		return lsStructureText(v)
	}
	return "", false
}
