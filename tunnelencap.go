package main

// BGP Tunnel Encapsulation attribute (RFC 9012, attribute type 23). The WireGuard site
// advertisement carried in it is in wgmesh_msg.go.
//
// The attribute is a sequence of Tunnel TLVs: type (2 octets), length (2 octets), then
// sub-TLVs. A sub-TLV has a 1-octet type and a 1-octet length for types 0-127, a
// 2-octet length for types 128-255.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	attrTunnelEncap = 23

	subTLVEncapsulation = 1
	subTLVEgress        = 6 // Tunnel Egress Endpoint
	subTLVUDPPort       = 8 // UDP Destination Port

)

// tunnelSubTLV is one sub-TLV in received order. The value is kept raw.
type tunnelSubTLV struct {
	Type  uint8
	Value []byte
}

type tunnelTLV struct {
	Type uint16
	Sub  []tunnelSubTLV
}

var errTunnelEncap = errors.New("malformed tunnel encapsulation attribute")

// decodeTunnelEncap parses an attribute value. An error means the attribute is
// malformed as a whole: the TLV structure cannot be walked. RFC 9012 section 13 says to
// discard it (attribute-discard); it never resets the session. TLVs whose known
// sub-TLVs are wrong are not an error here; validTunnelTLV judges them one by one.
func decodeTunnelEncap(v []byte) (_ []tunnelTLV, err error) {
	defer recoverInput("tunnel encapsulation", &err)
	var out []tunnelTLV
	for len(v) > 0 {
		if len(v) < 4 {
			return nil, errTunnelEncap
		}
		typ, l := binary.BigEndian.Uint16(v), int(binary.BigEndian.Uint16(v[2:]))
		if len(v) < 4+l {
			return nil, errTunnelEncap
		}
		subs, err := decodeSubTLVs(v[4 : 4+l])
		if err != nil {
			return nil, err
		}
		out = append(out, tunnelTLV{Type: typ, Sub: subs})
		v = v[4+l:]
	}
	if len(out) == 0 {
		return nil, errTunnelEncap
	}
	return out, nil
}

func decodeSubTLVs(v []byte) ([]tunnelSubTLV, error) {
	var out []tunnelSubTLV
	for len(v) > 0 {
		typ := v[0]
		var l, h int
		if typ < 128 {
			if len(v) < 2 {
				return nil, errTunnelEncap
			}
			l, h = int(v[1]), 2
		} else {
			if len(v) < 3 {
				return nil, errTunnelEncap
			}
			l, h = int(binary.BigEndian.Uint16(v[1:])), 3
		}
		if len(v) < h+l {
			return nil, errTunnelEncap
		}
		out = append(out, tunnelSubTLV{Type: typ, Value: v[h : h+l : h+l]})
		v = v[h+l:]
	}
	return out, nil
}

var errTunnelTooLong = errors.New("tunnel encapsulation TLV too long")

// encodeTunnelEncap is the inverse of decodeTunnelEncap. It fails when a sub-TLV or TLV
// is too long for its length field.
func encodeTunnelEncap(tlvs []tunnelTLV) ([]byte, error) {
	var b []byte
	for _, t := range tlvs {
		var s []byte
		for _, st := range t.Sub {
			if st.Type < 128 {
				if len(st.Value) > 255 {
					return nil, errTunnelTooLong
				}
				s = append(s, st.Type, byte(len(st.Value)))
			} else {
				if len(st.Value) > 0xffff {
					return nil, errTunnelTooLong
				}
				s = append(s, st.Type)
				s = binary.BigEndian.AppendUint16(s, uint16(len(st.Value)))
			}
			s = append(s, st.Value...)
		}
		if len(s) > 0xffff {
			return nil, errTunnelTooLong
		}
		b = binary.BigEndian.AppendUint16(b, t.Type)
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
		b = append(b, s...)
	}
	return b, nil
}

// egressEndpoint encodes the Tunnel Egress Endpoint sub-TLV value: 4 reserved octets,
// AFI, address (RFC 9012 section 3.1).
func egressEndpoint(a netip.Addr) []byte {
	v := make([]byte, 4, 22)
	if a.Is4() {
		v = binary.BigEndian.AppendUint16(v, 1)
		x := a.As4()
		return append(v, x[:]...)
	}
	v = binary.BigEndian.AppendUint16(v, 2)
	x := a.As16()
	return append(v, x[:]...)
}

// parseEgressEndpoint returns the address, or an invalid Addr for AFI 0 (no address).
func parseEgressEndpoint(v []byte) (netip.Addr, error) {
	if len(v) < 6 {
		return netip.Addr{}, errTunnelEncap
	}
	switch afi := binary.BigEndian.Uint16(v[4:]); {
	case afi == 0 && len(v) == 6:
		return netip.Addr{}, nil
	case afi == 1 && len(v) == 10:
		return netip.AddrFrom4([4]byte(v[6:10])), nil
	case afi == 2 && len(v) == 22:
		return netip.AddrFrom16([16]byte(v[6:22])), nil
	}
	return netip.Addr{}, errTunnelEncap
}

// validTunnelTLV applies the per-TLV checks of RFC 9012 to the sub-TLVs we know: at most
// one Tunnel Egress Endpoint, one UDP Destination Port and one Encapsulation sub-TLV,
// with the right lengths. A TLV that fails is disregarded, the rest of the attribute
// still counts.
func validTunnelTLV(t tunnelTLV) bool {
	seen := map[uint8]bool{}
	for _, s := range t.Sub {
		switch s.Type {
		case subTLVEgress:
			if _, err := parseEgressEndpoint(s.Value); err != nil {
				return false
			}
		case subTLVUDPPort:
			if len(s.Value) != 2 {
				return false
			}
		case subTLVEncapsulation:
		default:
			continue
		}
		if seen[s.Type] {
			return false
		}
		seen[s.Type] = true
	}
	return true
}

// tunnelEncapSummary describes an attribute for show output: one entry per TLV.
func tunnelEncapSummary(v []byte, wgType uint16, wgContainer uint8) []string {
	tlvs, err := decodeTunnelEncap(v)
	if err != nil {
		return []string{"malformed"}
	}
	var out []string
	for _, t := range tlvs {
		s := fmt.Sprintf("type %d", t.Type)
		if t.Type == wgType {
			s = "wireguard"
			if w, err := parseWGSite([]tunnelTLV{t}, wgType, wgContainer); err != nil {
				s += " (invalid: " + err.Error() + ")"
			} else if w != nil {
				s += fmt.Sprintf(" site %s epoch %d, %d endpoint(s), %d VRF(s)", w.SiteID, w.Epoch, len(w.Endpoints), len(w.VRFs))
			}
		}
		if !validTunnelTLV(t) {
			out = append(out, s+" (malformed, ignored)")
			continue
		}
		for _, st := range t.Sub {
			switch st.Type {
			case subTLVEgress:
				if a, _ := parseEgressEndpoint(st.Value); a.IsValid() {
					s += " endpoint " + a.String()
				}
			case subTLVUDPPort:
				s += fmt.Sprintf(" port %d", binary.BigEndian.Uint16(st.Value))
			}
		}
		out = append(out, s)
	}
	return out
}
