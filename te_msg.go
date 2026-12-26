package main

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
)

// Traffic engineering attributes of links on the wire: OSPFv2 TE LSAs (RFC 3630) and the
// sub-TLVs of IS-IS (RFC 5305). No build tags and no state: te_ospf.go and te_isis.go use
// these. Segment routing and flexible algorithms have their own, application-specific
// attributes (RFC 9479, RFC 9492) and must not read these.

// teAttrs is what a router says about one of its links. Bandwidths are bytes per second.
type teAttrs struct {
	Local      netip.Addr `json:"local,omitzero"` // interface addresses; Remote is not known on a LAN
	Remote     netip.Addr `json:"remote,omitzero"`
	Metric     uint32     `json:"te_metric"` // the TE metric
	HasMetric  bool       `json:"has_te_metric"`
	Flags      uint32     `json:"attribute_flags"`
	Max        uint64     `json:"max_bytes"` // per second, as the following
	Reservable uint64     `json:"reservable_bytes"`
	Free       [8]uint64  `json:"free_bytes"`    // by holding priority
	HasBW      bool       `json:"has_bandwidth"` // it advertised what can be reserved: traffic engineering is on there
}

// Bandwidth is an IEEE float on the wire. What is not a number or negative counts as none.
func teFloat(v uint64) uint32 { return math.Float32bits(float32(v)) }

func teUnfloat(b []byte) uint64 {
	f := math.Float32frombits(binary.BigEndian.Uint32(b))
	if !(f > 0) { // NaN too
		return 0
	}
	if f > 1e15 {
		return 1e15
	}
	return uint64(f)
}

func teFrees(b []byte) (out [8]uint64) {
	for i := range out {
		out[i] = teUnfloat(b[4*i:])
	}
	return out
}

func (a *teAttrs) freeBytes() []byte {
	var b []byte
	for _, f := range a.Free {
		b = append(b, be32(teFloat(f))...)
	}
	return b
}

// ---------------------------------------------------------------- OSPFv2

const (
	ospfOpaqueTE   = 1 // RFC 3630
	ospfTETLVRtr   = 1
	ospfTETLVLink  = 2
	ospfTEP2P      = 1 // link types
	ospfTEMulti    = 2
	ospfTESubType  = 1
	ospfTESubID    = 2
	ospfTESubLocal = 3
	ospfTESubRem   = 4
	ospfTESubTE    = 5
	ospfTESubMax   = 6
	ospfTESubRes   = 7
	ospfTESubFree  = 8
	ospfTESubFlags = 9
)

// ospfTELSA is a TE LSA: the router's address, or one link, or both.
type ospfTELSA struct {
	Router netip.Addr
	IsLink bool
	Type   uint8
	ID     uint32 // the neighbor's router ID, or the DR's address
	teAttrs
}

func encodeOSPFTE(l ospfTELSA) []byte {
	if !l.IsLink {
		return appendOTLV(nil, ospfTETLVRtr, l.Router.AsSlice())
	}
	v := appendOTLV(nil, ospfTESubType, []byte{l.Type})
	v = appendOTLV(v, ospfTESubID, be32(l.ID))
	if l.Local.IsValid() {
		v = appendOTLV(v, ospfTESubLocal, l.Local.AsSlice())
	}
	if l.Remote.IsValid() {
		v = appendOTLV(v, ospfTESubRem, l.Remote.AsSlice())
	}
	v = appendOTLV(v, ospfTESubTE, be32(l.Metric))
	v = appendOTLV(v, ospfTESubMax, be32(teFloat(l.Max)))
	v = appendOTLV(v, ospfTESubRes, be32(teFloat(l.Reservable)))
	v = appendOTLV(v, ospfTESubFree, l.freeBytes())
	v = appendOTLV(v, ospfTESubFlags, be32(l.Flags))
	return appendOTLV(nil, ospfTETLVLink, v)
}

func decodeOSPFTE(b []byte) (l ospfTELSA, err error) {
	defer recoverInput("ospf traffic engineering", &err)
	ts, ok := parseOTLVs(b)
	if !ok || len(ts) == 0 {
		return l, errors.New("malformed traffic engineering LSA")
	}
	// one top-level TLV each (RFC 3630 2.4), but FRR sends its address and a link together
	var link []byte
	for _, t := range ts {
		switch {
		case t.t == ospfTETLVRtr && len(t.v) == 4:
			l.Router = netip.AddrFrom4([4]byte(t.v))
		case t.t == ospfTETLVLink && !l.IsLink:
			l.IsLink, link = true, t.v
		}
	}
	if !l.IsLink {
		if !l.Router.IsValid() {
			return l, errors.New("unknown traffic engineering TLV")
		}
		return l, nil
	}
	subs, ok := parseOTLVs(link)
	if !ok {
		return l, errors.New("malformed traffic engineering link")
	}
	for _, s := range subs {
		switch n := len(s.v); {
		case s.t == ospfTESubType && n >= 1:
			l.Type = s.v[0]
		case s.t == ospfTESubID && n == 4:
			l.ID = binary.BigEndian.Uint32(s.v)
		case (s.t == ospfTESubLocal || s.t == ospfTESubRem) && n >= 4: // the first of several
			a := netip.AddrFrom4([4]byte(s.v[:4]))
			if a.IsUnspecified() {
				a = netip.Addr{}
			}
			if s.t == ospfTESubLocal {
				l.Local = a
			} else {
				l.Remote = a
			}
		case s.t == ospfTESubTE && n == 4:
			l.Metric, l.HasMetric = binary.BigEndian.Uint32(s.v), true
		case s.t == ospfTESubMax && n == 4:
			l.Max = teUnfloat(s.v)
		case s.t == ospfTESubRes && n == 4:
			l.Reservable = teUnfloat(s.v)
		case s.t == ospfTESubFree && n == 32:
			l.Free, l.HasBW = teFrees(s.v), true
		case s.t == ospfTESubFlags && n == 4:
			l.Flags = binary.BigEndian.Uint32(s.v)
		}
	}
	if l.Type != ospfTEP2P && l.Type != ospfTEMulti || l.ID == 0 {
		return l, errors.New("a traffic engineering link without type or neighbor")
	}
	return l, nil
}

// ---------------------------------------------------------------- IS-IS

const (
	isisSubTEFlags = 3
	isisSubTELocal = 6
	isisSubTERem   = 8
	isisSubTEMax   = 9
	isisSubTERes   = 10
	isisSubTEFree  = 11
	isisSubTEMet   = 18
)

// encodeISISTE returns the sub-TLVs of one entry of the extended IS reachability TLV.
func encodeISISTE(a teAttrs) [][]byte {
	out := [][]byte{appendTLV(nil, isisSubTEFlags, be32(a.Flags))}
	add := func(t byte, v []byte) { out = append(out, appendTLV(nil, t, v)) }
	if a.Local.IsValid() {
		add(isisSubTELocal, a.Local.AsSlice())
	}
	if a.Remote.IsValid() {
		add(isisSubTERem, a.Remote.AsSlice())
	}
	add(isisSubTEMax, be32(teFloat(a.Max)))
	add(isisSubTERes, be32(teFloat(a.Reservable)))
	add(isisSubTEFree, a.freeBytes())
	add(isisSubTEMet, srLabel3(min(a.Metric, 0xffffff)))
	return out
}

// decodeISISTE reads them; other sub-TLVs are passed over.
func decodeISISTE(b []byte) (a teAttrs) {
	defer recoverInput("isis traffic engineering", nil)
	for _, s := range parseTLVs(b) {
		switch n := len(s.v); {
		case s.t == isisSubTEFlags && n == 4:
			a.Flags = binary.BigEndian.Uint32(s.v)
		case s.t == isisSubTELocal && n == 4 && !a.Local.IsValid():
			a.Local = netip.AddrFrom4([4]byte(s.v))
		case s.t == isisSubTERem && n == 4 && !a.Remote.IsValid():
			a.Remote = netip.AddrFrom4([4]byte(s.v))
		case s.t == isisSubTEMax && n == 4:
			a.Max = teUnfloat(s.v)
		case s.t == isisSubTERes && n == 4:
			a.Reservable = teUnfloat(s.v)
		case s.t == isisSubTEFree && n == 32:
			a.Free, a.HasBW = teFrees(s.v), true
		case s.t == isisSubTEMet && n == 3:
			a.Metric, a.HasMetric = srGet3(s.v), true
		}
	}
	return a
}
