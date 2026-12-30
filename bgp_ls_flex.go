package main

// Flexible algorithms in BGP link state (RFC 9351): the definitions that routers advertise,
// as TLVs of a node, and a prefix's metric in an algorithm. A definition is copied part by
// part, also one that this router does not support itself: the controller decides for itself.
// The types of parts that RFC 9351 has no code for are listed, so that nobody takes the
// definition for complete.

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

const (
	lsTLVFlexDef         = 1039
	lsTLVFlexExcludeAny  = 1040 // these are inside 1039
	lsTLVFlexIncludeAny  = 1041
	lsTLVFlexIncludeAll  = 1042
	lsTLVFlexFlags       = 1043
	lsTLVFlexExcludeSRLG = 1045
	lsTLVFlexUnsupported = 1046
	lsTLVFlexMetric      = 1044
)

func init() {
	lsFieldNames[lsTLVFlexDef], lsFieldNames[lsTLVFlexMetric] = "flex_algorithm", "flex_algorithm_metric"
}

var lsFlexParts = map[uint16]uint16{flexSubExcludeAny: lsTLVFlexExcludeAny, flexSubIncludeAny: lsTLVFlexIncludeAny,
	flexSubIncludeAll: lsTLVFlexIncludeAll, flexSubFlags: lsTLVFlexFlags, flexSubExcludeSRLG: lsTLVFlexExcludeSRLG}

type lsFlexDef struct {
	head []byte // algorithm, metric type, calculation type, priority
	subs []otlv
}

// lsFlexDefs are the definitions of one router.
type lsFlexDefs []lsFlexDef

// add takes a definition, unless it is one that every receiver ignores. A second one for the
// same algorithm counts only with merge: IS-IS splits a long one, and then the first of
// everything counts, and shared risk groups and flags add up, as in flexDef.merge.
func (ds *lsFlexDefs) add(v []byte, subs []otlv, merge bool) {
	if len(v) < 4 {
		return
	}
	if _, ok := decodeFlexDef(v[:4], subs); !ok {
		return
	}
	i := slices.IndexFunc(*ds, func(d lsFlexDef) bool { return d.head[0] == v[0] })
	if i < 0 {
		*ds = append(*ds, lsFlexDef{v[:4], slices.Clone(subs)})
		return
	}
	if !merge {
		return
	}
	d := &(*ds)[i]
	for _, s := range subs {
		j := slices.IndexFunc(d.subs, func(o otlv) bool { return o.t == s.t })
		switch {
		case j < 0:
			d.subs = append(d.subs, s)
		case s.t == flexSubExcludeSRLG:
			all := slices.Clone(d.subs[j].v)
			for g := range slices.Chunk(s.v, 4) {
				if !slices.ContainsFunc(slices.Collect(slices.Chunk(all, 4)), func(o []byte) bool { return slices.Equal(o, g) }) {
					all = append(all, g...)
				}
			}
			d.subs[j].v = all
		case s.t == flexSubFlags:
			all := make([]byte, max(len(s.v), len(d.subs[j].v)))
			for _, v := range [][]byte{s.v, d.subs[j].v} {
				for n, b := range v {
					all[n] |= b
				}
			}
			d.subs[j].v = all
		}
	}
}

func (ds lsFlexDefs) tlvs(proto uint8) (out []lsTLV) {
	for _, d := range ds {
		var parts []lsTLV
		var unknown []uint16
		for _, s := range d.subs {
			if t := lsFlexParts[s.t]; t != 0 {
				// never empty, and flags in words of 4 octets, while IS-IS has any number of them
				v := append(slices.Clone(s.v), make([]byte, -len(s.v)&3)...)
				if len(v) == 0 && (t == lsTLVFlexFlags || t == lsTLVFlexExcludeSRLG) {
					continue // says nothing
				}
				if len(v) == 0 {
					v = make([]byte, 4) // no affinity
				}
				parts = append(parts, lsTLV{t, v})
			} else if !slices.Contains(unknown, s.t) {
				unknown = append(unknown, s.t)
			}
		}
		if len(unknown) > 0 {
			slices.Sort(unknown)
			v := []byte{proto}
			for _, t := range unknown {
				if proto == lsProtoISIS1 || proto == lsProtoISIS2 {
					v = append(v, byte(t))
				} else {
					v = binary.BigEndian.AppendUint16(v, t)
				}
			}
			parts = append(parts, lsTLV{lsTLVFlexUnsupported, v})
		}
		out = append(out, lsTLV{lsTLVFlexDef, append(slices.Clone(d.head), encodeLSAttr(parts)...)})
	}
	slices.SortFunc(out, func(a, b lsTLV) int { return cmp.Compare(a.V[0], b.V[0]) })
	return out
}

// lsFlexMetric adds a prefix's metric in an algorithm; the first one counts.
func lsFlexMetric(ts []lsTLV, algo, flags uint8, metric []byte) []lsTLV {
	if algo < flexAlgoMin || slices.ContainsFunc(ts, func(t lsTLV) bool { return t.T == lsTLVFlexMetric && t.V[0] == algo }) {
		return ts
	}
	return append(ts, lsTLV{lsTLVFlexMetric, append([]byte{algo, flags & 0x80, 0, 0}, metric...)})
}

// lsFlexValue explains both TLVs.
func lsFlexValue(proto uint8, t uint16, v []byte) (string, bool) {
	switch t {
	case lsTLVFlexDef:
		if len(v) < 4 {
			return "", false
		}
		subs, err := parseLSTLVs(v[4:])
		if err != nil {
			return "", false
		}
		s := fmt.Sprintf("%d metric-type %s calculation %d priority %d", v[0], flexMetricName(v[1]), v[2], v[3])
		for _, x := range subs {
			name := map[uint16]string{lsTLVFlexExcludeAny: "exclude-any", lsTLVFlexIncludeAny: "include-any", lsTLVFlexIncludeAll: "include-all"}[x.T]
			ws, words := flexWords(x.V)
			switch {
			case name != "" && words:
				var bits []string
				for _, b := range flexGroup(ws).bits() {
					bits = append(bits, fmt.Sprint(b))
				}
				s += " " + name + " bits " + cmp.Or(strings.Join(bits, ","), "none")
			case x.T == lsTLVFlexExcludeSRLG && words:
				s += " exclude-srlg " + strings.Trim(strings.ReplaceAll(fmt.Sprint(ws), " ", ","), "[]")
			case x.T == lsTLVFlexFlags && len(x.V) > 0:
				s += " flags " + lsFlagLetters(x.V[0], "M")
			case x.T == lsTLVFlexUnsupported && len(x.V) > 1:
				s += " with parts that the producer does not know: 0x" + hex.EncodeToString(x.V[1:])
			default:
				s += fmt.Sprintf(" tlv-%d 0x%x", x.T, x.V)
			}
		}
		return s, true
	case lsTLVFlexMetric:
		if len(v) != 8 {
			return "", false
		}
		s := fmt.Sprintf("algorithm %d metric %d", v[0], binary.BigEndian.Uint32(v[4:]))
		if v[1]&0x80 != 0 && (proto == lsProtoOSPF || proto == lsProtoOSPF6) {
			s += " external type 2"
		}
		return s, true
	}
	return "", false
}
