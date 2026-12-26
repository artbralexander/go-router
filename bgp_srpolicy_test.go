package main

import (
	"cmp"
	"encoding/binary"
	"slices"
)

// encodeSRPolicyAttr is the inverse of decodeSRPolicyAttr.
func encodeSRPolicyAttr(p *srPolicyAttr) []byte {
	word := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{0, 0}, v) }
	subs := []tunnelSubTLV{{srpSubPreference, word(p.Pref)}}
	if p.BSID != 0 {
		v := word(p.BSID << 12)
		if p.NeedID {
			v[0] = 0x80
		}
		subs = append(subs, tunnelSubTLV{srpSubBindingSID, v})
	}
	for _, l := range p.Lists {
		v := []byte{0, srpSegWeight, 6}
		v = append(v, word(l.Weight)...)
		for _, s := range l.Segs {
			v = append(append(v, srpSegLabel, 6), word(s.Label<<12)...)
		}
		subs = append(subs, tunnelSubTLV{srpSubList, v})
	}
	for t, n := range map[uint8]string{srpSubPathName: p.PathNm, srpSubPolicyName: p.PolicyName} {
		if n != "" {
			subs = append(subs, tunnelSubTLV{t, append([]byte{0}, n...)})
		}
	}
	slices.SortStableFunc(subs, func(a, b tunnelSubTLV) int { return cmp.Compare(a.Type, b.Type) })
	out, _ := encodeTunnelEncap([]tunnelTLV{{Type: tunnelSRPolicy, Sub: subs}})
	return out
}
