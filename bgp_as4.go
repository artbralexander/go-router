package main

import "encoding/binary"

// Four-octet AS numbers with a neighbor that only has two (RFC 6793). Such an OLD
// speaker sees AS_TRANS (23456) in AS_PATH and AGGREGATOR in place of every AS number
// above 65535, and carries the real ones along in the optional transitive AS4_PATH and
// AS4_AGGREGATOR attributes, which it does not understand. A NEW speaker, as this one
// is, puts the two together again on receipt and splits them on sending.

const (
	attrAS4Path       = 17
	attrAS4Aggregator = 18
)

// decodeAS4Path parses AS4_PATH: AS_PATH segments with 4-byte numbers. Confederation
// segments are not allowed in it and are dropped (RFC 6793 section 6). ok is false for
// an attribute that cannot be parsed; it is then discarded, the route kept.
func decodeAS4Path(v []byte) (segs []asSegment, ok bool) {
	for len(v) > 0 {
		if len(v) < 2 {
			return nil, false
		}
		st, cnt := v[0], int(v[1])
		if st < asSet || st > asConfedSet || cnt == 0 || len(v) < 2+4*cnt {
			return nil, false
		}
		seg := asSegment{Type: st}
		for i := 0; i < cnt; i++ {
			seg.ASNs = append(seg.ASNs, binary.BigEndian.Uint32(v[2+4*i:]))
		}
		if !isConfedSeg(st) {
			segs = append(segs, seg)
		}
		v = v[2+4*cnt:]
	}
	return segs, true
}

func segsLen(segs []asSegment) int { return (&pathAttrs{ASPath: segs}).asPathLen() }

// mergeAS4Path rebuilds the path an OLD neighbor sent (RFC 6793 section 4.2.3): the
// ASes it and other OLD speakers added in front stay from AS_PATH, the rest comes from
// AS4_PATH. An AS4_PATH longer than AS_PATH is wrong and ignored.
func mergeAS4Path(path, as4 []asSegment) []asSegment {
	keep := segsLen(path) - segsLen(as4)
	if keep < 0 {
		return path
	}
	var out []asSegment
	for _, s := range path {
		switch {
		case isConfedSeg(s.Type):
			out = append(out, s) // they count for nothing and come first
		case keep == 0:
		case s.Type == asSet:
			out = append(out, s)
			keep--
		default:
			n := min(keep, len(s.ASNs))
			out = append(out, asSegment{Type: s.Type, ASNs: s.ASNs[:n:n]})
			keep -= n
		}
	}
	for _, s := range as4 {
		// one sequence, not two in a row, so that the result is what a NEW speaker sends
		if l := len(out) - 1; l >= 0 && s.Type == asSequence && out[l].Type == asSequence && len(out[l].ASNs)+len(s.ASNs) <= 255 {
			out[l].ASNs = append(append([]uint32(nil), out[l].ASNs...), s.ASNs...)
			continue
		}
		out = append(out, s)
	}
	return out
}

// as4Received applies AS4_PATH and AS4_AGGREGATOR to the attributes of an UPDATE from
// an OLD neighbor. aggSeen says whether the UPDATE had an AGGREGATOR.
func as4Received(a *pathAttrs, as4Path []asSegment, havePath bool, as4Agg []byte, aggSeen bool) {
	if aggSeen && a.AggregatorAS != asTrans {
		// section 4.2.3: an aggregator that is itself OLD invalidates both attributes,
		// because whatever is behind it was aggregated by a two-byte speaker
		return
	}
	if aggSeen && len(as4Agg) == 8 {
		a.AggregatorAS, a.AggregatorAddr = binary.BigEndian.Uint32(as4Agg), addr4(as4Agg[4:])
	}
	if havePath {
		a.ASPath = mergeAS4Path(a.ASPath, as4Path)
	}
}

// appendAS4 adds AS4_PATH and AS4_AGGREGATOR for an OLD neighbor, when the path or
// the aggregator has a number that does not fit in two bytes.
func appendAS4(b []byte, a *pathAttrs) []byte {
	need := false
	var path []byte
	for _, s := range a.ASPath {
		if isConfedSeg(s.Type) {
			continue // never in AS4_PATH
		}
		for i := 0; i < len(s.ASNs); i += 255 {
			chunk := s.ASNs[i:min(i+255, len(s.ASNs))]
			path = append(path, s.Type, byte(len(chunk)))
			for _, x := range chunk {
				need = need || x > 0xffff
				path = binary.BigEndian.AppendUint32(path, x)
			}
		}
	}
	if need {
		b = appendAttr(b, flagOptional|flagTransitive, attrAS4Path, path)
	}
	if a.AggregatorAddr.IsValid() && a.AggregatorAS > 0xffff {
		ag := a.AggregatorAddr.As4()
		b = appendAttr(b, flagOptional|flagTransitive, attrAS4Aggregator, append(binary.BigEndian.AppendUint32(nil, a.AggregatorAS), ag[:]...))
	}
	return b
}
