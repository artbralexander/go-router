package main

// AIGP, the accumulated IGP metric (RFC 7311): several ASes under one administration can
// choose the shortest way by the metric of the whole way, not only of their own part.
//
// The attribute (type 26, optional non-transitive) holds TLVs, of which type 1 is the
// metric. It is exchanged only with neighbors that "neighbor X aigp" enables: from others
// it is dropped, to others it is not sent (section 3.4). A route gets it from "set
// aigp-metric" in a route-map; a router that puts itself in as the next hop adds its own
// IGP metric toward the previous one. In best path selection it comes after LOCAL_PREF:
// a route with the attribute beats one without, then the lower sum of the attribute and
// the metric to the next hop wins.

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
)

const (
	attrAIGP    = 26
	aigpTLV     = 1
	aigpTLVSize = 11
)

// decodeAIGP returns the metric. ok is false for a malformed attribute, which is
// discarded, keeping the route (RFC 7311 section 3.2 and RFC 7606 section 7.13): a TLV
// that is cut short, or an AIGP TLV of the wrong length. Without an AIGP TLV the
// attribute is well formed and says nothing.
func decodeAIGP(v []byte) (metric uint64, has, ok bool) {
	for len(v) > 0 {
		if len(v) < 3 {
			return 0, false, false
		}
		l := int(binary.BigEndian.Uint16(v[1:]))
		if l < 3 || l > len(v) {
			return 0, false, false
		}
		if v[0] == aigpTLV {
			if l != aigpTLVSize {
				return 0, false, false
			}
			if !has { // only the first counts
				metric, has = binary.BigEndian.Uint64(v[3:]), true
			}
		}
		v = v[l:]
	}
	return metric, has, true
}

func appendAIGP(b []byte, a *pathAttrs) []byte {
	if !a.HasAIGP {
		return b
	}
	v := binary.BigEndian.AppendUint64([]byte{aigpTLV, 0, aigpTLVSize}, a.AIGP)
	return appendAttr(b, flagOptional, attrAIGP, v)
}

func aigpAdd(x, y uint64) uint64 {
	if x > math.MaxUint64-y {
		return math.MaxUint64
	}
	return x + y
}

// aigpIn drops the attribute of a neighbor that is not enabled for it.
func aigpIn(s *session, n nlri, a *pathAttrs) *pathAttrs {
	if !a.HasAIGP || s.peer.cfg.afOptions(n.Fam).AIGP {
		return a
	}
	a = a.clone()
	a.AIGP, a.HasAIGP = 0, false
	return a
}

// aigpOut settles the attribute of a route about to be sent to s, after the outbound
// policy. a may hold what a route-map set (aigpSet), which is sent as it is.
func aigpOut(s *session, best *bgpPath, a *pathAttrs) {
	set := a.aigpSet
	a.aigpSet = false
	if !a.HasAIGP {
		return
	}
	if !set && best.src != nil && a.NextHop != best.Attrs.NextHop {
		a.AIGP = aigpAdd(a.AIGP, uint64(best.igp))
	}
	o := s.peer.cfg.afOptions(best.NLRI.Fam)
	if o.AIGP {
		return
	}
	if o.AIGPSendMED {
		a.MED, a.HasMED = uint32(min(a.AIGP, math.MaxUint32)), true
	}
	a.AIGP, a.HasAIGP = 0, false
}

// aigpCompare compares the accumulated metrics of two paths: -1 if x is better.
func (b *BGP) aigpCompare(x, y *bgpPath) int {
	if !x.Attrs.HasAIGP && !y.Attrs.HasAIGP || b.cfg.AIGPIgnore {
		return 0
	}
	if x.Attrs.HasAIGP != y.Attrs.HasAIGP {
		if x.Attrs.HasAIGP {
			return -1
		}
		return 1
	}
	sx, sy := aigpAdd(x.Attrs.AIGP, uint64(x.igp)), aigpAdd(y.Attrs.AIGP, uint64(y.igp))
	switch {
	case sx < sy:
		return -1
	case sx > sy:
		return 1
	}
	return 0
}

// setAIGP is "set aigp-metric" of a route-map: a number, or this router's metric toward
// the route (for a redistributed route the metric it had in its own protocol).
func (s *RouteMapSet) setAIGP(a *pathAttrs, r *polRoute) {
	switch s.AIGP {
	case "":
		return
	case "igp-metric":
		a.AIGP = uint64(r.igp)
	default:
		v, err := strconv.ParseUint(s.AIGP, 10, 64)
		if err != nil {
			return
		}
		a.AIGP = v
	}
	a.HasAIGP, a.aigpSet = true, true
}

func checkAIGPSet(v string) error {
	if v == "" || v == "igp-metric" {
		return nil
	}
	if _, err := strconv.ParseUint(v, 10, 32); err != nil {
		return fmt.Errorf("set aigp-metric %s: want 0-4294967295 or igp-metric", v)
	}
	return nil
}

func aigpSetNode() *cliNode {
	set := func(e *RouteMapEntry, t []string) error {
		e.Set.AIGP = t[2]
		return checkAIGPSet(t[2])
	}
	return kw("aigp-metric", "Accumulated IGP metric (AIGP)",
		param("<0-4294967295>", "Metric").set(onRMEntry(set)).key(2),
		kw("igp-metric", "This router's metric toward the route").set(onRMEntry(set)).key(2))
}

func onRMEntry(f func(e *RouteMapEntry, t []string) error) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error { return f(b.rmEntry(), t) }
}
