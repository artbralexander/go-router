package main

// Link bandwidth (draft-ietf-idr-link-bandwidth) and weighted multipath:
//
//	neighbor X dmzlink-bw     the routes of a directly connected eBGP neighbor get the
//	                          speed of the link as a link bandwidth community, which
//	                          internal neighbors receive with them
//	bgp dmzlink-bw            multiple paths share traffic in proportion to their
//	                          communities (equally when one has none), and a route passed
//	                          on with this router as next hop carries the sum
//	set extcommunity bandwidth N | cumulative | num-multipaths [transitive]

import (
	"math"
	"net"
	"strconv"
)

// lbValue returns the bytes per second in a link bandwidth community.
func lbValue(c uint64) (float64, bool) {
	if extType(c)&0x3f != 0 || extSubtype(c) != ecSubLB {
		return 0, false
	}
	v := float64(math.Float32frombits(uint32(c)))
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return v, true
}

const ecSubLB = 0x04

// linkBW is the link bandwidth of a route in bytes per second.
func (a *pathAttrs) linkBW() (float64, bool) {
	for _, c := range a.ExtCommunities {
		if v, ok := lbValue(c); ok {
			return v, true
		}
	}
	return 0, false
}

// setLinkBW replaces the link bandwidth community.
func (a *pathAttrs) setLinkBW(asn uint32, bytesPerSec float64, transitive bool) {
	keep := make([]uint64, 0, len(a.ExtCommunities)+1)
	for _, c := range a.ExtCommunities {
		if _, ok := lbValue(c); !ok {
			keep = append(keep, c)
		}
	}
	c := uint64(ecSubLB)<<48 | uint64(math.Float32bits(float32(bytesPerSec)))
	if asn <= 0xffff {
		c |= uint64(asn) << 32
	} else {
		c |= uint64(asTrans) << 32
	}
	if !transitive {
		c |= 0x40 << 56
	}
	a.ExtCommunities = append(keep, c)
}

// bwWeights turns bandwidths into weights of 1-255 in the same proportion: the smallest
// numbers that are within half a percent, or the best that 255 gives. All zero, or a
// value that is no bandwidth, gives nil: equal shares.
func bwWeights(bw []float64) []uint8 {
	top := 0.0
	for _, v := range bw {
		top = max(top, v)
	}
	if top <= 0 {
		return nil
	}
	out := make([]uint8, len(bw))
	for scale := 1.0; scale <= 255; scale++ {
		good := true
		for i, v := range bw {
			x := v / top * scale
			w := max(math.Round(x), 1)
			out[i] = uint8(w)
			good = good && math.Abs(w-x) <= 0.005*x
		}
		if good {
			break
		}
	}
	return out
}

// weighPaths gives the paths of r their weights. r has one path for best and one for
// each of alts. Caller holds mu.
func (b *BGP) weighPaths(fam afiSafi, r *Route, best *bgpPath, alts []*bgpPath) {
	if len(r.Alt) == 0 || !b.cfg.afOptions(fam).DMZLinkBW {
		return
	}
	bw := make([]float64, 0, 1+len(alts))
	for _, x := range append([]*bgpPath{best}, alts...) {
		v, ok := x.Attrs.linkBW()
		if !ok {
			return // as on IOS: every path must have one
		}
		bw = append(bw, v)
	}
	ws := bwWeights(bw)
	if ws == nil {
		return
	}
	same := true
	for _, w := range ws {
		same = same && w == ws[0]
	}
	if same {
		return
	}
	r.Weight = ws[0]
	for i := range r.Alt {
		r.Alt[i].Weight = ws[i+1]
	}
}

// ifaceSpeed is the speed of an interface in Mbit/s (replaced in tests).
var ifaceSpeed = func(index int) uint32 {
	ifc, err := net.InterfaceByIndex(index)
	if err != nil {
		return 0
	}
	return uint32(max(linkSpeedMbps(ifc.Name), 0))
}

// dmzIn adds the bandwidth of the link to a route of a directly connected eBGP neighbor.
func (b *BGP) dmzIn(s *session, n nlri, a *pathAttrs) *pathAttrs {
	if s.peer.ibgp || s.peer.confed || !s.peer.cfg.afOptions(n.Fam).DMZLinkBW ||
		s.peer.cfg.EBGPMultihop > 1 || s.ifindex == 0 {
		return a
	}
	speed := s.linkSpeed()
	if speed == 0 {
		return a
	}
	a = a.clone()
	a.setLinkBW(b.cfg.ASN, float64(speed)*1e6/8, false)
	return a
}

// linkSpeed is read once per session: a full table must not read sysfs per route.
func (s *session) linkSpeed() uint32 {
	if !s.speedRead {
		s.speed, s.speedRead = ifaceSpeed(s.ifindex), true
	}
	return s.speed
}

// multiBW is the sum of the bandwidths of the paths installed for best and their number.
// ok is false unless every one has a bandwidth. Caller holds mu.
func (b *BGP) multiBW(best *bgpPath) (sum float64, paths int, ok bool) {
	paths, ok = 1, true
	sum, ok = best.Attrs.linkBW()
	d := b.dests[best.NLRI]
	if d == nil || d.best == nil || d.best.src != best.src || d.best.rid != best.rid || d.best.importKey != best.importKey {
		return sum, paths, ok
	}
	for _, m := range d.multi {
		v, has := m.Attrs.linkBW()
		ok = ok && has
		sum += v
		paths++
	}
	return sum, paths, ok
}

// bwOut prepares the link bandwidth of a route sent to s, before the outbound policy:
// the sum of the paths that share the traffic when this router is the next hop.
// Communities that are not transitive do not leave the AS (RFC 4360). Caller holds mu.
func (b *BGP) bwOut(s *session, best *bgpPath, a *pathAttrs, nhSelf bool) {
	if nhSelf && b.cfg.afOptions(best.NLRI.Fam).DMZLinkBW {
		if sum, paths, ok := b.multiBW(best); ok && paths > 1 {
			transitive := false
			for _, c := range a.ExtCommunities {
				if _, lb := lbValue(c); lb {
					transitive = extType(c)&0x40 == 0
				}
			}
			a.setLinkBW(b.cfg.ASN, sum, transitive)
		}
	}
	if s.peer.ibgp || s.peer.confed || best.src == nil || best.NLRI.Fam != famIPv4 && best.NLRI.Fam != famIPv6 {
		return
	}
	keep := a.ExtCommunities[:0]
	for _, c := range a.ExtCommunities {
		if extType(c)&0x40 == 0 {
			keep = append(keep, c)
		}
	}
	if a.ExtCommunities = keep; len(keep) == 0 {
		a.ExtCommunities = nil
	}
}

// setBandwidth is "set extcommunity bandwidth ..." of a route-map.
func (s *RouteMapSet) setBandwidth(a *pathAttrs, r *polRoute, asn uint32) {
	v := float64(s.ExtBandwidth) * 1e6 / 8
	switch s.ExtBandwidthOf {
	case "cumulative":
		if r.bwSum <= 0 {
			return // nothing to add up
		}
		v = r.bwSum
	case "num-multipaths":
		v = float64(max(r.bwPaths, 1)) * 1e6 / 8 // one Mbit/s for each, as FRR does
	default:
		if s.ExtBandwidth == 0 {
			return
		}
	}
	a.setLinkBW(asn, v, s.ExtBandwidthTransitive)
}

// bandwidthForms is the grammar after "set extcommunity bandwidth".
func bandwidthForms() []*cliNode {
	form := func(n *cliNode) *cliNode {
		set := func(e *RouteMapEntry, t []string) error {
			e.Set.ExtBandwidth, e.Set.ExtBandwidthOf, e.Set.ExtBandwidthTransitive = 0, "", len(t) > 4
			if v, err := strconv.ParseUint(t[3], 10, 32); err == nil {
				e.Set.ExtBandwidth = uint32(v)
			} else {
				e.Set.ExtBandwidthOf = t[3]
			}
			return nil
		}
		n.children = append(n.children, kw("transitive", "Let the community leave the AS").set(onRMEntry(set)).key(3))
		return n.set(onRMEntry(set)).key(3)
	}
	return []*cliNode{
		form(param("<1-25600000>", "Bandwidth in Mbps")),
		form(kw("cumulative", "Sum of the bandwidths of the multiple paths (outbound)")),
		form(kw("num-multipaths", "Number of multiple paths (outbound)")),
	}
}

func transitiveWord(on bool) string {
	if on {
		return " transitive"
	}
	return ""
}
