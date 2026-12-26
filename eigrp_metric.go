package main

import "math/bits"

// EIGRP metrics (RFC 7868 section 5.6): the vector a route carries and the composite
// distance computed from it, classic (32 bits) or wide (64 bits).

// eVec is a vector metric in the units of the wide form, whatever the wire carried.
type eVec struct {
	Delay uint64 `json:"delay_ps"`  // picoseconds; eigrpDelayInf is unreachable
	BW    uint64 `json:"bandwidth"` // kbit/s
	MTU   uint32 `json:"mtu"`
	Hops  uint8  `json:"hops"`
	Rel   uint8  `json:"reliability"`
	Load  uint8  `json:"load"`
	Tag   uint8  `json:"-"` // the internal tag, passed on as it came
}

const (
	eigrpDelayInf  = 1<<48 - 1
	eigrpTens      = 10_000_000 // picoseconds in ten microseconds, the unit of classic delays
	eigrpExternal  = 1 << 61    // in a distance: every internal route goes before every external one
	eigrpInfDist   = 1 << 62    // a distance: unreachable
	eigrpMaxHops   = 100
	eigrpClassicBW = 10_000_000
)

var eigrpUnreachable = eVec{Delay: eigrpDelayInf, BW: 1, Rel: 1, Load: 255}

func (v eVec) reachable() bool { return v.Delay < eigrpDelayInf }

// tens is the delay in tens of microseconds. It is rounded up: a router that is told a
// longer way than the real one never becomes part of a loop, a shorter one could.
func (v eVec) tens() uint64 { return (v.Delay + eigrpTens - 1) / eigrpTens }

// eMetric is how an instance computes distances: every router of an AS needs the same.
type eMetric struct {
	Wide bool
	K    [6]uint8
}

var eigrpDefaultK = [6]uint8{1, 0, 1, 0, 0, 0}

// composite is a vector's distance, without the external bit.
func (m eMetric) composite(v eVec) uint64 {
	if !v.reachable() {
		return eigrpInfDist
	}
	k := func(i int) uint64 { return uint64(m.K[i]) }
	var thr, lat uint64
	bw := max(v.BW, 1)
	if m.Wide {
		thr = eigrpClassicBW * 65536 / bw
		lat = v.Delay/1_000_000*65536 + v.Delay%1_000_000*65536/1_000_000
	} else {
		thr, lat = eigrpClassicBW/bw, v.tens()
	}
	d := k(0)*thr + k(1)*thr/(256-uint64(v.Load)) + k(2)*lat
	if k(4) != 0 {
		hi, lo := bits.Mul64(d, k(4))
		d, _ = bits.Div64(0, lo, k(3)+uint64(v.Rel)+btou(k(3)+uint64(v.Rel) == 0))
		if hi != 0 {
			return eigrpInfDist
		}
	}
	if k(2) == 0 {
		d += uint64(v.Hops) // a distance has to grow with every hop, or DUAL cannot tell loops
	}
	if !m.Wide {
		if d *= 256; d >= 1<<32-1 {
			return eigrpInfDist
		}
	}
	return max(d, 1)
}

func btou(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// add is the vector as seen over a link: the slowest bandwidth, the delays added up.
func (v eVec) add(link eVec) eVec {
	if !v.reachable() || !link.reachable() || v.Hops == 255 || v.Delay+link.Delay >= eigrpDelayInf {
		return eigrpUnreachable
	}
	return eVec{Delay: v.Delay + link.Delay, BW: min(v.BW, link.BW), MTU: min(v.MTU, link.MTU), Hops: v.Hops + 1,
		Rel: min(v.Rel, link.Rel), Load: max(v.Load, link.Load), Tag: v.Tag}
}

// eigrpDelayFor is the delay of an interface by its bandwidth, as in the table of RFC 7868
// section 5.6.1.2; classic metrics know nothing below ten microseconds.
func eigrpDelayFor(kbps uint64, wide bool) uint64 {
	d := uint64(10_000_000_000_000) / max(kbps, 1)
	if !wide {
		d = max(d, eigrpTens)
		d = (d + eigrpTens - 1) / eigrpTens * eigrpTens
	}
	return min(max(d, 16), 1_000_000_000_000)
}
