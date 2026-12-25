package main

// Microloop avoidance by a local delay (RFC 8333), for OSPFv2, OSPFv3 and IS-IS:
//
//	microloop avoidance protected
//	microloop avoidance rib-update-delay MILLISECONDS
//
// After a link of its own fails, this router converges before its neighbors do. The new
// next hop may still send the packets back, and what the repair path saved is lost in the
// loop. With the delay the routes that forward over their repair path stay there until the
// neighbors have converged. The repair must be the path after convergence, or the wait is
// not safe: a route whose new cost is another than that of the repair is installed at once,
// which is also what ends the wait when something else fails meanwhile.

import (
	"net/netip"
	"time"
)

const frrHoldDefault = 5 * time.Second // as on IOS

func (f *FRRConfig) hold() time.Duration {
	if f == nil || !f.Microloop {
		return 0
	}
	if f.MicroloopDelay > 0 {
		return time.Duration(f.MicroloopDelay) * time.Millisecond
	}
	return frrHoldDefault
}

// frrHold is the wait of one protocol instance.
type frrHold struct{ until time.Time }

// due reports whether the wait is over and the routes have to be computed again.
func (h *frrHold) due(now time.Time) bool { return !h.until.IsZero() && !now.Before(h.until) }

// keep puts the installed route back into next wherever it is to stay on its repair path,
// and returns how many. cost is that of the path of a route in next.
func (h *frrHold) keep(delay time.Duration, dead *failedPaths, installed, next map[netip.Prefix]*Route, cost func(p netip.Prefix, r *Route) uint32, now time.Time) int {
	n := 0
	if delay > 0 && dead != nil && !h.due(now) {
	routes:
		for p, r := range next {
			o := installed[p]
			if o == nil || o == r && h.until.IsZero() || !o.repair || o.Backup == nil || dead.has(o.Backup.NextHop, o.Backup.Ifindex) {
				continue
			}
			for _, x := range o.paths() {
				if !dead.has(x.Addr, x.Ifindex) {
					continue routes
				}
			}
			if cost(p, r) != o.Backup.Metric {
				continue
			}
			next[p] = o
			n++
		}
	}
	switch {
	case n == 0:
		h.until = time.Time{}
	case h.until.IsZero():
		h.until = now.Add(delay)
	}
	return n
}
