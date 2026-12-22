package main

import "time"

// ddGuard slows down a database exchange that keeps failing. RFC 2328 section 10.6 starts
// it over at once after a bad packet; when the cause does not go away, both routers would
// do that thousands of times a second. After ddGuardTries failures in a row the
// neighbor's database descriptions are ignored for a retransmission interval.
type ddGuard struct {
	fails int
	until time.Time
}

const ddGuardTries = 5

// failed notes a failure; wait is the retransmission interval.
func (g *ddGuard) failed(now time.Time, wait time.Duration) {
	if g.fails++; g.fails >= ddGuardTries {
		g.until = now.Add(wait)
	}
}

// done notes that the exchange got through.
func (g *ddGuard) done() { *g = ddGuard{} }

func (g *ddGuard) holds(now time.Time) bool { return now.Before(g.until) }
