package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What a restart costs, and what a restarted router still knows (docs/wg-mesh-internals.md,
// "Restart"). These worlds run at the pace of the real thing: the worker once a second or when
// it is woken, enrollment twice a second, and handshakes when the kernel makes them.

// due: enrollment's tick. turn: the worker's pass.
func (w *meshWorld) due(x *meshNode, now time.Time) bool {
	if w.real && now.Sub(x.enrolled) < 500*time.Millisecond {
		return false
	}
	x.enrolled = now
	return true
}

func (w *meshWorld) turn(x *meshNode, now time.Time) bool {
	if w.real {
		every := time.Second
		if x.m.nat.e.changing(now) {
			every = 200 * time.Millisecond
		}
		select {
		case <-x.m.wake:
		default:
			if now.Sub(x.passed) < every {
				return false
			}
		}
	}
	x.passed = now
	return true
}

// calls: would the kernel start a handshake with a peer now? Without a session it does so when
// the peer gets its keepalive interval, and again every 5 seconds. With one that the other end
// has lost it notices only what it sends without an answer: 15 seconds.
func (w *meshWorld) calls(x *meshNode, dev string, p *wgPeerState, now time.Time) bool {
	if w.shook == nil {
		w.shook = map[string]time.Time{}
	}
	k := fmt.Sprintf("%s %s %x %v", x.name, dev, p.PublicKey, p.LastHandshake.UnixNano())
	at, ok := w.shook[k]
	switch wait := 5 * time.Second; {
	case !p.LastHandshake.IsZero() && !ok:
		w.shook[k] = now
		return false
	case ok && !p.LastHandshake.IsZero():
		wait = 15 * time.Second
		fallthrough
	default:
		if ok && now.Sub(at) < wait {
			return false
		}
	}
	w.shook[k] = now
	return true
}

// crash ends the process without a goodbye: its connections are closed, and its devices, peers
// and routes stay in the kernel.
func (x *meshNode) crash() {
	x.halt(false)
	x.w.mu.Lock()
	x.crashed = true
	x.w.mu.Unlock()
}

// outage runs f and tells how long after the end of f the traffic was back.
func (w *meshWorld) outage(what string, back func() bool) time.Duration {
	w.t.Helper()
	start := time.Now()
	for !back() {
		if time.Since(start) > 2*time.Minute {
			w.t.Fatalf("%s: not back after 2 minutes", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
	d := time.Since(start)
	w.t.Logf("%-60s back %6.1f s after the start", what, d.Seconds())
	return d
}

func (w *meshWorld) realPace() {
	w.mu.Lock()
	w.real = true
	w.mu.Unlock()
}

func bothWays(x, y *meshNode) func() bool {
	return func() bool {
		return x.forwards(fmt.Sprintf("10.44.%d.0/24", y.id.As4()[3]), y) && y.forwards(fmt.Sprintf("10.44.%d.0/24", x.id.As4()[3]), x)
	}
}

func (x *meshNode) net() { x.lan(fmt.Sprintf("10.44.%d.0/24", x.id.As4()[3])) }

func TestMeasureRestart(t *testing.T) {
	for _, direct := range []bool{false, true} {
		for _, who := range []string{"anchor", "lower site", "higher site"} {
			for _, crash := range []bool{false, true} {
				for _, down := range []time.Duration{time.Second, 20 * time.Second, 40 * time.Second} {
					name := fmt.Sprintf("%s direct=%v crash=%v down=%v", who, direct, crash, down)
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						w := newMeshWorld(t)
						more := func(l string) []string {
							if direct {
								return []string{l, "direct-peering"}
							}
							return []string{l}
						}
						a := w.node(1, meshAnchorText).boot()
						b := w.node(2, meshSpokeText, more(a.anchorLine())...).boot()
						c := w.node(3, meshSpokeText, more(a.anchorLine())...).boot()
						b.net()
						c.net()
						w.wait("traffic", bothWays(b, c))
						w.realPace()
						time.Sleep(3 * time.Second)
						x := map[string]*meshNode{"anchor": a, "lower site": b, "higher site": c}[who]
						if crash {
							x.crash()
						} else {
							x.halt(true)
						}
						time.Sleep(down)
						x.boot()
						if x != a {
							x.net()
						}
						w.outage(name, func() bool { return bothWays(b, c)() && len(a.sessions()) == 2 })
					})
				}
			}
		}
	}
}

func TestMeasureRestartNAT(t *testing.T) {
	for _, kind := range []simNATKind{simSym, simEIM} {
		for _, who := range []string{"anchor", "site"} {
			for _, down := range []time.Duration{time.Second, 20 * time.Second} {
				name := fmt.Sprintf("NAT %s %s down=%v", kind.name, who, down)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					w, as, x, y := natMesh(t, kind, 1)
					path := "punched"
					if kind.perDest {
						path = "relay"
					}
					w.wait("the path", bothOn(x, y, path))
					w.wait("traffic", passes(x, y))
					w.realPace()
					time.Sleep(4 * time.Second)
					z := y
					if who == "anchor" {
						z = as[0]
					}
					z.halt(true)
					time.Sleep(down)
					z.boot()
					if z == y {
						y.net()
					}
					w.outage(name, passes(x, y))
					w.outage(name+" the path", bothOn(x, y, path))
				})
			}
		}
	}
	_ = filepath.Join
	_ = strings.Contains
}
