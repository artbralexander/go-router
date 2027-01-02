package main

import (
	"fmt"
	"os"
	"sync"
	"syscall"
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

// meshLife is a router between two starts, as its neighbors' connections see it.
type meshLife struct {
	mu   sync.Mutex
	cut  chan struct{} // the power is gone: nothing says so to anybody
	boot chan struct{} // it is there again, and knows no connection
}

func newMeshLife() *meshLife { return &meshLife{cut: make(chan struct{}), boot: make(chan struct{})} }

func (l *meshLife) isCut() bool {
	select {
	case <-l.cut:
		return true
	default:
		return false
	}
}

func (l *meshLife) back() {
	if l != nil {
		close(l.boot)
	}
}

// powerCut ends the router and its kernel: its neighbors keep their sessions.
func (x *meshNode) powerCut() {
	x.w.mu.Lock()
	close(x.life.cut)
	x.w.mu.Unlock()
	x.halt(false)
}

func (c *meshConn) Write(b []byte) (int, error) {
	if !c.far.isCut() {
		return c.Conn.Write(b)
	}
	select {
	case <-c.far.boot:
		c.reset.Do(func() { close(c.over) })
		return 0, syscall.ECONNRESET
	default:
		return len(b), nil
	}
}

func (c *meshConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		t = time.Now().Add(time.Hour)
	}
	c.until.Store(t.UnixNano())
	return c.Conn.SetReadDeadline(t)
}

func (c *meshConn) Close() error {
	c.reset.Do(func() { close(c.over) })
	return c.Conn.Close()
}

func (c *meshConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil || !c.far.isCut() {
		return n, err
	}
	wait := time.Until(time.Unix(0, c.until.Load()))
	select {
	case <-c.over:
		return 0, syscall.ECONNRESET
	case <-time.After(wait):
		return 0, os.ErrDeadlineExceeded
	}
}

// outage measures how long after now the traffic is back.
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
	w.t.Logf("%-50s back %5.1f s after the start", what, d.Seconds())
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

// What a restarted router had before is back soon, however it went. The times are those of
// docs/wg-mesh-internals.md, "Restart behaviour", with room for a busy machine. LAB_FULL=1 runs
// every router, with and without direct peering, and longer times down.
func TestWGMeshRestartOutage(t *testing.T) {
	t.Parallel()
	full := os.Getenv("LAB_FULL") != ""
	limits := map[string]time.Duration{"stop": 6 * time.Second, "crash": 6 * time.Second, "power": 10 * time.Second}
	for _, who := range []string{"anchor", "lower site", "higher site"} {
		for _, direct := range []bool{false, true} {
			for _, end := range []string{"stop", "crash", "power"} {
				for _, down := range []time.Duration{time.Second, 20 * time.Second, 40 * time.Second} {
					if !full && (direct || down != time.Second || who == "higher site") {
						continue
					}
					name := fmt.Sprintf("%s direct=%v %s down=%v", who, direct, end, down)
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						steady(t, 10*time.Second, time.Second, func() error {
							if d := restartOutage(t, name, who, end, direct, down); d > limits[end] {
								return fmt.Errorf("%s: back after %v, at most %v are allowed", name, d, limits[end])
							}
							return nil
						})
					})
				}
			}
		}
	}
}

func restartOutage(t *testing.T, name, who, end string, direct bool, down time.Duration) time.Duration {
	w := newMeshWorld(t)
	mesh := func(l string) []string {
		if direct {
			return []string{l, "direct-peering"}
		}
		return []string{l}
	}
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, mesh(a.anchorLine())...).boot()
	c := w.node(3, meshSpokeText, mesh(a.anchorLine())...).boot()
	b.net()
	c.net()
	w.wait("traffic", bothWays(b, c))
	w.realPace()
	time.Sleep(3 * time.Second)
	x := map[string]*meshNode{"anchor": a, "lower site": b, "higher site": c}[who]
	switch end {
	case "stop":
		x.halt(true)
	case "late call":
		w.mu.Lock()
		x.stopping = true
		w.mu.Unlock()
		x.halt(true)
	case "crash":
		x.crash()
	case "power":
		time.Sleep(wgPathsSettle + 2*time.Second) // what it keeps is on the disk
		x.powerCut()
	}
	time.Sleep(down)
	w.mu.Lock()
	late := w.late
	x.stopping = false
	w.mu.Unlock()
	if end == "late call" && late == 0 {
		t.Error("nobody called the router that stopped")
	}
	x.boot()
	if x != a {
		x.net()
	}
	return w.outage(name, func() bool { return bothWays(b, c)() && len(a.sessions()) == 2 })
}

// The sites call again as soon as the anchor says that it stops. Its kernel may still take the
// connection, and then nobody answers and nobody ends it: WireGuard's tunnel went with the router.
func TestWGMeshRestartLateCall(t *testing.T) {
	t.Parallel()
	steady(t, 10*time.Second, time.Second, func() error {
		if d := restartOutage(t, "late call", "anchor", "late call", false, time.Second); d > 6*time.Second {
			return fmt.Errorf("back after %v", d)
		}
		return nil
	})
}

// The same for two sites behind NAT. The relay carries the traffic until a hole is punched again.
func TestWGMeshRestartOutageNAT(t *testing.T) {
	t.Parallel()
	for _, kind := range []simNATKind{simSym, simEIM} {
		for _, who := range []string{"anchor", "site"} {
			name := fmt.Sprintf("NAT %s %s", kind.name, who)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				steady(t, 10*time.Second, time.Second, func() error {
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
					time.Sleep(time.Second)
					z.boot()
					if z == y {
						y.net()
					}
					if d := w.outage(name, passes(x, y)); d > 7*time.Second {
						return fmt.Errorf("%s: back after %v", name, d)
					}
					w.outage(name+", the path", bothOn(x, y, path))
					return nil
				})
			})
		}
	}
}

// Two sites with a session of their own lose nothing when the anchor says that it stops: the
// routes change from its session to theirs without a moment in which one is missing.
func TestWGMeshAnchorStopsNoGap(t *testing.T) {
	t.Parallel()
	steady(t, 2*time.Second, time.Second, func() error {
		w := newMeshWorld(t)
		a := w.node(1, meshAnchorText).boot()
		b := w.node(2, meshSpokeText, a.anchorLine(), "direct-peering").boot()
		c := w.node(3, meshSpokeText, a.anchorLine(), "direct-peering").boot()
		b.net()
		c.net()
		up := bothWays(b, c)
		w.wait("traffic and the direct session", func() bool { return up() && len(b.sessions()) == 2 && len(c.sessions()) == 2 })
		w.realPace()
		time.Sleep(3 * time.Second)
		stop := make(chan struct{})
		gaps := make(chan int)
		go func() {
			n := 0
			for {
				select {
				case <-stop:
					gaps <- n
					return
				default:
				}
				if !up() {
					n++
				}
				time.Sleep(200 * time.Microsecond)
			}
		}()
		a.halt(true)
		time.Sleep(10 * time.Second) // longer than BFD and the paths need to look again
		// back, and gone again as soon as both sites have their session with it
		a.boot()
		w.wait("the sessions with the anchor", func() bool { return len(b.sessions()) == 2 && len(c.sessions()) == 2 })
		a.halt(true)
		time.Sleep(5 * time.Second)
		close(stop)
		if n := <-gaps; n > 0 {
			return fmt.Errorf("a route or a tunnel was missing at %d looks", n)
		}
		return nil
	})
}
