package main

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

// wgPathRig is wgFailRig with sites that have an IPv6 and an IPv4 endpoint and BFD in both VRFs,
// or in RED only.
func wgPathRig(t *testing.T, blue bool) *wgFailRig {
	r := newWGFailRig(t, func(r *wgFailRig, c *Config) {
		r.dual = true
		c.VRFs[1].WG.NoBFD = !blue
		r.b.bfd = newBFD(nil)
		r.b.bfd.dial = func(peer, local netip.Addr, iface string, multi bool) (bfdSender, error) {
			return nil, errors.New("the test sets the state")
		}
	})
	r.bfd("", nil, bfdUp)
	r.pass(15)
	r.healthy("at the start", "")
	return r
}

// bfd sets the state of the BFD sessions of a device to a site, or of all.
func (r *wgFailRig) bfd(dev string, x *wgFailSite, state uint8) {
	b := r.b.bfd
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, s := range b.sessions {
		if (dev == "" || k.iface == dev) && (x == nil || k.peer.As4()[3] == x.id.As4()[3]) {
			s.state = state
		}
	}
}

func (r *wgFailRig) family(t *testing.T, dev string, x wgFailSite) string {
	t.Helper()
	for _, q := range r.k.devs[dev].Peers {
		if q.PublicKey == x.key {
			if q.Endpoint.Addr().Is4() {
				return "ipv4"
			}
			return "ipv6"
		}
	}
	t.Fatalf("%s: no peer for %v", dev, x.id)
	return ""
}

// TestWGFailoverOnBFD: when BFD says that a path is down, the peer changes to its other
// endpoint in the same pass, although the last handshake is fresh. The control tunnel and
// the tunnels without BFD of that site follow as soon as BFD is up over the new path.
func TestWGFailoverOnBFD(t *testing.T) {
	r := wgPathRig(t, false)
	bad, good := r.sites[0], r.sites[1]
	devs := []string{"wg-RED", "wg-BLUE", "wg-ctl"}
	for _, dev := range devs {
		if f := r.family(t, dev, bad); f != "ipv6" {
			t.Fatalf("%s starts on %s", dev, f)
		}
	}
	r.k.shake()
	r.bfd("wg-RED", &bad, bfdDown)
	r.pass(1)
	if f := r.family(t, "wg-RED", bad); f != "ipv4" {
		t.Fatalf("BFD is down and the peer stays on %s", f)
	}
	for _, dev := range devs {
		if f := r.family(t, dev, good); f != "ipv6" {
			t.Errorf("%s: the other site changed to %s", dev, f)
		}
	}
	r.pass(1)
	for _, dev := range devs[1:] {
		if f := r.family(t, dev, bad); f != "ipv6" {
			t.Errorf("%s followed before the new path was proven", dev)
		}
	}
	r.k.shake()
	r.bfd("wg-RED", &bad, bfdUp)
	r.pass(2)
	for _, dev := range devs {
		if f := r.family(t, dev, bad); f != "ipv4" {
			t.Errorf("%s stays on %s", dev, f)
		}
	}
	r.healthy("on the other path", "")
}

// TestWGFailoverWithTwoVRFs: when BFD of one VRF is up on the old path, that path is not
// down for the site: nothing else moves away from it.
func TestWGFailoverWithTwoVRFs(t *testing.T) {
	r := wgPathRig(t, true)
	x := r.sites[0]
	r.k.shake()
	r.bfd("wg-RED", &x, bfdDown)
	r.pass(1)
	r.k.shake()
	r.bfd("wg-RED", &x, bfdUp)
	r.pass(5)
	if a, b, c := r.family(t, "wg-RED", x), r.family(t, "wg-BLUE", x), r.family(t, "wg-ctl", x); a != "ipv4" || b != "ipv6" || c != "ipv6" {
		t.Fatalf("RED on %s, BLUE on %s, control on %s", a, b, c)
	}
	r.healthy("with a path each", "")
}

// ---------------------------------------------------------------- two ends in simulated time

const (
	simV6 = iota
	simV4
	wgSimStep = 50 * time.Millisecond
)

// wgSimTunnel is one end of a tunnel: what the kernel and BFD know.
type wgSimTunnel struct {
	peer     wgPeerState // Endpoint is one of the options
	bfd      bool        // BFD runs in it
	state    uint8
	heardAt  time.Time
	upAt     time.Time
	bfdAt    time.Time // the next BFD packet
	aliveAt  time.Time // the next keepalive
	up       bool      // what the path choice said
	lastPath netip.AddrPort
	moves    int
	downFor  time.Duration
}

type wgSimEnd struct {
	conf    *WGMeshConfig
	opts    []netip.AddrPort // the endpoints of the other end
	choices map[string]*wgChoice
	tun     map[string]*wgSimTunnel
	passAt  time.Time
}

// wgSimNet is two sites that run selectPath against a model of WireGuard and BFD.
type wgSimNet struct {
	t    *testing.T
	now  time.Time
	ends [2]*wgSimEnd
	// down[from][family][device]: packets from that end over that family are lost. The
	// device "" stands for all.
	down [2][2]map[string]bool
}

var simDevs = []string{"wg-RED", "wg-NOBFD", "wg-ctl"} // in the order of the worker

func newWGSim(t *testing.T, rnd *rand.Rand) *wgSimNet {
	n := &wgSimNet{t: t, now: certNow}
	for i := range n.ends {
		e := &wgSimEnd{conf: &WGMeshConfig{ProbeInterval: 60}, choices: map[string]*wgChoice{}, tun: map[string]*wgSimTunnel{},
			opts: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:51820"), netip.MustParseAddrPort("192.0.2.1:51820")}}
		for _, d := range simDevs {
			e.tun[d] = &wgSimTunnel{bfd: d == "wg-RED", state: bfdDown}
		}
		e.passAt = n.now.Add(time.Duration(rnd.Int63n(int64(time.Second))))
		n.ends[i] = e
		n.down[i] = [2]map[string]bool{{}, {}}
	}
	return n
}

func (n *wgSimNet) family(e int, d string) int {
	if n.ends[e].tun[d].peer.Endpoint == n.ends[e].opts[simV4] {
		return simV4
	}
	return simV6
}

func (n *wgSimNet) lost(from, fam int, d string) bool {
	return n.down[from][fam][""] || n.down[from][fam][d]
}

// send carries a packet of one end. bfd is the state it says, or -1.
func (n *wgSimNet) send(from int, d string, bfd int) {
	a, b := n.ends[from].tun[d], n.ends[1-from].tun[d]
	if !a.peer.Endpoint.IsValid() {
		return
	}
	fam := n.family(from, d)
	if age := n.now.Sub(a.peer.LastHandshake); a.peer.LastHandshake.IsZero() || age > 120*time.Second {
		// a handshake goes there, and its answer back the same way
		if !n.lost(from, fam, d) {
			b.peer.Endpoint = n.ends[1-from].opts[fam]
			if !n.lost(1-from, fam, d) {
				a.peer.LastHandshake, b.peer.LastHandshake = n.now, n.now
				a.peer.RxBytes += 92
				b.peer.RxBytes += 148
			}
		}
		if n.now.Sub(a.peer.LastHandshake) >= wgFresh || a.peer.LastHandshake.IsZero() {
			return
		}
	}
	if n.lost(from, fam, d) || n.now.Sub(b.peer.LastHandshake) >= wgFresh {
		return
	}
	b.peer.RxBytes += 32
	b.peer.Endpoint = n.ends[1-from].opts[fam] // roaming
	if bfd < 0 {
		return
	}
	b.heardAt = n.now
	switch { // RFC 5880 section 6.8.6
	case b.state == bfdDown && bfd == bfdDown:
		b.state = bfdInit
	case b.state == bfdDown && bfd == bfdInit, b.state == bfdInit && bfd != bfdDown:
		b.state, b.upAt = bfdUp, n.now
	case b.state == bfdUp && bfd == bfdDown:
		b.state = bfdDown
	}
}

// detect: the short interval counts only when both ends have agreed on it.
func (s *wgSimTunnel) detect(now time.Time) time.Duration {
	if s.state == bfdUp && now.Sub(s.upAt) > 3*time.Second {
		return 900 * time.Millisecond
	}
	return 3 * time.Second
}

func (n *wgSimNet) step() {
	n.now = n.now.Add(wgSimStep)
	for i, e := range n.ends {
		for _, d := range simDevs {
			s := e.tun[d]
			if s.bfd && s.state != bfdDown && n.now.Sub(s.heardAt) > s.detect(n.now) {
				s.state = bfdDown
				e.passAt = n.now // the worker is woken
			}
			if s.bfd && !n.now.Before(s.bfdAt) {
				n.send(i, d, int(s.state))
				s.bfdAt = n.now.Add(300 * time.Millisecond)
				if s.state != bfdUp {
					s.bfdAt = n.now.Add(time.Second)
				}
			}
			if !n.now.Before(s.aliveAt) {
				n.send(i, d, -1)
				s.aliveAt = n.now.Add(25 * time.Second)
				if n.now.Sub(s.peer.LastHandshake) >= wgFresh {
					s.aliveAt = n.now.Add(5 * time.Second) // it tries a handshake again
				}
			}
			if !s.up {
				s.downFor += wgSimStep
			}
		}
		if n.now.Before(e.passAt) {
			continue
		}
		e.passAt = n.now.Add(time.Second)
		for _, d := range simDevs {
			s := e.tun[d]
			ch, ep, up := wgChoose(e.choices, e.conf, d, "x", e.opts, s.peer, wgSense{bfd: s.bfd, up: s.state == bfdUp, detect: s.detect(n.now)}, n.now)
			if ep != s.lastPath {
				s.moves++
				s.lastPath = ep
			}
			s.peer.Endpoint, s.up = ep, up
			if ch.poke {
				n.send(i, d, -1)
			}
		}
	}
}

func (n *wgSimNet) run(d time.Duration) {
	for end := n.now.Add(d); n.now.Before(end); {
		n.step()
	}
}

// until runs until ok holds and tells how long that took.
func (n *wgSimNet) until(what string, limit time.Duration, ok func() bool) time.Duration {
	n.t.Helper()
	start := n.now
	for !ok() {
		if n.now.Sub(start) > limit {
			for i, e := range n.ends {
				for _, d := range simDevs {
					s, c := e.tun[d], e.choices[d+"/x"]
					n.t.Logf("end %d %s: up %v bfd %d kernel %v current %v probing %v dwell %v %q", i, d, s.up, s.state, s.peer.Endpoint, c.current, c.probing, c.dwell, c.why)
				}
			}
			n.t.Fatalf("%s: not within %v", what, limit)
		}
		n.step()
	}
	return n.now.Sub(start)
}

func (n *wgSimNet) on(fam int, devs ...string) func() bool {
	return func() bool {
		for i, e := range n.ends {
			for _, d := range devs {
				if c := e.choices[d+"/x"]; !e.tun[d].up || c.probing || n.family(i, d) != fam || c.current != e.opts[fam] {
					return false
				}
			}
		}
		return true
	}
}

func (n *wgSimNet) fail(fam int, dev string, dead bool, from ...int) {
	for _, i := range from {
		n.down[i][fam][dev] = dead
	}
}

// outage runs f and returns for how long the worse end of a tunnel had no route in it.
func (n *wgSimNet) outage(d string, f func()) time.Duration {
	a, b := n.ends[0].tun[d], n.ends[1].tun[d]
	x, y := a.downFor, b.downFor
	f()
	return max(a.downFor-x, b.downFor-y)
}

func (n *wgSimNet) moves() int {
	sum := 0
	for _, e := range n.ends {
		for _, s := range e.tun {
			sum += s.moves
		}
	}
	return sum
}

func wgSimSeeds(t *testing.T, f func(t *testing.T, n *wgSimNet, rnd *rand.Rand)) {
	for seed := range int64(40) {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			rnd := rand.New(rand.NewSource(seed))
			n := newWGSim(t, rnd)
			n.until("start", 15*time.Second, n.on(simV6, simDevs...))
			n.run(15 * time.Second)
			f(t, n, rnd)
		})
	}
}

// TestWGPathSimFailover: IPv6 dies, in both directions or in one. The tunnel with BFD is on
// IPv4 within seconds and the others follow. As long as IPv6 is dead, the attempts to go
// back disturb nobody, and when it works again everything returns.
func TestWGPathSimFailover(t *testing.T) {
	for name, from := range map[string][]int{"both ways": {0, 1}, "one way": {0}} {
		t.Run(name, func(t *testing.T) {
			wgSimSeeds(t, func(t *testing.T, n *wgSimNet, rnd *rand.Rand) {
				n.fail(simV6, "", true, from...)
				n.until("RED on IPv4", 8*time.Second, n.on(simV4, "wg-RED"))
				n.until("the others on IPv4", 20*time.Second, n.on(simV4, simDevs...))
				if o := n.outage("wg-RED", func() { n.run(2 * time.Hour) }); o != 0 {
					t.Errorf("the tunnel was down for %v while IPv6 stayed dead", o)
				}
				if name == "both ways" && n.ends[0].choices["wg-ctl/x"].backoff < 1000 {
					t.Errorf("backoff %d after two hours", n.ends[0].choices["wg-ctl/x"].backoff)
				}
				n.fail(simV6, "", false, 0, 1)
				if o := n.outage("wg-RED", func() { n.until("back on IPv6", 3*time.Hour, n.on(simV6, simDevs...)) }); o != 0 {
					t.Errorf("the return cost %v", o)
				}
			})
		})
	}
}

// TestWGPathSimPort: the preferred path works for the control tunnel, but not for the port of
// one VRF. Its attempts to go back are short and become rare.
func TestWGPathSimPort(t *testing.T) {
	wgSimSeeds(t, func(t *testing.T, n *wgSimNet, rnd *rand.Rand) {
		n.fail(simV6, "wg-RED", true, 0, 1)
		n.until("RED on IPv4", 8*time.Second, n.on(simV4, "wg-RED"))
		o := n.outage("wg-RED", func() { n.run(3 * time.Hour) })
		if o > 90*time.Second {
			t.Errorf("down for %v in three hours", o)
		}
		n.fail(simV6, "", false, 0, 1)
		n.fail(simV6, "wg-RED", false, 0, 1)
		n.until("back on IPv6", 3*time.Hour, n.on(simV6, "wg-RED"))
	})
}

// TestWGPathSimBothBad: with both paths dead the choice moves seldom, and the tunnel is back
// soon after one of them works.
func TestWGPathSimBothBad(t *testing.T) {
	for fam, name := range []string{"IPv6 returns", "IPv4 returns"} {
		t.Run(name, func(t *testing.T) {
			wgSimSeeds(t, func(t *testing.T, n *wgSimNet, rnd *rand.Rand) {
				n.fail(simV6, "", true, 0, 1)
				n.fail(simV4, "", true, 0, 1)
				before := n.moves()
				n.run(time.Hour)
				if m := n.moves() - before; m > 6*2*(60+8) { // six tunnel ends
					t.Errorf("%d moves in an hour", m)
				}
				n.fail(fam, "", false, 0, 1)
				n.until("back", 150*time.Second, func() bool {
					return n.ends[0].tun["wg-RED"].up && n.ends[1].tun["wg-RED"].up
				})
			})
		})
	}
}

// TestWGPathSimRandom: whatever fails and in whichever order, as long as one path works both
// ways the tunnels end up on a working one, and stay.
func TestWGPathSimRandom(t *testing.T) {
	wgSimSeeds(t, func(t *testing.T, n *wgSimNet, rnd *rand.Rand) {
		for range 30 {
			n.down = [2][2]map[string]bool{{{}, {}}, {{}, {}}}
			bad := rnd.Intn(3) // 2: none
			if bad < 2 {
				for i := range 2 {
					n.fail(bad, "", rnd.Intn(3) > 0, i)
				}
			}
			works := func() bool {
				for i, e := range n.ends {
					s := e.tun["wg-RED"]
					if !s.up || s.state != bfdUp || n.lost(i, n.family(i, "wg-RED"), "wg-RED") {
						return false
					}
				}
				return true
			}
			if rnd.Intn(3) == 0 {
				n.run(time.Duration(rnd.Intn(20000)) * time.Millisecond) // the next change comes early
				continue
			}
			n.until(fmt.Sprintf("a working path with %v", n.down), 150*time.Second, works)
			n.until(fmt.Sprintf("all tunnels up with %v", n.down), 400*time.Second, func() bool {
				for _, e := range n.ends {
					for _, d := range simDevs {
						if !e.tun[d].up {
							return false
						}
					}
				}
				return true
			})
			n.run(time.Duration(rnd.Intn(300)) * time.Second)
		}
	})
}
