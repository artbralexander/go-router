package main

import (
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Which endpoint of a site a tunnel uses (docs/wg-mesh-internals.md, "Choosing a path").
//
// WireGuard keeps one endpoint per peer and takes a new one from each packet that it can
// decrypt. So both ends should send over the same path: each follows the other's change.

const (
	wgFresh     = 180 * time.Second // a handshake younger than this vouches for a tunnel
	wgSettle    = 10 * time.Second  // a path that worked this long is stable; one that does not gets as long
	wgDwellMax  = time.Minute       // the longest stay on a path that does not work
	wgProbeTime = 2 * time.Second   // a probe without BFD
	wgCtlProbe  = 3 * time.Second   // the same in wg-ctl, where the other end must notice first
	wgGuard     = 5 * time.Second   // packets still come over a path that was just left
)

// wgSense is what is known about a tunnel beside what WireGuard says.
type wgSense struct {
	bfd, up bool          // BFD runs in the tunnel, and says that it works
	detect  time.Duration // how long BFD takes to notice that it does not
	// good are the addresses of the site over which BFD is up in other tunnels
	good []netip.Addr
	// wait: the control tunnel does not use the preferred path, so a tunnel with customer
	// packets need not try it
	wait  bool
	probe time.Duration // how long a probe without BFD lasts; 0 is wgProbeTime
	// last is where the tunnel worked before this router started (wgmesh_resume.go)
	last netip.AddrPort
}

type wgChoice struct {
	first, current netip.AddrPort
	since, next    time.Time
	backoff        int
	probing        bool
	before         time.Time
	beforeRx       uint64
	result         string

	had    bool          // the probe left a path that worked
	worked time.Time     // since when the current path works; zero when it does not
	dwell  time.Duration // how long to stay on a path that does not work
	left   netip.AddrPort
	leftAt time.Time
	hold   time.Time    // until then the routes stay, because the path worked before
	good   []netip.Addr // the last wgSense.good
	proof  netip.Addr   // BFD is up over this address
	poke   bool         // send something now: the other end follows, or answers
	why    string       // the reason of the last change
	fixed  bool         // no choice: enrollment gave the address, or the site calls us
}

func (c *wgChoice) move(to netip.AddrPort, why string, now time.Time) {
	c.left, c.leftAt = c.current, now
	c.current, c.since, c.why = to, now, why
	c.worked, c.next = time.Time{}, time.Time{}
	c.probing, c.poke = false, true
	if to != c.first {
		c.schedule(now)
	}
}

func (c *wgChoice) schedule(now time.Time) {
	c.next = now.Add(time.Duration(float64(c.backoff) * (.8 + .4*rand.Float64()) * float64(time.Second)))
}

func (c *wgChoice) startProbe(p wgPeerState, had bool, now time.Time) {
	c.move(c.first, "probe", now)
	c.probing, c.had, c.result = true, had, "probing"
	c.next = now
	c.before, c.beforeRx = p.LastHandshake, p.RxBytes
}

// selectPath chooses the endpoint of a peer and tells whether the tunnel works, so that
// routes may use it. opts are the possible endpoints, the preferred one first.
func (c *wgChoice) selectPath(m *WGMeshConfig, opts []netip.AddrPort, p wgPeerState, s wgSense, now time.Time) (netip.AddrPort, bool) {
	base, limit, fixed := m.probe()
	c.poke = false
	fresh := !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) < wgFresh
	if c.first != opts[0] || !slices.Contains(opts, c.current) {
		*c = wgChoice{first: opts[0], current: opts[0], since: now, backoff: base, dwell: wgSettle}
		if fresh && p.Endpoint != opts[0] && slices.Contains(opts, p.Endpoint) {
			// a new advertisement or a restart is no reason to leave a tunnel that works
			c.current, c.next = p.Endpoint, now.Add(wgSettle)
		} else if !fresh && s.last != opts[0] && slices.Contains(opts, s.last) {
			c.current, c.next = s.last, now.Add(wgSettle)
		}
	}
	here := p.Endpoint == c.current
	// BFD vouches for the tunnel, whichever way the packets of the other end come
	works := fresh && (here || s.bfd) && (!s.bfd || s.up)
	stable := !c.worked.IsZero() && now.Sub(c.worked) >= wgSettle
	if !works {
		c.worked = time.Time{}
	} else if c.worked.IsZero() {
		c.worked = now
	}
	if stable {
		c.dwell = wgSettle
	}
	up := func() bool { return works || fresh && now.Before(c.hold) }
	if len(opts) < 2 {
		return c.current, up()
	}
	alt := opts[0]
	if c.current == opts[0] {
		alt = opts[1]
	}
	if len(s.good) > 0 && !slices.Equal(s.good, c.good) {
		// Another tunnel of the site has changed its path, with BFD as the witness. Only the
		// change counts: this tunnel may be the first that goes back.
		c.good = s.good
		if !slices.Contains(s.good, c.current.Addr()) && slices.Contains(s.good, alt.Addr()) {
			c.move(alt, "BFD is up there in another tunnel", now)
			c.hold = now.Add(wgProbeTime)
			return c.current, up()
		}
	}
	if c.probing {
		window := max(wgProbeTime, s.probe)
		if s.bfd {
			window = max(4*time.Second, s.detect+3*time.Second)
		}
		over := now.Sub(c.since) >= window
		ok := here && fresh && (p.LastHandshake.After(c.before) || p.RxBytes > c.beforeRx)
		if s.bfd {
			ok = ok && s.up && over // it had the time to go down
		}
		lost := s.bfd && !s.up && c.had
		switch {
		case ok:
			c.probing, c.backoff, c.result, c.next = false, base, "success", time.Time{}
			return c.current, true
		case over || lost:
			had := c.had
			if had && !fixed {
				c.backoff = min(limit, 2*c.backoff)
			}
			c.move(opts[1], "the probe failed", now)
			c.result = "timeout"
			if had {
				c.hold = now.Add(s.detect + 4*time.Second)
			} else {
				c.dwell = min(wgDwellMax, 2*c.dwell)
			}
			return c.current, up()
		}
		c.poke = true
		// The endpoint is set again now. Only what comes after that and leaves it as it is came
		// over this path: a packet over the old one changes it, and counts as received too.
		c.before, c.beforeRx = p.LastHandshake, p.RxBytes
		// Keep the route during a bounded probe on an established path.
		return c.current, works || c.had && fresh
	}
	follow := fresh && p.Endpoint == alt && !(c.left == alt && now.Sub(c.leftAt) < wgGuard)
	switch {
	case follow && s.bfd && c.current == opts[1]:
		c.startProbe(p, works, now) // the other end tries the preferred path, or is back on it
		return c.current, works
	case follow && !works:
		c.move(alt, "the other end uses it", now)
		c.hold = now.Add(wgProbeTime)
	case s.bfd && !s.up && stable && c.current == opts[0]:
		c.move(alt, "BFD is down", now)
	case s.bfd && !s.up && stable:
		c.startProbe(p, false, now)
	case !works && now.Sub(c.since) >= c.dwell:
		if c.current == opts[0] {
			c.dwell = min(wgDwellMax, 2*c.dwell)
			c.move(alt, "no answer", now)
		} else {
			c.startProbe(p, false, now)
		}
	case c.current == opts[1] && !now.Before(c.next) && works && !s.wait:
		c.startProbe(p, true, now)
		return c.current, true
	}
	return c.current, up()
}

// wgVouched lists the addresses of a site over which BFD is up in one of its tunnels.
func wgVouched(choices map[string]*wgChoice, id string) []netip.Addr {
	var out []netip.Addr
	for name, c := range choices {
		if strings.HasSuffix(name, "/"+id) && c.proof.IsValid() {
			out = append(out, c.proof)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// choose asks a tunnel's choice with what the other tunnels of the site know. name is
// "DEVICE/SITE", as in choices.
func wgChoose(choices map[string]*wgChoice, m *WGMeshConfig, device, id string, opts []netip.AddrPort, p wgPeerState, s wgSense, now time.Time) (ch *wgChoice, ep netip.AddrPort, up bool) {
	name := device + "/" + id
	ch = choices[name]
	if ch == nil {
		ch = &wgChoice{}
		choices[name] = ch
	}
	if !s.bfd {
		s.good = wgVouched(choices, id)
	}
	if device == "wg-ctl" {
		s.probe = wgCtlProbe
	} else {
		ctl := choices["wg-ctl/"+id]
		s.wait = ctl == nil || !ctl.fixed && (ctl.probing || ctl.worked.IsZero() || ctl.current.Addr() != opts[0].Addr())
	}
	ep, up = ch.selectPath(m, opts, p, s, now)
	ch.proof = netip.Addr{}
	if s.bfd && s.up && up && !ch.probing && p.Endpoint == ep {
		ch.proof = ep.Addr()
	}
	return ch, ep, up
}
