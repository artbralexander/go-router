package main

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// In-place updates for interfaces, static routes and BFD.

type appliedIface struct {
	VRF    string
	VRFIdx int `json:"-"` // a recreated VRF device resynchronises through the unit's dependencies
	Addrs  []string
}

// wantIfaces is what the router itself sets on kernel interfaces.
func (r *Router) wantIfaces(c *Config) map[string]appliedIface {
	out := map[string]appliedIface{}
	for _, ic := range c.Interfaces {
		addrs := ic.Addresses
		if u := c.unnumberedAddrs(ic); len(u) > 0 { // interfaces area: "ip unnumbered" (iface_config.go)
			addrs = append(slices.Clone(addrs), u...)
		}
		if c.dialDevice(ic.Name) || ic.VRF == "" && len(addrs) == 0 {
			continue
		}
		out[ic.Name] = appliedIface{VRF: ic.VRF, Addrs: addrs}
	}
	return out
}

// staleAddresses lists what was set on an interface and is no longer wanted there. The
// kernel's primary address is the first one it was given, so with a new IPv4 primary the
// secondaries that stay are taken off too and set again behind it, as after a boot.
// (Without promote_secondaries Linux drops those of the primary's subnet in any case.)
func staleAddresses(had, now appliedIface) []string {
	moved := primaryAddr(had.Addrs) != primaryAddr(now.Addrs)
	return slices.DeleteFunc(slices.Clone(had.Addrs), func(a string) bool {
		return slices.Contains(now.Addrs, a) && !(moved && !strings.Contains(a, ":"))
	})
}

// applyIfaces adds and removes the addresses that differ from what was applied before, and
// makes the VRF memberships in the kernel those of the configuration.
func (r *Router) applyIfaces(c *Config) error {
	want := r.wantIfaces(c)
	dp, err := r.vrfDPIfNeeded(want)
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(r.st.ifaces)) {
		had := r.st.ifaces[name]
		now := want[name]
		// The kernel keeps an address until somebody deletes it, and keeps IPv4 addresses
		// when a link joins a VRF.
		for _, a := range staleAddresses(had, now) {
			if err := r.st.member.delAddr(name, netip.MustParsePrefix(a)); err != nil {
				slog.Debug("remove interface address", "if", name, "addr", a, "err", err)
			}
		}
		// one that is no longer configured at all; those that are, are looked at below
		if r.leftBehind(c, name) && !r.leaveVRF(name, had.VRF, nil) {
			r.st.ifaces[name] = appliedIface{VRF: had.VRF} // tried again next time
			continue
		}
		if _, ok := want[name]; !ok {
			delete(r.st.ifaces, name)
		}
	}
	// whatever the kernel has, not only what was applied before: vrf_member.go
	for _, ic := range c.Interfaces {
		if m := r.strayMember(c, ic); m != "" {
			r.leaveVRF(ic.Name, m, want[ic.Name].Addrs)
		}
	}
	r.keepIPv6(want)
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if err := r.applyIface(c, dp, name, want[name]); err != nil {
			return err
		}
	}
	r.learned.restore(r.st.member.addrs) // what a new mirror of VPP or a VRF change lost
	r.st.routed.note(want, r.st.links()) // iface_keeper.go
	// routes through the router's own links may have gone with a link that was rebuilt
	var own []netip.Prefix
	for _, ic := range c.Interfaces {
		if ic.GRE == nil && ic.WireGuard == nil && !loopbackRE.MatchString(ic.Name) {
			continue
		}
		for _, a := range ic.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				own = append(own, p.Masked())
			}
		}
	}
	through := func(rt *Route) bool {
		return slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(rt.NextHop) })
	}
	ribs := []*MainRIB{r.mrib}
	for _, v := range r.vrfs.list() {
		ribs = append(ribs, v.mrib)
	}
	// VPP's ports get their tables and addresses after the kernel's mirrors
	r.syncVPPIfaces(c)
	all := r.st.reinstall
	r.st.reinstall = false
	for _, m := range ribs {
		m.scanConnected()
		switch {
		case all:
			m.Reinstall(func(*Route) bool { return true })
		case len(own) > 0 && r.live:
			m.Reinstall(through)
		}
	}
	return nil
}

// applyIface gives one interface its VRF and addresses.
func (r *Router) applyIface(c *Config, dp vrfDataplane, name string, w appliedIface) error {
	if c.VPP != nil && !r.st.member.exists(name) && slices.Contains(append(vppEVPNBridges(c), vppL2Mirrors(c)...), name) {
		delete(r.st.ifaces, name) // VPP makes it later, and vppMirrorAdded comes here again
		slog.Debug("interface is not there yet", "if", name)
		return nil
	}
	if w.VRF != "" {
		w.VRFIdx = r.st.vrfIdx[w.VRF]
		// joining a VRF moves the addresses, so it comes before they are set
		// (a recreated device has left the VRF even though nothing here changed)
		if had := r.st.ifaces[name]; had.VRF != w.VRF || had.VRFIdx != w.VRFIdx || r.st.member.exists(name) && r.st.member.master(name) != w.VRF {
			if err := r.moveMember(dp, name, w.VRFIdx, w.Addrs, r.mayRaise(c, name)); err != nil {
				return fmtVRFIface(w.VRF, name, err)
			}
		}
	}
	for _, a := range w.Addrs {
		if err := r.st.member.addAddr(name, netip.MustParsePrefix(a)); err != nil {
			slog.Warn("interface address", "if", name, "addr", a, "err", err)
		}
	}
	r.st.ifaces[name] = w
	return nil
}

// mayRaise tells whether an interface may be brought up: not one that is shut or
// err-disabled, nor one that port access control has not closed yet, which it brings up
// itself (dot1xHeld).
func (r *Router) mayRaise(c *Config, name string) bool {
	return !c.ifaceShutdown(name) && !errDisabled.held()[name] && !dot1xHeld(c, func(port string) int { return r.st.links()[port] }, nil)[name]
}

func (r *Router) vrfDPIfNeeded(want map[string]appliedIface) (vrfDataplane, error) {
	for _, i := range want {
		if i.VRF != "" {
			return r.vrfDP()
		}
	}
	return nil, nil
}

type staticState struct {
	links *staticLinks
	stop  func() // stops following and removes the routes
}

// newStatics makes the static route manager of a table.
func (r *Router) newStatics(m *MainRIB, vrf string) *staticLinks {
	s := newStaticLinks(m, r.te.staticLink) // kernelLink, but for tunnels without a path
	s.vrf, s.tracker, s.ribOf = vrf, r.tracker, r.ribOf
	s.extra = func() []StaticRoute { return natOut.routes(vrf) } // "add-route" (nat_outside_run.go)
	natOut.watch(vrf, s.poke)
	return s
}

// applyStatic changes only the static routes that differ.
func (r *Router) applyStatic(c *Config) {
	s := r.st.static
	if s == nil {
		links := r.newStatics(r.mrib, "")
		s = &staticState{links: links, stop: links.follow(r.ctx)}
		r.st.static = s
	}
	s.links.bfd = func() *BFD { r.ensureBFD(c); return r.bfd }
	s.links.set(c.StaticRoutes)
}

func (r *Router) dropStatic() {
	s := r.st.static
	if s == nil {
		return
	}
	s.stop()
	r.st.static = nil
}

// ensureBFD starts the BFD engine the first time something needs it.
func (r *Router) ensureBFD(c *Config) {
	if r.bfd != nil {
		return
	}
	b := newBFD(c.BFD)
	r.bfd = b
	r.launch("bfd", "bfd", func(ctx context.Context) error { return b.Run(ctx) })
	r.onStop("bfd", func() { r.bfd = nil })
}

// Reconfigure applies new profiles and configured peers. Sessions that stay keep
// their state; their timers are renegotiated with a poll sequence.
func (b *BFD) Reconfigure(cfg *BFDConfig) {
	if cfg == nil {
		cfg = &BFDConfig{}
	}
	var notes []func()
	defer func() { runAll(notes) }() // client callbacks run without the lock
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cfg = cfg
	b.profiles = map[string]BFDProfile{}
	for _, p := range cfg.Profiles {
		b.profiles[p.Name] = p
	}
	want := map[bfdKey]BFDPeerConf{}
	for _, p := range cfg.Peers {
		want[p.key()] = p
	}
	for k, s := range b.sessions {
		p, configured := want[k]
		if !configured && s.configured {
			s.configured, s.desc = false, ""
			if len(s.clients) == 0 {
				b.drop(s)
				continue
			}
		}
		if configured {
			s.profile = p.Profile
		}
		notes = append(notes, b.retime(s, p.BFDProfile)...)
		if configured {
			s.configured, s.desc, s.profile = true, p.Description, p.Profile
			if p.MinimumTTL > 0 {
				s.minTTL = p.MinimumTTL
			}
			delete(want, k)
		}
	}
	for k, p := range want {
		mult, rx, tx, pas, shut := b.resolveParams(p.Profile, p.BFDProfile)
		s := b.newSession(k, mult, rx, tx, pas, shut)
		s.configured, s.desc, s.profile = true, p.Description, p.Profile
		b.setEcho(s, p.Profile, p.BFDProfile)
		if p.MinimumTTL > 0 {
			s.minTTL = p.MinimumTTL
		}
	}
}

// retime gives a session the parameters its profile now resolves to; b.mu is held.
func (b *BFD) retime(s *bfdSession, over BFDProfile) (notes []func()) {
	mult, rx, tx, passive, shut := b.resolveParams(s.profile, over)
	now := time.Now()
	changed := mult != s.mult || rx != s.cfgRx || tx != s.cfgTx
	s.mult, s.cfgRx, s.cfgTx, s.passive = mult, rx, tx, passive
	switch {
	case shut && !s.shutdown:
		notes = b.setState(s, bfdAdminDown, bfdDiagAdminDown, now)
	case !shut && s.shutdown:
		notes = b.setState(s, bfdDown, bfdDiagNone, now)
	case changed && s.state == bfdUp:
		s.advTx, s.polling, s.slowUntil = tx, true, time.Time{} // renegotiate without leaving Up (RFC 5880 6.8.3)
		if tx < s.opTx {                                        // the neighbor expects more packets as soon as it reads this
			s.opTx, s.txAt = tx, now
		}
	}
	s.shutdown = shut
	echo, etx, erx, demand := b.resolveEcho(s.profile, over)
	if echo && !s.echoOn {
		b.setEcho(s, s.profile, over)
	} else if !echo && s.echoOn {
		if s.echoer != nil {
			s.echoer.Close()
		}
		s.echoer, s.echoOn, s.echoActive, s.demand = nil, false, false, false
	} else if echo {
		s.cfgEchoTx, s.cfgEchoRx, s.demand = etx, erx, demand
	}
	return notes
}
