package main

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"runtime"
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

// applyIfaces adds and removes exactly the addresses and VRF memberships that differ
// from what was applied before.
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
			if err := addrDelete(name, netip.MustParsePrefix(a)); err != nil {
				slog.Debug("remove interface address", "if", name, "addr", a, "err", err)
			}
		}
		if had.VRF != "" && now.VRF == "" && dp != nil {
			if err := dp.Enslave(name, 0); err != nil {
				slog.Debug("leave vrf", "if", name, "vrf", had.VRF, "err", err)
			}
		}
		if _, ok := want[name]; !ok {
			delete(r.st.ifaces, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		w := want[name]
		if w.VRF != "" {
			w.VRFIdx = r.st.vrfIdx[w.VRF]
			// joining a VRF moves the addresses, so it comes before they are set
			// (a recreated device has left the VRF even though nothing here changed)
			if had := r.st.ifaces[name]; had.VRF != w.VRF || had.VRFIdx != w.VRFIdx || runtime.GOOS == "linux" && ifaceMaster(name) != w.VRF {
				if err := dp.Enslave(name, w.VRFIdx); err != nil {
					return fmtVRFIface(w.VRF, name, err)
				}
			}
		}
		for _, a := range w.Addrs {
			p := netip.MustParsePrefix(a)
			if p.Addr().Is6() && runtime.GOOS == "linux" {
				// Linux flushes IPv6 addresses when the link goes down and does not
				// give them back when it comes up (IPv4 addresses stay): without this
				// a cable pulled and plugged back leaves the interface without them
				// until the next reload
				if err := writeSysctl("net/ipv6/conf/"+name+"/keep_addr_on_down", "1"); err != nil {
					slog.Debug("keep IPv6 addresses on link down", "if", name, "err", err)
				}
			}
			if err := addrReplace(name, p, 0, 0); err != nil {
				slog.Warn("interface address", "if", name, "addr", a, "err", err)
			}
		}
		r.st.ifaces[name] = w
	}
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

func (r *Router) vrfDPIfNeeded(want map[string]appliedIface) (vrfDataplane, error) {
	for _, m := range []map[string]appliedIface{want, r.st.ifaces} {
		for _, i := range m {
			if i.VRF != "" {
				return r.vrfDP()
			}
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
	s := newStaticLinks(m, kernelLink)
	s.vrf, s.tracker, s.ribOf = vrf, r.tracker, r.ribOf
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
	if leaksToVRF(c.StaticRoutes) {
		// sessions to a peer behind an interface in another VRF arrive there
		for _, k := range []string{"net/ipv4/tcp_l3mdev_accept", "net/ipv4/udp_l3mdev_accept"} {
			if err := writeSysctl(k, "1"); err != nil {
				slog.Warn("sysctl", "key", k, "err", err)
			}
		}
	}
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
		a, _ := netip.ParseAddr(p.Address)
		la, _ := netip.ParseAddr(p.LocalAddress)
		want[bfdKey{a, la, p.Interface, p.Multihop}] = p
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
		s.advTx, s.polling = tx, true // renegotiate without leaving Up (RFC 5880 6.8.3)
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
