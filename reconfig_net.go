package main

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"runtime"
	"slices"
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
		if c.dialDevice(ic.Name) || ic.VRF == "" && len(ic.Addresses) == 0 {
			continue
		}
		out[ic.Name] = appliedIface{VRF: ic.VRF, Addrs: ic.Addresses}
	}
	return out
}

// staleAddresses lists what was set on an interface and is no longer wanted there.
func staleAddresses(had, now appliedIface) []string {
	return slices.DeleteFunc(slices.Clone(had.Addrs), func(a string) bool { return slices.Contains(now.Addrs, a) })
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
			if err := addrReplace(name, netip.MustParsePrefix(a), 0, 0); err != nil {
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
	for _, m := range ribs {
		m.scanConnected()
		if len(own) > 0 && r.live {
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
	route  StaticRoute
	cancel func() // BFD watch
}

// applyStatic changes only the static routes that differ. The RIB holds one static
// route per prefix, so the last line for a prefix wins, as at startup.
func (r *Router) applyStatic(c *Config) {
	want := map[netip.Prefix]StaticRoute{}
	for _, sr := range c.StaticRoutes {
		if sr.Distance == 0 {
			sr.Distance = distStatic
		}
		want[netip.MustParsePrefix(sr.Prefix).Masked()] = sr
	}
	for p, old := range r.st.static {
		if now, ok := want[p]; ok && now == old.route {
			continue
		}
		if old.cancel != nil {
			old.cancel()
		}
		// a replaced plain route is overwritten below without ever being withdrawn
		if now, ok := want[p]; !ok || now.BFD || old.route.BFD {
			r.mrib.Delete("static", p)
		}
		delete(r.st.static, p)
	}
	for p, sr := range want {
		if _, ok := r.st.static[p]; ok {
			continue
		}
		s := staticState{route: sr}
		if sr.BFD {
			r.ensureBFD(c)
			s.cancel = watchStaticBFD(r.bfd, r.mrib, sr)
		} else {
			r.mrib.Set(&Route{Prefix: p, NextHop: netip.MustParseAddr(sr.NextHop), Proto: "static", Distance: uint8(sr.Distance)})
		}
		r.st.static[p] = s
	}
}

func (r *Router) dropStatic() {
	for p, s := range r.st.static {
		if s.cancel != nil {
			s.cancel()
		}
		r.mrib.Delete("static", p)
		delete(r.st.static, p)
	}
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
