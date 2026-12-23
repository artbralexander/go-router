package main

import (
	"context"
	"log/slog"
)

// Routed interfaces that disappear and come back under the same name: the kernel forgets
// their addresses and VRF with the device, and a new device is down. The keeper gives the
// new one both again and brings it up, unless it is configured "shutdown". Its
// subinterfaces are made again by the layer 2 keeper (l2_keeper.go) and get their addresses
// here; MTU, speed and the other link settings, routes, and the protocols' sockets have
// followers of their own.
//
// The same rules hold as for layer 2 ports: a new device that somebody already put into a
// bridge, bond or foreign VRF stays there until the next configuration change.
//
// It runs beside the units, from the end of the startup until before they stop, and changes
// their state with stateMu held, as a configuration change does.

// note records the devices the interfaces were set up on.
func (w *portWatch) note(want map[string]appliedIface, links map[string]int) {
	clear(w.seen)
	for name := range want {
		if i := links[name]; i != 0 {
			w.done(name, i)
		}
	}
}

func (r *Router) keepIfaces(ctx context.Context) error {
	return followLinks(ctx, func() {
		// never waits for a configuration change: it looks at every interface itself
		if r.stateMu.TryLock() {
			defer r.stateMu.Unlock()
			r.ifacesBack(kernelLinkOps{}.setUp)
		}
	})
}

// ifacesBack sets up the routed interfaces whose device is new, and reports which. The
// caller holds stateMu.
func (r *Router) ifacesBack(setUp func(string, bool) error) (done []string) {
	c := r.config()
	if c.VPP != nil {
		return nil // VPP makes the devices: afterVPPRestart, vppMirrorAdded
	}
	check := func(want map[string]appliedIface) []string {
		vrfs := map[string]string{}
		for name, w := range want {
			vrfs[name] = w.VRF
		}
		return r.st.routed.check(vrfs, r.st.links(), r.st.member.master, r.ownsVRF)
	}
	if len(check(r.wantIfaces(c))) == 0 {
		return nil
	}
	c = canonicalConfig(c)
	want := r.wantIfaces(c)
	fail := func(name string, err error) {
		if r.st.routed.once(name, err.Error()) {
			slog.Warn("interface came back but cannot be set up, will retry", "interface", name, "err", err)
		}
	}
	links := r.st.links()
	for _, name := range check(want) {
		w := want[name]
		dp, err := r.vrfDPIfNeeded(map[string]appliedIface{name: w})
		if err != nil {
			fail(name, err)
			continue
		}
		if m := r.strayMember(c, InterfaceConf{Name: name, VRF: w.VRF}); m != "" {
			r.leaveVRF(name, m, w.Addrs)
		}
		r.keepIPv6(want)
		if err := r.applyIface(c, dp, name, w); err != nil {
			fail(name, err)
			continue
		}
		if !c.ifaceShutdown(name) {
			if err := setUp(name, true); err != nil {
				fail(name, err)
				continue
			}
		}
		r.st.routed.done(name, links[name])
		done = append(done, name)
		slog.Info("interface is back: set up again", "interface", name, "vrf", w.VRF)
	}
	if len(done) > 0 {
		r.mrib.scanConnected()
		for _, v := range r.vrfs.list() {
			v.mrib.scanConnected()
		}
	}
	return done
}
