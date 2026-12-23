package main

// net.ipv4.{tcp,udp}_l3mdev_accept decide whether a socket that is bound to no
// VRF gets the packets that arrive in one (both cover IPv6 too). Several
// features need that, and without them it must be off: otherwise a service
// outside the VRFs answers in every VRF. One unit ("l3mdev-accept") therefore owns
// both: it derives the need from the configuration and puts the previous value
// back when the last user goes. A feature that needs them adds itself to
// l3mdevNeeds and never writes them.

import "log/slog"

type l3mdevNeed struct{ TCP, UDP bool }

func l3mdevNeeds(c *Config) l3mdevNeed {
	var n l3mdevNeed
	both := func() { n = l3mdevNeed{true, true} }
	if len(c.VRFs) > 0 {
		if c.BGP != nil {
			both() // the default instance's listener takes sessions that arrive in VRFs
		}
		if needBFD(c) {
			n.UDP = true // one BFD listener for every VRF (bfd_vrf.go)
		}
	}
	if leaksToVRF(c.StaticRoutes) {
		both() // sessions to a peer behind an interface in another VRF arrive there
	}
	for _, b := range svcBindings(c) {
		if b.vrfs.global() && len(b.vrfs) > 1 {
			both() // the one unbound socket must get the packets of the chosen VRFs
		}
	}
	if v := ikeVRFs(c); len(v) > 1 && v.global() {
		n.UDP = true // one IKE socket for the global table and the front-door VRFs
	}
	if len(wgUnderlayVRFs(c)) > 0 || vrfStaticBFD(c) {
		n.UDP = true // unbound WireGuard sockets; BFD of static routes in a VRF
	}
	return n
}

// l3mdevApply sets what is needed and restores the rest. saved holds the values
// from before the router changed them, by key.
func l3mdevApply(n l3mdevNeed, saved map[string]string, read func(string) (string, error), write func(string, string) error) {
	for _, s := range []struct {
		key  string
		want bool
	}{{"net/ipv4/tcp_l3mdev_accept", n.TCP}, {"net/ipv4/udp_l3mdev_accept", n.UDP}} {
		old, ours := saved[s.key]
		val := "1"
		switch {
		case s.want && !ours:
			if cur, err := read(s.key); err == nil {
				saved[s.key] = cur
			}
		case !s.want && !ours:
			continue
		case !s.want:
			val = old
		}
		if err := write(s.key, val); err != nil {
			slog.Warn("sysctl", "key", s.key, "value", val, "err", err)
			continue
		}
		if !s.want {
			delete(saved, s.key)
		}
	}
}
