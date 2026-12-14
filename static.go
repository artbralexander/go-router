package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Static routes that name an interface ("ip route P IFNAME [NEXTHOP]") follow
// their link: they are installed while the device exists and is up, and written
// again while it stays up, because the kernel drops them without telling us when
// a link goes down. The device may be created after the router starts (WireGuard
// tunnels usually are).

// check validates one static route.
func (sr StaticRoute) check() error {
	p, err := netip.ParsePrefix(sr.Prefix)
	if err != nil {
		return fmt.Errorf("bad prefix %q", sr.Prefix)
	}
	if sr.NextHop != "" || sr.Interface == "" {
		nh, err := netip.ParseAddr(sr.NextHop)
		if err != nil || nh.Is4() != p.Addr().Is4() {
			return fmt.Errorf("bad next_hop %q", sr.NextHop)
		}
		if sr.BFD && sr.BFDSource != "" {
			if sa, err := netip.ParseAddr(sr.BFDSource); err != nil || sa.Is4() != nh.Is4() {
				return fmt.Errorf("bad bfd_source %q", sr.BFDSource)
			}
		}
	}
	if sr.Interface != "" {
		if err := validIfname(sr.Interface); err != nil {
			return fmt.Errorf("interface: %w", err)
		}
		if sr.BFD {
			return fmt.Errorf("bfd needs a next hop without an interface")
		}
	} else if sr.NextHopVRF != "" {
		return fmt.Errorf("nexthop_vrf needs an interface")
	}
	if sr.BFD && sr.BFDMultihop && sr.BFDSource == "" {
		return fmt.Errorf("a multihop BFD session needs bfd_source")
	}
	if sr.Distance < 0 || sr.Distance > 255 {
		return fmt.Errorf("distance must be 0-255")
	}
	return nil
}

// leaksToVRF reports whether a route sends traffic into another VRF.
func leaksToVRF(routes []StaticRoute) bool {
	return slices.ContainsFunc(routes, func(sr StaticRoute) bool { return sr.NextHopVRF != "" && sr.NextHopVRF != "default" })
}

// route is the RIB candidate for sr; ifindex is that of sr.Interface, or 0.
func (sr StaticRoute) route(ifindex int) *Route {
	d := sr.Distance
	if d == 0 {
		d = distStatic
	}
	nh, _ := netip.ParseAddr(sr.NextHop)
	return &Route{Prefix: netip.MustParsePrefix(sr.Prefix).Masked(), NextHop: nh, Ifindex: ifindex,
		// the named interface is where the gateway is, whatever its subnets say
		Onlink: ifindex != 0 && nh.IsValid(), Proto: "static", Distance: uint8(d)}
}

// linkLookup reports an interface's index, whether it is up, and its master device.
type linkLookup func(name string) (index int, up bool, master string)

func kernelLink(name string) (int, bool, string) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, false, ""
	}
	return ifc.Index, ifc.Flags&net.FlagUp != 0, ifaceMaster(name)
}

// staticLinks keeps the static routes of the prefixes that name an interface.
type staticLinks struct {
	mu       sync.Mutex // the configured routes change under the follower
	mrib     *MainRIB
	prefixes []netip.Prefix
	routes   map[netip.Prefix][]StaticRoute
	lookup   linkLookup
	wrongVRF map[string]bool // already logged
}

// sync installs, for each prefix, its usable route with the lowest distance.
func (s *staticLinks) sync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncLocked()
}

func (s *staticLinks) syncLocked() {
	for _, p := range s.prefixes {
		var best *Route
		for _, sr := range s.routes[p] {
			idx := 0
			if sr.Interface != "" {
				i, up, master := s.lookup(sr.Interface)
				if !up {
					continue
				}
				if v := sr.NextHopVRF; v != "" && master != v && !(v == "default" && master == "") {
					if key := p.String() + " " + sr.Interface; !s.wrongVRF[key] {
						s.wrongVRF[key] = true
						slog.Warn("static route not installed: the interface is not in the next-hop vrf",
							"prefix", p, "if", sr.Interface, "nexthop_vrf", v)
					}
					continue
				}
				idx = i
			}
			if r := sr.route(idx); best == nil || r.Distance < best.Distance {
				best = r
			}
		}
		if best == nil {
			s.mrib.Delete("static", p)
			continue
		}
		s.mrib.Set(best)
		s.mrib.Reassert(p)
	}
}

func newStaticLinks(m *MainRIB, lookup linkLookup) *staticLinks {
	return &staticLinks{mrib: m, routes: map[netip.Prefix][]StaticRoute{}, lookup: lookup, wrongVRF: map[string]bool{}}
}

// set replaces the configured routes. Only the prefixes whose lines changed are
// touched; routes with BFD are left to watchStaticBFD.
func (s *staticLinks) set(routes []StaticRoute) {
	next := map[netip.Prefix][]StaticRoute{}
	var order, linked []netip.Prefix
	for _, sr := range routes {
		if sr.BFD {
			continue
		}
		p := netip.MustParsePrefix(sr.Prefix).Masked()
		if next[p] == nil {
			order = append(order, p)
		}
		next[p] = append(next[p], sr)
		if sr.Interface != "" && !slices.Contains(linked, p) {
			linked = append(linked, p)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for p := range s.routes {
		if next[p] == nil {
			s.mrib.Delete("static", p)
		}
	}
	for _, p := range order {
		if !slices.Contains(linked, p) && !slices.Equal(s.routes[p], next[p]) {
			for _, sr := range next[p] {
				s.mrib.Set(sr.route(0))
			}
		}
	}
	s.routes, s.prefixes = next, linked
	s.syncLocked()
}

// forget makes set treat p as new, after somebody else removed its route.
func (s *staticLinks) forget(p netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.routes, p)
}

// follow keeps the interface routes in step with their links; the returned
// function stops it.
func (s *staticLinks) follow(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.sync()
			}
		}
	}()
	return func() { cancel(); <-done }
}

// startStaticRoutes installs routes into m and returns a function that stops
// following the interfaces; call it before closing m.
func startStaticRoutes(ctx context.Context, m *MainRIB, routes []StaticRoute, lookup linkLookup) func() {
	s := newStaticLinks(m, lookup)
	s.set(routes)
	return s.follow(ctx)
}
