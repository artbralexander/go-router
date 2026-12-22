package main

// The router's own addresses in other VRFs.
//
// A route of table X may leave through a port of another VRF Y: a connected subnet
// leaked by route target (vrfleak.go), or a static route with "nexthop-vrf Y"
// (static.go). That is right for the hosts on the port, but not for the router's own
// address there: Linux keeps it as a local address of Y's table only, so in X
// it looks like one more host on the link. The router would ask for its own address
// with ARP, get no answer and drop the packet. This hits everything the router
// itself sends from Y through X, NAT included: the answer comes back in X and is lost.
//
// So X gets a host route to each such address out of Y's VRF device. The packet is
// then looked up again in Y's table, which delivers it. Only the router's own
// addresses go that way. For the whole subnet it would hide the output port from the
// zone firewall and from forward rules, which match on it.
//
// The routes are candidates of protocol "local" in X's RIB, so that they follow the
// table on both dataplanes (VPP hands them to the kernel, which has the VRF device).
// They are not leaked further and nothing redistributes them.
//
// With a firewall, only answers may take them (ownGuard). A packet that was looked up
// again in Y arrives a second time, out of Y's device, and in IPv6 the kernel then
// even names Y's port as the one it came in by. The input rules for that port would
// take a connection from X for one of its own hosts. The forward hook still sees where
// the packet came from, so that is where new connections are dropped.

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	ownProto = "local"
	ownEvery = 2 * time.Second
	ownTable = "bgprouter_own"
	ownClear = "table inet " + ownTable + "\ndelete table inet " + ownTable + "\n"
)

// ownAddr is an address of this router in a VRF. (Those of the global table need no
// care: the kernel looks its local table up first.)
type ownAddr struct {
	Addr netip.Addr
	VRF  string
}

// ownRoutes are the host routes table x needs: one for each address of another VRF
// that x would forward out of a port of that VRF. ports gives the VRF of each member
// interface; it does not list the VRF devices, a route through one works already.
// device gives a VRF's device index.
func ownRoutes(x string, m *MainRIB, addrs []ownAddr, ports map[int]string, device func(vrf string) int) map[netip.Prefix]*Route {
	want := map[netip.Prefix]*Route{}
	for _, a := range addrs {
		if a.VRF == x || slices.ContainsFunc(addrs, func(b ownAddr) bool { return b.VRF == x && b.Addr == a.Addr }) {
			continue // x has the address itself: a host route would replace the kernel's local one
		}
		r, ok := m.lookupExcept(a.Addr, ownProto)
		if !ok || r.Type != "" || !slices.ContainsFunc(r.paths(), func(p PathNH) bool { return ports[p.Ifindex] == a.VRF }) {
			continue
		}
		if dev := device(a.VRF); dev != 0 {
			p := netip.PrefixFrom(a.Addr, a.Addr.BitLen())
			want[p] = &Route{Prefix: p, Proto: ownProto, Ifindex: dev}
		}
	}
	return want
}

// lookupExcept is the longest match for a among the candidates of all protocols but one.
func (m *MainRIB) lookupExcept(a netip.Addr, proto string) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fam := 0
	if a.Is6() {
		fam = 1
	}
	for bits := a.BitLen(); bits >= 0; bits-- {
		if m.nlen[fam][bits] == 0 {
			continue
		}
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		e := m.table[p]
		if e == nil || e.sel == nil {
			continue
		}
		if e.sel.Proto != proto {
			return *e.sel, true
		}
		var best *Route
		for _, r := range e.cands {
			if r.Proto != proto && m.usable(r) && (best == nil || r.Distance < best.Distance) {
				best = r
			}
		}
		if best != nil {
			return *best, true
		}
	}
	return Route{}, false
}

// kernelOwnAddrs lists the VRF of each member interface and the addresses on them.
func kernelOwnAddrs(isVRF func(string) bool) (addrs []ownAddr, ports map[int]string) {
	ports = map[int]string{}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, ports
	}
	for _, i := range ifs {
		vrf := ifaceMaster(i.Name)
		if !isVRF(vrf) {
			continue
		}
		ports[i.Index] = vrf
		as, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if ip = ip.Unmap(); ok && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				addrs = append(addrs, ownAddr{ip, vrf})
			}
		}
	}
	return addrs, ports
}

// ownGuard is the nftables script that lets only answers take the routes in want, by
// table; vrfs are all VRFs. The base chain runs just before the firewall's own forward
// chain, which judges the answers as usual.
func ownGuard(want map[string]map[netip.Prefix]*Route, vrfs []string) string {
	var rules []string
	for x, routes := range want {
		in := "iifname " + nftQuote(x)
		if x == "" { // the global table: not from a VRF
			q := make([]string, len(vrfs))
			for i, v := range vrfs {
				q[i] = nftQuote(v)
			}
			in = "iifname != { " + strings.Join(q, ", ") + " }"
		}
		for p := range routes {
			fam := "ip"
			if p.Addr().Is6() {
				fam = "ip6"
			}
			rules = append(rules, fmt.Sprintf("    %s %s daddr %s goto answers", in, fam, p.Addr()))
		}
	}
	if len(rules) == 0 {
		return ownClear
	}
	slices.Sort(rules)
	return ownClear + "table inet " + ownTable + " {\n  chain answers {\n" +
		"    ct state established ct direction reply accept\n    ct state related accept\n" +
		"    counter drop comment \"new connection to an address in another vrf\"\n  }\n" +
		"  chain forward {\n    type filter hook forward priority filter - 1; policy accept;\n" +
		strings.Join(rules, "\n") + "\n  }\n}\n"
}

// ownSync applies the routes of every table. With a firewall, routes that are no longer
// wanted go before the guard changes, and new ones come after it: none is ever there
// without its guard, and none is used if the guard cannot be loaded.
type ownSync struct {
	mu     sync.Mutex
	guard  bool
	vrfs   []string
	load   func(script string) error
	loaded string
	failed bool
	last   map[string]map[netip.Prefix]*Route
}

func (s *ownSync) apply(want map[string]map[netip.Prefix]*Route, ribOf func(string) *MainRIB) {
	if s.guard {
		if script := ownGuard(want, s.vrfs); script != s.loaded {
			kept := map[string]map[netip.Prefix]*Route{}
			for x, routes := range s.last {
				kept[x] = map[netip.Prefix]*Route{}
				for p := range routes {
					if w := want[x][p]; w != nil {
						kept[x][p] = w
					}
				}
			}
			s.replace(kept, ribOf)
			err := s.load(script)
			if err != nil {
				if !s.failed {
					slog.Warn("vrf: no routes to the router's own addresses in other VRFs, nftables refused their guard", "err", err)
				}
				want = nil
			} else {
				s.loaded = script
			}
			s.failed = err != nil
		}
	}
	s.replace(want, ribOf)
	s.last = want
}

func (s *ownSync) replace(want map[string]map[netip.Prefix]*Route, ribOf func(string) *MainRIB) {
	for _, x := range append([]string{""}, s.vrfs...) {
		if m := ribOf(x); m != nil {
			m.Replace(ownProto, want[x])
		}
	}
}

// ownSpec is what the unit depends on.
type ownSpec struct {
	VRFs     []string
	Firewall bool
}

func vrfOwnSpec(c *Config) any {
	var s ownSpec
	for _, v := range c.VRFs {
		s.VRFs = append(s.VRFs, v.Name)
	}
	if s.VRFs == nil {
		return nil
	}
	s.Firewall = c.Firewall != nil
	return s
}

// configure takes over a changed configuration.
func (s *ownSync) configure(spec ownSpec) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guard && !spec.Firewall {
		if err := s.load(ownClear); err != nil {
			slog.Debug("vrf: guard of the router's own addresses not removed", "err", err)
		}
		s.loaded = ""
	}
	s.guard, s.vrfs = spec.Firewall, spec.VRFs
}

// sync works out the routes from the interfaces and tables as they are now.
func (s *ownSync) sync(ribOf func(string) *MainRIB) {
	s.mu.Lock()
	defer s.mu.Unlock()
	addrs, ports := kernelOwnAddrs(func(n string) bool { return slices.Contains(s.vrfs, n) })
	want := map[string]map[netip.Prefix]*Route{}
	for _, x := range append([]string{""}, s.vrfs...) {
		if m := ribOf(x); m != nil {
			want[x] = ownRoutes(x, m, addrs, ports, linkIndex)
		}
	}
	s.apply(want, ribOf)
}

// stop takes the routes back, then their guard.
func (s *ownSync) stop(ribOf func(string) *MainRIB) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replace(nil, ribOf)
	if s.guard {
		_ = s.load(ownClear)
	}
}

// vrfOwnUnit follows the tables while there are VRFs. It changes in place: adding a VRF
// must not take the other VRFs' routes away.
func (r *Router) vrfOwnUnit(deps []string) *unit {
	return &unit{name: "vrf-own-addresses", class: classResource, deps: deps, resync: true, spec: vrfOwnSpec,
		start: func(c *Config) error {
			s := &ownSync{load: runNft}
			s.configure(vrfOwnSpec(c).(ownSpec))
			if _, err := exec.LookPath("nft"); err == nil && !s.guard {
				_ = s.load(ownClear) // left behind by a run that was killed
			}
			r.st.vrfOwn = s
			r.onStop("vrf-own-addresses", func() { s.stop(r.ribOf); r.st.vrfOwn = nil })
			r.launch("vrf-own-addresses", "vrf-own-addresses", func(ctx context.Context) error {
				t := time.NewTicker(ownEvery)
				defer t.Stop()
				for {
					s.sync(r.ribOf)
					select {
					case <-ctx.Done():
						return nil
					case <-t.C:
					}
				}
			})
			return nil
		},
		update: func(_, c *Config) error {
			s := r.st.vrfOwn
			if s == nil {
				return fmt.Errorf("the routes to the router's own addresses are not running")
			}
			s.configure(vrfOwnSpec(c).(ownSpec))
			s.sync(r.ribOf)
			return nil
		}}
}
