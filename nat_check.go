package main

// Finding NAT statements that translate but cannot work, because the inside hosts
// and the outside interface are in different routing tables.
//
// A statement without "vrf" translates an inside host of VRF A on its way out of an
// interface in VRF B. The answer arrives in B, connection tracking gives it back
// the inside address, and then it is routed in B's table. If B has no route to
// the inside subnet, B's default route sends the answer out of the uplink again:
// "show ip nat translations" looks right and no host ever gets an answer. Either
// "vrf A" on the statement (nat_vrf.go routes the answers) or a static route in
// B repairs it. Whether B has such a route is only known at run time (it may
// come from BGP or from leaking), so this looks at the RIBs, not at the
// configuration.
//
// Only certain failures are reported; what cannot be judged is left alone.
// "show ip nat statistics" shows the findings and the "nat-check" unit logs new ones.

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"
)

const natCheckEvery = 10 * time.Second

func linkIndex(name string) int {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return ifc.Index
}

func vrfText(name string) string {
	if name == "" {
		return "the global table"
	}
	return "vrf " + name
}

// natProblems describes the dynamic statements that cannot work now. ribOf gives
// a VRF's RIB ("" for the global one), index an interface's ifindex.
func natProblems(c *Config, ribOf func(string) *MainRIB, index func(string) int) []string {
	f := c.Firewall
	if f == nil || len(f.WAN) == 0 {
		return nil
	}
	// VRFs named by a statement: the ip rules route their answers (nat_vrf.go)
	returned := map[string]bool{"": false}
	for _, r := range f.SourceNAT {
		returned[r.VRF] = r.VRF != ""
	}
	for _, s := range f.PortForwards {
		returned[s.VRF] = s.VRF != ""
	}
	var out []string
	for i, r := range f.SourceNAT {
		stmt := natStatementText(f, fmt.Sprintf("list %d", i+1))
		if r.VRF != "" {
			if !slices.ContainsFunc(f.LAN, func(n string) bool { return c.vrfOf(n) == r.VRF }) {
				out = append(out, fmt.Sprintf("%q translates nothing: there is no ip nat inside interface in vrf %s (name the VRF of the inside hosts, not the uplink's)", stmt, r.VRF))
			}
			continue
		}
		if r.RouteMap != "" {
			continue // which hosts it matches is not judged here
		}
		outs := f.WAN
		if r.Interface != "" {
			if !slices.Contains(f.WAN, r.Interface) {
				continue
			}
			outs = []string{r.Interface}
		}
		for _, in := range f.LAN {
			inVRF := c.vrfOf(in)
			if returned[inVRF] {
				continue
			}
			for _, o := range outs {
				outVRF := c.vrfOf(o)
				if outVRF == inVRF || natPolicyRouted(c, o) {
					continue
				}
				if p, bad := natNoWayBack(c, r.List, ribOf(inVRF), ribOf(outVRF), index, in, o); bad {
					fix := "add a route to it there (nexthop-vrf " + inVRF + ")"
					if inVRF == "" {
						fix = "add a route to it there (nexthop-vrf default)"
					} else {
						fix += " or \"vrf " + inVRF + "\" to the statement"
					}
					out = append(out, fmt.Sprintf("%q: answers cannot reach %s behind %s (%s): they arrive on %s in %s, which has no route to it; %s",
						stmt, p, in, vrfText(inVRF), o, vrfText(outVRF), fix))
				}
			}
		}
	}
	return append(out, natOutProblems(f, ribOf, index)...) // nat_outside.go
}

// natPolicyRouted: policy routing may send what arrives on the interface anywhere.
func natPolicyRouted(c *Config, name string) bool {
	return c.PBR != nil && slices.ContainsFunc(c.PBR.Interfaces, func(p PBRInterface) bool { return p.Name == name })
}

// natNoWayBack returns a subnet of the inside interface whose hosts leave through
// the outside interface by default while the outside's table cannot route the
// answers to them.
func natNoWayBack(c *Config, list string, inRIB, outRIB *MainRIB, index func(string) int, in, o string) (netip.Prefix, bool) {
	inIdx, outIdx := index(in), index(o)
	if inRIB == nil || outRIB == nil || inIdx == 0 || outIdx == 0 {
		return netip.Prefix{}, false
	}
	def := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	if r, ok := inRIB.selectedExact(def); !ok || !natLeavesBy(inRIB, r, []int{outIdx}) {
		return netip.Prefix{}, false
	}
	var uplinks []int
	for _, w := range c.Firewall.WAN {
		uplinks = append(uplinks, index(w))
	}
	for _, p := range inRIB.connectedOn(inIdx) {
		if !p.Addr().Is4() || !natListPermits(c.Firewall, list, p) || outRIB.selectedInside(p) {
			continue // host routes: some hosts have a way back
		}
		r, ok := outRIB.covering(p)
		if !ok || r.Type != "" || r.Prefix.Bits() == 0 && natLeavesBy(outRIB, r, uplinks) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// natListPermits reports whether the access list surely permits some hosts of p; a
// list that reaches a source object group first is not judged.
func natListPermits(f *FirewallConfig, name string, p netip.Prefix) bool {
	decided := func(action, source string, all bool) (permits, done bool) {
		q := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		if source != "any" {
			var err error
			if q, err = netip.ParsePrefix(source); err != nil {
				return false, false
			}
		}
		switch {
		case action == "permit":
			return true, q.Overlaps(p)
		case action == "deny" && all:
			return false, q.Bits() <= p.Bits() && q.Overlaps(p)
		}
		return false, false
	}
	for _, l := range f.AccessLists {
		for _, e := range l.Entries {
			if ok, done := decided(e.Action, e.Source, true); l.Name == name && done {
				return ok
			}
		}
	}
	for _, l := range f.ExtAccessLists {
		for _, e := range l.Entries {
			if l.Name != name || e.Inactive {
				continue
			}
			if e.SourceGroup != "" {
				return false
			}
			all := e.Protocol == "" && e.ServiceGroup == "" && e.Destination == "any" && e.DestGroup == "" && e.TimeRange == ""
			if ok, done := decided(e.Action, e.Source, all); done {
				return ok
			}
		}
	}
	return false
}

// natLeavesBy reports whether every path of r is known to leave through one of
// the interfaces.
func natLeavesBy(m *MainRIB, r Route, ifaces []int) bool {
	if r.Type != "" {
		return false
	}
	for _, p := range r.paths() {
		idx := p.Ifindex
		if idx == 0 && p.Addr.IsValid() {
			if gw, ok := m.Lookup(p.Addr); ok && gw.Prefix.Bits() > 0 {
				idx = gw.Ifindex
			}
		}
		if idx == 0 || !slices.Contains(ifaces, idx) {
			return false
		}
	}
	return true
}

// connectedOn returns the connected subnets of an interface, in order.
func (m *MainRIB) connectedOn(ifindex int) []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netip.Prefix
	for p, e := range m.table {
		if e.sel != nil && e.sel.Proto == "connected" && e.sel.Ifindex == ifindex {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// selectedInside reports whether a route more specific than p, within p, is selected. A
// route to the router's own address (vrf_own.go) does not lead to hosts.
func (m *MainRIB) selectedInside(p netip.Prefix) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for q, e := range m.table {
		if e.sel != nil && e.sel.Proto != ownProto && q.Bits() > p.Bits() && p.Contains(q.Addr()) {
			return true
		}
	}
	return false
}

// natCheckSpec is nil, and the unit off, unless a statement can fail this way.
func natCheckSpec(c *Config) any {
	f := c.Firewall
	if f == nil || len(f.WAN) == 0 || len(f.SourceNAT)+len(f.OutsideNAT) == 0 {
		return nil
	}
	type iface struct{ Name, VRF string }
	var in, out []iface
	for _, n := range f.LAN {
		in = append(in, iface{n, c.vrfOf(n)})
	}
	for _, n := range f.WAN {
		out = append(out, iface{n, c.vrfOf(n)})
	}
	crosses := slices.ContainsFunc(f.SourceNAT, func(s SourceNAT) bool { return s.VRF != "" })
	for _, i := range in {
		crosses = crosses || slices.ContainsFunc(out, func(o iface) bool { return o.VRF != i.VRF })
	}
	if !crosses && len(f.OutsideNAT) == 0 {
		return nil
	}
	return struct {
		In, Out    []iface
		Statements []SourceNAT
		Outside    []OutsideNAT
	}{in, out, f.SourceNAT, f.OutsideNAT}
}

func (r *Router) startNATCheck(*Config) error {
	r.launch("nat-check", "nat-check", func(ctx context.Context) error {
		t := time.NewTicker(natCheckEvery)
		defer t.Stop()
		var w natWarner
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
				for _, m := range w.next(natProblems(r.config(), r.ribOf, linkIndex)) {
					slog.Warn("nat: " + m)
				}
			}
		}
	})
	return nil
}

// natWarner says what to log: a problem seen twice in a row (routes come and go
// while the router starts or a session dials), once until it is gone.
type natWarner struct{ seen, logged map[string]bool }

func (w *natWarner) next(now []string) (log []string) {
	seen, logged := map[string]bool{}, map[string]bool{}
	for _, m := range now {
		seen[m] = true
		switch {
		case w.logged[m]:
			logged[m] = true
		case w.seen[m]:
			logged[m] = true
			log = append(log, m)
		}
	}
	w.seen, w.logged = seen, logged
	return log
}
