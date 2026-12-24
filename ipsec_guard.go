package main

// Guards that are no longer needed before their time (docs/ipsec.md, "When the tunnel is
// down"). After a start the guards of the previous run stay for ipsecGuardTime, so that
// nothing leaves in clear before its route is back. A route that does not come back would
// be blocked for all that time, although a wider one leads into a protected tunnel: the
// shortcut to another spoke of a DMVPN, say, with the hub's summary behind it. Such a
// guard goes as soon as the wider route is in the kernel, and that one gets a guard
// instead, so that nothing is less protected than before.

import (
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"
)

const ipsecGuardCheck = time.Second

// widerRoute is the longest installed route that is wider than p and contains it, with its
// paths.
func (m *MainRIB) widerRoute(p netip.Prefix) (netip.Prefix, []PathNH, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for bits := p.Bits() - 1; bits >= 0; bits-- {
		w, err := p.Addr().Prefix(bits)
		if err != nil {
			break
		}
		if e := m.table[w]; e != nil && e.sel != nil {
			if !m.inKernel(w, e) || e.inst.Type != "" {
				return w, nil, false // connected, a discard route, or not in the kernel (yet)
			}
			return w, e.inst.paths(), true
		}
	}
	return netip.Prefix{}, nil, false
}

// ipsecSpareGuards picks the guards whose packets a wider route takes into protected
// tunnels now, and the guards that those wider routes need instead. rib gives the routes
// of a table, nil when it is not known; tunnel says whether an interface is protected.
func ipsecSpareGuards(guards []ipsecGuard, rib func(table uint32) *MainRIB, tunnel func(ifindex int) bool) (spare, instead []ipsecGuard) {
	for _, g := range guards {
		m := rib(g.Table)
		if m == nil {
			continue
		}
		w, paths, ok := m.widerRoute(g.Prefix)
		for _, h := range paths {
			if h.Ifindex == 0 && h.Addr.IsValid() {
				gws, _ := m.Gateways(h.Addr, ribKey{})
				ok = ok && len(gws) > 0
				for _, x := range gws {
					ok = ok && tunnel(x.Ifindex)
				}
			} else {
				ok = ok && tunnel(h.Ifindex)
			}
		}
		if !ok {
			continue
		}
		spare = append(spare, g)
		if n := (ipsecGuard{g.Table, w}); !slices.Contains(guards, n) && !slices.Contains(instead, n) {
			instead = append(instead, n)
		}
	}
	return spare, instead
}

// ipsecGuardList are the guards that wait for ipsecGuardTime, read from the kernel once
// for each time they were written.
type ipsecGuardList struct {
	at   *time.Time
	list []ipsecGuard
	next time.Time
}

// spareGuards removes the guards that are not needed any more. Only the runner's loop
// calls it.
func (x *ipsecRunner) spareGuards(now time.Time) {
	at, l := ipsecGuardsAt.Load(), &x.guards
	if at == nil || now.Before(l.next) || x.guardRIB == nil {
		return
	}
	l.next = now.Add(ipsecGuardCheck)
	if l.at != at {
		list, err := ipsecGuardsLeft()
		if err != nil {
			slog.Debug("ipsec: guard routes", "err", err)
			return
		}
		l.at, l.list = at, list
	}
	list := l.list
	if keep := ipsecGuarded.Load(); keep != nil {
		list = slices.DeleteFunc(slices.Clone(list), func(g ipsecGuard) bool { return slices.Contains(keep.Shut, g) })
	}
	if len(list) == 0 {
		return
	}
	x.mu.Lock()
	tables, tuns, protected := x.tables, x.tuns, map[int]bool{}
	x.mu.Unlock() // sending needs it
	for _, t := range tuns {
		if i, err := net.InterfaceByName(t.Name); err == nil {
			protected[i.Index] = true
		}
	}
	spare, instead := ipsecSpareGuards(list, func(table uint32) *MainRIB {
		if vrf, ok := tables[table]; ok {
			return x.guardRIB(vrf)
		}
		return nil
	}, func(i int) bool { return protected[i] })
	if len(spare) == 0 {
		return
	}
	if err := ipsecSetGuards(instead, true); err != nil {
		slog.Warn("ipsec: guard routes", "err", err)
		return // the others stay
	}
	if err := ipsecSetGuards(spare, false); err != nil {
		slog.Warn("ipsec: guard routes not removed", "err", err)
		return
	}
	l.list = append(slices.DeleteFunc(l.list, func(g ipsecGuard) bool { return slices.Contains(spare, g) }), instead...)
	slog.Info("ipsec: guard routes not needed any more: a wider route leads into a protected tunnel", "routes", len(spare))
}

// guardTables are the routing tables that guards can be in, with the names of their VRFs.
func (r *Router) guardTables(c *Config) map[uint32]string {
	out := map[uint32]string{254: ""}
	for _, v := range c.VRFs {
		if t := r.vrfTable(c, v.Name); t != 0 {
			out[t] = v.Name
		}
	}
	return out
}
