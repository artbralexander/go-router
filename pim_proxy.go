package main

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"
)

// IGMP and MLD proxy (RFC 4605): toward a network that has no PIM for us, such as an
// Internet provider's IPTV, the router is a host. It joins on the upstream interface what the
// hosts and routers behind it want, through the kernel, which answers the provider's queries.
// The upstream interface itself speaks no PIM, sends no queries and has no members. The
// streams need no RP: they arrive on the interface the unicast route (or "ip mroute") to
// their source names, and the trees forward them.

func (c *PIMConfig) validateProxy(v6 bool) error {
	for _, i := range c.Interfaces {
		switch {
		case i.ProxyTo != "" && v6:
			return fmt.Errorf("pim interface %s: mroute-proxy exists for IGMP only", ifLabel(i.Name, i.Address))
		case i.ProxyTo != "" && (i.ProxyTo == i.Name || i.ProxyService):
			return fmt.Errorf("pim interface %s: it cannot be upstream and downstream of an IGMP proxy", ifLabel(i.Name, i.Address))
		}
	}
	return nil
}

// noProxyJoin stands for a membership the kernel refused: it is not tried on every change.
type noProxyJoin struct{}

func (noProxyJoin) Close() error { return nil }

// syncProxy joins and leaves groups on the upstream interfaces.
func (p *PIM) syncProxy(now time.Time) {
	for _, up := range p.ifaces {
		if !up.cfg.ProxyService && len(up.proxied) == 0 {
			continue
		}
		want := map[sgKey]bool{}
		for _, d := range p.ifaces {
			if !up.cfg.ProxyService || d.cfg.ProxyService || !p.v6 && d.cfg.ProxyTo != up.ifc.Name {
				continue
			}
			for g := range p.stars {
				if p.starOif(g, d, now) {
					want[sgKey{netip.Addr{}, g}] = true
				}
			}
			for k, sg := range p.sgs {
				if !sg.dense && p.immediateOif(sg, d, now) {
					want[k] = true
				}
			}
		}
		for k, c := range up.proxied {
			if !want[k] {
				c.Close()
				delete(up.proxied, k)
			}
		}
		for k := range want {
			if up.proxied[k] != nil {
				continue
			}
			c, err := p.joinLate(up.ifc, k.G, k.S)
			if err != nil {
				p.log.Warn("proxy: cannot join", "if", up.ifc.Name, "group", k.G, "err", err)
				c = noProxyJoin{}
			}
			if up.proxied == nil {
				up.proxied = map[sgKey]io.Closer{}
			}
			up.proxied[k] = c
		}
	}
}

func (p *PIM) proxyStatus(i *pimIface, st *PIMIfaceStatus) {
	if !i.cfg.ProxyService {
		return
	}
	st.Proxy, st.Querier, st.DR = true, "", ""
	for k, c := range i.proxied {
		s := k.G.String()
		if k.S.IsValid() {
			s = fmt.Sprintf("(%s, %s)", k.S, k.G)
		}
		if m, ok := c.(*lateMember); c == (noProxyJoin{}) || ok && m.refused() {
			s += " (refused by the kernel)"
		}
		st.Proxied = append(st.Proxied, s)
	}
	slices.Sort(st.Proxied)
}

// followProxy: an interface that becomes upstream forgets its neighbors and members.
func (p *PIM) followProxy(i *pimIface) {
	if !i.cfg.ProxyService {
		return
	}
	for _, n := range i.nbrs {
		p.nbrDown(i, n, "the interface is a proxy's upstream")
	}
	clear(i.igmp.groups)
}
