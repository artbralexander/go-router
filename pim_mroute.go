package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Static multicast routes, "ip mroute": where to expect a source, or reach an RP, when
// that is not the way unicast packets take. They are used for the RPF check only.

type PIMMroute struct {
	Prefix string `json:"prefix"`
	// Interface or NextHop, the address of the RPF neighbor.
	Interface string `json:"interface,omitempty"`
	NextHop   string `json:"next_hop,omitempty"`
	// Distance (default 0): a unicast route with a lower one is used instead.
	Distance int `json:"distance,omitempty"`
}

func (m PIMMroute) text() string { return m.Interface + m.NextHop }

func (c *PIMConfig) validateMroutes(v6 bool) error {
	for _, m := range c.Mroutes {
		if p, err := netip.ParsePrefix(m.Prefix); err != nil || p.Addr().Is6() != v6 || p != p.Masked() {
			return fmt.Errorf("mroute: bad prefix %q", m.Prefix)
		}
		if (m.Interface == "") == (m.NextHop == "") {
			return fmt.Errorf("mroute %s needs an interface or an RPF neighbor", m.Prefix)
		}
		if m.NextHop != "" {
			if a, err := netip.ParseAddr(m.NextHop); err != nil || a.Is6() != v6 || a.IsMulticast() || a.IsUnspecified() {
				return fmt.Errorf("mroute %s: bad RPF neighbor %q", m.Prefix, m.NextHop)
			}
		}
		if m.Distance < 0 || m.Distance > 255 {
			return fmt.Errorf("mroute %s: distance must be 0-255", m.Prefix)
		}
	}
	return nil
}

// mrouteFor is the static multicast route toward a: the longest prefix that leads
// somewhere, then the lowest distance.
func (p *PIM) mrouteFor(a netip.Addr) (r rpfInfo, m PIMMroute, ok bool) {
	bits := -1
	for _, x := range p.cfg.Mroutes {
		pfx, err := netip.ParsePrefix(x.Prefix)
		if err != nil || !pfx.Contains(a) || pfx.Bits() < bits || pfx.Bits() == bits && x.Distance >= m.Distance {
			continue
		}
		if to, found := p.mroutePath(x, a); found {
			r, m, ok, bits = to, x, true, pfx.Bits()
			r.pref = uint32(x.Distance)
		}
	}
	return r, m, ok
}

func (p *PIM) mroutePath(m PIMMroute, a netip.Addr) (rpfInfo, bool) {
	if m.Interface != "" {
		i := p.byName[m.Interface]
		if i == nil {
			return rpfInfo{}, false
		}
		// the neighbor is not named: the only one, or the link's designated router
		r := rpfInfo{ifc: i}
		if n := i.nbrs[i.dr]; n != nil {
			r.nbr = n.addr
		}
		for _, n := range i.nbrs {
			if len(i.nbrs) == 1 {
				r.nbr = n.addr
			}
		}
		return r, true
	}
	nh, err := netip.ParseAddr(m.NextHop)
	if err != nil || nh == a {
		return rpfInfo{}, false
	}
	if r, ok := p.rpfPath(PathNH{Addr: nh}); ok {
		return r, true
	}
	rt, ok := p.lookup(nh) // not on a link of ours: the way to it
	if !ok || rt.Type != "" {
		return rpfInfo{}, false
	}
	return p.rpfPath(PathNH{Addr: rt.NextHop, Ifindex: rt.Ifindex})
}

// PIMRPFStatus is the answer of "show ip rpf".
type PIMRPFStatus struct {
	Address   string `json:"address"`
	Interface string `json:"interface,omitempty"` // empty: no way to it
	Neighbor  string `json:"neighbor,omitempty"`
	Route     string `json:"route,omitempty"`
	Type      string `json:"type,omitempty"`
	Distance  uint32 `json:"distance"`
	Metric    uint32 `json:"metric"`
}

func (p *PIM) rpfStatus(a netip.Addr) PIMRPFStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := PIMRPFStatus{Address: a.String()}
	r, ok := p.rpfFor(a)
	if !ok {
		return st
	}
	st.Interface, st.Distance, st.Metric = r.ifc.ifc.Name, r.pref, r.metric
	if r.nbr.IsValid() {
		st.Neighbor = r.nbr.String()
	}
	switch {
	case r.connected:
		st.Type = "connected"
		for _, n := range r.ifc.nets {
			if n.Contains(a) {
				st.Route = n.String()
			}
		}
	case r.static != "":
		st.Type, st.Route = "static mroute", r.static
	default:
		if rt, ok := p.lookup(a); ok {
			st.Type, st.Route = strings.TrimSpace("unicast "+rt.Proto), rt.Prefix.String()
		}
	}
	return st
}

func (c *PIMConfig) sortedMroutes() []PIMMroute {
	out := slices.Clone(c.Mroutes)
	slices.SortFunc(out, func(a, b PIMMroute) int { return strings.Compare(a.Prefix, b.Prefix) })
	return out
}
