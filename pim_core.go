package main

import (
	"maps"
	"net/netip"
	"slices"
	"time"
)

// The provider's core as an interface of a VRF's PIM instance (mvpn.go).
//
// To the trees the core is one more interface: joins of other PEs put it into the outgoing
// list of a source, and a source behind another PE has it as reverse path. Three things are
// different. There are no PIM neighbors on it: the joins are BGP routes, which the multicast
// VPN sends and receives. It is no part of p.ifaces, so nothing is sent on it. And what came
// from the core never goes back into it, which with a reverse path check per packet rules
// out loops between PEs.
//
// The multicast VPN gives the instance a snapshot (SetCore) and gets one back (coreDemand)
// that it reads without the instance's lock.

// pimCoreView is what the multicast VPN knows. It is never changed in place.
type pimCoreView struct {
	Name    string
	Ifindex int
	Joins   map[sgKey]bool // flows that other PEs want from here
	Active  map[sgKey]bool // sources that other PEs announce as active
	// Upstream is the PE behind which a unicast VPN route's prefix is.
	Upstream func(netip.Prefix) (mvUpstream, bool)
}

// pimCoreDemand is what the instance wants of the multicast VPN.
type pimCoreDemand struct {
	Want   map[sgKey]mvUpstream      // flows wanted from the core, and the PE of the source
	Active map[sgKey]bool            // sources this router knows as RP, or by MSDP
	Shared map[netip.Addr]netip.Addr // groups with receivers whose RP is behind the core
	NoRP   bool                      // sparse mode groups are in use, and nothing tells this router their sources
}

func (d *pimCoreDemand) equal(o *pimCoreDemand) bool {
	return maps.Equal(d.Want, o.Want) && maps.Equal(d.Active, o.Active) && maps.Equal(d.Shared, o.Shared) && d.NoRP == o.NoRP
}

// SetCore attaches the instance to the core, or gives it what changed there; nil detaches
// it. tell is called with the instance's lock held whenever the demand changes.
func (p *PIM) SetCore(v *pimCoreView, tell func(*pimCoreDemand)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mr == nil || p.ctx != nil && p.ctx.Err() != nil {
		return
	}
	if i := p.core; i != nil && (v == nil || v.Ifindex != i.ifc.Index || v.Name != i.ifc.Name) {
		p.dropCore()
	}
	if p.coreView, p.coreTell = v, tell; v == nil {
		p.coreView, p.coreTell, p.demand = nil, nil, nil
	} else if p.core == nil {
		vif := p.freeVIF()
		if vif < 0 {
			p.log.Warn("no room for the interface to the multicast VPN")
			return
		}
		i := &pimIface{ifc: &ifaceInfo{Name: v.Name, Index: v.Ifindex}, vif: vif, nbrs: map[netip.Addr]*pimNbr{}, igmp: newIGMPIface(PIMIfaceConf{})}
		if err := p.mr.AddVIF(vif, i.ifc, false); err != nil {
			p.log.Warn("add vif", "if", v.Name, "err", err)
			return // SetCore comes again
		}
		p.core, p.byVif[vif] = i, i
		p.log.Info("interface to the multicast VPN up", "if", v.Name, "vif", vif)
	}
	p.settle()
}

// HasCore: the instance is attached to the device.
func (p *PIM) HasCore(ifindex int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.core != nil && p.core.ifc.Index == ifindex
}

func (p *PIM) dropCore() {
	i := p.core
	i.gone = true
	_ = p.mr.DelVIF(i.vif)
	delete(p.byVif, i.vif)
	for _, sg := range p.sgs {
		delete(sg.oifUp, i)
	}
	p.core = nil
}

func (p *PIM) freeVIF() int {
	for v := 0; v < maxVIFs-1; v++ {
		if p.byVif[v] == nil {
			return v
		}
	}
	return -1
}

// treeIfaces are the interfaces that can be in an outgoing list.
func (p *PIM) treeIfaces() []*pimIface {
	if p.core == nil {
		return p.ifaces
	}
	return append(slices.Clip(p.ifaces), p.core)
}

// coreOif: other PEs want the source, and it does not come from one of them.
func (p *PIM) coreOif(sg *pimSG) bool {
	return !sg.dense && !sg.bidir && sg.rpf.ifc != nil && sg.rpf.ifc != p.core && p.coreView.Joins[sgKey{sg.s, sg.g}]
}

// coreRPF is the reverse path of a source or RP whose route came from another PE.
func (p *PIM) coreRPF(rt Route) (rpfInfo, bool) {
	if p.core == nil || rt.Encap != "mpls" {
		return rpfInfo{}, false
	}
	up, ok := p.coreView.Upstream(rt.Prefix)
	if !ok {
		return rpfInfo{}, false
	}
	return rpfInfo{ifc: p.core, nbr: up.PE, pref: uint32(rt.Distance), metric: rt.Metric}, true
}

// coreTrees keeps (S,G) state for the joins of other PEs, and for the active sources they
// announce of groups with receivers here, on an RP or not: there are no shared trees
// across the core. It runs after the shared trees are derived.
func (p *PIM) coreTrees(now time.Time) {
	if p.core == nil {
		return
	}
	for k := range p.coreView.Joins {
		if groupOK(k.G) && !p.isBidir(k.G) {
			p.getSG(k.S, k.G)
		}
	}
	wanted := map[netip.Addr]bool{}
	for g, s := range p.stars {
		if !s.bidir && !p.isSSM(g) && len(p.starOlist(g, now)) > 0 {
			wanted[g] = true
		}
	}
	for k := range p.coreView.Active {
		if !wanted[k.G] {
			continue
		}
		if sg := p.getSG(k.S, k.G); sg != nil {
			sg.spt = true
			sg.keep = now.Add(p.keepalive())
		}
	}
}

// sparseElsewhere: there are groups with a rendezvous point, and it is another router.
func (p *PIM) sparseElsewhere() bool {
	for g, s := range p.stars {
		if s.isRP {
			return false
		}
		if !s.bidir && !p.isSSM(g) {
			return true
		}
	}
	for _, sg := range p.sgs {
		if sg.fhr {
			return true
		}
	}
	return false
}

// coreAsks takes what goes toward the core out of the joins for PIM neighbors.
func (p *PIM) coreAsks(want map[jpEntry]rpfInfo, now time.Time) {
	if p.core == nil {
		return
	}
	d := &pimCoreDemand{Want: map[sgKey]mvUpstream{}, Active: map[sgKey]bool{}, Shared: map[netip.Addr]netip.Addr{}}
	for e, r := range want {
		if r.ifc != p.core {
			continue
		}
		switch e.kind {
		case jpSG:
			if rt, ok := p.lookup(e.s); ok {
				if up, ok := p.coreView.Upstream(rt.Prefix); ok {
					d.Want[sgKey{e.s, e.g}] = up
				}
			}
		case jpStar:
			d.Shared[e.g] = e.s
		}
		delete(want, e)
	}
	for k, sg := range p.sgs {
		if sg.rpf.ifc != p.core && !p.isSSM(sg.g) {
			if _, ok := p.msdpOriginates(sg, now); ok {
				d.Active[k] = true
			}
		}
	}
	d.NoRP = len(p.msdp.peers) == 0 && p.sparseElsewhere()
	for k := range p.msdp.cache {
		if r, ok := p.rpfFor(k.S); ok && r.ifc != p.core { // the PE of the source announces it
			d.Active[sgKey{k.S, k.G}] = true
		}
	}
	if p.demand == nil || !p.demand.equal(d) {
		p.demand = d
		p.coreTell(d)
	}
}
