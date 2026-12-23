package main

import (
	"net/netip"
	"slices"
)

// Sham links of OSPFv3 (RFC 6565 section 5), see ospf_sham.go. The packets of a sham link
// go between its global addresses instead of link-local ones, and the link has no link LSA:
// it has no link-local address and no prefixes to describe.

func (c *OSPF6Config) shams() map[uint32][]OSPFShamConf {
	out := map[uint32][]OSPFShamConf{}
	for _, a := range c.Areas {
		if id, err := netip.ParseAddr(a.ID); err == nil && len(a.ShamLinks) > 0 {
			out[addrToU32(id)] = a.ShamLinks
		}
	}
	return out
}

// ospf6AreasFixed is the area configuration a running instance cannot change.
func ospf6AreasFixed(as []OSPF6AreaConf) []OSPF6AreaConf {
	var out []OSPF6AreaConf
	for _, a := range as {
		only := len(a.ShamLinks) > 0
		a.ShamLinks = nil
		if only && jsonEqual(a, OSPF6AreaConf{ID: a.ID}) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (o *OSPF6) applyPE() {
	o.pe.configure(o.vrf, o.cfg.PE)
	links := o.sham.configure(o.cfg.shams(), func(l *shamLink) {
		if l.v6 != nil {
			o.detach(l.v6)
		}
	})
	if links && o.vrf != "" && (o.cfg.PE == nil || !o.cfg.PE.VRFLite) {
		o.pe.on = true
	}
	for _, l := range o.sham.links {
		if i := l.v6; i != nil {
			i.cfg, i.cost = l.ifaceConf6(), l.conf.cost()
			for _, n := range i.nbrs {
				if !i.cfg.BFD && n.bfdStop != nil {
					n.bfdStop()
					n.bfdStop = nil
				}
				o.bfdSync(n)
			}
		}
	}
}

func (l *shamLink) ifaceConf6() OSPF6IfaceConf {
	return OSPF6IfaceConf{Name: l.name, Network: "point-to-point", MTUIgnore: true, BFD: l.conf.BFD,
		HelloInterval: l.conf.HelloInterval, DeadInterval: l.conf.DeadInterval, Auth: l.conf.Auth6}
}

// refreshShams is the twin of OSPF.refreshShams. Caller holds o.mu.
func (o *OSPF6) refreshShams() {
	if len(o.sham.links) == 0 || o.ctx == nil {
		return
	}
	own := map[int]bool{}
	for _, i := range o.ifaces {
		if i.sham == nil {
			own[i.ifc.Index] = true
		}
	}
	o.sham.setOwn(own)
	for _, l := range o.sham.links {
		why := o.pe.blocked(o.vrf)
		if why == "" {
			why = o.mrib.shamDown(l.src, l.dst)
		}
		if why != "" {
			if l.v6 != nil {
				o.log.Warn("sham link down", "link", l.name, "to", l.dst, "reason", why)
				o.detach(l.v6)
			}
			l.setWhy(why)
			continue
		}
		if l.v6 != nil {
			continue
		}
		conn, err := o.sham.open(o.vrf, l.shamKey, l.conf.minTTL(), o.sham.fromSite)
		if err == nil && l.conf.Auth6 != nil {
			if cs, ok := conn.(interface{ DisableChecksum() error }); ok {
				if err = cs.DisableChecksum(); err != nil {
					conn.Close()
				}
			}
		}
		if err != nil {
			l.setWhy(err.Error())
			continue
		}
		i := &ospf6Iface{cfg: l.ifaceConf6(), sham: l, conn: conn, id: uint32(l.index), inst: uint8(o.cfg.instanceOf(l.ifaceConf6())), p2p: true, cost: l.conf.cost(), prio: 1, state: "Point-To-Point",
			nbrs: map[uint32]*ospf6Nbr{}, authSeq: map[uint32]uint64{},
			ifc: &ifaceInfo{Name: l.name, Index: l.index, MTU: shamMTU6, LL: l.src}} // LL is the source of its packets
		l.v6 = i
		l.setWhy("")
		o.attach(i, l.area)
		o.dirty = true
		o.log.Info("sham link up", "link", l.name, "to", l.dst, "area", u32ToAddr(l.area), "cost", i.cost)
		go o.recvLoop(o.ctx, i)
	}
}

func viaSham6(nhs []ospf6NH) bool {
	return slices.ContainsFunc(nhs, func(n ospf6NH) bool { return n.ifc != nil && n.ifc.sham != nil && n.addr.IsValid() })
}

func (o *OSPF6) shamStatus(st *OSPF6Status) {
	for _, l := range o.sham.links {
		i := l.v6
		if i == nil {
			i = &ospf6Iface{cfg: l.ifaceConf6()}
		}
		s := l.status()
		s.Hello, s.Dead = o.helloFor(i).String(), o.deadFor(i).String()
		if a := i.cfg.Auth; a != nil {
			s.Auth = "Authentication trailer with " + a.Algorithm
		}
		for _, n := range i.nbrs {
			s.Neighbor, s.State = u32ToAddr(n.rid).String(), nbrStateNames[n.state]
		}
		st.ShamLinks = append(st.ShamLinks, s)
	}
	st.ShamRoutes = o.sham.routes(o.mrib)
}

func (c *cliCtx) showOSPF6ShamLinks() error {
	var st OSPF6Status
	if err := c.get("/api/ospf6", &st); err != nil {
		return err
	}
	writeShamLinks(c.out, st.ShamLinks, st.ShamRoutes)
	return nil
}
