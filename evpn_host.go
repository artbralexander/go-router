package main

import (
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"slices"
	"time"
)

// The addresses of the hosts in a VNI: MAC/IP routes (type 2 with an address, RFC 7432
// section 10 and RFC 9135).
//
//   - An address in the kernel's neighbour table whose MAC is on an access port is a host
//     here, and is advertised with its MAC's sequence number. If the VNI's bridge is in a
//     VRF with an L3VNI, the route also carries that VNI, the VRF's route targets and the
//     router MAC, so that other VTEPs can route to the host (symmetric IRB).
//   - An address another VTEP advertises gets a neighbour entry the kernel leaves alone.
//     The listener on the access ports notices when such a host speaks here.
//   - A host follows its MAC: when the MAC moves, so do its addresses. An address that
//     appears with another MAC has moved as well (a replaced machine, a failover); its
//     route must win over the old one, so the new MAC takes a higher number.
//   - On an Ethernet segment, each VTEP keeps the hosts the others hear, and advertises
//     them as a proxy, as it does with their MACs (evpn_mac.go). When none hears a host
//     any more, each asks it: the answer may arrive at any of them.

type evpnHost struct {
	mac    string
	active bool // heard here; otherwise kept for another VTEP of the segment
	asking bool // no VTEP of the segment hears it any more: each asks it
	router bool // ND: the host is a router
	probed time.Time
	n      nlri
	sent   string
}

// evpnNeigh is a neighbour entry written for a host that is elsewhere.
type evpnNeigh struct {
	mac    string
	router bool
	esi    esiID
}

const (
	// A silent host is asked before the bridge forgets its MAC (300 s), so that a host
	// that only listens does not lose its route.
	hostProbe = 220 * time.Second
	// addresses one MAC may have: more is a scan or a forgery
	hostsPerMAC = 256
)

// addresses are all addresses a VNI knows of, sorted.
func (v *evpnVNI) addresses() []netip.Addr {
	all := map[netip.Addr]bool{}
	for a := range v.hosts {
		all[a] = true
	}
	for a := range v.hroutes {
		all[a] = true
	}
	for a := range v.neighs {
		all[a] = true
	}
	out := make([]netip.Addr, 0, len(all))
	for a := range all {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

func (v *evpnVNI) link(mac string, a netip.Addr) {
	m := v.macIPs[mac]
	if m == nil {
		m = map[netip.Addr]bool{}
		v.macIPs[mac] = m
	}
	m[a] = true
}

// hostsOf looks at the addresses of a MAC again, after a change of where the MAC is.
func (e *EVPN) hostsOf(v *evpnVNI, mac string) {
	ips := v.macIPs[mac]
	if len(ips) == 0 {
		return
	}
	as := make([]netip.Addr, 0, len(ips))
	for a := range ips {
		as = append(as, a)
	}
	slices.SortFunc(as, netip.Addr.Compare)
	for _, a := range as {
		e.selectHost(v, a)
		h, used := v.hosts[a], v.neighs[a].mac == mac
		for _, r := range v.hroutes[a] {
			used = used || r.mac == mac
		}
		if !used && (h == nil || h.mac != mac) {
			delete(ips, a)
		}
	}
	if len(ips) == 0 {
		delete(v.macIPs, mac)
	}
}

// hostRoute stores or (p nil) removes the address of a type 2 route.
func (e *EVPN) hostRoute(v *evpnVNI, n nlri, a netip.Addr, p *evpnProg) {
	rs := v.hroutes[a]
	if p == nil {
		if delete(rs, n); len(rs) == 0 {
			delete(v.hroutes, a)
		}
		return
	}
	if rs == nil {
		rs = map[nlri]*evpnProg{}
		v.hroutes[a] = rs
	}
	rs[n] = p
	v.link(p.mac, a)
}

// bestHost is the route of another VTEP that says where an address is. Those whose MAC is
// here are out of date, unless it is on a segment shared with that VTEP.
func (e *EVPN) bestHost(v *evpnVNI, a netip.Addr) *evpnProg {
	var best *evpnProg
	for _, r := range v.hroutes[a] {
		if !e.mh.usable(v, r) || v.gw != nil && v.gw.echo(v, r) {
			continue
		}
		if l := v.local[r.mac]; l != nil && (l.esi != r.esi || l.esi.isZero()) {
			continue
		}
		if best == nil || r.sticky != best.sticky && r.sticky || r.sticky == best.sticky &&
			(r.seq > best.seq || r.seq == best.seq && (r.vtep.Less(best.vtep) || r.vtep == best.vtep && r.mac < best.mac)) {
			best = r
		}
	}
	return best
}

// selectHost decides where an address is and makes the advertisement and the neighbour
// table say so.
func (e *EVPN) selectHost(v *evpnVNI, a netip.Addr) {
	p := e.irb.vni(v)
	h, best := v.hosts[a], e.bestHost(v, a)
	if h != nil && v.local[h.mac] == nil { // the MAC has gone or is elsewhere
		e.dropHost(v, a, h)
		h = nil
	}
	if h != nil && best != nil && best.mac != h.mac {
		if l := v.local[h.mac]; best.sticky || best.seq > l.seq || best.seq == l.seq && best.vtep.Less(e.vtep) {
			e.log.Info("address is behind another vtep", "vni", v.vni, "ip", a, "mac", best.mac, "vtep", best.vtep, "seq", best.seq)
			e.dropHost(v, a, h)
			h = nil
		}
	}
	heard := false // by another VTEP of the segment
	if best != nil && e.mh.portOf(best.esi, v.vni) != "" && !best.esi.isZero() {
		for _, r := range v.hroutes[a] {
			heard = heard || r.esi == best.esi && r.mac == best.mac && !r.proxy
		}
	}
	probe := ""
	switch {
	case h == nil && heard && p.Learn && p.takes(a) && v.local[best.mac] != nil:
		h = e.addHost(v, a, best.mac, best.router)
	case h != nil && !h.active && heard && best.mac == h.mac:
		h.asking = false
	case h != nil && !h.active && !h.asking:
		h.asking, probe = true, h.mac // the other VTEP lost it: ask from here
	case h == nil && best == nil && p.Learn && p.takes(a) && v.cameHere(v.neighs[a]):
		// its MAC has come here: so has the address, which the host is asked to confirm
		probe = v.neighs[a].mac
		h = e.addHost(v, a, probe, v.neighs[a].router)
		e.heardHere(v, a, h, true)
	}
	var want evpnNeigh
	switch {
	case !p.Neigh:
	case h != nil && !h.active && !h.asking:
		want = evpnNeigh{h.mac, h.router, best.esi}
	case h == nil && best != nil:
		want = evpnNeigh{best.mac, best.router, best.esi}
	}
	e.setNeigh(v, a, want, probe)
	if h != nil {
		e.advertiseHost(v, a, h)
	}
}

// cameHere: a host that another VTEP had has its MAC here now. On a segment of both the MAC
// was here before.
func (v *evpnVNI) cameHere(n evpnNeigh) bool {
	l := v.local[n.mac]
	return l != nil && (l.esi.isZero() || l.esi != n.esi)
}

// setNeigh moves the kernel's entry of an address that is not a host heard here. With
// probe the entry becomes an ordinary one that the kernel verifies.
func (e *EVPN) setNeigh(v *evpnVNI, a netip.Addr, want evpnNeigh, probe string) {
	dp := e.irb.dp
	have, had := v.neighs[a]
	if dp == nil || had && have == want {
		return
	}
	switch {
	case probe != "":
		delete(v.neighs, a)
		m, _ := net.ParseMAC(probe)
		e.warn("neighbor probe", dp.ProbeHost(v, a, m, v.hosts[a].router))
	case want.mac != "":
		m, _ := net.ParseMAC(want.mac)
		v.neighs[a] = want
		v.link(want.mac, a)
		e.warn("neighbor add", dp.AddHost(v, a, m, want.router))
	case had:
		delete(v.neighs, a)
		if h := v.hosts[a]; h == nil || !h.active { // else the entry is the kernel's by now
			e.warn("neighbor del", dp.DelHost(v, a))
		}
	}
}

func (e *EVPN) addHost(v *evpnVNI, a netip.Addr, mac string, router bool) *evpnHost {
	h := &evpnHost{mac: mac, router: router, probed: e.now()}
	v.hosts[a] = h
	v.link(mac, a)
	e.irb.local.set(e.irb.vni(v).VRF, a, true)
	return h
}

func (e *EVPN) heardHere(v *evpnVNI, a netip.Addr, h *evpnHost, on bool) {
	h.active, h.asking = on, false
	if on {
		e.irb.known(v.vni, a, h.mac)
	} else {
		e.irb.known(v.vni, a, "")
	}
}

func (e *EVPN) dropHost(v *evpnVNI, a netip.Addr, h *evpnHost) {
	e.irb.known(v.vni, a, "")
	delete(v.hosts, a)
	if h.sent != "" {
		e.bgp.RemoveLocal(h.n)
	}
	e.irb.local.set(e.irb.vni(v).VRF, a, false)
}

func (e *EVPN) advertiseHost(v *evpnVNI, a netip.Addr, h *evpnHost) {
	l := v.local[h.mac]
	p := e.irb.vni(v)
	mac, _ := net.ParseMAC(h.mac)
	r := &evpnRoute{Type: evpnMACIP, RD: v.rd, ESI: l.esi, MAC: mac, IP: a, Labels: []uint32{v.labelField()}}
	at := e.attrs(v, false)
	if l3 := p.L3VNI | p.L3Label<<4; l3 != 0 && p.subnet(a) {
		r.Labels = append(r.Labels, l3)
		for _, rt := range p.L3RT {
			if !slices.Contains(at.ExtCommunities, rt) {
				at.ExtCommunities = append(at.ExtCommunities, rt)
			}
		}
		if p.L3VNI != 0 {
			at.ExtCommunities = append(at.ExtCommunities, routerMACComm(routerMAC(e.id)))
		}
	}
	if l.seq > 0 {
		at.ExtCommunities = append(at.ExtCommunities, macMobilityEC(l.seq, false))
	}
	var flags uint8
	if !l.esi.isZero() && !h.active {
		flags |= ndProxy
	}
	if h.router {
		flags |= ndRouter
	}
	if flags != 0 {
		at.ExtCommunities = append(at.ExtCommunities, ndFlagsEC(flags))
	}
	n, extra := r.nlri()
	if s := fmt.Sprint(at.ExtCommunities, extra); s != h.sent || n != h.n {
		if h.sent != "" && n != h.n {
			e.bgp.RemoveLocal(h.n)
		}
		h.n, h.sent = n, s
		e.bgp.SetLocal(n, at, extra)
	}
}

// ---------------------------------------------------------------- hosts heard here

// claim records that an address answers with a MAC that is on an access port. It is false
// if the address stays where another VTEP says it is.
func (e *EVPN) claim(v *evpnVNI, a netip.Addr, mac string, router bool) bool {
	l := v.local[mac]
	if l == nil || !e.irb.vni(v).takes(a) {
		return false
	}
	h := v.hosts[a]
	if h != nil && h.mac == mac {
		h.router = router
		e.heardHere(v, a, h, true)
		return true
	}
	if h == nil && len(v.macIPs[mac]) >= hostsPerMAC {
		if !l.crowded {
			l.crowded = true
			e.log.Warn("more addresses than one host can have: the others are not advertised", "vni", v.vni, "mac", mac, "limit", hostsPerMAC)
		}
		return false
	}
	best := e.bestHost(v, a)
	if best != nil && best.mac != mac || h != nil {
		if best != nil && best.sticky || !e.moved(v, a.String()) {
			return false
		}
	}
	if best != nil && best.mac != mac {
		l.seq = max(l.seq, best.seq+1)
	}
	if h != nil {
		e.dropHost(v, a, h)
	}
	h = e.addHost(v, a, mac, router)
	e.heardHere(v, a, h, true)
	e.log.Info("local host learned", "vni", v.vni, "ip", a, "mac", mac)
	return true
}

// learnHosts follows the neighbour table of a VNI and what the listener heard since.
func (e *EVPN) learnHosts(v *evpnVNI, table []hostNeigh, heard map[netip.Addr]arpHeard) {
	if e.irb.dp == nil || !e.irb.vni(v).Learn {
		return
	}
	now := e.now()
	have := map[netip.Addr]hostNeigh{}
	for _, n := range table {
		if !n.Ext {
			have[n.IP] = n
		}
	}
	touched := map[netip.Addr]bool{}
	claim := func(a netip.Addr, mac string, router bool) bool {
		touched[a] = true
		seq := uint32(0)
		if l := v.local[mac]; l != nil {
			seq = l.seq
		}
		ok := e.claim(v, a, mac, router)
		if l := v.local[mac]; l != nil && l.seq != seq {
			e.selectMAC(v, mac) // its other routes carry the new number too
		}
		return ok
	}
	for _, a := range sortedAddrs(heard) {
		h := heard[a]
		mac := h.MAC.String()
		if !a.IsValid() || have[a].MAC == mac && !have[a].Probe || v.local[mac] == nil {
			continue
		}
		if claim(a, mac, h.Router) {
			delete(v.neighs, a) // the entry is the kernel's from here on
			e.warn("neighbor learn", e.irb.dp.LearnHost(v, a, h.MAC, h.Router))
			have[a] = hostNeigh{IP: a, MAC: mac, Router: h.Router}
		}
	}
	for _, a := range sortedAddrs(have) {
		n := have[a]
		if touched[a] {
			continue
		}
		if _, ours := v.neighs[a]; ours {
			delete(v.neighs, a) // something else replaced the entry
			touched[a] = true
		}
		if v.local[n.MAC] == nil {
			continue
		}
		if h := v.hosts[a]; h != nil && h.asking && h.mac == n.MAC && n.Probe {
			continue
		} else if h == nil || h.mac != n.MAC || !h.active {
			if claim(a, n.MAC, n.Router) && n.Stale {
				v.hosts[a].probed = time.Time{} // an old entry: ask at once
			}
		}
	}
	for a, h := range v.hosts {
		n, ok := have[a]
		if h.asking && (!ok || n.MAC != h.mac) {
			e.log.Info("local host gone", "vni", v.vni, "ip", a, "mac", h.mac)
			e.dropHost(v, a, h)
			touched[a] = true
		}
		if !h.active {
			continue
		}
		if !ok || n.MAC != h.mac {
			e.heardHere(v, a, h, false) // gone from the table; selectHost knows whether another VTEP has it
			touched[a] = true
			if e.bestHost(v, a) == nil {
				e.log.Info("local host gone", "vni", v.vni, "ip", a, "mac", h.mac)
				e.dropHost(v, a, h)
			}
			continue
		}
		if !n.Stale {
			h.probed = now
		} else if e.irb.vni(v).asks(a) && now.Sub(h.probed) >= hostProbe+time.Duration(addrHash(a)%20)*time.Second {
			h.probed = now
			mac, _ := net.ParseMAC(h.mac)
			e.warn("neighbor probe", e.irb.dp.ProbeHost(v, a, mac, h.router))
		}
	}
	for _, a := range sortedAddrs(touched) {
		e.selectHost(v, a)
	}
}

func sortedAddrs[T any](m map[netip.Addr]T) []netip.Addr {
	out := make([]netip.Addr, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

func addrHash(a netip.Addr) uint32 {
	h := fnv.New32a()
	h.Write(a.AsSlice())
	return h.Sum32()
}
