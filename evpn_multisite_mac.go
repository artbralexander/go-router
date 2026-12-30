package main

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Where a MAC address is, in a bridge domain that joins a VNI (x) and an instance over MPLS
// (m), or two VNIs, of another fabric (x) and of ours (m). There are four possible places, and the bridge has one table:
//
//	an attachment circuit here   m.local, as without a gateway
//	a pseudowire (RFC 8560)      m.pw: the PEs of the instance have pseudowires of their own,
//	                             so only the VTEPs are told
//	a VTEP                       the best type 2 route of x
//	a PE                         the best type 2 route of m
//
// The latest move wins, as between VTEPs: sticky, then the higher number. Two equal numbers
// from the two sides mean that nobody has seen the other route yet; the address stays on the
// side where it was, and the other side hears of a move (the number plus one), so that both
// agree.
//
// Each side is told of what is on the other with a mirror: this router's own type 2 route.
// It carries the number of the original, so that a host that moves from one side to the other
// takes the next number, whichever side it asks.
//
// Every change of side counts as a move, once: what this gateway or another one repeats of
// the other side is no news (echo). An address that keeps changing exists twice, or there is
// a loop: it stays where it is for a while ("mac duplication"), and no number is raised, so
// that two hosts with one address do not chase each other through the gateway. Both instances
// count in one table (pairGateways), so an address is frozen, and cleared, on both sides.
//
// A static address (evpn_mobility.go) wins over one that was learned, whichever side it is
// on; it does not move and is not counted. If both sides have one, the higher number and then
// the lower address of its router decide (evpnProg.beats), as within a side, on every gateway
// alike. The side that loses hears of it with a higher number: its VTEP gives the address up.

// evpnMirror is an address of the other side as this router advertises it.
type evpnMirror struct {
	seq    uint32
	sticky bool
	sent   map[netip.Addr]mirrorSent // by IP address, the zero one for the MAC alone
}

type mirrorSent struct {
	n   nlri
	sig string
}

func (e *EVPN) unmirror(v *evpnVNI, mac string) {
	if m := v.mirror[mac]; m != nil {
		delete(v.mirror, mac)
		for _, s := range m.sent {
			e.bgp.RemoveLocal(s.n)
		}
	}
}

// setMirror advertises an address of the other side, with its hosts (and whether each is a
// router).
func (e *EVPN) setMirror(v *evpnVNI, mac string, esi esiID, seq uint32, sticky bool, hosts map[netip.Addr]bool) {
	m := v.mirror[mac]
	if m == nil {
		m = &evpnMirror{sent: map[netip.Addr]mirrorSent{}}
		v.mirror[mac] = m
	}
	m.seq, m.sticky = seq, sticky
	hw, _ := net.ParseMAC(mac)
	put := func(ip netip.Addr, router bool) {
		n, extra := (&evpnRoute{Type: evpnMACIP, RD: v.rd, ESI: esi, MAC: hw, IP: ip, Labels: []uint32{v.labelField()}}).nlri()
		a := e.attrs(v, false)
		a.ExtCommunities = append(a.ExtCommunities, v.siteEC()...)
		if seq > 0 || sticky {
			a.ExtCommunities = append(a.ExtCommunities, macMobilityEC(seq, sticky))
		}
		if router {
			a.ExtCommunities = append(a.ExtCommunities, ndFlagsEC(ndRouter))
		}
		if sig := fmt.Sprint(a.ExtCommunities, extra); m.sent[ip].sig != sig {
			m.sent[ip] = mirrorSent{n, sig}
			e.bgp.SetLocal(n, a, extra)
		}
	}
	put(netip.Addr{}, false)
	for _, ip := range sortedAddrs(hosts) {
		put(ip, hosts[ip])
	}
	for ip, s := range m.sent {
		if _, ok := hosts[ip]; !ok && ip.IsValid() {
			delete(m.sent, ip)
			e.bgp.RemoveLocal(s.n)
		}
	}
}

// echo: a route is another gateway's word for what is on the side it came from.
func (g *evpnGW) echo(v *evpnVNI, r *evpnProg) bool {
	if !g.joint() {
		return false
	}
	if v == g.mv && g.stitched() {
		return r.site != 0 && r.site == g.x.ms.site
	}
	if v == g.mv {
		return !g.esi.isZero() && r.esi == g.esi
	}
	return g.x.ms.peers[r.vtep]
}

// takes is asked before EVPN.selectMAC.
func (g *evpnGW) takes(v *evpnVNI, mac string) bool {
	switch {
	case g.joint():
		g.selectMAC(mac)
		return true
	case v == g.xv:
		return !g.xon // it has no part in EVPN now
	}
	return false
}

// pick chooses between the two sides.
func (g *evpnGW) pick(mac string, bx, bm *evpnProg) (side uint8, win *evpnProg) {
	switch {
	case bx == nil && bm == nil:
		delete(g.side, mac)
		delete(g.held, mac)
		return 0, nil
	case bx == nil:
		side = gwSideM
	case bm == nil:
		side = gwSideX
	default:
		was, known := g.side[mac]
		switch {
		case bx.sticky != bm.sticky:
			side = gwSideM
			if bx.sticky {
				side = gwSideX
			}
		case bx.sticky:
			lost := bx
			if side = gwSideM; bx.beats(bm.seq, true, bm.vtep) {
				side, lost = gwSideX, bm
			}
			g.x.claimed(g.xv, mac, claimedTwice, lost.vtep)
		case bx.seq > bm.seq:
			side = gwSideX
		case bx.seq < bm.seq || !known:
			side = gwSideM
		default:
			side = was
		}
		if bx.sticky || bm.sticky {
			delete(g.held, mac)
		} else if known && side != was {
			if g.held[mac] || !g.x.moved(g.xv, mac) {
				g.held[mac] = true
				side = was
			}
		}
	}
	g.side[mac] = side
	if side == gwSideX {
		return side, bx
	}
	return side, bm
}

// selectMAC makes both sides and the bridge say where an address is.
func (g *evpnGW) selectMAC(mac string) {
	x, xv, m, mv := g.x, g.xv, g.m, g.mv
	l, p := mv.local[mac], mv.pw[mac]
	bx, bm := x.bestRoute(xv, mac), m.bestRoute(mv, mac)
	loses := func(l *evpnLocal, b *evpnProg, me netip.Addr) bool {
		if l == nil || b == nil {
			return false
		}
		lost := b.beats(l.seq, l.static, me)
		switch {
		case l.static && b.sticky:
			x.claimed(xv, mac, claimedTwice, b.vtep)
		case l.static && b.seq > l.seq:
			x.claimed(xv, mac, claimedThere, b.vtep)
		}
		return lost
	}
	if loses(l, bx, x.vtep) || loses(l, bm, m.vtep) {
		x.log.Info("mac is not on this router any more", "bridge-domain", g.plan.BD, "mac", mac)
		m.dropLocal(mv, mac)
		l = nil
	}
	if loses(p, bx, x.vtep) || p != nil && bm != nil && (bm.sticky || bm.seq >= p.seq) {
		delete(mv.pw, mac)
		p = nil
	}
	here := l
	if here == nil {
		here = p
	}
	side, win := uint8(0), (*evpnProg)(nil)
	if here == nil {
		side, win = g.pick(mac, bx, bm)
	} else {
		delete(g.side, mac)
		delete(g.held, mac)
	}
	// the new entry replaces that of the other side in the bridge, so it comes first
	switch {
	case win == nil:
		x.setFDB(xv, mac, evpnFDB{})
		m.setFDB(mv, mac, evpnFDB{})
	case side == gwSideX:
		x.setFDB(xv, mac, x.mh.remoteFDB(xv, mac, win))
		m.setFDB(mv, mac, evpnFDB{})
	default:
		m.setFDB(mv, mac, m.mh.remoteFDB(mv, mac, win))
		x.setFDB(xv, mac, evpnFDB{})
	}
	if here != nil || side != gwSideX || win == nil {
		m.unmirror(mv, mac)
	}
	if l != nil {
		l.sticky = l.static
		m.advertiseMAC(mv, mac, l)
	}
	// addresses that leave this router withdraw routes that a mirror sets again
	m.hostsOf(mv, mac)
	x.hostsOf(xv, mac)
	switch {
	case here != nil:
		g.mirror(x, xv, mac, esiID{}, here.seq, here.static, nil, g.hostsAt(mac, m, mv))
	case win == nil:
		x.unmirror(xv, mac)
	case side == gwSideM:
		g.mirror(x, xv, mac, esiID{}, bm.seq, bm.sticky, bx, g.hostsAt(mac, m, mv))
	default:
		x.unmirror(xv, mac)
		esi := g.esi
		if g.stitched() {
			esi = esiID{} // it carries the site instead
		}
		g.mirror(m, mv, mac, esi, bx.seq, bx.sticky, bm, g.hostsAt(mac, x, xv))
	}
}

// mirror tells a side (e, v) of an address that is not there. loser is the route that side
// has for it, or nil.
func (g *evpnGW) mirror(e *EVPN, v *evpnVNI, mac string, esi esiID, seq uint32, sticky bool, loser *evpnProg, hosts map[netip.Addr]bool) {
	if loser != nil && loser.sticky && !sticky {
		e.unmirror(v, mac) // it would not be believed
		return
	}
	if old := v.mirror[mac]; old != nil {
		seq = max(seq, old.seq)
	}
	if loser != nil && !g.held[mac] {
		seq = max(seq, loser.seq+1)
	}
	if e == g.m {
		// another gateway, which had the role before, may have needed a higher one
		for _, r := range v.routes[mac] {
			if r.esi == g.esi && !esi.isZero() || g.stitched() && r.site != 0 && r.site == g.x.ms.site {
				seq = max(seq, r.seq)
			}
		}
	}
	e.setMirror(v, mac, esi, seq, sticky, hosts)
}

// hostsAt are the IP addresses of a MAC on the side where it is.
func (g *evpnGW) hostsAt(mac string, e *EVPN, v *evpnVNI) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for a := range v.macIPs[mac] {
		if h := v.hosts[a]; h != nil {
			if h.mac == mac {
				out[a] = h.router
			}
		} else if r := e.bestHost(v, a); r != nil && r.mac == mac && v.local[mac] == nil {
			out[a] = r.router
		}
	}
	return out
}

// hostMoved: an address has a new route or lost one, which other MACs may have too.
func (g *evpnGW) hostMoved(v *evpnVNI, a netip.Addr, mac string) {
	if !g.joint() {
		return
	}
	again := map[string]bool{}
	for _, r := range v.hroutes[a] {
		again[r.mac] = r.mac != mac
	}
	for _, o := range slices.Sorted(maps.Keys(again)) {
		if again[o] {
			g.selectMAC(o)
		}
	}
}

// ---------------------------------------------------------------- the bridge's table

// isPWPort: a bridge port that is a pseudowire.
func isPWPort(n string) bool { return strings.HasPrefix(n, "l2pw") }

// learn follows the bridge's table, which the instance over MPLS reads.
func (g *evpnGW) learn(macs []localMAC) {
	x, xv, m, mv := g.x, g.xv, g.m, g.mv
	seen := map[string]bool{}
	macs = x.withStatics(xv, macs)
	for _, c := range macs {
		k := c.MAC.String()
		if c.Ext || isProbeMAC(k) || c.Port == "" {
			continue
		}
		mine, other := mv.local, mv.pw
		if isPWPort(c.Port) {
			mine, other = other, mine
		}
		if l := mine[k]; l != nil {
			seen[k] = true
			l.dynamic, l.active, l.static, l.port = true, true, c.Static, c.Port
			continue
		}
		bx, bm := x.bestRoute(xv, k), m.bestRoute(mv, k)
		var seq uint32
		if bx != nil || bm != nil {
			there := bx
			if bx == nil || bm != nil && bm.sticky && !bx.sticky {
				there = bm
			}
			if c.Static {
				lost := false
				for _, b := range []struct {
					r  *evpnProg
					me netip.Addr
				}{{bx, x.vtep}, {bm, m.vtep}} {
					if b.r != nil && b.r.sticky && b.r.beats(0, true, b.me) {
						x.claimed(xv, k, claimedTwice, b.r.vtep)
						lost = true
					}
				}
				if lost {
					if c.heard { // the bridge has moved the entry
						x.forgetFDB(xv, k)
						m.forgetFDB(mv, k)
					}
					g.selectMAC(k)
					continue
				}
			} else if there.sticky || !x.moved(xv, k) {
				if there.sticky {
					x.claimed(xv, k, claimedHere, there.vtep)
				}
				// the bridge has moved the entry: write it again
				x.forgetFDB(xv, k)
				m.forgetFDB(mv, k)
				g.selectMAC(k)
				continue
			}
			for _, b := range []*evpnProg{bx, bm} {
				if b != nil && !b.sticky {
					seq = max(seq, b.seq+1)
				}
			}
			for _, r := range []*evpnMirror{xv.mirror[k], mv.mirror[k]} {
				if r != nil && !r.sticky {
					seq = max(seq, r.seq+1)
				}
			}
		}
		if o := other[k]; o != nil {
			seq = max(seq, o.seq+1)
			if isPWPort(c.Port) {
				m.dropLocal(mv, k)
			} else {
				delete(mv.pw, k)
			}
		}
		seen[k] = true
		mine[k] = &evpnLocal{port: c.Port, seq: seq, dynamic: true, active: true, static: c.Static}
		m.log.Info("local mac learned", "bridge-domain", g.plan.BD, "mac", k, "port", c.Port, "seq", seq)
	}
	for k := range mv.local {
		if !seen[k] {
			m.log.Info("local mac aged out", "bridge-domain", g.plan.BD, "mac", k)
			m.dropLocal(mv, k)
		}
		g.selectMAC(k)
	}
	for k := range mv.pw {
		if !seen[k] {
			delete(mv.pw, k)
		}
		g.selectMAC(k)
	}
	x.placeStatics(mv, macs)
	now := x.now()
	for k := range g.held {
		if d := xv.moves[k]; d == nil || !now.Before(d.frozen) {
			delete(g.held, k)
			g.selectMAC(k)
		}
	}
	x.forgetMoves(xv)
	m.forgetMoves(mv)
}

// learnPW takes the addresses on pseudowires out of the table of an instance without a
// joined VNI: the other PEs have pseudowires to the same place (RFC 8560). The entry of a
// route for such an address comes back when the pseudowire's has aged, or with a new route.
func (e *EVPN) learnPW(v *evpnVNI, macs []localMAC) (rest []localMAC) {
	seen := map[string]bool{}
	for _, c := range macs {
		if k := c.MAC.String(); !isPWPort(c.Port) {
			rest = append(rest, c)
		} else if !c.Ext && !isProbeMAC(k) {
			if b := e.bestRoute(v, k); b != nil && b.sticky {
				// a static address does not move, whoever sends with it
				delete(v.pw, k)
				e.forgetFDB(v, k)
				e.selectMAC(v, k)
				continue
			}
			seen[k] = true
			if v.pw[k] == nil {
				v.pw[k] = &evpnLocal{port: c.Port, dynamic: true, active: true}
				e.dropLocal(v, k)
				e.selectMAC(v, k)
			}
			v.pw[k].port = c.Port
		}
	}
	for k := range v.pw {
		if !seen[k] {
			delete(v.pw, k)
			e.selectMAC(v, k)
		}
	}
	return rest
}
