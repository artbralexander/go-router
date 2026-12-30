package main

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Border gateways between two VXLAN fabrics at layer 2: a VNI of this fabric and one of
// another in the same bridge domain (evpn_sites_config.go).
//
// The VNIs of the other fabrics belong to a second instance of EVPN ("far"), under the lock
// of the first ("home"), with devices, segments and routes of its own. Its evpnGW ties the
// two together as it does with an instance over MPLS (evpn_multisite.go): home is what the
// PEs are there. So the gateways of a site elect one of them on the far side, the far device
// is the one that is closed and fenced, and a gateway on standby is an ordinary VTEP of our
// fabric, whose hosts reach the others through the gateway that forwards.
//
// What differs from MPLS:
//
//   - both sides are VXLAN, with one BGP table and one UDP port. Route targets tell the
//     routes apart; if a neighbor is marked "peer-type fabric-external", so does the
//     neighbor: the routes of the other fabric come from there, and only from there. Leaves
//     that import by the number of the VNI alone (FRR's automatic route targets) then never
//     hear a route of the other fabric;
//   - a gateway's routes in our fabric for hosts of the other carry the site number as Site of
//     Origin, so that the other gateways know them for what they are (echo). There is no
//     Ethernet segment in them: every VTEP must be able to use them;
//   - the far flood list leaves the other gateways of the site out: they are in the home one;
//   - if both fabrics use the same number, the kernel cannot have two devices for it. The far
//     one gets a number that nobody uses, sends with the real one, and what it is to receive
//     is told apart by the sender (evpn_sites_linux.go).

// pathAttrs.site: which neighbors get a layer 2 route of this router
const (
	siteHome = iota // our fabric
	siteFar         // the other one
	siteBoth        // what the gateways of a site say to each other
)

// bgpSites is what BGP has to know of it.
type bgpSites struct {
	external atomic.Bool // there are neighbors of other fabrics
	taken    atomic.Bool // their layer 2 routes are of use
}

const siteOrigin = 0x0003 << 48 // Site of Origin (RFC 4360 section 5), with six octets of site number

func siteFromEC(ecs []uint64) uint64 {
	for _, c := range ecs {
		if c>>48 == siteOrigin>>48 {
			return c & multisiteMaxID
		}
	}
	return 0
}

// farESI is the segment that the gateways between two fabrics elect on. It is not the one
// toward MPLS: a router may be a gateway of both kinds, and its partners may differ.
func farESI(site uint64) esiID {
	esi := multisiteESI(site)
	if site != 0 {
		esi[9]++
	}
	return esi
}

// ---------------------------------------------------------------- the two instances

func newEVPNFar(home *EVPN, dp evpnDataplane) *EVPN {
	e := newEVPNEngine(home.cfg, home.bgp, home.vtep, home.id, dp)
	e.home, e.mu, e.gates, e.log = home, home.mu, home.gates, home.log.With("fabric", "other")
	e.irb.dp, e.mcast.dp = nil, nil
	e.mh.member = &mhLinkState{} // no segments of its own, and no say about links
	e.mh.nextID = mhGroupBase + 0x400000
	return e
}

// joins is the gateway that decides about the MAC addresses of a VNI together with another
// one, or its own.
func (v *evpnVNI) joins() *evpnGW {
	if v.far != nil && v.far.joint() {
		return v.far
	}
	return v.gw
}

// echo: a route is another gateway's word for what is on the other side.
func (v *evpnVNI) echo(r *evpnProg) bool {
	g := v.joins()
	return g != nil && g.echo(v, r)
}

// stitched: this is the gateway of a VNI of another fabric.
func (g *evpnGW) stitched() bool { return g.plan.Home != 0 }

// floodsTo: a VTEP belongs in the flood list of the device.
func (g *evpnGW) floodsTo(a netip.Addr) bool {
	return g.hasDevice() && !(g.stitched() && g.x.ms.peers[a])
}

// followHome gives the instance the settings and the lock that home has got by now.
func (e *EVPN) followHome() {
	h := e.home
	e.gates, e.now = h.gates, h.now
	e.mobil = h.mobil.limits()
	e.mh.speaks, e.mh.linkUp, e.mh.starting = h.mh.speaks, h.mh.linkUp, false
	if e.mh.watch == nil {
		e.mh.watch = h.mh.watch
	}
}

// pairFar ties the VNIs of the other fabrics to ours. Caller holds mu.
func (e *EVPN) pairFar(plans []gwPlan, site uint64) {
	f := e.far
	if f == nil {
		return
	}
	f.followHome()
	f.ms.setPlan(farPlans(plans), site)
	for _, g := range f.gateways() {
		mv := e.vnis[g.plan.Home]
		if mv == nil || g.mv == mv {
			continue
		}
		g.unpair()
		g.m, g.mv, mv.far = e, mv, g
		g.shareMoves()
		g.sync()
	}
	f.mh.run()
}

// runFar runs the instance of the other fabrics beside that of ours. end waits until it has
// stopped; a panic there is one here, where the component is restarted.
func (e *EVPN) runFar(ctx context.Context) (failed chan string, end func()) {
	if e.far == nil {
		return nil, func() {}
	}
	e.bgp.takeSites(true)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	failed = make(chan string, 1)
	go func() {
		defer close(done)
		defer func() {
			if p := recover(); p != nil {
				failed <- fmt.Sprintf("%v\n%s", p, debug.Stack())
			}
		}()
		if err := e.far.Run(ctx); err != nil {
			e.far.log.Error("evpn: the VNIs of other fabrics do not run", "err", err)
		}
	}()
	return failed, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second): // this side failed with the lock held
		}
	}
}

// ---------------------------------------------------------------- the sides

// siteVTEPs are the VTEPs of a VNI that are no gateways of our site.
func (g *evpnGW) siteVTEPs(v *evpnVNI) (n int) {
	for a := range v.floods {
		n += int(b2i(!g.x.ms.peers[a]))
	}
	return n
}

// siteEC is the community of a mirror in our fabric.
func (v *evpnVNI) siteEC() []uint64 {
	if g := v.far; g != nil && g.x.ms.site != 0 {
		return []uint64{siteOrigin | g.x.ms.site}
	}
	return nil
}

// farSourceDataplane is a dataplane that can tell two fabrics with one VNI number apart.
type farSourceDataplane interface {
	SetSources(l []farSources, v6 bool) error
}

// sources tells the dataplane who belongs to which fabric. A VTEP that is in both is ours: two
// gateways of a site hear each other there.
func (s *evpnMS) sources(gws []*evpnGW) {
	dp, ok := s.dp.(farSourceDataplane)
	if !ok || s.e.home == nil {
		return
	}
	var l []farSources
	for _, g := range gws {
		if g.xv.dev == 0 || g.mv == nil {
			continue
		}
		all := func(v *evpnVNI) map[netip.Addr]bool {
			out := map[netip.Addr]bool{}
			for a := range v.floods {
				out[a] = true
			}
			for _, rs := range v.routes {
				for _, r := range rs {
					out[r.vtep] = true
				}
			}
			return out
		}
		home, far := all(g.mv), all(g.xv)
		maps.Copy(home, s.peers)
		maps.DeleteFunc(far, func(a netip.Addr, _ bool) bool { return home[a] })
		l = append(l, farSources{VNI: g.xv.vni, Dev: g.xv.dev, Home: sortedAddrs(home), Far: sortedAddrs(far)})
	}
	was := s.srcErr
	s.srcErr = ""
	if err := dp.SetSources(l, s.e.vtep.Is6()); err != nil {
		s.srcErr = "the frames of two fabrics with one VNI number cannot be told apart: " + err.Error()
	}
	if s.srcErr != "" && s.srcErr != was {
		s.e.log.Error("evpn multisite: "+s.srcErr, "vnis", len(l))
	}
}

// ---------------------------------------------------------------- BGP

func (bg *BGPConfig) fabricNeighbors() (out []string) {
	for _, n := range bg.Neighbors {
		if bg.effective(n).fabricExternal() {
			out = append(out, n.Address)
		}
	}
	for name, g := range bg.PeerGroups { // of neighbors that connect to a listen range
		if g.fabricExternal() {
			out = append(out, "peer-group "+name)
		}
	}
	slices.Sort(out)
	return out
}

func (bg *BGPConfig) otherFabrics() bool { return len(bg.fabricNeighbors()) > 0 }

// evpnSends reports whether an EVPN route may go to a neighbor. Caller holds b.mu.
func (b *BGP) evpnSends(s *session, best *bgpPath) bool {
	if best.src == nil && !isType5(best.NLRI) {
		switch to := s.peer.cfg.fabricExternal(); best.Attrs.site {
		case siteFar:
			return to || !b.sites.external.Load()
		case siteBoth:
			return true
		default:
			return !to
		}
	}
	return s.fabricSends(best) // evpn_border.go
}

// siteTakes: a layer 2 route of a neighbor of another fabric is of use.
func (b *BGP) siteTakes(n nlri) bool {
	return b.sites.taken.Load() && len(n.EVPN) > 0 && n.EVPN[0] <= evpnES
}

// takeSites says whether they are.
func (b *BGP) takeSites(on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sites.taken.Swap(on) == on {
		return
	}
	for s := range b.sessions {
		if s.families[famEVPN] && s.peer.cfg.fabricExternal() {
			if err := b.softIn(s); err != nil {
				b.log.Warn("evpn multisite: the routes of the other fabric", "err", err)
			}
		}
	}
}

// fabricsChanged: neighbors were marked as those of another fabric, or are not any more.
// Caller holds b.mu.
func (b *BGP) fabricsChanged(old, cfg *BGPConfig) {
	b.sites.external.Store(cfg.otherFabrics())
	if !b.sites.taken.Load() || slices.Equal(old.fabricNeighbors(), cfg.fabricNeighbors()) {
		return
	}
	for s := range b.sessions {
		if s.families[famEVPN] {
			b.resendFamily(s, famEVPN)
		}
	}
	b.replayEVPN()
}

// otherSide: a route comes from the wrong fabric for this instance. Without a neighbor that
// is marked, only the route targets tell.
func (e *EVPN) otherSide(best *bgpPath) bool {
	if e.mpls != nil || best.src == nil || e.bgp == nil || !e.bgp.sites.external.Load() {
		return false
	}
	return best.src.peer.externalFabric() == (e.home == nil)
}

// device is the VNI of the kernel's device.
func (v *evpnVNI) device() uint32 {
	if v.dev != 0 {
		return v.dev
	}
	return v.vni
}

// homeDevice is the VXLAN device of our fabric beside that of a VNI of another one.
func (v *evpnVNI) homeDevice() string {
	if v.gw != nil && v.gw.stitched() && v.gw.mv != nil {
		return v.gw.mv.vxlan
	}
	return ""
}

const farNFTTable = "bgprouter_evpnfar"

// farRules is the nftables script that gives the frames of the other fabric the number of
// their device, before the kernel looks for it. Whoever is in neither fabric is not let in:
// in the wrong one its frames would go in circles.
func farRules(l []farSources, v6 bool) string {
	fam, typ := "ip", "ipv4_addr"
	if v6 {
		fam, typ = "ip6", "ipv6_addr"
	}
	var b strings.Builder
	for _, f := range []string{"ip", "ip6"} {
		fmt.Fprintf(&b, "table %s %s {}\ndelete table %s %s\n", f, farNFTTable, f, farNFTTable)
	}
	if len(l) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table %s %s {\n", fam, farNFTTable)
	for _, s := range l {
		set := func(name string, as []netip.Addr) {
			fmt.Fprintf(&b, "\tset %s%d {\n\t\ttype %s\n", name, s.VNI, typ)
			if len(as) > 0 {
				el := make([]string, len(as))
				for i, a := range as {
					el[i] = a.String()
				}
				fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(el, ", "))
			}
			b.WriteString("\t}\n")
		}
		set("home", s.Home)
		set("far", s.Far)
	}
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -290; policy accept;\n")
	for _, s := range l {
		// VXLAN: 8 octets of UDP, 4 of flags, 3 of VNI
		fmt.Fprintf(&b, "\t\tudp dport %d @th,96,24 %d %s saddr @far%d udp checksum set 0 @th,96,24 set %d accept\n", vxlanPort, s.VNI, fam, s.VNI, s.Dev)
		fmt.Fprintf(&b, "\t\tudp dport %d @th,96,24 %d %s saddr != @home%d drop\n", vxlanPort, s.VNI, fam, s.VNI)
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}
