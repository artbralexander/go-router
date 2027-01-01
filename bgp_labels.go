package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
)

// BGP's own label bindings (RFC 4364 section 10 options B and C, RFC 8277).
//
// A VPNv4/VPNv6 route learned from a neighbor and advertised with this router
// as the next hop (eBGP, or iBGP with next-hop-self) needs a label this router
// owns: the neighbor sends packets for the route with it, and this router swaps
// it for the label it received the route with, toward the next hop it received
// the route from. Passing on the received label instead would hand the neighbor
// a label only the previous hop understands. The same holds for labeled unicast
// (SAFI 4) re-advertised with next hop self. Locally originated routes keep
// their labels: a VRF's VPN label, implicit or explicit null for LU.
//
// Labels are per prefix (per RD for VPN routes), taken from the router's label
// space (label_alloc.go) under the owners bgp-vpn and bgp-lu, allocated the
// first time the route is advertised with next hop self and kept while it has a
// best path learned from a neighbor. The forwarding entries are computed and
// written outside BGP's lock by the router (mpls_bgp.go), through the single
// LFIB writer in mpls_fwd.go.

// bgpLocalLabel is one label BGP bound.
type bgpLocalLabel struct {
	Label uint32
	N     nlri
	// NH is the next hop the route was received with: the swap sends packets
	// there. Out is the label it was received with; none means pop (implicit
	// null, or a route received without a label).
	NH  netip.Addr
	Out []uint32
	// Color: the route's, which may lead into a segment routing policy (srte_rib.go)
	Color uint32

	// SID: a label of the segment routing global block, given by the route's label index
	// (bgp_prefixsid.go). It is not taken from the label space, and it exists as long as
	// the route, whoever gets it. Own: the prefix is this router's own, so packets with
	// the label end here; neighbors are asked to pop it before.
	SID, Own bool

	users map[*session]bool // the neighbors it is advertised to
}

type bgpLabels struct {
	mu     sync.Mutex
	space  *labelSpace
	byNLRI map[nlri]*bgpLocalLabel
	kick   chan struct{}
	full   bool // the space ran out once: warned
	log    *slog.Logger
}

func newBGPLabels(space *labelSpace) *bgpLabels {
	return &bgpLabels{space: space, byNLRI: map[nlri]*bgpLocalLabel{}, kick: make(chan struct{}, 1), log: slog.With("proto", "bgp")}
}

// labels returns the instance's label bindings. Caller holds mu.
func (b *BGP) labels() *bgpLabels {
	if b.lbl == nil {
		b.lbl = newBGPLabels(newLabelSpace())
	}
	return b.lbl
}

// SetLabelSpace makes the instance allocate from the router's label space.
// Call it before the instance runs.
func (b *BGP) SetLabelSpace(s *labelSpace) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.labels().space = s
}

func labelOwnerOf(n nlri) string {
	if isVPN(n.Fam) {
		return labelOwnerBGPVPN
	}
	return labelOwnerBGPLU
}

// swapOf is where a binding for best sends packets.
func swapOf(n nlri, best *bgpPath) (netip.Addr, []uint32, uint32) {
	if best.src == nil { // originated here for a route the RIB forwards elsewhere
		return n.Prefix.Addr(), nil, 0
	}
	nh := best.Attrs.NextHop.Unmap()
	if !nh.IsValid() && best.Attrs.LinkLocal.IsValid() {
		nh = best.Attrs.LinkLocal
	}
	var out []uint32
	for _, v := range labelsFromField(best.extra) {
		if v != labelImplicitNul {
			out = append(out, v)
		}
	}
	return nh, out, routeColor(best.Attrs.ExtCommunities)
}

func (l *bgpLabels) signal() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

// get returns n's label as advertised to s, allocating it for best. Caller
// holds the BGP lock.
func (l *bgpLabels) get(n nlri, best *bgpPath, s *session) (uint32, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	nh, out, color := swapOf(n, best)
	if e := l.byNLRI[n]; e != nil {
		if e.NH != nh || !slices.Equal(e.Out, out) || e.Color != color {
			e.NH, e.Out, e.Color = nh, out, color
			l.signal()
		}
		if e.Own {
			e.Own = false // the RIB forwards the prefix elsewhere by now
			l.signal()
		}
		e.users[s] = true
		return e.Label, true
	}
	v, ok := l.space.AllocFor(labelOwnerOf(n), fmt.Sprint(n.Fam, " ", n)) // the same one after a live upgrade
	if !ok {
		if !l.full {
			l.full = true
			lo, hi := l.space.Range()
			l.log.Warn("out of labels: a route advertised with next hop self is withdrawn instead", "range", fmt.Sprintf("%d-%d", lo, hi), "route", n.String())
		}
		return 0, false
	}
	l.byNLRI[n] = &bgpLocalLabel{Label: v, N: n, NH: nh, Out: out, Color: color, users: map[*session]bool{s: true}}
	l.signal()
	return v, true
}

// unuse notes that s no longer gets n with this router's label; the label is
// freed when no neighbor does. Caller holds the BGP lock.
func (l *bgpLabels) unuse(n nlri, s *session) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.byNLRI[n]
	if e == nil || !e.users[s] {
		return
	}
	delete(e.users, s)
	if len(e.users) == 0 && !e.SID {
		l.drop(e)
	}
}

// drop forgets a binding and frees its label. Caller holds l.mu.
func (l *bgpLabels) drop(e *bgpLocalLabel) {
	if !e.SID {
		l.space.Free(labelOwnerOf(e.N), e.Label)
	}
	delete(l.byNLRI, e.N)
	l.signal()
}

// dropSession forgets a neighbor whose session ended.
func (l *bgpLabels) dropSession(s *session) {
	l.mu.Lock()
	var ns []nlri
	for n, e := range l.byNLRI {
		if e.users[s] {
			ns = append(ns, n)
		}
	}
	l.mu.Unlock()
	for _, n := range ns {
		l.unuse(n, s)
	}
}

// labelUnuse is unuse for the binding key of n. Caller holds mu.
func (b *BGP) labelUnuse(n nlri, s *session) {
	if b.lbl != nil {
		b.lbl.unuse(n, s)
	}
}

// luChosen applies "set mpls-label" (IOS): when the neighbor's outbound
// route-map has the clause, only the routes it sets it on are sent labelled;
// when an origination route-map (network, redistribute) of this instance has
// it, only the local routes it chose are. Caller holds mu.
func (b *BGP) luChosen(s *session, fam afiSafi, a *pathAttrs, best *bgpPath) bool {
	if b.pol.setsMPLSLabel(s.peer.cfg.familyPolicy(fam).RouteMapOut) && !a.mplsLabel { // bgp_afpolicy.go
		return false
	}
	if best != nil && best.src == nil && best.importKey == "" && b.originSetsLabel() && !best.Attrs.mplsLabel {
		return false
	}
	return true
}

// originSetsLabel reports whether an origination route-map uses "set mpls-label".
func (b *BGP) originSetsLabel() bool {
	for _, rm := range b.netRM {
		if b.pol.setsMPLSLabel(rm) {
			return true
		}
	}
	for _, rm := range b.cfg.RedistRouteMap {
		if b.pol.setsMPLSLabel(rm) {
			return true
		}
	}
	return false
}

// follow keeps n's binding in step with a new best path: it moves the swap, or
// frees the label when the route is gone, or now originated here for a prefix
// of this router (fwd false). sid is the label the route's label index gives it, or 0
// (bgp_prefixsid.go); a change from or to it is advertised by the caller.
func (l *bgpLabels) follow(n nlri, best *bgpPath, fwd bool, sid uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.byNLRI[n]
	own := best != nil && best.src == nil && !fwd
	if e != nil && (best == nil || own && sid == 0 || e.SID != (sid != 0) || e.SID && e.Label != sid) {
		l.drop(e)
		e = nil
	}
	if e == nil {
		if sid == 0 {
			return
		}
		e = &bgpLocalLabel{Label: sid, N: n, SID: true, users: map[*session]bool{}}
		l.byNLRI[n] = e
		l.signal()
	}
	if nh, out, color := swapOf(n, best); e.NH != nh || !slices.Equal(e.Out, out) || e.Color != color || e.Own != own {
		e.NH, e.Out, e.Color, e.Own = nh, out, color, own
		l.signal()
	}
}

// local returns n's label, if it has one that neighbors get.
func (l *bgpLabels) local(n nlri) (uint32, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.byNLRI[n]; e != nil && !e.Own {
		return e.Label, true
	}
	return 0, false
}

// snapshot returns every binding, sorted by label.
func (l *bgpLabels) snapshot() []bgpLocalLabel {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]bgpLocalLabel, 0, len(l.byNLRI))
	for _, e := range l.byNLRI {
		c := *e
		c.Out = slices.Clone(e.Out)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// releaseAll frees every label, when the instance stops.
func (l *bgpLabels) releaseAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.byNLRI {
		l.drop(e)
	}
	l.signal()
}

// LabelBindings returns BGP's label bindings.
func (b *BGP) LabelBindings() []bgpLocalLabel {
	b.mu.Lock()
	l := b.labels()
	b.mu.Unlock()
	return l.snapshot()
}

// LabelKick is signalled whenever a binding changes.
func (b *BGP) LabelKick() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.labels().kick
}

// ReleaseLabels gives every label back to the label space.
func (b *BGP) ReleaseLabels() {
	b.mu.Lock()
	l := b.lbl
	b.mu.Unlock()
	if l != nil {
		l.releaseAll()
	}
}

// nextHopChanged reports whether an advertisement carries another next hop than
// the path was received with: then this router is in the forwarding path.
func nextHopChanged(a *pathAttrs, best *bgpPath) bool {
	return a.NextHop.Unmap() != best.Attrs.NextHop.Unmap() || !a.NextHop.IsValid() && a.LinkLocal != best.Attrs.LinkLocal
}

// vpnOutLabel is the label field a VPN route is advertised with to s: its own
// for a local route or an unchanged next hop, else a label of this router. nil
// means the route cannot be advertised (no label left). Caller holds mu.
func (b *BGP) vpnOutLabel(s *session, n nlri, a *pathAttrs, best *bgpPath) []byte {
	if l, ok := srv6OutLabel(a, best); ok { // srv6_bgp.go
		b.labelUnuse(n, s)
		return l
	}
	if best.src == nil || !nextHopChanged(a, best) {
		b.labelUnuse(n, s)
		return best.extra
	}
	v, ok := b.labels().get(n, best, s)
	if !ok {
		return nil
	}
	return mplsLabelField(v, true)
}

// luLabel is the label field a labeled unicast route is advertised with to s.
// A route passed on with its next hop keeps the label it came with; one passed
// on with next hop self gets a label of this router that swaps (or pops) toward
// the next hop; a route this router originates gets implicit null, or explicit
// null if the neighbor is configured so, unless the RIB forwards the prefix to
// another router (an IGP or static route, as for the remote PE's loopback an
// option C ASBR originates): then, as on IOS, it gets a label of this router
// that follows that route, swapping to its LDP label or popping. Caller holds mu.
func (b *BGP) luLabel(s *session, f afiSafi, n nlri, a *pathAttrs, best *bgpPath) []byte {
	key := nlri{Fam: f.ribFamily(), Prefix: n.Prefix}
	if best != nil && (best.src != nil && nextHopChanged(a, best) || b.originForwarded(key, best)) {
		if v, ok := b.labels().get(key, best, s); ok {
			return mplsLabelField(v, true)
		}
		return nil
	}
	b.labelUnuse(key, s)
	if best != nil && best.src != nil && len(best.extra) == 3 {
		return best.extra
	}
	return s.nullLabel(f)
}

// shownOutLabel is the label field n was advertised to s with, for the
// Adj-RIB-Out: like vpnOutLabel and luLabel, but it never allocates. Caller holds mu.
func (b *BGP) shownOutLabel(s *session, n nlri, a *pathAttrs, best *bgpPath) []byte {
	wire := s.wireFamily(n.Fam)
	if !wire.labeled() && !isVPN(n.Fam) {
		if n.Fam == famIPv4 || n.Fam == famIPv6 {
			return nil
		}
		return evpnOutExtra(a, best)
	}
	if l, ok := srv6OutLabel(a, best); ok && isVPN(n.Fam) { // srv6_bgp.go
		return l
	}
	key := n
	if wire.labeled() {
		key.Fam = wire.ribFamily()
	}
	if best.src != nil && nextHopChanged(a, best) || wire.labeled() && b.originForwarded(key, best) {
		if b.lbl != nil {
			if v, ok := b.lbl.local(key); ok {
				return mplsLabelField(v, true)
			}
		}
		return nil
	}
	if isVPN(n.Fam) || best.src != nil && len(best.extra) == 3 {
		return best.extra
	}
	return s.nullLabel(wire)
}

// nullLabel is the label of a route this router originates.
func (s *session) nullLabel(f afiSafi) []byte {
	v := uint32(labelImplicitNul)
	if f == famLU4 && s.peer.cfg.SendLabel["ipv4"] == "explicit-null" {
		v = 0
	}
	if f == famLU6 && s.peer.cfg.SendLabel["ipv6"] == "explicit-null" {
		v = 2
	}
	return mplsLabelField(v, true)
}

// labelFollow updates BGP's binding for n after best path selection. Caller holds mu.
func (b *BGP) labelFollow(n nlri, best *bgpPath) {
	fwd := b.originForwarded(n, best)
	if (n.Fam == famIPv4 || n.Fam == famIPv6) && b.mrib != nil {
		if best != nil && best.src == nil && best.importKey == "" {
			if b.origFwd == nil {
				b.origFwd = map[nlri]bool{}
			}
			b.origFwd[n] = fwd
		} else {
			delete(b.origFwd, n)
		}
	}
	sid, others := b.sidSet(n, best) // bgp_prefixsid.go
	if (b.lbl != nil || sid != 0) && (isVPN(n.Fam) || n.Fam == famIPv4 || n.Fam == famIPv6) {
		b.labels().follow(n, best, fwd, sid)
	}
	b.sidOthers(others)
}

// originScan asks the main RIB again about the prefixes of the routes this
// router originates: one that became forwarded elsewhere (the IGP route to it
// arrived after the network statement) needs a label of its own, one that
// became local needs implicit null again, so the route is advertised again,
// as IOS's scanner does. Caller holds mu.
func (b *BGP) originScan() {
	for n, old := range b.origFwd {
		d := b.dests[n]
		if d == nil || d.best == nil {
			delete(b.origFwd, n)
			continue
		}
		if b.originForwarded(n, d.best) == old {
			continue
		}
		b.labelFollow(n, d.best)
		for s := range b.sessions {
			if s.families[s.wireFamily(n.Fam)] && s.wireFamily(n.Fam).labeled() {
				b.exportTo(s, n, d.best)
			}
		}
	}
}

// originForwarded reports whether best is a unicast route this router
// originates (network, redistribute) for a prefix the main RIB forwards to
// another router: labelled, it needs a label of its own. Caller holds mu.
func (b *BGP) originForwarded(n nlri, best *bgpPath) bool {
	return best != nil && best.src == nil && best.importKey == "" && b.mrib != nil &&
		(n.Fam == famIPv4 || n.Fam == famIPv6) && b.mrib.Forwarded(n.Prefix)
}

// inLabel is the label this router advertises n with (for "show ... labels"):
// its own binding, or the label of a route it originates. Caller holds mu.
func (b *BGP) inLabel(n nlri, best *bgpPath) (uint32, bool) {
	if b.lbl != nil {
		if v, ok := b.lbl.local(n); ok {
			return v, true
		}
	}
	if best != nil && best.src == nil && best.importKey == "" && isVPN(n.Fam) {
		if ls := labelsFromField(best.extra); len(ls) > 0 {
			return ls[0], true
		}
	}
	return 0, false
}

// inLabelText is inLabel for the status: a route this router originates in a
// family it sends labelled has implicit null. Caller holds mu.
func (b *BGP) inLabelText(n nlri, best *bgpPath, lu map[afiSafi]bool) string {
	if v, ok := b.inLabel(n, best); ok {
		return labelName(v)
	}
	if best != nil && best.src == nil && lu[n.Fam] {
		return labelName(labelImplicitNul)
	}
	return ""
}

// ---------------------------------------------------------------- route-target filter

// rtFiltered reports whether a received VPN route is dropped by the
// route-target filter (IOS "bgp default route-target filter", on by default):
// none of its route targets is imported by a local VRF, and this router neither
// reflects VPN routes nor has the filter turned off (an option B ASBR without
// VRFs needs "no bgp default route-target filter"). Caller holds mu.
func (b *BGP) rtFiltered(s *session, n nlri, a *pathAttrs) bool {
	if !isVPN(n.Fam) || b.vrf != "" || b.cfg.NoRTFilter || b.rtKeepAll || s.peer.cfg.overlay() || s.peer.cfg.discovery() {
		return false
	}
	for _, c := range a.ExtCommunities {
		if isRouteTarget(c) && b.rtcRefs[c] > 0 {
			return false
		}
	}
	return true
}

// updateRTFilter works out whether the filter applies, after the neighbors
// changed: a route reflector with VPN clients keeps every VPN route. When the
// filter is relaxed, the neighbors send their routes again. Caller holds mu.
func (b *BGP) updateRTFilter() {
	keep := b.cfg.NoRTFilter
	vpnClient := func(n NeighborConfig) bool {
		return n.RRClient && (slices.Contains(n.Families, "ipv4-vpn") || slices.Contains(n.Families, "ipv6-vpn"))
	}
	b.pmu.RLock()
	for _, p := range b.peers {
		if vpnClient(p.cfg) {
			keep = true
		}
	}
	b.pmu.RUnlock()
	for _, g := range b.cfg.PeerGroups {
		if vpnClient(g) {
			keep = true
		}
	}
	was := b.rtKeepAll
	b.rtKeepAll = keep
	if keep && !was {
		b.rtRefresh()
	}
	if !keep && was {
		b.rtPrune()
	}
}

// rtRefresh asks every VPN neighbor for its routes again (or re-reads the
// stored Adj-RIB-In), so routes the filter dropped come back. Caller holds mu.
func (b *BGP) rtRefresh() {
	for s := range b.sessions {
		if s.rtDropped == 0 {
			continue
		}
		s.rtDropped = 0
		if s.adjIn != nil {
			for _, k := range sortedPathKeys(s.adjIn, func(n nlri) bool { return isVPN(n.Fam) }) {
				e := s.adjIn[k]
				b.importPath(s, k.n, e.id, e.attrs, e.extra)
			}
			continue
		}
		if !s.refresh {
			b.log.Warn("route targets changed but the neighbor supports no route refresh: clear the session to get its VPN routes", "peer", s.peer.name())
			continue
		}
		for _, f := range []afiSafi{famVPNv4, famVPNv6} {
			if s.families[f] {
				s.enqueue(encodeRouteRefresh(f))
			}
		}
	}
}

// rtPrune drops the received VPN routes no local VRF imports any more. Caller holds mu.
func (b *BGP) rtPrune() {
	for n, d := range b.dests {
		if !isVPN(n.Fam) {
			continue
		}
		for i := len(d.paths) - 1; i >= 0; i-- {
			x := d.paths[i]
			if x.src != nil && b.rtFiltered(x.src, n, x.Attrs) {
				b.removePathID(n, x.src, x.rid)
				x.src.rtDropped++
				if b.dests[n] == nil {
					break
				}
			}
		}
	}
}
