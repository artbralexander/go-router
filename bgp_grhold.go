package main

import (
	"encoding/binary"
	"maps"
	"math"
	"net/netip"
	"slices"
	"time"
)

// Graceful restart: kept routes that wait for a path (bgp_grrestart.go).
//
// When every neighbor has sent its routes, a kernel route of the previous process that was
// not written again can have two reasons. Nobody announces it any more: it goes. Or it is
// announced, and this router cannot write it yet, because the way to its next hop is not
// known: LDP, segment routing, BGP labeled unicast or a traffic engineering tunnel has no
// label for the next hop, the SID of a route over SRv6 cannot be reached, or the IGP has no
// route. Then the old route is still the best there is. It stays until the new one is
// written, the announcement ends, or select-defer-time has passed since the start.
//
// The old route has the labels of the previous process. The label of the service (the VPN
// label of the other PE, a labeled unicast label, a SID) is compared with the one announced
// now: with another one the packets would end in a wrong VRF, so the route goes at once. The
// label of the transport in front of it cannot be compared, since not knowing it is what the
// route waits for. A neighbor that has forgotten it drops the packets, as they would be
// dropped without the route.
//
// The locks: BGP and the RIB call touch and written with their own locks held, so these
// never wait for anything that asks BGP or a RIB.

// Times of the hold, shorter in tests.
var (
	grHoldTick   = 5 * time.Second // looks at every kept route again, whatever was missed
	grSettleWait = 5 * time.Second // for the routes BGP has handed to the VRFs
)

// grInst is a BGP instance and the kernel table of its RIB.
type grInst struct {
	b     *BGP
	table uint32
}

// grNoLabel stands for a path without a label.
const grNoLabel = math.MaxUint32

// grOld is what a kept kernel route leads to: the innermost label and the SID of its paths.
type grOld struct {
	labels []uint32
	sids   []netip.Addr
}

// serves reports whether the service of r is the one the old route leads to.
func (o *grOld) serves(r *Route) bool {
	if o == nil { // not known (tests)
		return true
	}
	var labels []uint32
	var sids []netip.Addr
	for _, h := range r.paths() {
		if len(h.Labels) > 0 {
			labels = append(labels, h.Labels[len(h.Labels)-1])
		}
		if h.SID.IsValid() {
			sids = append(sids, h.SID)
		}
	}
	switch {
	case r.Encap == "srv6":
		return !slices.ContainsFunc(o.sids, func(s netip.Addr) bool { return !slices.Contains(sids, s) })
	case r.Encap == "mpls" || r.lu && len(labels) > 0:
		return !slices.ContainsFunc(o.labels, func(l uint32) bool { return !slices.Contains(labels, l) })
	}
	return true
}

// parseGROld reads what the paths of a route in a RTM_NEWROUTE dump lead to.
func parseGROld(d []byte) *grOld {
	o := &grOld{}
	if len(d) < 12 {
		return o
	}
	path := func(attrs map[uint16][]byte) {
		label := uint32(grNoLabel)
		if t := attrs[rtaEncapType]; len(t) == 2 {
			enc := parseAttrs(attrs[rtaEncap])
			switch binary.NativeEndian.Uint16(t) {
			case lwtunnelEncapMPLS:
				if s := enc[mplsIPTunnelDst]; len(s) >= 4 {
					label = binary.BigEndian.Uint32(s[len(s)&^3-4:]) >> 12
				}
			case lwtunnelEncapIP6:
				// a policy has a number instead of a SID, which outlives the process
				if a, ok := netip.AddrFromSlice(enc[lwtunnelIP6Dst]); ok && !a.IsUnspecified() {
					o.sids = append(o.sids, a)
				}
			}
		}
		o.labels = append(o.labels, label)
	}
	attrs := parseAttrs(d[12:])
	mp := attrs[rtaMultipath]
	if len(mp) == 0 {
		path(attrs)
		return o
	}
	for len(mp) >= 8 { // struct rtnexthop
		l := int(binary.NativeEndian.Uint16(mp))
		if l < 8 || l > len(mp) {
			break
		}
		path(parseAttrs(mp[8:l]))
		mp = mp[min((l+3)&^3, len(mp)):]
	}
	return o
}

// awaitsPath reports whether p's selected route is one of BGP that cannot be programmed
// yet, and leads to the same service as old. none: no route is selected.
func (m *MainRIB) awaitsPath(p netip.Prefix, old *grOld) (waits, none bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.table[p]
	if e == nil || e.sel == nil {
		return false, true
	}
	r := e.sel
	if _, refused := m.failed[p]; refused || r.Proto != "bgp" || e.inst != nil || m.fib == nil {
		return false, false
	}
	if _, later := m.fibLater[p]; !later && (r.Encap != "" || !r.needsResolve()) {
		return false, false // nothing will ever be written (errFIBSkipped)
	}
	return old.serves(r), false
}

// grKeepsLU reports whether a labeled unicast route has to wait, because the kernel has the
// one of the previous process, which leads to the same label, and no transport label is known
// for the path x. Without a route to keep, it is written with its own label only, which is
// enough when the next hop is the neighbor itself. Caller holds mu.
func (m *MainRIB) grKeepsLU(p netip.Prefix, r *Route, x resHop) bool {
	g := grNote.Load()
	if g == nil || !r.lu || len(r.Labels) == 0 || m.labeler == nil || !x.fec.IsValid() || x.end != "" || len(x.under) > 0 {
		return false
	}
	if _, te := m.teTunnel(x.Ifindex); te {
		return false
	}
	if _, bound := m.labeler(x.fec, srNH(x.PathNH)); bound {
		return false
	}
	f, ok := m.fib.(interface{ kernelTable() (uint32, uint32) })
	if !ok {
		return false
	}
	table, _ := f.kernelTable()
	k := grKey{table, p}
	return g.isStale(k) && g.old[k].serves(r)
}

// relabel has the RIBs write what waited only for the sake of a route that is gone now.
func (g *grRestart) relabel() {
	g.tmu.Lock()
	insts := slices.Clone(g.insts)
	g.tmu.Unlock()
	go func() { // the RIBs ask for mu with their own lock held
		for _, in := range insts {
			in.b.mrib.Relabel()
		}
	}()
}

// awaitsNextHop reports whether a neighbor announces p with a next hop that cannot be
// reached (yet).
func (b *BGP) awaitsNextHop(p netip.Prefix) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.dests[prefixNLRI(p)]
	return d != nil && slices.ContainsFunc(d.paths, func(x *bgpPath) bool { return x.unreach && !x.damped })
}

// note remembers the instance whose RIB writes a table.
func (g *grRestart) note(b *BGP) {
	if b.mrib == nil {
		return
	}
	if table, _, ok := b.mrib.kernelTable(); ok {
		g.tmu.Lock()
		g.insts = append(g.insts, grInst{b, table})
		g.tmu.Unlock()
	}
}

// wanted reports whether the kept route k is still announced and waits for its path.
func (g *grRestart) wanted(k grKey) bool {
	g.tmu.Lock()
	var b *BGP
	for _, in := range g.insts { // the last one: a VRF may have been made again
		if in.table == k.Table {
			b = in.b
		}
	}
	g.tmu.Unlock()
	if b == nil {
		return false
	}
	// BGP first: after this its last change is in the RIB
	late := b.awaitsNextHop(k.Prefix)
	waits, none := b.mrib.awaitsPath(k.Prefix, g.old[k])
	return waits || none && late
}

// holds reports whether routes wait for a path.
func (g *grRestart) holds() bool { return g != nil && g.holding.Load() }

// touch is called by BGP with its lock held when the paths of p have changed.
func (g *grRestart) touch(b *BGP, p netip.Prefix) {
	if !g.holding.Load() {
		return
	}
	g.tmu.Lock()
	for _, in := range g.insts {
		if in.b == b {
			if g.touched == nil {
				g.touched = map[grKey]bool{}
			}
			g.touched[grKey{in.table, p}] = true
		}
	}
	g.tmu.Unlock()
	g.signal()
}

// grTouch tells a restart about a change of n. Caller holds b.mu.
func (b *BGP) grTouch(n nlri) {
	if n.Fam != famIPv4 && n.Fam != famIPv6 {
		return
	}
	if g := grNote.Load(); g != nil {
		g.touch(b, n.Prefix)
	}
}

// isStale reports whether k is a route of the previous process that was not written again.
func (g *grRestart) isStale(k grKey) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stale[k]
}

func (g *grRestart) signal() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

// staleKeys returns the routes not written again, in order.
func (g *grRestart) staleKeys() []grKey {
	g.mu.Lock()
	defer g.mu.Unlock()
	return grSorted(g.stale)
}

// hold follows the kept routes until none is left.
func (g *grRestart) hold(over <-chan struct{}) {
	tick := time.NewTicker(grHoldTick)
	defer tick.Stop()
	for {
		var ks []grKey
		select {
		case <-over:
			return
		case <-tick.C:
			ks = g.staleKeys()
		case <-g.kick:
			g.tmu.Lock()
			ks = grSorted(g.touched)
			g.touched = nil
			g.tmu.Unlock()
		}
		g.review(ks)
	}
}

// recheck has every kept route looked at. Caller holds mu.
func (g *grRestart) recheck() {
	g.tmu.Lock()
	g.touched = maps.Clone(g.stale)
	g.tmu.Unlock()
	g.signal()
}

// review deletes those of ks that are not wanted any more.
func (g *grRestart) review(ks []grKey) {
	g.mu.Lock()
	ks = slices.DeleteFunc(ks, func(k grKey) bool { return !g.stale[k] })
	g.mu.Unlock()
	ks = slices.DeleteFunc(ks, g.wanted)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.over == nil {
		return
	}
	g.drop(ks)
	if len(g.stale) == 0 {
		g.endHold("every route has a path or was withdrawn")
	}
}

// endHold deletes what is left. Caller holds mu.
func (g *grRestart) endHold(reason string) {
	n := len(g.stale)
	g.drop(grSorted(g.stale))
	g.log.Info("graceful restart: no kept route waits for a path any more", "reason", reason,
		"after", time.Since(g.started).Round(time.Millisecond), "stale_routes_deleted", g.swept, "given_up", n)
	g.release()
	if n > 0 {
		g.relabel()
	}
}
