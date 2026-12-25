package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sort"
	"time"
)

type sgKey struct{ S, G netip.Addr }

// rpfInfo is the reverse path toward an address.
type rpfInfo struct {
	ifc       *pimIface
	nbr       netip.Addr // upstream PIM neighbor (invalid when none is known)
	connected bool       // the address is on an attached subnet
	asserted  bool       // nbr is the winner of an assert, not the unicast next hop
	static    string     // the static multicast route that decided
	// the route's distance and metric, compared in asserts
	pref, metric uint32
}

func (r rpfInfo) same(o rpfInfo) bool {
	return r.ifc == o.ifc && r.nbr == o.nbr && r.connected == o.connected
}

// pimDown is the state a downstream router's Join or Prune left on an interface.
type pimDown struct {
	exp time.Time
	// prune: a Prune was received and takes effect then, unless another router on the
	// link overrides it with a Join before (RFC 7761 4.5: Prune-Pending). Zero: none.
	prune time.Time
	since time.Time
}

// joined: the interface wants the traffic a Join asked for.
func (d *pimDown) joined(now time.Time) bool {
	return d != nil && d.exp.After(now) && (d.prune.IsZero() || d.prune.After(now))
}

// pruned: an (S,G,rpt) Prune is in force.
func (d *pimDown) pruned(now time.Time) bool {
	return d != nil && d.exp.After(now) && !d.prune.After(now)
}

// pimStar is (*,G) state.
type pimStar struct {
	g, rp   netip.Addr // rp is invalid while no RP is known for the group
	isRP    bool       // we are the RP
	bidir   bool       // the tree is bidirectional: rpf is the forwarder toward the RP
	down    map[*pimIface]*pimDown
	rpf     rpfInfo // toward the RP: RPF'(*,G)
	created time.Time
	oifUp   map[*pimIface]time.Time // since when an interface is in the outgoing list
}

// pimSG is (S,G) state. It also stands for a kernel forwarding entry that
// follows the shared tree (spt false).
type pimSG struct {
	asked    bool // the kernel asked for an entry that we gave it already (syncMFC)
	s, g     netip.Addr
	down     map[*pimIface]*pimDown // (S,G) joins
	rptPrune map[*pimIface]*pimDown // (S,G,rpt) prunes
	sptBit   bool
	spt      bool // we want to receive this source on the shortest-path tree
	local    bool // the source is on a directly attached subnet
	fhr      bool // we are the first-hop router: register toward the RP
	data     bool // packets of the source reached this router
	refused  bool // accept-register keeps it out of the shared tree
	dense    bool // an Auto-RP group, flooded to every PIM neighbor (pim_autorp.go)
	bidir    bool // follows the group's bidirectional tree (pim_bidir.go)
	inVif    int  // bidir: where its packets arrive
	rpf      rpfInfo
	keep     time.Time
	created  time.Time
	pkts     uint64
	oifUp    map[*pimIface]time.Time

	nextAny   time.Time // anycast RP: when the other members hear of this local source again
	regStop   time.Time // register suppression: zero means registering
	regRP     netip.Addr
	probeSent bool
	regFrom   netip.Addr // RP side: the first-hop router that registered the source
	regTo     netip.Addr // RP side: the address it registered to
	regSeen   time.Time  // RP side: the last Register (msdp.go)
}

type mfcEntry struct {
	iif  int
	oifs []int
}

func (a mfcEntry) equal(b mfcEntry) bool {
	if a.iif != b.iif || len(a.oifs) != len(b.oifs) {
		return false
	}
	for k := range a.oifs {
		if a.oifs[k] != b.oifs[k] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- RPF

func (p *PIM) rpfFor(a netip.Addr) (rpfInfo, bool) {
	for _, i := range p.ifaces {
		if i.attached(a) && !i.owns(a) {
			r := rpfInfo{ifc: i, connected: true}
			if n := i.nbrFor(a); n != nil {
				r.nbr = n.addr
			}
			return r, true
		}
	}
	rt, ok := p.lookup(a)
	if r, m, found := p.mrouteFor(a); found && (!ok || m.Distance <= int(rt.Distance)) {
		r.static = m.Prefix
		return r, true
	}
	if !ok || rt.Type != "" {
		return rpfInfo{}, false
	}
	if r, ok := p.coreRPF(rt); ok {
		return r, true // pim_core.go
	}
	// the first path that leads to a PIM neighbor, else the first over a PIM interface
	best, found := rpfInfo{}, false
	for _, nh := range append([]PathNH{{Addr: rt.NextHop, Ifindex: rt.Ifindex}}, rt.Alt...) {
		r, ok := p.rpfPath(nh)
		if !ok {
			continue
		}
		r.pref, r.metric = uint32(rt.Distance), rt.Metric
		if r.nbr.IsValid() {
			return r, true
		}
		if !found {
			best, found = r, true
		}
	}
	return best, found
}

func (p *PIM) rpfPath(nh PathNH) (rpfInfo, bool) {
	var ifc *pimIface
	for _, i := range p.ifaces {
		if nh.Ifindex != 0 && i.ifc.Index == nh.Ifindex {
			ifc = i
		}
	}
	if ifc == nil && nh.Addr.IsValid() {
		for _, i := range p.ifaces {
			if i.attached(nh.Addr) {
				ifc = i
			}
		}
	}
	if ifc == nil {
		return rpfInfo{}, false
	}
	r := rpfInfo{ifc: ifc}
	if nh.Addr.IsValid() && !nh.Addr.IsUnspecified() {
		if n := ifc.nbrFor(nh.Addr); n != nil {
			r.nbr = n.addr
		}
	}
	return r, true
}

// ---------------------------------------------------------------- outgoing interfaces
//
// The names follow RFC 7761 section 4.1.6: joins(), pim_include(), pim_exclude(),
// lost_assert(), immediate_olist() and inherited_olist(), each asked for one interface.

// includeStar is pim_include(*,G): hosts on i want the group and this router serves them.
func (p *PIM) includeStar(g netip.Addr, i *pimIface) bool {
	if !i.localStar(g) || p.isSSM(g) {
		return false
	}
	return i.isDR() && !p.lostStar(g, i) || p.assertMine(i, netip.Addr{}, g)
}

func (p *PIM) includeSG(sg *pimSG, i *pimIface) bool {
	if !i.localSource(sg.g, sg.s) {
		return false
	}
	return i.isDR() && !p.lostSG(sg, i) || p.assertMine(i, sg.s, sg.g)
}

// starOif: i is in immediate_olist(*,G).
func (p *PIM) starOif(g netip.Addr, i *pimIface, now time.Time) bool {
	if i == p.core {
		return false
	}
	s := p.stars[g]
	if s != nil && s.bidir {
		return p.bidirOif(s.rp, g, i, now)
	}
	if s != nil && s.down[i].joined(now) || p.includeStar(g, i) {
		return !p.lostStar(g, i)
	}
	return false
}

// rptWants: i takes the source from the shared tree: joins(*,G) less prunes(S,G,rpt),
// and pim_include(*,G) less pim_exclude(S,G).
func (p *PIM) rptWants(sg *pimSG, i *pimIface, now time.Time) bool {
	if p.isSSM(sg.g) {
		return false
	}
	if s := p.stars[sg.g]; s != nil && s.down[i].joined(now) && !sg.rptPrune[i].pruned(now) {
		return true
	}
	return p.includeStar(sg.g, i) && !i.localExclude(sg.g, sg.s)
}

func (p *PIM) immediateOif(sg *pimSG, i *pimIface, now time.Time) bool {
	if i == p.core {
		return p.coreOif(sg)
	}
	return !sg.bidir && (sg.down[i].joined(now) || p.includeSG(sg, i)) && !p.lostSG(sg, i)
}

func (p *PIM) inheritedOif(sg *pimSG, i *pimIface, now time.Time) bool {
	if i == p.core {
		return false // no shared trees there
	}
	return p.rptWants(sg, i, now) && !p.lostStar(sg.g, i) && !p.lostRPT(sg, i)
}

func (p *PIM) oifs(on func(*pimIface) bool) []*pimIface {
	var out []*pimIface
	for _, i := range p.treeIfaces() {
		if on(i) {
			out = append(out, i)
		}
	}
	return out
}

func (p *PIM) starOlist(g netip.Addr, now time.Time) []*pimIface {
	return p.oifs(func(i *pimIface) bool { return p.starOif(g, i, now) })
}

func (p *PIM) immediateOlist(sg *pimSG, now time.Time) []*pimIface {
	return p.oifs(func(i *pimIface) bool { return p.immediateOif(sg, i, now) })
}

func (p *PIM) inheritedOlist(sg *pimSG, now time.Time) []*pimIface {
	return p.oifs(func(i *pimIface) bool { return p.inheritedOif(sg, i, now) })
}

// joinDesired is JoinDesired(S,G): the state this router keeps toward the source.
func (p *PIM) joinDesired(sg *pimSG, now time.Time) bool {
	if sg.dense || sg.bidir {
		return false
	}
	return len(p.immediateOlist(sg, now)) > 0 ||
		sg.spt && sg.keep.After(now) && len(p.inheritedOlist(sg, now)) > 0
}

// iifVif is the VIF the kernel should expect this source on. Before the
// shortest-path tree is up, a router on the shared tree expects it from the RP,
// and the RP expects it decapsulated from Registers (the register VIF).
func (p *PIM) iifVif(sg *pimSG, star *pimStar) int {
	switch {
	case sg.local || sg.sptBit || star == nil || !star.rp.IsValid() || sg.dense:
		if sg.rpf.ifc != nil {
			return sg.rpf.ifc.vif
		}
	case star.isRP:
		if p.regVif >= 0 {
			return p.regVif
		}
	case star.rpf.ifc != nil:
		return star.rpf.ifc.vif
	}
	return -1
}

// ---------------------------------------------------------------- state lookup

func (p *PIM) getStar(g netip.Addr) *pimStar {
	s := p.stars[g]
	if s == nil {
		s = &pimStar{g: g, down: map[*pimIface]*pimDown{}, created: time.Now(), oifUp: map[*pimIface]time.Time{}}
		if rp, ok := p.rpFor(g); ok {
			s.rp, s.isRP, s.bidir = rp, p.isLocal(rp), p.isBidir(g)
		}
		p.stars[g] = s
	}
	return s
}

// getSG returns the (S,G) state, creating it; nil when the table is full.
func (p *PIM) getSG(s, g netip.Addr) *pimSG {
	k := sgKey{s, g}
	sg := p.sgs[k]
	if sg == nil {
		if len(p.sgs) >= pimMaxRoutes {
			if now := time.Now(); now.After(p.fullNote) {
				p.fullNote = now.Add(time.Minute)
				p.log.Warn("multicast routing table full: new sources are not forwarded", "routes", len(p.sgs))
			}
			return nil
		}
		sg = &pimSG{s: s, g: g, down: map[*pimIface]*pimDown{}, rptPrune: map[*pimIface]*pimDown{}, created: time.Now(),
			oifUp: map[*pimIface]time.Time{}}
		sg.keep = sg.created.Add(p.keepalive())
		sg.dense, sg.bidir, sg.inVif = p.isDense(g), p.isBidir(g), -1
		p.sgs[k] = sg
	}
	return sg
}

// ---------------------------------------------------------------- recompute

// recompute asks for settle once the events at hand are processed.
func (p *PIM) recompute() { p.dirty = true }

// settle re-derives everything from the state the events left: the RP of each group,
// the reverse paths, asserts, the kernel's forwarding entries, and the Joins and
// Prunes the upstream routers must hear.
func (p *PIM) settle() {
	p.dirty = false
	if p.mr == nil {
		return
	}
	now := time.Now()
	p.syncDF()
	p.localState()
	for n := 0; n < 4; n++ {
		p.derive(now)
		if !p.checkAsserts(now) {
			break
		}
	}
	p.syncMFC(now)
	p.syncUpstream(now, false)
	p.syncProxy(now)
}

// localState creates the state local receivers ask for.
func (p *PIM) localState() {
	for _, i := range p.ifaces {
		for _, m := range i.members {
			if m.S.IsValid() && !p.isBidir(m.G) {
				p.getSG(m.S, m.G)
			} else if !p.isSSM(m.G) && !p.isDense(m.G) {
				p.getStar(m.G)
			}
		}
		for g, grp := range i.igmp.groups {
			if (grp.exclude || len(grp.srcs) > 0 && p.isBidir(g)) && !p.isSSM(g) && !p.isDense(g) {
				p.getStar(g)
			}
			if grp.exclude || p.isBidir(g) {
				continue
			}
			for s := range grp.srcs {
				p.getSG(s, g)
			}
		}
	}
}

func (p *PIM) derive(now time.Time) {
	for _, s := range p.stars {
		rp, ok := p.rpFor(s.g)
		if !ok {
			rp = netip.Addr{}
		}
		if rp != s.rp {
			p.log.Info("rendezvous point changed", "group", s.g, "rp", rp, "was", s.rp)
			s.rp = rp
		}
		s.isRP, s.bidir = ok && p.isLocal(rp), p.isBidir(s.g)
		s.rpf = rpfInfo{}
		if s.bidir {
			s.rpf = p.bidirRPF(rp)
		} else if ok && !s.isRP {
			if r, ok := p.rpfFor(rp); ok {
				s.rpf = p.assertedRPF(r, netip.Addr{}, s.g)
			}
		}
		p.noteOifs(s.oifUp, now, func(i *pimIface) bool { return p.starOif(s.g, i, now) })
	}
	p.msdpTrees(now)
	p.coreTrees(now)
	for k, sg := range p.sgs {
		if b := p.isBidir(sg.g); b != sg.bidir {
			delete(p.sgs, k) // starts again in the other mode
			p.dirty = true
			continue
		}
		if sg.bidir {
			rp, _ := p.rpFor(sg.g)
			sg.rpf = p.bidirRPF(rp)
			p.noteOifs(sg.oifUp, now, func(i *pimIface) bool { return sg.rpf.ifc == i || p.bidirOif(rp, sg.g, i, now) })
			continue
		}
		sg.rpf, sg.local = rpfInfo{}, false
		if r, ok := p.rpfFor(sg.s); ok {
			sg.local = r.connected
			sg.rpf = r
			if !sg.local {
				sg.rpf = p.assertedRPF(r, sg.s, sg.g)
			}
		}
		if sg.dense {
			continue
		}
		star := p.stars[sg.g]
		// a last-hop router takes the source off the shared tree once it sends
		if sg.data && !sg.spt && star != nil && !p.sptNever(sg.g) {
			for _, i := range p.ifaces {
				if p.includeStar(sg.g, i) && !i.localExclude(sg.g, sg.s) {
					sg.spt = true
				}
			}
		}
		rp, haveRP := p.rpFor(sg.g)
		rpLocal := haveRP && p.isLocal(rp)
		sg.fhr = sg.local && sg.data && sg.rpf.ifc != nil && sg.rpf.ifc.isDR() && !p.isSSM(sg.g) && haveRP && !rpLocal
		if sg.fhr && sg.regRP != rp {
			sg.regRP, sg.regStop, sg.probeSent = rp, time.Time{}, false // a new RP knows nothing yet
		}
		switch {
		case sg.local:
			sg.sptBit = true
		case !p.joinDesired(sg, now):
			sg.sptBit = false
		case star == nil || !star.rp.IsValid():
			sg.sptBit = true
		case !star.isRP && sg.rpf.ifc != nil && sg.rpf.ifc == star.rpf.ifc && sg.rpf.nbr == star.rpf.nbr:
			sg.sptBit = true // both trees come from the same upstream
		case p.core != nil && sg.rpf.ifc == p.core && star.rpf.ifc == p.core && !star.isRP:
			sg.sptBit = true // there is no shared tree in the core
		}
		p.noteOifs(sg.oifUp, now, func(i *pimIface) bool {
			return p.immediateOif(sg, i, now) || p.inheritedOif(sg, i, now)
		})
	}
}

// noteOifs remembers since when each interface is in an outgoing list.
func (p *PIM) noteOifs(up map[*pimIface]time.Time, now time.Time, on func(*pimIface) bool) {
	for _, i := range p.treeIfaces() {
		_, was := up[i]
		if is := on(i); is && !was {
			up[i] = now
		} else if !is && was {
			delete(up, i)
		}
	}
}

func (p *PIM) wantEntry(sg *pimSG, now time.Time) (mfcEntry, bool) {
	if sg.dense {
		return p.denseEntry(sg)
	}
	if sg.bidir {
		return p.bidirEntry(sg, now)
	}
	if !sg.data && !sg.spt && !sg.refused && len(sg.rptPrune) == 0 && len(p.immediateOlist(sg, now)) == 0 {
		return mfcEntry{}, false
	}
	iif := p.iifVif(sg, p.stars[sg.g])
	if iif < 0 {
		return mfcEntry{}, false
	}
	if sg.refused && iif == p.regVif {
		return mfcEntry{iif: iif}, true
	}
	var oifs []int
	for _, i := range p.treeIfaces() {
		if i.vif != iif && (p.immediateOif(sg, i, now) || p.inheritedOif(sg, i, now)) {
			oifs = append(oifs, i.vif)
		}
	}
	if sg.fhr && p.regVif >= 0 && (sg.regStop.IsZero() || now.After(sg.regStop)) {
		oifs = append(oifs, p.regVif)
	}
	sort.Ints(oifs)
	return mfcEntry{iif: iif, oifs: oifs}, true
}

func (p *PIM) syncMFC(now time.Time) {
	for k, sg := range p.sgs {
		e, ok := p.wantEntry(sg, now)
		old, have := p.mfc[k]
		switch {
		case ok && have && old.equal(e) && !sg.asked:
		case ok:
			if have && sg.asked {
				// The entry is gone, or it came while the kernel was putting a packet aside for
				// want of it. Linux lets such packets go when an entry is added, not when one is
				// replaced: remove it first.
				p.log.Debug("mfc entry written again", "src", k.S, "group", k.G)
				_ = p.mr.DelMFC(k.S, k.G)
				sg.pkts = 0
			}
			sg.asked = false
			if err := p.mr.SetMFC(k.S, k.G, e.iif, e.oifs); err != nil {
				p.log.Warn("mfc set failed", "src", k.S, "group", k.G, "err", err)
				continue
			}
			p.mfc[k] = e
		}
	}
	for k := range p.mfc {
		sg := p.sgs[k]
		if sg != nil {
			if _, ok := p.wantEntry(sg, now); ok {
				continue
			}
			sg.pkts = 0 // the kernel counts from zero in a new entry
		}
		_ = p.mr.DelMFC(k.S, k.G)
		delete(p.mfc, k)
	}
}

// ---------------------------------------------------------------- joins and prunes

type jpKey struct {
	ifc *pimIface
	nbr netip.Addr
}

const (
	jpStar = iota // Join(*,G); the source is the RP
	jpSG          // Join(S,G)
	jpRPT         // Prune(S,G,rpt)
)

type jpEntry struct {
	g, s netip.Addr
	kind int
}

// upstreamWanted is what this router asks of its upstream neighbors.
func (p *PIM) upstreamWanted(now time.Time) map[jpEntry]rpfInfo {
	want := map[jpEntry]rpfInfo{}
	for g, s := range p.stars {
		if !s.isRP && s.rpf.nbr.IsValid() && !p.isSSM(g) && len(p.starOlist(g, now)) > 0 {
			want[jpEntry{g, s.rp, jpStar}] = s.rpf
		}
	}
	for _, sg := range p.sgs {
		if sg.dense || sg.bidir {
			continue
		}
		if !sg.local && sg.rpf.nbr.IsValid() && p.joinDesired(sg, now) {
			want[jpEntry{sg.g, sg.s, jpSG}] = sg.rpf
		}
		// keep the shared tree from also delivering this source
		star := p.stars[sg.g]
		if star == nil {
			continue
		}
		if r, ok := want[jpEntry{sg.g, star.rp, jpStar}]; ok &&
			(sg.sptBit && (sg.local || sg.rpf.ifc != r.ifc || sg.rpf.nbr != r.nbr) || len(p.inheritedOlist(sg, now)) == 0) {
			// it goes with the Join(*,G), also when an Assert moved the source to another
			// router on that link (RFC 7761 4.5.6): an RP there would forward it as well
			want[jpEntry{sg.g, sg.s, jpRPT}] = r
		}
	}
	return want
}

// syncUpstream tells the upstream neighbors what changed since the last messages, and
// everything when periodic.
func (p *PIM) syncUpstream(now time.Time, periodic bool) {
	want := p.upstreamWanted(now)
	p.coreAsks(want, now) // pim_core.go
	out := jpBatch{}
	for e, to := range p.sent {
		// also after an assert moved us to the winner: the loser would otherwise forward
		// again, until our old Join runs out, when the winner stops
		if r, still := want[e]; still && r.ifc == to.ifc && r.nbr == to.nbr {
			continue
		}
		delete(p.sent, e)
		if to.ifc.gone || to.ifc.nbrs[to.nbr] == nil {
			continue
		}
		if e.kind == jpRPT {
			// the shared tree may deliver the source again, if we are still on it
			if _, ok := p.stars[e.g]; ok {
				out.add(to, e.g, pimSrc{Addr: e.s, RPT: true}, true)
			}
			continue
		}
		out.add(to, e.g, pimSrc{Addr: e.s, Wildcard: e.kind == jpStar}, false)
	}
	// a Join(*,G) cancels the (S,G,rpt) prunes it does not repeat: they go together
	full := map[netip.Addr]bool{}
	for e := range want {
		_, sent := p.sent[e]
		if e.kind != jpSG && (periodic || !sent || p.overrides[e].fire) {
			full[e.g] = true
		}
	}
	for e, r := range want {
		to := jpKey{r.ifc, r.nbr}
		_, sent := p.sent[e]
		if !periodic && sent && !(e.kind != jpSG && full[e.g]) && !p.overrides[e].fire {
			continue
		}
		p.sent[e] = to
		switch e.kind {
		case jpStar:
			out.add(to, e.g, pimSrc{Addr: e.s, Wildcard: true}, true)
		case jpSG:
			out.add(to, e.g, pimSrc{Addr: e.s}, true)
		case jpRPT:
			out.add(to, e.g, pimSrc{Addr: e.s, RPT: true}, false)
		}
	}
	for e, o := range p.overrides {
		if !o.fire {
			continue
		}
		delete(p.overrides, e)
		// another router pruned a source from the shared tree that we take from it
		if e.kind == jpRPT && o.to.ifc != nil && !o.to.ifc.gone {
			if _, pruned := want[e]; !pruned && o.to.ifc.nbrs[o.to.nbr] != nil {
				out.add(o.to, e.g, pimSrc{Addr: e.s, RPT: true}, true)
			}
		}
	}
	p.sendBatch(out)
}

// jpBatch collects Join/Prune entries per upstream neighbor and group.
type jpBatch map[jpKey]map[netip.Addr]*pimJPGroup

func (b jpBatch) add(to jpKey, g netip.Addr, s pimSrc, join bool) {
	if b[to] == nil {
		b[to] = map[netip.Addr]*pimJPGroup{}
	}
	jg := b[to][g]
	if jg == nil {
		jg = &pimJPGroup{Group: g}
		b[to][g] = jg
	}
	if join {
		jg.Joins = append(jg.Joins, s)
	} else {
		jg.Prunes = append(jg.Prunes, s)
	}
}

// pimJPMax is how many sources go into one Join/Prune message, to stay below 1500 bytes.
const pimJPMax = 60

func (p *PIM) sendBatch(b jpBatch) {
	keys := make([]jpKey, 0, len(b))
	for k := range b {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(x, y int) bool {
		if keys[x].ifc.vif != keys[y].ifc.vif {
			return keys[x].ifc.vif < keys[y].ifc.vif
		}
		return keys[x].nbr.Less(keys[y].nbr)
	})
	for _, k := range keys {
		m := b[k]
		gs := make([]netip.Addr, 0, len(m))
		for g := range m {
			gs = append(gs, g)
		}
		sort.Slice(gs, func(x, y int) bool { return gs[x].Less(gs[y]) })
		// a neighbor that has not heard a Hello from us ignores Joins
		if n := k.ifc.nbrs[k.nbr]; n != nil && !n.greeted {
			p.sendHello(k.ifc, k.ifc.holdtime())
		}
		msg := &pimJoinPruneMsg{Upstream: k.nbr, Holdtime: pimHoldFor(p.jpEvery())}
		count := 0
		flush := func() {
			if len(msg.Groups) > 0 {
				p.multicastPIM(k.ifc, msg.encode())
				k.ifc.jpTx++
			}
			msg.Groups, count = nil, 0
		}
		for _, g := range gs {
			m[g].Bidir = p.isBidir(g)
			for _, jg := range splitJPGroup(*m[g]) {
				n := len(jg.Joins) + len(jg.Prunes) + 1
				if count > 0 && count+n > pimJPMax || len(msg.Groups) == 255 {
					flush()
				}
				msg.Groups = append(msg.Groups, jg)
				count += n
			}
		}
		flush()
	}
}

// splitJPGroup cuts a group with many sources into parts that fit a message. The
// (*,G) Join travels with as many of its (S,G,rpt) prunes as fit; the parts after it
// carry the rest and cancel nothing.
func splitJPGroup(jg pimJPGroup) []pimJPGroup {
	if len(jg.Joins)+len(jg.Prunes) < pimJPMax {
		return []pimJPGroup{jg}
	}
	sort.SliceStable(jg.Joins, func(a, b int) bool { return jg.Joins[a].Wildcard && !jg.Joins[b].Wildcard })
	sort.SliceStable(jg.Prunes, func(a, b int) bool { return jg.Prunes[a].RPT && !jg.Prunes[b].RPT })
	var out []pimJPGroup
	cur := pimJPGroup{Group: jg.Group, Bidir: jg.Bidir}
	room := func() bool { return len(cur.Joins)+len(cur.Prunes) < pimJPMax-1 }
	next := func() { out, cur = append(out, cur), pimJPGroup{Group: jg.Group, Bidir: jg.Bidir} }
	if len(jg.Joins) > 0 && jg.Joins[0].Wildcard {
		cur.Joins, jg.Joins = append(cur.Joins, jg.Joins[0]), jg.Joins[1:]
	}
	for _, s := range jg.Prunes {
		if !room() {
			next()
		}
		cur.Prunes = append(cur.Prunes, s)
	}
	for _, s := range jg.Joins {
		if !room() {
			next()
		}
		cur.Joins = append(cur.Joins, s)
	}
	return append(out, cur)
}

func (p *PIM) recvJoinPrune(i *pimIface, src netip.Addr, m *pimJoinPruneMsg) {
	now := time.Now()
	if !i.owns(m.Upstream) {
		p.overrideCheck(i, m, now)
		return
	}
	hold := time.Duration(m.Holdtime) * time.Second
	if m.Holdtime == 0xffff {
		hold = 100 * 365 * 24 * time.Hour
	}
	join := func(down map[*pimIface]*pimDown) {
		d := down[i]
		if d == nil {
			d = &pimDown{since: now}
			down[i] = d
		}
		if exp := now.Add(hold); exp.After(d.exp) {
			d.exp = exp
		}
		d.prune = time.Time{}
	}
	// a Prune waits for the other routers on the link to object
	wait := time.Time{}
	if len(i.nbrs) > 1 {
		wait = now.Add(i.pruneDelay())
		p.wakeAt(wait)
	}
	prune := func(down map[*pimIface]*pimDown) {
		switch d := down[i]; {
		case d == nil:
		case wait.IsZero():
			delete(down, i)
		case d.prune.IsZero():
			d.prune = wait
		}
	}
	for _, g := range m.Groups {
		if !g.Group.IsMulticast() || g.Group.IsLinkLocalMulticast() {
			continue
		}
		ssm, bidir := p.isSSM(g.Group), p.isBidir(g.Group)
		starJoin := false
		for _, s := range g.Joins {
			switch {
			case s.Wildcard:
				rp, ok := p.rpFor(g.Group)
				if ssm || !ok || rp != s.Addr {
					continue
				}
				starJoin = true
				join(p.getStar(g.Group).down)
				p.assertJoined(i, netip.Addr{}, g.Group)
			case s.RPT:
				if sg := p.sgs[sgKey{s.Addr, g.Group}]; sg != nil {
					delete(sg.rptPrune, i)
				}
			case bidir: // no source trees
			default:
				if sg := p.getSG(s.Addr, g.Group); sg != nil {
					join(sg.down)
					p.assertJoined(i, s.Addr, g.Group)
				}
			}
		}
		if starJoin {
			// Join(*,G) ends the (S,G,rpt) prunes that are not in the same message
			for k, sg := range p.sgs {
				if k.G == g.Group && sg.rptPrune[i] != nil && !jpHas(g.Prunes, k.S) {
					delete(sg.rptPrune, i)
				}
			}
		}
		for _, s := range g.Prunes {
			switch {
			case s.Wildcard:
				if st := p.stars[g.Group]; st != nil {
					prune(st.down)
				}
			case s.RPT:
				if ssm || bidir {
					continue
				}
				if sg := p.getSG(s.Addr, g.Group); sg != nil {
					d := sg.rptPrune[i]
					if d == nil {
						d = &pimDown{since: now, prune: wait}
						sg.rptPrune[i] = d
					}
					d.exp = now.Add(hold)
				}
			default:
				if sg := p.sgs[sgKey{s.Addr, g.Group}]; sg != nil {
					prune(sg.down)
				}
			}
		}
	}
	p.recompute()
}

func jpHas(list []pimSrc, s netip.Addr) bool {
	for _, x := range list {
		if x.RPT && x.Addr == s {
			return true
		}
	}
	return false
}

// jpOverride is a Join owed to an upstream neighbor another router sent a Prune to.
type jpOverride struct {
	at   time.Time
	to   jpKey
	fire bool
}

// overrideCheck handles a prune another router sent to our upstream: if we
// still need the traffic, we join again before the upstream stops forwarding.
func (p *PIM) overrideCheck(i *pimIface, m *pimJoinPruneMsg, now time.Time) {
	to := jpKey{i, m.Upstream}
	owe := func(e jpEntry) {
		if _, ok := p.overrides[e]; ok {
			return
		}
		at := now.Add(time.Duration(p.rnd.Int63n(int64(i.overrideInterval()))))
		p.overrides[e] = jpOverride{at: at, to: to}
		p.wakeAt(at)
	}
	for _, g := range m.Groups {
		st := p.stars[g.Group]
		onStar := st != nil && p.sent[jpEntry{g.Group, st.rp, jpStar}] == to
		for _, s := range g.Prunes {
			sgE := jpEntry{g.Group, s.Addr, jpSG}
			rpt := jpEntry{g.Group, s.Addr, jpRPT}
			switch {
			case s.Wildcard:
				if onStar {
					owe(jpEntry{g.Group, st.rp, jpStar})
				}
			case s.RPT:
				if _, pruned := p.sent[rpt]; onStar && !pruned {
					owe(rpt)
				}
			case p.sent[sgE] == to:
				owe(sgE)
			}
		}
		// a Join another router sent in the meantime does the same
		for _, s := range g.Joins {
			switch {
			case s.Wildcard && st != nil:
				delete(p.overrides, jpEntry{g.Group, st.rp, jpStar})
			case s.RPT:
				delete(p.overrides, jpEntry{g.Group, s.Addr, jpRPT})
			case !s.Wildcard:
				delete(p.overrides, jpEntry{g.Group, s.Addr, jpSG})
			}
		}
	}
}

// ---------------------------------------------------------------- timers

func (p *PIM) treeTimers(now time.Time) {
	p.dfTimers(now)
	expire := func(down map[*pimIface]*pimDown, rpt bool) {
		for i, d := range down {
			switch {
			case now.After(d.exp):
				delete(down, i)
				p.dirty = true
			case !d.prune.IsZero() && !now.Before(d.prune):
				if rpt {
					d.prune = time.Time{} // in force from now on
				} else {
					delete(down, i)
				}
				p.dirty = true
			}
		}
	}
	for g, s := range p.stars {
		expire(s.down, false)
		if len(s.down) == 0 && !p.starWanted(g) {
			delete(p.stars, g)
			p.dirty = true
		}
	}
	poll := !now.Before(p.nextPoll)
	if poll {
		p.nextPoll = now.Add(pimPollEvery)
	}
	for k, sg := range p.sgs {
		expire(sg.down, false)
		expire(sg.rptPrune, true)
		// data keepalive from the forwarding counters
		if _, ok := p.mfc[k]; ok && poll {
			if n, err := p.mr.Packets(k.S, k.G); err == nil && n != sg.pkts {
				if !sg.data {
					sg.data = true
					p.dirty = true
				}
				sg.keep = now.Add(p.keepalive())
				sg.pkts = n
			}
		}
		p.registerTimers(sg, now)
		p.anycastLocal(sg, now)
		if !now.After(sg.keep) {
			continue
		}
		// silent for the keepalive time: only what others asked for remains
		if sg.data || sg.spt {
			sg.data, sg.spt = false, false
			p.dirty = true
		}
		if len(p.immediateOlist(sg, now)) == 0 && len(sg.rptPrune) == 0 && len(sg.down) == 0 {
			delete(p.sgs, k)
			p.dirty = true
		}
	}
	for e, o := range p.overrides {
		if !o.fire && !now.Before(o.at) {
			o.fire = true
			p.overrides[e] = o
			p.dirty = true
		}
	}
	p.assertTimers(now)
}

// starWanted: (*,G) state stays while a local receiver exists.
func (p *PIM) starWanted(g netip.Addr) bool {
	for _, i := range p.ifaces {
		if i.localStar(g) || i.anySource(g) && p.isBidir(g) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- kernel upcalls

func (p *PIM) upcall(e mrEvent) {
	now := time.Now()
	if e.Kind == mrIGMP {
		p.igmpFromKernel(e)
		return
	}
	if !groupOK(e.Grp) || !e.Src.IsValid() || e.Src.IsUnspecified() || p.v6 && e.Src.IsLinkLocalUnicast() {
		return
	}
	switch e.Kind {
	case mrNoCache:
		i := p.byVif[e.Vif]
		if i == nil && e.Vif != p.regVif {
			return
		}
		if e.Vif == p.regVif && !p.registerOK(e.Src, e.Grp) {
			p.refuseRegister(e.Src, e.Grp, now)
			return
		}
		sg := p.getSG(e.Src, e.Grp)
		if sg == nil {
			return
		}
		sg.data = true
		_, sg.asked = p.mfc[sgKey{e.Src, e.Grp}]
		sg.keep = now.Add(p.keepalive())
		if sg.bidir {
			sg.inVif = e.Vif
			p.recompute()
			return
		}
		p.derive(now)
		if i != nil {
			p.dataArrived(sg, i, now)
		}
		p.recompute()
	case mrWrongVIF:
		sg := p.sgs[sgKey{e.Src, e.Grp}]
		i := p.byVif[e.Vif]
		if sg == nil || i == nil || sg.dense {
			return
		}
		if i == p.core && sg.rpf.ifc != i {
			return // an old copy: nobody there takes part in asserts
		}
		if sg.bidir {
			// the source is on another branch than it seemed: follow it
			if e.Vif != sg.inVif && p.bidirTakes(sg.g, e.Vif) {
				sg.inVif = e.Vif
				p.recompute()
			}
			return
		}
		if sg.rpf.ifc == i {
			p.dataArrived(sg, i, now)
		} else {
			p.assertData(sg, i, now)
		}
	case mrWholePkt:
		sg := p.sgs[sgKey{e.Src, e.Grp}]
		if sg == nil || !sg.fhr || len(e.Pkt) < 20 {
			return
		}
		if !sg.regStop.IsZero() && now.Before(sg.regStop) {
			return
		}
		if rp, ok := p.rpFor(sg.g); ok {
			p.sendRegister(rp, &pimRegisterMsg{Packet: e.Pkt})
		}
	}
}

// dataArrived is Update_SPTbit(S,G,iif) of RFC 7761 4.2.2 for a packet of the source
// on the interface toward it.
func (p *PIM) dataArrived(sg *pimSG, i *pimIface, now time.Time) {
	if sg.sptBit || sg.rpf.ifc != i || !p.joinDesired(sg, now) {
		return
	}
	if star := p.stars[sg.g]; star != nil && !star.isRP && star.rpf.ifc == i && star.rpf.nbr != sg.rpf.nbr &&
		len(p.inheritedOlist(sg, now)) > 0 && !sg.rpf.asserted {
		return // it may as well have come down the shared tree
	}
	sg.sptBit = true
	sg.keep = now.Add(p.keepalive())
	p.log.Info("spt", "src", sg.s, "group", sg.g)
	if sg.regFrom.IsValid() {
		// native traffic reached the RP: the first-hop router can stop registering
		p.sendStop(sg.regTo, sg.regFrom, sg.g, sg.s)
	}
	p.recompute()
}

// ---------------------------------------------------------------- Register

// sendUni sends a unicast PIM message; from (may be invalid) is the source address to use.
func (p *PIM) sendUni(from, to netip.Addr, data []byte) {
	if p.v6 {
		if !from.IsValid() {
			if from = p.uniSource(to); !from.IsValid() {
				p.log.Debug("no global address to send from", "to", to)
				return
			}
		}
		data = pimSeal6(from, to, data)
	}
	if p.sendRaw != nil {
		_ = p.sendRaw(from, to, data)
		return
	}
	if p.rawUni == nil {
		c, err := p.openUni()
		if err != nil {
			p.log.Warn("unicast socket", "err", err)
			return
		}
		p.rawUni = c
	}
	if err := p.rawUni.SendFrom(from, to, data); err != nil {
		p.log.Debug("unicast send", "to", to, "err", err)
	}
}

func (p *PIM) sendRegister(rp netip.Addr, m *pimRegisterMsg) {
	p.regTx++
	p.sendUni(netip.Addr{}, rp, m.encode())
}

// registerTimers runs the first-hop router's register-stop and probe cycle.
func (p *PIM) registerTimers(sg *pimSG, now time.Time) {
	if !sg.fhr || sg.regStop.IsZero() {
		return
	}
	switch {
	case now.After(sg.regStop):
		sg.regStop, sg.probeSent = time.Time{}, false // resume registering
		p.dirty = true
	case !sg.probeSent && now.After(sg.regStop.Add(-pimRegProbe)):
		if rp, ok := p.rpFor(sg.g); ok {
			p.sendRegister(rp, &pimRegisterMsg{Null: true, Packet: nullRegisterPacket(sg.s, sg.g)})
		}
		sg.probeSent = true
	}
}

// nullRegisterPacket is the dummy IP header a null-register carries.
func nullRegisterPacket(s, g netip.Addr) []byte {
	if s.Is6() {
		b := make([]byte, 40)
		b[0], b[6], b[7] = 0x60, 103, 1 // no payload, next header PIM, hop limit 1
		sa, ga := s.As16(), g.As16()
		copy(b[8:], sa[:])
		copy(b[24:], ga[:])
		return b
	}
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 20)
	b[8] = 1
	b[9] = 0
	sa, ga := s.As4(), g.As4()
	copy(b[12:], sa[:])
	copy(b[16:], ga[:])
	binary.BigEndian.PutUint16(b[10:], ipChecksum(b))
	return b
}

// ipPacketAddrs reads the source and destination of an IPv4 or IPv6 packet.
func ipPacketAddrs(b []byte) (src, dst netip.Addr, ok bool) {
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		return addr4(b[12:16]), addr4(b[16:20]), true
	case len(b) >= 40 && b[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40])), true
	}
	return
}

func (p *PIM) recvRegisterStop(g, s netip.Addr) {
	now := time.Now()
	for k, sg := range p.sgs {
		// a source of zero means every source of the group
		if k.G != g || k.S != s && !s.IsUnspecified() || !sg.fhr {
			continue
		}
		// a random time, so that many sources do not probe at once (RFC 7761 4.4.1)
		sup := pimRegSuppress/2 + time.Duration(p.rnd.Int63n(int64(pimRegSuppress))) - pimRegProbe
		sg.regStop = now.Add(max(sup, pimRegProbe))
		sg.probeSent = false
	}
	p.recompute()
}

func (p *PIM) recvRegister(src, dst netip.Addr, m *pimRegisterMsg) {
	s, g, ok := ipPacketAddrs(m.Packet)
	if !ok || s.Is6() != p.v6 || !groupOK(g) || p.isSSM(g) || !s.IsValid() || s.IsUnspecified() || s.IsMulticast() {
		return
	}
	p.regRx++
	rp, ok := p.rpFor(g)
	if ok && dst != rp { // a copy from another anycast RP comes to our own address
		peers, own := p.anycastPeers(rp)
		ok = dst == own && slices.Contains(peers, src)
	}
	if !ok || !p.isLocal(rp) || p.isBidir(g) {
		p.sendStop(dst, src, g, s) // not the RP: tell the first-hop router to stop
		return
	}
	if !p.registerOK(s, g) {
		p.sendStop(dst, src, g, s)
		p.refuseRegister(s, g, time.Now())
		return
	}
	peer := p.anycastRegister(rp, src, m) // copies to the other routers with this RP address
	now := time.Now()
	sg := p.getSG(s, g)
	if sg == nil {
		return
	}
	sg.spt = true
	sg.keep = now.Add(p.keepalive())
	if !m.Null {
		sg.data = true
	}
	if !peer {
		sg.regFrom, sg.regTo, sg.regSeen = src, dst, now
	}
	p.derive(now)
	// native traffic already flows, or nobody wants the source: no more Registers. The
	// state stays, so that a receiver that joins later gets the source at once.
	if !peer && (sg.sptBit || len(p.inheritedOlist(sg, now)) == 0) {
		p.sendStop(dst, src, g, s)
	}
	p.recompute()
}

func (p *PIM) sendStop(from, to, g, s netip.Addr) {
	p.sendUni(from, to, encodePIMRegisterStop(g, s))
}

// ---------------------------------------------------------------- status

type MrouteOIF struct {
	Interface string `json:"interface"`
	State     string `json:"state"` // Forward or Pruned
	Uptime    string `json:"uptime"`
	Expires   string `json:"expires,omitempty"`
	Assert    bool   `json:"assert_winner,omitempty"`
}

type MrouteStatus struct {
	Source   string      `json:"source"`
	Group    string      `json:"group"`
	Incoming string      `json:"incoming"`
	Outgoing []string    `json:"outgoing"`
	OIFs     []MrouteOIF `json:"outgoing_detail,omitempty"`
	Flags    string      `json:"flags"`
	Packets  uint64      `json:"packets"`
	RP       string      `json:"rp,omitempty"`
	Upstream string      `json:"upstream,omitempty"`
	Bidir    bool        `json:"bidir,omitempty"` // Incoming is the interface toward the RP, and also outgoing
	Age      string      `json:"age"`
	Expires  string      `json:"expires,omitempty"`
}

func (p *PIM) mrouteStatus(now time.Time) []MrouteStatus {
	var out []MrouteStatus
	vifName := func(v int) string {
		if i := p.byVif[v]; i != nil {
			return i.ifc.Name
		}
		if v == p.regVif {
			return "Register"
		}
		return "?"
	}
	left := func(t time.Time) string {
		if !t.After(now) {
			return ""
		}
		return t.Sub(now).Round(time.Second).String()
	}
	oif := func(i *pimIface, since time.Time, s netip.Addr, g netip.Addr, downs ...*pimDown) MrouteOIF {
		o := MrouteOIF{Interface: i.ifc.Name, State: "Forward", Uptime: now.Sub(since).Round(time.Second).String(), Assert: p.assertMine(i, s, g)}
		for _, d := range downs {
			if d.joined(now) {
				o.Expires = left(d.exp)
			}
		}
		return o
	}
	for g, s := range p.stars {
		m := MrouteStatus{Source: "*", Group: g.String(), Flags: "S", Age: now.Sub(s.created).Round(time.Second).String()}
		if s.rp.IsValid() {
			m.RP = s.rp.String()
		}
		if s.rpf.ifc != nil {
			m.Incoming = s.rpf.ifc.ifc.Name
			if s.rpf.nbr.IsValid() {
				m.Upstream = s.rpf.nbr.String()
			}
		}
		if s.bidir {
			m.Flags, m.Bidir = "B", true
		}
		if p.starWanted(g) {
			m.Flags += "C"
			if !p.sptNever(g) && !s.bidir {
				m.Flags += "J"
			}
		}
		var last time.Time
		for _, d := range s.down {
			if d.exp.After(last) {
				last = d.exp
			}
		}
		m.Expires = left(last)
		for _, i := range p.starOlist(g, now) {
			m.Outgoing = append(m.Outgoing, i.ifc.Name)
			m.OIFs = append(m.OIFs, oif(i, s.oifUp[i], netip.Addr{}, g, s.down[i]))
		}
		if len(m.Outgoing) == 0 {
			m.Flags += "P"
		} else if s.bidir && s.rpf.ifc != nil {
			m.Outgoing = append(m.Outgoing, m.Incoming)
			m.OIFs = append(m.OIFs, MrouteOIF{Interface: m.Incoming, State: "Bidir-Upstream", Uptime: m.Age})
		}
		out = append(out, m)
	}
	for k, sg := range p.sgs {
		e, ok := p.mfc[k]
		m := MrouteStatus{Source: k.S.String(), Group: k.G.String(), Packets: sg.pkts, Age: now.Sub(sg.created).Round(time.Second).String(), Expires: left(sg.keep)}
		star := p.stars[k.G]
		if sg.dense {
			m.Flags += "D"
		}
		if p.isSSM(k.G) {
			m.Flags += "s"
		}
		for _, i := range p.ifaces {
			if i.localSource(k.G, k.S) {
				m.Flags += "C"
				break
			}
		}
		if sg.bidir {
			m.Flags, m.Bidir = "B", true
		} else if !sg.sptBit && star != nil {
			m.Flags += "R"
		}
		if sg.fhr {
			m.Flags += "F"
		}
		if sg.sptBit {
			m.Flags += "T"
		}
		if ok {
			m.Incoming = vifName(e.iif)
			for _, v := range e.oifs {
				m.Outgoing = append(m.Outgoing, vifName(v))
				if i := p.byVif[v]; i != nil {
					var sd *pimDown
					if star != nil {
						sd = star.down[i]
					}
					m.OIFs = append(m.OIFs, oif(i, sg.oifUp[i], k.S, k.G, sg.down[i], sd))
				}
			}
		} else if sg.rpf.ifc != nil {
			m.Incoming = sg.rpf.ifc.ifc.Name
		}
		if len(m.Outgoing) == 0 {
			m.Flags += "P"
		}
		switch r := sg.rpf; {
		case sg.bidir:
			if r.nbr.IsValid() && r.ifc.ifc.Name == m.Incoming {
				m.Upstream = r.nbr.String()
			}
		case !sg.sptBit && star != nil:
			if star.rpf.nbr.IsValid() {
				m.Upstream = star.rpf.nbr.String()
			}
		case r.nbr.IsValid() && !sg.local:
			m.Upstream = r.nbr.String()
		}
		out = append(out, m)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Group != out[b].Group {
			return out[a].Group < out[b].Group
		}
		return out[a].Source < out[b].Source
	})
	return out
}
