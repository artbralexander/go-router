package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Multicast in an EVPN with IGMP and MLD proxy (RFC 9251): a group goes only to the VTEPs
// that have receivers, instead of to all.
//
//   - Every VTEP listens to the reports of its own hosts (mcPort) and announces the groups
//     with one route each (type 6). The IMET route says that it does so; a VTEP without
//     that flag, and one with a multicast router, gets every group.
//   - What the hosts behind an all-active segment say arrives at one VTEP of the segment
//     only. That one tells the others (type 7), and starts a leave that all carry out
//     together (type 8). The designated forwarder announces the groups of the segment.
//   - The groups wanted elsewhere are told to the multicast routers here, on access ports or
//     in this router itself, as reports of one host.
//
// The result is one state per VNI (mcState) that the dataplane brings about: who receives
// which group, and which groups a segment's port has although its hosts reported them at
// another VTEP. All ordinary ports are the kernel's own snooping.
//
// The rule for everything uncertain is to send too much rather than too little: what is not
// known yet (after a start), more groups than the limit, a dataplane that cannot, and a
// daemon that died or stands still all mean flooding as without this feature.
//
// The state has its own lock, which is taken after EVPN.mu and never the other way round.
// Nothing here asks the kernel while holding it: orders go through a lateWriter.

const (
	mcMembership  = 260 * time.Second // a group without a report (RFC 3376 section 8.4)
	mcQueryEvery  = 125 * time.Second
	mcQueryResp   = 10 * time.Second
	mcLastCount   = 2
	mcLastEvery   = time.Second
	mcRouterAge   = 255 * time.Second
	mcLearn       = 35 * time.Second // longer than a round of queries, and than the interval of PIM hellos
	mcOffDelay    = 5 * time.Second  // turned off: until the others flood to this VTEP again
	mcEndedFor    = 2 * time.Second  // the routes of a VTEP that fails go within this time
	mcLinger      = 8 * time.Second  // the joins of a VTEP that disappeared, until its hosts have answered here
	mcLingerResp  = 4 * time.Second
	mcLeaseFor    = 10 * time.Second
	mcRetry       = 10 * time.Second
	mcMaxSources  = 128 // per group and port; with more the filter is given up
	mcLimitDef    = 4096
	mcDelayDef    = 2
	mcRemoteTimes = 4 // the limit of groups of all other VTEPs is this many times that of the own
)

// mcKey is (S,G); an invalid Src is any source, and an invalid Grp too is everything.
type mcKey struct{ Grp, Src netip.Addr }

func (k mcKey) String() string {
	s, g := "*", "*"
	if k.Src.IsValid() {
		s = k.Src.String()
	}
	if k.Grp.IsValid() {
		g = k.Grp.String()
	}
	return "(" + s + "," + g + ")"
}

func mcCompare(a, b mcKey) int {
	if c := a.Grp.Compare(b.Grp); c != 0 {
		return c
	}
	return a.Src.Compare(b.Src)
}

// mcSet is what somebody wants of one group.
type mcSet struct {
	star uint8               // flags of (*,G); 0: only the sources in in
	ex   map[netip.Addr]bool // with star: not these
	in   map[netip.Addr]bool
}

func (s mcSet) empty() bool { return s.star == 0 && len(s.in) == 0 }

func (s mcSet) wants(src netip.Addr) bool { return s.star != 0 && !s.ex[src] || s.in[src] }

// merge is both together: a source is excluded only if nobody wants it.
func (s mcSet) merge(o mcSet) mcSet {
	out := mcSet{star: s.star | o.star, in: map[netip.Addr]bool{}, ex: map[netip.Addr]bool{}}
	maps.Copy(out.in, s.in)
	maps.Copy(out.in, o.in)
	for _, x := range []struct{ a, b mcSet }{{s, o}, {o, s}} {
		for a := range x.a.ex {
			if x.a.star != 0 && (x.b.star == 0 || x.b.ex[a]) && !out.in[a] {
				out.ex[a] = true
			}
		}
	}
	if out.star != 0 {
		clear(out.in) // part of everything
	}
	return out
}

// mcV3Of is the flag of the version with sources, for a family.
func mcV3Of(g netip.Addr) uint8 {
	if g.Is4() {
		return mcV3
	}
	return mcV2
}

// routes are the keys and flags that say what the set says.
func (s mcSet) routes(g netip.Addr, out map[mcKey]uint8) {
	v3 := mcV3Of(g)
	if s.star != 0 {
		out[mcKey{g, netip.Addr{}}] = s.star
	}
	for a := range s.in {
		out[mcKey{g, a}] = v3
	}
	for a := range s.ex {
		out[mcKey{g, a}] = v3 | mcExclude
	}
}

// add takes one route into the set.
func (s *mcSet) add(src netip.Addr, g netip.Addr, flags uint8) {
	v3 := mcV3Of(g)
	switch {
	case !src.IsValid():
		s.star |= flags & (mcV1 | mcV2 | mcV3 | mcExclude)
	case flags&mcExclude != 0:
		if s.ex == nil {
			s.ex = map[netip.Addr]bool{}
		}
		s.ex[src] = true
		s.star |= v3 | mcExclude // everything but this source
	default:
		if s.in == nil {
			s.in = map[netip.Addr]bool{}
		}
		s.in[src] = true
	}
}

type mcSets map[netip.Addr]mcSet

func (m mcSets) merge(g netip.Addr, s mcSet) {
	if !s.empty() {
		m[g] = m[g].merge(s)
	}
}

// ---------------------------------------------------------------- the dataplane

// mcDev names the devices of a VNI.
type mcDev struct {
	VNI           uint32
	Bridge, VXLAN string
	Ports         []string
}

// mcHeard is a message that arrived at a port, or (port "") that this router's own stack
// sent into the VNI.
type mcHeard struct {
	Src netip.Addr
	V6  bool
	PIM bool // a PIM hello; otherwise Msg
	Msg *igmpMsg
}

// mcState is what the dataplane has to do for a VNI.
type mcState struct {
	mcDev
	On bool // false: as if there were no such feature
	// Selective: send groups only where Entries and Rest say. Otherwise flood to every VTEP
	Selective bool
	// Snoop: the bridge keeps groups away from local ports without receivers
	Snoop   bool
	Entries map[mcKey][]netip.Addr // the complete list of receivers; an empty one: nobody
	Rest    [2][]netip.Addr        // of the groups without an entry, IPv4 and IPv6
	Quiet   [2]bool                // no VTEP needs to see the reports and queries of the family
	Joined  map[string][]mcKey     // of the segments' ports, the groups they get, whoever heard the report
	All     []string               // ports that get every group
	// Segs is for a VNI without the feature: the ports of Ethernet segments. The kernel's own
	// snooping must not keep groups from them, because another VTEP may have heard the report.
	Segs []string
}

// mcastDataplane carries out what the engine wants. Apply may take long; it runs outside
// all locks. The others must not wait.
type mcastDataplane interface {
	McListen(d mcDev, heard func(port string, h mcHeard)) (stop func())
	McSend(d mcDev, port string, dst netip.Addr, payload []byte) error
	McApply(st mcState) error
	// McLease moves the time until which groups are sent selectively. After it, and without
	// this process, the dataplane floods.
	McLease(until time.Time) error
	McStop()
}

// ---------------------------------------------------------------- state

type mcVNIPlan struct {
	Routers []string // ports with a multicast router that does not say so itself
	Delay   int      // seconds a BGP route may take between the VTEPs of a segment
	Limit   int      // groups, by (S,G)
}

type mcPlan map[uint32]mcVNIPlan

type mcGroup struct {
	ex   time.Time                // until when somebody wants every source; zero: only those in src
	src  map[netip.Addr]time.Time // until when a source is wanted; zero: excluded
	v2   time.Time                // until when there may be a host that knows no sources
	v3   bool                     // ex is also (or only) from a host that does
	many bool                     // too many sources: all of them
	last mcSet                    // what wants said when the routes were made
}

// mcLeave is a leave under way on a segment.
type mcLeave struct {
	until time.Time
	resp  int  // tenths of a second, as announced
	mine  bool // this VTEP has heard it and asks the hosts
	// the last one of another VTEP; its response time tells one from the next, as in ask
	from  netip.Addr
	fresp int
}

type mcAsk struct {
	key  mcKey
	left int
	next time.Time
}

type mcPort struct {
	name   string // "" is this router itself
	groups map[netip.Addr]*mcGroup
	router [2]time.Time // until when there is a multicast router, per family
	rv2    [2]bool      // the last query heard knows no sources
	leaves map[mcKey]mcLeave
	left   map[netip.Addr]time.Time // segment: until when a join from another VTEP may be older than a leave heard here
	linger map[mcKey]mcLinger7
	ended  []mcEnded // joins of others that went right after a leave
	alone  string    // segment: its VTEPs, when one of them does not have the feature and keeps what it hears
	blind  time.Time // segment: that VTEP is gone; until its hosts have answered here
	asks   []mcAsk
	over   bool      // more groups than the limit
	probe  time.Time // over, but fewer now: the hosts were asked again, this is when they have answered
}

type mcLinger7 struct {
	flags uint8
	until time.Time
}

// mcEnded is a join that another VTEP took back while a leave was fresh.
type mcEnded struct {
	r  mcRoute
	at time.Time
}

// mcSeg is what the engine needs to know of a segment's port.
type mcSeg struct {
	ESI   esiID
	Up    bool
	DF    bool
	Peers string // the other VTEPs: when one goes, what it heard last may not have been announced
}

type mcRemote struct { // an IMET route
	vtep, orig netip.Addr
	igmp, mld  bool
}

type mcRoute struct { // a type 6 or 7 route
	esi   esiID // type 7
	orig  netip.Addr
	key   mcKey
	flags uint8
}

type mcVNI struct {
	mcDev
	rd    routeDist
	exp   []uint64
	imp   map[uint64]bool
	plan  mcVNIPlan
	since time.Time
	off   time.Time // turned off: when it ends
	ports map[string]*mcPort
	segs  map[string]mcSeg
	stop  func()

	imets map[nlri]mcRemote
	smets map[nlri]mcRoute
	syncs map[nlri]mcRoute

	sent    map[nlri]string // the routes announced
	elsew   mcSets          // what the other VTEPs want, as last told to the routers here
	flags   bool            // the IMET route says that this VTEP is a proxy
	applied string          // the state given to the dataplane
	last    mcState
	err     string
	query   time.Time // the next general query
	over    bool
	dirty   bool
	retry   time.Time // after an error
}

type evpnMcast struct {
	e    *EVPN
	dp   mcastDataplane
	log  *slog.Logger
	wake chan struct{}
	imet chan struct{} // the flags of an IMET route changed

	mu     sync.Mutex
	plan   mcPlan
	vnis   map[uint32]*mcVNI
	segs   map[uint32]map[string]mcSeg
	offs   map[uint32]mcOff // VNIs without the feature: what was set there
	writer lateWriter[uint32]
	out    []mcOut // to send when the lock is free
	lease  time.Time
	learn  time.Duration
	still  time.Time // the daemon stood still: no selective sending before

	// toRouter gives a report to the multicast routing of this router
	toRouter func(bridge string, v6 bool, payload []byte)
}

type mcOff struct {
	segs  string
	retry time.Time
}

type mcOut struct {
	d       mcDev
	port    string
	dst     netip.Addr
	payload []byte
}

func newEVPNMcast(e *EVPN) *evpnMcast {
	x := &evpnMcast{e: e, log: slog.With("proto", "evpn"), wake: make(chan struct{}, 1), imet: make(chan struct{}, 1),
		plan: mcPlan{}, vnis: map[uint32]*mcVNI{}, segs: map[uint32]map[string]mcSeg{}, offs: map[uint32]mcOff{}, learn: mcLearn}
	x.dp, _ = e.dp.(mcastDataplane)
	x.writer.after = func(vni uint32, _ bool, err error) {
		x.mu.Lock()
		x.result(vni, err)
		x.mu.Unlock()
	}
	return x
}

func (x *evpnMcast) poke() {
	select {
	case x.wake <- struct{}{}:
	default:
	}
}

// SetMcast gives a running instance the settings of a changed configuration.
func (e *EVPN) SetMcast(p mcPlan) {
	e.mcast.mu.Lock()
	e.mcast.plan = p
	e.mcast.mu.Unlock()
	e.mcast.poke()
}

// proxies tells whether the IMET route of a VNI carries the multicast flags. Caller may hold
// EVPN.mu.
func (x *evpnMcast) proxies(vni uint32) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	v := x.vnis[vni]
	return v != nil && v.flags
}

// setSegs takes the segments' ports, from evpnMH.run with EVPN.mu held.
func (x *evpnMcast) setSegs(segs map[uint32]map[string]mcSeg) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !maps.EqualFunc(x.segs, segs, func(a, b map[string]mcSeg) bool { return maps.Equal(a, b) }) {
		x.segs = segs
		x.poke()
	}
}

// mcSegs is the state of the segments as the multicast engine needs it.
func (m *evpnMH) mcSegs() map[uint32]map[string]mcSeg {
	out := map[uint32]map[string]mcSeg{}
	for _, s := range m.segs {
		for vni, port := range s.Access {
			if out[vni] == nil {
				out[vni] = map[string]mcSeg{}
			}
			out[vni][port] = mcSeg{s.ESI, s.up, s.up && s.df[vni].DF, fmt.Sprint(s.with)}
		}
	}
	return out
}

// ---------------------------------------------------------------- routes of others

// route takes a type 3, 6, 7 or 8 route (best nil: withdrawn), and of an IMET route the VNIs
// that use it. A VNI that starts asks for all of them again.
func (x *evpnMcast) route(n nlri, best *bgpPath, uses []evpnProg) {
	if x.e.mpls != nil || len(n.EVPN) == 0 {
		return
	}
	typ := n.EVPN[0]
	if typ != evpnIMET && !isMcastRoute(typ) {
		return
	}
	var r *evpnRoute
	if best != nil {
		var err error
		if r, err = evpnFromKey(n.EVPN, best.extra); err != nil || r.EthTag != 0 {
			best = nil
		}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, v := range x.vnis {
		if typ == evpnIMET {
			x.imetRoute(v, n, r, best, uses)
			continue
		}
		var got *mcRoute
		if best != nil && r.IP != x.e.vtep && !(best.Attrs.NextHop.IsValid() && best.Attrs.NextHop.Unmap() == x.e.vtep) && v.takes(r, best.Attrs.ExtCommunities) {
			got = &mcRoute{esi: r.ESI, orig: r.IP, key: mcKey{r.Grp, r.Src}, flags: r.mcFlags()}
		}
		switch typ {
		case evpnSMET:
			if mcPut(v.smets, n, got) {
				v.dirty = true
			}
		case evpnJoinSync:
			old, had := v.syncs[n]
			if mcPut(v.syncs, n, got) {
				v.dirty = true
				if had && got == nil {
					x.lostSync(v, old)
				} else if !had {
					x.lateSync(v, *got)
				}
			}
		case evpnLeaveSync:
			if got != nil {
				x.leaveSync(v, got, r.mcRespTime())
			}
		}
	}
	x.poke()
}

func mcPut(m map[nlri]mcRoute, n nlri, got *mcRoute) bool {
	old, had := m[n]
	if got == nil {
		delete(m, n)
		return had
	}
	m[n] = *got
	return !had || old != *got
}

// takes: the route is for the VNI, and is as RFC 9251 wants it; otherwise it counts as
// withdrawn.
func (v *mcVNI) takes(r *evpnRoute, ecs []uint64) bool {
	if r.Grp.IsValid() && !groupOK(r.Grp) || !mcFlagsOK(r.mcFlags(), r.Src, r.Grp) {
		return false
	}
	if r.Type == evpnSMET {
		return slices.ContainsFunc(ecs, func(c uint64) bool { return isRouteTarget(c) && v.imp[c] })
	}
	rt, ok := eviRTFrom(ecs)
	return ok && r.Grp.IsValid() && v.imp[rt] && slices.Contains(ecs, esImportRT(r.ESI))
}

func (x *evpnMcast) imetRoute(v *mcVNI, n nlri, r *evpnRoute, best *bgpPath, uses []evpnProg) {
	old, had := v.imets[n]
	i := slices.IndexFunc(uses, func(p evpnProg) bool { return p.vni == v.VNI })
	if best == nil || i < 0 {
		delete(v.imets, n)
		v.dirty = v.dirty || had
		return
	}
	m := mcRemote{vtep: uses[i].vtep, orig: r.IP}
	m.igmp, m.mld = mcastFlagsFrom(best.Attrs.ExtCommunities)
	v.imets[n] = m
	v.dirty = v.dirty || m != old
}

// lostSync: another VTEP of a segment takes back a join. When that is not the end of a
// leave, the VTEP or its link has failed, and its hosts are asked to report again, here or
// at another one (RFC 9251 section 6.3).
func (x *evpnMcast) lostSync(v *mcVNI, r mcRoute) {
	p := v.segPort(r.esi)
	if p == nil {
		return
	}
	now := x.e.now()
	fresh := func(k mcKey) bool {
		l, ok := p.leaves[k]
		return ok && now.Before(l.until.Add(mcOffDelay))
	}
	if x.segs[v.VNI][p.name].has(r.orig) && (fresh(r.key) || fresh(mcKey{Grp: r.key.Grp})) {
		// The end of the leave, if that VTEP stays. A host may have joined again since, and
		// the VTEP failed: its routes go in any order, so the join is kept until that is clear.
		p.ended = slices.DeleteFunc(p.ended, func(e mcEnded) bool { return now.Sub(e.at) > mcEndedFor })
		p.ended = append(p.ended, mcEnded{r, now})
		return
	}
	p.keep(r, now)
	p.askAll(mcFam(r.key.Grp), now)
}

// keep goes on with a join of a VTEP that failed until the hosts have answered here.
func (p *mcPort) keep(r mcRoute, now time.Time) {
	p.linger[r.key] = mcLinger7{r.flags, now.Add(mcLinger)}
}

// has: that VTEP serves the segment too.
func (s mcSeg) has(a netip.Addr) bool {
	return slices.Contains(strings.Fields(strings.Trim(s.Peers, "[]")), a.String())
}

// lateSync: a join that another VTEP heard before this one heard a leave of the group. The
// leave did not include it, so the hosts are asked again.
func (x *evpnMcast) lateSync(v *mcVNI, r mcRoute) {
	p := v.segPort(r.esi)
	if p == nil || !x.e.now().Before(p.left[r.key.Grp]) {
		return
	}
	if r.flags&mcExclude != 0 && r.key.Src.IsValid() {
		return // what is not wanted cannot be left
	}
	x.ask(v, p, &mcGroup{src: map[netip.Addr]time.Time{}}, r.key.Grp, []netip.Addr{r.key.Src})
}

// askAll starts general queries on a port.
func (p *mcPort) askAll(fam int, now time.Time) {
	for _, a := range p.asks {
		if !a.key.Grp.IsValid() && a.key.Src == mcAnyOf(fam) {
			return // asked already
		}
	}
	p.asks = append(p.asks, mcAsk{mcKey{Src: mcAnyOf(fam)}, mcLastCount, now})
}

// mcAnyOf marks a general query of a family in an mcAsk.
func mcAnyOf(fam int) netip.Addr {
	if fam == 0 {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func mcFam(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// leaveSync: another VTEP of a segment has heard a leave, and asks.
func (x *evpnMcast) leaveSync(v *mcVNI, r *mcRoute, resp int) {
	p := v.segPort(r.esi)
	now := x.e.now()
	if p == nil {
		return
	}
	l, ok := p.leaves[r.key]
	if ok && l.from == r.orig && l.fresp == resp {
		return // the same again
	}
	l.from, l.fresp = r.orig, resp
	until := now.Add(time.Duration(resp) * 100 * time.Millisecond)
	if until.After(l.until) {
		l.until = until
	}
	x.leaving(p, r.key, l)
}

// leaving ends what was heard here by the end of a leave, unless a host reports again.
func (x *evpnMcast) leaving(p *mcPort, k mcKey, l mcLeave) {
	p.leaves[k] = l
	g := p.groups[k.Grp]
	switch {
	case g == nil:
	case k.Src.IsValid():
		if t := g.src[k.Src]; !t.IsZero() && t.After(l.until) {
			g.src[k.Src] = l.until
		}
	default:
		g.end(l.until)
	}
}

func (g *mcGroup) end(at time.Time) {
	if g.ex.After(at) {
		g.ex = at
	}
}

func (v *mcVNI) segPort(esi esiID) *mcPort {
	for name, s := range v.segs {
		if s.ESI == esi && s.Up {
			return v.ports[name]
		}
	}
	return nil
}

// ---------------------------------------------------------------- hosts and routers

func (x *evpnMcast) hear(vni uint32, port string, h mcHeard) {
	x.mu.Lock()
	defer x.mu.Unlock()
	v := x.vnis[vni]
	if v == nil {
		return
	}
	p := v.ports[port]
	if p == nil {
		return
	}
	now := x.e.now()
	fam := 0
	if h.V6 {
		fam = 1
	}
	isRouter := func() {
		if !now.Before(p.router[fam]) {
			x.log.Info("multicast router in a vni", "vni", vni, "port", orStr(port, "this router"), "address", h.Src)
			v.dirty = true
			x.reportAll(v, p, fam)
			x.poke()
		}
		p.router[fam] = now.Add(mcRouterAge)
	}
	if h.PIM {
		isRouter()
		return
	}
	m := h.Msg
	if m == nil {
		return
	}
	switch m.Type {
	case igmpQuery:
		// a proxy such as this one queries without an address
		if h.Src.IsValid() && !h.Src.IsUnspecified() {
			p.rv2[fam] = !m.V3
			isRouter()
			if m.Group.IsUnspecified() {
				x.reportAll(v, p, fam)
			} else if groupOK(m.Group) {
				x.report(v, p, m.Group, v.elsew[m.Group], false)
			}
		}
		return
	case igmpReportV1, igmpReportV2:
		if g := x.group(v, p, m.Group); g != nil {
			g.v2 = now.Add(mcMembership)
			x.record(v, p, g, igmpRecord{Type: igmpIsExclude, Group: m.Group}, false)
		}
	case igmpLeave:
		if groupOK(m.Group) {
			x.record(v, p, p.groups[m.Group], igmpRecord{Type: igmpToInclude, Group: m.Group}, false)
		}
	case igmpReportV3:
		for _, r := range m.Records {
			if !groupOK(r.Group) {
				continue
			}
			g := p.groups[r.Group]
			if r.Type != igmpBlockOld && !(r.Type == igmpToInclude && len(r.Sources) == 0) {
				g = x.group(v, p, r.Group)
			}
			x.record(v, p, g, r, true)
		}
	}
	v.dirty = true
	x.poke()
}

func (x *evpnMcast) group(v *mcVNI, p *mcPort, a netip.Addr) *mcGroup {
	if !groupOK(a) {
		return nil
	}
	g := p.groups[a]
	if g == nil {
		if len(p.groups) >= v.plan.Limit {
			p.probe = time.Time{}
			if !p.over {
				p.over = true
				x.log.Warn("more multicast groups than the limit on a port: it gets every group, and this vtep asks the others for everything",
					"vni", v.VNI, "port", p.name, "limit", v.plan.Limit)
			}
			return nil
		}
		g = &mcGroup{src: map[netip.Addr]time.Time{}}
		p.groups[a] = g
	}
	return g
}

// record is the router side of IGMPv3 and MLDv2 (RFC 3376 section 6.4). g is nil when the
// port has no such group; a leave on a segment matters even then.
func (x *evpnMcast) record(v *mcVNI, p *mcPort, g *mcGroup, r igmpRecord, v3 bool) {
	now := x.e.now()
	full := now.Add(mcMembership)
	_, onSeg := v.segs[p.name]
	if g == nil {
		if onSeg {
			g = &mcGroup{src: map[netip.Addr]time.Time{}} // the state is with another VTEP
		} else {
			return
		}
	}
	list := map[netip.Addr]bool{}
	for _, s := range r.Sources {
		if s.BitLen() == r.Group.BitLen() && !s.IsMulticast() && !s.IsUnspecified() {
			list[s] = true
		}
	}
	excl := now.Before(g.ex)
	want := func(s netip.Addr) bool { t, ok := g.src[s]; return ok && !t.IsZero() }
	if onSeg && (r.Type == igmpToInclude || r.Type == igmpBlockOld) && len(p.left) < v.plan.Limit {
		p.left[r.Group] = now.Add(mcLastCount*mcLastEvery + time.Duration(v.plan.Delay)*time.Second)
	}
	// the sources that hosts want, for a leave: of a segment also those that others heard
	known := func() []netip.Addr {
		m := map[netip.Addr]bool{}
		for s := range g.src {
			m[s] = want(s)
		}
		if onSeg {
			for s := range v.synced(p, r.Group).in {
				m[s] = true
			}
		}
		var out []netip.Addr
		for s, ok := range m {
			if ok {
				out = append(out, s)
			}
		}
		slices.SortFunc(out, netip.Addr.Compare)
		return out
	}
	switch r.Type {
	case igmpIsInclude, igmpAllowNew:
		for s := range list {
			g.src[s] = full
		}
	case igmpIsExclude, igmpToExclude:
		var ask []netip.Addr
		for s := range g.src {
			if !list[s] {
				delete(g.src, s)
			}
		}
		for s := range list {
			t, had := g.src[s]
			switch {
			case !excl && !had:
				g.src[s] = time.Time{}
			case excl && (!had || !t.IsZero()):
				g.src[s] = full // until the others had time to say that they want it
				if had {
					g.src[s] = t
				}
				ask = append(ask, s)
			case !excl:
				ask = append(ask, s)
			}
		}
		g.ex = full
		g.v3 = g.v3 || v3
		if r.Type == igmpToExclude {
			x.ask(v, p, g, r.Group, ask)
		}
	case igmpToInclude:
		for s := range list {
			g.src[s] = full
		}
		var ask []netip.Addr
		for _, s := range known() {
			if !list[s] {
				ask = append(ask, s)
			}
		}
		x.ask(v, p, g, r.Group, ask)
		if excl || onSeg && v.synced(p, r.Group).star != 0 {
			x.ask(v, p, g, r.Group, []netip.Addr{{}})
		}
	case igmpBlockOld:
		var ask []netip.Addr
		for _, s := range known() {
			if list[s] {
				ask = append(ask, s)
			}
		}
		if excl {
			for s := range list {
				if _, had := g.src[s]; !had {
					g.src[s] = g.ex
					ask = append(ask, s)
				}
			}
		}
		x.ask(v, p, g, r.Group, ask)
	default:
		return
	}
	if len(g.src) > mcMaxSources {
		g.many = true
		g.src = map[netip.Addr]time.Time{}
		g.ex, g.v3 = full, true
	}
	if len(r.Sources) > 0 || r.Type != igmpToInclude {
		// heard: whatever was on its way out stays
		for s := range list {
			if r.Type == igmpIsInclude || r.Type == igmpAllowNew || r.Type == igmpToInclude {
				delete(p.linger, mcKey{r.Group, s})
			}
		}
		if r.Type == igmpIsExclude || r.Type == igmpToExclude {
			delete(p.linger, mcKey{Grp: r.Group})
		}
	}
}

// ask starts the last member query for sources of a group, or (one invalid address) for the
// whole group: who still wants it reports in time.
func (x *evpnMcast) ask(v *mcVNI, p *mcPort, g *mcGroup, grp netip.Addr, srcs []netip.Addr) {
	now := x.e.now()
	wait := mcLastCount * mcLastEvery
	seg, onSeg := v.segs[p.name]
	onSeg = onSeg && seg.Up
	if onSeg {
		wait += time.Duration(v.plan.Delay) * time.Second
	}
	for _, s := range srcs {
		k := mcKey{grp, s}
		if onSeg {
			// Also while one is under way: a host may have reported since it began. The route
			// has no number, so another response time, by tenths of a second, makes it a new one.
			l := p.leaves[k]
			resp := int(wait / (100 * time.Millisecond))
			if l.resp >= resp && l.resp < resp+3 {
				resp = l.resp + 1
			}
			l.until, l.resp, l.mine = now.Add(wait), resp, true
			x.leaving(p, k, l)
		} else if s.IsValid() {
			if t := g.src[s]; !t.IsZero() && t.After(now.Add(wait)) {
				g.src[s] = now.Add(wait)
			}
		} else {
			g.end(now.Add(wait))
		}
		if i := slices.IndexFunc(p.asks, func(a mcAsk) bool { return a.key == k }); i >= 0 {
			p.asks[i].left = mcLastCount
		} else {
			p.asks = append(p.asks, mcAsk{k, mcLastCount, now})
		}
	}
}

// wants is what the hosts of a port want of a group, from what was heard here.
func (g *mcGroup) wants(a netip.Addr, now time.Time) mcSet {
	s := mcSet{in: map[netip.Addr]bool{}, ex: map[netip.Addr]bool{}}
	old := now.Before(g.v2)
	if now.Before(g.ex) {
		if old {
			s.star |= mcV3Of(a) >> 1
		}
		if g.v3 || !old {
			s.star |= mcV3Of(a) | mcExclude
		}
	}
	for x, t := range g.src {
		switch {
		case g.many:
		case s.star == 0 && now.Before(t):
			s.in[x] = true
		case s.star != 0 && !old && !now.Before(t):
			s.ex[x] = true
		}
	}
	return s
}

// expire drops what has run out, and reports whether the group is gone.
func (g *mcGroup) expire(now time.Time) bool {
	excl := now.Before(g.ex)
	if !excl {
		g.v3, g.many = false, false
	}
	for s, t := range g.src {
		if !now.Before(t) {
			if excl {
				g.src[s] = time.Time{} // nobody wants it, but nobody needs to say more
			} else {
				delete(g.src, s)
			}
		}
	}
	return !excl && len(g.src) == 0
}

// synced is what the other VTEPs of a port's segment have heard of a group, with what is
// left of those that disappeared.
func (v *mcVNI) synced(p *mcPort, g netip.Addr) mcSet { return v.syncedAll(p)[g] }

func (v *mcVNI) syncedAll(p *mcPort) mcSets {
	out := mcSets{}
	seg, ok := v.segs[p.name]
	if !ok {
		return out
	}
	by := map[netip.Addr]map[netip.Addr]*mcSet{} // VTEP, group
	add := func(o netip.Addr, k mcKey, f uint8) {
		if by[o] == nil {
			by[o] = map[netip.Addr]*mcSet{}
		}
		if by[o][k.Grp] == nil {
			by[o][k.Grp] = &mcSet{}
		}
		by[o][k.Grp].add(k.Src, k.Grp, f)
	}
	for _, r := range v.syncs {
		if r.esi == seg.ESI {
			add(r.orig, r.key, r.flags)
		}
	}
	for k, l := range p.linger {
		add(netip.Addr{}, k, l.flags)
	}
	for _, gs := range by {
		for g, s := range gs {
			out.merge(g, *s)
		}
	}
	return out
}

// ---------------------------------------------------------------- the clock

// tick brings everything in line with the configuration and the time, and returns when to
// look again. Caller holds mu.
func (x *evpnMcast) tick() time.Duration {
	now := x.e.now()
	x.sync(now)
	next := time.Second
	for _, v := range x.sorted() {
		if !v.off.IsZero() && !now.Before(v.off) {
			x.drop(v)
			continue
		}
		if !now.Before(v.query) {
			v.query = now.Add(mcQueryEvery)
			if v.since.Equal(now) || now.Sub(v.since) < mcQueryResp {
				v.query = now.Add(mcQueryResp) // the first may be lost: once more
			}
			for _, p := range v.ports {
				if p.name != "" {
					for fam := range 2 {
						x.sendQuery(v, p, mcKey{Src: mcAnyOf(fam)}, mcQueryResp)
					}
				}
			}
		}
		for _, p := range v.ports {
			if x.portTimers(v, p, now) {
				v.dirty = true
			}
			for _, a := range p.asks {
				next = min(next, max(a.next.Sub(now), 10*time.Millisecond))
			}
			for _, l := range p.leaves {
				if d := l.until.Sub(now); d > 0 {
					next = min(next, max(d, 10*time.Millisecond))
				}
			}
		}
		if f := v.off.IsZero() && now.Sub(v.since) >= x.learn; f != v.flags {
			v.flags, v.dirty = f, true
			select {
			case x.imet <- struct{}{}:
			default:
			}
		}
		if v.dirty || v.err != "" && !now.Before(v.retry) || v.flags && !v.last.Selective {
			x.settle(v, now)
		}
	}
	x.renew(now)
	return next
}

func (x *evpnMcast) sorted() []*mcVNI {
	return slices.SortedFunc(maps.Values(x.vnis), func(a, b *mcVNI) int { return int(a.VNI) - int(b.VNI) })
}

// sync starts and ends VNIs as the configuration wants.
func (x *evpnMcast) sync(now time.Time) {
	for vni, p := range x.plan {
		v := x.vnis[vni]
		if v == nil {
			ev := x.e.vnis[vni] // the map and these fields do not change while the instance runs
			if ev == nil || x.dp == nil {
				continue
			}
			v = &mcVNI{mcDev: mcDev{vni, ev.bridge, ev.vxlan, slices.Clone(ev.ports)}, rd: ev.rd, exp: ev.exportRT, imp: ev.importRT, since: now,
				ports: map[string]*mcPort{}, imets: map[nlri]mcRemote{}, smets: map[nlri]mcRoute{}, syncs: map[nlri]mcRoute{},
				sent: map[nlri]string{}, elsew: mcSets{}, dirty: true}
			for _, name := range append([]string{""}, v.Ports...) {
				v.ports[name] = &mcPort{name: name, groups: map[netip.Addr]*mcGroup{}, leaves: map[mcKey]mcLeave{}, linger: map[mcKey]mcLinger7{}, left: map[netip.Addr]time.Time{}}
			}
			x.vnis[vni] = v
			v.stop = x.dp.McListen(v.mcDev, func(port string, h mcHeard) { x.hear(vni, port, h) })
			x.log.Info("multicast proxy started", "vni", vni)
			go x.e.bgp.ReplayEVPN() // the routes that came before
		}
		if !v.off.IsZero() { // on again before it was off
			v.off, v.since, v.dirty = time.Time{}, now, true
		}
		if fmt.Sprint(v.plan) != fmt.Sprint(p) {
			v.plan, v.dirty = p, true
		}
	}
	for vni := range x.e.vnis {
		if x.vnis[vni] == nil && x.e.mpls == nil && x.dp != nil {
			x.without(vni, now)
		}
	}
	for vni, v := range x.vnis {
		if _, ok := x.plan[vni]; !ok && v.off.IsZero() {
			// The IMET route goes back to "send me everything" first, and only then do the
			// routes that asked for groups go.
			v.off, v.dirty = now.Add(mcOffDelay), true
		}
		if s := x.segs[vni]; !maps.Equal(v.segs, s) {
			for name, seg := range s {
				if p := v.ports[name]; p != nil && !seg.Up && v.segs[name].Up {
					clear(p.groups) // the port-channel is down: the others ask the hosts
					clear(p.leaves)
					clear(p.left)
					p.asks, p.ended = nil, nil
				} else if p != nil && seg.Up && seg.Peers != v.segs[name].Peers {
					for _, e := range p.ended {
						if !seg.has(e.r.orig) && now.Sub(e.at) <= mcEndedFor {
							p.keep(e.r, now)
						}
					}
					p.ended = nil
					p.askAll(0, now)
					p.askAll(1, now)
				}
			}
			v.segs, v.dirty = s, true
		}
	}
}

// without sees to a VNI that does not have the feature: what an earlier run left goes, and the
// ports of segments get every group.
func (x *evpnMcast) without(vni uint32, now time.Time) {
	ports := slices.Sorted(maps.Keys(x.segs[vni]))
	sig := fmt.Sprint(ports, x.segs[vni]) // also when a port returns, perhaps as another device
	if o, ok := x.offs[vni]; ok && o.segs == sig && (o.retry.IsZero() || now.Before(o.retry)) {
		return
	}
	x.offs[vni] = mcOff{segs: sig}
	ev := x.e.vnis[vni]
	st := mcState{mcDev: mcDev{vni, ev.bridge, ev.vxlan, slices.Clone(ev.ports)}, Segs: ports}
	x.result(vni, x.writer.do(vni, true, func() error { return x.dp.McApply(st) }))
}

func (x *evpnMcast) portTimers(v *mcVNI, p *mcPort, now time.Time) (changed bool) {
	for a, g := range p.groups {
		if g.expire(now) {
			delete(p.groups, a)
			changed = true
		} else if w := g.wants(a, now); !mcSetEqual(w, g.last) {
			g.last, changed = w, true
		}
	}
	if p.over && len(p.groups) < v.plan.Limit*9/10 {
		// what was refused is not known: every group until the hosts have said it again
		if p.probe.IsZero() {
			p.probe = now.Add(mcLinger)
			p.askAll(0, now)
			p.askAll(1, now)
		} else if !now.Before(p.probe) {
			p.over, p.probe, changed = false, time.Time{}, true
		}
	}
	for fam, t := range p.router {
		if !t.IsZero() && !now.Before(t) {
			p.router[fam], changed = time.Time{}, true
		}
	}
	for k, l := range p.leaves {
		if !now.Before(l.until) {
			if l.mine {
				l.mine, changed = false, true
				p.leaves[k] = l
			}
			if !now.Before(l.until.Add(mcOffDelay)) {
				delete(p.leaves, k)
			}
		}
	}
	maps.DeleteFunc(p.left, func(_ netip.Addr, t time.Time) bool { return !now.Before(t) })
	for k, l := range p.linger {
		if !now.Before(l.until) {
			delete(p.linger, k)
			changed = true
		}
	}
	if !p.blind.IsZero() && !now.Before(p.blind) {
		p.blind, changed = time.Time{}, true
	}
	keep := p.asks[:0]
	for _, a := range p.asks {
		if !now.Before(a.next) {
			resp := mcLastEvery
			if !a.key.Grp.IsValid() {
				resp = mcLingerResp
			}
			x.sendQuery(v, p, a.key, resp)
			a.left--
			a.next = now.Add(mcLastEvery)
		}
		if a.left > 0 {
			keep = append(keep, a)
		}
	}
	p.asks = keep
	return changed
}

func mcSetEqual(a, b mcSet) bool {
	return a.star == b.star && maps.Equal(a.in, b.in) && maps.Equal(a.ex, b.ex)
}

// renew moves the end of the lease. A daemon that stood still does not go on with what it
// knew: the routes may have changed, and it floods until it has caught up.
func (x *evpnMcast) renew(now time.Time) {
	if x.dp == nil {
		return
	}
	any := false
	for _, v := range x.vnis {
		any = any || v.last.Selective || len(v.last.Joined) > 0
	}
	if !any {
		x.lease = time.Time{}
		return
	}
	if !x.lease.IsZero() && now.After(x.lease) {
		x.log.Warn("multicast proxy: this router stood still, and flooded meanwhile", "late", now.Sub(x.lease).Round(time.Millisecond))
		x.still = now.Add(mcOffDelay)
		x.lease = time.Time{}
	}
	if now.Before(x.still) {
		return
	}
	if end := now.Add(mcLeaseFor); end.Sub(x.lease) >= time.Second/2 {
		if err := x.dp.McLease(end); err != nil {
			x.log.Warn("multicast proxy: the lease cannot be renewed, groups are flooded", "err", err)
			return
		}
		x.lease = end
	}
}

// ---------------------------------------------------------------- settling

// router reports whether a multicast router is behind a port, per family.
func (v *mcVNI) routerOn(p *mcPort, now time.Time) (r [2]bool) {
	for fam := range r {
		r[fam] = now.Before(p.router[fam]) || slices.Contains(v.plan.Routers, p.name) && p.name != ""
	}
	return r
}

// serves: what a port's hosts want is this VTEP's to announce.
func (v *mcVNI) serves(p *mcPort) bool {
	s, ok := v.segs[p.name]
	return !ok || s.Up && s.DF
}

// told reports whether every other VTEP of a segment tells this one what it hears.
func (v *mcVNI) told(s mcSeg) bool {
	peers := v.others()
	for _, a := range strings.Fields(strings.Trim(s.Peers, "[]")) {
		ip, _ := netip.ParseAddr(a)
		if p := peers[ip]; p == nil || !p.proxy[0] || !p.proxy[1] {
			return false
		}
	}
	return true
}

func (x *evpnMcast) settle(v *mcVNI, now time.Time) {
	v.dirty = false
	own, all := mcSets{}, false
	want := map[nlri]mcAdvert{}
	joined := map[string][]mcKey{}
	var every []string
	for _, p := range v.ports {
		seg, onSeg := v.segs[p.name]
		here := mcSets{}
		for a, g := range p.groups {
			here.merge(a, g.wants(a, now))
		}
		r := v.routerOn(p, now)
		// A VTEP of the segment without the feature keeps to itself what it hears.
		mute := onSeg && seg.Up && !v.told(seg)
		if p.alone != "" && p.alone != seg.Peers && !mute && onSeg && seg.Up {
			p.blind = now.Add(mcLinger) // what its hosts want is not known yet
			p.askAll(0, now)
			p.askAll(1, now)
		}
		if p.alone = ""; mute {
			p.alone = seg.Peers
		}
		mute = mute || onSeg && seg.Up && now.Before(p.blind)
		if p.name != "" && (p.over || mute || slices.Contains(v.plan.Routers, p.name) || onSeg && (r[0] || r[1])) {
			every = append(every, p.name)
		}
		if onSeg {
			if seg.Up {
				for g, s := range here {
					x.advertise(v, want, evpnJoinSync, seg.ESI, g, s)
				}
				for k, l := range p.leaves {
					if l.mine && now.Before(l.until) {
						r := &evpnRoute{Type: evpnLeaveSync, RD: v.rd, ESI: seg.ESI, Grp: k.Grp, Src: k.Src, IP: x.e.vtep}
						f := mcV3Of(k.Grp)
						if !k.Src.IsValid() {
							f |= mcExclude
						}
						r.Tail = []byte{0, 0, 0, 0, byte(min(l.resp, 255)), f}
						want[mcKeyOf(r)] = mcAdvert{r, v.syncECs(seg.ESI)}
					}
				}
			}
			for g, s := range v.syncedAll(p) {
				here.merge(g, s)
			}
			ks := map[mcKey]uint8{}
			for g, s := range here {
				s.ex = nil // the host drops what it does not want
				s.routes(g, ks)
			}
			joined[p.name] = slices.SortedFunc(maps.Keys(ks), mcCompare)
			if len(ks) > v.plan.Limit && !slices.Contains(every, p.name) {
				every = append(every, p.name)
				joined[p.name] = nil
			}
		}
		if !v.serves(p) {
			continue
		}
		all = all || r[0] || r[1] || p.over || mute
		for g, s := range here {
			own.merge(g, s)
		}
	}
	if len(own) > v.plan.Limit {
		all = true
	}
	if v.off.IsZero() || now.Before(v.off) {
		n := 0
		for _, g := range slices.SortedFunc(maps.Keys(own), netip.Addr.Compare) {
			if n++; n > v.plan.Limit {
				break
			}
			x.advertise(v, want, evpnSMET, esiID{}, g, own[g])
		}
		if all {
			r := &evpnRoute{Type: evpnSMET, RD: v.rd, IP: x.e.vtep, Tail: []byte{mcV2 | mcV3 | mcExclude}}
			want[mcKeyOf(r)] = mcAdvert{r, v.exp}
		}
	}
	x.announce(v, want)
	x.tellRouters(v, now)
	st := x.state(v, now)
	st.Joined, st.All = joined, every
	slices.Sort(st.All)
	x.apply(v, st)
}

type mcAdvert struct {
	r   *evpnRoute
	ecs []uint64
}

func mcKeyOf(r *evpnRoute) nlri { n, _ := r.nlri(); return n }

func (v *mcVNI) syncECs(esi esiID) []uint64 {
	ecs := []uint64{esImportRT(esi)}
	if len(v.exp) > 0 {
		ecs = append(ecs, eviRT(v.exp[0]))
	}
	return ecs
}

func (x *evpnMcast) advertise(v *mcVNI, want map[nlri]mcAdvert, typ uint8, esi esiID, g netip.Addr, s mcSet) {
	ks := map[mcKey]uint8{}
	s.routes(g, ks)
	for k, f := range ks {
		r := &evpnRoute{Type: typ, RD: v.rd, ESI: esi, Grp: k.Grp, Src: k.Src, IP: x.e.vtep, Tail: []byte{f}}
		ecs := v.exp
		if typ != evpnSMET {
			ecs = v.syncECs(esi)
		}
		want[mcKeyOf(r)] = mcAdvert{r, ecs}
	}
}

// announce brings the routes in line: new ones before the withdrawals.
func (x *evpnMcast) announce(v *mcVNI, want map[nlri]mcAdvert) {
	for n, a := range want {
		sig := string(a.r.Tail)
		if old, ok := v.sent[n]; ok && old == sig {
			continue
		}
		v.sent[n] = sig
		x.e.bgp.SetLocal(n, &pathAttrs{Origin: originIGP, NextHop: x.e.vtep, ExtCommunities: append(slices.Clone(a.ecs), encapVXLAN())}, a.r.mcTailBytes())
	}
	for n := range v.sent {
		if _, ok := want[n]; !ok {
			delete(v.sent, n)
			x.e.bgp.RemoveLocal(n)
		}
	}
}

// others is what each other VTEP wants, by group, and what it is.
func (v *mcVNI) others() (vteps map[netip.Addr]*mcPeer) {
	vteps = map[netip.Addr]*mcPeer{}
	byOrig := map[netip.Addr]*mcPeer{}
	for _, m := range v.imets {
		p := vteps[m.vtep]
		if p == nil {
			p = &mcPeer{sets: map[netip.Addr]*mcSet{}, proxy: [2]bool{true, true}}
			vteps[m.vtep] = p
		}
		p.proxy[0], p.proxy[1] = p.proxy[0] && m.igmp, p.proxy[1] && m.mld
		byOrig[m.orig] = p
	}
	for _, r := range v.smets {
		p := byOrig[r.orig]
		switch {
		case p == nil:
		case !r.key.Grp.IsValid():
			p.all = true
		default:
			s := p.sets[r.key.Grp]
			if s == nil {
				s = &mcSet{}
				p.sets[r.key.Grp] = s
			}
			s.add(r.key.Src, r.key.Grp, r.flags)
			p.n++
		}
	}
	return vteps
}

type mcPeer struct {
	proxy [2]bool
	all   bool
	sets  map[netip.Addr]*mcSet
	n     int
}

// state works out who receives which group.
func (x *evpnMcast) state(v *mcVNI, now time.Time) mcState {
	st := mcState{mcDev: v.mcDev, On: true, Snoop: v.flags, Quiet: [2]bool{true, true}}
	peers := v.others()
	n := 0
	keys := map[netip.Addr]map[netip.Addr]bool{} // group, sources somebody names
	for a, p := range peers {
		n += p.n
		for fam := range 2 {
			if p.all || !p.proxy[fam] {
				st.Rest[fam] = append(st.Rest[fam], a)
			}
			st.Quiet[fam] = st.Quiet[fam] && p.proxy[fam]
		}
		for g, s := range p.sets {
			if keys[g] == nil {
				keys[g] = map[netip.Addr]bool{}
			}
			for _, m := range []map[netip.Addr]bool{s.in, s.ex} {
				for src := range m {
					keys[g][src] = true
				}
			}
		}
	}
	for fam := range 2 {
		slices.SortFunc(st.Rest[fam], netip.Addr.Compare)
	}
	st.Selective = v.flags && v.off.IsZero() && x.e.mh.speaks(v.since) && !now.Before(x.still)
	if over := n > mcRemoteTimes*v.plan.Limit; over != v.over {
		v.over = over
		if over {
			x.log.Warn("the other vteps have more multicast groups than the limit: every group is flooded", "vni", v.VNI, "limit", mcRemoteTimes*v.plan.Limit)
		}
	}
	if v.over {
		st.Selective = false
	}
	if !st.Selective {
		st.Rest, st.Quiet = [2][]netip.Addr{}, [2]bool{}
		return st
	}
	st.Entries = map[mcKey][]netip.Addr{}
	for g, srcs := range keys {
		fam := mcFam(g)
		list := func(src netip.Addr) (out []netip.Addr) {
			for a, p := range peers {
				s := p.sets[g]
				if p.all || !p.proxy[fam] || s != nil && (!src.IsValid() && s.star != 0 || src.IsValid() && s.wants(src)) {
					out = append(out, a)
				}
			}
			slices.SortFunc(out, netip.Addr.Compare)
			return out
		}
		star := list(netip.Addr{})
		if !slices.Equal(star, st.Rest[fam]) {
			st.Entries[mcKey{Grp: g}] = star
		}
		for src := range srcs {
			if l := list(src); !slices.Equal(l, star) {
				st.Entries[mcKey{g, src}] = l
			}
		}
	}
	return st
}

func (st *mcState) sig() string { return fmt.Sprint(*st) }

func (x *evpnMcast) apply(v *mcVNI, st mcState) {
	sig := st.sig()
	if now := x.e.now(); v.applied == sig && (v.err == "" || now.Before(v.retry)) {
		return
	} else {
		v.retry = now.Add(mcRetry)
	}
	v.applied, v.last = sig, st
	x.result(v.VNI, x.writer.do(v.VNI, true, func() error { return x.dp.McApply(st) }))
}

func (x *evpnMcast) result(vni uint32, err error) {
	v := x.vnis[vni]
	if v == nil {
		if err != nil {
			x.log.Warn("multicast in a vni without the proxy: the ports cannot be set, will retry", "vni", vni, "err", err)
			if o, ok := x.offs[vni]; ok {
				o.retry = x.e.now().Add(mcRetry)
				x.offs[vni] = o
			}
		}
		return
	}
	was := v.err
	v.err = ""
	if err != nil {
		v.err = err.Error()
		if v.err != was {
			x.log.Warn("multicast proxy: the dataplane refused the state, will retry", "vni", vni, "err", err)
		}
	}
}

// drop ends a VNI whose feature was turned off.
func (x *evpnMcast) drop(v *mcVNI) {
	x.announce(v, nil)
	if v.stop != nil {
		go v.stop() // it waits for the listeners, which may wait for mu
	}
	delete(x.vnis, v.VNI)
	delete(x.offs, v.VNI)
	x.without(v.VNI, x.e.now())
	x.log.Info("multicast proxy stopped", "vni", v.VNI)
}

// ---------------------------------------------------------------- messages

func (x *evpnMcast) sendQuery(v *mcVNI, p *mcPort, k mcKey, resp time.Duration) {
	if p.name == "" {
		return // this router's own memberships do not run out: it says so when they end
	}
	if s, ok := v.segs[p.name]; ok && !s.Up {
		return
	}
	general := !k.Grp.IsValid()
	var srcs []netip.Addr
	if !general && k.Src.IsValid() {
		srcs = []netip.Addr{k.Src}
	}
	if general && k.Src.Is4() || !general && k.Grp.Is4() {
		dst := allHostsGroup
		if !general {
			dst = k.Grp
		}
		x.send(v, p, dst, encodeIGMPQuery(k.Grp, int(resp/(100*time.Millisecond)), true, mcLastCount, igmpFloatCode(int(mcQueryEvery/time.Second)), srcs))
		return
	}
	dst := allNodesGroup6
	if !general {
		dst = k.Grp
	}
	x.send(v, p, dst, encodeMLDQuery(k.Grp, resp, true, mcLastCount, igmpFloatCode(int(mcQueryEvery/time.Second)), srcs))
}

func (x *evpnMcast) send(v *mcVNI, p *mcPort, dst netip.Addr, payload []byte) {
	if len(x.out) < 4096 {
		x.out = append(x.out, mcOut{v.mcDev, p.name, dst, payload})
	}
}

// tellRouters reports to the multicast routers here what changed at the other VTEPs.
func (x *evpnMcast) tellRouters(v *mcVNI, now time.Time) {
	next := mcSets{}
	for _, p := range v.others() {
		for g, s := range p.sets {
			next.merge(g, *s)
		}
	}
	for _, p := range v.ports {
		r := v.routerOn(p, now)
		if !v.serves(p) || !r[0] && !r[1] {
			continue
		}
		for g, s := range next {
			if r[mcFam(g)] && !mcSetEqual(s, v.elsew[g]) {
				x.report(v, p, g, s, true)
			}
		}
		for g := range v.elsew {
			if _, ok := next[g]; !ok && r[mcFam(g)] {
				x.report(v, p, g, mcSet{}, true)
			}
		}
	}
	v.elsew = next
}

func (x *evpnMcast) reportAll(v *mcVNI, p *mcPort, fam int) {
	for g, s := range v.elsew {
		if mcFam(g) == fam {
			x.report(v, p, g, s, false)
		}
	}
}

// report speaks to a router as one host that wants what the other VTEPs want.
func (x *evpnMcast) report(v *mcVNI, p *mcPort, g netip.Addr, s mcSet, change bool) {
	if !v.serves(p) {
		return
	}
	fam := mcFam(g)
	sorted := func(m map[netip.Addr]bool) []netip.Addr {
		return slices.SortedFunc(maps.Keys(m), netip.Addr.Compare)
	}
	if p.rv2[fam] {
		if s.empty() && !change {
			return
		}
		switch {
		case fam == 0 && s.empty():
			x.send(v, p, allRoutersGroup, encodeIGMPLeave(g))
		case fam == 0:
			x.send(v, p, g, encodeIGMPReportV2(g))
		case s.empty():
			x.send(v, p, allRoutersGroup6, encodeMLDReport(icmp6MLDDone, g))
		default:
			x.send(v, p, g, encodeMLDReport(icmp6MLDReport, g))
		}
		return
	}
	rec := igmpRecord{Type: igmpIsInclude, Group: g, Sources: sorted(s.in)}
	if s.star != 0 {
		rec.Type, rec.Sources = igmpIsExclude, sorted(s.ex)
	}
	if change {
		rec.Type += igmpToInclude - igmpIsInclude
	} else if s.empty() {
		return
	}
	if len(rec.Sources) > 60 && fam == 1 || len(rec.Sources) > 300 { // one packet
		rec.Type, rec.Sources = igmpIsExclude, nil
	}
	if fam == 0 {
		x.send(v, p, igmpV3ReportDest, encodeIGMPReportV3([]igmpRecord{rec}))
	} else {
		x.send(v, p, mldV2ReportDest, encodeMLDReportV2([]igmpRecord{rec}))
	}
}

// ---------------------------------------------------------------- running

func (x *evpnMcast) flush(out []mcOut) {
	for _, o := range out {
		if o.port == "" {
			if x.toRouter != nil {
				x.toRouter(o.d.Bridge, o.dst.Is6(), o.payload)
			}
			continue
		}
		if err := x.dp.McSend(o.d, o.port, o.dst, o.payload); err != nil {
			x.log.Debug("multicast proxy: send", "vni", o.d.VNI, "port", o.port, "to", o.dst, "err", err)
		}
	}
}

// once is one turn of the loop; tests call it with a clock of their own.
func (x *evpnMcast) once() time.Duration {
	x.mu.Lock()
	next := x.tick()
	out := x.out
	x.out = nil
	x.mu.Unlock()
	x.flush(out)
	return next
}

func (x *evpnMcast) loop(ctx context.Context) {
	if x.dp == nil {
		return
	}
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-x.wake:
			time.Sleep(2 * time.Millisecond) // a table that arrives is many routes
		}
		t.Reset(x.once())
	}
}

// halt takes the routes back when the instance stops, and cleans up the VNIs that are not in
// keep. What the dataplane does without this process is right for the others.
func (x *evpnMcast) halt(keep []uint32) {
	x.mu.Lock()
	var stops []func()
	for _, v := range x.vnis {
		x.announce(v, nil)
		if v.stop != nil {
			stops = append(stops, v.stop)
		}
		if !slices.Contains(keep, v.VNI) {
			d := v.mcDev
			x.result(v.VNI, x.writer.do(v.VNI, true, func() error { return x.dp.McApply(mcState{mcDev: d}) }))
		}
	}
	clear(x.vnis)
	x.plan = mcPlan{}
	x.mu.Unlock()
	if x.dp != nil {
		lateDo(func() {
			for _, f := range stops {
				f()
			}
			x.writer.flush()
			x.dp.McStop()
		})
	}
}
