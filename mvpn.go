package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Multicast VPNs with BGP and ingress replication (RFC 6513, 6514, 7988), see docs/mvpn.md.
//
// The multicast VPN stands between the PIM instance of each VRF, to which the core is one
// more interface (pim_core.go), BGP, whose routes take the place of PIM messages between
// PEs (mvpn_msg.go), and the programs that copy packets into labelled ones (mvpn_dp.go).
//
//   - A flow that PIM wants from another PE becomes a Source Tree Join (type 7) to that
//     one PE. All PEs choose it alike: of the VPN routes to the source, that of the PE with
//     the highest address.
//   - The PE of the source announces the flow (type 3), the PEs that want it answer (type
//     4) with a label of their own for this sender, and get a copy each. No other PE does.
//   - A flow is taken from one sender at a time, known by the label. That is what keeps
//     duplicates out while the source moves from one PE to another: both may send then.
//
// Everything is worked out again in pass, from what BGP and PIM last said, and only the
// difference goes out. BGP and PIM call here with their locks held and only leave a
// message; pass calls them with m.mu held.

var (
	mvTick     = time.Second
	mvMoveTick = 100 * time.Millisecond // while a flow moves
	mvMoveMax  = 3 * time.Second        // how long the old sender is kept for a new one to send
	mvIdleFree = time.Minute            // a sender's label outlives its last flow by this
	mvHalfLife = 10 * time.Second       // of a route's penalty
)

const (
	mvPenalty  = 1000 // for a withdrawal
	mvSuppress = 3000 // from here on a withdrawal waits
	mvReuse    = 1500 // until the penalty is down to this
	mvCeiling  = 6000
	mvBurst    = 500 // new routes of a VRF at once
	mvRefill   = 50  // and per second
)

type mvVRFFam struct {
	VRF string
	V6  bool
}

// mvUpstream names the VRF on another PE behind which a source is.
type mvUpstream struct {
	PE  netip.Addr
	Num uint16 // of its VRF Route Import community
	RD  routeDist
	AS  uint32
}

// mvCand is a unicast VPN route of another PE that multicast can follow.
type mvCand struct {
	up  mvUpstream
	rts []uint64
}

// mvUMH finds the upstream PE of a prefix. PIM asks with its own lock held, so this one is
// held for nothing else.
type mvUMH struct {
	mu     sync.RWMutex
	byPfx  map[netip.Prefix]map[routeDist]mvCand
	usable map[netip.Addr]bool // PEs with a path; written by pass
}

func (u *mvUMH) find(p netip.Prefix, imp []uint64) (best mvUpstream, ok bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	for _, c := range u.byPfx[p] {
		if !u.usable[c.up.PE] || !mvShare(c.rts, imp) {
			continue
		}
		if d := c.up.PE.Compare(best.PE); !ok || d > 0 || d == 0 && slices.Compare(c.up.RD[:], best.RD[:]) > 0 {
			best, ok = c.up, true
		}
	}
	return best, ok
}

func mvShare(a, b []uint64) bool {
	return slices.ContainsFunc(a, func(x uint64) bool { return slices.Contains(b, x) })
}

// mvLearned is a route of another PE.
type mvLearned struct {
	r     *mvRoute
	rts   []uint64
	nh    netip.Addr
	leaf  bool // type 3 asks for an answer
	label uint32
	pe    netip.Addr // the tunnel's endpoint; invalid: no ingress replication
}

type mvAdvert struct {
	attrs *pathAttrs
	vrf   string // whose budget it uses
	damp  bool
}

// mvState is what is remembered of an advertised route.
type mvState struct {
	attrs   *pathAttrs // as advertised, nil: withdrawn
	penalty float64
	at      time.Time // the penalty's
	held    bool      // withdrawn, but still advertised
	vrf     string
	damp    bool
}

type mvBucket struct {
	left float64
	at   time.Time
}

type mvLabelKey struct {
	table uint32
	pe    netip.Addr // invalid: the label all PEs share
}

type mvLabel struct {
	label uint32
	used  time.Time
}

type mvCopyKey struct {
	pe    netip.Addr
	label uint32
}

type mvCopy struct {
	id    uint32
	value *pwTxValue
	why   string
	used  bool
}

// mvFlow is a flow taken from the core.
type mvFlow struct {
	up    mvUpstream // the PE we want it from
	from  mvUpstream // the one we take it from: another one while the flow moves
	take  uint32     // the sender in the filter
	since time.Time
	moved time.Time // when the move began; zero: none
	base  uint64    // packets of other senders at that time
	leaf  bool      // answered with a type 4 route
}

type mvBox struct {
	mu sync.Mutex
	d  *pimCoreDemand
}

// mvFam is one address family of a VRF that runs.
type mvFam struct {
	v6    bool
	plan  mvFamPlan
	pim   *PIM
	box   *mvBox
	view  *pimCoreView
	gen   uint64
	flows map[sgKey]*mvFlow
	sends map[sgKey][]uint32
	notes []string
	noRP  bool
	full  map[string]int // what a limit refused
	pes   []netip.Addr
	in    int // joins of other PEs
}

type mvVRF struct {
	plan    mvVRFPlan
	fam     [2]*mvFam
	ifindex int
	dev     mvDevPlan
}

type mvpn struct {
	mu        sync.Mutex
	log       *slog.Logger
	bgp       *BGP
	dp        mvDataplane
	labels    labelOwnerView
	transport func(netip.Addr) []PathNH
	subscribe func() (<-chan struct{}, func())
	core      func() []string
	coreMTU   func([]string) int
	pims      func() map[string]*PIM
	sysNote   func() string // what the kernel's settings stand in the way of
	vrfComms  func(map[mvVRFFam][]uint64)

	plan    *mvPlan
	vrfs    map[string]*mvVRF
	umh     mvUMH
	umhGen  uint64
	peRef   map[netip.Addr]int // how many of its routes umh has
	routes  map[nlri]*mvLearned
	state   map[nlri]*mvState
	buckets map[string]*mvBucket
	lbl     map[mvLabelKey]*mvLabel
	copies  map[mvCopyKey]*mvCopy
	paths   map[netip.Addr]evPath
	sender  map[netip.Addr]uint32
	nextID  uint32
	coreSet []string
	mtu     int
	sys     string // sysNote, in this pass
	errs    map[string]string
	said    map[string]bool
	rtc     map[uint64]bool
	wait    bool // something needs a look before the next tick
	stopped bool

	qmu   sync.Mutex
	queue []mvEvent
	sig   chan struct{}
}

type mvEvent struct {
	n nlri
	l *mvLearned
	c *mvCand
}

func newMVPN(p *mvPlan, b *BGP, dp mvDataplane, labels labelOwnerView) *mvpn {
	return &mvpn{log: slog.With("proto", "mvpn"), bgp: b, dp: dp, labels: labels, plan: p,
		transport: func(netip.Addr) []PathNH { return nil }, core: func() []string { return nil },
		coreMTU: func([]string) int { return 1500 }, pims: func() map[string]*PIM { return nil }, sysNote: func() string { return "" },
		vrfComms: func(map[mvVRFFam][]uint64) {},
		vrfs:     map[string]*mvVRF{}, umh: mvUMH{byPfx: map[netip.Prefix]map[routeDist]mvCand{}, usable: map[netip.Addr]bool{}},
		routes: map[nlri]*mvLearned{}, state: map[nlri]*mvState{}, buckets: map[string]*mvBucket{},
		lbl: map[mvLabelKey]*mvLabel{}, copies: map[mvCopyKey]*mvCopy{}, sender: map[netip.Addr]uint32{},
		peRef: map[netip.Addr]int{}, errs: map[string]string{}, said: map[string]bool{}, sig: make(chan struct{}, 1)}
}

// mvStrip removes the communities of multicast VPNs from a route that a customer sent: only
// the PE says where its sources are.
func mvStrip(a *pathAttrs) {
	a.ExtCommunities = slices.DeleteFunc(a.ExtCommunities, func(c uint64) bool { return mvExtCommText(c) != "" })
}

// ---------------------------------------------------------------- hooks

// onRoute is BGP's hook, called with its lock held.
func (m *mvpn) onRoute(n nlri, best *bgpPath) {
	if !isMVPN(n.Fam) && !isVPN(n.Fam) {
		return
	}
	e := mvEvent{n: n}
	if best != nil && best.src != nil {
		a := best.Attrs
		if isVPN(n.Fam) {
			if pe, num, ok := mvImportOf(a.ExtCommunities); ok {
				up := mvUpstream{PE: pe, Num: num, RD: n.RD, AS: m.bgp.cfg.ASN}
				if as, ok := mvSourceASOf(a.ExtCommunities); ok {
					up.AS = as
				}
				e.c = &mvCand{up, rtsOf(a.ExtCommunities)}
			}
		} else if r, err := decodeMVPNKey(n.Fam, n.EVPN); err == nil {
			e.l = &mvLearned{r: r, rts: rtsOf(a.ExtCommunities), nh: a.NextHop.Unmap()}
			if leaf, label, pe, ok := mvTunnel(a.PMSI); ok {
				e.l.leaf, e.l.label, e.l.pe = leaf, label, pe
			}
		}
	}
	m.qmu.Lock()
	m.queue = append(m.queue, e)
	m.qmu.Unlock()
	m.wake()
}

func (m *mvpn) wake() {
	select {
	case m.sig <- struct{}{}:
	default:
	}
}

// attach hooks the multicast VPN to BGP and gives it the routes there are.
func (m *mvpn) attach() {
	b := m.bgp
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onMVPN = m.onRoute
	for n, d := range b.dests {
		if d.best != nil {
			m.onRoute(n, d.best)
		}
	}
}

func (m *mvpn) Run(ctx context.Context) error {
	var rib <-chan struct{}
	if m.subscribe != nil {
		ch, stop := m.subscribe()
		defer stop()
		rib = ch
	}
	tick := time.NewTicker(mvTick)
	defer tick.Stop()
	soon := time.NewTimer(0)
	defer soon.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-m.sig:
		case <-rib:
		case <-tick.C:
		case <-soon.C:
		}
		if m.pass(time.Now()) {
			soon.Reset(mvMoveTick)
		}
	}
}

// SetPlan follows the configuration.
func (m *mvpn) SetPlan(p *mvPlan) {
	m.mu.Lock()
	m.plan = p
	m.mu.Unlock()
	m.pass(time.Now())
}

// ---------------------------------------------------------------- pass

func (m *mvpn) note(what string, err error) bool {
	if err == nil {
		if m.errs[what] != "" {
			m.log.Info("recovered", "what", what)
			delete(m.errs, what)
		}
		return true
	}
	if m.errs[what] != err.Error() {
		m.log.Warn(what, "err", err)
		m.errs[what] = err.Error()
	}
	return false
}

// once logs something that is not an error, until it is over.
func (m *mvpn) once(key string, on bool, msg string, args ...any) {
	if !on {
		delete(m.said, key)
	} else if !m.said[key] {
		m.said[key] = true
		m.log.Warn(msg, args...)
	}
}

// take reads what BGP said since the last pass.
func (m *mvpn) take() {
	m.qmu.Lock()
	q := m.queue
	m.queue = nil
	m.qmu.Unlock()
	if len(q) == 0 {
		return
	}
	m.umh.mu.Lock()
	defer m.umh.mu.Unlock()
	for _, e := range q {
		if !isVPN(e.n.Fam) {
			if e.l != nil {
				m.routes[e.n] = e.l
			} else {
				delete(m.routes, e.n)
			}
			continue
		}
		x := m.umh.byPfx[e.n.Prefix]
		old, had := x[e.n.RD]
		if !had && e.c == nil {
			continue
		}
		if had {
			if m.peRef[old.up.PE]--; m.peRef[old.up.PE] == 0 {
				delete(m.peRef, old.up.PE)
			}
		}
		m.umhGen++
		if e.c == nil {
			if delete(x, e.n.RD); len(x) == 0 {
				delete(m.umh.byPfx, e.n.Prefix)
			}
			continue
		}
		if x == nil {
			x = map[routeDist]mvCand{}
			m.umh.byPfx[e.n.Prefix] = x
		}
		x[e.n.RD] = *e.c
		m.peRef[e.c.up.PE]++
	}
}

// path is the way to a PE now, remembered for the pass.
func (m *mvpn) path(pe netip.Addr) evPath {
	if p, ok := m.paths[pe]; ok {
		return p
	}
	p := evPath{why: "no labelled path to the PE"}
	for _, h := range m.transport(pe) {
		if h.Ifindex == 0 || !h.Addr.Is4() {
			continue
		}
		if len(h.Labels) > mvMaxTransport {
			p.why = fmt.Sprintf("the path to the PE has %d labels, at most %d are possible", len(h.Labels), mvMaxTransport)
			continue
		}
		p = evPath{out: h.Ifindex, via: h.Addr, push: h.Labels}
		break
	}
	m.paths[pe] = p
	return p
}

// mvMaxTransport leaves room for the label of the VPN.
const mvMaxTransport = 3

// syncPaths follows the routing table: the copies' encapsulation, and which PEs can be
// upstream at all.
func (m *mvpn) syncPaths() {
	m.paths = map[netip.Addr]evPath{}
	usable := map[netip.Addr]bool{}
	for pe := range m.peRef {
		if pe != m.plan.PE && m.path(pe).why == "" {
			usable[pe] = true
		}
	}
	if !maps.Equal(usable, m.umh.usable) {
		m.umh.mu.Lock()
		m.umh.usable = usable
		m.umh.mu.Unlock()
		m.umhGen++
	}
	for k, c := range m.copies {
		m.resolve(k, c)
	}
}

func (m *mvpn) resolve(k mvCopyKey, c *mvCopy) {
	var v *pwTxValue
	p := m.path(k.pe)
	if c.why = p.why; p.why == "" {
		x := p.encap(false, k.label)
		v = &x
	}
	if (v == nil) == (c.value == nil) && (v == nil || pwTxEqual(*v, *c.value)) {
		return
	}
	if m.note("copy to "+k.pe.String(), m.dp.SetCopy(c.id, v)) {
		c.value = v
	}
}

// pass brings everything in line; it reports whether it should run again soon.
func (m *mvpn) pass(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped || m.plan == nil {
		return false
	}
	m.wait, m.sys = false, m.sysNote()
	m.take()
	m.syncPaths()
	if c := m.core(); !slices.Equal(c, m.coreSet) || m.errs["core interfaces"] != "" {
		m.coreSet = slices.Clone(c)
		m.note("core interfaces", m.dp.SetCore(c))
	}
	m.mtu = max(m.coreMTU(m.coreSet)-4*(mvMaxTransport+1), 1280)
	want := map[nlri]*mvAdvert{}
	for _, c := range m.copies {
		c.used = false
	}
	keep, comms, rtc := map[string]bool{}, map[mvVRFFam][]uint64{}, map[uint64]bool{mvRouteTarget(m.plan.PE, 0): true}
	pims := m.pims()
	for _, p := range m.plan.VRFs {
		keep[p.Name] = true
		v := m.vrfs[p.Name]
		if v != nil && v.plan.Table != p.Table {
			m.dropVRF(v)
			v = nil
		}
		if v == nil {
			v = &mvVRF{}
			m.vrfs[p.Name] = v
		}
		v.plan = p
		rtc[mvRouteTarget(m.plan.PE, p.Num)] = true
		for i, fp := range p.Fam {
			if fp != nil {
				comms[mvVRFFam{p.Name, i == 1}] = []uint64{mvImportEC(m.plan.PE, p.Num), mvSourceASEC(m.plan.ASN)}
			}
		}
		if !m.syncDevice(v) {
			continue
		}
		for i, fp := range p.Fam {
			f := v.fam[i]
			if fp == nil {
				if f != nil {
					m.dropFam(v, f)
					v.fam[i] = nil
				}
				continue
			}
			if f == nil {
				f = &mvFam{v6: i == 1, flows: map[sgKey]*mvFlow{}, sends: map[sgKey][]uint32{}}
				v.fam[i] = f
			}
			f.plan = *fp
			m.syncFam(v, f, pims[pimKey(i == 1, p.Name)], want, now)
		}
	}
	for name, v := range m.vrfs {
		if !keep[name] {
			m.dropVRF(v)
			delete(m.vrfs, name)
		}
	}
	m.syncRTC(rtc)
	m.vrfComms(comms)
	m.advertise(want, now)
	for k, c := range m.copies {
		if !c.used {
			_ = m.dp.SetCopy(c.id, nil)
			delete(m.copies, k)
		}
	}
	for k, l := range m.lbl {
		if k.pe.IsValid() && now.Sub(l.used) > mvIdleFree {
			m.dropLabel(k)
		}
	}
	return m.wait
}

func (m *mvpn) syncDevice(v *mvVRF) bool {
	p := mvDevPlan{Table: v.plan.Table, VRF: v.plan.Name, MTU: m.mtu}
	what := "vrf " + p.VRF
	if v.dev == p && v.ifindex != 0 && m.errs[what] == "" && m.dp.VRFReady(p) {
		return true
	}
	i, err := m.dp.SetVRF(p)
	if !m.note(what, err) {
		return false
	}
	if i != v.ifindex { // a new pair: nothing is in its tables
		for _, f := range v.fam {
			if f != nil {
				m.forgetFlows(v, f)
			}
		}
		for k := range m.lbl {
			if k.table == p.Table {
				m.dropLabel(k)
			}
		}
	}
	v.dev, v.ifindex = p, i
	return true
}

func (m *mvpn) syncRTC(rtc map[uint64]bool) {
	add, del := map[uint64]bool{}, map[uint64]bool{}
	for rt := range rtc {
		if !m.rtc[rt] {
			add[rt] = true
		}
	}
	for rt := range m.rtc {
		if !rtc[rt] {
			del[rt] = true
		}
	}
	if len(add) > 0 {
		m.bgp.rtcVRF(add, 1)
	}
	if len(del) > 0 {
		m.bgp.rtcVRF(del, -1)
	}
	m.rtc = rtc
}

// labelFor is the label by which a VRF knows a sender; pe invalid: any.
func (m *mvpn) labelFor(table uint32, pe netip.Addr, now time.Time) uint32 {
	k := mvLabelKey{table, pe}
	if l := m.lbl[k]; l != nil {
		l.used = now
		return l.label
	}
	label, ok := m.labels.Alloc()
	if !ok {
		m.note("labels", fmt.Errorf("the MPLS label range is used up"))
		return 0
	}
	m.note("labels", nil)
	from := uint32(mvAnySender)
	if pe.IsValid() {
		from = m.senderID(pe)
	}
	if !m.note("receive labels", m.dp.SetLabel(label, table, from)) {
		m.labels.Free(label)
		return 0
	}
	m.lbl[k] = &mvLabel{label, now}
	return label
}

func (m *mvpn) dropLabel(k mvLabelKey) {
	m.dp.DelLabel(m.lbl[k].label)
	m.labels.Free(m.lbl[k].label)
	delete(m.lbl, k)
}

func (m *mvpn) senderID(pe netip.Addr) uint32 {
	if m.sender[pe] == 0 {
		m.sender[pe] = uint32(len(m.sender) + 1)
	}
	return m.sender[pe]
}

// copyFor is the number of the copy to one PE.
func (m *mvpn) copyFor(pe netip.Addr, label uint32) uint32 {
	k := mvCopyKey{pe, label}
	c := m.copies[k]
	if c == nil {
		m.nextID++
		c = &mvCopy{id: m.nextID}
		m.copies[k] = c
		m.resolve(k, c)
	}
	c.used = true
	return c.id
}

// ---------------------------------------------------------------- one address family

// mvFirst picks at most n of list, first those that were in before: a limit must not make
// flows take turns.
func mvFirst(list []sgKey, n int, had func(sgKey) bool) (in map[sgKey]bool, out int) {
	if len(list) > n {
		slices.SortFunc(list, func(a, b sgKey) int {
			return cmp.Or(cmp.Compare(b2i(had(b)), b2i(had(a))), a.G.Compare(b.G), a.S.Compare(b.S))
		})
		list, out = list[:n], len(list)-n
	}
	in = make(map[sgKey]bool, len(list))
	for _, k := range list {
		in[k] = true
	}
	return in, out
}

func (m *mvpn) syncFam(v *mvVRF, f *mvFam, p *PIM, want map[nlri]*mvAdvert, now time.Time) {
	f.notes, f.full = nil, map[string]int{}
	if m.sys != "" && !f.v6 {
		f.notes = append(f.notes, m.sys)
	}
	pl, fam := &v.plan, mvFamily(f.v6)
	attrs := func(rts ...uint64) *pathAttrs {
		return &pathAttrs{Origin: originIGP, NextHop: m.plan.PE, ExtCommunities: rts}
	}
	put := func(r *mvRoute, a *pathAttrs, damp bool) {
		want[r.nlri(f.v6)] = &mvAdvert{a, pl.Name, damp}
	}

	// this PE is one of the VPN's, also without PIM: the others show it
	any := m.labelFor(pl.Table, netip.Addr{}, now)
	if any != 0 {
		a := attrs(pl.Exp...)
		a.PMSI = mvPMSI(false, any, m.plan.PE)
		put(&mvRoute{Type: mvIntraASI, RD: pl.RD, Origin: m.plan.PE}, a, false)
	}

	// what the others say
	var joins, active []sgKey
	joinRT := mvRouteTarget(m.plan.PE, pl.Num)
	flows := map[mvFlowID]bool{} // S-PMSI routes that ask for an answer
	leaves := map[string][]*mvLearned{}
	pes := map[netip.Addr]bool{}
	for n, l := range m.routes {
		if n.Fam != fam {
			continue
		}
		k := sgKey{l.r.S, l.r.G}
		switch l.r.Type {
		case mvSourceC:
			if l.r.RD == pl.RD && slices.Contains(l.rts, joinRT) {
				joins = append(joins, k)
			}
		case mvLeaf:
			if l.pe.IsValid() && l.label != 0 && l.r.RD == pl.RD && slices.Contains(l.rts, mvRouteTarget(m.plan.PE, 0)) {
				leaves[l.r.Key] = append(leaves[l.r.Key], l)
			}
		default:
			if l.r.Origin == m.plan.PE || !mvShare(l.rts, pl.Imp) {
				continue
			}
			switch l.r.Type {
			case mvIntraASI:
				pes[l.r.Origin] = true
			case mvSource:
				active = append(active, k)
			case mvSPMSI:
				if l.leaf {
					flows[mvFlowID{l.r.Origin, l.r.RD, k}] = true
				}
			}
		}
	}
	f.pes = slices.SortedFunc(maps.Keys(pes), netip.Addr.Compare)
	old := f.view
	if old == nil {
		old = &pimCoreView{}
	}
	view := &pimCoreView{Name: mvInnerName(pl.Table), Ifindex: v.ifindex}
	view.Joins, f.full["joins of other PEs"] = mvFirst(joins, f.plan.Joins, func(k sgKey) bool { return old.Joins[k] })
	view.Active, f.full["active sources of other PEs"] = mvFirst(slices.CompactFunc(sortedFlows(active), func(a, b sgKey) bool { return a == b }),
		f.plan.Sources, func(k sgKey) bool { return old.Active[k] })
	f.in = len(view.Joins)
	imp := slices.Clone(pl.Imp)
	view.Upstream = func(p netip.Prefix) (mvUpstream, bool) { return m.umh.find(p, imp) }

	m.attachPIM(v, f, p, view)
	d := &pimCoreDemand{}
	if f.pim == nil {
		f.notes = append(f.notes, "multicast routing does not run in the VRF")
	} else {
		f.box.mu.Lock()
		if f.box.d != nil {
			d = f.box.d
		}
		f.box.mu.Unlock()
	}
	f.noRP = d.NoRP
	m.once("norp "+pl.Name+" "+afiName(f.v6), d.NoRP, "sparse mode groups of the VRF have no rendezvous point on this PE, and it has no msdp peer: the core has source trees only, so receivers behind other PEs get a source only when some PE is its rendezvous point or learns it by msdp", "vrf", pl.Name, "family", afiName(f.v6))

	m.root(v, f, view, leaves, attrs, put)

	// flows from the core
	wanted, refused := mvFirst(slices.Collect(maps.Keys(d.Want)), f.plan.Joins, func(k sgKey) bool { return f.flows[k] != nil })
	f.full["joins"] = refused
	for k, fl := range f.flows {
		if !wanted[k] {
			m.note("receive filter", m.dp.SetTake(pl.Table, k, nil))
			m.log.Debug("flow left", "vrf", pl.Name, "src", k.S, "group", k.G, "pe", fl.from.PE)
			delete(f.flows, k)
		}
	}
	for k := range wanted {
		up := d.Want[k]
		fl := f.flows[k]
		if fl == nil {
			fl = &mvFlow{up: up, from: up, since: now}
			f.flows[k] = fl
			m.log.Debug("flow joined", "vrf", pl.Name, "src", k.S, "group", k.G, "pe", up.PE)
		}
		m.follow(v, f, k, fl, up, flows, now)
		// the answers, and the joins: to both senders while the flow moves
		fl.leaf = false
		for _, u := range []mvUpstream{fl.up, fl.from} {
			put(&mvRoute{Type: mvSourceC, RD: u.RD, AS: u.AS, S: k.S, G: k.G}, attrs(mvRouteTarget(u.PE, u.Num)), true)
			if !flows[mvFlowID{u.PE, u.RD, k}] {
				continue
			}
			if l := m.labelFor(pl.Table, u.PE, now); l != 0 {
				a := attrs(mvRouteTarget(u.PE, 0))
				a.PMSI = mvPMSI(false, l, m.plan.PE)
				in := &mvRoute{Type: mvSPMSI, RD: u.RD, S: k.S, G: k.G, Origin: u.PE}
				put(&mvRoute{Type: mvLeaf, Key: in.nlri(f.v6).EVPN, Origin: m.plan.PE}, a, true)
				fl.leaf = fl.leaf || u == fl.from
			}
		}
	}

	srcs, refused := mvFirst(slices.Collect(maps.Keys(d.Active)), f.plan.Sources, func(k sgKey) bool {
		s := m.state[(&mvRoute{Type: mvSource, RD: pl.RD, S: k.S, G: k.G}).nlri(f.v6)]
		return s != nil && s.attrs != nil
	})
	f.full["active sources"] = refused
	for k := range srcs {
		put(&mvRoute{Type: mvSource, RD: pl.RD, S: k.S, G: k.G}, attrs(pl.Exp...), true)
	}
	for _, what := range slices.Sorted(maps.Keys(f.full)) {
		n := f.full[what]
		m.once("full "+pl.Name+afiName(f.v6)+what, n > 0, "limit reached (mdt limit)", "vrf", pl.Name, "family", afiName(f.v6), "what", what, "refused", n)
		if n > 0 {
			f.notes = append(f.notes, fmt.Sprintf("%d %s refused by the limit", n, what))
		}
	}
}

type mvFlowID struct {
	pe netip.Addr
	rd routeDist
	k  sgKey
}

func sortedFlows(l []sgKey) []sgKey {
	slices.SortFunc(l, func(a, b sgKey) int { return cmp.Or(a.G.Compare(b.G), a.S.Compare(b.S)) })
	return l
}

// attachPIM gives the PIM instance what changed.
func (m *mvpn) attachPIM(v *mvVRF, f *mvFam, p *PIM, view *pimCoreView) {
	if p != f.pim {
		f.pim, f.view, f.box = p, nil, nil
	}
	if p == nil {
		return
	}
	if o := f.view; o != nil && f.gen == m.umhGen && o.Ifindex == view.Ifindex && maps.Equal(o.Joins, view.Joins) && maps.Equal(o.Active, view.Active) && p.HasCore(view.Ifindex) {
		return
	}
	if f.box == nil {
		f.box = &mvBox{}
	}
	box := f.box
	p.SetCore(view, func(d *pimCoreDemand) {
		box.mu.Lock()
		box.d = d
		box.mu.Unlock()
		m.wake()
	})
	f.view, f.gen = view, m.umhGen
}

// root announces the flows that other PEs want from here, and sends to those that answered.
func (m *mvpn) root(v *mvVRF, f *mvFam, view *pimCoreView, leaves map[string][]*mvLearned, attrs func(...uint64) *pathAttrs, put func(*mvRoute, *pathAttrs, bool)) {
	pl := &v.plan
	for k := range f.sends {
		if !view.Joins[k] {
			m.note("send list", m.dp.SetSend(pl.Table, k, nil))
			delete(f.sends, k)
		}
	}
	for k := range view.Joins {
		r := &mvRoute{Type: mvSPMSI, RD: pl.RD, S: k.S, G: k.G, Origin: m.plan.PE}
		a := attrs(pl.Exp...)
		a.PMSI = mvPMSI(true, 0, m.plan.PE)
		put(r, a, false)
		// one copy per PE, whatever it sends
		to := map[netip.Addr]uint32{}
		for _, l := range leaves[r.nlri(f.v6).EVPN] {
			to[l.r.Origin] = m.copyFor(l.pe, l.label)
		}
		ids := slices.Sorted(maps.Values(to))
		if len(ids) > mvMaxCopies {
			f.full["receivers of one flow"] += len(ids) - mvMaxCopies
			ids = ids[:mvMaxCopies]
		}
		if s, ok := f.sends[k]; (!ok || !slices.Equal(s, ids)) && m.note("send list", m.dp.SetSend(pl.Table, k, append([]uint32{}, ids...))) {
			f.sends[k] = ids
		}
	}
}

// follow moves a flow to the PE that is upstream now. The old sender is kept until packets
// of the new one arrive, but never both: what the filter lets in has one sender.
func (m *mvpn) follow(v *mvVRF, f *mvFam, k sgKey, fl *mvFlow, up mvUpstream, flows map[mvFlowID]bool, now time.Time) {
	table := v.plan.Table
	from := func(u mvUpstream) uint32 {
		if flows[mvFlowID{u.PE, u.RD, k}] {
			return m.senderID(u.PE)
		}
		return mvAnySender // a PE that sends to all
	}
	if up == fl.from {
		fl.moved = time.Time{}
	} else if up != fl.up || fl.moved.IsZero() {
		fl.moved, fl.base = now, m.dp.FlowCounters(table, k).WrongPE
	}
	fl.up = up
	if !fl.moved.IsZero() {
		c := m.dp.FlowCounters(table, k)
		switch {
		case m.path(fl.from.PE).why != "", !flows[mvFlowID{fl.from.PE, fl.from.RD, k}], // the old one is gone
			from(up) != mvAnySender && c.WrongPE > fl.base, now.Sub(fl.moved) >= mvMoveMax:
			m.log.Info("flow moved", "vrf", v.plan.Name, "src", k.S, "group", k.G, "pe", up.PE, "was", fl.from.PE)
			fl.from, fl.moved = up, time.Time{}
		default:
			m.wait = true
		}
	}
	if t := from(fl.from); t != fl.take && m.note("receive filter", m.dp.SetTake(table, k, &mvTake{From: t})) {
		fl.take = t
	}
}

func (m *mvpn) forgetFlows(v *mvVRF, f *mvFam) {
	for k := range f.flows {
		_ = m.dp.SetTake(v.plan.Table, k, nil)
	}
	for k := range f.sends {
		_ = m.dp.SetSend(v.plan.Table, k, nil)
	}
	f.flows, f.sends = map[sgKey]*mvFlow{}, map[sgKey][]uint32{}
}

func (m *mvpn) dropFam(v *mvVRF, f *mvFam) {
	if f.pim != nil {
		f.pim.SetCore(nil, nil)
	}
	m.forgetFlows(v, f)
}

func (m *mvpn) dropVRF(v *mvVRF) {
	for i, f := range v.fam {
		if f != nil {
			m.dropFam(v, f)
			v.fam[i] = nil
		}
	}
	for k := range m.lbl {
		if k.table == v.plan.Table {
			m.dropLabel(k)
		}
	}
	m.note("vrf "+v.plan.Name, m.dp.DelVRF(v.plan.Table))
}

// ---------------------------------------------------------------- advertising

func (s *mvState) decay(now time.Time) {
	if s.penalty > 0 {
		s.penalty *= math.Exp2(-float64(now.Sub(s.at)) / float64(mvHalfLife))
	}
	s.at = now
}

// advertise sends the difference between want and what BGP has. Customers cause the joins,
// answers and active sources, so what they can cause in the core's BGP is bounded: a VRF's
// new routes per second, all of them together, and a route that comes and goes stays.
func (m *mvpn) advertise(want map[nlri]*mvAdvert, now time.Time) {
	total := 0
	for n, s := range m.state {
		s.decay(now)
		if want[n] == nil && s.attrs != nil {
			first := !s.held
			if first && s.damp {
				s.penalty = min(s.penalty+mvPenalty, mvCeiling)
			}
			s.held = s.damp && (first && s.penalty >= mvSuppress || !first && s.penalty > mvReuse)
			if !s.held {
				m.bgp.RemoveLocal(n)
				s.attrs = nil
			}
		}
		if s.attrs == nil && s.penalty < 100 && want[n] == nil {
			delete(m.state, n)
		}
		if s.attrs != nil && s.damp {
			total++
		}
	}
	late := 0
	for _, n := range slices.SortedFunc(maps.Keys(want), func(a, b nlri) int { return cmp.Or(cmp.Compare(a.Fam, b.Fam), cmp.Compare(a.EVPN, b.EVPN)) }) {
		w, s := want[n], m.state[n]
		if s == nil {
			s = &mvState{at: now}
			m.state[n] = s
		}
		s.held, s.vrf, s.damp = false, w.vrf, w.damp
		if attrsSame(s.attrs, w.attrs) && s.attrs != nil {
			continue
		}
		if w.damp && s.attrs == nil {
			b := m.buckets[w.vrf]
			if b == nil {
				b = &mvBucket{left: mvBurst, at: now}
				m.buckets[w.vrf] = b
			}
			b.left, b.at = min(b.left+now.Sub(b.at).Seconds()*mvRefill, mvBurst), now
			if b.left < 1 || total >= mvMaxRoutes {
				late++
				continue // the next pass
			}
			b.left--
			total++
		}
		m.bgp.SetLocal(n, w.attrs, nil)
		s.attrs = w.attrs
	}
	m.once("late", late > 0, "routes wait: too many new joins or sources at once, or in all", "waiting", late)
}

// ---------------------------------------------------------------- end

func (m *mvpn) Stop() {
	m.bgp.mu.Lock()
	m.bgp.onMVPN = nil
	m.bgp.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	for n, s := range m.state {
		if s.attrs != nil {
			m.bgp.RemoveLocal(n)
		}
	}
	for _, v := range m.vrfs {
		m.dropVRF(v)
	}
	m.syncRTC(nil)
	m.vrfComms(nil)
	m.dp.CloseMVPN()
}

// setMVPN gives the VRFs' unicast routes the communities that tell where sources are.
func (m *VRFs) setMVPN(c map[mvVRFFam][]uint64) {
	m.mu.Lock()
	same := maps.EqualFunc(m.mvpn, c, func(a, b []uint64) bool { return slices.Equal(a, b) })
	old := m.mvpn
	m.mvpn = c
	m.mu.Unlock()
	if same {
		return
	}
	for _, v := range m.list() {
		if v.bgp == nil {
			continue
		}
		for _, v6 := range []bool{false, true} {
			if k := (mvVRFFam{v.name, v6}); !slices.Equal(old[k], c[k]) {
				v.bgp.offerAll() // bgp_bestext.go
				break
			}
		}
	}
}
