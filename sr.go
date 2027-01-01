package main

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SR is the segment routing manager: it holds the label blocks, collects the IGPs'
// views, runs srCompute and keeps the label table and the RIB's labels in line. It
// always exists; without "segment-routing mpls" it does nothing.
//
// Locks: an IGP calls publish, adjLabel and current with its own lock held, so nothing
// here may call an IGP, the RIB or LDP while s.mu is held. The RIB reads the labels
// from an atomic snapshot (label). What needs those three happens in Run. Nothing asks
// or orders the kernel with s.mu held either: see sr_late.go.
type SR struct {
	labels *labelSpace
	mrib   *MainRIB
	ldp    atomic.Pointer[LDP]
	dp     mplsDataplane      // through the mirror (mpls_fwd.go)
	dpw    lateWriter[uint32] // and the orders to it: sr_late.go
	log    *slog.Logger
	kicked chan struct{}

	res    atomic.Pointer[srResult]
	params atomic.Pointer[srParams] // nil: not configured, or the global block is not ours
	ifs    atomic.Pointer[[]string]
	noPush atomic.Bool // the kernel has no MPLS: it would refuse a route with a label, so routes stay plain IP

	mu        sync.Mutex
	conf      *srParams // configured; params is the same once the block is held
	fixed     []string  // configured labels inside the global block
	fixedLoc  []string  // and inside the local one
	waiting   []string  // who holds labels of the global block
	waitLocal []string
	views     map[string]*srView
	clients   map[string]func() // an IGP's "the parameters changed"
	adjs      map[srAdjKey]*srAdjLabel
	lfib      map[uint32]lfibEntry // as ordered
	bgp       map[uint32]lfibEntry // what BGP wants in the global block (bgp_prefixsid.go)
	failed    map[uint32]string    // labels the kernel refused, and why
	warned    map[string]bool      // conflicts already logged
	swept     bool

	lo      func() int
	stray   func(b SRBlock) ([]uint32, error) // labels in the kernel, for the sweep
	strays  late[SRBlock, srStrays]           // its answers
	adjKeep time.Duration
	started time.Time

	refusals srRefusals                            // sr_late.go
	pol      srteManager                           // policies (srte.go)
	srv6     atomic.Pointer[srv6Node]              // for policies over SRv6 (srv6_policy.go)
	has6     atomic.Bool                           // there are some
	first6   atomic.Pointer[map[netip.Addr]string] // their segments, and why packets cannot get there
	routes   <-chan struct{}                       // changes of the RIB

	bgpTell  chan struct{} // signalled when BGP must look at its prefix SIDs again
	bgpOn    atomic.Bool   // it is configured to have some
	bgpWaits func() bool   // it is restarting: its routes are not complete yet
}

type srStrays struct {
	labels []uint32
	err    error
}

// srAdjKey names an adjacency; its label survives a flap.
type srAdjKey struct {
	Proto   string
	Ifindex int
	Nbr     string
	V6      bool
}

type srAdjLabel struct {
	label uint32
	gone  time.Time // zero while the adjacency is up
}

func newSR(labels *labelSpace, mrib *MainRIB, dp mplsDataplane) *SR {
	s := &SR{labels: labels, mrib: mrib, dp: dp, log: slog.With("proto", "sr"), kicked: make(chan struct{}, 1), bgpTell: make(chan struct{}, 1),
		views: map[string]*srView{}, clients: map[string]func(){}, adjs: map[srAdjKey]*srAdjLabel{},
		lfib: map[uint32]lfibEntry{}, failed: map[uint32]string{}, warned: map[string]bool{},
		lo: lateLoopback(), stray: mplsKernelLabels,
		adjKeep: 30 * time.Minute} // RFC 8402 3.4: a label must not mean something else soon after a flap
	s.dpw.bulk, s.dpw.after = true, s.orderEnded
	s.res.Store(srCompute(nil, nil, nil, 0))
	return s
}

// lateLoopback finds the loopback's index, without waiting for the kernel (late.go). It
// never changes, so one answer is enough; until then it is what it always is.
func lateLoopback() func() int {
	var l late[struct{}, int]
	var index atomic.Int64
	return func() int {
		if i := index.Load(); i > 0 {
			return int(i)
		}
		if i, _ := l.ask(struct{}{}, func() int {
			if i, err := net.InterfaceByName("lo"); err == nil {
				return i.Index
			}
			return 0
		}); i > 0 {
			index.Store(int64(i))
			return i
		}
		return 1
	}
}

func (s *SR) kick() {
	select {
	case s.kicked <- struct{}{}:
	default:
	}
}

// label is segment routing's answer to the RIB and to LDP; it takes no lock.
func (s *SR) label(fec netip.Prefix, nh netip.Addr) (uint32, bool) {
	v, ok := s.res.Load().labels[fec][nh]
	return v, ok
}

// pushes reports whether this router can put SIDs on packets.
func (s *SR) pushes() bool { return s.current() != nil && !s.noPush.Load() }

// endLabel is the label that the router at the end of a repair (frrEnd) expects for a
// prefix; it takes no lock.
func (s *SR) endLabel(p netip.Prefix, end string) (uint32, bool) {
	proto, node, _ := strings.Cut(end, " ")
	u, ok := s.res.Load().used[srUseKey{proto, p}]
	if !ok {
		return 0, false
	}
	return u.v.outNode(p, u.pr, u.i, u.mapped, node)
}

// current returns the parameters in force, or nil while segment routing cannot run.
// A nil *SR (an IGP in a VRF, or in a test) has none.
func (s *SR) current() *srParams {
	if s == nil {
		return nil
	}
	return s.params.Load()
}

// configure sets the configuration (nil: none) and the configured labels that are in
// the way of the blocks.
func (s *SR) configure(p *srParams, inGlobal, inLocal []string) {
	s.mu.Lock()
	s.conf, s.fixed, s.fixedLoc = p, inGlobal, inLocal
	s.takeBlocks()
	s.recompute()
	s.mu.Unlock()
	s.kick()
}

// takeBlocks tries to hold the label blocks, and publishes the parameters when the
// global one is held. It reports whether the parameters changed. Caller holds mu.
func (s *SR) takeBlocks() bool {
	old := s.params.Load()
	if s.conf == nil {
		s.labels.FreeBlock(labelOwnerSRGlobal)
		s.labels.FreeBlock(labelOwnerSRLocal)
		s.waiting, s.waitLocal = nil, nil
		s.params.Store(nil)
		return old != nil
	}
	s.waitLocal = s.fixedLoc
	if s.conf.HasLocal && len(s.fixedLoc) == 0 {
		// the old block may be in the way of the new global one
		s.labels.FreeBlock(labelOwnerSRLocal)
	}
	s.waiting = s.fixed
	if len(s.fixed) == 0 {
		s.waiting = s.labels.TakeBlock(labelOwnerSRGlobal, s.conf.Global)
	} else {
		s.labels.FreeBlock(labelOwnerSRGlobal)
	}
	if s.conf.HasLocal && len(s.fixedLoc) == 0 {
		s.waitLocal = s.labels.TakeBlock(labelOwnerSRLocal, s.conf.Local)
	} else {
		s.labels.FreeBlock(labelOwnerSRLocal)
	}
	if len(s.waiting) > 0 {
		s.warnOnce("the global block "+s.conf.Global.String()+" is in use: segment routing waits", s.waiting)
		s.params.Store(nil)
		return old != nil
	}
	p := *s.conf
	p.HasLocal = p.HasLocal && len(s.waitLocal) == 0
	if old != nil && jsonEqual(old, &p) {
		return false
	}
	s.params.Store(&p)
	return true
}

// warnOnce logs a problem the first time it is seen. Caller holds mu.
func (s *SR) warnOnce(msg string, what []string) {
	for _, w := range what {
		if k := msg + w; !s.warned[k] {
			s.warned[k] = true
			s.log.Warn(msg, "conflict", w)
		}
	}
}

// attach registers an IGP; changed is called, without any lock held, when the
// parameters change.
func (s *SR) attach(proto string, changed func()) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[proto] = changed
}

// detach removes an IGP that stopped. After a graceful stop that keeps the protocol's
// routes its labels stay in the kernel too: the neighbors go on sending them.
func (s *SR) detach(proto string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.clients, proto)
	if !(grExiting.Load() && grKeepsProto(proto)) {
		delete(s.views, proto)
		for k, a := range s.adjs {
			if k.Proto == proto {
				s.labels.Free(labelOwnerSRAdj, a.label)
				delete(s.adjs, k)
			}
		}
		s.recompute()
	}
	s.mu.Unlock()
	s.kick()
}

// adjLabel returns the label of an adjacency, allocating it the first time. ok is false
// when the label space is full.
func (s *SR) adjLabel(k srAdjKey) (uint32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.adjs[k]
	if a == nil {
		l, ok := s.labels.AllocFor(labelOwnerSRAdj, k.Proto+" "+k.Nbr+" "+strconv.Itoa(k.Ifindex)+" "+strconv.FormatBool(k.V6)) // the same one after a live upgrade
		if !ok {
			s.warnOnce("out of labels: an adjacency gets no SID", []string{k.Nbr})
			return 0, false
		}
		a = &srAdjLabel{label: l}
		s.adjs[k] = a
	}
	a.gone = time.Time{}
	return a.label, true
}

// publish stores an IGP's view and computes the labels at once, so that they are known
// when the IGP hands its routes to the RIB right after. adjs are the adjacencies the
// view's labels belong to; the others of the protocol are gone. A nil view withdraws.
func (s *SR) publish(proto string, v *srView, adjs map[srAdjKey]bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if v == nil && s.views[proto] == nil {
		s.mu.Unlock()
		return
	}
	if v == nil {
		delete(s.views, proto)
	} else {
		s.views[proto] = v
	}
	now := time.Now()
	for k, a := range s.adjs {
		if k.Proto == proto && !adjs[k] && a.gone.IsZero() {
			a.gone = now
		}
	}
	s.recompute()
	s.mu.Unlock()
	s.kick()
}

// sortedViews lists the views, the preferred protocol first. Caller holds mu.
func (s *SR) sortedViews() []*srView {
	vs := slices.Collect(maps.Values(s.views))
	slices.SortFunc(vs, func(a, b *srView) int {
		return cmp.Or(cmp.Compare(a.Distance, b.Distance), cmp.Compare(a.Proto, b.Proto))
	})
	return vs
}

// recompute runs srCompute on what is known now. Caller holds mu.
func (s *SR) recompute() {
	vs := s.sortedViews()
	var ldp func(netip.Prefix, netip.Addr) (uint32, bool)
	if l := s.ldp.Load(); l != nil {
		ldp = l.label // an atomic snapshot: no lock
	}
	res := srCompute(s.params.Load(), vs, ldp, s.lo())
	s.res.Store(res)
	s.warnOnce("SID conflict", res.conflicts)
	set := map[string]bool{}
	if s.params.Load() != nil {
		for _, v := range vs {
			for _, n := range v.Ifaces {
				set[n] = true
			}
		}
	}
	ifs := slices.Sorted(maps.Keys(set))
	s.ifs.Store(&ifs)
}

// setLDP tells segment routing about LDP (nil: it stopped).
func (s *SR) setLDP(l *LDP) {
	if s == nil {
		return
	}
	s.ldp.Store(l)
	s.ldpChanged()
}

// ldpChanged computes again after LDP's labels changed: paths through neighbors
// without segment routing use them.
func (s *SR) ldpChanged() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if len(s.views) > 0 {
		s.recompute() // what LDP has for a prefix may replace "No Label", and the other way round
	}
	s.mu.Unlock()
	s.kick()
}

// ifaces lists the interfaces labelled packets of segment routing arrive on.
func (s *SR) ifaces() []string {
	if s == nil {
		return nil
	}
	if p := s.ifs.Load(); p != nil {
		return *p
	}
	return nil
}

// Run does what must not happen under an IGP's lock: it writes the label table, has the
// RIB and LDP read changed labels, retries a block and gives old labels back.
func (s *SR) Run(ctx context.Context) error {
	s.mu.Lock()
	s.started = time.Now()
	s.mu.Unlock()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var told *srResult
	var toldParams *srParams
	var judged *srResult // what BGP has been told of, with judgedBy
	var judgedBy *srParams
	known := map[string]bool{} // the clients that have seen toldParams
	on := false
	var prefer [2]bool
	s.mrib.OnFailure(s.kick)
	defer s.mrib.OnFailure(nil)
	if s.routes == nil {
		s.routes = s.mrib.Subscribe() // the way to the SIDs of policies over SRv6
	}
	for {
		v6 := s.net6()
		dead := s.mrib.failures() // before s.mu: what fails later kicks again
		s.mu.Lock()
		if s.conf != nil && len(s.waiting)+len(s.waitLocal) > 0 && s.takeBlocks() {
			s.recompute()
		}
		s.expireAdjs(time.Now())
		res, ps := s.res.Load(), s.params.Load()
		var tell []func()
		if ps != toldParams {
			known, toldParams = map[string]bool{}, ps
		}
		for n, f := range s.clients {
			if !known[n] {
				known[n] = true
				tell = append(tell, f)
			}
		}
		for n := range known {
			if s.clients[n] == nil {
				delete(known, n)
			}
		}
		active := ps != nil && len(s.views) > 0 && !s.noPush.Load()
		table, steer := s.runPolicies(s.withBGP(res, res.repaired(dead)), v6) // srte.go, bgp_prefixsid.go
		want6 := s.pol.v6
		free := s.pol.free
		s.pol.free = nil
		s.mu.Unlock()
		s.tellBGP(ps, judgedBy, res, judged)
		judged, judgedBy = res, ps
		s.srv6.Load().setPolicies(want6)
		s.syncLFIB(table)
		s.freeBindings(free)

		want := prefer
		if ps != nil {
			want = ps.Preferred
		}
		if active != on || active && want != prefer {
			on, prefer = active, want
			if on {
				s.mrib.SetSRLabeler(s.label, s.endLabel, prefer)
			} else {
				s.mrib.SetSRLabeler(nil, nil, prefer)
			}
			told = nil
		}
		if told != nil && steer && res.sameLabels(told) {
			s.mrib.Relabel()
		}
		if told == nil || !res.sameLabels(told) {
			told = res
			s.mrib.Relabel()
			if l := s.ldp.Load(); l != nil {
				l.kick() // its entries for neighbors without LDP use our labels (LDP to SR)
			}
		}
		for _, f := range tell {
			f()
		}
		s.sweep()
		for wait := true; wait; {
			select {
			case <-ctx.Done():
				s.finish()
				return nil
			case <-s.routes:
				wait = !s.moved6()
			case <-s.kicked:
				wait = false
			case <-tick.C:
				wait = false
			}
		}
	}
}

// finish takes everything back when segment routing stops. A graceful stop leaves the
// labels of the protocols whose routes stay.
func (s *SR) finish() {
	s.mu.Lock()
	keep := map[uint32]lfibEntry{}
	if grExiting.Load() {
		if ps := s.params.Load(); ps != nil {
			for l, e := range s.lfib {
				if e.Proto == "bgp" && grKeepsProto("bgp") || l >= ps.Global.Lo && l <= ps.Global.Hi && slices.ContainsFunc(slices.Collect(maps.Keys(s.views)), func(name string) bool {
					v := s.views[name]
					return grKeepsProto(name) && (v.Prefixes[e.FEC] != nil || e.Algo != 0 && v.Flex[e.Algo][e.FEC] != nil)
				}) {
					keep[l] = e
				}
			}
		}
	}
	for l := range keep {
		delete(s.lfib, l) // stays in the kernel; the next process writes or sweeps it
	}
	s.pol.state.Store(nil)
	free := slices.Collect(maps.Values(s.pol.ids))
	s.pol.ids, s.pol.dynamic, s.pol.up, s.pol.since = nil, nil, nil, nil
	s.mu.Unlock()
	s.srv6.Load().setPolicies(nil)
	s.syncLFIB(nil)
	s.freeBindings(free)
	s.dpw.flush() // the labels are free for others when Run returns
	s.mrib.SetSRLabeler(nil, nil, [2]bool{})
	if !grExiting.Load() {
		s.mrib.Relabel()
	}
}

// shut takes the configuration away after Run has ended, and tells the IGPs, which Run
// no longer does: they withdraw their SIDs, or the neighbors would go on using labels
// this router does not take any more. A graceful stop leaves what was advertised.
func (s *SR) shut() {
	s.configure(nil, nil, nil)
	if grExiting.Load() {
		return
	}
	s.mu.Lock()
	tell := slices.Collect(maps.Values(s.clients))
	s.mu.Unlock()
	s.tellBGP(nil, nil, nil, nil)
	for _, f := range tell {
		f()
	}
}

func (s *SR) expireAdjs(now time.Time) {
	for k, a := range s.adjs {
		if !a.gone.IsZero() && now.Sub(a.gone) > s.adjKeep {
			s.labels.Free(labelOwnerSRAdj, a.label)
			delete(s.adjs, k)
		}
	}
}

// installed returns the entry of a label in the kernel's table.
func (s *SR) installed(label uint32) (lfibEntry, bool) {
	if s == nil {
		return lfibEntry{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.lfib[label]
	return e, ok
}

// sweep deletes, once, the labels of the global block an earlier process left in the
// kernel (a graceful restart, or a crash) and this one did not write again: when every
// IGP that runs has published, so after the end of a graceful restart.
func (s *SR) sweep() {
	due := func() *srParams {
		s.mu.Lock()
		defer s.mu.Unlock()
		ps := s.params.Load()
		if s.swept || ps == nil || s.stray == nil || len(s.clients) == 0 && !s.bgpOn.Load() || time.Since(s.started) < 5*time.Second || !s.bgpSettled(time.Since(s.started)) {
			return nil
		}
		for n := range s.clients {
			if s.views[n] == nil && time.Since(s.started) < 31*time.Minute { // the longest grace period
				return nil
			}
		}
		return ps
	}
	ps := due()
	if ps == nil {
		return
	}
	ans, ok := s.strays.take(ps.Global, func() (a srStrays) {
		a.labels, a.err = s.stray(ps.Global)
		return a
	})
	if !ok {
		return // the kernel is slow: again at the next tick
	}
	if ans.err != nil {
		s.log.Debug("kernel label table", "err", ans.err)
	}
	s.mu.Lock()
	s.swept = true
	left := slices.DeleteFunc(ans.labels, func(l uint32) bool { _, ok := s.lfib[l]; return ok })
	s.mu.Unlock()
	for _, l := range left {
		s.deleteLabel(l)
	}
	if len(left) > 0 {
		s.log.Info("labels of an earlier process deleted", "labels", len(left))
	}
}

// view returns an IGP's last view, for what builds on segment routing, or nil.
func (s *SR) view(proto string) *srView {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.views[proto]
}
