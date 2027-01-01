package main

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EIGRP (RFC 7868) for one address family of one routing table. DUAL is in eigrp_dual.go,
// the reliable transport and the neighbors in eigrp_nbr.go.
//
// Every event ends in flush: it sets the summaries, writes changed routes to the RIB and
// sends queries, replies and updates. What a neighbor was last sent is kept per neighbor,
// so an update is always the difference to what it should be told now, whatever the reason
// (a metric, a filter, split horizon, a summary, a stub setting).

const (
	eigrpTick      = 100 * time.Millisecond
	eigrpScanEvery = time.Second
)

type eigrpConn interface {
	// Send sends to one neighbor, or to the group when dst is not valid.
	Send(src, dst netip.Addr, b []byte) error
	Recv(b []byte) (n int, from netip.Addr, err error)
	Close() error
}

type eRx struct {
	i    *eIf
	from netip.Addr
	data []byte
}

type eIf struct {
	dvIface
	conf    EIGRPIface
	passive bool
	src     netip.Addr // of the packets sent
	link    eVec       // what the link adds to a metric
	conn    eigrpConn
	stopped atomic.Bool
	openErr string

	nextHello time.Time
	static    []netip.Addr // configured neighbors: unicast only, and nobody else

	tx, rx               [12]uint64 // packets by opcode; 0 counts acknowledgments
	bad                  uint64
	lastBad              string
	mcast, ucast, resent uint64
}

type EIGRP struct {
	mu   sync.Mutex
	cfg  *eigrpRun
	vrf  string
	v6   bool
	mrib *MainRIB
	log  *slog.Logger
	pol  *routePolicy
	bfd  *BFD

	m       eMetric
	d       *dual
	ifs     map[string]*eIf
	down    []string     // interfaces it would run on if they had a link, at the last look
	links   map[int]eVec // every interface of the table, for redistributed routes
	nbrs    map[ePeer]*eNbr
	handles int
	seq     uint32
	local   map[netip.Prefix]*ePath // connected and redistributed, without the summaries
	summed  map[netip.Prefix]uint8  // summaries in the topology, with the distance of the discard route
	inRIB   map[netip.Prefix]bool
	noMet   map[string]bool
	warned  map[string]bool
	started bool
	live    *liveState // eigrp_live.go

	lastScan time.Time
	rx       chan eRx
	kick     chan struct{}

	// replaced by the tests
	kernel dvKernel[eigrpConn]
	speeds late[string, int]
	sync   bool // no receive goroutines
	now    func() time.Time
	rng    func(int64) int64
	scan   func() []dvIface
	open   func(*dvIface, bool) (eigrpConn, error)
	speed  func(string) int
}

func newEIGRP(vrf string, cfg *eigrpRun, mrib *MainRIB) *EIGRP {
	r := &EIGRP{cfg: cfg, vrf: vrf, v6: cfg.AF.V6, mrib: mrib, m: cfg.metric(),
		log: slog.With("proto", cfg.AF.proto(), "as", cfg.AF.AS),
		rx:  make(chan eRx, 4096), kick: make(chan struct{}, 1),
		now: time.Now, rng: rand.Int63n, scan: func() []dvIface { return dvScan(vrf) }, open: openEIGRPSocket, speed: linkSpeedMbps}
	if vrf != "" {
		r.log = r.log.With("vrf", vrf)
	}
	r.reset()
	return r
}

func (r *EIGRP) reset() {
	r.d = newDual(r.askable, func() time.Time { return r.now() })
	r.ifs, r.links, r.nbrs = map[string]*eIf{}, map[int]eVec{}, map[ePeer]*eNbr{}
	r.local, r.summed, r.inRIB = map[netip.Prefix]*ePath{}, map[netip.Prefix]uint8{}, map[netip.Prefix]bool{}
	r.noMet, r.warned = map[string]bool{}, map[string]bool{}
}

func (r *EIGRP) setPolicy(p *routePolicy) {
	r.mu.Lock()
	r.pol = p
	r.mu.Unlock()
}

func (r *EIGRP) Run(ctx context.Context) error {
	ch := r.mrib.Subscribe()
	defer r.mrib.Unsubscribe(ch)
	t := time.NewTicker(eigrpTick)
	defer t.Stop()
	do := func(f func()) {
		r.mu.Lock()
		defer r.mu.Unlock()
		f()
		r.flush()
	}
	do(r.begin)
	for {
		select {
		case <-ctx.Done():
			r.mu.Lock()
			r.goodbye()
			r.mu.Unlock()
			return nil
		case p := <-r.rx:
			do(func() { r.receive(p) })
		case <-ch:
			do(r.updateLocal)
		case <-r.kick:
			do(func() {})
		case <-t.C:
			do(r.tick)
		}
	}
}

func (r *EIGRP) begin() {
	if !r.takeOver() { // eigrp_live.go
		r.seq = uint32(r.rng(1 << 24)) // not the numbers of the time before a restart
	}
	r.started = true
	r.watchIfaces()
	r.updateLocal()
}

// goodbye tells the neighbors that this router leaves and closes the sockets.
func (r *EIGRP) goodbye() {
	r.started = false
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		r.closeIf(r.ifs[n], "the process stops")
	}
	r.kernel.keep(nil)
}

func (r *EIGRP) shutdown() {
	r.mu.Lock()
	r.goodbye()
	r.reset()
	l := r.live
	r.live = nil
	r.mu.Unlock()
	r.mrib.Flush(r.cfg.AF.proto())
	l.done(r.mrib) // dv_live.go
}

// wake makes the main loop flush after a change from outside of it.
func (r *EIGRP) wake() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *EIGRP) reconfigure(cfg *eigrpRun) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stub := r.cfg.AF.stubFlags() != cfg.AF.stubFlags()
	r.cfg = cfg
	if !r.started {
		return
	}
	clear(r.warned)
	r.watchIfaces()
	for _, n := range r.sortedNbrs() {
		switch {
		case stub:
			r.nbrDown(n, "stub setting changed", true)
			continue
		case n.bfdStop != nil && !cfg.bfdOn(n.i.conf):
			n.stopBFD()
		}
		r.reevaluate(n)
	}
	r.updateLocal()
	for p := range r.d.dests { // outbound filters, variance, distances
		r.d.dirty[p] = true
	}
	r.wake()
}

// ---- interfaces

// watchIfaces follows the interfaces: which exist, are up and belong to the protocol.
func (r *EIGRP) watchIfaces() {
	r.lastScan = r.now()
	seen := map[string]bool{}
	changed := false
	links := map[int]eVec{}
	l, ok := r.interfaces()
	if !ok {
		r.lastScan = time.Time{}
		return
	}
	r.down = nil
	for _, d := range l {
		speed, known := r.speedOf(d.Name)
		if !known { // no answer yet is not an answer: neighbors would be told a wrong metric
			r.lastScan = time.Time{}
			if i := r.ifs[d.Name]; i != nil && i.Index == d.Index { // taken over (eigrp_live.go)
				seen[d.Name], links[d.Index] = true, i.link
			}
			continue
		}
		link := r.linkOf(&d, speed)
		links[d.Index] = link
		conf, passive, ok := r.cfg.iface(&d)
		if !ok || !d.Up {
			if ok && !passive {
				r.down = append(r.down, d.Name)
			}
			continue
		}
		seen[d.Name] = true
		i := r.ifs[d.Name]
		src := r.source(&d)
		if i != nil && (i.Index != d.Index || i.src != src && !i.passive) {
			r.closeIf(i, "the interface or its address changed")
			i = nil
		}
		if i == nil {
			i = &eIf{dvIface: d, link: link}
			r.ifs[d.Name] = i
			changed = true
			r.log.Info("interface added", "if", d.Name)
		}
		if passive && !i.passive && i.conn != nil {
			r.closeSocket(i, "the interface is passive")
		}
		changed = changed || !i.dvIface.equal(&d) || i.link != link
		moved := i.link != link
		static := r.staticOn(&d)
		if !slices.Equal(static, i.static) && i.conn != nil {
			r.closeSocket(i, "static neighbors changed")
		}
		i.dvIface, i.conf, i.passive, i.src, i.link, i.static = d, conf, passive, src, link, static
		if moved {
			for _, n := range r.sortedNbrs() {
				if n.i == i {
					r.reevaluate(n)
				}
			}
		}
		if i.conn == nil && !passive && src.IsValid() {
			c, err := r.connect(d)
			if errors.Is(err, errNotYet) {
				r.lastScan = time.Time{} // look again at the next tick
			}
			if err != nil {
				if i.openErr != err.Error() {
					i.openErr = err.Error()
					r.log.Log(context.Background(), notReadyLevel(err), "socket not ready, will retry", "if", d.Name, "err", err)
				}
				continue
			}
			i.conn, i.openErr, i.nextHello = c, "", r.now()
			i.stopped.Store(false)
			if !r.sync {
				go r.recvLoop(i, c)
			}
		}
	}
	if !maps.Equal(links, r.links) {
		r.links, changed = links, true
	}
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		if !seen[n] {
			r.log.Info("interface removed", "if", n)
			r.closeIf(r.ifs[n], "interface down")
			changed = true
		}
	}
	r.kernel.keep(r.wants)
	if changed && r.started {
		r.updateLocal()
	}
}

func (r *EIGRP) followLinks(up func(index int) bool) {
	r.mu.Lock()
	r.scan = dvLinked(r.scan, up)
	r.mu.Unlock()
}

// linkEvent handles a report about the link of interface index, called name. A lost link takes
// the interface and its neighbors down at once, although it may be back by now: DUAL goes to
// the feasible successors without waiting for the hold time.
func (r *EIGRP) linkEvent(index int, name string, up bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hit := up && r.ifs[name] == nil
	if !up {
		for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
			if i := r.ifs[n]; i.Index == index && !i.Loop {
				r.log.Info("interface lost its link", "if", n)
				if !i.passive {
					r.down = append(r.down, n)
				}
				r.closeIf(i, "the interface lost its link")
				hit = true
			}
		}
	}
	if !hit || !r.started {
		return
	}
	r.kernel.gen++
	if up {
		r.watchIfaces()
	} else {
		r.lastScan = time.Time{}
		r.updateLocal()
	}
	r.wake()
}

// interfaces lists the interfaces; ok is false while the kernel has told nothing.
func (r *EIGRP) interfaces() ([]dvIface, bool) {
	if r.sync {
		return r.scan(), true
	}
	return r.kernel.list(r.scan)
}

// speedOf is the speed of a link in Mbit/s (0: it has none); known is false until the kernel
// has told one, which it can only be for an interface that is new.
func (r *EIGRP) speedOf(ifname string) (mbps int, known bool) {
	if r.sync {
		return r.speed(ifname), true
	}
	return r.speeds.ask(ifname, func() int { return r.speed(ifname) })
}

func (r *EIGRP) connect(d dvIface) (eigrpConn, error) {
	if r.sync {
		return r.open(&d, r.v6)
	}
	return r.kernel.open(d, func(d *dvIface) (eigrpConn, error) { return r.open(d, r.v6) })
}

func (r *EIGRP) disconnect(i *eIf) {
	i.stopped.Store(true)
	if r.sync {
		i.conn.Close()
	} else {
		lateClose(i.conn)
	}
	i.conn = nil
}

// wants tells whether a socket that was opened late is still for an interface of this instance.
func (r *EIGRP) wants(p dvPort) bool {
	i := r.ifs[p.name]
	return i != nil && i.Index == p.index && i.conn == nil && !i.passive
}

func (r *EIGRP) staticOn(d *dvIface) (out []netip.Addr) {
	for _, n := range r.cfg.AF.Neighbors {
		if a, err := netip.ParseAddr(n.Address); err == nil && d.refersTo(n.Interface) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// source is the address packets are sent from: the first one the protocol runs on.
func (r *EIGRP) source(d *dvIface) netip.Addr {
	if r.v6 {
		return d.LL
	}
	for _, p := range d.V4 {
		if r.cfg.covers(p.Addr()) {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// linkOf is the metric of an interface: "bandwidth" and "delay", or what follows from its
// speed. Without one it counts as gigabit Ethernet, a tunnel as IOS counts it.
func (r *EIGRP) linkOf(d *dvIface, mbps int) eVec {
	kbps, delay := uint64(max(mbps, 0))*1000, uint64(0)
	if kbps == 0 {
		kbps = 1_000_000
		n := strings.ToLower(d.Name)
		switch {
		case strings.HasPrefix(n, "tun") || strings.HasPrefix(n, "gre") || strings.HasPrefix(n, "wg"):
			kbps, delay = 100, 5000*eigrpTens
		case d.Loop:
			kbps, delay = 8_000_000, 500*eigrpTens
		}
	}
	for n, x := range r.cfg.Links {
		if !d.refersTo(n) {
			continue
		}
		if x[0] != 0 {
			kbps, delay = uint64(x[0]), 0
		}
		if x[1] != 0 {
			delay = uint64(x[1]) * eigrpTens
		}
	}
	if delay == 0 {
		delay = eigrpDelayFor(kbps, r.m.Wide)
	}
	return eVec{Delay: delay, BW: kbps, MTU: uint32(min(max(d.MTU, 0), 65535)), Rel: 255, Load: 1}
}

func (r *EIGRP) closeSocket(i *eIf, why string) {
	for _, n := range r.sortedNbrs() {
		if n.i == i {
			r.nbrDown(n, why, true)
		}
	}
	if i.conn != nil {
		r.sendGoodbye(i, netip.Addr{})
		r.disconnect(i)
	}
}

func (r *EIGRP) closeIf(i *eIf, why string) {
	r.closeSocket(i, why)
	delete(r.ifs, i.Name)
}

func (r *EIGRP) recvLoop(i *eIf, c eigrpConn) {
	buf := make([]byte, 65536)
	for {
		n, from, err := c.Recv(buf)
		if err != nil {
			if !i.stopped.Load() {
				r.log.Warn("receive failed, reopening the socket", "if", i.Name, "err", err)
				r.mu.Lock()
				if i.conn == c {
					r.closeSocket(i, "receive failed")
				}
				r.mu.Unlock()
				r.wake()
			}
			return
		}
		select {
		case r.rx <- eRx{i: i, from: from.Unmap().WithZone(""), data: slices.Clone(buf[:n])}:
		default: // the main loop is behind: the neighbor sends it again
		}
	}
}

// ---- routes of this router

// updateLocal recomputes the prefixes this router originates, except the summaries.
func (r *EIGRP) updateLocal() {
	if !r.started {
		return
	}
	want := map[netip.Prefix]*ePath{}
	c := &r.cfg.AF
	put := func(p netip.Prefix, kind string, v eVec, ext bool, x eExt) {
		h := &ePath{kind: kind, vec: v, dist: r.m.composite(v), rt: eRoute{Prefix: p, Vec: v, Ext: ext, X: x, RID: addrToU32(r.rid())}}
		if ext {
			h.dist |= eigrpExternal
		}
		if h.dist < eigrpInfDist {
			want[p] = h
		}
	}
	clear(r.noMet)
	for p, rt := range r.mrib.RedistSet(c.proto(), c.Redistribute) {
		if p.Addr().Is6() != r.v6 || p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() {
			continue
		}
		o := c.RedistOptions[rt.Proto]
		x, ok := igpApply(rt, nil, 0, o.RouteMap, r.pol, rt.Metric)
		if !ok {
			continue
		}
		m := cmp.Or(x.eigrp, o.Metric, c.DefaultMetric)
		var v eVec
		switch {
		case m != nil:
			v = m.vec()
		case rt.Proto == "connected" || rt.Proto == "static":
			var ok bool
			if v, ok = r.links[rt.Ifindex]; !ok {
				v = eVec{BW: 1_000_000, Delay: eigrpTens, Rel: 255, Load: 1, MTU: 1500}
			}
		default:
			r.noMet[rt.Proto] = true
			continue
		}
		put(p, rt.Proto, v, true, eExt{RID: addrToU32(r.rid()), Tag: x.Tag, Metric: rt.Metric, Proto: protoEIGRP[rt.Proto]})
	}
	for proto := range r.noMet {
		if !r.warned["metric "+proto] {
			r.warned["metric "+proto] = true
			r.log.Warn("redistributed routes have no metric and are not advertised: set \"metric\" on the redistribute line or in its route-map, or \"default-metric\"", "from", proto)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		i := r.ifs[n]
		nets := i.V4
		if r.v6 {
			nets = i.V6
		}
		for _, p := range nets {
			q := p.Masked()
			if !r.v6 && !r.cfg.covers(p.Addr()) {
				continue
			}
			if h := want[q]; h == nil || h.kind != "connected" || h.rt.Ext || r.m.composite(i.link) < h.dist {
				put(q, "connected", i.link, false, eExt{})
			}
		}
	}
	old := r.local
	r.local = want
	for p := range old {
		if want[p] == nil {
			r.setLocal(p)
		}
	}
	for p, h := range want {
		if o := old[p]; o == nil || *o != *h {
			r.setLocal(p)
		}
	}
}

// rid is the router ID; without one the lowest thing that is not zero.
func (r *EIGRP) rid() netip.Addr {
	if r.cfg.RID.Is4() {
		return r.cfg.RID
	}
	return netip.AddrFrom4([4]byte{0, 0, 0, 1})
}

// setLocal gives DUAL this router's own path to a prefix. An interface goes before a
// summary, a summary before a redistributed route.
func (r *EIGRP) setLocal(p netip.Prefix) {
	h := r.local[p]
	if _, sum := r.summed[p]; sum && (h == nil || h.rt.Ext) {
		if v, ok := r.summaryVec(p); ok {
			h = &ePath{kind: "summary", vec: v, dist: r.m.composite(v), rt: eRoute{Prefix: p, Vec: v, RID: addrToU32(r.rid())}}
		}
	}
	var was *ePath
	if e := r.d.dests[p]; e != nil {
		was = e.paths[ePeer{}]
	}
	if h == nil && was == nil || h != nil && was != nil && *h == *was {
		return
	}
	r.d.event(dualUpdate, ePeer{}, p, h)
}

// summaryVec is the metric of a summary: that of its best component.
func (r *EIGRP) summaryVec(s netip.Prefix) (v eVec, ok bool) {
	best := uint64(eigrpInfDist)
	for p, e := range r.d.dests {
		if e.dist < best && p.Bits() > s.Bits() && s.Contains(p.Addr()) {
			best, v, ok = e.dist, e.rep.vec, true
		}
	}
	return v, ok
}

// summariesOf lists an interface's summary addresses, "auto-summary" included.
func (r *EIGRP) summariesOf(i *eIf) map[netip.Prefix]uint8 {
	if i.passive || len(i.conf.Summaries) == 0 && !r.cfg.AF.AutoSummary {
		return nil
	}
	out := map[netip.Prefix]uint8{}
	if r.cfg.AF.AutoSummary && !r.v6 {
		for p, h := range r.local {
			if c := classfulNet(p.Addr()); !h.rt.Ext && c.Bits() < p.Bits() && c != classfulNet(i.src) {
				out[c] = 5
			}
		}
	}
	for _, s := range i.conf.Summaries {
		if p, err := netip.ParsePrefix(s.Prefix); err == nil {
			out[p] = uint8(cmp.Or(s.Distance, 5))
		}
	}
	return out
}

// settle brings the summaries up to date. One summary may be a component of another, so
// it goes on until nothing changes.
func (r *EIGRP) settle() {
	any := r.cfg.AF.AutoSummary || len(r.summed) > 0
	for _, i := range r.ifs {
		any = any || len(i.conf.Summaries) > 0
	}
	if !any || len(r.d.dirty) == 0 {
		return
	}
	want := map[netip.Prefix]uint8{}
	for _, i := range r.ifs {
		for p, ad := range r.summariesOf(i) {
			if o, ok := want[p]; !ok || ad < o {
				want[p] = ad
			}
		}
	}
	old := r.summed
	r.summed = want
	for p := range old {
		if _, ok := want[p]; !ok {
			r.setLocal(p)
		}
	}
	list := slices.SortedFunc(maps.Keys(want), func(a, b netip.Prefix) int { return cmp.Or(b.Bits()-a.Bits(), a.Addr().Compare(b.Addr())) })
	for _, p := range list { // the longest first: they are components of the shorter
		if ad := old[p]; ad != want[p] {
			r.d.dirty[p] = true
		}
		r.setLocal(p)
	}
}

// ---- the RIB

func (r *EIGRP) metric32(dist uint64) (uint32, bool) {
	dist &^= eigrpExternal
	if r.m.Wide {
		dist /= uint64(cmp.Or(r.cfg.AF.RIBScale, 128))
	}
	return uint32(min(dist, 1<<32-1)), dist < 1<<32-1
}

func (r *EIGRP) syncRIB(p netip.Prefix) {
	rt := r.ribRoute(p)
	if rt == nil {
		if r.inRIB[p] {
			delete(r.inRIB, p)
			r.mrib.Delete(r.cfg.AF.proto(), p)
		}
		return
	}
	r.inRIB[p] = true
	r.mrib.Set(rt)
}

func (r *EIGRP) ribRoute(p netip.Prefix) *Route {
	e := r.d.dests[p]
	if e == nil || e.dist >= eigrpInfDist {
		return nil
	}
	ways := e.feasible(r.cfg.AF.Variance, min(r.cfg.AF.maxPaths(), ospfMaxPaths))
	if len(ways) == 0 {
		return nil
	}
	metric, ok := r.metric32(e.dist)
	if !ok {
		return nil // "FD is Inaccessible": advertised, but too far for the RIB's 32 bits
	}
	proto := r.cfg.AF.proto()
	if !e.succ.Addr.IsValid() {
		if e.paths[e.succ].kind == "summary" && r.summed[p] != 0 && r.summed[p] != 255 {
			return &Route{Prefix: p, Proto: proto, Distance: r.summed[p], Metric: metric, Type: "blackhole"}
		}
		return nil // it is in the RIB already
	}
	rt := &Route{Prefix: p, Proto: proto, Distance: r.cfg.distance(e.rep.rt.Ext), Metric: metric, Tag: e.rep.rt.X.Tag}
	if rt.Distance == 255 {
		return nil
	}
	var hops []PathNH
	even := true
	for _, k := range ways {
		even = even && e.paths[k].dist == e.dist
	}
	for _, k := range ways {
		n, h := r.nbrs[k], e.paths[k]
		if n == nil || h == nil {
			continue
		}
		nh := PathNH{Addr: k.Addr, Ifindex: n.i.Index}
		if h.rt.NextHop.IsValid() {
			nh.Addr = h.rt.NextHop
		}
		if !even { // the share falls as the metric grows, as "traffic-share balanced"
			d := h.dist &^ eigrpExternal
			nh.Weight = uint8(max(100*(e.dist&^eigrpExternal)/max(d, 1), 1))
		}
		if _, near := n.i.subnetOf(nh.Addr); !near && !r.v6 {
			rt.Onlink = true // an unnumbered link
		}
		hops = appendPath(hops, nh)
	}
	if len(hops) == 0 {
		return nil
	}
	rt.NextHop, rt.Ifindex, rt.Weight, rt.Alt = hops[0].Addr, hops[0].Ifindex, hops[0].Weight, hops[1:]
	return rt
}

// ---- what neighbors are told

// eAdv is what a neighbor was told about a prefix.
type eAdv struct {
	rt eRoute
}

func (a eAdv) reachable() bool { return a.rt.Vec.reachable() }

// advert is what neighbor n is told about p now.
func (r *EIGRP) advert(n *eNbr, p netip.Prefix, sums map[netip.Prefix]uint8) eAdv {
	e := r.d.dests[p]
	none := eAdv{eRoute{Prefix: p, Vec: eigrpUnreachable, RID: addrToU32(r.rid())}}
	if e == nil {
		return none
	}
	none.rt.Ext, none.rt.X = e.rep.rt.Ext, e.rep.rt.X
	if e.dist >= eigrpInfDist || !e.rep.vec.reachable() {
		return none
	}
	i, own := n.i, !e.succ.Addr.IsValid()
	rt := eRoute{Prefix: p, Vec: e.rep.vec, Ext: e.rep.rt.Ext, X: e.rep.rt.X, RID: e.rep.rt.RID}
	kind := e.rep.kind
	switch {
	case !own && e.succ.If == i.Name && !isOff(i.conf.SplitHorizon):
		return none
	case own && kind == "connected" && !rt.Ext && p.Contains(n.Addr):
		return none // the link itself
	case own && kind == "summary" && sums[p] == 0:
		return none // only where it is configured
	}
	for s := range sums {
		if s.Bits() < p.Bits() && s.Contains(p.Addr()) {
			return none
		}
	}
	if f := r.cfg.AF.stubFlags(); f != 0 && !stubTells(f, own, kind, rt.Ext) || !r.permitted(true, i, p) {
		return none
	}
	if o := r.cfg.offset(true, i.Name, p); o != 0 {
		rt.Vec = r.lengthen(rt.Vec, o)
	}
	if !own && e.succ.If == i.Name && isOff(i.conf.NextHopSelf) {
		if rt.NextHop = e.succ.Addr; e.rep.rt.NextHop.IsValid() {
			rt.NextHop = e.rep.rt.NextHop
		}
	}
	return eAdv{rt}
}

// stubTells: what a stub router advertises. Routes learned from neighbors never go on.
func stubTells(f uint16, own bool, kind string, ext bool) bool {
	switch {
	case !own:
		return false
	case kind == "summary":
		return f&eigrpStubSummary != 0
	case kind == "connected" && !ext:
		return f&eigrpStubConnected != 0
	case kind == "static" && f&eigrpStubStatic != 0:
		return true
	}
	return f&eigrpStubRedist != 0
}

// lengthen adds an offset to the metric by way of the delay.
func (r *EIGRP) lengthen(v eVec, offset uint64) eVec {
	ps := (offset + 255) / 256 * eigrpTens
	if r.m.Wide {
		ps = (offset*1_000_000 + 65535) / 65536
	}
	if v.Delay+ps >= eigrpDelayInf {
		return eigrpUnreachable
	}
	v.Delay += ps
	return v
}

func (r *EIGRP) permitted(out bool, i *eIf, p netip.Prefix) bool {
	for _, l := range r.cfg.AF.DistributeLists {
		if l.Out != out || l.Interface != "" && l.Interface != i.Name {
			continue
		}
		if l.Prefix != "" {
			if r.pol.hasPrefixList(l.Prefix, r.v6) && !r.pol.PrefixListPermits(l.Prefix, p) {
				return false
			}
		} else if !aclPermitsNet(r.cfg.ACLs, l.List, p.Addr()) {
			return false
		}
	}
	return true
}

// evaluate is a neighbor's way to a prefix after the inbound filters, nil when it is none.
func (r *EIGRP) evaluate(n *eNbr, p netip.Prefix) *ePath {
	rt, ok := n.in[p]
	if !ok || !r.permitted(false, n.i, p) {
		return nil
	}
	me := addrToU32(r.rid())
	if rt.Ext && rt.X.RID == me || rt.RID == me {
		return nil // this router's own route
	}
	h := &ePath{rt: rt, rd: r.m.composite(rt.Vec)}
	v := rt.Vec
	if o := r.cfg.offset(false, n.i.Name, p); o != 0 {
		v = r.lengthen(v, o)
	}
	h.vec = v.add(n.i.link)
	if int(h.vec.Hops) > r.cfg.AF.maxHops() {
		return nil
	}
	h.dist = r.m.composite(h.vec)
	if h.rd >= eigrpInfDist || h.dist >= eigrpInfDist {
		return nil
	}
	h.dist = max(h.dist, h.rd+1)
	if rt.Ext {
		h.rd, h.dist = h.rd|eigrpExternal, h.dist|eigrpExternal
	}
	return h
}

// reevaluate looks at everything a neighbor said again: a filter, an offset or the link changed.
func (r *EIGRP) reevaluate(n *eNbr) {
	for p := range n.in {
		h := r.evaluate(n, p)
		var was *ePath
		if e := r.d.dests[p]; e != nil {
			was = e.paths[n.ePeer]
		}
		if h == nil && was == nil || h != nil && was != nil && *h == *was {
			continue
		}
		r.d.event(dualUpdate, n.ePeer, p, h)
	}
}

// ---- carrying it out

// flush does what DUAL asked for since the last time.
func (r *EIGRP) flush() {
	if !r.started {
		return
	}
	r.settle()
	d := r.d
	if len(d.dirty)+len(d.queries)+len(d.replies) == 0 {
		r.pumpAll()
		return
	}
	dirty := slices.SortedFunc(maps.Keys(d.dirty), comparePrefix)
	for _, p := range dirty {
		r.syncRIB(p)
	}
	// a set per neighbor: a prefix may have been asked for twice since the last flush
	collect := func(l []eQuery, still func(eQuery) bool) map[ePeer][]netip.Prefix {
		sets := map[ePeer]map[netip.Prefix]bool{}
		for _, q := range l {
			if still(q) {
				if sets[q.to] == nil {
					sets[q.to] = map[netip.Prefix]bool{}
				}
				sets[q.to][q.p] = true
			}
		}
		out := map[ePeer][]netip.Prefix{}
		for k, s := range sets {
			out[k] = slices.SortedFunc(maps.Keys(s), comparePrefix)
		}
		return out
	}
	queries := collect(d.queries, func(q eQuery) bool {
		e := d.dests[q.p]
		return e != nil && e.active && e.waiting[q.to] != nil // else it is over already
	})
	replies := collect(d.replies, func(eQuery) bool { return true })
	d.queries, d.replies = nil, nil
	clear(d.dirty)
	byIf := map[string][]*eNbr{}
	for _, n := range r.sortedNbrs() {
		if n.up {
			byIf[n.If] = append(byIf[n.If], n)
		} else if ps := replies[n.ePeer]; len(ps) > 0 {
			// It is up on its side already and waits: nbrUp answers. Not now: it is not
			// asked yet when this router's distance grows, so the answer would be a
			// distance that no longer holds when it arrives, and make a loop.
			for _, p := range ps {
				n.asks[p] = true
			}
		}
	}
	for _, ifn := range slices.Sorted(maps.Keys(byIf)) {
		l := byIf[ifn]
		sums := r.summariesOf(l[0].i)
		r.sendAll(l, eigrpQuery, func(n *eNbr) [][]byte { return r.tell(n, queries[n.ePeer], sums, true) })
		r.sendAll(l, eigrpReply, func(n *eNbr) [][]byte { return r.tell(n, replies[n.ePeer], sums, true) })
		r.sendAll(l, eigrpUpdate, func(n *eNbr) [][]byte { return r.tell(n, dirty, sums, false) })
	}
	r.pumpAll()
}

// tell encodes prefixes for a neighbor, as the payloads of as many packets as it takes.
// Without all, only what is news to it, and nothing about active routes.
func (r *EIGRP) tell(n *eNbr, ps []netip.Prefix, sums map[netip.Prefix]uint8, all bool) (out [][]byte) {
	room := n.i.room()
	var b []byte
	for _, p := range ps {
		if e := r.d.dests[p]; !all && e != nil && e.active {
			continue
		}
		a := r.advert(n, p, sums)
		was, had := n.sent[p]
		if !all && (had && was == a || !had && !a.reachable()) {
			continue
		}
		if had && !was.reachable() && !a.reachable() && !all {
			n.sent[p] = a
			continue
		}
		n.sent[p] = a
		rt := a.rt
		if e := r.d.dests[p]; e != nil {
			rt.Active = e.active && n.wide
		}
		t := encodeERoute(rt, n.wide)
		if len(b)+len(t) > room && len(b) > 0 {
			out = append(out, b)
			b = nil
		}
		b = append(b, t...)
	}
	if len(b) > 0 {
		out = append(out, b)
	}
	return out
}

// room is how much of a packet is left for routes.
func (i *eIf) room() int {
	return min(max(i.MTU, 576), 9000) - 40 - eigrpHeaderLen - 56
}
