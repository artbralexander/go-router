package main

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// RIP version 1 and 2 (RFC 1058, RFC 2453) and RIPng (RFC 2080): one engine, one
// instance per protocol and routing table. The configuration is in rip_config.go, the
// messages in rip_msg.go, the sockets in rip_linux.go.
//
// What is advertised is computed whole for each interface address (outRoutes) and compared
// with what was sent there last (ripOut.sent): a triggered update is the difference, and
// a prefix that is no longer advertised, whatever the reason (gone, filtered, summarized,
// learned back over that link), is withdrawn with metric 16.
//
// Metrics are kept as IOS shows them: for RIP the hop count as received (a neighbor's own
// network is 1 hop away) and one more when sent on; for RIPng the interface's
// metric-offset (1) is added on receipt. On the wire both agree with the RFCs.
// ============================================================================

const (
	ripTick       = time.Second
	ripScanEvery  = 2 * time.Second
	ripGoneRepeat = 3 // regular updates that repeat a withdrawal
)

type ripConn interface {
	// Send sends from port 520/521 and address src (invalid: the kernel's choice).
	Send(src netip.Addr, dst netip.AddrPort, b []byte) error
	// Recv returns the hop limit of an IPv6 packet, -1 when it is not known.
	Recv(b []byte) (n int, from netip.AddrPort, hop int, err error)
	Close() error
}

// ripPath is one way to a learned prefix.
type ripPath struct {
	From    netip.Addr // the neighbor that advertises it
	NextHop netip.Addr
	If      string
	Ifindex int
	Tag     uint16
	Heard   time.Time
}

// ripLocal is a prefix this router originates.
type ripLocal struct {
	Kind    string // "connected" (an interface in RIP), "default", or the redistributed protocol
	Metric  uint32
	Tag     uint16
	NextHop netip.Addr
	Ifindex int
}

type ripEntry struct {
	local  *ripLocal
	paths  []ripPath
	metric uint32
	// a dead prefix is advertised with metric 16 until dieAt; until holdUntil only its old
	// neighbors, or a route at least as good as the lost one, bring it back
	dead      bool
	was       []netip.Addr
	wasMetric uint32
	holdUntil time.Time
	dieAt     time.Time
	since     time.Time
}

type ripSent struct {
	ripRTE
	gone int // > 0: no longer advertised, still to be repeated with metric 16
}

// ripOut is one stream of updates: from an address of an interface, in a version.
type ripOut struct {
	src     netip.Prefix // RIPng: the link-local address
	version int
	sent    map[netip.Prefix]ripSent
}

type ripOutKey struct {
	src     netip.Prefix
	version int
}

type ripIf struct {
	dvIface
	conf    ripIfRun
	passive bool
	conn    ripConn
	stopped atomic.Bool
	outs    map[ripOutKey]*ripOut
	openErr string

	rxUpdates, txUpdates, rxBad uint64
}

type ripNbrKey struct {
	addr netip.Addr
	ifn  string
}

type ripNbr struct {
	heard            time.Time
	version          int
	seq              uint32 // last MD5 sequence number
	badPkts, badRtes uint64
	bfdStop          func()
}

type ripRx struct {
	i    *ripIf
	from netip.AddrPort
	hop  int
	data []byte
}

// RIP is a running RIP or RIPng instance.
type RIP struct {
	mu   sync.Mutex
	cfg  *ripRun
	vrf  string
	mrib *MainRIB
	bfd  *BFD
	pol  *routePolicy
	log  *slog.Logger

	ifs   map[string]*ripIf
	table map[netip.Prefix]*ripEntry
	nbrs  map[ripNbrKey]*ripNbr
	noMet map[string]bool // redistributed protocols left out for want of a metric

	rx   chan ripRx
	kick chan struct{}

	started               bool
	live                  *liveState // rip_live.go
	nextUpdate, nextFlash time.Time
	lastScan              time.Time
	flash                 bool // a triggered update is due
	md5Seq                uint32
	warned                map[string]bool
	flashes, updates      uint64

	// replaced by tests
	now    func() time.Time
	rng    func(int64) int64
	scan   func() []dvIface
	open   func(d *dvIface, ng bool) (ripConn, error)
	kernel dvKernel[ripConn]
	sync   bool // connections deliver by calling receive; no goroutines
}

func newRIP(vrf string, cfg *ripRun, mrib *MainRIB) *RIP {
	r := &RIP{cfg: cfg, vrf: vrf, mrib: mrib, log: slog.With("proto", cfg.proto()),
		ifs: map[string]*ripIf{}, table: map[netip.Prefix]*ripEntry{}, nbrs: map[ripNbrKey]*ripNbr{},
		noMet: map[string]bool{}, warned: map[string]bool{},
		rx: make(chan ripRx, 1024), kick: make(chan struct{}, 1),
		now: time.Now, rng: rand.Int63n, scan: func() []dvIface { return dvScan(vrf) }, open: openRIPSocket}
	if vrf != "" {
		r.log = r.log.With("vrf", vrf)
	}
	return r
}

func (r *RIP) setPolicy(p *routePolicy) {
	r.mu.Lock()
	r.pol = p
	r.mu.Unlock()
}

// Run is the instance's main loop.
func (r *RIP) Run(ctx context.Context) error {
	ch := r.mrib.Subscribe()
	defer r.mrib.Unsubscribe(ch)
	t := time.NewTicker(ripTick)
	defer t.Stop()
	r.mu.Lock()
	r.begin()
	r.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			r.mu.Lock()
			r.goodbye()
			r.mu.Unlock()
			return nil
		case p := <-r.rx:
			r.mu.Lock()
			r.receive(p)
			r.flashNow()
			r.mu.Unlock()
		case <-ch:
			r.mu.Lock()
			r.updateLocal()
			r.flashNow()
			r.mu.Unlock()
		case <-r.kick:
			r.mu.Lock()
			r.flashNow()
			r.mu.Unlock()
		case <-t.C:
			r.mu.Lock()
			r.tick()
			r.mu.Unlock()
		}
	}
}

func (r *RIP) begin() {
	over := r.takeOver() // rip_live.go
	r.started = true
	r.watchIfaces()
	r.updateLocal()
	if over {
		return
	}
	r.nextUpdate = r.now().Add(time.Duration(r.rng(int64(time.Second))) + time.Second)
}

// goodbye tells the neighbors that this router's routes are gone and closes the sockets.
func (r *RIP) goodbye() {
	r.started = false
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		r.closeIf(r.ifs[n], true)
	}
	r.kernel.keep(nil)
}

// shutdown releases what a stopped instance still holds. The table goes too: a supervised
// restart begins from nothing.
func (r *RIP) shutdown() {
	r.mu.Lock()
	r.goodbye()
	for k, n := range r.nbrs {
		n.stopBFD()
		delete(r.nbrs, k)
	}
	clear(r.table)
	l := r.live
	r.live = nil
	r.mu.Unlock()
	r.mrib.Flush(r.cfg.proto())
	l.done(r.mrib) // dv_live.go
}

func (n *ripNbr) stopBFD() {
	if n.bfdStop != nil {
		n.bfdStop()
		n.bfdStop = nil
	}
}

func (r *RIP) reconfigure(cfg *ripRun) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfg = cfg
	if !r.started {
		return
	}
	clear(r.warned)
	r.watchIfaces()
	r.updateLocal()
	// inbound filters, distances and maximum-paths may have changed: drop what is no longer
	// accepted and ask the neighbors for what was refused before
	now := r.now()
	for p, e := range r.table {
		if e.local != nil || e.dead {
			continue
		}
		e.paths = slices.DeleteFunc(e.paths, func(h ripPath) bool {
			i := r.ifs[h.If]
			return i == nil || !r.permitted(false, i, p, h.From) || r.cfg.distanceOf(h.From, p) == 255
		})
		if n := r.cfg.maxPaths(); len(e.paths) > n {
			e.paths = e.paths[:n]
		}
		if len(e.paths) == 0 {
			r.kill(p, e, now, false)
		} else {
			r.install(p, e)
		}
	}
	for _, i := range r.ifs {
		r.request(i)
	}
	for _, n := range r.nbrs {
		if !r.cfg.Conf.BFD {
			n.stopBFD()
		}
	}
	if u := now.Add(r.cfg.timers().update); r.nextUpdate.After(u) {
		r.nextUpdate = u
	}
	r.trigger()
}

// ---- interfaces

// watchIfaces follows the interfaces: which exist, are up and belong to the protocol.
func (r *RIP) watchIfaces() {
	r.lastScan = r.now()
	seen := map[string]bool{}
	changed := false
	l, ok := r.interfaces()
	if !ok {
		r.lastScan = time.Time{}
		return
	}
	for _, d := range l {
		conf, passive, ok := r.cfg.iface(&d)
		if !ok || !d.Up {
			continue
		}
		seen[d.Name] = true
		i := r.ifs[d.Name]
		if i != nil && i.Index != d.Index {
			r.closeIf(i, false)
			i = nil
		}
		fresh := i == nil
		if fresh {
			i = &ripIf{dvIface: d, outs: map[ripOutKey]*ripOut{}}
			r.ifs[d.Name] = i
			r.log.Info("interface added", "if", d.Name)
		}
		if fresh || !i.dvIface.equal(&d) {
			changed = true
		}
		if passive && !i.passive && !fresh {
			r.withdrawAll(i)
		}
		i.dvIface, i.conf, i.passive = d, conf, passive
		if i.conn == nil && !d.Loop {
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
			i.conn, i.openErr = c, ""
			i.stopped.Store(false)
			if !r.sync {
				go r.recvLoop(i, c)
			}
			r.request(i)
			r.update(i, false)
		}
	}
	for n, i := range r.ifs {
		if !seen[n] {
			r.log.Info("interface removed", "if", n)
			r.closeIf(i, true)
			changed = true
		}
	}
	r.kernel.keep(r.wants)
	if changed && r.started {
		r.updateLocal()
	}
}

func (r *RIP) followLinks(up func(index int) bool) {
	r.mu.Lock()
	r.scan = dvLinked(r.scan, up)
	r.mu.Unlock()
}

// linkEvent handles a report about the link of interface index, called name. A lost link takes
// the interface down at once, although it may be back by now: its routes go in the next update.
func (r *RIP) linkEvent(index int, name string, up bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hit := up && r.ifs[name] == nil
	if !up {
		for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
			if i := r.ifs[n]; i.Index == index && !i.Loop {
				r.log.Info("interface lost its link", "if", n)
				r.closeIf(i, false)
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
	r.trigger()
}

// interfaces lists the interfaces; ok is false while the kernel has told nothing.
func (r *RIP) interfaces() ([]dvIface, bool) {
	if r.sync {
		return r.scan(), true
	}
	return r.kernel.list(r.scan)
}

func (r *RIP) connect(d dvIface) (ripConn, error) {
	if r.sync {
		return r.open(&d, r.cfg.NG)
	}
	return r.kernel.open(d, func(d *dvIface) (ripConn, error) { return r.open(d, r.cfg.NG) })
}

func (r *RIP) disconnect(i *ripIf) {
	i.stopped.Store(true)
	if r.sync {
		i.conn.Close()
	} else {
		lateClose(i.conn)
	}
	i.conn = nil
}

// wants tells whether a socket that was opened late is still for an interface of this instance.
func (r *RIP) wants(p dvPort) bool {
	i := r.ifs[p.name]
	return i != nil && i.Index == p.index && i.conn == nil && !i.passive
}

// closeIf takes an interface out: its neighbors' routes go at once.
func (r *RIP) closeIf(i *ripIf, tell bool) {
	if i.conn != nil {
		if tell {
			r.withdrawAll(i)
		}
		r.disconnect(i)
	}
	delete(r.ifs, i.Name)
	now := r.now()
	for p, e := range r.table {
		n := len(e.paths)
		e.paths = slices.DeleteFunc(e.paths, func(h ripPath) bool { return h.If == i.Name })
		if n == len(e.paths) {
			continue
		}
		if len(e.paths) == 0 {
			r.kill(p, e, now, false)
		} else {
			r.install(p, e)
		}
	}
	for k, n := range r.nbrs {
		if k.ifn == i.Name {
			n.stopBFD()
			delete(r.nbrs, k)
		}
	}
}

func (r *RIP) recvLoop(i *ripIf, c ripConn) {
	buf := make([]byte, 65536)
	for {
		n, from, hop, err := c.Recv(buf)
		if err != nil {
			if !i.stopped.Load() {
				r.log.Warn("receive failed, reopening the socket", "if", i.Name, "err", err)
				c.Close()
				r.mu.Lock()
				if i.conn == c {
					i.conn = nil // watchIfaces opens another
				}
				r.mu.Unlock()
			}
			return
		}
		p := ripRx{i: i, from: netip.AddrPortFrom(from.Addr().Unmap().WithZone(""), from.Port()), hop: hop, data: slices.Clone(buf[:n])}
		select {
		case r.rx <- p:
		default: // the main loop is behind: a lost update is repeated in 30 seconds
		}
	}
}

// ---- timers

func (r *RIP) tick() {
	if !r.started {
		return // handed over (rip_live.go)
	}
	now := r.now()
	if now.Sub(r.lastScan) >= ripScanEvery {
		r.watchIfaces()
	}
	t := r.cfg.timers()
	for p, e := range r.table {
		if e.dead {
			if !now.Before(e.dieAt) {
				delete(r.table, p)
			}
			continue
		}
		if e.local != nil {
			continue
		}
		n := len(e.paths)
		last := lastHeard(e)
		e.paths = slices.DeleteFunc(e.paths, func(h ripPath) bool { return now.Sub(h.Heard) >= t.invalid })
		switch {
		case len(e.paths) == n:
		case len(e.paths) == 0:
			r.kill(p, e, last, true)
			e.holdUntil = now.Add(t.holddown)
			if r.cfg.NG {
				e.dieAt = now.Add(t.flush)
			}
		default:
			r.install(p, e)
		}
	}
	for k, n := range r.nbrs {
		if now.Sub(n.heard) >= t.invalid {
			n.stopBFD()
			delete(r.nbrs, k)
		}
	}
	if !now.Before(r.nextUpdate) {
		for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
			r.update(r.ifs[n], false)
		}
		r.updates++
		r.flash = false
		// up to a sixth earlier, so that routers on a link do not fall into step
		r.nextUpdate = now.Add(t.update - time.Duration(r.rng(int64(t.update/6)+1)))
	}
	r.flashNow()
	r.liveTick(now) // rip_live.go
}

func lastHeard(e *ripEntry) time.Time {
	var t time.Time
	for _, h := range e.paths {
		if h.Heard.After(t) {
			t = h.Heard
		}
	}
	return t
}

// trigger asks for a triggered update.
func (r *RIP) trigger() {
	r.flash = true
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// flashNow sends a triggered update if one is due and the last is 1 to 5 seconds past.
func (r *RIP) flashNow() {
	now := r.now()
	if !r.flash || !r.started || now.Before(r.nextFlash) {
		return
	}
	r.flash = false
	r.flashes++
	r.nextFlash = now.Add(time.Second + time.Duration(r.rng(int64(4*time.Second))))
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		r.update(r.ifs[n], true)
	}
}

// ---- the table

// kill marks a prefix unreachable: it leaves the RIB and is advertised with metric 16 until
// it is flushed. heard is when it was last known to be good.
func (r *RIP) kill(p netip.Prefix, e *ripEntry, heard time.Time, hold bool) {
	now, t := r.now(), r.cfg.timers()
	e.dead, e.local, e.paths = true, nil, nil
	e.wasMetric, e.holdUntil = e.metric, time.Time{}
	e.metric = ripInfinity
	e.since = now
	if hold {
		e.holdUntil = now.Add(t.holddown)
	}
	switch {
	case r.cfg.NG:
		e.dieAt = now.Add(t.flush)
	case hold:
		e.dieAt = heard.Add(t.flush)
	default:
		e.dieAt = now.Add(max(t.flush-t.invalid, 2*t.update))
	}
	r.mrib.Delete(r.cfg.proto(), p)
	r.trigger()
}

// install offers a learned prefix to the RIB.
func (r *RIP) install(p netip.Prefix, e *ripEntry) {
	slices.SortFunc(e.paths, func(a, b ripPath) int {
		if c := a.NextHop.Compare(b.NextHop); c != 0 {
			return c
		}
		return a.Ifindex - b.Ifindex
	})
	var hops []PathNH
	for _, h := range e.paths {
		hops = appendPath(hops, PathNH{Addr: h.NextHop, Ifindex: h.Ifindex})
	}
	rt := &Route{Prefix: p, NextHop: hops[0].Addr, Ifindex: hops[0].Ifindex, Alt: hops[1:], Proto: r.cfg.proto(),
		Distance: r.cfg.distanceOf(e.paths[0].From, p), Metric: e.metric, Tag: uint32(e.paths[0].Tag)}
	if i := r.ifs[e.paths[0].If]; i != nil && !r.cfg.NG {
		_, near := i.subnetOf(rt.NextHop)
		rt.Onlink = !near // an unnumbered link: no route leads to the neighbor
	}
	r.mrib.Set(rt)
}

// learn takes one advertised route; metric already includes the offsets.
func (r *RIP) learn(i *ripIf, from netip.Addr, rte ripRTE, metric uint32) {
	now, p := r.now(), rte.Prefix
	e := r.table[p]
	if e != nil && e.local != nil {
		return // our own
	}
	path := ripPath{From: from, NextHop: from, If: i.Name, Ifindex: i.Index, Tag: rte.Tag, Heard: now}
	if rte.NextHop.IsValid() {
		path.NextHop = rte.NextHop
	}
	if e == nil || e.dead {
		if metric >= ripInfinity {
			return
		}
		if e != nil && now.Before(e.holdUntil) && metric > e.wasMetric && !slices.Contains(e.was, from) {
			return // holddown: no worse route from somebody else
		}
		r.table[p] = &ripEntry{metric: metric, paths: []ripPath{path}, since: now, was: []netip.Addr{from}}
		r.install(p, r.table[p])
		r.trigger()
		return
	}
	k := slices.IndexFunc(e.paths, func(h ripPath) bool { return h.From == from && h.If == i.Name })
	switch {
	case k >= 0 && metric == e.metric:
		same := e.paths[k].NextHop == path.NextHop && e.paths[k].Tag == path.Tag
		e.paths[k] = path
		if !same {
			r.install(p, e)
			r.trigger()
		}
		return
	case metric < e.metric:
		e.paths, e.metric = []ripPath{path}, metric
	case k >= 0 && len(e.paths) > 1: // worse now: the others stay
		e.paths = slices.Delete(e.paths, k, k+1)
	case k >= 0 && metric >= ripInfinity:
		e.was = []netip.Addr{from}
		r.kill(p, e, now, true)
		return
	case k >= 0:
		e.paths[k], e.metric = path, metric
	case metric == e.metric && len(e.paths) < r.cfg.maxPaths():
		e.paths = append(e.paths, path)
	default:
		return
	}
	e.was = nil
	for _, h := range e.paths {
		e.was = append(e.was, h.From)
	}
	e.since = now
	r.install(p, e)
	r.trigger()
}

// updateLocal recomputes the prefixes this router originates.
func (r *RIP) updateLocal() {
	if !r.started {
		return
	}
	want := map[netip.Prefix]*ripLocal{}
	c := &r.cfg.Conf
	clear(r.noMet)
	mine := func(p netip.Prefix) bool { return p.Addr().Is6() == r.cfg.NG }
	for p, rt := range r.mrib.RedistSet(r.cfg.proto(), c.Redistribute) {
		if !mine(p) || p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() {
			continue
		}
		o := c.RedistOptions[rt.Proto]
		def := uint32(ripInfinity)
		switch {
		case c.DefaultMetric > 0:
			def = uint32(c.DefaultMetric)
		case rt.Proto == "connected" || rt.Proto == "static":
			def = 1
		}
		x, ok := igpApply(rt, o.Metric, 0, o.RouteMap, r.pol, def)
		if !ok {
			continue
		}
		if x.Metric >= ripInfinity {
			r.noMet[rt.Proto] = true
			continue
		}
		l := &ripLocal{Kind: rt.Proto, Metric: max(x.Metric, 1), NextHop: rt.NextHop, Ifindex: rt.Ifindex}
		if x.Tag <= 0xffff {
			l.Tag = uint16(x.Tag)
		}
		want[p] = l
	}
	for proto := range r.noMet {
		if !r.warned["metric "+proto] {
			r.warned["metric "+proto] = true
			r.log.Warn("redistributed routes have no metric and are not advertised: set \"metric\" on the redistribute line or \"default-metric\"", "from", proto)
		}
	}
	for _, i := range r.ifs {
		nets := i.V4
		if r.cfg.NG {
			nets = i.V6
		}
		for _, p := range nets {
			if r.cfg.NG || r.cfg.covers(p.Addr()) {
				want[p.Masked()] = &ripLocal{Kind: "connected", Metric: 1, Ifindex: i.Index}
			}
		}
	}
	if d := c.DefaultInfo; d != nil && !r.cfg.NG {
		p := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		rt := Route{Prefix: p}
		if x, ok := igpApply(rt, nil, 0, d.RouteMap, r.pol, 1); ok && x.Metric < ripInfinity {
			want[p] = &ripLocal{Kind: "default", Metric: max(x.Metric, 1)}
		}
	}
	changed, lost := false, false
	for p, l := range want {
		e := r.table[p]
		if e != nil && e.local != nil && *e.local == *l {
			continue
		}
		if e != nil && len(e.paths) > 0 {
			r.mrib.Delete(r.cfg.proto(), p)
		}
		r.table[p] = &ripEntry{local: l, metric: l.Metric, since: r.now()}
		changed = true
	}
	for p, e := range r.table {
		if e.local != nil && want[p] == nil {
			r.kill(p, e, r.now(), false)
			lost = true
		}
	}
	if changed {
		r.trigger()
	}
	if lost { // somebody else may have it
		for _, i := range r.ifs {
			r.request(i)
		}
	}
}

// ---- receiving

func (r *RIP) nbr(i *ripIf, a netip.Addr) *ripNbr {
	k := ripNbrKey{a, i.Name}
	n := r.nbrs[k]
	if n == nil {
		n = &ripNbr{heard: r.now()}
		r.nbrs[k] = n
	}
	return n
}

func (r *RIP) bad(i *ripIf, from netip.Addr, why string) {
	i.rxBad++
	if n := r.nbrs[ripNbrKey{from, i.Name}]; n != nil {
		n.badPkts++
	}
	r.log.Debug("message ignored", "if", i.Name, "from", from, "why", why)
}

func (r *RIP) receive(p ripRx) {
	i, from := p.i, p.from.Addr()
	if r.ifs[i.Name] != i || i.conn == nil {
		return // closed meanwhile
	}
	for _, x := range r.ifs {
		if x.owns(from) {
			return // our own message, back over another interface
		}
	}
	if r.cfg.NG {
		r.receiveNG(i, p)
		return
	}
	m, err := parseRIP(p.data)
	if err != nil {
		r.bad(i, from, err.Error())
		return
	}
	m.Version = min(m.Version, 2)
	if _, ok := i.subnetOf(from); !ok && !r.cfg.Conf.NoValidateSource {
		r.bad(i, from, "source is not on the interface's network")
		return
	}
	if m.Cmd == ripResponse && p.from.Port() != ripPort {
		r.bad(i, from, "response from another port")
		return
	}
	if !slices.Contains(r.cfg.recvVersions(i.conf), m.Version) {
		r.bad(i, from, "version not accepted here")
		return
	}
	if why := r.authentic(i, from, m, p.data); why != "" {
		r.bad(i, from, why)
		return
	}
	if m.Cmd == ripRequest {
		r.answer(i, p.from, m)
		return
	}
	n := r.nbr(i, from)
	r.heard(i, from, n, m)
	for _, rte := range m.Routes {
		if rte.noMask {
			rte.Prefix = maskFor(i, from, rte.Prefix.Addr())
		}
		if rte.NextHop.IsValid() {
			if i.owns(rte.NextHop) {
				continue // through us
			}
			if _, near := i.subnetOf(rte.NextHop); !near {
				rte.NextHop = netip.Addr{}
			}
		}
		r.accept(i, from, rte)
	}
}

func (r *RIP) receiveNG(i *ripIf, p ripRx) {
	from := p.from.Addr()
	m, err := parseRIPng(p.data)
	switch {
	case err != nil:
	case m.Cmd == ripRequest:
		r.answer(i, p.from, m)
		return
	case !from.IsLinkLocalUnicast():
		r.bad(i, from, "source is not a link-local address")
		return
	case p.from.Port() != ripngPort:
		r.bad(i, from, "response from another port")
		return
	case p.hop >= 0 && p.hop != 255:
		r.bad(i, from, "hop limit is not 255: not from this link")
		return
	}
	if err != nil {
		r.bad(i, from, err.Error())
		return
	}
	n := r.nbr(i, from)
	r.heard(i, from, n, m)
	for _, rte := range m.Routes {
		if rte.NextHop.IsValid() && rte.NextHop == i.LL {
			continue
		}
		r.accept(i, from, rte)
	}
}

func (r *RIP) heard(i *ripIf, from netip.Addr, n *ripNbr, m *ripMsg) {
	i.rxUpdates++
	n.heard, n.version = r.now(), m.Version
	n.badRtes += uint64(m.Bad)
	r.watchBFD(i, from, n)
}

func (r *RIP) watchBFD(i *ripIf, from netip.Addr, n *ripNbr) {
	if r.bfd == nil || n.bfdStop != nil || !r.cfg.bfdOn(i.conf) {
		if n.bfdStop != nil && !r.cfg.bfdOn(i.conf) {
			n.stopBFD()
		}
		return
	}
	local := i.LL
	if s, ok := i.subnetOf(from); ok && !r.cfg.NG {
		local = s.Addr()
	}
	ifn := i.Name
	n.bfdStop = r.bfd.Watch(from, local, ifn, false, "", func(up bool) {
		if up {
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.started { // else another process goes on (rip_live.go)
			r.nbrLost(ifn, from)
		}
	})
}

// nbrLost drops what a neighbor advertised: BFD says it is gone.
func (r *RIP) nbrLost(ifn string, a netip.Addr) {
	r.log.Warn("bfd down, dropping the neighbor's routes", "if", ifn, "nbr", a)
	now := r.now()
	for p, e := range r.table {
		n := len(e.paths)
		e.paths = slices.DeleteFunc(e.paths, func(h ripPath) bool { return h.If == ifn && h.From == a })
		switch {
		case n == len(e.paths):
		case len(e.paths) == 0:
			r.kill(p, e, now, false)
		default:
			r.install(p, e)
		}
	}
	for _, i := range r.ifs { // the others may know another way
		r.request(i)
	}
}

// accept filters one received route and puts it into the table.
func (r *RIP) accept(i *ripIf, from netip.Addr, rte ripRTE) {
	if !r.permitted(false, i, rte.Prefix, from) || r.cfg.distanceOf(from, rte.Prefix) == 255 {
		return
	}
	m := rte.Metric + r.cfg.offset(false, i.Name, rte.Prefix)
	if r.cfg.NG {
		m += uint32(i.conf.metricOffset())
	}
	r.learn(i, from, rte, min(m, ripInfinity))
}

// maskFor finds the mask of a version 1 route: that of the interface for a subnet of its
// network, that of the class otherwise; with host bits left it is a host route.
func maskFor(i *ripIf, from, a netip.Addr) netip.Prefix {
	p := classfulNet(a)
	if s, ok := i.subnetOf(from); ok && classfulNet(s.Addr()).Contains(a) && s.Bits() >= p.Bits() {
		p = netip.PrefixFrom(a, s.Bits()).Masked()
	}
	if p.Addr() != a {
		return netip.PrefixFrom(a, 32)
	}
	return p
}

// authentic checks a message's authentication; it returns why it fails.
func (r *RIP) authentic(i *ripIf, from netip.Addr, m *ripMsg, raw []byte) string {
	mode := i.conf.authMode()
	if mode == 0 {
		if m.Auth.Type != 0 {
			return "authenticated, but the interface has no authentication"
		}
		return ""
	}
	if m.Version < 2 || m.Auth.Type != mode {
		return "missing or different authentication"
	}
	c, ok := lookupKeyChain(i.conf.KeyChain)
	if !ok {
		return "key chain " + i.conf.KeyChain + " is not defined"
	}
	now := time.Now()
	if mode == ripAuthText {
		for _, k := range c.Keys {
			if _, ok := c.acceptKey(k.ID, now); ok && m.Auth.verify(raw, k.KeyString) {
				return ""
			}
		}
		return "wrong password"
	}
	good := false
	for _, k := range c.Keys { // the message carries 8 bits of the key ID
		if k.ID&0xff != m.Auth.KeyID {
			continue
		}
		if _, ok := c.acceptKey(k.ID, now); ok && m.Auth.verify(raw, k.KeyString) {
			good = true
			break
		}
	}
	if !good {
		return "wrong key or digest"
	}
	if n := r.nbrs[ripNbrKey{from, i.Name}]; n != nil && m.Auth.Seq < n.seq {
		return "old sequence number"
	}
	r.nbr(i, from).seq = m.Auth.Seq
	return ""
}

// sign is the authentication of a message to be sent; ok is false when the interface
// must authenticate and has no valid key.
func (r *RIP) sign(i *ripIf) (s ripSign, ok bool) {
	mode := i.conf.authMode()
	if mode == 0 {
		return s, true
	}
	c, found := lookupKeyChain(i.conf.KeyChain)
	k, valid := c.sendKey(time.Now())
	if !found || !valid {
		if w := "key " + i.Name; !r.warned[w] {
			r.warned[w] = true
			r.log.Warn("no valid key: nothing is sent on this interface", "if", i.Name, "key-chain", i.conf.KeyChain)
		}
		return s, false
	}
	r.md5Seq = max(r.md5Seq, uint32(r.now().Unix()))
	return ripSign{Type: mode, KeyID: k.ID, Key: k.KeyString, Seq: r.md5Seq}, true
}

// ---- sending

func (r *RIP) group(i *ripIf, version int) netip.Addr {
	switch {
	case r.cfg.NG:
		return ripngGroup
	case version == 1 || i.conf.V2Broadcast:
		return bcast4
	}
	return ripGroup
}

func (r *RIP) port() uint16 {
	if r.cfg.NG {
		return ripngPort
	}
	return ripPort
}

// destinations are where updates of an interface address go: the group, unless passive,
// and the configured neighbors on its subnet.
func (r *RIP) destinations(i *ripIf, src netip.Prefix, version int) []netip.AddrPort {
	var out []netip.AddrPort
	if !i.passive {
		out = append(out, netip.AddrPortFrom(r.group(i, version), r.port()))
	}
	for _, n := range r.cfg.Conf.Neighbors {
		if a, err := netip.ParseAddr(n); err == nil && src.Contains(a) && a != src.Addr() {
			out = append(out, netip.AddrPortFrom(a, r.port()))
		}
	}
	return out
}

func (r *RIP) sendTo(i *ripIf, src netip.Addr, dst netip.AddrPort, b []byte) {
	if i.conn == nil {
		return
	}
	// No zone: the socket is bound to the interface. Go would look a zone's name up in a
	// cache that lasts a minute, and an interface that was made again has another index.
	dst = netip.AddrPortFrom(dst.Addr().WithZone(""), dst.Port())
	if err := i.conn.Send(src, dst, b); err != nil {
		r.log.Debug("send failed", "if", i.Name, "to", dst, "err", err)
	}
}

// request asks the routers on a link for their tables.
func (r *RIP) request(i *ripIf) {
	if i.conn == nil {
		return
	}
	if r.cfg.NG {
		if i.LL.IsValid() {
			r.sendTo(i, i.LL, netip.AddrPortFrom(ripngGroup, ripngPort), encodeRIPngWholeRequest())
		}
		return
	}
	sign, ok := r.sign(i)
	if !ok {
		return
	}
	for _, src := range r.sources(i) {
		for _, v := range r.cfg.sendVersions(i.conf) {
			for _, dst := range r.destinations(i, src, v) {
				r.sendTo(i, src.Addr(), dst, encodeRIPWholeRequest(v, sign))
			}
		}
	}
}

// sources are the addresses an interface sends updates from.
func (r *RIP) sources(i *ripIf) []netip.Prefix {
	if r.cfg.NG {
		if i.LL.IsValid() {
			return []netip.Prefix{netip.PrefixFrom(i.LL, 64)}
		}
		return nil
	}
	var out []netip.Prefix
	for _, p := range i.V4 {
		// a second address in the same subnet (a VRRP address) sends nothing of its own
		if r.cfg.covers(p.Addr()) && !slices.ContainsFunc(out, func(q netip.Prefix) bool { return q.Contains(p.Addr()) }) {
			out = append(out, p)
		}
	}
	return out
}

// answer replies to a request (RFC 2453 section 3.9.1): the whole table as an update, or
// the metrics of the prefixes asked for, without split horizon.
func (r *RIP) answer(i *ripIf, to netip.AddrPort, m *ripMsg) {
	if i.passive && !slices.Contains(r.cfg.Conf.Neighbors, to.Addr().String()) {
		return
	}
	sign, ok := r.sign(i)
	if !ok {
		return
	}
	if !m.WholeTable {
		if len(m.Routes) == 0 {
			return
		}
		for k := range m.Routes {
			rte := &m.Routes[k]
			if rte.noMask {
				rte.Prefix = maskFor(i, to.Addr(), rte.Prefix.Addr())
			}
			rte.Metric, rte.NextHop = ripInfinity, netip.Addr{}
			if e := r.table[rte.Prefix]; e != nil && !e.dead {
				rte.Metric = r.wireMetric(e)
			}
		}
		r.sendRoutes(i, r.srcFor(i, to.Addr()), []netip.AddrPort{to}, max(m.Version, 1), m.Routes, sign)
		return
	}
	for _, src := range r.sources(i) {
		if !r.cfg.NG && !src.Contains(to.Addr()) && !r.cfg.Conf.NoValidateSource {
			continue
		}
		var list []ripRTE
		for _, rte := range r.outRoutes(i, src, m.Version) {
			if rte.Metric < ripInfinity {
				list = append(list, rte)
			}
		}
		r.sendRoutes(i, src.Addr(), []netip.AddrPort{to}, m.Version, list, sign)
		return
	}
}

func (r *RIP) srcFor(i *ripIf, to netip.Addr) netip.Addr {
	if r.cfg.NG {
		return i.LL
	}
	s, _ := i.subnetOf(to)
	return s.Addr()
}

func (r *RIP) sendRoutes(i *ripIf, src netip.Addr, dst []netip.AddrPort, version int, list []ripRTE, sign ripSign) {
	slices.SortFunc(list, func(a, b ripRTE) int {
		if r.cfg.NG { // routes that share a next hop entry together
			if c := a.NextHop.Compare(b.NextHop); c != 0 {
				return c
			}
		}
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c
		}
		return a.Prefix.Bits() - b.Prefix.Bits()
	})
	size := ripMaxRTE
	if sign.Type != 0 {
		size--
	}
	if r.cfg.NG {
		size = max((min(max(i.MTU, 1280), 9000)-52)/20, 2)
	}
	for len(list) > 0 {
		n, used := 0, 0
		var nh netip.Addr
		for n < len(list) {
			cost := 1
			if r.cfg.NG && list[n].NextHop != nh {
				nh, cost = list[n].NextHop, 2
			}
			if used+cost > size {
				break
			}
			used, n = used+cost, n+1
		}
		var b []byte
		if r.cfg.NG {
			b = encodeRIPng(ripResponse, list[:n])
		} else {
			b = encodeRIP(ripResponse, version, list[:n], sign)
		}
		for _, d := range dst {
			r.sendTo(i, src, d, b)
		}
		i.txUpdates++
		list = list[n:]
	}
}

// update sends the regular update of an interface, or with flash only what changed.
func (r *RIP) update(i *ripIf, flash bool) {
	r.updateWith(i, flash, func(src netip.Prefix, v int) map[netip.Prefix]ripRTE { return r.outRoutes(i, src, v) })
}

// withdrawAll advertises everything that was sent on an interface as unreachable.
func (r *RIP) withdrawAll(i *ripIf) {
	r.updateWith(i, true, func(netip.Prefix, int) map[netip.Prefix]ripRTE { return nil })
	clear(i.outs)
}

func (r *RIP) updateWith(i *ripIf, flash bool, routes func(src netip.Prefix, v int) map[netip.Prefix]ripRTE) {
	if i.conn == nil {
		return
	}
	sign, ok := r.sign(i)
	if !ok {
		return
	}
	keep := map[ripOutKey]bool{}
	for _, src := range r.sources(i) {
		for _, v := range r.cfg.sendVersions(i.conf) {
			dst := r.destinations(i, src, v)
			if len(dst) == 0 {
				continue
			}
			k := ripOutKey{src, v}
			keep[k] = true
			o := i.outs[k]
			if o == nil {
				o = &ripOut{src: src, version: v, sent: map[netip.Prefix]ripSent{}}
				i.outs[k] = o
			}
			r.sendRoutes(i, src.Addr(), dst, v, o.next(routes(src, v), flash), sign)
		}
	}
	for k := range i.outs {
		if !keep[k] {
			delete(i.outs, k)
		}
	}
}

// next is what to send so that the neighbors know want, and remembers it as sent.
func (o *ripOut) next(want map[netip.Prefix]ripRTE, flash bool) []ripRTE {
	var out []ripRTE
	for p, rte := range want {
		s, had := o.sent[p]
		if !had && rte.Metric >= ripInfinity {
			continue // nobody heard of it from here
		}
		if !flash || !had || s.gone > 0 || s.ripRTE != rte {
			out = append(out, rte)
		}
		o.sent[p] = ripSent{ripRTE: rte}
	}
	for p, s := range o.sent {
		if _, ok := want[p]; ok {
			continue
		}
		switch {
		case s.gone == 0 && s.Metric < ripInfinity:
			s.Metric, s.NextHop, s.gone = ripInfinity, netip.Addr{}, ripGoneRepeat
		case s.gone == 0: // a dead prefix that was flushed: it was advertised as such long enough
			delete(o.sent, p)
			continue
		case flash:
			continue
		default:
			if s.gone--; s.gone == 0 {
				delete(o.sent, p)
				continue
			}
		}
		o.sent[p] = s
		out = append(out, s.ripRTE)
	}
	return out
}

// wireMetric is the metric this router advertises for an entry.
func (r *RIP) wireMetric(e *ripEntry) uint32 {
	if e.local != nil || r.cfg.NG || e.dead {
		return min(e.metric, ripInfinity)
	}
	return min(e.metric+1, ripInfinity)
}

// outRoutes is everything the interface should advertise from address src in a version.
func (r *RIP) outRoutes(i *ripIf, src netip.Prefix, version int) map[netip.Prefix]ripRTE {
	want := make(map[netip.Prefix]ripRTE, len(r.table))
	major := netip.Prefix{}
	if !r.cfg.NG {
		major = classfulNet(src.Addr())
	}
	only := r.cfg.NG && i.conf.DefaultOnly
	for p, e := range r.table {
		if only {
			break
		}
		rte := ripRTE{Prefix: p, Metric: r.wireMetric(e)}
		switch {
		case e.local != nil:
			if e.local.Kind == "connected" && p.Contains(src.Addr()) && !r.cfg.NG || r.cfg.NG && e.local.Kind == "connected" && e.local.Ifindex == i.Index {
				continue // the link itself
			}
			rte.Tag = e.local.Tag
			// a router on this link is nearer than we are (RFC 2453 section 4.4)
			if nh := e.local.NextHop; nh.IsValid() && e.local.Ifindex == i.Index && version != 1 {
				if r.cfg.NG && nh.IsLinkLocalUnicast() || !r.cfg.NG && src.Contains(nh) && nh != src.Addr() {
					rte.NextHop = nh
				}
			}
		case len(e.paths) > 0:
			rte.Tag = e.paths[0].Tag
			if slices.ContainsFunc(e.paths, func(h ripPath) bool { return h.If == i.Name }) {
				if r.cfg.poison(i.conf) {
					rte.Metric = ripInfinity
				} else if r.cfg.splitHorizon(i.conf) {
					continue
				}
			}
		}
		if !r.permitted(true, i, p, netip.Addr{}) {
			continue
		}
		if rte.Metric < ripInfinity {
			rte.Metric = min(rte.Metric+r.cfg.offset(true, i.Name, p), ripInfinity)
		}
		// a summary stands for the prefixes inside it, with the best of their metrics
		sum, ok := i.conf.summaryFor(p)
		if !ok && !r.cfg.NG && p.Bits() > 0 {
			if version == 1 {
				switch {
				case major.Overlaps(p) && (p.Bits() == src.Bits() || p.Bits() == 32) && p.Bits() >= major.Bits():
				case major.Overlaps(p):
					continue // version 1 cannot say this mask
				case p.Bits() < classfulNet(p.Addr()).Bits():
					continue
				default:
					sum, ok = classfulNet(p.Addr()), true
				}
			} else if c := classfulNet(p.Addr()); r.cfg.Conf.AutoSummary && c != major && p.Bits() > c.Bits() {
				sum, ok = c, true
			}
		}
		if ok {
			if rte.Metric >= ripInfinity {
				continue
			}
			rte.Prefix, rte.NextHop, rte.Tag = sum, netip.Addr{}, 0
		}
		if version == 1 {
			rte.Tag = 0
		}
		if old, dup := want[rte.Prefix]; !dup || rte.Metric < old.Metric {
			want[rte.Prefix] = rte
		}
	}
	if r.cfg.NG && (i.conf.DefaultOriginate || i.conf.DefaultOnly) {
		p := netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		want[p] = ripRTE{Prefix: p, Metric: uint32(max(i.conf.DefaultMetric, 1))}
	}
	return want
}

// permitted applies the distribute lists of a direction: those for every interface and
// those for this one must all permit the prefix. A list with a gateway permits what comes from
// a neighbor in its gateway list, as far as its prefix list does.
func (r *RIP) permitted(out bool, i *ripIf, p netip.Prefix, from netip.Addr) bool {
	for _, l := range r.cfg.Conf.DistributeLists {
		if l.Out != out || l.Interface != "" && l.Interface != i.Name {
			continue
		}
		if l.Gateway != "" && r.pol.hasPrefixList(l.Gateway, false) && !r.pol.PrefixListPermits(l.Gateway, netip.PrefixFrom(from, from.BitLen())) {
			return false
		}
		if l.Prefix != "" {
			if r.pol.hasPrefixList(l.Prefix, p.Addr().Is6()) && !r.pol.PrefixListPermits(l.Prefix, p) {
				return false
			}
		} else if l.List != "" && !r.cfg.aclPermits(l.List, p.Addr()) {
			return false
		}
	}
	return true
}

// hasPrefixList: a filter that names a list nobody defined filters nothing, as on IOS.
func (p *routePolicy) hasPrefixList(name string, v6 bool) bool {
	if p == nil {
		return false
	}
	l := p.pl
	if v6 {
		l = p.pl6
	}
	_, ok := l[name]
	return ok
}
