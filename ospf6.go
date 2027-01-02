package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// OSPFv3 (RFC 5340): per-link operation over IPv6 link-local addresses, areas,
// DR/BDR election by router id, reliable flooding, inter-area prefixes, and
// AS-external origination for redistributed routes.
// ============================================================================

type OSPF6 struct {
	hold     frrHold          // igp_microloop.go
	lfa      *lfaResult       // fast-reroute, of the last SPF run (igp_lfa_proto.go)
	xlat     map[lsa6Key]bool // type 5 LSAs this router makes from type 7 ones
	xlatASBR bool             // it translates something, so it is an ASBR
	cfg      *OSPF6Config
	rid      uint32
	v4       bool // the IPv4 address family (ospf6_af.go)
	area     uint32
	mrib     *MainRIB
	log      *slog.Logger
	vrf      string // "" for the default instance (igp_vrf.go)

	mu       sync.Mutex
	areas    map[uint32]*ospf6Area
	ifaces   []*ospf6Iface
	lsdb     map[lsa6Key]*lsa6
	own      map[lsa6Key]*lsa6
	lastOrig map[lsa6Key]time.Time
	viewed   map[lsa6Key]*lsa6  // see view (ospf6_ext.go); nil: to be built
	bases    map[lsa6Key][]byte // our LSAs as originate got them
	seqs     lastSeqs[lsa6Key]  // of our flushed LSAs (ospf_seq.go)
	dirty    bool
	spfDirty bool
	redist   map[netip.Prefix]igpExternal
	routes   map[netip.Prefix]*Route
	table    map[netip.Prefix]*route6
	asbrs    map[uint32]*route6 // every reachable router
	ids      map[idKey6]uint32
	nextID   uint32
	rx       chan ospf6Rx

	qol               ospf6QoL       // protocols area (igp_policy.go)
	thr               ospfThrottler  // timers throttle spf/lsa (ospf_throttle.go)
	mm                ospf6MaxMetric // max-metric router-lsa (ospf6_maxmetric.go)
	sumPfxs           []areaRange    // summary-prefix (ospf6_opts.go), and the active summaries
	extSums, xlatSums map[netip.Prefix]ospfSumState
	gr                igpGR     // graceful restart, restarting side (ospf6_gr.go)
	pe                ospfPE    // PE-CE protocol of a VPN (ospf6_pe.go)
	sham              shamLinks // ospf6_sham.go
	vl                vlinks6   // ospf6_vlink.go
	sr                *SR       // sr_ospf6.go
	srs               ospf6SR
	srv6              func() *srv6Node // srv6_ospf6.go; nil: no SRv6 in this instance

	bfd       *BFD
	ctx       context.Context
	pending   []OSPF6IfaceConf
	asking    bool // the kernel has not answered yet about one of them
	lastWatch time.Time
	openSock  func(*ifaceInfo) (pktConn, error)
	resolve   func(name string) (*ifaceInfo, error)
	carrier   igpLinks                    // igp_linkdown.go
	links     lateIfaces[string, pktConn] // resolve and openSock, without waiting (late_iface.go)
}

type ospf6Rx struct {
	ifc      *ospf6Iface
	data     []byte
	src, dst netip.Addr
}

type ospf6Area struct {
	id     uint32
	ifaces []*ospf6Iface
	ranges []areaRange
	tree   *tree6
	// stub areas get no AS-external LSAs; noSummary also drops inter-area routes
	// in favor of a default route of cost defCost.
	stub, noSummary bool
	defCost         uint32
	// nssa areas carry type 7 LSAs instead of AS-external ones (RFC 3101)
	nssa, defOrig bool
	// ospf6_opts.go
	opt        OSPFNSSAConf
	nssaRanges []areaRange
	filter     ospfAreaFilters
}

type ospf6Iface struct {
	cfg     OSPF6IfaceConf
	ifc     *ifaceInfo
	conn    pktConn
	groups  lateWriter[netip.Addr] // joining and leaving AllDRouters
	area    uint32
	ar      *ospf6Area
	id      uint32      // interface id (the ifindex)
	inst    uint8       // instance ID of its packets
	sham    *shamLink   // set on a sham link (ospf6_sham.go)
	virt    *ospf6VLink // set on a virtual link (ospf6_vlink.go)
	p2p     bool
	p2mp    bool                     // ospf6_ifopts.go
	nbma    bool                     // every packet unicast to configured or heard neighbors
	polls   map[netip.Addr]time.Time // when a silent configured neighbor gets its next hello
	passive bool
	cost    uint16
	prio    uint8
	state   string
	dr, bdr uint32 // router ids
	nbrs    map[uint32]*ospf6Nbr
	authSeq map[uint32]uint64 // highest authentication sequence number seen per router
	helloAt time.Time
	waitEnd time.Time
	isDRm   bool
	stopped atomic.Bool
}

type ospf6Nbr struct {
	// graceful restart helper mode (RFC 5187): the neighbor stays in our LSAs while silent
	helper      bool
	helperUntil time.Time
	helping     atomic.Bool // helper, for BFD's callback, which must not wait for the lock
	bfdLost     bool        // BFD went down meanwhile, and no exchange has begun since
	bfdStop     func()
	bfdAddr     netip.Addr // the address bfdStop is about
	ifc         *ospf6Iface
	rid         uint32
	addr        netip.Addr // its link-local address
	ifID        uint32     // its interface id
	prio        uint8
	dr, bdr     uint32
	state       int
	last        time.Time

	master   bool
	ddSeq    uint32
	summary  []lsa6Key
	lastSent []byte
	sentLast bool
	lastRx   struct {
		valid bool
		seq   uint32
		flags uint8
	}
	ddRxmtAt time.Time
	guard    ddGuard // ospf_ddguard.go
	reqAt    time.Time
	lsReq    map[lsa6Key]*lsa6
	rxmt     map[lsa6Key]*lsa6
	rxmtAt   time.Time
	replied  time.Time // the last hello sent in answer to one (nbmaHelloIn)
}

func newOSPF6(cfg *OSPF6Config, rid netip.Addr, mrib *MainRIB) (*OSPF6, error) {
	cfg = activeOSPF6(cfg)
	area, err := netip.ParseAddr(cfg.Area)
	if err != nil || !area.Is4() {
		return nil, fmt.Errorf("ospf6 area must be dotted quad, got %q", cfg.Area)
	}
	o := &OSPF6{
		cfg: cfg, rid: addrToU32(rid), v4: cfg.v4, area: addrToU32(area), mrib: mrib,
		log:      slog.With("proto", cfg.logName()),
		areas:    map[uint32]*ospf6Area{},
		lsdb:     map[lsa6Key]*lsa6{},
		own:      map[lsa6Key]*lsa6{},
		lastOrig: map[lsa6Key]time.Time{},
		redist:   map[netip.Prefix]igpExternal{},
		routes:   map[netip.Prefix]*Route{},
		rx:       make(chan ospf6Rx, 256),
		openSock: openOSPF6Socket,
	}
	o.resolve = o.withFamily(resolveIface6)
	cfg.noteInstanceIDs(o.log)
	o.areaFor(o.area)
	o.applyAreas(cfg) // ospf6_opts.go
	o.sham.open = openShamSocket
	o.applyPE() // ospf6_sham.go
	return o, nil
}

func (o *OSPF6) areaFor(id uint32) *ospf6Area {
	if a := o.areas[id]; a != nil {
		return a
	}
	a := &ospf6Area{id: id}
	o.areas[id] = a
	return a
}

func (o *OSPF6) helloFor(i *ospf6Iface) time.Duration {
	if i.cfg.HelloInterval > 0 {
		return time.Duration(i.cfg.HelloInterval) * time.Second
	}
	return time.Duration(o.cfg.HelloInterval) * time.Second
}

func (o *OSPF6) deadFor(i *ospf6Iface) time.Duration {
	switch {
	case i.cfg.DeadInterval > 0:
		return time.Duration(i.cfg.DeadInterval) * time.Second
	case i.cfg.HelloInterval > 0:
		return 4 * time.Duration(i.cfg.HelloInterval) * time.Second
	}
	return time.Duration(o.cfg.DeadInterval) * time.Second
}

// attach puts interface i into area aid.
func (o *OSPF6) attach(i *ospf6Iface, aid uint32) {
	i.area, i.ar = aid, o.areaFor(aid)
	i.ar.ifaces = append(i.ar.ifaces, i)
	o.ifaces = append(o.ifaces, i)
}

func (o *OSPF6) initIface(ctx context.Context, ic OSPF6IfaceConf) (*ospf6Iface, error) {
	cfg := o.cfg
	passive := func(info *ifaceInfo) bool { return ic.Passive || info.Loop || cfg.passiveByDefault(info.Name, ic.Name) }
	info, conn, err := o.links.open(ic.Name, func() (*ifaceInfo, error) { return o.resolve(ic.Name) },
		func(info *ifaceInfo) (pktConn, error) {
			if passive(info) {
				return nil, nil
			}
			return o.openSock(info)
		})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*ospf6Iface, error) {
		if conn != nil {
			lateClose(conn)
		}
		return nil, err
	}
	if o.carrier.fails(info.Index) {
		return fail(noLink(info))
	}
	if passive(info) != (conn == nil) {
		return fail(errNotYet) // that changed while the socket was being opened
	}
	aid := o.area
	if ic.Area != "" {
		a, err := netip.ParseAddr(ic.Area)
		if err != nil {
			return fail(fmt.Errorf("bad area %q", ic.Area))
		}
		aid = addrToU32(a)
	}
	i := &ospf6Iface{cfg: ic, ifc: info, id: uint32(info.Index), inst: uint8(o.cfg.instanceOf(ic)), cost: 10, prio: 1, nbrs: map[uint32]*ospf6Nbr{}, authSeq: map[uint32]uint64{},
		passive: passive(info), area: aid}
	i.setNetKind()                                              // ospf6_ifopts.go
	i.cost = ospfIfCost(ic.Cost, info.Name, o.cfg.RefBandwidth) // ospf_autocost.go
	if ic.Priority != nil {
		i.prio = uint8(*ic.Priority)
	}
	switch {
	case i.passive:
		i.state = "Passive"
	case i.p2p:
		i.state = "Point-To-Point"
	case i.p2mp:
		i.state = "Point-To-Multipoint"
	default:
		i.state = "Waiting"
		i.waitEnd = time.Now().Add(o.deadFor(i))
	}
	if !i.passive {
		if cs, ok := conn.(interface{ DisableChecksum() error }); ok && ic.Auth != nil {
			if err := cs.DisableChecksum(); err != nil {
				return fail(fmt.Errorf("ospf6 %s: %w", info.Name, err))
			}
		}
		i.conn = conn
		go o.recvLoop(ctx, i)
	}
	return i, nil
}

func (o *OSPF6) detach(i *ospf6Iface) {
	i.stopped.Store(true)
	if i.conn != nil {
		lateClose(i.conn)
	}
	for _, n := range i.nbrs {
		o.nbrDown(n)
	}
	i.nbrs = map[uint32]*ospf6Nbr{}
	if i.sham != nil {
		i.sham.v6 = nil
	}
	if i.virt != nil {
		delete(o.vl.up, i.virt.vlKey)
	}
	o.ifaces = slices.DeleteFunc(o.ifaces, func(x *ospf6Iface) bool { return x == i })
	i.ar.ifaces = slices.DeleteFunc(i.ar.ifaces, func(x *ospf6Iface) bool { return x == i })
	o.dirty = true
}

func (o *OSPF6) watchIfaces() {
	if time.Since(o.lastWatch) < 2*time.Second || o.ctx == nil {
		return
	}
	o.lastWatch = time.Now()
	for _, i := range slices.Clone(o.ifaces) {
		if i.virtual() {
			continue
		}
		info, err := lookAttached(&o.carrier, i.ifc, &o.links, i.cfg.Name, func() (*ifaceInfo, error) { return o.resolve(i.cfg.Name) })
		if err == errNotYet {
			continue
		}
		if err == nil && info.Index == i.ifc.Index && info.LL == i.ifc.LL {
			// the MTU can change under a running adjacency ("mtu" applied after OSPF
			// started): database description packets carry it and check the
			// neighbor's against it, so a stale value keeps the neighbor in ExStart
			if info.MTU != i.ifc.MTU {
				o.log.Info("interface MTU changed", "if", i.ifc.Name, "from", i.ifc.MTU, "to", info.MTU)
				i.ifc.MTU = info.MTU
			}
			i.ifc.MTU6 = info.MTU6
			// Global addresses come and go under a running interface: a recreated one
			// has its link-local address, all OSPFv3 needs to start, before it gets
			// them. They are only advertised, so the adjacencies stay.
			if !slices.Equal(info.Addr6, i.ifc.Addr6) {
				o.log.Info("interface prefixes changed", "if", i.ifc.Name, "from", i.ifc.Addr6, "to", info.Addr6)
				i.ifc.Addr6 = info.Addr6
				o.dirty = true
				o.spfDirty = o.spfDirty || o.v4 // next hops may be on another subnet now
				o.updateRedist()
			}
			continue
		}
		o.log.Log(context.Background(), missLevel(err), "interface changed or gone", "if", i.ifc.Name, "err", err)
		if err != nil {
			o.linkLost(i) // igp_linkdown.go
		}
		o.detach(i)
		o.pending = append(o.pending, i.cfg)
	}
	var still []OSPF6IfaceConf
	o.asking = false
	for _, ic := range o.pending {
		i, err := o.initIface(o.ctx, ic)
		if err != nil {
			o.asking = o.carrier.unanswered(ic.Name, err) || o.asking
			if err == errNotYet {
				o.lastWatch = time.Time{} // see at the next tick
			}
			still = append(still, ic)
			continue
		}
		o.attach(i, i.area)
		o.dirty = true
		o.log.Info("interface up", "if", i.ifc.Name, "state", i.state, "cost", i.cost, "area", u32ToAddr(i.area))
	}
	o.pending = still
	o.links.keep(func(k string) bool {
		return slices.ContainsFunc(still, func(ic OSPF6IfaceConf) bool { return ic.Name == k })
	})
}

func (o *OSPF6) Run(ctx context.Context) error {
	o.mu.Lock()
	o.ctx = ctx     // under the lock: reconfigure reads it
	o.grBegin()     // ospf6_gr.go
	o.pending = nil // a change before this has queued every interface, and they open below
	for _, ic := range o.cfg.Interfaces {
		i, err := o.initIface(ctx, ic)
		if err != nil {
			o.log.Log(context.Background(), missLevel(err), "interface not ready, will retry", "if", ic.Name, "err", err)
			o.pending = append(o.pending, ic)
			o.asking = o.asking || err == errNotYet
			continue
		}
		o.attach(i, i.area)
		o.log.Info("interface up", "if", i.ifc.Name, "state", i.state, "cost", i.cost, "area", u32ToAddr(i.area))
	}
	o.dirty = true
	o.mu.Unlock()
	redistCh := o.mrib.Subscribe()
	defer o.mrib.Unsubscribe(redistCh)
	tick := time.NewTicker(ospfTick)
	defer tick.Stop()
	o.mu.Lock()
	o.updateRedist()
	o.timers()
	o.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			o.mu.Lock()
			o.goodbyeAll() // igp_goodbye.go
			for _, i := range o.ifaces {
				if i.conn != nil {
					i.conn.Close()
				}
			}
			o.links.keep(nil)
			o.mu.Unlock()
			return nil
		case p := <-o.rx:
			o.mu.Lock()
			o.receive(p)
			o.throttleKick() // ospf_throttle.go
			o.mu.Unlock()
		case <-redistCh:
			o.mu.Lock()
			o.refreshShams()
			o.updateRedist()
			o.throttleKick()
			o.mu.Unlock()
		case <-tick.C:
			o.mu.Lock()
			o.timers()
			o.mu.Unlock()
		}
	}
}

func (o *OSPF6) recvLoop(ctx context.Context, i *ospf6Iface) {
	buf := make([]byte, 65536)
	for {
		data, src, dst, err := i.conn.Recv(buf)
		if err != nil {
			if ctx.Err() == nil && !i.stopped.Load() {
				o.log.Warn("recv", "if", i.ifc.Name, "err", err)
			}
			return
		}
		select {
		case o.rx <- ospf6Rx{ifc: i, data: append([]byte(nil), data...), src: src, dst: dst}:
		case <-ctx.Done():
			return
		}
	}
}

func (o *OSPF6) send(i *ospf6Iface, dst netip.Addr, typ uint8, body []byte) {
	if i.conn == nil {
		return
	}
	if _, far := i.remote(); far.IsValid() { // ospf6_vlink.go
		dst = far
	}
	pkt := buildOSPF6(typ, o.rid, i.area, i.inst, body)
	if a := i.cfg.Auth; a != nil {
		if pkt = sealOSPF6(pkt, i.ifc.LL, a, nextCryptoSeq6()); pkt == nil {
			return // no key of the chain is valid for sending
		}
	}
	if err := i.conn.Send(dst, pkt); err != nil {
		o.log.Debug("send", "if", i.ifc.Name, "dst", dst, "err", err)
	}
}

func (i *ospf6Iface) maxBody() int {
	mtu := i.packetMTU()
	if mtu <= 0 {
		mtu = 1500
	}
	return mtu - 40 - 16 - i.cfg.Auth.trailerLen()
}

// ---------------------------------------------------------------- scope

// scopeOf is the LSDB scope of an LSA type as seen on interface i.
func (i *ospf6Iface) scopeOf(t uint16) uint32 {
	switch lsa6FloodScope(t) { // ospf6_interop.go
	case lsa6ScopeLink:
		return i.id
	case lsa6ScopeAS:
		return 0
	}
	return i.area
}

func (i *ospf6Iface) floodsInto(k lsa6Key) bool {
	if lsa6FloodScope(k.Type) == lsa6ScopeAS && i.ar != nil && (i.ar.stub || i.ar.nssa) {
		return false // stub areas carry nothing of AS scope (RFC 5340 section 2.10)
	}
	if i.virt != nil && lsa6FloodScope(k.Type) == lsa6ScopeAS {
		return false // the transit area has them anyway (RFC 2328 section 13.3)
	}
	return k.Scope == i.scopeOf(k.Type)
}

// ---------------------------------------------------------------- timers

func (o *OSPF6) timers() {
	o.watchIfaces()
	o.refreshShams()  // ospf6_sham.go
	o.maxMetricTick() // ospf6_maxmetric.go
	now := time.Now()
	o.grTick(now) // ospf6_gr.go
	for _, i := range o.ifaces {
		if i.passive {
			continue
		}
		dead := o.deadFor(i)
		if i.state == "Waiting" && now.After(i.waitEnd) {
			o.elect(i)
		}
		if now.After(i.helloAt) {
			o.sendHello(i)
			i.helloAt = now.Add(o.helloFor(i))
		}
		for _, n := range i.nbrs {
			if n.helper && now.After(n.helperUntil) {
				o.exitHelper6(n, "grace period expired")
			}
		}
		for rid, n := range i.nbrs {
			if now.Sub(n.last) > dead && !n.helper {
				o.log.Warn("neighbor dead", "if", i.ifc.Name, "nbr", u32ToAddr(rid))
				o.nbrDown(n)
				delete(i.nbrs, rid)
				if !i.noDR() {
					o.neighborChange(i)
				}
				o.dirty = true
				continue
			}
			if (n.state == nbrExStart || (n.state == nbrExchange && n.master)) && now.After(n.ddRxmtAt) && n.lastSent != nil {
				o.send(i, n.addr, ospfDBD, n.lastSent)
				n.ddRxmtAt = now.Add(i.rxmt())
			}
			if (n.state == nbrExchange || n.state == nbrLoading) && len(n.lsReq) > 0 && now.After(n.reqAt) {
				o.sendLSR(n)
			}
			if len(n.rxmt) > 0 && now.After(n.rxmtAt) {
				var ls []*lsa6
				for _, l := range n.rxmt {
					ls = append(ls, l)
				}
				o.sendLSU(i, n.addr, ls)
				n.rxmtAt = now.Add(i.rxmt())
			}
		}
	}
	for k, l := range o.lsdb {
		if l.Age() < ospf6MaxLSAAge {
			if k.Adv == o.rid && l.Age() >= lsRefreshTime {
				if v, _ := o.viewKey(k); v.Type == lsa6InterPfx || v.Type == lsa6InterRtr || o.xlat[v] {
					o.thr.wantSummaries(now) // the summary pass originates these
				} else {
					o.dirty = true
				}
			}
			continue
		}
		if o.inAnyRxmt(k) || o.anyExchanging() {
			continue
		}
		delete(o.lsdb, k)
		o.viewed = nil
		if k.Adv == o.rid {
			o.seqs.flushed(k, l.Seq, now)
		}
		if o.own[k] == l {
			delete(o.own, k)
		}
		o.spfDirty = true
	}
	o.runPending() // originate and run SPF, now or when throttling allows (ospf_throttle.go); not while restarting gracefully (ospf6_gr.go)
}

func (o *OSPF6) inAnyRxmt(k lsa6Key) bool {
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			if _, ok := n.rxmt[k]; ok {
				return true
			}
		}
	}
	return false
}

func (o *OSPF6) anyExchanging() bool {
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			if n.state == nbrExchange || n.state == nbrLoading {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- hello

func (o *OSPF6) options() uint32 { return o.familyOptions() | ospf6OptE | ospf6OptR }

// authOpt is the AT-bit of an interface that uses the authentication trailer.
func (i *ospf6Iface) authOpt() uint32 {
	if i != nil && i.cfg.Auth != nil {
		return ospf6OptAT
	}
	return 0
}

// ifOptions are the options of an interface's area: stub areas clear the E-bit.
func (o *OSPF6) ifOptions(i *ospf6Iface) uint32 {
	if i == nil {
		return o.options()
	}
	return o.areaOpts(i.ar) | i.authOpt()
}

// areaOpts are the options a router advertises for an area: stub and NSSA areas clear
// the E-bit, NSSA areas set the N-bit.
func (o *OSPF6) areaOpts(a *ospf6Area) uint32 {
	switch {
	case a != nil && a.stub:
		return o.options() &^ ospf6OptE
	case a != nil && a.nssa:
		return o.options()&^ospf6OptE | ospf6OptN
	}
	return o.options()
}

func (o *OSPF6) sendHello(i *ospf6Iface) {
	body := encodeHello6(o.helloPkt(i))
	if i.nbma {
		o.sendHelloUnicast(i, body) // ospf6_ifopts.go
		return
	}
	o.send(i, allSPF6Routers, ospfHello, body)
}

func (o *OSPF6) helloPkt(i *ospf6Iface) *ospf6Hello {
	h := &ospf6Hello{IfaceID: i.id, Priority: i.prio, Options: o.ifOptions(i),
		HelloInt: uint16(o.helloFor(i) / time.Second), DeadInt: uint16(o.deadFor(i) / time.Second), DR: i.dr, BDR: i.bdr}
	for rid, n := range i.nbrs {
		if n.state >= nbrInit {
			h.Neighbors = append(h.Neighbors, rid)
		}
	}
	sort.Slice(h.Neighbors, func(a, b int) bool { return h.Neighbors[a] < h.Neighbors[b] })
	return h
}

func (o *OSPF6) receive(p ospf6Rx) {
	i := p.ifc
	if i.otherInstance(p.data) {
		return // another instance on the link, such as the other address family
	}
	// RFC 5340 4.1.1: OSPFv3 packets are sent from, and neighbors are identified by,
	// link-local addresses. Before authentication: the socket of a virtual link also hears
	// the multicasts on the interfaces.
	if src, far := i.remote(); !far.IsValid() {
		if !p.src.IsLinkLocalUnicast() {
			return
		}
	} else if p.dst != src || p.src.IsLinkLocalUnicast() || i.virt == nil && p.src != far { // RFC 6565 5.2
		return
	}
	data, err := openOSPF6(p.data, p.src, i.cfg.Auth, i.authSeq)
	if err != nil {
		o.log.Debug("dropping packet", "if", i.ifc.Name, "src", p.src, "err", err)
		return
	}
	h, body, err := parseOSPF6(data)
	if err != nil {
		return
	}
	if h.Area != i.area || h.RouterID == o.rid || h.Instance != i.inst {
		return
	}
	if i.virt != nil && h.RouterID != i.virt.peer {
		return // the far end may send from another of its addresses (BIRD takes the interface's), but not as another router
	}
	if p.dst == allDR6Routers && i.state != "DR" && i.state != "Backup" {
		return
	}
	if h.Type == ospfHello {
		o.recvHello(i, h, body, p.src)
		return
	}
	n := i.nbrs[h.RouterID]
	if n == nil {
		return
	}
	switch h.Type {
	case ospfDBD:
		o.recvDBD(n, body)
	case ospfLSR:
		o.recvLSR(n, body)
	case ospfLSU:
		o.recvLSU(n, body)
	case ospfAck:
		o.recvAck(n, body)
	}
}

func (o *OSPF6) recvHello(i *ospf6Iface, h ospf6Header, body []byte, src netip.Addr) {
	hp, err := decodeHello6(body)
	if err != nil {
		return
	}
	if hp.HelloInt != uint16(o.helloFor(i)/time.Second) || hp.DeadInt != uint16(o.deadFor(i)/time.Second) {
		o.log.Debug("hello timer mismatch", "if", i.ifc.Name)
		return
	}
	if !o.acceptsHello(hp.Options) { // ospf6_af.go
		o.log.Debug("hello without the address family (AF) or IPv6 (V6) option bit", "if", i.ifc.Name, "nbr", u32ToAddr(h.RouterID))
		return
	}
	if (hp.Options&ospf6OptAT != 0) != (i.cfg.Auth != nil) {
		return // authentication trailer use must match (RFC 7166 section 3)
	}
	noExt := i.ar != nil && (i.ar.stub || i.ar.nssa)
	nssa := i.ar != nil && i.ar.nssa
	if (hp.Options&ospf6OptE == 0) != noExt || (hp.Options&ospf6OptN != 0) != nssa {
		o.log.Debug("hello E/N bits do not match the area type", "if", i.ifc.Name)
		return // area types must agree (RFC 5340 section 4.2.2, RFC 3101)
	}
	n := i.nbrs[h.RouterID]
	if n == nil {
		n = &ospf6Nbr{ifc: i, rid: h.RouterID, state: nbrDown, lsReq: map[lsa6Key]*lsa6{}, rxmt: map[lsa6Key]*lsa6{}}
		i.nbrs[h.RouterID] = n
		o.log.Info("new neighbor", "if", i.ifc.Name, "nbr", u32ToAddr(h.RouterID), "addr", src)
	}
	if n.helper {
		n.last = time.Now() // helping it restart: no state change until helper mode ends (RFC 5187)
		return
	}
	if n.addr != src || n.ifID != hp.IfaceID {
		o.spfDirty = true // next hops come from the neighbors: no LSA changes when one is back
	}
	oldPrio, oldDR, oldBDR := n.prio, n.dr, n.bdr
	n.addr, n.ifID, n.prio, n.dr, n.bdr, n.last = src, hp.IfaceID, hp.Priority, hp.DR, hp.BDR, time.Now()
	if n.state == nbrDown {
		o.setNbrState(n, nbrInit)
	}
	seen := false
	for _, x := range hp.Neighbors {
		if x == o.rid {
			seen = true
		}
	}
	needElect := false
	if seen {
		if n.state == nbrInit {
			o.setNbrState(n, nbrTwoWay)
			needElect = true
		}
	} else if n.state >= nbrTwoWay && !n.helper { // a restarting neighbour stays (RFC 5187)
		o.setNbrState(n, nbrInit)
		o.clearLists(n)
		needElect = true
	}
	if !i.noDR() {
		o.grHello(i, hp) // ospf6_gr.go
		if i.state == "Waiting" && n.state >= nbrTwoWay && (hp.BDR == n.rid || (hp.DR == n.rid && hp.BDR == 0)) {
			o.elect(i) // BackupSeen
			needElect = false
		}
		if oldPrio != n.prio || (oldDR == n.rid) != (n.dr == n.rid) || (oldBDR == n.rid) != (n.bdr == n.rid) {
			needElect = true
		}
		if needElect {
			o.neighborChange(i)
		}
	}
	if seen {
		o.adjOK(i)
	}
	o.nbmaHelloIn(i, n) // ospf6_ifopts.go
}

func (o *OSPF6) shouldAdj(n *ospf6Nbr) bool {
	i := n.ifc
	if i.noDR() {
		return true
	}
	return i.dr == o.rid || i.bdr == o.rid || i.dr == n.rid || i.bdr == n.rid
}

func (o *OSPF6) adjOK(i *ospf6Iface) {
	for _, n := range i.nbrs {
		if n.state == nbrTwoWay && o.shouldAdj(n) {
			o.startExStart(n)
		} else if n.state >= nbrExStart && !o.shouldAdj(n) {
			o.setNbrState(n, nbrTwoWay)
			o.clearLists(n)
		}
	}
}

func (o *OSPF6) setNbrState(n *ospf6Nbr, st int) {
	if n.state == st {
		return
	}
	old := n.state
	n.state = st
	o.srs.dirty = o.srs.dirty || (old >= nbrTwoWay) != (st >= nbrTwoWay) // sr_ospf6.go
	if st >= nbrLoading {
		n.guard.done()
	}
	o.log.Log(context.Background(), o.cfg.adjLog(old, st), "neighbor state", "if", n.ifc.ifc.Name, "nbr", u32ToAddr(n.rid), "from", nbrStateNames[old], "to", nbrStateNames[st])
	if st < nbrFull {
		n.bfdLost = false
	}
	if st < nbrExStart {
		o.bfdSync(n) // also of a neighbor that did not get to Full again
	}
	if old == nbrFull || st == nbrFull {
		o.dirty = true
		o.bfdSync(n)
		if old == nbrFull && !n.full() && (o.ctx == nil || o.ctx.Err() == nil) {
			o.hold.lost(PathKey{o.nextHopOf(n), n.ifc.ifc.Index}, o.cfg.FastReroute.hold(), o.mrib, time.Now()) // igp_microloop.go
		}
	}
}

// bfdSync starts the BFD watch when the neighbor becomes Full, and stops it when the
// adjacency ends. Databases exchanged again, as with a neighbor that restarts, do not end it:
// a session that is dropped and made again takes down the neighbor's.
func (o *OSPF6) bfdSync(n *ospf6Nbr) {
	if n.bfdStop != nil && (n.state < nbrExStart || n.state == nbrFull && n.bfdAddr != n.addr) {
		n.bfdStop()
		n.bfdStop = nil
	}
	if n.state != nbrFull {
		return
	}
	if n.bfdStop == nil {
		o.mrib.FailNeighbor(n.ifc.ifc.Index, o.nextHopOf(n), false) // full again (rib_pic.go)
	}
	if o.bfd == nil || !n.ifc.cfg.BFD || n.bfdStop != nil || !n.addr.IsValid() {
		return
	}
	dev, multi := n.ifc.ifc.Name, false
	if n.ifc.sham != nil {
		dev, multi = o.vrf, true
	}
	index, addr := n.ifc.ifc.Index, o.nextHopOf(n)
	n.bfdAddr = n.addr
	peer, local, bfd := n.addr, n.ifc.ifc.LL, o.bfd
	n.bfdStop = bfd.Watch(peer, local, dev, multi, "", func(up bool) {
		// A neighbor that restarts gracefully takes its BFD session down with it (ospf_grace.go)
		helping := n.helping.Load()
		excused := helping && !up && !bfd.failedWithout(peer, local, dev, multi)
		if !excused {
			o.mrib.FailNeighbor(index, addr, !up) // fast-reroute, before SPF (rib_pic.go)
		}
		if up && !helping {
			return
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		if up || excused && n.helper {
			n.bfdLost = !up && n.state == nbrFull
			return
		}
		if n.state > nbrDown {
			o.log.Warn("bfd down, dropping neighbor", "if", n.ifc.ifc.Name, "nbr", u32ToAddr(n.rid))
			o.nbrDown(n)
		}
	})
}

func (o *OSPF6) nbrDown(n *ospf6Nbr) {
	n.bfdLost = false
	o.exitHelper6(n, "neighbor down") // or its hellos would be ignored until the grace period ends
	o.setNbrState(n, nbrDown)
	o.clearLists(n)
}

func (o *OSPF6) clearLists(n *ospf6Nbr) {
	n.summary = nil
	n.lsReq = map[lsa6Key]*lsa6{}
	n.rxmt = map[lsa6Key]*lsa6{}
	n.lastSent = nil
	n.lastRx.valid = false
}

// neighborChange holds the election again after a change among the neighbors. While the
// interface is Waiting there is none: only the end of the wait and BackupSeen end that state
// (RFC 2328 section 9.3). Electing earlier would make this router the DR of a LAN whose DR
// it has not heard yet, and with the higher router ID it would take the role from it.
func (o *OSPF6) neighborChange(i *ospf6Iface) {
	if i.state != "Waiting" {
		o.elect(i)
	}
}

// elect runs the DR/BDR election by router id (RFC 2328 9.4, RFC 5340 4.2.1).
func (o *OSPF6) elect(i *ospf6Iface) {
	type cand struct {
		rid     uint32
		prio    uint8
		dr, bdr uint32
		isMe    bool
	}
	build := func() []cand {
		cs := []cand{}
		if i.prio > 0 {
			cs = append(cs, cand{rid: o.rid, prio: i.prio, dr: i.dr, bdr: i.bdr, isMe: true})
		}
		for _, n := range i.nbrs {
			if n.state >= nbrTwoWay && n.prio > 0 {
				cs = append(cs, cand{rid: n.rid, prio: n.prio, dr: n.dr, bdr: n.bdr})
			}
		}
		return cs
	}
	pick := func(cs []cand, best func(a, b cand) bool) (cand, bool) {
		var b cand
		ok := false
		for _, c := range cs {
			if !ok || best(c, b) {
				b, ok = c, true
			}
		}
		return b, ok
	}
	higher := func(a, b cand) bool {
		if a.prio != b.prio {
			return a.prio > b.prio
		}
		return a.rid > b.rid
	}
	run := func() (dr, bdr uint32) {
		cs := build()
		var bdrC []cand
		for _, c := range cs {
			if c.dr == c.rid {
				continue
			}
			bdrC = append(bdrC, c)
		}
		var declBDR []cand
		for _, c := range bdrC {
			if c.bdr == c.rid {
				declBDR = append(declBDR, c)
			}
		}
		pool := declBDR
		if len(pool) == 0 {
			pool = bdrC
		}
		if b, ok := pick(pool, higher); ok {
			bdr = b.rid
		}
		var drC []cand
		for _, c := range cs {
			if c.dr == c.rid {
				drC = append(drC, c)
			}
		}
		if d, ok := pick(drC, higher); ok {
			dr = d.rid
		} else {
			dr = bdr
		}
		return
	}
	oldDR, oldBDR := i.dr, i.bdr
	dr, bdr := run()
	i.dr, i.bdr = dr, bdr
	if (dr == o.rid) != (oldDR == o.rid) || (bdr == o.rid) != (oldBDR == o.rid) {
		dr, bdr = run() // our role changed: run it again with the new declarations (9.4 step 4)
		i.dr, i.bdr = dr, bdr
	}
	switch {
	case i.dr == o.rid:
		i.state = "DR"
	case i.bdr == o.rid:
		i.state = "Backup"
	default:
		i.state = "DROther"
	}
	want := i.state == "DR" || i.state == "Backup"
	if want != i.isDRm && i.conn != nil {
		conn, ifc := i.conn, *i.ifc
		if want {
			_ = i.groups.do(allDR6Routers, true, func() error { return conn.Join(&ifc, allDR6Routers) })
		} else {
			_ = i.groups.do(allDR6Routers, false, func() error { return conn.Leave(&ifc, allDR6Routers) })
		}
		i.isDRm = want
	}
	if oldDR != i.dr || oldBDR != i.bdr {
		o.dirty = true
		o.adjOK(i)
	}
}

// ---------------------------------------------------------------- database exchange

func (o *OSPF6) startExStart(n *ospf6Nbr) {
	o.clearLists(n)
	o.setNbrState(n, nbrExStart)
	n.master = true
	n.ddSeq = uint32(time.Now().UnixNano()>>20) | 1
	n.lastSent = o.ddBody(n, ddI|ddM|ddMS, nil)
	o.send(n.ifc, n.addr, ospfDBD, n.lastSent)
	n.ddRxmtAt = time.Now().Add(n.ifc.rxmt())
}

func (o *OSPF6) ddBody(n *ospf6Nbr, flags uint8, hdrs [][]byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, o.ifOptions(n.ifc))
	b = binary.BigEndian.AppendUint16(b, uint16(ospfDBDMTU(n.ifc.ifc.MTU, n.ifc.cfg.MTUIgnore)))
	b = append(b, 0, flags|n.ifc.ddFlags())
	b = binary.BigEndian.AppendUint32(b, n.ddSeq)
	for _, h := range hdrs {
		b = append(b, h...)
	}
	return b
}

func (o *OSPF6) negotiationDone(n *ospf6Nbr) {
	o.setNbrState(n, nbrExchange)
	keys := make([]lsa6Key, 0, len(o.lsdb))
	for k, l := range o.lsdb {
		if n.ifc.cfg.DatabaseFilter || !n.ifc.floodsInto(k) {
			continue
		}
		if l.Age() == ospf6MaxLSAAge {
			n.rxmt[k] = l
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		x, y := keys[a], keys[b]
		if x.Type != y.Type {
			return x.Type < y.Type
		}
		if x.Scope != y.Scope {
			return x.Scope < y.Scope
		}
		if x.ID != y.ID {
			return x.ID < y.ID
		}
		return x.Adv < y.Adv
	})
	n.summary = keys
}

func (o *OSPF6) sendNextDD(n *ospf6Nbr) {
	max := (n.ifc.maxBody() - 12) / 20
	var hdrs [][]byte
	for len(n.summary) > 0 && len(hdrs) < max {
		k := n.summary[0]
		n.summary = n.summary[1:]
		if l := o.lsdb[k]; l != nil {
			hdrs = append(hdrs, l.header())
		}
	}
	var flags uint8
	if len(n.summary) > 0 {
		flags |= ddM
	}
	if n.master {
		flags |= ddMS
	}
	n.sentLast = flags&ddM == 0
	n.lastSent = o.ddBody(n, flags, hdrs)
	o.send(n.ifc, n.addr, ospfDBD, n.lastSent)
	n.ddRxmtAt = time.Now().Add(n.ifc.rxmt())
}

func (o *OSPF6) seqMismatch(n *ospf6Nbr, why string) {
	o.log.Info("db exchange restart", "nbr", u32ToAddr(n.rid), "reason", why)
	n.guard.failed(time.Now(), n.ifc.rxmt())
	o.startExStart(n)
}

func (o *OSPF6) recvDBD(n *ospf6Nbr, b []byte) {
	if len(b) < 12 || n.guard.holds(time.Now()) {
		return
	}
	mtu := int(binary.BigEndian.Uint16(b[4:6]))
	flags, seq := b[7], binary.BigEndian.Uint32(b[8:12])
	if n.ifc.mtuMismatch(mtu, flags) { // ospf6_af.go
		o.log.Warn("dbd mtu mismatch", "nbr", u32ToAddr(n.rid), "theirs", mtu, "ours", n.ifc.ifc.MTU, "hint", "match the MTUs or set mtu-ignore on the interface")
		return
	}
	var hdrs []*lsa6
	for x := b[12:]; len(x) >= 20; x = x[20:] {
		h, _ := parseLSA6Header(x)
		h.Scope = n.ifc.scopeOf(h.Type)
		hdrs = append(hdrs, h)
	}
	dup := n.lastRx.valid && n.lastRx.seq == seq && n.lastRx.flags == flags
	accept := func() { n.lastRx.valid, n.lastRx.seq, n.lastRx.flags = true, seq, flags }
	if n.state == nbrInit {
		o.setNbrState(n, nbrTwoWay)
		if !n.ifc.noDR() {
			o.neighborChange(n.ifc)
		}
		o.adjOK(n.ifc)
	}
	switch n.state {
	case nbrExStart:
		if flags&(ddI|ddM|ddMS) == ddI|ddM|ddMS && len(hdrs) == 0 && n.rid > o.rid {
			n.master, n.ddSeq = false, seq
			accept()
			o.negotiationDone(n)
			o.sendNextDD(n)
			return
		}
		if flags&(ddI|ddMS) == 0 && seq == n.ddSeq && n.rid < o.rid {
			n.master = true
			accept()
			o.negotiationDone(n)
			if !o.processDDHeaders(n, hdrs) {
				return
			}
			n.ddSeq++
			o.sendNextDD(n)
		}
	case nbrExchange:
		if dup {
			if !n.master {
				o.send(n.ifc, n.addr, ospfDBD, n.lastSent)
			}
			return
		}
		if (flags&ddMS != 0) == n.master {
			o.seqMismatch(n, "master/slave bit")
			return
		}
		if flags&ddI != 0 {
			o.seqMismatch(n, "init bit")
			return
		}
		if (n.master && seq != n.ddSeq) || (!n.master && seq != n.ddSeq+1) {
			o.seqMismatch(n, "sequence")
			return
		}
		accept()
		if !o.processDDHeaders(n, hdrs) {
			return
		}
		if n.master {
			n.ddSeq++
			if n.sentLast && flags&ddM == 0 {
				o.exchangeDone(n)
			} else {
				o.sendNextDD(n)
			}
		} else {
			n.ddSeq = seq
			o.sendNextDD(n)
			if flags&ddM == 0 && n.sentLast {
				o.exchangeDone(n)
			}
		}
	case nbrLoading, nbrFull:
		if dup {
			if !n.master {
				o.send(n.ifc, n.addr, ospfDBD, n.lastSent)
			}
			return
		}
		o.seqMismatch(n, "unexpected dbd")
	}
}

func (o *OSPF6) processDDHeaders(n *ospf6Nbr, hdrs []*lsa6) bool {
	for _, h := range hdrs {
		if !n.ifc.accepts(h.Type) { // ospf6_interop.go
			if h.Type == lsa6External {
				o.seqMismatch(n, "as-external lsa in a stub area")
				return false
			}
			continue
		}
		if ours := o.lsdb[h.lsa6Key]; ours == nil || lsa6Compare(h, ours) > 0 {
			n.lsReq[h.lsa6Key] = h
		}
	}
	return true
}

func (o *OSPF6) exchangeDone(n *ospf6Nbr) {
	if len(n.lsReq) == 0 {
		o.setNbrState(n, nbrFull)
		return
	}
	o.setNbrState(n, nbrLoading)
	o.sendLSR(n)
}

// pruneRequests drops requests our database already satisfies, for example an
// LSA that arrived by flooding from another neighbor while this one was loading.
func (o *OSPF6) pruneRequests(n *ospf6Nbr) {
	for k, req := range n.lsReq {
		if ours := o.lsdb[k]; ours != nil && lsa6Compare(ours, req) >= 0 {
			delete(n.lsReq, k)
		}
	}
}

func (o *OSPF6) sendLSR(n *ospf6Nbr) {
	o.pruneRequests(n)
	if n.state == nbrLoading && len(n.lsReq) == 0 {
		o.setNbrState(n, nbrFull)
		return
	}
	max := n.ifc.maxBody() / 12
	var b []byte
	cnt := 0
	for k := range n.lsReq {
		if cnt >= max {
			break
		}
		b = binary.BigEndian.AppendUint16(b, 0)
		b = binary.BigEndian.AppendUint16(b, k.Type)
		b = binary.BigEndian.AppendUint32(b, k.ID)
		b = binary.BigEndian.AppendUint32(b, k.Adv)
		cnt++
	}
	if cnt > 0 {
		o.send(n.ifc, n.addr, ospfLSR, b)
	}
	n.reqAt = time.Now().Add(n.ifc.rxmt())
}

func (o *OSPF6) recvLSR(n *ospf6Nbr, b []byte) {
	if n.state < nbrExchange {
		return
	}
	var ls []*lsa6
	for ; len(b) >= 12; b = b[12:] {
		typ := binary.BigEndian.Uint16(b[2:])
		k := lsa6Key{Type: typ, ID: binary.BigEndian.Uint32(b[4:]), Adv: binary.BigEndian.Uint32(b[8:]), Scope: n.ifc.scopeOf(typ)}
		if l := o.lsdb[k]; l != nil {
			ls = append(ls, l)
		}
	}
	o.sendLSU(n.ifc, n.addr, ls)
}

func (o *OSPF6) sendLSU(i *ospf6Iface, dst netip.Addr, ls []*lsa6) {
	max := i.maxBody() - 4
	for len(ls) > 0 {
		var body []byte
		cnt := 0
		for len(ls) > 0 {
			w := ls[0].wire(i.txDelay())
			if cnt > 0 && len(body)+len(w) > max {
				break
			}
			body = append(body, w...)
			cnt++
			ls = ls[1:]
		}
		o.send(i, dst, ospfLSU, append(binary.BigEndian.AppendUint32(nil, uint32(cnt)), body...))
	}
}

func (o *OSPF6) sendAck(i *ospf6Iface, dst netip.Addr, hdrs [][]byte) {
	if len(hdrs) == 0 {
		return
	}
	var b []byte
	for _, h := range hdrs {
		b = append(b, h...)
	}
	o.send(i, dst, ospfAck, b)
}

// ---------------------------------------------------------------- flooding

func (o *OSPF6) recvLSU(n *ospf6Nbr, b []byte) {
	if n.state < nbrExchange || len(b) < 4 {
		return
	}
	cnt := int(binary.BigEndian.Uint32(b))
	b = b[4:]
	var acks [][]byte
	for c := 0; c < cnt && len(b) >= 20; c++ {
		l, used, err := parseLSA6(b)
		if err != nil {
			return
		}
		b = b[used:]
		l.Scope = n.ifc.scopeOf(l.Type)
		if !n.ifc.accepts(l.Type) || !l.checksumOK() { // ospf6_interop.go
			continue
		}
		ours := o.lsdb[l.lsa6Key]
		if l.Age() == ospf6MaxLSAAge && ours == nil && !o.anyExchanging() {
			acks = append(acks, l.header())
			continue
		}
		cmp := 1
		if ours != nil {
			cmp = lsa6Compare(l, ours)
		}
		switch {
		case cmp > 0:
			if ours != nil && time.Since(ours.at) < lsaArrival(&o.cfg.IGPOptions) && ours.baseAge != ospf6MaxLSAAge {
				continue
			}
			o.removeFromRxmt(l.lsa6Key)
			o.install(l)
			o.flood(l, n)
			acks = append(acks, l.header())
			if l.Type == lsa6Grace {
				o.graceReceived6(n, l)
			}
			if req, ok := n.lsReq[l.lsa6Key]; ok && lsa6Compare(req, l) <= 0 {
				delete(n.lsReq, l.lsa6Key)
			}
			if l.Adv == o.rid {
				o.dirty = true // a newer copy of our own LSA: reoriginate or flush it
				o.thr.wantSummaries(time.Now())
				delete(o.lastOrig, l.lsa6Key)
			}
		case cmp == 0:
			if _, ok := n.rxmt[l.lsa6Key]; ok {
				delete(n.rxmt, l.lsa6Key)
			} else {
				acks = append(acks, l.header())
			}
		default:
			if ours.Age() == ospf6MaxLSAAge && ours.Seq == maxSeq {
				continue
			}
			o.sendLSU(n.ifc, n.addr, []*lsa6{ours})
		}
	}
	o.sendAck(n.ifc, n.addr, acks)
	if n.state == nbrLoading && len(n.lsReq) == 0 {
		o.setNbrState(n, nbrFull)
	}
}

func (o *OSPF6) recvAck(n *ospf6Nbr, b []byte) {
	if n.state < nbrExchange {
		return
	}
	for ; len(b) >= 20; b = b[20:] {
		h, _ := parseLSA6Header(b)
		h.Scope = n.ifc.scopeOf(h.Type)
		if l, ok := n.rxmt[h.lsa6Key]; ok && lsa6Compare(h, l) == 0 {
			delete(n.rxmt, h.lsa6Key)
		}
	}
}

func (o *OSPF6) removeFromRxmt(k lsa6Key) {
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			delete(n.rxmt, k)
		}
	}
}

func (o *OSPF6) install(l *lsa6) {
	old := o.lsdb[l.lsa6Key]
	o.lsdb[l.lsa6Key], o.viewed = l, nil
	if old == nil || !bytes.Equal(old.body(), l.body()) || (old.Age() == ospf6MaxLSAAge) != (l.Age() == ospf6MaxLSAAge) {
		o.spfDirty = true
		o.grLSAChanged(l) // ospf6_gr.go
		if l.Type == lsa6Link || l.Type == lsa6ELink {
			o.dirty = true
		}
	}
}

func (o *OSPF6) flood(l *lsa6, from *ospf6Nbr) {
	now := time.Now()
	for _, i := range o.ifaces {
		if i.passive || i.cfg.DatabaseFilter || !i.floodsInto(l.lsa6Key) {
			continue
		}
		added := false
		for _, n := range i.nbrs {
			if n.state < nbrExchange {
				continue
			}
			if req, ok := n.lsReq[l.lsa6Key]; ok {
				c := lsa6Compare(l, req)
				if c < 0 {
					continue
				}
				delete(n.lsReq, l.lsa6Key)
				if n.state == nbrLoading && len(n.lsReq) == 0 {
					o.setNbrState(n, nbrFull) // another neighbor answered the last request
				}
				if c == 0 {
					continue
				}
			}
			if n == from {
				continue
			}
			n.rxmt[l.lsa6Key] = l
			if n.rxmtAt.Before(now) {
				n.rxmtAt = now.Add(i.rxmt())
			}
			added = true
		}
		if !added {
			continue
		}
		if i.nbma {
			o.floodUnicast(i, l) // ospf6_ifopts.go
			continue
		}
		if from != nil && from.ifc == i && !i.p2mp { // its neighbors do not all hear each other
			if i.p2p || from.rid == i.dr || from.rid == i.bdr || i.state == "Backup" {
				continue
			}
		}
		dst := allSPF6Routers
		if !i.noDR() && i.state != "DR" && i.state != "Backup" {
			dst = allDR6Routers
		}
		o.sendLSU(i, dst, []*lsa6{l})
	}
}

func (o *OSPF6) updateRedist() {
	set := o.mrib.RedistSet("ospf6", o.cfg.Redistribute)
	for p := range set {
		if !o.hasFamily(p) || p.Addr().IsLinkLocalUnicast() {
			delete(set, p)
		}
	}
	for _, i := range o.ifaces {
		for _, a := range i.ifc.Addr6 {
			delete(set, a.Masked())
		}
	}
	o.sham.exclude(set) // ospf_sham.go
	ext := o.externals(set)
	if !maps.EqualFunc(ext, o.redist, igpExternal.sameExt) {
		o.dirty = true
	}
	o.redist = ext
}
