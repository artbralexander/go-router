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
// OSPFv2 (RFC 2328): single area, broadcast and point-to-point interfaces,
// DR/BDR election, database exchange, reliable flooding, SPF, AS-external
// origination for redistributed routes.
// ============================================================================

const (
	nbrDown = iota
	nbrInit
	nbrTwoWay
	nbrExStart
	nbrExchange
	nbrLoading
	nbrFull
)

var nbrStateNames = []string{"Down", "Init", "2-Way", "ExStart", "Exchange", "Loading", "Full"}

// Protocol timers; tests shorten them.
var (
	rxmtInterval  = 5 * time.Second
	minLSInterval = 5 * time.Second
	minLSArrival  = time.Second
	ospfTick      = time.Second
)

const (
	externalMetric = 20
	ospfMaxPaths   = 32 // equal-cost paths SPF collects per route; maximum-paths (default 8) says how many are installed
)

type OSPF struct {
	hold frrHold    // igp_microloop.go
	lfa  *lfaResult // fast-reroute, of the last SPF run (igp_lfa_proto.go)
	cfg  *OSPFConfig
	rid  uint32
	area uint32
	mrib *MainRIB
	log  *slog.Logger
	vrf  string // "" for the default instance (igp_vrf.go)

	vlConf   []vlKey // configured virtual links
	vlOpts   map[vlKey]OSPFVLinkConf
	vlinks   map[vlKey]*ospfIface // the ones that are up
	mu       sync.Mutex
	ifaces   []*ospfIface
	areas    map[uint32]*ospfArea
	table    map[netip.Prefix]*areaRoute
	asbrs    map[uint32]*areaRoute
	xlat     map[lsaKey]bool // type 5 LSAs we originate by translating NSSA type 7s
	xlatPfx  []netip.Prefix  // and their prefixes, sorted
	lsdb     map[lsaKey]*ospfLSA
	own      map[lsaKey]*ospfLSA
	lastOrig map[lsaKey]time.Time
	seqs     lastSeqs[lsaKey] // of our flushed LSAs (ospf_seq.go)
	dirty    bool
	spfDirty bool
	redist   map[netip.Prefix]igpExternal  // what we originate: summary-address applied
	sumAddrs []areaRange                   // summary-address (ospf_summary.go)
	extSums  map[netip.Prefix]ospfSumState // active summaries of our own externals
	xlatSums map[netip.Prefix]ospfSumState // and of translated ones
	routes   map[netip.Prefix]*Route
	rx       chan ospfRx
	qol      ospfQoL       // protocols area: policy, default origination, max-metric (igp_policy.go)
	thr      ospfThrottler // timers throttle spf/lsa (ospf_throttle.go)
	ldps     ospfLDPSync   // mpls ldp sync (ldp_igp_sync.go)
	gr       igpGR         // graceful restart, restarting side (ospf_gr.go)
	pe       ospfPE        // PE-CE protocol of a VPN (ospf_pe.go)
	sham     shamLinks     // ospf_sham.go
	sr       *SR           // segment routing (sr_ospf.go); nil in a VRF
	srs      ospfSR
	te       *TE // traffic engineering (te_ospf.go); nil in a VRF
	tes      ospfTE
	lim      ospfLimits // max-lsa (ospf2_opts.go)

	fast      *time.Ticker // hellos of dead-interval minimal (ospf_ifopts.go)
	bfd       *BFD
	ctx       context.Context
	pending   []OSPFIfaceConf // interfaces that are missing and retried
	asking    bool            // the kernel has not answered yet about one of them
	lastWatch time.Time
	openSock  func(*ifaceInfo) (pktConn, error)
	resolve   func(name, addr string) (*ifaceInfo, error)
	carrier   igpLinks                    // igp_linkdown.go
	links     lateIfaces[string, pktConn] // resolve and openSock, without waiting (late_iface.go)
	scans     late[struct{}, []ifAddr]    // qol.scan
}

type ospfRx struct {
	ifc      *ospfIface
	data     []byte
	src, dst netip.Addr
	ttl      int // 0: not known
}

type ospfIface struct {
	cfg     OSPFIfaceConf
	ifc     *ifaceInfo
	conn    pktConn
	groups  lateWriter[netip.Addr] // joining and leaving AllDRouters
	p2p     bool
	passive bool
	cost    uint16
	prio    uint8
	state   string
	dr, bdr netip.Addr
	nbrs    map[netip.Addr]*ospfNbr
	helloAt time.Time
	waitEnd time.Time
	isDRm   bool              // joined AllDRouters
	authSeq map[uint32]uint32 // highest cryptographic sequence seen per router
	area    uint32
	ar      *ospfArea
	stopped atomic.Bool // set when the interface is detached; its receive loop exits quietly
	sham    *shamLink   // set on a sham link (ospf_sham.go)
	parent  *ospfIface  // set on a multi-area adjacency: the interface it uses (ospf_multiarea.go)
	multis  []*ospfIface
	virt    *ospfVLink // set on a virtual link: a backbone interface that runs over the transit area
	// point-to-multipoint and non-broadcast networks (ospf_p2mp.go)
	p2mp, nbma     bool
	polls, replied map[netip.Addr]time.Time
	// unnum: an unnumbered link (a /32 on a non-loopback interface, as "ip unnumbered"
	// leaves it). It runs as point-to-point (RFC 2328 8.1, 12.4.1.1): packets go to
	// AllSPFRouters, the router LSA names it by ifindex, and routes through it are on-link.
	unnum bool
	rxKey map[netip.Addr]uint8 // MD5 key id of the last packet from each neighbor (ospf_ifopts.go)
}

type ospfNbr struct {
	ifc     *ospfIface
	rid     uint32
	addr    netip.Addr
	prio    uint8
	dr, bdr netip.Addr
	options uint8
	opaque  bool // it takes opaque LSAs: the O-bit of its database descriptions (ospf_opaque.go)
	state   int
	last    time.Time

	master   bool // true when WE are master
	ddSeq    uint32
	summary  []lsaKey
	lastSent []byte
	sentLast bool
	lastRx   struct {
		valid       bool
		seq         uint32
		flags, opts uint8
	}
	ddRxmtAt time.Time
	guard    ddGuard // ospf_ddguard.go
	reqAt    time.Time
	lsReq    map[lsaKey]*ospfLSA
	rxmt     map[lsaKey]*ospfLSA
	rxmtAt   time.Time
	bfdStop  func()
	bfdAddr  netip.Addr // the address bfdStop is about

	// graceful restart helper mode (RFC 3623): while set, the neighbor's adjacency is
	// kept in our router LSA although it has gone silent
	helper      bool
	helperUntil time.Time
	helping     atomic.Bool // helper, for BFD's callback, which must not wait for the lock
	bfdLost     bool        // BFD went down meanwhile, and no exchange has begun since

	since   time.Time // of the last state change
	changes int       // state changes
}

func newOSPF(cfg *OSPFConfig, rid netip.Addr, mrib *MainRIB) (*OSPF, error) {
	area, err := netip.ParseAddr(cfg.Area)
	if err != nil || !area.Is4() {
		return nil, fmt.Errorf("ospf area must be dotted quad, got %q", cfg.Area)
	}
	o := &OSPF{
		cfg: cfg, rid: addrToU32(rid), area: addrToU32(area), mrib: mrib,
		log:      slog.With("proto", "ospf"),
		areas:    map[uint32]*ospfArea{},
		xlat:     map[lsaKey]bool{},
		lsdb:     map[lsaKey]*ospfLSA{},
		own:      map[lsaKey]*ospfLSA{},
		lastOrig: map[lsaKey]time.Time{},
		redist:   map[netip.Prefix]igpExternal{},
		routes:   map[netip.Prefix]*Route{},
		rx:       make(chan ospfRx, 256),
		qol:      ospfQoL{started: time.Now()},
		openSock: openOSPFSocket,
		resolve:  resolveIface,
	}
	o.qol.user, o.qol.scan = cfg, scanIPv4 // protocols area: network statements (ospf_network.go)
	o.cfg = expandNetworks(cfg, o.qol.scan())
	o.applyAreas(o.cfg) // ospf_areaopts.go
	o.areaFor(o.area)
	o.sham.open = openShamSocket
	o.applyPE() // ospf_sham.go
	return o, nil
}

// initIface resolves and opens one configured interface.
func (o *OSPF) initIface(ctx context.Context, ic OSPFIfaceConf) (*ospfIface, error) {
	cfg := o.cfg
	passive := func(info *ifaceInfo) bool {
		return ic.Passive || info.Loop || cfg.passiveByDefault(info.Name, ic.Address)
	}
	info, conn, err := o.links.open(ospfKey(ic), func() (*ifaceInfo, error) { return o.resolve(ic.Name, ic.Address) },
		func(info *ifaceInfo) (pktConn, error) {
			if passive(info) {
				return nil, nil
			}
			return o.openSock(info)
		})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*ospfIface, error) {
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
	i := &ospfIface{area: aid, ar: o.areaFor(aid), cfg: ic, ifc: info, cost: 10, prio: 1, nbrs: map[netip.Addr]*ospfNbr{}, authSeq: map[uint32]uint32{},
		p2p: ic.Network == "point-to-point", passive: passive(info)}
	i.cost = ospfIfCost(ic.Cost, info.Name, o.cfg.RefBandwidth) // ospf_autocost.go
	if i.unnum = !i.passive && isUnnumbered(info); i.unnum {
		if ic.Network != "" && ic.Network != "point-to-point" {
			o.log.Warn("unnumbered interface runs as point-to-point", "if", info.Name, "network", ic.Network)
		}
		i.p2p = true
	} else {
		i.setNetKind() // ospf_p2mp.go
	}
	if ic.Priority != nil {
		i.prio = uint8(*ic.Priority)
	}
	switch {
	case i.passive:
		i.state = "Passive"
	case i.noDR():
		i.state = "Point-To-Point"
	default:
		i.state = "Waiting"
		i.waitEnd = time.Now().Add(o.deadFor(i))
	}
	if !i.passive {
		i.conn = conn
		o.applyTTL(i) // ospf2_opts.go
		go o.recvLoop(ctx, i)
	}
	return i, nil
}

// detach removes an interface that went away or changed under us.
func (o *OSPF) detach(i *ospfIface) {
	i.stopped.Store(true)
	o.dropMultis(i)
	if i.conn != nil {
		lateClose(i.conn)
	}
	for _, n := range i.nbrs {
		o.nbrDown(n)
	}
	i.nbrs = map[netip.Addr]*ospfNbr{}
	if i.sham != nil {
		i.sham.v4 = nil
	}
	o.ifaces = slices.DeleteFunc(o.ifaces, func(x *ospfIface) bool { return x == i })
	i.ar.ifaces = slices.DeleteFunc(i.ar.ifaces, func(x *ospfIface) bool { return x == i })
	o.dirty = true
}

// watchIfaces notices interfaces that disappeared or came back with a new
// index or address (a link flapping, a cable moved, a container reconnected),
// and retries the ones that were missing at start-up.
func (o *OSPF) watchIfaces() {
	if time.Since(o.lastWatch) < 2*time.Second || o.ctx == nil || o.lim.ignoring {
		return
	}
	o.lastWatch = time.Now()
	o.syncNetworks() // protocols area (ospf_network.go)
	for _, i := range slices.Clone(o.ifaces) {
		if i.virtual() {
			continue
		}
		info, err := lookAttached(&o.carrier, i.ifc, &o.links, ospfKey(i.cfg), func() (*ifaceInfo, error) { return o.resolve(i.cfg.Name, i.cfg.Address) })
		if err == errNotYet {
			continue
		}
		if err == nil && info.Index == i.ifc.Index && info.Addr == i.ifc.Addr && info.Prefix == i.ifc.Prefix {
			// the MTU can change under a running adjacency ("mtu" applied after OSPF
			// started): database description packets carry it and check the
			// neighbor's against it, so a stale value keeps the neighbor in ExStart
			if info.MTU != i.ifc.MTU {
				o.log.Info("interface MTU changed", "if", i.ifc.Name, "from", i.ifc.MTU, "to", info.MTU)
				i.ifc.MTU = info.MTU
			}
			// a secondary address only changes what is advertised: the adjacencies stay
			if !slices.Equal(info.Secondary, i.ifc.Secondary) {
				o.log.Info("secondary addresses changed", "if", i.ifc.Name, "addresses", info.Secondary)
				i.ifc.Secondary = info.Secondary
				o.dirty = true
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
	var still []OSPFIfaceConf
	o.asking = false
	for _, ic := range o.pending {
		i, err := o.initIface(o.ctx, ic)
		if err != nil {
			o.asking = o.carrier.unanswered(ospfKey(ic), err) || o.asking
			if err == errNotYet {
				o.lastWatch = time.Time{} // see at the next tick
			}
			still = append(still, ic)
			continue
		}
		o.attach(i, i.area)
		o.syncMulti(i)
		o.dirty = true
		o.log.Info("interface up", "if", i.ifc.Name, "addr", i.ifc.Addr, "state", i.state, "cost", i.cost)
	}
	o.pending = still
	o.links.keep(func(k string) bool {
		return slices.ContainsFunc(still, func(ic OSPFIfaceConf) bool { return ospfKey(ic) == k })
	})
}

func (o *OSPF) Run(ctx context.Context) error {
	o.mu.Lock()
	o.ctx = ctx     // under the lock: reconfigure reads it (watchIfaces)
	o.grBegin()     // ospf_gr.go
	o.pending = nil // a change before this has queued every interface, and they open below
	for _, ic := range o.cfg.Interfaces {
		i, err := o.initIface(ctx, ic)
		if err != nil {
			o.log.Log(context.Background(), missLevel(err), "interface not ready, will retry", "if", ifLabel(ic.Name, ic.Address), "err", err)
			o.pending = append(o.pending, ic)
			o.asking = o.asking || err == errNotYet
			continue
		}
		o.attach(i, i.area)
		o.syncMulti(i)
		o.log.Info("interface up", "if", i.ifc.Name, "addr", i.ifc.Addr, "state", i.state, "cost", i.cost)
	}
	o.dirty = true
	o.mu.Unlock()
	redistCh := o.mrib.Subscribe()
	defer o.mrib.Unsubscribe(redistCh)
	tick := time.NewTicker(ospfTick)
	defer tick.Stop()
	o.mu.Lock()
	fast := time.NewTicker(time.Hour)
	defer fast.Stop()
	o.fast = fast
	o.syncFast() // dead-interval minimal (ospf_ifopts.go)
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
		case <-fast.C:
			o.mu.Lock()
			o.fastTimers()
			o.mu.Unlock()
		}
	}
}

func (o *OSPF) recvLoop(ctx context.Context, i *ospfIface) {
	buf := make([]byte, 65536)
	for {
		data, src, dst, err := i.conn.Recv(buf)
		if err != nil {
			if ctx.Err() == nil && !i.stopped.Load() {
				o.log.Warn("recv", "if", i.ifc.Name, "err", err)
			}
			return
		}
		cp, ttl := append([]byte(nil), data...), 0
		if c, ok := i.conn.(ttlConn); ok {
			ttl = c.LastTTL()
		}
		select {
		case o.rx <- ospfRx{ifc: i, data: cp, src: src, dst: dst, ttl: ttl}:
		case <-ctx.Done():
			return
		}
	}
}

func (o *OSPF) send(i *ospfIface, dst netip.Addr, typ uint8, body []byte) {
	conn := i.conn
	if v := i.virt; v != nil {
		// everything on a virtual link is unicast to the far end, out of the transit area
		if v.out == nil || v.out.wire() == nil {
			return
		}
		conn, dst = v.out.wire(), v.peerAddr
	}
	if i.parent != nil {
		conn, dst = i.parent.conn, i.multiDst(dst)
	}
	if conn == nil {
		return
	}
	if i.sham != nil {
		dst = i.sham.dst // like everything on a virtual link
	} else if i.unnum && !dst.IsMulticast() {
		// the neighbor's address is on no subnet of the link: everything goes to
		// AllSPFRouters, as RFC 2328 has it for point-to-point networks
		dst = allSPFRouters
	}
	for _, a := range i.sendAuth() { // one, or one per MD5 key during a key change (ospf_ifopts.go)
		pkt := sealOSPF(buildOSPF(typ, o.rid, i.area, body), a, nextCryptoSeq())
		if pkt == nil { // no key of the key chain may sign now (ospf_keychain.go)
			return
		}
		if err := conn.Send(dst, pkt); err != nil {
			o.log.Debug("send", "if", i.ifc.Name, "dst", dst, "err", err)
		}
	}
}

// maxBody is the room left for an OSPF body on this interface.
func (i *ospfIface) maxBody() int {
	mtu := i.ifc.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	mtu -= i.auth().trailerLen() // the digest (ospf_keychain.go)
	return mtu - 20 - 24
}

// ---------------------------------------------------------------- timers

// helloFor and deadFor are the interface's timers: its own, else the process's.
func (o *OSPF) helloFor(i *ospfIface) time.Duration {
	if m := i.cfg.HelloMultiplier; m > 0 {
		return time.Second / time.Duration(m)
	}
	if i.cfg.HelloInterval > 0 {
		return time.Duration(i.cfg.HelloInterval) * time.Second
	}
	return time.Duration(o.cfg.HelloInterval) * time.Second
}

func (o *OSPF) deadFor(i *ospfIface) time.Duration {
	switch {
	case i.cfg.HelloMultiplier > 0:
		return time.Second
	case i.cfg.DeadInterval > 0:
		return time.Duration(i.cfg.DeadInterval) * time.Second
	case i.cfg.HelloInterval > 0:
		return 4 * time.Duration(i.cfg.HelloInterval) * time.Second
	}
	return time.Duration(o.cfg.DeadInterval) * time.Second
}

func (o *OSPF) timers() {
	o.watchIfaces()
	o.refreshShams() // ospf_sham.go
	o.maxMetricTick()
	now := time.Now()
	o.lsaLimitTick(now) // ospf2_opts.go
	o.grTick(now)       // ospf_gr.go
	o.ldpSyncTick(now)  // ldp_igp_sync.go
	for _, i := range o.ifaces {
		if i.passive {
			continue
		}
		for _, n := range i.nbrs {
			if n.helper && now.After(n.helperUntil) {
				o.exitHelper(n, "grace period expired")
			}
		}
		if i.state == "Waiting" && now.After(i.waitEnd) {
			o.elect(i)
		}
		o.helloTimers(i, now) // ospf_ifopts.go
		for _, n := range i.nbrs {
			if (n.state == nbrExStart || (n.state == nbrExchange && n.master)) && now.After(n.ddRxmtAt) && n.lastSent != nil {
				o.send(i, n.addr, ospfDBD, n.lastSent)
				n.ddRxmtAt = now.Add(i.rxmt())
			}
			if (n.state == nbrExchange || n.state == nbrLoading) && len(n.lsReq) > 0 && now.After(n.reqAt) {
				o.sendLSR(n)
			}
			if len(n.rxmt) > 0 && now.After(n.rxmtAt) {
				var ls []*ospfLSA
				for _, l := range n.rxmt {
					ls = append(ls, l)
				}
				o.sendLSU(i, n.addr, ls)
				n.rxmtAt = now.Add(i.rxmt())
			}
		}
	}
	// age out MaxAge LSAs that nobody still needs to acknowledge
	for k, l := range o.lsdb {
		if l.Age() < maxAge {
			if k.Adv == o.rid && l.Age() >= lsRefreshTime {
				if k.Type == lsaSummary || k.Type == lsaASBRSum || o.xlat[k] {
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
		if k.Adv == o.rid {
			o.seqs.flushed(k, l.Seq, now)
		}
		if o.own[k] == l {
			delete(o.own, k)
		}
		o.spfDirty = true
	}
	o.runPending() // originate and run SPF, now or when throttling allows (ospf_throttle.go); not while restarting gracefully (ospf_gr.go)
}

func (o *OSPF) inAnyRxmt(k lsaKey) bool {
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			if _, ok := n.rxmt[k]; ok {
				return true
			}
		}
	}
	return false
}

func (o *OSPF) anyExchanging() bool {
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

func (o *OSPF) sendHello(i *ospfIface) {
	if i.nbma { // unicast to the neighbors (ospf_p2mp.go)
		o.sendHelloUnicast(i, encodeHello(o.helloPkt(i)))
		return
	}
	o.send(i, allSPFRouters, ospfHello, encodeHello(o.helloPkt(i)))
}

func (o *OSPF) helloPkt(i *ospfIface) *ospfHelloPkt {
	h := &ospfHelloPkt{
		Mask: maskOf(i.ifc.Bits), HelloInt: uint16(o.helloFor(i) / time.Second), Options: i.ar.options(), Priority: i.prio,
		DeadInt: uint32(o.deadFor(i) / time.Second), DR: netip.IPv4Unspecified(), BDR: netip.IPv4Unspecified(),
	}
	if i.p2p {
		h.Mask = netip.IPv4Unspecified()
	}
	if i.dr.IsValid() {
		h.DR = i.dr
	}
	if i.bdr.IsValid() {
		h.BDR = i.bdr
	}
	for _, n := range i.nbrs {
		if n.state >= nbrInit {
			h.Neighbors = append(h.Neighbors, n.rid)
		}
	}
	return h
}

func (o *OSPF) receive(p ospfRx) {
	i := p.ifc
	if vi := o.vlinkRx(p); vi != nil {
		p.ifc, p.src, i = vi, vi.virt.peerAddr, vi // one neighbor, whichever address it sends from
	} else if len(i.multis) > 0 && p.fromAfar() {
		return // of a virtual link that is not up here yet, and not of a neighbor
	}
	if i.virt == nil && len(p.data) >= 12 && len(i.multis) > 0 {
		if x := i.multiFor(binary.BigEndian.Uint32(p.data[8:12]), p.src); x != nil {
			p.ifc, i = x, x
		}
	}
	if len(p.data) >= 12 && i.virt == nil && binary.BigEndian.Uint32(p.data[8:12]) == 0 && i.area != 0 {
		return // of the backbone, and of no virtual link that is up
	}
	if p.src == i.ifc.Addr || i.sham != nil && (p.src != i.sham.dst || p.dst != i.sham.src) {
		return
	}
	if o.ttlRefused(i, p.ttl) { // ospf2_opts.go
		o.log.Debug("drop packet", "if", i.ifc.Name, "src", p.src, "err", "ttl-security", "ttl", p.ttl)
		return
	}
	data, err := openOSPF(p.data, i.auth(), i.authSeq)
	if err != nil {
		o.log.Debug("drop packet", "if", i.ifc.Name, "src", p.src, "err", err)
		return
	}
	i.noteKey(p.src, p.data[18]) // ospf_ifopts.go
	h, body, err := parseOSPF(data)
	if err != nil {
		o.log.Debug("drop packet", "if", i.ifc.Name, "src", p.src, "err", err)
		return
	}
	if h.Area != i.area || h.RouterID == o.rid {
		return
	}
	if p.dst == allDRouters && i.state != "DR" && i.state != "Backup" {
		return
	}
	if !i.p2p && !i.ifc.Prefix.Contains(p.src) {
		return
	}
	if h.Type == ospfHello {
		o.recvHello(i, h, body, p.src)
		return
	}
	n := i.nbrs[p.src]
	if n == nil || n.rid != h.RouterID {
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

func (o *OSPF) recvHello(i *ospfIface, h ospfHeader, body []byte, src netip.Addr) {
	hp, err := decodeHello(body)
	if err != nil {
		return
	}
	if i.cfg.HelloMultiplier == 0 && hp.HelloInt != uint16(o.helloFor(i)/time.Second) || hp.DeadInt != uint32(o.deadFor(i)/time.Second) {
		o.log.Debug("hello timer mismatch", "if", i.ifc.Name, "src", src)
		return
	}
	if !i.p2p && hp.Mask != maskOf(i.ifc.Bits) {
		o.log.Debug("hello mask mismatch", "if", i.ifc.Name, "src", src)
		return
	}
	if mask := uint8(optE | optNP); hp.Options&mask != i.ar.options()&mask {
		o.log.Debug("hello area type mismatch", "if", i.ifc.Name, "src", src)
		return // E (stub) and N (NSSA) bits must match (RFC 2328 10.5, RFC 3101)
	}
	n := i.nbrs[src]
	if n == nil {
		n = &ospfNbr{ifc: i, addr: src, rid: h.RouterID, state: nbrDown,
			lsReq: map[lsaKey]*ospfLSA{}, rxmt: map[lsaKey]*ospfLSA{}}
		i.nbrs[src] = n
		o.log.Info("new neighbor", "if", i.ifc.Name, "nbr", u32ToAddr(h.RouterID), "addr", src)
	}
	if n.helper {
		// helping it restart: it stays adjacent and the DR stays what it was until
		// helper mode ends (RFC 3623 3.2), whatever its hellos say meanwhile
		n.last = time.Now()
		return
	}
	oldPrio, oldDR, oldBDR := n.prio, n.dr, n.bdr
	n.rid, n.prio, n.dr, n.bdr, n.options, n.last = h.RouterID, hp.Priority, hp.DR, hp.BDR, hp.Options, time.Now()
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
	} else if n.state >= nbrTwoWay && !n.helper { // a restarting neighbour stays (RFC 3623 3.2)
		o.setNbrState(n, nbrInit) // 1-WayReceived
		o.clearLists(n)
		needElect = true
	}
	if !i.noDR() {
		o.grHello(i, hp) // ospf_gr.go
		// BackupSeen counts only with communication in both directions (RFC 2328 9.2): until
		// then the neighbor is no candidate, and this router would elect itself
		if i.state == "Waiting" && n.state >= nbrTwoWay && (hp.BDR == src || (hp.DR == src && hp.BDR.IsUnspecified())) {
			o.elect(i) // BackupSeen
			needElect = false
		}
		if oldPrio != n.prio || (oldDR == src) != (n.dr == src) || (oldBDR == src) != (n.bdr == src) {
			needElect = true
		}
		if needElect {
			o.neighborChange(i)
		}
	}
	o.adjOK(i)
	o.nbmaHelloIn(i, src) // ospf_p2mp.go
}

func (o *OSPF) shouldAdj(n *ospfNbr) bool {
	i := n.ifc
	if i.noDR() {
		return true
	}
	me := i.ifc.Addr
	return i.dr == me || i.bdr == me || i.dr == n.addr || i.bdr == n.addr
}

func (o *OSPF) adjOK(i *ospfIface) {
	for _, n := range i.nbrs {
		if n.state == nbrTwoWay && o.shouldAdj(n) {
			o.startExStart(n)
		} else if n.state >= nbrExStart && !o.shouldAdj(n) {
			o.setNbrState(n, nbrTwoWay)
			o.clearLists(n)
		}
	}
}

func (o *OSPF) setNbrState(n *ospfNbr, st int) {
	if n.state == st {
		return
	}
	old := n.state
	n.state = st
	n.since, n.changes = time.Now(), n.changes+1
	if st >= nbrLoading {
		n.guard.done()
	}
	o.srs.dirty = o.srs.dirty || (old >= nbrTwoWay) != (st >= nbrTwoWay) || old == nbrFull || st == nbrFull // sr_ospf.go
	o.log.Log(context.Background(), o.cfg.adjLog(old, st), "neighbor state", "if", n.ifc.Name(), "nbr", u32ToAddr(n.rid), "from", nbrStateNames[old], "to", nbrStateNames[st])
	if st < nbrFull {
		n.bfdLost = false
	}
	if st < nbrExStart {
		o.bfdSync(n) // also of a neighbor that did not get to Full again
	}
	if old == nbrFull || st == nbrFull {
		// SPF takes the next hop of a point-to-point link from the neighbor, and the router
		// LSA stays the same when it returns at once or with another address
		o.dirty, o.spfDirty = true, true
		o.bfdSync(n)
		// nothing has failed when we help it restart (full), or in 2-Way when another router is
		// the designated one now (farEnds)
		if old == nbrFull && !n.full() && (o.ctx == nil || o.ctx.Err() == nil) && (st != nbrTwoWay || o.shouldAdj(n)) && !n.ifc.virtual() {
			// (a multi-area adjacency has the next hop of the interface's own one, which is well)
			o.hold.lost(PathKey{n.addr, n.ifc.ifc.Index}, o.cfg.FastReroute.hold(), o.mrib, time.Now()) // igp_microloop.go
		}
	}
}

func (i *ospfIface) Name() string { return i.ifc.Name }

// bfdSync starts the BFD watch when the neighbor becomes Full, and stops it when the
// adjacency ends. Databases exchanged again, as with a neighbor that restarts, do not end it:
// a session that is dropped and made again takes down the neighbor's.
func (o *OSPF) bfdSync(n *ospfNbr) {
	if n.bfdStop != nil && (n.state < nbrExStart || n.state == nbrFull && n.bfdAddr != n.addr) {
		n.bfdStop()
		n.bfdStop = nil
	}
	if n.state != nbrFull {
		return
	}
	if n.bfdStop == nil {
		o.mrib.FailNeighbor(n.ifc.ifc.Index, n.addr, false) // full again (rib_pic.go)
	}
	if o.bfd == nil || !n.ifc.cfg.BFD || n.bfdStop != nil {
		return
	}
	dev, multi := n.ifc.ifc.Name, false
	if n.ifc.sham != nil {
		dev, multi = o.vrf, true
	}
	index, addr := n.ifc.ifc.Index, n.addr
	n.bfdAddr = n.addr
	peer, local, bfd := n.addr, n.ifc.ifc.Addr, o.bfd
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

func (o *OSPF) nbrDown(n *ospfNbr) {
	n.bfdLost = false
	o.exitHelper(n, "neighbor down") // or its hellos would be ignored until the grace period ends
	o.setNbrState(n, nbrDown)
	o.clearLists(n)
	delete(n.ifc.rxKey, n.addr)
}

func (o *OSPF) clearLists(n *ospfNbr) {
	n.summary = nil
	n.lsReq = map[lsaKey]*ospfLSA{}
	n.rxmt = map[lsaKey]*ospfLSA{}
	n.lastSent = nil
	n.lastRx.valid = false
}

// neighborChange holds the election again after a change among the neighbors. While the
// interface is Waiting there is none: only the end of the wait and BackupSeen end that state
// (RFC 2328 section 9.3). Electing earlier would make this router the DR of a LAN whose DR
// it has not heard yet, and with the higher router ID it would take the role from it.
func (o *OSPF) neighborChange(i *ospfIface) {
	if i.state != "Waiting" {
		o.elect(i)
	}
}

// elect runs the DR/BDR election (RFC 2328 9.4).
func (o *OSPF) elect(i *ospfIface) {
	type cand struct {
		rid     uint32
		addr    netip.Addr
		prio    uint8
		dr, bdr netip.Addr
	}
	me := i.ifc.Addr
	better := func(a, b *cand) bool {
		if a.prio != b.prio {
			return a.prio > b.prio
		}
		return a.rid > b.rid
	}
	run := func(self cand) (netip.Addr, netip.Addr) {
		var cands []cand
		if self.prio > 0 {
			cands = append(cands, self)
		}
		for _, n := range i.nbrs {
			if n.state >= nbrTwoWay && n.prio > 0 {
				cands = append(cands, cand{n.rid, n.addr, n.prio, n.dr, n.bdr})
			}
		}
		var bdrDecl, bdrAny, drDecl *cand
		for k := range cands {
			c := &cands[k]
			if c.dr == c.addr {
				if drDecl == nil || better(c, drDecl) {
					drDecl = c
				}
				continue
			}
			if c.bdr == c.addr && (bdrDecl == nil || better(c, bdrDecl)) {
				bdrDecl = c
			}
			if bdrAny == nil || better(c, bdrAny) {
				bdrAny = c
			}
		}
		bdr := bdrDecl
		if bdr == nil {
			bdr = bdrAny
		}
		dr := drDecl
		if dr == nil {
			dr = bdr
		}
		var da, ba netip.Addr
		if dr != nil {
			da = dr.addr
		}
		if bdr != nil {
			ba = bdr.addr
		}
		if da == ba {
			ba = netip.Addr{}
		}
		return da, ba
	}
	self := cand{o.rid, me, i.prio, i.dr, i.bdr}
	dr, bdr := run(self)
	if (dr == me) != (i.dr == me) || (bdr == me) != (i.bdr == me) {
		self.dr, self.bdr = dr, bdr
		dr, bdr = run(self)
	}
	changed := dr != i.dr || bdr != i.bdr
	i.dr, i.bdr = dr, bdr
	old := i.state
	switch {
	case dr == me:
		i.state = "DR"
	case bdr == me:
		i.state = "Backup"
	default:
		i.state = "DROther"
	}
	wantDRm := i.state == "DR" || i.state == "Backup"
	if wantDRm != i.isDRm && i.conn != nil {
		conn, ifc := i.conn, *i.ifc
		if wantDRm {
			_ = i.groups.do(allDRouters, true, func() error { return conn.Join(&ifc, allDRouters) })
		} else {
			_ = i.groups.do(allDRouters, false, func() error { return conn.Leave(&ifc, allDRouters) })
		}
		i.isDRm = wantDRm
	}
	if changed || old != i.state {
		o.log.Info("dr election", "if", i.ifc.Name, "state", i.state, "dr", dr, "bdr", bdr)
		o.dirty = true
		o.adjOK(i)
	}
}

// ---------------------------------------------------------------- database exchange

func (o *OSPF) startExStart(n *ospfNbr) {
	o.clearLists(n)
	o.setNbrState(n, nbrExStart)
	n.master = true
	n.ddSeq = uint32(time.Now().UnixNano()>>20) | 1
	n.lastSent = o.ddBody(n, ddI|ddM|ddMS, nil)
	o.send(n.ifc, n.addr, ospfDBD, n.lastSent)
	n.ddRxmtAt = time.Now().Add(n.ifc.rxmt())
}

func (o *OSPF) ddBody(n *ospfNbr, flags uint8, hdrs [][]byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(ospfDBDMTU(n.ifc.ifc.MTU, n.ifc.cfg.MTUIgnore)))
	opts := uint8(optE)
	if n.ifc.ar != nil {
		opts = n.ifc.ar.options()
	}
	b = append(b, opts|optO, flags)
	b = binary.BigEndian.AppendUint32(b, n.ddSeq)
	for _, h := range hdrs {
		b = append(b, h...)
	}
	return b
}

func (o *OSPF) negotiationDone(n *ospfNbr) {
	o.setNbrState(n, nbrExchange)
	n.summary = n.summary[:0]
	keys := make([]lsaKey, 0, len(o.lsdb))
	for k, l := range o.lsdb {
		if n.ifc.cfg.DatabaseFilter || !n.ifc.floodsInto(k) || !n.takes(k.Type) {
			continue
		}
		if l.Age() == maxAge {
			n.rxmt[k] = l
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].Type != keys[b].Type {
			return keys[a].Type < keys[b].Type
		}
		if keys[a].Area != keys[b].Area {
			return keys[a].Area < keys[b].Area
		}
		if keys[a].ID != keys[b].ID {
			return keys[a].ID < keys[b].ID
		}
		return keys[a].Adv < keys[b].Adv
	})
	n.summary = keys
}

func (o *OSPF) sendNextDD(n *ospfNbr) {
	max := (n.ifc.maxBody() - 8) / 20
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

func (o *OSPF) seqMismatch(n *ospfNbr, why string) {
	o.log.Info("db exchange restart", "nbr", u32ToAddr(n.rid), "reason", why)
	n.guard.failed(time.Now(), n.ifc.rxmt())
	o.startExStart(n)
}

func (o *OSPF) recvDBD(n *ospfNbr, b []byte) {
	if len(b) < 8 || n.guard.holds(time.Now()) {
		return
	}
	mtu := int(binary.BigEndian.Uint16(b[0:2]))
	opts, flags, seq := b[2], b[3], binary.BigEndian.Uint32(b[4:8])
	if ospfMTUMismatch(mtu, n.ifc.ifc.MTU, n.ifc.cfg.MTUIgnore) {
		o.log.Warn("dbd mtu mismatch", "nbr", u32ToAddr(n.rid), "theirs", mtu, "ours", n.ifc.ifc.MTU, "hint", "match the MTUs or set ip ospf mtu-ignore")
		return
	}
	var hdrs []*ospfLSA
	for x := b[8:]; len(x) >= 20; x = x[20:] {
		h, _ := parseLSAHeader(x)
		h.Area = n.ifc.keyArea(h.Type)
		hdrs = append(hdrs, h)
	}
	n.opaque = opts&optO != 0
	dup := n.lastRx.valid && n.lastRx.seq == seq && n.lastRx.flags == flags && n.lastRx.opts == opts
	accept := func() { n.lastRx.valid, n.lastRx.seq, n.lastRx.flags, n.lastRx.opts = true, seq, flags, opts }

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
			n.master = false
			n.ddSeq = seq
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
			return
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

func (o *OSPF) processDDHeaders(n *ospfNbr, hdrs []*ospfLSA) bool {
	for _, h := range hdrs {
		if h.Type == lsaOpaqueLink && n.ifc.virt != nil {
			continue // FRR lists its grace LSA on a virtual link, which has no link to be local to
		}
		if !validLSAType(h.Type) || !n.ifc.floodsInto(h.lsaKey) && h.Type != lsaNSSA {
			o.seqMismatch(n, "bad lsa type")
			return false
		}
		if ours := o.lsdb[h.lsaKey]; ours == nil || lsaCompare(h, ours) > 0 {
			n.lsReq[h.lsaKey] = h
		}
	}
	return true
}

func (o *OSPF) exchangeDone(n *ospfNbr) {
	if len(n.lsReq) == 0 {
		o.setNbrState(n, nbrFull)
		return
	}
	o.setNbrState(n, nbrLoading)
	o.sendLSR(n)
}

// pruneRequests drops requests our database already satisfies (an LSA that
// arrived by flooding from another neighbor while this one was loading).
func (o *OSPF) pruneRequests(n *ospfNbr) {
	for k, req := range n.lsReq {
		if ours := o.lsdb[k]; ours != nil && lsaCompare(ours, req) >= 0 {
			delete(n.lsReq, k)
		}
	}
}

func (o *OSPF) sendLSR(n *ospfNbr) {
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
		b = binary.BigEndian.AppendUint32(b, uint32(k.Type))
		b = binary.BigEndian.AppendUint32(b, k.ID)
		b = binary.BigEndian.AppendUint32(b, k.Adv)
		cnt++
	}
	if cnt > 0 {
		o.send(n.ifc, n.addr, ospfLSR, b)
	}
	n.reqAt = time.Now().Add(n.ifc.rxmt())
}

func (o *OSPF) recvLSR(n *ospfNbr, b []byte) {
	if n.state < nbrExchange {
		return
	}
	var ls []*ospfLSA
	for ; len(b) >= 12; b = b[12:] {
		typ := uint8(binary.BigEndian.Uint32(b[0:]))
		k := lsaKey{Type: typ, ID: binary.BigEndian.Uint32(b[4:]), Adv: binary.BigEndian.Uint32(b[8:]), Area: n.ifc.keyArea(typ)}
		if l := o.lsdb[k]; l != nil {
			ls = append(ls, l)
		}
	}
	o.sendLSU(n.ifc, n.addr, ls)
}

func (o *OSPF) sendLSU(i *ospfIface, dst netip.Addr, ls []*ospfLSA) {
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

func (o *OSPF) sendAck(i *ospfIface, dst netip.Addr, hdrs [][]byte) {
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

func (o *OSPF) recvLSU(n *ospfNbr, b []byte) {
	if n.state < nbrExchange || len(b) < 4 {
		return
	}
	cnt := int(binary.BigEndian.Uint32(b))
	b = b[4:]
	var acks [][]byte
	for c := 0; c < cnt && len(b) >= 20; c++ {
		l, used, err := parseLSA(b)
		if err != nil {
			return
		}
		b = b[used:]
		l.Area = n.ifc.keyArea(l.Type)
		if l.Type == lsaOpaqueLink && n.ifc.virt != nil && l.checksumOK() {
			acks = append(acks, l.header()) // of no use here, but else it is sent again and again
			continue
		}
		if !l.checksumOK() || !validLSAType(l.Type) || !n.ifc.floodsInto(l.lsaKey) {
			continue
		}
		ours := o.lsdb[l.lsaKey]
		if l.Age() == maxAge && ours == nil && !o.anyExchanging() {
			acks = append(acks, l.header())
			continue
		}
		cmp := 1
		if ours != nil {
			cmp = lsaCompare(l, ours)
		}
		switch {
		case cmp > 0:
			if ours != nil && time.Since(ours.at) < lsaArrival(&o.cfg.IGPOptions) && ours.baseAge != maxAge {
				continue
			}
			o.removeFromRxmt(l.lsaKey)
			o.install(l)
			o.flood(l, n)
			acks = append(acks, l.header())
			if l.Type == lsaOpaqueLink {
				o.graceReceived(n, l)
			}
			if req, ok := n.lsReq[l.lsaKey]; ok && lsaCompare(req, l) <= 0 {
				delete(n.lsReq, l.lsaKey)
			}
			if o.isSelfOriginated(l) {
				// someone has a newer copy of our LSA: reoriginate (or flush) ours
				o.dirty = true
				delete(o.lastOrig, l.lsaKey)
				o.thr.wantSummaries(time.Now())
			}
		case cmp == 0:
			if _, ok := n.rxmt[l.lsaKey]; ok {
				delete(n.rxmt, l.lsaKey) // implied acknowledgment
			} else {
				acks = append(acks, l.header())
			}
		default:
			if ours.Age() == maxAge && ours.Seq == maxSeq || n.ifc.cfg.DatabaseFilter {
				continue
			}
			o.sendLSU(n.ifc, n.addr, []*ospfLSA{ours})
		}
	}
	o.sendAck(n.ifc, n.addr, acks)
	if n.state == nbrLoading && len(n.lsReq) == 0 {
		o.setNbrState(n, nbrFull)
	}
}

func (o *OSPF) recvAck(n *ospfNbr, b []byte) {
	if n.state < nbrExchange {
		return
	}
	for ; len(b) >= 20; b = b[20:] {
		h, _ := parseLSAHeader(b)
		h.Area = n.ifc.keyArea(h.Type)
		if l, ok := n.rxmt[h.lsaKey]; ok && lsaCompare(h, l) == 0 {
			delete(n.rxmt, h.lsaKey)
		}
	}
}

func (o *OSPF) isSelfOriginated(l *ospfLSA) bool {
	if l.Adv == o.rid {
		return true
	}
	if l.Type == lsaNetwork {
		for _, i := range o.ifaces {
			if addrToU32(i.ifc.Addr) == l.ID {
				return true
			}
		}
	}
	return false
}

func (o *OSPF) removeFromRxmt(k lsaKey) {
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			delete(n.rxmt, k)
		}
	}
}

func (o *OSPF) install(l *ospfLSA) {
	old := o.lsdb[l.lsaKey]
	o.lsdb[l.lsaKey] = l
	if old == nil || !bytes.Equal(old.body(), l.body()) || (old.Age() == maxAge) != (l.Age() == maxAge) {
		o.spfDirty = o.spfDirty || !isOpaque(l.Type) || o.srRelevant(l.lsaKey) // sr_ospf.go
		o.tes.dirty = o.tes.dirty || teRelevant(l.lsaKey)                      // te_ospf.go
		o.grLSAChanged(l)                                                      // ospf_gr.go
	}
}

// flood sends l to every adjacent neighbor except the one it came from (RFC 2328 13.3).
func (o *OSPF) flood(l *ospfLSA, from *ospfNbr) {
	now := time.Now()
	for _, i := range o.ifaces {
		if i.passive || i.cfg.DatabaseFilter || !i.floodsInto(l.lsaKey) {
			continue
		}
		added := false
		for _, n := range i.nbrs {
			if n.state < nbrExchange || !n.takes(l.Type) {
				continue
			}
			if req, ok := n.lsReq[l.lsaKey]; ok {
				c := lsaCompare(l, req)
				if c < 0 {
					continue
				}
				delete(n.lsReq, l.lsaKey)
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
			n.rxmt[l.lsaKey] = l
			if n.rxmtAt.Before(now) {
				n.rxmtAt = now.Add(i.rxmt())
			}
			added = true
		}
		if !added {
			continue
		}
		if from != nil && from.ifc == i {
			if i.p2p || from.addr == i.dr || from.addr == i.bdr || i.state == "Backup" {
				continue
			}
		}
		if i.nbma { // every packet unicast (ospf_p2mp.go)
			o.floodUnicast(i, l)
			continue
		}
		dst := allSPFRouters
		if !i.noDR() && i.state != "DR" && i.state != "Backup" {
			dst = allDRouters
		}
		o.sendLSU(i, dst, []*ospfLSA{l})
	}
}

// ---------------------------------------------------------------- origination

func (o *OSPF) updateRedist() {
	set := o.mrib.RedistSet("ospf", o.cfg.Redistribute)
	// never re-export prefixes that are attached to OSPF interfaces
	for _, i := range o.ifaces {
		delete(set, i.ifc.Prefix)
		for _, p := range o.secondaries(i) {
			delete(set, p)
		}
	}
	for p := range set {
		if !p.Addr().Is4() {
			delete(set, p)
		}
	}
	o.sham.exclude(set) // ospf_sham.go
	ext := o.externals(set)
	if !maps.EqualFunc(ext, o.redist, igpExternal.sameExt) {
		o.dirty = true
	}
	o.redist = ext
}

// areaLinks builds the router LSA links of area a, and the network LSAs of the
// interfaces we are DR on.
func (o *OSPF) areaLinks(a *ospfArea, want map[lsaKey][]byte) []routerLink {
	var links []routerLink
	for _, i := range a.ifaces {
		// the subnets of the secondary addresses are stub networks whatever the primary's
		// link type is: hellos, and so transit networks, use the primary address only
		for _, p := range o.secondaries(i) {
			l := routerLink{ID: addrToU32(p.Addr()), Data: addrToU32(maskOf(p.Bits())), Type: linkStub, Metric: i.cost}
			if i.ifc.Loop && p.Bits() == 32 {
				l.Metric = 0 // as the primary address of a loopback
			}
			links = append(links, l)
		}
		net, mask := addrToU32(i.ifc.Prefix.Addr()), addrToU32(maskOf(i.ifc.Bits))
		stub := routerLink{ID: net, Data: mask, Type: linkStub, Metric: i.cost}
		switch {
		case i.passive:
			if i.ifc.Loop {
				stub = routerLink{ID: addrToU32(i.ifc.Addr), Data: 0xffffffff, Type: linkStub, Metric: 0}
				if i.ifc.Bits < 32 {
					stub = routerLink{ID: net, Data: mask, Type: linkStub, Metric: i.cost}
				}
			}
			if !o.suppressed(i) {
				links = append(links, stub)
			}
		case i.p2mp: // ospf_p2mp.go
			ls := o.p2mpLinks(i)
			if o.suppressed(i) {
				ls = ls[:len(ls)-1] // its own address
			}
			links = append(links, ls...)
		case i.virt != nil:
			for _, n := range i.nbrs {
				if n.full() {
					links = append(links, routerLink{ID: n.rid, Data: addrToU32(i.ifc.Addr), Type: linkVirtual, Metric: i.cost})
				}
			}
		case i.p2p:
			for _, n := range i.nbrs {
				if n.full() {
					links = append(links, routerLink{ID: n.rid, Data: i.p2pData(n), Type: linkP2P, Metric: i.cost})
				}
			}
			if !i.unnum && i.parent == nil && !o.suppressed(i) { // an unnumbered link has no subnet to advertise
				links = append(links, stub)
			}
		default:
			full := 0
			drFull := false
			for _, n := range i.nbrs {
				if n.full() {
					full++
					if n.addr == i.dr {
						drFull = true
					}
				}
			}
			if i.state != "Waiting" && i.dr.IsValid() && ((i.dr == i.ifc.Addr && full > 0) || drFull) {
				links = append(links, routerLink{ID: addrToU32(i.dr), Data: addrToU32(i.ifc.Addr), Type: linkTransit, Metric: i.cost})
			} else if !o.suppressed(i) {
				links = append(links, stub)
			}
			if i.state == "DR" && full > 0 {
				if o.suppressed(i) {
					mask = 0xffffffff // no prefix (RFC 6860 2.2)
				}
				body := binary.BigEndian.AppendUint32(nil, mask)
				body = binary.BigEndian.AppendUint32(body, o.rid)
				for _, n := range i.nbrs {
					if n.full() {
						body = binary.BigEndian.AppendUint32(body, n.rid)
					}
				}
				want[lsaKey{lsaNetwork, addrToU32(i.ifc.Addr), o.rid, a.id}] = body
			}
		}
	}
	return links
}

// originateAll computes the set of LSAs we should own and (re)originates or flushes them.
func (o *OSPF) originateAll() {
	o.dirty, o.srs.dirty, o.tes.dirty = false, true, true // sr_ospf.go, te_ospf.go
	want := map[lsaKey][]byte{}
	abr := o.isABR()
	asbr := len(o.redist) > 0
	translating := len(o.xlat) > 0
	hasExtArea := false
	for _, a := range o.areas {
		if len(a.ifaces) == 0 {
			continue
		}
		hasExtArea = hasExtArea || a.external()
	}
	for _, a := range o.areas {
		if len(a.ifaces) == 0 {
			continue
		}
		links := o.ldpSyncLinks(a, o.maxMetricLinks(o.areaLinks(a, want)))
		var flags uint8
		if abr {
			flags |= 0x01 // B: area border router
		}
		if (asbr || translating) && a.kind != "stub" {
			flags |= 0x02 // E: AS boundary router
		}
		for _, vi := range o.vlinks {
			if vi.virt.transit == a.id && vi.hasFull() {
				flags |= 0x04 // V: endpoint of a virtual link through this area
			}
		}
		want[lsaKey{lsaRouter, o.rid, o.rid, a.id}] = encodeRouterLSA(flags, links)
		if a.kind == "nssa" {
			if abr && a.translate == "always" {
				want[lsaKey{lsaRouter, o.rid, o.rid, a.id}][0] |= 0x10 // Nt: translates whatever its router ID (RFC 3101 3.1)
			}
			o.nssaExternals(a, want)
		}
	}
	if asbr && hasExtArea {
		ids := o.extIDs() // ospf_external.go
		for p, x := range o.redist {
			id, ok := ids[p]
			if !ok {
				continue
			}
			want[lsaKey{lsaExternal, id, o.rid, 0}] = encodeExternalLSATag(addrToU32(maskOf(p.Bits())), o.maxed(x.Metric, maxExternal), !x.e1, 0, x.Tag)
		}
	}
	if translating {
		o.thr.wantSummaries(time.Now()) // a prefix may have moved between translated and our own
	}
	for k, body := range want {
		if !o.originateIn(k, body) {
			o.dirty = true // rate limited, retry next tick
		}
	}
	// flush self-originated LSAs we no longer want (summaries and translated
	// externals belong to originateSummaries)
	o.flushStale(want, func(k lsaKey) bool {
		switch k.Type {
		case lsaRouter, lsaNetwork, lsaNSSA:
			return true
		case lsaOpaqueArea, lsaOpaqueAS:
			return !o.ownOpaque(k) // te_ospf.go
		case lsaExternal:
			return !o.xlat[k]
		}
		return false
	})
}

// nssaExternals originates the type 7 LSAs for redistributed routes into an
// NSSA, plus the default route an NSSA ABR injects.
func (o *OSPF) nssaExternals(a *ospfArea, want map[lsaKey][]byte) {
	var fwd uint32
	for _, i := range a.ifaces {
		if (!i.passive || i.ifc.Loop) && i.sham == nil && i.parent == nil && !o.suppressed(i) { // the others need a route to it
			fwd = addrToU32(i.ifc.Addr)
			break
		}
	}
	ids := o.idsFor(lsaNSSA, a.id, slices.Collect(maps.Keys(o.redist)))
	for p, x := range o.redist {
		if a.noRedist && o.isABR() {
			break // no-redistribution (ospf_areaopts.go)
		}
		if o.qol.defOrig && p.Bits() == 0 {
			continue // default-information originate makes a type 5 only, as on IOS
		}
		id, ok := ids[p]
		if !ok {
			continue
		}
		want[lsaKey{lsaNSSA, id, o.rid, a.id}] = encodeExternalLSATag(addrToU32(maskOf(p.Bits())), o.maxed(x.Metric, maxExternal), !x.e1, fwd, x.Tag)
	}
	// an NSSA ABR floods a default into the NSSA: a type 7 default for a plain
	// NSSA, a type 3 default (see summariesInto) for a totally-NSSA area
	if (o.attachedABR() && !a.noSummary && !a.noDefault) || a.defOrig {
		want[lsaKey{lsaNSSA, 0, o.rid, a.id}] = encodeExternalLSAFull(0, a.t7Cost, a.t7Type == 2, 0)
	}
}

// originateOpts installs a new instance of one of our LSAs if it changed.
// Returns false if rate limited.
func (o *OSPF) originateOpts(k lsaKey, opts uint8, body []byte) bool {
	cur := o.lsdb[k]
	own := o.own[k]
	if own != nil && cur == own && bytes.Equal(own.body(), body) && own.Options == opts && own.Age() < lsRefreshTime {
		return true
	}
	if t, ok := o.lastOrig[k]; ok && !o.thr.lsaAllowed(o.cfg.LSAThrottle, k, t, time.Now()) { // ospf_throttle.go
		return false
	}
	seq := o.seqs.next(k) // ospf_seq.go
	if cur != nil && cur.Seq >= seq {
		seq = cur.Seq + 1
	}
	if own != nil && own.Seq >= seq {
		seq = own.Seq + 1
	}
	l := buildLSA(k, opts, seq, body)
	o.own[k] = l
	o.lastOrig[k] = time.Now()
	o.thr.lsaOriginated(o.cfg.LSAThrottle, k, o.lastOrig[k])
	o.removeFromRxmt(k)
	o.install(l)
	o.flood(l, nil)
	return true
}

// ---------------------------------------------------------------- SPF

type spfVertex struct {
	key  lsaKey
	lsa  *ospfLSA
	dist uint32
	nhs  []ospfNH // equal-cost next hops; an invalid address = directly attached
	done bool
	root bool
}

// ospfNH is one next hop of an SPF vertex.
type ospfNH struct {
	addr netip.Addr
	ifc  *ospfIface
}

// isUnnumbered reports whether an interface is an unnumbered link: a /32 IPv4
// address on an interface that is not a loopback, the borrowed address that
// "ip unnumbered" leaves. Its neighbors' addresses are on no subnet of the link.
func isUnnumbered(info *ifaceInfo) bool {
	return !info.Loop && info.Addr.Is4() && info.Bits == 32
}

// nhOnlink reports whether a route through these next hops must be installed as
// on-link: one of them leaves through an unnumbered interface, where the kernel
// has no subnet that contains the neighbor's address.
func nhOnlink(nhs []ospfNH) bool {
	for _, n := range nhs {
		if n.ifc == nil {
			continue
		}
		if n.ifc.unnum && n.addr.IsValid() {
			return true
		}
		if v := n.ifc.virt; v != nil {
			for _, m := range v.nhs {
				if m.ifc != nil && m.ifc.unnum {
					return true
				}
			}
		}
	}
	return false
}

// linksBack reports whether w has a link back to v (two-way check).
func linksBack(w, v *spfVertex) bool {
	if w.key.Type == lsaNetwork {
		_, rs := decodeNetworkLSA(w.lsa.body())
		for _, r := range rs {
			if r == v.key.ID {
				return true
			}
		}
		return false
	}
	_, links := decodeRouterLSA(w.lsa.body())
	for _, l := range links {
		if v.key.Type == lsaRouter && (l.Type == linkP2P || l.Type == linkVirtual) && l.ID == v.key.ID {
			return true
		}
		if v.key.Type == lsaNetwork && l.Type == linkTransit && l.ID == v.key.ID {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- status

type OSPFNeighborStatus struct {
	RouterID  string `json:"router_id"`
	Address   string `json:"address"`
	Interface string `json:"interface"`
	Priority  uint8  `json:"priority"`
	State     string `json:"state"`
	Role      string `json:"role"`
	DeadIn    string `json:"dead_in"`
	Rxmt      int    `json:"retransmit"`
	Req       int    `json:"request"`
	Helper    bool   `json:"graceful_restart_helper,omitempty"` // we keep this neighbor through its restart
	// "show ip ospf neighbor detail" (ospf_show.go)
	Area    string `json:"area,omitempty"`
	DR      string `json:"dr,omitempty"`
	BDR     string `json:"bdr,omitempty"`
	Options uint8  `json:"options,omitempty"`
	Opaque  bool   `json:"opaque,omitempty"`
	Changes int    `json:"state_changes,omitempty"`
	Uptime  string `json:"state_uptime,omitempty"`
	// MultiArea: a further adjacency of the interface, in another area (ospf_multiarea.go)
	MultiArea bool `json:"multi_area,omitempty"`
}

type OSPFIfaceStatus struct {
	Name    string `json:"name"`
	Address string `json:"address"` // the interface's address with its prefix length
	// Unnumbered: a /32 borrowed from another interface ("ip unnumbered"); the
	// link runs as point-to-point and is named by ifindex in the router LSA.
	Unnumbered bool   `json:"unnumbered,omitempty"`
	IfIndex    int    `json:"ifindex,omitempty"`
	State      string `json:"state"`
	Type       string `json:"type"`
	Cost       uint16 `json:"cost"`
	DR         string `json:"dr"`
	BDR        string `json:"bdr"`
	Nbrs       int    `json:"neighbors"`
	Area       string `json:"area,omitempty"`
	Auth       string `json:"auth,omitempty"`     // ospf_keychain.go
	LDPSync    string `json:"ldp_sync,omitempty"` // ldp_igp_sync.go
	Hello      string `json:"hello_interval,omitempty"`
	Dead       string `json:"dead_interval,omitempty"`
	Rxmt       string `json:"retransmit_interval,omitempty"`
	Delay      int    `json:"transmit_delay,omitempty"`
	Priority   uint8  `json:"priority"`
	Options    string `json:"options,omitempty"` // ospf2_opts.go
}

type OSPFLSAStatus struct {
	Type     uint8  `json:"type"`
	ID       string `json:"id"`
	Adv      string `json:"adv_router"`
	Age      uint16 `json:"age"`
	Seq      string `json:"seq"`
	Checksum string `json:"checksum"`
	Self     bool   `json:"self"`
	Area     string `json:"area,omitempty"` // empty for AS-scoped LSAs
	// Interface is where a link-local (type 9) LSA lives.
	Interface string `json:"interface,omitempty"`
}

type OSPFAreaStatus struct {
	ID         string `json:"id"`
	Type       string `json:"type"` // normal, stub, totally stubby, nssa, totally nssa
	Interfaces int    `json:"interfaces"`
	Ranges     int    `json:"ranges,omitempty"`
}

type OSPFStatus struct {
	RouterID   string               `json:"router_id"`
	Area       string               `json:"area"`
	Interfaces []OSPFIfaceStatus    `json:"interfaces"`
	Neighbors  []OSPFNeighborStatus `json:"neighbors"`
	LSDB       []OSPFLSAStatus      `json:"lsdb"`
	Routes     []Route              `json:"routes"`
	ABR        bool                 `json:"abr,omitempty"`
	ASBR       bool                 `json:"asbr,omitempty"`
	Areas      []OSPFAreaStatus     `json:"areas,omitempty"`
	// protocols area: links advertised with the maximum metric, default originated
	Options          *OSPF2OptStatus     `json:"options,omitempty"` // ospf2_opts.go
	MaxMetric        bool                `json:"max_metric,omitempty"`
	DefaultOriginate bool                `json:"default_originate,omitempty"`
	SPF              *OSPFSPFStatus      `json:"spf,omitempty"`              // ospf_throttle.go
	PE               *OSPFPEStatus       `json:"pe_ce,omitempty"`            // ospf_pe.go
	GR               *IGPGRStatus        `json:"graceful_restart,omitempty"` // ospf_gr.go
	Summaries        []OSPFSummaryStatus `json:"summaries,omitempty"`        // ospf_show.go
	VirtualLinks     []OSPFVLinkStatus   `json:"virtual_links,omitempty"`
	ShamLinks        []OSPFShamStatus    `json:"sham_links,omitempty"` // ospf_sham.go
	ShamRoutes       *OSPFShamRoutes     `json:"sham_routes,omitempty"`
}

func (o *OSPF) Status() OSPFStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := OSPFStatus{RouterID: u32ToAddr(o.rid).String(), Area: u32ToAddr(o.area).String(), SPF: o.thr.status(&o.cfg.IGPOptions), PE: o.pe.status(o.vrf, true)}
	for _, i := range o.ifaces {
		dead := o.deadFor(i)
		t := i.netTypeName() // ospf_p2mp.go
		is := OSPFIfaceStatus{Name: i.ifc.Name, Address: netip.PrefixFrom(i.ifc.Addr, i.ifc.Bits).String(), Unnumbered: i.unnum, IfIndex: i.ifc.Index, State: i.state, Type: t, Cost: i.cost, Nbrs: len(i.nbrs), Area: u32ToAddr(i.area).String(),
			Auth: ospfAuthText(i.auth(), time.Now().UTC())}
		is.Priority = i.prio
		if !i.passive {
			is.Hello, is.Dead, is.Rxmt, is.Delay = o.helloFor(i).String(), dead.String(), i.rxmt().String(), i.txDelay()
		}
		_, is.LDPSync = o.ldpSyncWanted(i, time.Now()) // ldp_igp_sync.go
		if i.dr.IsValid() {
			is.DR = i.dr.String()
		}
		if i.bdr.IsValid() {
			is.BDR = i.bdr.String()
		}
		is.Options = o.ifOptText(i)
		st.Interfaces = append(st.Interfaces, is)
		for _, n := range i.nbrs {
			role := "DROther"
			if n.addr == i.dr {
				role = "DR"
			} else if n.addr == i.bdr {
				role = "Backup"
			}
			if i.noDR() {
				role = "-"
			}
			st.Neighbors = append(st.Neighbors, OSPFNeighborStatus{
				RouterID: u32ToAddr(n.rid).String(), Address: n.addr.String(), Interface: i.ifc.Name, Priority: n.prio,
				State: nbrStateNames[n.state], Role: role, DeadIn: (dead - time.Since(n.last)).Round(time.Second).String(),
				Rxmt: len(n.rxmt), Req: len(n.lsReq), Helper: n.helper,
				Area: u32ToAddr(i.area).String(), DR: is.DR, BDR: is.BDR, Options: n.options, Opaque: n.opaque, Changes: n.changes,
				Uptime: time.Since(n.since).Round(time.Second).String(), MultiArea: i.parent != nil,
			})
		}
		st.Neighbors = append(st.Neighbors, o.nbmaDownStatus(i)...) // ospf_p2mp.go
	}
	st.Interfaces = append(st.Interfaces, o.downIfaces()...) // igp_linkdown.go
	for _, l := range o.lsdb {
		st.LSDB = append(st.LSDB, o.lsaStatus(l)) // ospf_show.go
	}
	st.ABR, st.ASBR = o.isABR(), len(o.redist) > 0
	st.MaxMetric, st.DefaultOriginate = o.qol.maxMetric, o.qol.defOrig
	st.GR = o.grStatus()
	st.Options = o.optStatus() // ospf2_opts.go
	o.extraStatus(&st)         // ospf_show.go
	o.shamStatus(&st)          // ospf_sham.go
	for id, a := range o.areas {
		if len(a.ifaces) == 0 {
			continue
		}
		t := "normal"
		switch {
		case a.kind == "stub" && a.noSummary:
			t = "totally stubby"
		case a.kind == "stub":
			t = "stub"
		case a.kind == "nssa" && a.noSummary:
			t = "totally nssa"
		case a.kind == "nssa":
			t = "nssa"
		}
		st.Areas = append(st.Areas, OSPFAreaStatus{ID: u32ToAddr(id).String(), Type: t, Interfaces: len(a.ifaces), Ranges: len(a.ranges)})
	}
	sort.Slice(st.Areas, func(a, b int) bool { return st.Areas[a].ID < st.Areas[b].ID })
	sort.Slice(st.LSDB, func(a, b int) bool {
		x, y := st.LSDB[a], st.LSDB[b]
		if x.Type != y.Type {
			return x.Type < y.Type
		}
		if x.Area != y.Area {
			return x.Area < y.Area
		}
		if x.ID != y.ID {
			return x.ID < y.ID
		}
		return x.Adv < y.Adv
	})
	for _, r := range o.routes {
		st.Routes = append(st.Routes, *r)
	}
	sort.Slice(st.Routes, func(a, b int) bool { return prefixLess(st.Routes[a].Prefix, st.Routes[b].Prefix) })
	return st
}

// ospfDBDMTU is the interface MTU written into a database description packet:
// 0 with mtu-ignore, which a neighbor without it accepts too (RFC 2328 10.6
// rejects only an MTU larger than its own).
func ospfDBDMTU(mtu int, ignore bool) int {
	if ignore || mtu < 0 || mtu > 0xffff {
		return 0
	}
	return mtu
}

// ospfMTUMismatch says whether a database description packet carrying the
// neighbor's MTU theirs must be rejected on an interface with MTU ours
// (RFC 2328 10.6): it is larger, our MTU is known, and mtu-ignore is off.
func ospfMTUMismatch(theirs, ours int, ignore bool) bool {
	return !ignore && ours > 0 && theirs > ours
}
