package main

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// PIM sparse mode (RFC 7761) for IPv4, with IGMPv2/v3 on the receiver side.
//
// Supported: hello, neighbors and DR election; (*,G), (S,G) and (S,G,rpt) state;
// static RPs; SSM (232.0.0.0/8, or a configured range); Register and
// Register-Stop; SPT switchover; join/prune override on shared links; kernel
// forwarding through the MFC. Not implemented: BSR and Auto-RP, assert, bidirectional
// PIM, anycast RP and IPv6.

// Timers are variables so that tests can run them quickly.
var (
	pimTick          = time.Second
	pimHelloEvery    = 30 * time.Second
	pimJPEvery       = 60 * time.Second
	pimKeepalive     = 210 * time.Second
	pimRegSuppress   = 60 * time.Second
	pimRegProbe      = 5 * time.Second
	pimPruneDelay    = 3 * time.Second
	igmpQueryEvery   = 125 * time.Second
	igmpMaxResp      = 10 * time.Second
	igmpLastMember   = time.Second
	igmpRobustness   = 2
	pimOverrideDelay = 2500 * time.Millisecond
)

type PIMConfig struct {
	Interfaces []PIMIfaceConf `json:"interfaces,omitempty"`
	// RPs are static rendezvous points. A group range of "" means 224.0.0.0/4.
	RPs []PIMRPConf `json:"rp_addresses,omitempty"`
	// SSMRange is the source-specific multicast range (default 232.0.0.0/8).
	SSMRange string `json:"ssm_range,omitempty"`
	// JoinPruneInterval in seconds (default 60).
	JoinPruneInterval int `json:"join_prune_interval,omitempty"`
	// KeepaliveTime is how long (S,G) state outlives its data, in seconds (default 210).
	KeepaliveTime int `json:"keepalive_time,omitempty"`
}

type PIMRPConf struct {
	Address string `json:"address"`
	Group   string `json:"group,omitempty"`
}

type PIMIfaceConf struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
	// DRPriority defaults to 1.
	DRPriority *int `json:"dr_priority,omitempty"`
	// HelloInterval in seconds (default 30).
	HelloInterval int `json:"hello_interval,omitempty"`
	// IGMPVersion is 2 or 3 (default 3).
	IGMPVersion int `json:"igmp_version,omitempty"`
	// QueryInterval is the IGMP general query interval in seconds (default 125).
	QueryInterval int `json:"igmp_query_interval,omitempty"`
}

func (c *PIMConfig) validate() error {
	seen := map[string]bool{}
	for _, i := range c.Interfaces {
		if i.Name == "" && i.Address == "" {
			return fmt.Errorf("pim interface needs a name or an address")
		}
		k := i.Name + "/" + i.Address
		if seen[k] {
			return fmt.Errorf("pim interface %s listed twice", ifLabel(i.Name, i.Address))
		}
		seen[k] = true
		if i.IGMPVersion != 0 && i.IGMPVersion != 2 && i.IGMPVersion != 3 {
			return fmt.Errorf("pim interface %s: igmp version must be 2 or 3", ifLabel(i.Name, i.Address))
		}
		if i.DRPriority != nil && *i.DRPriority < 0 {
			return fmt.Errorf("pim interface %s: bad dr priority", ifLabel(i.Name, i.Address))
		}
	}
	for _, rp := range c.RPs {
		a, err := netip.ParseAddr(rp.Address)
		if err != nil || !a.Is4() {
			return fmt.Errorf("pim rp-address %q is not an IPv4 address", rp.Address)
		}
		if rp.Group != "" {
			p, err := netip.ParsePrefix(rp.Group)
			if err != nil || !p.Addr().Is4() || !p.Addr().IsMulticast() {
				return fmt.Errorf("pim rp-address %s: bad group range %q", rp.Address, rp.Group)
			}
		}
	}
	if c.SSMRange != "" {
		if p, err := netip.ParsePrefix(c.SSMRange); err != nil || !p.Addr().IsMulticast() {
			return fmt.Errorf("bad pim ssm range %q", c.SSMRange)
		}
	}
	return nil
}

// ---------------------------------------------------------------- state

type pimNbr struct {
	addr       netip.Addr
	expires    time.Time
	drPrio     uint32
	hasDRPrio  bool
	genID      uint32
	hasGenID   bool
	up         time.Time
	secondary  []netip.Addr
	lanDelay   uint16
	overrideMS uint16
}

type pimIface struct {
	cfg      PIMIfaceConf
	ifc      *ifaceInfo
	conn     pktConn // PIM, protocol 103
	iconn    pktConn // IGMP, protocol 2
	vif      int
	stopped  atomic.Bool
	drPrio   uint32
	genID    uint32
	hello    time.Duration
	nextHel  time.Time
	nbrs     map[netip.Addr]*pimNbr
	dr       netip.Addr
	igmp     *igmpIface
	helloTx  uint64
	helloRx  uint64
	jpTx     uint64
	jpRx     uint64
	bsrNoted bool
}

func (i *pimIface) isDR() bool { return i.dr == i.ifc.Addr }

type pimRx struct {
	ifc      *pimIface
	igmp     bool
	data     []byte
	src, dst netip.Addr
}

type PIM struct {
	mu     sync.Mutex
	cfg    *PIMConfig
	rid    netip.Addr
	mrib   *MainRIB
	log    *slog.Logger
	ctx    context.Context
	rx     chan pimRx
	rnd    *rand.Rand
	ifaces []*pimIface
	byName map[string]*pimIface
	byVif  map[int]*pimIface
	mr     mrouteDP
	regVif int

	// test hooks
	resolve  func(name, addr string) (*ifaceInfo, error)
	openPIM  func(*ifaceInfo) (pktConn, error)
	openIGMP func(*ifaceInfo) (pktConn, error)
	lookup   func(netip.Addr) (Route, bool)
	sendRaw  func(dst netip.Addr, pkt []byte) error // unicast PIM (Register); nil = a raw socket

	rps    []pimRP
	ssm    netip.Prefix
	stars  map[netip.Addr]*pimStar
	sgs    map[sgKey]*pimSG
	mfc    map[sgKey]mfcEntry
	rawUni pktConn
	nextJP time.Time
	pend   bool // triggered join/prune requested
	pendAt time.Time
}

type pimRP struct {
	addr  netip.Addr
	group netip.Prefix
}

func newPIM(cfg *PIMConfig, rid netip.Addr, mrib *MainRIB) (*PIM, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	p := &PIM{
		cfg: cfg, rid: rid, mrib: mrib, log: slog.With("proto", "pim"),
		rx: make(chan pimRx, 512), rnd: rand.New(rand.NewSource(time.Now().UnixNano())),
		byName: map[string]*pimIface{}, byVif: map[int]*pimIface{},
		resolve: resolveIface, openPIM: openPIMSocket, openIGMP: openIGMPSocket,
		stars: map[netip.Addr]*pimStar{}, sgs: map[sgKey]*pimSG{}, mfc: map[sgKey]mfcEntry{},
		ssm: netip.MustParsePrefix("232.0.0.0/8"),
	}
	if cfg.SSMRange != "" {
		p.ssm = netip.MustParsePrefix(cfg.SSMRange)
	}
	for _, r := range cfg.RPs {
		g := netip.MustParsePrefix("224.0.0.0/4")
		if r.Group != "" {
			g = netip.MustParsePrefix(r.Group).Masked()
		}
		p.rps = append(p.rps, pimRP{addr: netip.MustParseAddr(r.Address), group: g})
	}
	p.lookup = func(a netip.Addr) (Route, bool) {
		if p.mrib == nil {
			return Route{}, false
		}
		return p.mrib.Lookup(a)
	}
	return p, nil
}

func (p *PIM) jpEvery() time.Duration {
	if p.cfg.JoinPruneInterval > 0 {
		return time.Duration(p.cfg.JoinPruneInterval) * time.Second
	}
	return pimJPEvery
}

func (p *PIM) keepalive() time.Duration {
	if p.cfg.KeepaliveTime > 0 {
		return time.Duration(p.cfg.KeepaliveTime) * time.Second
	}
	return pimKeepalive
}

// rpFor returns the RP for a group (the longest matching group range).
func (p *PIM) rpFor(g netip.Addr) (netip.Addr, bool) {
	best, bits := netip.Addr{}, -1
	for _, r := range p.rps {
		if r.group.Contains(g) && r.group.Bits() > bits {
			best, bits = r.addr, r.group.Bits()
		}
	}
	return best, bits >= 0
}

func (p *PIM) isSSM(g netip.Addr) bool { return p.ssm.Contains(g) }

// isLocal reports whether a is one of our interface addresses.
func (p *PIM) isLocal(a netip.Addr) bool {
	if a == p.rid {
		return true
	}
	for _, i := range p.ifaces {
		if i.ifc.Addr == a {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- run loop

func (p *PIM) Run(ctx context.Context, dp mrouteDP) error {
	p.ctx = ctx
	p.mr = dp
	p.mu.Lock()
	for _, ic := range p.cfg.Interfaces {
		if err := p.addIface(ctx, ic); err != nil {
			p.log.Warn("interface not ready", "if", ifLabel(ic.Name, ic.Address), "err", err)
		}
	}
	p.regVif = len(p.ifaces)
	if p.regVif < maxVIFs {
		if err := p.mr.AddVIF(p.regVif, &ifaceInfo{Name: "pimreg"}, true); err != nil {
			p.log.Warn("register vif", "err", err)
			p.regVif = -1
		}
	} else {
		p.regVif = -1
	}
	p.mu.Unlock()
	var ev <-chan mrEvent
	if dp != nil {
		ev = dp.Events()
	}
	tick := time.NewTicker(pimTick)
	defer tick.Stop()
	p.mu.Lock()
	p.timers(time.Now())
	p.mu.Unlock()
	var ribCh <-chan struct{}
	if p.mrib != nil {
		ribCh = p.mrib.Subscribe()
		defer p.mrib.Unsubscribe(ribCh)
	}
	for {
		select {
		case <-ctx.Done():
			p.mu.Lock()
			for _, i := range p.ifaces {
				i.stopped.Store(true)
				i.conn.Close()
				if i.iconn != nil {
					i.iconn.Close()
				}
			}
			p.mu.Unlock()
			if dp != nil {
				dp.Close()
			}
			return nil
		case r := <-p.rx:
			p.mu.Lock()
			if r.igmp {
				p.igmpReceive(r)
			} else {
				p.receive(r)
			}
			p.mu.Unlock()
		case e := <-ev:
			p.mu.Lock()
			p.upcall(e)
			p.mu.Unlock()
		case <-ribCh:
			p.mu.Lock()
			p.recompute()
			p.mu.Unlock()
		case <-tick.C:
			p.mu.Lock()
			p.timers(time.Now())
			p.mu.Unlock()
		}
	}
}

func (p *PIM) addIface(ctx context.Context, ic PIMIfaceConf) error {
	info, err := p.resolve(ic.Name, ic.Address)
	if err != nil {
		return err
	}
	if len(p.ifaces) >= maxVIFs-1 {
		return fmt.Errorf("too many interfaces for the kernel (%d)", maxVIFs-1)
	}
	conn, err := p.openPIM(info)
	if err != nil {
		return err
	}
	iconn, err := p.openIGMP(info)
	if err != nil {
		conn.Close()
		return err
	}
	i := &pimIface{cfg: ic, ifc: info, conn: conn, iconn: iconn, vif: len(p.ifaces), drPrio: 1,
		hello: pimHelloEvery, genID: p.rnd.Uint32(), nbrs: map[netip.Addr]*pimNbr{}, dr: info.Addr}
	if ic.DRPriority != nil {
		i.drPrio = uint32(*ic.DRPriority)
	}
	if ic.HelloInterval > 0 {
		i.hello = time.Duration(ic.HelloInterval) * time.Second
	}
	i.igmp = newIGMPIface(ic)
	if err := p.mr.AddVIF(i.vif, info, false); err != nil {
		conn.Close()
		iconn.Close()
		return fmt.Errorf("add vif: %w", err)
	}
	p.ifaces = append(p.ifaces, i)
	p.byName[info.Name] = i
	p.byVif[i.vif] = i
	go p.recvLoop(ctx, i, conn, false)
	go p.recvLoop(ctx, i, iconn, true)
	i.nextHel = time.Now()
	p.log.Info("interface up", "if", info.Name, "addr", info.Addr, "vif", i.vif, "dr-priority", i.drPrio)
	return nil
}

func (p *PIM) recvLoop(ctx context.Context, i *pimIface, c pktConn, igmp bool) {
	buf := make([]byte, 65536)
	for {
		data, src, dst, err := c.Recv(buf)
		if err != nil {
			if ctx.Err() == nil && !i.stopped.Load() {
				p.log.Warn("recv", "if", i.ifc.Name, "err", err)
			}
			return
		}
		select {
		case p.rx <- pimRx{ifc: i, igmp: igmp, data: append([]byte(nil), data...), src: src, dst: dst}:
		case <-ctx.Done():
			return
		}
	}
}

// ---------------------------------------------------------------- hello and neighbors

func (p *PIM) sendHello(i *pimIface, hold uint16) {
	h := &pimHelloMsg{Holdtime: hold, DRPriority: i.drPrio, HasDRPrio: true, GenID: i.genID, HasGenID: true,
		HasLAN: true, LANDelay: 500, OverrideMS: 2500}
	_ = i.conn.Send(allPIMRouters, h.encode())
	i.helloTx++
}

func (p *PIM) receive(r pimRx) {
	if r.src == r.ifc.ifc.Addr || !r.src.IsValid() {
		return
	}
	typ, body, err := pimParse(r.data)
	if err != nil {
		p.log.Debug("bad pim packet", "if", r.ifc.ifc.Name, "src", r.src, "err", err)
		return
	}
	switch typ {
	case pimHello:
		h, err := parsePIMHello(body)
		if err == nil {
			p.recvHello(r.ifc, r.src, h)
		}
	case pimJoinPrune:
		if m, err := parsePIMJoinPrune(body); err == nil {
			r.ifc.jpRx++
			p.recvJoinPrune(r.ifc, r.src, m)
		}
	case pimRegister:
		if m, err := parsePIMRegister(body); err == nil {
			p.recvRegister(r.ifc, r.src, r.dst, m)
		}
	case pimRegisterStop:
		if g, s, err := parsePIMRegisterStop(body); err == nil {
			p.recvRegisterStop(g, s)
		}
	}
}

func (p *PIM) recvHello(i *pimIface, src netip.Addr, h *pimHelloMsg) {
	i.helloRx++
	now := time.Now()
	n := i.nbrs[src]
	if h.Holdtime == 0 {
		if n != nil {
			p.nbrDown(i, n, "goodbye")
		}
		return
	}
	isNew := n == nil
	genChanged := n != nil && h.HasGenID && n.hasGenID && n.genID != h.GenID
	if isNew {
		n = &pimNbr{addr: src, up: now}
		i.nbrs[src] = n
	}
	if h.Holdtime == 0xffff {
		n.expires = now.Add(100 * 365 * 24 * time.Hour)
	} else {
		n.expires = now.Add(time.Duration(h.Holdtime) * time.Second)
	}
	n.drPrio, n.hasDRPrio, n.genID, n.hasGenID = h.DRPriority, h.HasDRPrio, h.GenID, h.HasGenID
	n.secondary, n.lanDelay, n.overrideMS = h.Secondary, h.LANDelay, h.OverrideMS
	if isNew {
		p.log.Info("neighbor up", "if", i.ifc.Name, "nbr", src)
		// answer a new neighbor promptly so that it learns about us (RFC 7761 4.3.1)
		i.nextHel = now.Add(time.Duration(p.rnd.Intn(1000)) * time.Millisecond)
	}
	if isNew || genChanged {
		p.electDR(i)
		p.recompute()
		if genChanged {
			p.pend = true // the neighbor restarted: refresh state toward it
		}
	} else {
		p.electDR(i)
	}
}

func (p *PIM) nbrDown(i *pimIface, n *pimNbr, why string) {
	delete(i.nbrs, n.addr)
	p.log.Info("neighbor down", "if", i.ifc.Name, "nbr", n.addr, "reason", why)
	p.electDR(i)
	p.recompute()
}

// electDR picks the designated router: highest priority when every router
// advertises one, otherwise highest address (RFC 7761 4.3.2).
func (p *PIM) electDR(i *pimIface) {
	all := true
	for _, n := range i.nbrs {
		if !n.hasDRPrio {
			all = false
		}
	}
	best, bestPrio := i.ifc.Addr, i.drPrio
	for a, n := range i.nbrs {
		better := false
		switch {
		case all && n.drPrio != bestPrio:
			better = n.drPrio > bestPrio
		default:
			better = a.Compare(best) > 0
		}
		if better {
			best, bestPrio = a, n.drPrio
		}
	}
	if best != i.dr {
		old := i.dr
		i.dr = best
		p.log.Info("designated router", "if", i.ifc.Name, "dr", best, "was", old, "self", best == i.ifc.Addr)
		p.recompute()
	}
}

// nbrFor returns the PIM neighbor with the given address (primary or secondary).
func (i *pimIface) nbrFor(a netip.Addr) *pimNbr {
	if n := i.nbrs[a]; n != nil {
		return n
	}
	for _, n := range i.nbrs {
		for _, s := range n.secondary {
			if s == a {
				return n
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- timers

func (p *PIM) timers(now time.Time) {
	for _, i := range p.ifaces {
		if now.After(i.nextHel) || now.Equal(i.nextHel) {
			p.sendHello(i, uint16(i.hello.Seconds()*3.5))
			i.nextHel = now.Add(i.hello)
		}
		var dead []*pimNbr
		for _, n := range i.nbrs {
			if now.After(n.expires) {
				dead = append(dead, n)
			}
		}
		for _, n := range dead {
			p.nbrDown(i, n, "holdtime expired")
		}
		p.igmpTimers(i, now)
	}
	p.treeTimers(now)
	if p.pend || now.After(p.nextJP) {
		p.sendJoinPrune(now.After(p.nextJP))
		if now.After(p.nextJP) {
			p.nextJP = now.Add(p.jpEvery())
		}
		p.pend = false
	}
}

// ---------------------------------------------------------------- status

type PIMNeighborStatus struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Uptime    string `json:"uptime"`
	Expires   string `json:"expires"`
	DRPrio    uint32 `json:"dr_priority"`
	GenID     uint32 `json:"generation_id"`
}

type PIMIfaceStatus struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	DR          string `json:"dr"`
	DRPriority  uint32 `json:"dr_priority"`
	Neighbors   int    `json:"neighbors"`
	HelloTx     uint64 `json:"hello_tx"`
	HelloRx     uint64 `json:"hello_rx"`
	JoinPruneTx uint64 `json:"join_prune_tx"`
	JoinPruneRx uint64 `json:"join_prune_rx"`
	IGMPVersion int    `json:"igmp_version"`
	Querier     string `json:"igmp_querier"`
}

type PIMRPStatus struct {
	RP    string `json:"rp"`
	Group string `json:"group"`
}

type PIMStatus struct {
	Interfaces []PIMIfaceStatus    `json:"interfaces"`
	Neighbors  []PIMNeighborStatus `json:"neighbors"`
	RPs        []PIMRPStatus       `json:"rps"`
	SSMRange   string              `json:"ssm_range"`
	Groups     []IGMPGroupStatus   `json:"igmp_groups"`
	Mroutes    []MrouteStatus      `json:"mroutes"`
}

func (p *PIM) Status() PIMStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	st := PIMStatus{SSMRange: p.ssm.String()}
	for _, r := range p.rps {
		st.RPs = append(st.RPs, PIMRPStatus{RP: r.addr.String(), Group: r.group.String()})
	}
	for _, i := range p.ifaces {
		is := PIMIfaceStatus{Name: i.ifc.Name, Address: i.ifc.Addr.String(), DR: i.dr.String(), DRPriority: i.drPrio,
			Neighbors: len(i.nbrs), HelloTx: i.helloTx, HelloRx: i.helloRx, JoinPruneTx: i.jpTx, JoinPruneRx: i.jpRx,
			IGMPVersion: i.igmp.version, Querier: i.igmp.querierAddr(i.ifc.Addr).String()}
		st.Interfaces = append(st.Interfaces, is)
		for _, n := range i.nbrs {
			st.Neighbors = append(st.Neighbors, PIMNeighborStatus{Interface: i.ifc.Name, Address: n.addr.String(),
				Uptime: now.Sub(n.up).Round(time.Second).String(), Expires: n.expires.Sub(now).Round(time.Second).String(),
				DRPrio: n.drPrio, GenID: n.genID})
		}
		st.Groups = append(st.Groups, i.igmp.status(i.ifc.Name, now)...)
	}
	sort.Slice(st.Neighbors, func(a, b int) bool {
		if st.Neighbors[a].Interface != st.Neighbors[b].Interface {
			return st.Neighbors[a].Interface < st.Neighbors[b].Interface
		}
		return st.Neighbors[a].Address < st.Neighbors[b].Address
	})
	st.Mroutes = p.mrouteStatus(now)
	return st
}
