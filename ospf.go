package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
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

const (
	rxmtInterval   = 5 * time.Second
	minLSInterval  = 5 * time.Second
	minLSArrival   = time.Second
	externalMetric = 20
)

type OSPF struct {
	cfg  *OSPFConfig
	rid  uint32
	area uint32
	mrib *MainRIB
	log  *slog.Logger

	mu       sync.Mutex
	ifaces   []*ospfIface
	lsdb     map[lsaKey]*ospfLSA
	own      map[lsaKey]*ospfLSA
	lastOrig map[lsaKey]time.Time
	dirty    bool
	spfDirty bool
	redist   map[netip.Prefix]Route
	routes   map[netip.Prefix]*Route
	rx       chan ospfRx

	openSock func(*ifaceInfo) (pktConn, error)
	resolve  func(name, addr string) (*ifaceInfo, error)
}

type ospfRx struct {
	ifc      *ospfIface
	data     []byte
	src, dst netip.Addr
}

type ospfIface struct {
	cfg     OSPFIfaceConf
	ifc     *ifaceInfo
	conn    pktConn
	p2p     bool
	passive bool
	cost    uint16
	prio    uint8
	state   string
	dr, bdr netip.Addr
	nbrs    map[netip.Addr]*ospfNbr
	helloAt time.Time
	waitEnd time.Time
	isDRm   bool // joined AllDRouters
}

type ospfNbr struct {
	ifc     *ospfIface
	rid     uint32
	addr    netip.Addr
	prio    uint8
	dr, bdr netip.Addr
	options uint8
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
	reqAt    time.Time
	lsReq    map[lsaKey]*ospfLSA
	rxmt     map[lsaKey]*ospfLSA
	rxmtAt   time.Time
}

func newOSPF(cfg *OSPFConfig, rid netip.Addr, mrib *MainRIB) (*OSPF, error) {
	area, err := netip.ParseAddr(cfg.Area)
	if err != nil || !area.Is4() {
		return nil, fmt.Errorf("ospf area must be dotted quad, got %q", cfg.Area)
	}
	o := &OSPF{
		cfg: cfg, rid: addrToU32(rid), area: addrToU32(area), mrib: mrib,
		log:      slog.With("proto", "ospf"),
		lsdb:     map[lsaKey]*ospfLSA{},
		own:      map[lsaKey]*ospfLSA{},
		lastOrig: map[lsaKey]time.Time{},
		redist:   map[netip.Prefix]Route{},
		routes:   map[netip.Prefix]*Route{},
		rx:       make(chan ospfRx, 256),
		openSock: openOSPFSocket,
		resolve:  resolveIface,
	}
	return o, nil
}

func (o *OSPF) Run(ctx context.Context) error {
	for _, ic := range o.cfg.Interfaces {
		info, err := o.resolve(ic.Name, ic.Address)
		if err != nil {
			return fmt.Errorf("ospf: %w", err)
		}
		i := &ospfIface{cfg: ic, ifc: info, cost: 10, prio: 1, nbrs: map[netip.Addr]*ospfNbr{},
			p2p: ic.Network == "point-to-point", passive: ic.Passive || info.Loop}
		if ic.Cost > 0 {
			i.cost = uint16(ic.Cost)
		}
		if ic.Priority != nil {
			i.prio = uint8(*ic.Priority)
		}
		switch {
		case i.passive:
			i.state = "Passive"
		case i.p2p:
			i.state = "Point-To-Point"
		default:
			i.state = "Waiting"
			i.waitEnd = time.Now().Add(time.Duration(o.cfg.DeadInterval) * time.Second)
		}
		if !i.passive {
			c, err := o.openSock(info)
			if err != nil {
				return fmt.Errorf("ospf %s: %w", info.Name, err)
			}
			i.conn = c
			go o.recvLoop(ctx, i)
		}
		o.ifaces = append(o.ifaces, i)
		o.log.Info("interface up", "if", info.Name, "addr", info.Addr, "state", i.state, "cost", i.cost)
	}
	o.dirty = true
	var redistCh <-chan struct{}
	if len(o.cfg.Redistribute) > 0 {
		redistCh = o.mrib.Subscribe()
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	o.mu.Lock()
	o.updateRedist()
	o.timers()
	o.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			o.mu.Lock()
			for _, i := range o.ifaces {
				if i.conn != nil {
					i.conn.Close()
				}
			}
			o.mu.Unlock()
			return nil
		case p := <-o.rx:
			o.mu.Lock()
			o.receive(p)
			o.mu.Unlock()
		case <-redistCh:
			o.mu.Lock()
			o.updateRedist()
			o.mu.Unlock()
		case <-tick.C:
			o.mu.Lock()
			o.timers()
			o.mu.Unlock()
		}
	}
}

func (o *OSPF) recvLoop(ctx context.Context, i *ospfIface) {
	buf := make([]byte, 65536)
	for {
		data, src, dst, err := i.conn.Recv(buf)
		if err != nil {
			if ctx.Err() == nil {
				o.log.Warn("recv", "if", i.ifc.Name, "err", err)
			}
			return
		}
		cp := append([]byte(nil), data...)
		select {
		case o.rx <- ospfRx{ifc: i, data: cp, src: src, dst: dst}:
		case <-ctx.Done():
			return
		}
	}
}

func (o *OSPF) send(i *ospfIface, dst netip.Addr, typ uint8, body []byte) {
	if i.conn == nil {
		return
	}
	if err := i.conn.Send(dst, buildOSPF(typ, o.rid, o.area, body)); err != nil {
		o.log.Debug("send", "if", i.ifc.Name, "dst", dst, "err", err)
	}
}

// maxBody is the room left for an OSPF body on this interface.
func (i *ospfIface) maxBody() int {
	mtu := i.ifc.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	return mtu - 20 - 24
}

// ---------------------------------------------------------------- timers

func (o *OSPF) timers() {
	now := time.Now()
	dead := time.Duration(o.cfg.DeadInterval) * time.Second
	for _, i := range o.ifaces {
		if i.passive {
			continue
		}
		if i.state == "Waiting" && now.After(i.waitEnd) {
			o.elect(i)
		}
		if now.After(i.helloAt) {
			o.sendHello(i)
			i.helloAt = now.Add(time.Duration(o.cfg.HelloInterval) * time.Second)
		}
		for a, n := range i.nbrs {
			if now.Sub(n.last) > dead {
				o.log.Warn("neighbor dead", "if", i.ifc.Name, "nbr", u32ToAddr(n.rid), "addr", n.addr)
				o.nbrDown(n)
				delete(i.nbrs, a)
				if !i.p2p {
					o.elect(i)
				}
				continue
			}
			if (n.state == nbrExStart || (n.state == nbrExchange && n.master)) && now.After(n.ddRxmtAt) && n.lastSent != nil {
				o.send(i, n.addr, ospfDBD, n.lastSent)
				n.ddRxmtAt = now.Add(rxmtInterval)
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
				n.rxmtAt = now.Add(rxmtInterval)
			}
		}
	}
	// age out MaxAge LSAs that nobody still needs to acknowledge
	for k, l := range o.lsdb {
		if l.Age() < maxAge {
			if k.Adv == o.rid && l.Age() >= lsRefreshTime {
				o.dirty = true
			}
			continue
		}
		if o.inAnyRxmt(k) || o.anyExchanging() {
			continue
		}
		delete(o.lsdb, k)
		if o.own[k] == l {
			delete(o.own, k)
		}
		o.spfDirty = true
	}
	if o.dirty {
		o.originateAll()
	}
	if o.spfDirty {
		o.spfDirty = false
		o.spf()
	}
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
	h := &ospfHelloPkt{
		Mask: maskOf(i.ifc.Bits), HelloInt: uint16(o.cfg.HelloInterval), Options: optE, Priority: i.prio,
		DeadInt: uint32(o.cfg.DeadInterval), DR: netip.IPv4Unspecified(), BDR: netip.IPv4Unspecified(),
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
	o.send(i, allSPFRouters, ospfHello, encodeHello(h))
}

func (o *OSPF) receive(p ospfRx) {
	i := p.ifc
	if p.src == i.ifc.Addr {
		return
	}
	h, body, err := parseOSPF(p.data)
	if err != nil {
		o.log.Debug("drop packet", "if", i.ifc.Name, "src", p.src, "err", err)
		return
	}
	if h.Area != o.area || h.RouterID == o.rid {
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
	if hp.HelloInt != uint16(o.cfg.HelloInterval) || hp.DeadInt != uint32(o.cfg.DeadInterval) {
		o.log.Debug("hello timer mismatch", "if", i.ifc.Name, "src", src)
		return
	}
	if !i.p2p && hp.Mask != maskOf(i.ifc.Bits) {
		o.log.Debug("hello mask mismatch", "if", i.ifc.Name, "src", src)
		return
	}
	if hp.Options&optE != optE {
		return
	}
	n := i.nbrs[src]
	if n == nil {
		n = &ospfNbr{ifc: i, addr: src, rid: h.RouterID, state: nbrDown,
			lsReq: map[lsaKey]*ospfLSA{}, rxmt: map[lsaKey]*ospfLSA{}}
		i.nbrs[src] = n
		o.log.Info("new neighbor", "if", i.ifc.Name, "nbr", u32ToAddr(h.RouterID), "addr", src)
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
	} else if n.state >= nbrTwoWay {
		o.setNbrState(n, nbrInit) // 1-WayReceived
		o.clearLists(n)
		needElect = true
	}
	if !i.p2p {
		if i.state == "Waiting" && (hp.BDR == src || (hp.DR == src && hp.BDR.IsUnspecified())) {
			o.elect(i) // BackupSeen
			needElect = false
		}
		if oldPrio != n.prio || (oldDR == src) != (n.dr == src) || (oldBDR == src) != (n.bdr == src) {
			needElect = true
		}
		if needElect && i.state != "Waiting" {
			o.elect(i)
		}
	}
	o.adjOK(i)
}

func (o *OSPF) shouldAdj(n *ospfNbr) bool {
	i := n.ifc
	if i.p2p {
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
	o.log.Info("neighbor state", "if", n.ifc.Name(), "nbr", u32ToAddr(n.rid), "from", nbrStateNames[old], "to", nbrStateNames[st])
	if old == nbrFull || st == nbrFull {
		o.dirty = true
	}
}

func (i *ospfIface) Name() string { return i.ifc.Name }

func (o *OSPF) nbrDown(n *ospfNbr) {
	o.setNbrState(n, nbrDown)
	o.clearLists(n)
}

func (o *OSPF) clearLists(n *ospfNbr) {
	n.summary = nil
	n.lsReq = map[lsaKey]*ospfLSA{}
	n.rxmt = map[lsaKey]*ospfLSA{}
	n.lastSent = nil
	n.lastRx.valid = false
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
		if wantDRm {
			_ = i.conn.Join(i.ifc, allDRouters)
		} else {
			_ = i.conn.Leave(i.ifc, allDRouters)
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
	n.ddRxmtAt = time.Now().Add(rxmtInterval)
}

func (o *OSPF) ddBody(n *ospfNbr, flags uint8, hdrs [][]byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(n.ifc.ifc.MTU))
	b = append(b, optE, flags)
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
	n.ddRxmtAt = time.Now().Add(rxmtInterval)
}

func (o *OSPF) seqMismatch(n *ospfNbr, why string) {
	o.log.Info("db exchange restart", "nbr", u32ToAddr(n.rid), "reason", why)
	o.startExStart(n)
}

func (o *OSPF) recvDBD(n *ospfNbr, b []byte) {
	if len(b) < 8 {
		return
	}
	mtu := int(binary.BigEndian.Uint16(b[0:2]))
	opts, flags, seq := b[2], b[3], binary.BigEndian.Uint32(b[4:8])
	if mtu > n.ifc.ifc.MTU {
		o.log.Warn("dbd mtu mismatch", "nbr", u32ToAddr(n.rid), "theirs", mtu, "ours", n.ifc.ifc.MTU)
		return
	}
	var hdrs []*ospfLSA
	for x := b[8:]; len(x) >= 20; x = x[20:] {
		h, _ := parseLSAHeader(x)
		hdrs = append(hdrs, h)
	}
	dup := n.lastRx.valid && n.lastRx.seq == seq && n.lastRx.flags == flags && n.lastRx.opts == opts
	accept := func() { n.lastRx.valid, n.lastRx.seq, n.lastRx.flags, n.lastRx.opts = true, seq, flags, opts }

	if n.state == nbrInit {
		o.setNbrState(n, nbrTwoWay)
		if !n.ifc.p2p {
			o.elect(n.ifc)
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
		if h.Type < lsaRouter || h.Type > lsaExternal {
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

func (o *OSPF) sendLSR(n *ospfNbr) {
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
	n.reqAt = time.Now().Add(rxmtInterval)
}

func (o *OSPF) recvLSR(n *ospfNbr, b []byte) {
	if n.state < nbrExchange {
		return
	}
	var ls []*ospfLSA
	for ; len(b) >= 12; b = b[12:] {
		k := lsaKey{Type: uint8(binary.BigEndian.Uint32(b[0:])), ID: binary.BigEndian.Uint32(b[4:]), Adv: binary.BigEndian.Uint32(b[8:])}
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
			w := ls[0].wire(1)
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
		if !l.checksumOK() || l.Type < lsaRouter || l.Type > lsaExternal {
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
			if ours != nil && time.Since(ours.at) < minLSArrival && ours.baseAge != maxAge {
				continue
			}
			o.removeFromRxmt(l.lsaKey)
			o.install(l)
			o.flood(l, n)
			acks = append(acks, l.header())
			if req, ok := n.lsReq[l.lsaKey]; ok && lsaCompare(req, l) <= 0 {
				delete(n.lsReq, l.lsaKey)
			}
			if o.isSelfOriginated(l) {
				// someone has a newer copy of our LSA: reoriginate (or flush) ours
				o.dirty = true
				delete(o.lastOrig, l.lsaKey)
			}
		case cmp == 0:
			if _, ok := n.rxmt[l.lsaKey]; ok {
				delete(n.rxmt, l.lsaKey) // implied acknowledgment
			} else {
				acks = append(acks, l.header())
			}
		default:
			if ours.Age() == maxAge && ours.Seq == maxSeq {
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
		o.spfDirty = true
	}
}

// flood sends l to every adjacent neighbor except the one it came from (RFC 2328 13.3).
func (o *OSPF) flood(l *ospfLSA, from *ospfNbr) {
	now := time.Now()
	for _, i := range o.ifaces {
		if i.passive {
			continue
		}
		added := false
		for _, n := range i.nbrs {
			if n.state < nbrExchange {
				continue
			}
			if req, ok := n.lsReq[l.lsaKey]; ok {
				c := lsaCompare(l, req)
				if c < 0 {
					continue
				}
				delete(n.lsReq, l.lsaKey)
				if c == 0 {
					continue
				}
			}
			if n == from {
				continue
			}
			n.rxmt[l.lsaKey] = l
			if n.rxmtAt.Before(now) {
				n.rxmtAt = now.Add(rxmtInterval)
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
		dst := allSPFRouters
		if !i.p2p && i.state != "DR" && i.state != "Backup" {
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
	}
	for p := range set {
		if !p.Addr().Is4() {
			delete(set, p)
		}
	}
	if len(set) != len(o.redist) {
		o.dirty = true
	} else {
		for p := range set {
			if _, ok := o.redist[p]; !ok {
				o.dirty = true
			}
		}
	}
	o.redist = set
}

// originateAll computes the set of LSAs we should own and (re)originates or flushes them.
func (o *OSPF) originateAll() {
	o.dirty = false
	want := map[lsaKey][]byte{}

	var links []routerLink
	for _, i := range o.ifaces {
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
			links = append(links, stub)
		case i.p2p:
			for _, n := range i.nbrs {
				if n.state == nbrFull {
					links = append(links, routerLink{ID: n.rid, Data: addrToU32(i.ifc.Addr), Type: linkP2P, Metric: i.cost})
				}
			}
			links = append(links, stub)
		default:
			full := 0
			drFull := false
			for _, n := range i.nbrs {
				if n.state == nbrFull {
					full++
					if n.addr == i.dr {
						drFull = true
					}
				}
			}
			if i.state != "Waiting" && i.dr.IsValid() && ((i.dr == i.ifc.Addr && full > 0) || drFull) {
				links = append(links, routerLink{ID: addrToU32(i.dr), Data: addrToU32(i.ifc.Addr), Type: linkTransit, Metric: i.cost})
			} else {
				links = append(links, stub)
			}
			if i.state == "DR" && full > 0 {
				body := binary.BigEndian.AppendUint32(nil, mask)
				body = binary.BigEndian.AppendUint32(body, o.rid)
				for _, n := range i.nbrs {
					if n.state == nbrFull {
						body = binary.BigEndian.AppendUint32(body, n.rid)
					}
				}
				want[lsaKey{lsaNetwork, addrToU32(i.ifc.Addr), o.rid}] = body
			}
		}
	}
	var flags uint8
	if len(o.redist) > 0 {
		flags |= 0x02 // E: AS boundary router
	}
	want[lsaKey{lsaRouter, o.rid, o.rid}] = encodeRouterLSA(flags, links)

	for p, r := range o.redist {
		id := addrToU32(p.Addr())
		k := lsaKey{lsaExternal, id, o.rid}
		if _, clash := want[k]; clash {
			id |= ^addrToU32(maskOf(p.Bits())) // RFC 2328 appendix E
			k.ID = id
		}
		_ = r
		want[k] = encodeExternalLSA(addrToU32(maskOf(p.Bits())), externalMetric)
	}

	for k, body := range want {
		if !o.originate(k, body) {
			o.dirty = true // rate limited, retry next tick
		}
	}
	// flush self-originated LSAs we no longer want
	for k, l := range o.lsdb {
		if _, ok := want[k]; ok || !o.isSelfOriginated(l) || l.Age() == maxAge {
			continue
		}
		f := buildLSA(k, l.Options, l.Seq, l.body())
		f.baseAge = maxAge
		binary.BigEndian.PutUint16(f.raw[0:], maxAge)
		o.lsdb[k] = f
		delete(o.own, k)
		o.spfDirty = true
		o.flood(f, nil)
	}
}

// originate installs a new instance of one of our LSAs if it changed. Returns false if rate limited.
func (o *OSPF) originate(k lsaKey, body []byte) bool {
	cur := o.lsdb[k]
	own := o.own[k]
	if own != nil && cur == own && bytes.Equal(own.body(), body) && own.Age() < lsRefreshTime {
		return true
	}
	if t, ok := o.lastOrig[k]; ok && time.Since(t) < minLSInterval {
		return false
	}
	seq := initialSeq
	if cur != nil && cur.Seq >= seq {
		seq = cur.Seq + 1
	}
	if own != nil && own.Seq >= seq {
		seq = own.Seq + 1
	}
	l := buildLSA(k, optE, seq, body)
	o.own[k] = l
	o.lastOrig[k] = time.Now()
	o.removeFromRxmt(k)
	o.install(l)
	o.flood(l, nil)
	return true
}

// ---------------------------------------------------------------- SPF

type spfVertex struct {
	key    lsaKey
	lsa    *ospfLSA
	dist   uint32
	nhAddr netip.Addr // invalid = directly attached
	nhIf   *ospfIface
	done   bool
	root   bool
}

func (o *OSPF) findLSA(typ uint8, id uint32) *ospfLSA {
	if typ == lsaRouter {
		if l := o.lsdb[lsaKey{lsaRouter, id, id}]; l != nil && l.Age() < maxAge {
			return l
		}
		return nil
	}
	for k, l := range o.lsdb {
		if k.Type == typ && k.ID == id && l.Age() < maxAge {
			return l
		}
	}
	return nil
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
		if v.key.Type == lsaRouter && l.Type == linkP2P && l.ID == v.key.ID {
			return true
		}
		if v.key.Type == lsaNetwork && l.Type == linkTransit && l.ID == v.key.ID {
			return true
		}
	}
	return false
}

func (o *OSPF) ifaceByAddr(a uint32) *ospfIface {
	for _, i := range o.ifaces {
		if addrToU32(i.ifc.Addr) == a {
			return i
		}
	}
	return nil
}

func (o *OSPF) spf() {
	rootLSA := o.findLSA(lsaRouter, o.rid)
	routes := map[netip.Prefix]*Route{}
	if rootLSA == nil {
		o.routes = routes
		o.mrib.Replace("ospf", routes)
		return
	}
	type vkey struct {
		t  uint8
		id uint32
	}
	verts := map[vkey]*spfVertex{}
	root := &spfVertex{key: lsaKey{lsaRouter, o.rid, o.rid}, lsa: rootLSA, root: true}
	verts[vkey{lsaRouter, o.rid}] = root

	consider := func(v *spfVertex, t uint8, id uint32, cost uint32, linkData uint32) {
		l := o.findLSA(t, id)
		if l == nil {
			return
		}
		k := vkey{t, id}
		w := verts[k]
		if w == nil {
			w = &spfVertex{key: l.lsaKey, lsa: l, dist: ^uint32(0)}
		}
		if w.done || !linksBack(w, v) {
			return
		}
		d := v.dist + cost
		if d >= w.dist {
			return
		}
		// next hop calculation (RFC 2328 16.1.1)
		var nhA netip.Addr
		var nhI *ospfIface
		switch {
		case v.root:
			nhI = o.ifaceByAddr(linkData)
			if nhI == nil {
				return
			}
			if t == lsaRouter { // point-to-point neighbor
				for _, n := range nhI.nbrs {
					if n.rid == id {
						nhA = n.addr
					}
				}
				if !nhA.IsValid() {
					return
				}
			}
		case v.key.Type == lsaNetwork && v.nhIf != nil && !v.nhAddr.IsValid():
			nhI = v.nhIf
			_, links := decodeRouterLSA(l.body())
			for _, lk := range links {
				if lk.Type == linkTransit && lk.ID == v.key.ID {
					nhA = u32ToAddr(lk.Data)
				}
			}
			if !nhA.IsValid() {
				return
			}
		default:
			nhA, nhI = v.nhAddr, v.nhIf
		}
		w.dist, w.nhAddr, w.nhIf = d, nhA, nhI
		verts[k] = w
	}

	for v := root; v != nil; {
		v.done = true
		if v.key.Type == lsaRouter {
			_, links := decodeRouterLSA(v.lsa.body())
			for _, lk := range links {
				switch lk.Type {
				case linkP2P:
					consider(v, lsaRouter, lk.ID, uint32(lk.Metric), lk.Data)
				case linkTransit:
					consider(v, lsaNetwork, lk.ID, uint32(lk.Metric), lk.Data)
				}
			}
		} else {
			_, rs := decodeNetworkLSA(v.lsa.body())
			for _, r := range rs {
				consider(v, lsaRouter, r, 0, 0)
			}
		}
		v = nil
		for _, w := range verts {
			if !w.done && w.dist != ^uint32(0) && (v == nil || w.dist < v.dist) {
				v = w
			}
		}
	}

	add := func(p netip.Prefix, cost uint32, v *spfVertex) {
		if v.nhIf == nil || !v.nhAddr.IsValid() {
			return
		}
		if r := routes[p]; r != nil && r.Metric <= cost {
			return
		}
		routes[p] = &Route{Prefix: p, NextHop: v.nhAddr, Ifindex: v.nhIf.ifc.Index, Proto: "ospf", Distance: distOSPF, Metric: cost}
	}
	for _, v := range verts {
		if !v.done || v.root {
			continue
		}
		if v.key.Type == lsaNetwork {
			mask, _ := decodeNetworkLSA(v.lsa.body())
			p := netip.PrefixFrom(u32ToAddr(v.key.ID&mask), maskBits(u32ToAddr(mask)))
			add(p, v.dist, v)
			continue
		}
		_, links := decodeRouterLSA(v.lsa.body())
		for _, lk := range links {
			if lk.Type == linkStub {
				p := netip.PrefixFrom(u32ToAddr(lk.ID&lk.Data), maskBits(u32ToAddr(lk.Data)))
				add(p, v.dist+uint32(lk.Metric), v)
			}
		}
	}
	// AS-external routes (RFC 2328 16.4)
	intra := map[netip.Prefix]bool{}
	for p := range routes {
		intra[p] = true
	}
	for k, l := range o.lsdb {
		if k.Type != lsaExternal || k.Adv == o.rid || l.Age() == maxAge {
			continue
		}
		e, ok := decodeExternalLSA(l.body())
		if !ok || e.Metric == 0xffffff {
			continue
		}
		asbr := verts[vkey{lsaRouter, k.Adv}]
		if asbr == nil || !asbr.done {
			continue
		}
		p := netip.PrefixFrom(u32ToAddr(k.ID&e.Mask), maskBits(u32ToAddr(e.Mask)))
		if intra[p] {
			continue
		}
		cost := e.Metric
		if !e.E2 {
			cost += asbr.dist
		}
		v := asbr
		if e.FwdAddr != 0 {
			fa := u32ToAddr(e.FwdAddr)
			for _, i := range o.ifaces {
				if !i.passive && i.ifc.Prefix.Contains(fa) {
					v = &spfVertex{nhAddr: fa, nhIf: i}
				}
			}
		}
		add(p, cost, v)
	}
	o.routes = routes
	o.mrib.Replace("ospf", routes)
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
}

type OSPFIfaceStatus struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	State   string `json:"state"`
	Type    string `json:"type"`
	Cost    uint16 `json:"cost"`
	DR      string `json:"dr"`
	BDR     string `json:"bdr"`
	Nbrs    int    `json:"neighbors"`
}

type OSPFLSAStatus struct {
	Type     uint8  `json:"type"`
	ID       string `json:"id"`
	Adv      string `json:"adv_router"`
	Age      uint16 `json:"age"`
	Seq      string `json:"seq"`
	Checksum string `json:"checksum"`
	Self     bool   `json:"self"`
}

type OSPFStatus struct {
	RouterID   string               `json:"router_id"`
	Area       string               `json:"area"`
	Interfaces []OSPFIfaceStatus    `json:"interfaces"`
	Neighbors  []OSPFNeighborStatus `json:"neighbors"`
	LSDB       []OSPFLSAStatus      `json:"lsdb"`
	Routes     []Route              `json:"routes"`
}

func (o *OSPF) Status() OSPFStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := OSPFStatus{RouterID: u32ToAddr(o.rid).String(), Area: u32ToAddr(o.area).String()}
	dead := time.Duration(o.cfg.DeadInterval) * time.Second
	for _, i := range o.ifaces {
		t := "broadcast"
		if i.p2p {
			t = "point-to-point"
		}
		if i.passive {
			t = "passive"
		}
		is := OSPFIfaceStatus{Name: i.ifc.Name, Address: i.ifc.Prefix.String(), State: i.state, Type: t, Cost: i.cost, Nbrs: len(i.nbrs)}
		if i.dr.IsValid() {
			is.DR = i.dr.String()
		}
		if i.bdr.IsValid() {
			is.BDR = i.bdr.String()
		}
		st.Interfaces = append(st.Interfaces, is)
		for _, n := range i.nbrs {
			role := "DROther"
			if n.addr == i.dr {
				role = "DR"
			} else if n.addr == i.bdr {
				role = "Backup"
			}
			if i.p2p {
				role = "-"
			}
			st.Neighbors = append(st.Neighbors, OSPFNeighborStatus{
				RouterID: u32ToAddr(n.rid).String(), Address: n.addr.String(), Interface: i.ifc.Name, Priority: n.prio,
				State: nbrStateNames[n.state], Role: role, DeadIn: (dead - time.Since(n.last)).Round(time.Second).String(),
				Rxmt: len(n.rxmt), Req: len(n.lsReq),
			})
		}
	}
	for _, l := range o.lsdb {
		st.LSDB = append(st.LSDB, OSPFLSAStatus{Type: l.Type, ID: u32ToAddr(l.ID).String(), Adv: u32ToAddr(l.Adv).String(),
			Age: l.Age(), Seq: fmt.Sprintf("%08x", uint32(l.Seq)), Checksum: fmt.Sprintf("%04x", l.Checksum), Self: l.Adv == o.rid})
	}
	sort.Slice(st.LSDB, func(a, b int) bool {
		x, y := st.LSDB[a], st.LSDB[b]
		if x.Type != y.Type {
			return x.Type < y.Type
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
