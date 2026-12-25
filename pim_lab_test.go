package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// An in-memory multicast network: PIM routers with fake kernel forwarding,
// joined by shared segments, with simulated sources and receivers.

type pimRoute struct {
	pfx    netip.Prefix
	nh     netip.Addr
	ifname string
}

type fakeMR struct {
	lab    *pimLab
	rt     *pimLabRouter
	mu     sync.Mutex
	vifs   map[int]*ifaceInfo
	regVif int
	mfc    map[sgKey]mfcEntry
	pkts   map[sgKey]uint64
	ev     chan mrEvent
	sets   int
	kernel stall
}

func (m *fakeMR) AddVIF(v int, ifc *ifaceInfo, reg bool) error {
	m.kernel.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vifs[v] = ifc
	if reg {
		m.regVif = v
	}
	return nil
}
func (m *fakeMR) DelVIF(v int) error {
	m.kernel.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.vifs, v)
	return nil
}
func (m *fakeMR) SetMFC(s, g netip.Addr, iif int, oifs []int) error {
	m.kernel.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mfc[sgKey{s, g}] = mfcEntry{iif, append([]int(nil), oifs...)}
	m.sets++
	return nil
}
func (m *fakeMR) DelMFC(s, g netip.Addr) error {
	m.kernel.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.mfc, sgKey{s, g})
	return nil
}
func (m *fakeMR) Packets(s, g netip.Addr) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pkts[sgKey{s, g}], nil
}
func (m *fakeMR) Events() <-chan mrEvent { return m.ev }
func (m *fakeMR) Close() error           { return nil }

func (m *fakeMR) entry(s, g string) (mfcEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.mfc[sgKey{ip(s), ip(g)}]
	return e, ok
}

// receive emulates the kernel forwarding a packet that arrived on vif.
func (m *fakeMR) receive(s, g netip.Addr, vif int, pkt []byte, hops int) {
	if hops > 12 {
		return
	}
	m.mu.Lock()
	e, ok := m.mfc[sgKey{s, g}]
	if !ok {
		m.mu.Unlock()
		m.up(mrEvent{Kind: mrNoCache, Src: s, Grp: g, Vif: vif})
		return
	}
	if e.iif != vif {
		m.mu.Unlock()
		m.up(mrEvent{Kind: mrWrongVIF, Src: s, Grp: g, Vif: vif})
		return
	}
	m.pkts[sgKey{s, g}]++
	oifs := append([]int(nil), e.oifs...)
	vifs := map[int]*ifaceInfo{}
	for k, v := range m.vifs {
		vifs[k] = v
	}
	reg := m.regVif
	m.mu.Unlock()
	for _, o := range oifs {
		if o == reg {
			m.up(mrEvent{Kind: mrWholePkt, Src: s, Grp: g, Vif: o, Pkt: pkt})
			continue
		}
		if ifc := vifs[o]; ifc != nil {
			m.lab.dataOn(m.rt, ifc.Name, s, g, pkt, hops+1)
		}
	}
}

func (m *fakeMR) up(e mrEvent) {
	select {
	case m.ev <- e:
	default:
	}
}

type pimLabRouter struct {
	name   string
	pim    *PIM
	mr     *fakeMR
	ifs    map[string]*ifaceInfo // by name
	seg    map[string]string     // iface name -> segment
	routes []pimRoute
}

type pimSegment struct {
	pim, igmp *ospfSeg
	hosts     []*pimHost
	auto      []*labAuto
	data      map[sgKey]int // packets that reached the segment's wire
}

type pimHost struct {
	lab  *pimLab
	seg  string
	addr netip.Addr
	conn *memPkt
	mu   sync.Mutex
	subs map[netip.Addr]igmpSub
	recv map[sgKey]int
}

type igmpSub struct {
	v3      bool
	sources []netip.Addr
}

type pimLab struct {
	t       *testing.T
	v6      bool       // PIM for IPv6 and MLD: interfaces get link-local addresses beside the global ones
	prep    func(*PIM) // before a router starts
	ctx     context.Context
	mu      sync.Mutex
	segs    map[string]*pimSegment
	routers map[string]*pimLabRouter
	byAddr  map[netip.Addr]*pimLabRouter
	wg      sync.WaitGroup
}

// The PIM labs run on short timers, set once: labs run in parallel.
func init() {
	pimTick, pimHelloEvery, pimJPEvery, pimKeepalive = 50*time.Millisecond, time.Second, time.Second, 6*time.Second
	pimRegSuppress, pimRegProbe, pimPruneDelay = 2500*time.Millisecond, 600*time.Millisecond, 300*time.Millisecond
	igmpQueryEvery, igmpMaxResp, pimOverrideDelay = 2*time.Second, 200*time.Millisecond, 300*time.Millisecond
	igmpLastMember = 200 * time.Millisecond
	pimPollEvery, pimScanEvery, pimHelloDelay = 200*time.Millisecond, 500*time.Millisecond, 500*time.Millisecond
	pimDFOffer, pimDFBackoff = 40*time.Millisecond, 200*time.Millisecond
	pimAssertTime, pimAssertOverride = 3*time.Second, 500*time.Millisecond
	pimBSPeriod, pimBSTimeout, pimBSMinEvery = 600*time.Millisecond, 1500*time.Millisecond, 200*time.Millisecond
	pimBSUnit, pimCRPEvery, autoRPEvery = 40*time.Millisecond, 400*time.Millisecond, 400*time.Millisecond
}

func newPIMLab(t *testing.T) *pimLab {
	t.Helper()
	l := &pimLab{t: t, segs: map[string]*pimSegment{}, routers: map[string]*pimLabRouter{}, byAddr: map[netip.Addr]*pimLabRouter{}}
	ctx, cancel := context.WithCancel(context.Background())
	l.ctx = ctx
	t.Cleanup(func() {
		cancel()
		l.wg.Wait()
	})
	return l
}

func (l *pimLab) seg(name string) *pimSegment {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.segs[name]
	if s == nil {
		s = &pimSegment{pim: &ospfSeg{}, igmp: &ospfSeg{}, data: map[sgKey]int{}}
		l.segs[name] = s
	}
	return s
}

type pimLabIf struct {
	seg  string
	addr string // address/length
	prio *int
	igmp int
}

func (l *pimLab) router(name, rid string, cfg PIMConfig, routes []pimRoute, ifs ...pimLabIf) *pimLabRouter {
	l.t.Helper()
	r := &pimLabRouter{name: name, ifs: map[string]*ifaceInfo{}, seg: map[string]string{}, routes: routes}
	for n, f := range ifs {
		p := netip.MustParsePrefix(f.addr)
		ifn := name + "-" + string(rune('a'+n))
		info := &ifaceInfo{Name: ifn, Index: 10 + n, MTU: 1500, Addr: p.Addr(), Prefix: p.Masked(), Bits: p.Bits()}
		if l.v6 {
			b := p.Addr().As16()
			info = &ifaceInfo{Name: ifn, Index: 10 + n, MTU: 1500, Addr: ip(fmt.Sprintf("fe80::%d", b[15])), Addr6: []netip.Prefix{p}}
			info.LL = info.Addr
		}
		r.ifs[ifn] = info
		r.seg[ifn] = f.seg
		cfg.Interfaces = append(cfg.Interfaces, PIMIfaceConf{Name: ifn, DRPriority: f.prio, IGMPVersion: f.igmp})
		l.mu.Lock()
		l.byAddr[p.Addr()] = r
		l.mu.Unlock()
	}
	p, err := newPIMAF(l.v6, &cfg, ip(rid), nil)
	if err != nil {
		l.t.Fatal(err)
	}
	p.log = discardLogger()
	r.pim = p
	r.mr = &fakeMR{lab: l, rt: r, vifs: map[int]*ifaceInfo{}, regVif: -1, mfc: map[sgKey]mfcEntry{}, pkts: map[sgKey]uint64{}, ev: make(chan mrEvent, 256)}
	p.resolve = func(n, _ string) (*ifaceInfo, error) {
		if i := r.ifs[n]; i != nil {
			return i, nil
		}
		return nil, errors.New("no such interface")
	}
	open := func(igmp bool) func(*ifaceInfo) (pktConn, error) {
		return func(info *ifaceInfo) (pktConn, error) {
			s := l.seg(r.seg[info.Name])
			sg := s.pim
			if igmp {
				sg = s.igmp
			}
			c := &memPkt{seg: sg, addr: info.Addr, ch: make(chan memMsg, 256), done: make(chan struct{})}
			sg.mu.Lock()
			sg.conns = append(sg.conns, c)
			sg.mu.Unlock()
			return c, nil
		}
	}
	p.localAddrs = func() map[netip.Addr]bool { return nil }
	p.openAuto = func(info *ifaceInfo) (autoRPConn, error) {
		c := &labAuto{lab: l, rt: r, ifn: info.Name, ch: make(chan memMsg, 64), done: make(chan struct{})}
		s := l.seg(r.seg[info.Name])
		l.mu.Lock()
		s.auto = append(s.auto, c)
		l.mu.Unlock()
		return c, nil
	}
	p.openPIM, p.openIGMP = open(false), open(true)
	p.lookup = func(a netip.Addr) (Route, bool) {
		best, bits := pimRoute{}, -1
		for _, rt := range r.routes {
			if rt.pfx.Contains(a) && rt.pfx.Bits() > bits {
				best, bits = rt, rt.pfx.Bits()
			}
		}
		if bits < 0 {
			return Route{}, false
		}
		return Route{Prefix: best.pfx, NextHop: best.nh, Ifindex: r.ifs[best.ifname].Index}, true
	}
	p.sendRaw = func(from, dst netip.Addr, data []byte) error {
		chosen := from.IsValid()
		for _, i := range r.ifs {
			if !chosen && (!from.IsValid() || i.Addr.Less(from)) {
				from = i.Addr
			}
		}
		// deliver off the engine's lock: the destination takes its own lock
		l.wg.Add(1)
		go func() { defer l.wg.Done(); l.unicast(r, from, dst, data) }()
		return nil
	}
	l.mu.Lock()
	l.routers[name] = r
	l.mu.Unlock()
	if l.prep != nil {
		l.prep(p)
	}
	l.wg.Add(1)
	go func() { defer l.wg.Done(); _ = p.Run(l.ctx, r.mr) }()
	return r
}

// unicast delivers a unicast PIM message to the router owning dst, and emulates the
// kernel decapsulating a Register onto the register VIF.
func (l *pimLab) unicast(from *pimLabRouter, src, dst netip.Addr, data []byte) {
	l.mu.Lock()
	to := l.byAddr[dst]
	l.mu.Unlock()
	if to == nil {
		return
	}
	var ifc *pimIface
	to.pim.mu.Lock()
	for _, i := range to.pim.ifaces {
		if i.owns(dst) {
			ifc = i
		}
	}
	to.pim.mu.Unlock()
	if ifc == nil {
		return
	}
	select {
	case to.pim.rx <- pimRx{ifc: ifc, data: data, src: src, dst: dst}:
	default:
	}
	if typ, body, err := to.pim.parse(pimRx{src: src, dst: dst, data: data}); err == nil && typ == pimRegister {
		if m, err := parsePIMRegister(body); err == nil && !m.Null && len(m.Packet) >= 20 {
			to.mr.mu.Lock()
			reg := to.mr.regVif
			to.mr.mu.Unlock()
			s, g, _ := ipPacketAddrs(m.Packet)
			to.mr.receive(s, g, reg, m.Packet, 0)
		}
	}
}

// labAuto is a router's Auto-RP socket on an interface. What it sends goes through the
// multicast forwarding of the other routers.
type labAuto struct {
	lab  *pimLab
	rt   *pimLabRouter
	ifn  string
	ch   chan memMsg
	done chan struct{}
	once sync.Once
}

func (c *labAuto) Send(from, dst netip.Addr, _ int, data []byte) error {
	pkt := append(dataPacket(from, dst), data...)
	c.lab.wg.Add(1)
	go func() { defer c.lab.wg.Done(); c.lab.dataOn(c.rt, c.ifn, from, dst, pkt, 0) }()
	return nil
}

func (c *labAuto) Recv([]byte) ([]byte, netip.Addr, error) {
	select {
	case m := <-c.ch:
		return m.data, m.src, nil
	case <-c.done:
		return nil, netip.Addr{}, net.ErrClosed
	case <-c.lab.ctx.Done():
		return nil, netip.Addr{}, net.ErrClosed
	}
}

func (c *labAuto) Close() error { c.once.Do(func() { close(c.done) }); return nil }

// dataOn puts a data packet on a segment: other routers see it arrive, and
// hosts that joined the group receive it.
func (l *pimLab) dataOn(from *pimLabRouter, ifname string, s, g netip.Addr, pkt []byte, hops int) {
	l.deliverSeg(from, from.seg[ifname], s, g, pkt, hops)
}

func (l *pimLab) deliverSeg(from *pimLabRouter, segName string, s, g netip.Addr, pkt []byte, hops int) {
	seg := l.seg(segName)
	l.mu.Lock()
	seg.data[sgKey{s, g}]++
	rs := make([]*pimLabRouter, 0, len(l.routers))
	for _, r := range l.routers {
		rs = append(rs, r)
	}
	hosts := append([]*pimHost(nil), seg.hosts...)
	auto := append([]*labAuto(nil), seg.auto...)
	l.mu.Unlock()
	for _, c := range auto {
		if c.rt != from && (g == autoRPAnnounce || g == autoRPDiscovery) {
			select {
			case c.ch <- memMsg{data: pkt[28:], src: s}:
			default:
			}
		}
	}
	for _, h := range hosts {
		h.mu.Lock()
		if sub, ok := h.subs[g]; ok && (len(sub.sources) == 0 || contains2(sub.sources, s)) {
			h.recv[sgKey{s, g}]++
		}
		h.mu.Unlock()
	}
	for _, r := range rs {
		if r == from {
			continue
		}
		for n, sn := range r.seg {
			if sn != segName {
				continue
			}
			for v, i := range r.mr.vifsSnapshot() {
				if i.Name == n {
					r.mr.receive(s, g, v, pkt, hops)
				}
			}
		}
	}
}

func contains2(xs []netip.Addr, a netip.Addr) bool {
	for _, x := range xs {
		if x == a {
			return true
		}
	}
	return false
}

func (m *fakeMR) vifsSnapshot() map[int]*ifaceInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[int]*ifaceInfo{}
	for k, v := range m.vifs {
		out[k] = v
	}
	return out
}

func dataPacket(s, g netip.Addr) []byte {
	if s.Is6() {
		b := append(nullRegisterPacket(s, g), 0, 0, 0, 0, 0, 0, 0, 0)
		b[5], b[6], b[7] = 8, 17, 16
		return b
	}
	b := make([]byte, 28)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 28)
	b[8], b[9] = 16, 17
	sa, ga := s.As4(), g.As4()
	copy(b[12:], sa[:])
	copy(b[16:], ga[:])
	return b
}

// source sends one packet from a host on a segment.
func (l *pimLab) source(seg, src, grp string) {
	l.deliverSeg(nil, seg, ip(src), ip(grp), dataPacket(ip(src), ip(grp)), 0)
}

// stream sends a packet every 100 ms until the test ends.
func (l *pimLab) stream(seg, src, grp string) {
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-l.ctx.Done():
				return
			case <-t.C:
				l.source(seg, src, grp)
			}
		}
	}()
}

func (l *pimLab) host(seg, addr string) *pimHost {
	s := l.seg(seg)
	h := &pimHost{lab: l, seg: seg, addr: ip(addr), subs: map[netip.Addr]igmpSub{}, recv: map[sgKey]int{}}
	h.conn = &memPkt{seg: s.igmp, addr: h.addr, ch: make(chan memMsg, 64), done: make(chan struct{})}
	s.igmp.mu.Lock()
	s.igmp.conns = append(s.igmp.conns, h.conn)
	s.igmp.mu.Unlock()
	l.mu.Lock()
	s.hosts = append(s.hosts, h)
	l.mu.Unlock()
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		t := time.NewTicker(300 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-l.ctx.Done():
				return
			case <-t.C:
				h.report()
			}
		}
	}()
	return h
}

func (h *pimHost) report() {
	h.mu.Lock()
	defer h.mu.Unlock()
	var recs []igmpRecord
	for g, sub := range h.subs {
		if !sub.v3 {
			if h.lab.v6 {
				_ = h.conn.Send(g, encodeMLDReport(icmp6MLDReport, g))
			} else {
				_ = h.conn.Send(g, encodeIGMPReportV2(g))
			}
			continue
		}
		if len(sub.sources) == 0 {
			recs = append(recs, igmpRecord{Type: igmpIsExclude, Group: g})
		} else {
			recs = append(recs, igmpRecord{Type: igmpIsInclude, Group: g, Sources: sub.sources})
		}
	}
	h.sendV3(recs)
}

func (h *pimHost) join(g string, v3 bool, sources ...string) {
	var ss []netip.Addr
	for _, s := range sources {
		ss = append(ss, ip(s))
	}
	h.mu.Lock()
	h.subs[ip(g)] = igmpSub{v3: v3, sources: ss}
	h.mu.Unlock()
	h.report()
}

func (h *pimHost) leave(g string) {
	h.mu.Lock()
	sub := h.subs[ip(g)]
	delete(h.subs, ip(g))
	h.mu.Unlock()
	switch {
	case sub.v3:
		h.sendV3([]igmpRecord{{Type: igmpToInclude, Group: ip(g)}})
	case h.lab.v6:
		_ = h.conn.Send(allRoutersGroup6, encodeMLDReport(icmp6MLDDone, ip(g)))
	default:
		_ = h.conn.Send(allRoutersGroup, encodeIGMPLeave(ip(g)))
	}
}

func (h *pimHost) sendV3(recs []igmpRecord) {
	switch {
	case len(recs) == 0:
	case h.lab.v6:
		_ = h.conn.Send(mldV2ReportDest, encodeMLDReportV2(recs))
	default:
		_ = h.conn.Send(igmpV3ReportDest, encodeIGMPReportV3(recs))
	}
}

func (h *pimHost) got(s, g string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.recv[sgKey{ip(s), ip(g)}]
}

func (l *pimLab) wire(seg, s, g string) int {
	sg := l.seg(seg)
	l.mu.Lock()
	defer l.mu.Unlock()
	return sg.data[sgKey{ip(s), ip(g)}]
}
