package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// Auto-RP, Cisco's older way to distribute RPs: candidate RPs announce themselves to
// 224.0.1.39, mapping agents pick the highest address per group range and publish the
// result to 224.0.1.40 (UDP port 496). As with "ip pim autorp listener" on IOS, the two
// groups are flooded through the PIM domain (dense mode) instead of needing an RP.

var (
	autoRPAnnounce  = netip.MustParseAddr("224.0.1.39")
	autoRPDiscovery = netip.MustParseAddr("224.0.1.40")
	autoRPEvery     = 60 * time.Second
)

const autoRPPort = 496

type autoRPGroup struct {
	Prefix netip.Prefix
	Deny   bool
	Bidir  bool
}

type autoRPEntry struct {
	RP     netip.Addr
	Groups []autoRPGroup
}

type autoRPMsg struct {
	Discovery bool // a mapping agent's message
	Holdtime  uint16
	RPs       []autoRPEntry
}

func (m *autoRPMsg) encode() []byte {
	t := byte(0x11)
	if m.Discovery {
		t = 0x12
	}
	b := binary.BigEndian.AppendUint16([]byte{t, byte(len(m.RPs))}, m.Holdtime)
	b = append(b, 0, 0, 0, 0)
	for _, r := range m.RPs {
		a := r.RP.As4()
		b = append(append(b, a[:]...), 2, byte(len(r.Groups))) // PIM version 2
		for _, g := range r.Groups {
			f := byte(0)
			if g.Deny {
				f = 1
			}
			if g.Bidir {
				f |= 2
			}
			x := g.Prefix.Addr().As4()
			b = append(append(b, f, byte(g.Prefix.Bits())), x[:]...)
		}
	}
	return b
}

func parseAutoRP(b []byte) (_ *autoRPMsg, err error) {
	defer recoverInput("auto-rp", &err)
	if len(b) < 8 || b[0]>>4 != 1 || b[0]&15 != 1 && b[0]&15 != 2 {
		return nil, errors.New("bad Auto-RP message")
	}
	m := &autoRPMsg{Discovery: b[0]&15 == 2, Holdtime: binary.BigEndian.Uint16(b[2:])}
	n := int(b[1])
	b = b[8:]
	for ; n > 0; n-- {
		if len(b) < 6 {
			return nil, errPIMShort
		}
		e, k := autoRPEntry{RP: addr4(b)}, int(b[5])
		if len(b) < 6+6*k {
			return nil, errPIMShort
		}
		b = b[6:]
		for ; k > 0; k-- {
			g := addr4(b[2:6])
			if b[1] >= 4 && b[1] <= 32 && g.IsMulticast() {
				e.Groups = append(e.Groups, autoRPGroup{netip.PrefixFrom(g, int(b[1])).Masked(), b[0]&1 != 0, b[0]&2 != 0})
			}
			b = b[6:]
		}
		m.RPs = append(m.RPs, e)
	}
	return m, nil
}

// autoRPConn is an interface's Auto-RP socket.
type autoRPConn interface {
	Send(from, dst netip.Addr, ttl int, pkt []byte) error
	Recv(buf []byte) ([]byte, netip.Addr, error)
	Close() error
}

type autoRPMap struct {
	rp    netip.Addr
	exp   time.Time
	since time.Time
	from  netip.Addr
}

type autoRPState struct {
	conns map[*pimIface]autoRPConn
	// set is what the mapping agent (another router, or this one) published
	set map[autoRPGroup]*autoRPMap
	// heard are the announcements collected as a mapping agent
	heard    map[autoRPGroup]map[netip.Addr]*autoRPMap
	agent    netip.Addr // a mapping agent with a higher address: ours stays quiet
	agentExp time.Time
	nextAnn  time.Time
	nextDisc time.Time
	failed   bool
}

func newAutoRPState() autoRPState {
	return autoRPState{conns: map[*pimIface]autoRPConn{}, set: map[autoRPGroup]*autoRPMap{}, heard: map[autoRPGroup]map[netip.Addr]*autoRPMap{}}
}

func (p *PIM) autoRPOn() bool {
	a := p.cfg.AutoRP
	return !p.v6 && a != nil && (a.Listener || len(a.Announce) > 0 || a.Discovery != nil)
}

func (p *PIM) isDense(g netip.Addr) bool {
	return (g == autoRPAnnounce || g == autoRPDiscovery) && p.autoRPOn()
}

// denseEntry floods an Auto-RP group: in from the source, out to every PIM neighbor and
// local member.
func (p *PIM) denseEntry(sg *pimSG) (mfcEntry, bool) {
	if sg.rpf.ifc == nil {
		return mfcEntry{}, false
	}
	e := mfcEntry{iif: sg.rpf.ifc.vif}
	for _, i := range p.ifaces {
		if i != sg.rpf.ifc && (len(i.nbrs) > 0 || i.localStar(sg.g)) {
			e.oifs = append(e.oifs, i.vif)
		}
	}
	sort.Ints(e.oifs)
	return e, true
}

func (p *PIM) autoRP(g netip.Addr) (rp netip.Addr, bidir, ok bool) {
	n, deny := -1, false
	for k, m := range p.auto.set {
		if k.Bidir && !p.bidirOn() || !k.Prefix.Contains(g) {
			continue
		}
		// equal ranges: a denied one, then a bidirectional one
		if b := k.Prefix.Bits(); b > n || b == n && !deny && (k.Deny || k.Bidir) {
			rp, n, deny, bidir = m.rp, b, k.Deny, k.Bidir
		}
	}
	return rp, bidir, n >= 0 && !deny
}

// autoOpened is an answer about a socket for Auto-RP, see pim_late.go.
type autoOpened struct {
	c   autoRPConn
	err error
}

func (o autoOpened) close() {
	if o.err == nil {
		_ = o.c.Close()
	}
}

func (p *PIM) autoTimers(now time.Time) {
	a := &p.auto
	on := p.autoRPOn()
	for i, c := range a.conns {
		if !on || i.gone {
			lateClose(c)
			delete(a.conns, i)
		}
	}
	p.autoOpens.forget(func(i *pimIface) bool { return on && !i.gone }, autoOpened.close)
	if !on {
		if len(a.set) > 0 {
			a.set = map[autoRPGroup]*autoRPMap{}
			p.recompute()
		}
		return
	}
	for _, i := range p.ifaces {
		if a.conns[i] != nil {
			continue
		}
		info, open := *i.ifc, p.openAuto
		o, ok := p.autoOpens.take(i, func() (o autoOpened) {
			o.c, o.err = open(&info)
			return o
		})
		if !ok {
			continue // the next tick asks again
		}
		c, err := o.c, o.err
		if err != nil {
			if !a.failed {
				p.log.Warn("auto-rp socket", "if", i.ifc.Name, "err", err)
			}
			a.failed = true
			continue
		}
		a.conns[i] = c
		a.failed = false
		go p.autoRecvLoop(i, c)
	}
	for k, m := range a.set {
		if now.After(m.exp) {
			delete(a.set, k)
			p.recompute()
		}
	}
	for k, rps := range a.heard {
		for rp, m := range rps {
			if now.After(m.exp) {
				delete(rps, rp)
				a.nextDisc = now
			}
		}
		if len(rps) == 0 {
			delete(a.heard, k)
		}
	}
	c := p.cfg.AutoRP
	if len(c.Announce) > 0 && !now.Before(a.nextAnn) {
		every := autoRPEvery
		for _, x := range c.Announce {
			if x.Interval > 0 {
				every = min(every, time.Duration(x.Interval)*time.Second)
			}
		}
		a.nextAnn = now.Add(every)
		for _, x := range c.Announce {
			rp := p.candAddr(x.Interface, "")
			if !rp.IsValid() {
				continue
			}
			m := &autoRPMsg{Holdtime: autoHold(every), RPs: []autoRPEntry{{RP: rp}}}
			for _, r := range x.ranges(false) {
				m.RPs[0].Groups = append(m.RPs[0].Groups, autoRPGroup{r.Prefix, r.Deny, x.Bidir})
			}
			p.autoSend(rp, autoRPAnnounce, x.TTL, m)
			p.autoHeard(rp, m, now)
		}
	}
	if c.Discovery != nil && !now.Before(a.nextDisc) {
		p.autoDiscovery(now)
	}
}

func autoHold(every time.Duration) uint16 { return uint16(min(every.Seconds()*3+1, 65535)) }

func (p *PIM) autoSend(from, dst netip.Addr, ttl int, m *autoRPMsg) {
	data := m.encode()
	for _, c := range p.auto.conns {
		_ = c.Send(from, dst, ttl, data)
	}
}

// autoDiscovery publishes this mapping agent's choice, unless one with a higher address does.
func (p *PIM) autoDiscovery(now time.Time) {
	a, c := &p.auto, p.cfg.AutoRP.Discovery
	every := autoRPEvery
	if c.Interval > 0 {
		every = time.Duration(c.Interval) * time.Second
	}
	a.nextDisc = now.Add(every)
	me := p.rid
	if c.Interface != "" {
		me = p.candAddr(c.Interface, "")
	} else if len(p.ifaces) > 0 && !p.isLocal(me) {
		me = p.ifaces[0].addr()
	}
	if !me.IsValid() || a.agent.IsValid() && now.Before(a.agentExp) && a.agent.Compare(me) > 0 {
		return
	}
	byRP := map[netip.Addr][]autoRPGroup{}
	for g, rps := range a.heard {
		best := netip.Addr{}
		for rp := range rps {
			if !best.IsValid() || rp.Compare(best) > 0 {
				best = rp
			}
		}
		if best.IsValid() {
			byRP[best] = append(byRP[best], g)
		}
	}
	m := &autoRPMsg{Discovery: true, Holdtime: autoHold(every)}
	for rp, gs := range byRP {
		m.RPs = append(m.RPs, autoRPEntry{rp, gs[:min(len(gs), 200)]})
	}
	p.autoStore(me, m, now)
	p.autoSend(me, autoRPDiscovery, c.TTL, m)
}

func (p *PIM) autoHeard(src netip.Addr, m *autoRPMsg, now time.Time) {
	a := &p.auto
	if p.cfg.AutoRP.Discovery == nil {
		return
	}
	for _, e := range m.RPs {
		var had []autoRPGroup
		for g, rps := range a.heard {
			if rps[e.RP] != nil {
				had = append(had, g)
			}
		}
		for _, g := range had {
			if m.Holdtime == 0 || !slices.Contains(e.Groups, g) {
				delete(a.heard[g], e.RP)
				a.nextDisc = now
			}
		}
		if m.Holdtime == 0 {
			continue
		}
		for _, g := range e.Groups {
			if a.heard[g] == nil {
				if len(a.heard) >= 1000 {
					continue
				}
				a.heard[g] = map[netip.Addr]*autoRPMap{}
			}
			old := a.heard[g][e.RP]
			n := &autoRPMap{rp: e.RP, from: src, since: now, exp: now.Add(time.Duration(m.Holdtime) * time.Second)}
			if old != nil {
				n.since = old.since
			} else {
				a.nextDisc = now
			}
			a.heard[g][e.RP] = n
		}
	}
}

// autoStore takes over the mappings of a mapping agent.
func (p *PIM) autoStore(src netip.Addr, m *autoRPMsg, now time.Time) {
	next := map[autoRPGroup]*autoRPMap{}
	for g, x := range p.auto.set {
		if x.from != src { // another agent's stay until they expire
			next[g] = x
		}
	}
	for _, e := range m.RPs {
		for _, g := range e.Groups {
			n := &autoRPMap{rp: e.RP, from: src, since: now, exp: now.Add(time.Duration(m.Holdtime) * time.Second)}
			if o := p.auto.set[g]; o != nil && o.rp == e.RP {
				n.since = o.since
			}
			if m.Holdtime > 0 {
				next[g] = n
			}
		}
	}
	p.auto.set = next
	p.recompute()
}

func (p *PIM) autoReceive(r pimRx) {
	if !p.autoRPOn() || p.isLocal(r.src) {
		return
	}
	m, err := parseAutoRP(r.data)
	if err != nil {
		return
	}
	now := time.Now()
	// a copy that came around the wrong way was not sent by who it claims
	if rpf, ok := p.rpfFor(r.src); !ok || rpf.ifc != r.ifc {
		return
	}
	if !m.Discovery {
		p.autoHeard(r.src, m, now)
		if p.cfg.AutoRP.Discovery != nil && !now.Before(p.auto.nextDisc) {
			p.autoDiscovery(now)
		}
		return
	}
	if a := &p.auto; !a.agent.IsValid() || now.After(a.agentExp) || r.src.Compare(a.agent) >= 0 {
		a.agent, a.agentExp = r.src, now.Add(time.Duration(m.Holdtime)*time.Second)
	}
	p.autoStore(r.src, m, now)
}

func (p *PIM) autoRecvLoop(i *pimIface, c autoRPConn) {
	buf := make([]byte, 65536)
	for {
		data, src, err := c.Recv(buf)
		if err != nil {
			return
		}
		select {
		case p.rx <- pimRx{ifc: i, auto: true, data: slices.Clone(data), src: src}:
		case <-p.ctx.Done():
			return
		}
	}
}
