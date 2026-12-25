package main

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// PIM asserts (RFC 7761 4.6). When two routers forward the same traffic onto one link,
// each sees the other's copy arrive on an interface it sends to. They compare their
// routes to the source (or to the RP, for traffic of the shared tree) in Assert
// messages; the better one forwards, the other stops, and the routers downstream send
// their Joins to the winner.

var (
	pimAssertTime     = 180 * time.Second
	pimAssertOverride = 3 * time.Second // the winner repeats its Assert this much earlier
)

const pimInfinite = 0xffffffff

// assertMetric orders the forwarders of a link: a source tree before the shared tree,
// then the lower preference and metric, then the higher address.
type assertMetric struct {
	rpt          bool
	pref, metric uint32
	addr         netip.Addr
}

func (a assertMetric) better(b assertMetric) bool {
	switch {
	case a.rpt != b.rpt:
		return !a.rpt
	case a.pref != b.pref:
		return a.pref < b.pref
	case a.metric != b.metric:
		return a.metric < b.metric
	}
	return a.addr.IsValid() && (!b.addr.IsValid() || a.addr.Compare(b.addr) > 0)
}

func infiniteMetric() assertMetric {
	return assertMetric{rpt: true, pref: 0x7fffffff, metric: pimInfinite}
}

func (a assertMetric) infinite() bool {
	return a.rpt && a.pref == 0x7fffffff && a.metric == pimInfinite
}

// asKey: s is invalid for (*,G) asserts.
type asKey struct {
	ifc  *pimIface
	s, g netip.Addr
}

type pimAssertState struct {
	mine  bool         // we won: we forward onto the link
	m     assertMetric // the winner's
	exp   time.Time
	since time.Time
	rpf   bool // the interface was the one toward the source (or RP) when we lost
}

func (p *PIM) assertMine(i *pimIface, s, g netip.Addr) bool {
	a := p.asserts[asKey{i, s, g}]
	return a != nil && a.mine
}

// lostStar is lost_assert(*,G,I).
func (p *PIM) lostStar(g netip.Addr, i *pimIface) bool {
	a := p.asserts[asKey{i, netip.Addr{}, g}]
	if a == nil || a.mine {
		return false
	}
	s := p.stars[g]
	return s == nil || s.rpf.ifc != i
}

// lostSG is lost_assert(S,G,I).
func (p *PIM) lostSG(sg *pimSG, i *pimIface) bool {
	a := p.asserts[asKey{i, sg.s, sg.g}]
	return a != nil && !a.mine && sg.rpf.ifc != i && a.m.better(p.sptMetric(sg, i))
}

// lostRPT is lost_assert(S,G,rpt,I).
func (p *PIM) lostRPT(sg *pimSG, i *pimIface) bool {
	a := p.asserts[asKey{i, sg.s, sg.g}]
	if a == nil || a.mine {
		return false
	}
	if s := p.stars[sg.g]; s != nil && s.rpf.ifc == i {
		return false
	}
	return !(sg.rpf.ifc == i && sg.sptBit)
}

// assertedRPF replaces the upstream neighbor by the winner of an assert on the link.
func (p *PIM) assertedRPF(r rpfInfo, s, g netip.Addr) rpfInfo {
	if a := p.asserts[asKey{r.ifc, s, g}]; a != nil && !a.mine {
		if r.ifc.nbrs[a.m.addr] != nil {
			r.nbr, r.asserted = a.m.addr, true
		}
	}
	return r
}

func (p *PIM) sptMetric(sg *pimSG, i *pimIface) assertMetric {
	return assertMetric{pref: sg.rpf.pref, metric: sg.rpf.metric, addr: i.addr()}
}

// couldSG is CouldAssert(S,G,I): this router forwards the source tree onto the link.
func (p *PIM) couldSG(sg *pimSG, i *pimIface, now time.Time) bool {
	if sg == nil || !sg.sptBit || sg.dense || sg.bidir || sg.rpf.ifc == nil || sg.rpf.ifc == i {
		return false
	}
	return p.rptWants(sg, i, now) && !p.lostStar(sg.g, i) || sg.down[i].joined(now) || p.includeSG(sg, i)
}

// couldStar is CouldAssert(*,G,I).
func (p *PIM) couldStar(g netip.Addr, i *pimIface, now time.Time) bool {
	s := p.stars[g]
	if s == nil || s.bidir || !s.rp.IsValid() || !s.isRP && (s.rpf.ifc == nil || s.rpf.ifc == i) {
		return false
	}
	return s.down[i].joined(now) || p.includeStar(g, i)
}

// starMetric is this router's metric for the shared tree on the link.
func (p *PIM) starMetric(g netip.Addr, i *pimIface, now time.Time) assertMetric {
	if !p.couldStar(g, i, now) {
		return infiniteMetric()
	}
	s := p.stars[g]
	return assertMetric{rpt: true, pref: s.rpf.pref, metric: s.rpf.metric, addr: i.addr()}
}

// sgMetric is my_assert_metric(S,G,I).
func (p *PIM) sgMetric(sg *pimSG, i *pimIface, now time.Time) assertMetric {
	if p.couldSG(sg, i, now) {
		return p.sptMetric(sg, i)
	}
	return p.starMetric(sg.g, i, now)
}

// trackSG is AssertTrackingDesired(S,G,I): the outcome on this link matters to us.
func (p *PIM) trackSG(sg *pimSG, i *pimIface, now time.Time) bool {
	star := p.stars[sg.g]
	return p.rptWants(sg, i, now) && !p.lostStar(sg.g, i) || sg.down[i].joined(now) ||
		i.localSource(sg.g, sg.s) && (i.isDR() || p.assertMine(i, sg.s, sg.g)) ||
		sg.rpf.ifc == i && p.joinDesired(sg, now) ||
		star != nil && star.rpf.ifc == i && !sg.sptBit && len(p.starOlist(sg.g, now)) > 0
}

func (p *PIM) trackStar(g netip.Addr, i *pimIface, now time.Time) bool {
	s := p.stars[g]
	return p.couldStar(g, i, now) ||
		i.localStar(g) && (i.isDR() || p.assertMine(i, netip.Addr{}, g)) ||
		s != nil && s.rpf.ifc == i && len(p.starOlist(g, now)) > 0
}

// ---- messages

type pimAssertMsg struct {
	Group, Source netip.Addr
	RPT           bool
	Pref, Metric  uint32
}

func (m *pimAssertMsg) encode() []byte {
	b := appendEncGroup(nil, m.Group, m.Group.BitLen())
	b = appendEncUnicast(b, m.Source)
	pref := m.Pref & 0x7fffffff
	if m.RPT {
		pref |= 1 << 31
	}
	b = binary.BigEndian.AppendUint32(b, pref)
	return pimMessage(pimAssert, binary.BigEndian.AppendUint32(b, m.Metric))
}

func parsePIMAssert(body []byte) (_ *pimAssertMsg, err error) {
	defer recoverInput("pim assert", &err)
	g, _, r, err := parseEncGroup(body)
	if err != nil {
		return nil, err
	}
	s, r, err := parseEncUnicast(r)
	if err != nil {
		return nil, err
	}
	if len(r) < 8 {
		return nil, errPIMShort
	}
	x := binary.BigEndian.Uint32(r)
	return &pimAssertMsg{Group: g, Source: s, RPT: x>>31 != 0, Pref: x & 0x7fffffff, Metric: binary.BigEndian.Uint32(r[4:])}, nil
}

func (p *PIM) sendAssert(i *pimIface, s, g netip.Addr, m assertMetric) {
	if !s.IsValid() {
		s = p.anyAddr()
	}
	msg := &pimAssertMsg{Group: g, Source: s, RPT: m.rpt, Pref: m.pref, Metric: m.metric}
	p.multicastPIM(i, msg.encode())
	i.assertTx++
}

// ---- state machine

// win sends an Assert and makes this router the forwarder (action A1, A3). src is the
// source that goes into the message; for (*,G) state it is the one of the data packet.
func (p *PIM) win(k asKey, src netip.Addr, m assertMetric, now time.Time) {
	a := p.asserts[k]
	if a == nil || !a.mine {
		a = &pimAssertState{mine: true, since: now}
		p.asserts[k] = a
		p.log.Info("assert won", "if", k.ifc.ifc.Name, "src", assertSrc(k.s), "group", k.g)
		p.recompute()
	}
	a.m, a.exp = m, now.Add(pimAssertTime-pimAssertOverride)
	p.sendAssert(k.ifc, src, k.g, m)
}

// lose stores another router as the forwarder (actions A2, A6).
func (p *PIM) lose(k asKey, m assertMetric, rpf bool, now time.Time) {
	a := p.asserts[k]
	if a == nil || a.mine || a.m.addr != m.addr {
		a = &pimAssertState{since: now}
		p.asserts[k] = a
		p.log.Info("assert lost", "if", k.ifc.ifc.Name, "src", assertSrc(k.s), "group", k.g, "winner", m.addr)
	}
	a.m, a.exp, a.rpf = m, now.Add(pimAssertTime), rpf
	p.recompute()
}

func (p *PIM) endAssert(k asKey) {
	delete(p.asserts, k)
	p.recompute()
}

func assertSrc(s netip.Addr) string {
	if !s.IsValid() {
		return "*"
	}
	return s.String()
}

func (p *PIM) recvAssert(i *pimIface, src netip.Addr, m *pimAssertMsg) {
	i.assertRx++
	if !m.Group.IsMulticast() || p.isDense(m.Group) {
		return
	}
	now := time.Now()
	got := assertMetric{rpt: m.RPT, pref: m.Pref, metric: m.Metric, addr: src}
	if m.Source.IsValid() && !m.Source.IsUnspecified() && p.recvAssertSG(i, m, got, now) {
		return
	}
	if m.RPT {
		p.recvAssertStar(i, m, got, now)
	}
}

// recvAssertSG runs the (S,G) state machine; false: the message is for (*,G).
func (p *PIM) recvAssertSG(i *pimIface, m *pimAssertMsg, got assertMetric, now time.Time) bool {
	sg := p.sgs[sgKey{m.Source, m.Group}]
	if sg == nil {
		return false
	}
	k := asKey{i, sg.s, sg.g}
	a, my := p.asserts[k], p.sgMetric(sg, i, now)
	rpf := sg.rpf.ifc == i
	switch {
	case a == nil:
		could := p.couldSG(sg, i, now)
		switch {
		case could && (got.rpt || my.better(got)):
			p.win(k, sg.s, my, now)
		case !got.rpt && got.better(my) && p.trackSG(sg, i, now):
			if rpf && p.joinDesired(sg, now) {
				sg.sptBit = true
			}
			p.lose(k, got, rpf, now)
		default:
			return false
		}
	case a.mine:
		if my.better(got) {
			p.win(k, sg.s, my, now)
		} else if !got.infinite() {
			p.lose(k, got, rpf, now)
		}
	case got.addr == a.m.addr:
		if got.infinite() || my.better(got) {
			p.endAssert(k)
		} else if !got.rpt {
			p.lose(k, got, rpf, now)
		}
	case !got.rpt && got.better(a.m):
		p.lose(k, got, rpf, now)
	}
	return true
}

func (p *PIM) recvAssertStar(i *pimIface, m *pimAssertMsg, got assertMetric, now time.Time) {
	s := p.stars[m.Group]
	if s == nil {
		return
	}
	k := asKey{i, netip.Addr{}, m.Group}
	a, my := p.asserts[k], p.starMetric(m.Group, i, now)
	rpf := s.rpf.ifc == i
	switch {
	case a == nil:
		if p.couldStar(m.Group, i, now) && my.better(got) {
			p.win(k, m.Source, my, now)
		} else if got.better(my) && !got.infinite() && p.trackStar(m.Group, i, now) {
			p.lose(k, got, rpf, now)
		}
	case a.mine:
		if my.better(got) {
			p.win(k, m.Source, my, now)
		} else if !got.infinite() {
			p.lose(k, got, rpf, now)
		}
	case got.addr == a.m.addr:
		if got.infinite() || my.better(got) {
			p.endAssert(k)
		} else {
			p.lose(k, got, rpf, now)
		}
	case got.better(a.m):
		p.lose(k, got, rpf, now)
	}
}

// assertData: a packet arrived on a link this router may be sending it to.
func (p *PIM) assertData(sg *pimSG, i *pimIface, now time.Time) {
	k := asKey{i, sg.s, sg.g}
	if p.couldSG(sg, i, now) {
		if a := p.asserts[k]; a == nil || a.mine {
			p.win(k, sg.s, p.sptMetric(sg, i), now)
		}
		return
	}
	if a := p.asserts[k]; a != nil && !a.mine {
		return
	}
	k.s = netip.Addr{}
	if p.inheritedOif(sg, i, now) && p.couldStar(sg.g, i, now) {
		if a := p.asserts[k]; a == nil || a.mine {
			p.win(k, sg.s, p.starMetric(sg.g, i, now), now)
		}
	}
}

// assertJoined: a downstream router sent us a Join on a link where we had lost. It
// knows better: forward again, and settle it with a new Assert if need be.
func (p *PIM) assertJoined(i *pimIface, s, g netip.Addr) {
	k := asKey{i, s, g}
	if a := p.asserts[k]; a != nil && !a.mine {
		p.endAssert(k)
	}
}

// checkAsserts ends the asserts whose reason is gone, and reports whether it did.
func (p *PIM) checkAsserts(now time.Time) bool {
	changed := false
	for k, a := range p.asserts {
		var could, track, isRPF bool
		my := infiniteMetric()
		if k.s.IsValid() {
			if sg := p.sgs[sgKey{k.s, k.g}]; sg != nil {
				could, track = p.couldSG(sg, k.ifc, now), p.trackSG(sg, k.ifc, now)
				my, isRPF = p.sgMetric(sg, k.ifc, now), sg.rpf.ifc == k.ifc
			}
		} else if s := p.stars[k.g]; s != nil {
			could, track = p.couldStar(k.g, k.ifc, now), p.trackStar(k.g, k.ifc, now)
			my, isRPF = p.starMetric(k.g, k.ifc, now), s.rpf.ifc == k.ifc
		}
		switch {
		case k.ifc.gone:
		case a.mine && !could:
			p.sendAssert(k.ifc, k.s, k.g, infiniteMetric()) // AssertCancel
		case !a.mine && (!track || my.better(a.m) || a.rpf && !isRPF || k.ifc.nbrs[a.m.addr] == nil):
		default:
			continue
		}
		delete(p.asserts, k)
		changed = true
	}
	return changed
}

// dropAsserts forgets what a neighbor won, when it leaves or restarts.
func (p *PIM) dropAsserts(i *pimIface, nbr netip.Addr) {
	for k, a := range p.asserts {
		if k.ifc == i && !a.mine && a.m.addr == nbr {
			p.endAssert(k)
		}
	}
}

func (p *PIM) assertTimers(now time.Time) {
	for k, a := range p.asserts {
		if now.Before(a.exp) {
			continue
		}
		if !a.mine {
			p.endAssert(k)
			continue
		}
		m := p.starMetric(k.g, k.ifc, now)
		if k.s.IsValid() {
			sg := p.sgs[sgKey{k.s, k.g}]
			if sg == nil {
				p.endAssert(k)
				continue
			}
			m = p.sgMetric(sg, k.ifc, now)
		}
		p.win(k, k.s, m, now)
	}
}

// ---- status

type PIMAssertStatus struct {
	Interface string `json:"interface"`
	Source    string `json:"source"`
	Group     string `json:"group"`
	State     string `json:"state"` // Winner or Loser
	Winner    string `json:"winner"`
	Pref      uint32 `json:"preference"`
	Metric    uint32 `json:"metric"`
	Uptime    string `json:"uptime"`
	Expires   string `json:"expires"`
}

func (p *PIM) assertStatus(now time.Time) []PIMAssertStatus {
	var out []PIMAssertStatus
	for k, a := range p.asserts {
		s := PIMAssertStatus{Interface: k.ifc.ifc.Name, Source: assertSrc(k.s), Group: k.g.String(), State: "Loser", Winner: a.m.addr.String(),
			Pref: a.m.pref, Metric: a.m.metric, Uptime: now.Sub(a.since).Round(time.Second).String(), Expires: a.exp.Sub(now).Round(time.Second).String()}
		if a.mine {
			s.State = "Winner"
		}
		out = append(out, s)
	}
	return out
}
