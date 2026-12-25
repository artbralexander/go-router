package main

import (
	"cmp"
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"time"
)

// Bidirectional PIM (RFC 5015). A group served by a bidirectional RP has one tree that
// carries packets both ways: up to the RP address and down to the receivers. There are no
// source trees, Registers or asserts. Instead the routers of each link elect, per RP
// address, the designated forwarder (DF): the one with the best route to it. Only the DF
// takes packets off the link toward the RP, and only it forwards them onto the link.
//
// The election is here, in the terms of RFC 5015 3.5.3, and what follows from it for the
// trees: outgoing interfaces, the upstream neighbor and the kernel's entries.
//
// The kernel knows (*,G) entries that accept packets from every interface in their list,
// but only together with a (*,*) entry for the upstream interface. That one also takes
// every packet no other entry matches, of sparse mode groups too, so the daemon would
// never hear of a new sparse mode source. Therefore each source gets an (S,G) entry with
// its first packet, as in sparse mode; it follows the group's tree.

var (
	pimDFOffer   = 100 * time.Millisecond // Offer_Period
	pimDFBackoff = time.Second            // Backoff_Period
)

const pimDFRobust = 3 // Election_Robustness

// ---- messages

const (
	pimDFElection  = 10
	pimOptBidir    = 22
	pimEncBidir    = 0x80 // the B bit of an encoded group address
	pimDFMsgOffer  = 1
	pimDFMsgWinner = 2
	pimDFMsgBack   = 3
	pimDFMsgPass   = 4
)

// dfMetric is a router's distance to an RP address.
type dfMetric struct{ Pref, Metric uint32 }

var dfInfinite = dfMetric{0x7fffffff, math.MaxUint32}

// dfBetter: a, at address x, is the better forwarder than b at y.
func dfBetter(a dfMetric, x netip.Addr, b dfMetric, y netip.Addr) bool {
	if a.Pref != b.Pref {
		return a.Pref < b.Pref
	}
	if a.Metric != b.Metric {
		return a.Metric < b.Metric
	}
	return x.Compare(y) > 0
}

type pimDFMsg struct {
	Sub    byte
	RP     netip.Addr
	Sender dfMetric
	// Backoff: the router that made the offer; Pass: the new forwarder
	Target       netip.Addr
	TargetMetric dfMetric
	Interval     uint16 // Backoff, milliseconds
}

func (m *pimDFMsg) encode() []byte {
	put := func(b []byte, a netip.Addr, x dfMetric) []byte {
		b = appendEncUnicast(b, a)
		return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(b, x.Pref), x.Metric)
	}
	b := put(nil, m.RP, m.Sender)
	if m.Sub == pimDFMsgBack || m.Sub == pimDFMsgPass {
		b = put(b, m.Target, m.TargetMetric)
	}
	if m.Sub == pimDFMsgBack {
		b = binary.BigEndian.AppendUint16(b, m.Interval)
	}
	return pimMessageFlags(pimDFElection, m.Sub<<4, b)
}

// parsePIMDF reads a DF election message; flags is the second byte of the PIM header.
func parsePIMDF(flags byte, b []byte) (_ *pimDFMsg, err error) {
	defer recoverInput("pim df election", &err)
	m := &pimDFMsg{Sub: flags >> 4}
	if m.Sub < pimDFMsgOffer || m.Sub > pimDFMsgPass {
		return nil, errPIMShort
	}
	get := func(a *netip.Addr, x *dfMetric) bool {
		if *a, b, err = parseEncUnicast(b); err != nil || len(b) < 8 {
			return false
		}
		*x = dfMetric{binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])}
		b = b[8:]
		return true
	}
	if !get(&m.RP, &m.Sender) {
		return nil, errPIMShort
	}
	if m.Sub >= pimDFMsgBack && !get(&m.Target, &m.TargetMetric) {
		return nil, errPIMShort
	}
	if m.Sub == pimDFMsgBack {
		if len(b) < 2 {
			return nil, errPIMShort
		}
		m.Interval = binary.BigEndian.Uint16(b)
	}
	return m, nil
}

// ---- election

type dfState byte

const (
	dfOffer dfState = iota
	dfLose
	dfWin
	dfBackoff
)

func (s dfState) String() string { return [...]string{"Offer", "Lose", "Win", "Backoff"}[s] }

// dfElection is the election for one RP address on one interface.
type dfElection struct {
	state   dfState
	df      netip.Addr // the acting forwarder, invalid when none is known
	dfM     dfMetric
	best    netip.Addr // Backoff: who offered
	bestM   dfMetric
	mine    dfMetric
	via     netip.Addr // the unicast next hop on this interface
	dft     time.Time  // DF election timer; zero: stopped
	count   int
	since   time.Time // of the forwarder
	nextWin time.Time // the next periodic Winner
}

func (e *dfElection) acting() bool { return e != nil && (e.state == dfWin || e.state == dfBackoff) }

// dfRP is a bidirectional RP address: the way there and the elections on every link.
type dfRP struct {
	rpf   rpfInfo // without an interface: no way there, or the address is ours
	local bool
	ifs   map[*pimIface]*dfElection
}

// metric is what this router advertises on i: infinite when it has no way to the RP
// address, or when i is the way.
func (d *dfRP) metric(i *pimIface) dfMetric {
	switch {
	case d.local:
		return dfMetric{}
	case d.rpf.ifc == nil || d.rpf.ifc == i:
		return dfInfinite
	}
	return dfMetric{d.rpf.pref, d.rpf.metric}
}

func (p *PIM) bidirOn() bool { return p.cfg.BidirEnable }

// bidirRPs lists the bidirectional RP addresses, configured and learned.
func (p *PIM) bidirRPs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	if !p.bidirOn() {
		return out
	}
	for _, r := range p.rps {
		if r.bidir {
			out[r.addr] = true
		}
	}
	for g, m := range p.auto.set {
		if g.Bidir && !g.Deny {
			out[m.rp] = true
		}
	}
	for g, m := range p.bsr.set {
		for a := range m {
			if g.Bidir {
				out[a] = true
			}
		}
	}
	return out
}

// isBidir: the group has a bidirectional tree.
func (p *PIM) isBidir(g netip.Addr) bool {
	if !p.bidirOn() || p.isSSM(g) || p.isDense(g) {
		return false
	}
	r, ok := p.rpChoice(g)
	return ok && r.bidir
}

// dfOn: this router is the designated forwarder on i for an RP address.
func (p *PIM) dfOn(rp netip.Addr, i *pimIface) bool {
	d := p.df[rp]
	return d != nil && d.ifs[i].acting()
}

func (p *PIM) dfArm(e *dfElection, d time.Duration) {
	e.dft = time.Now().Add(d)
	p.wakeAt(e.dft)
}

// dfLower is the RFC's "?=": it starts the timer, or shortens it.
func (p *PIM) dfLower(e *dfElection, d time.Duration) {
	if e.dft.IsZero() || time.Until(e.dft) > d {
		p.dfArm(e, d)
	}
}

func (p *PIM) dfLow() time.Duration {
	return pimDFOffer/2 + time.Duration(p.rnd.Int63n(int64(pimDFOffer/2)+1))
}

// setDF records the acting forwarder.
func (p *PIM) setDF(rp netip.Addr, i *pimIface, e *dfElection, a netip.Addr, m dfMetric) {
	if a != e.df {
		e.since = time.Now()
		p.log.Info("designated forwarder", "rp", rp, "if", i.ifc.Name, "df", a, "was", e.df, "self", a == i.addr())
	}
	e.df, e.dfM = a, m
}

// dfTo moves the election to a state; restarting it clears the message counter.
func (p *PIM) dfTo(e *dfElection, s dfState) {
	was := e.acting()
	e.state, e.count = s, 0
	switch s {
	case dfOffer:
		p.dfArm(e, p.dfLow())
	case dfLose, dfWin:
		e.dft = time.Time{}
	}
	if was || e.acting() || s == dfLose {
		p.recompute() // who forwards changed, or whom we join
	}
}

func (p *PIM) dfSend(rp netip.Addr, i *pimIface, e *dfElection, sub byte) {
	m := &pimDFMsg{Sub: sub, RP: rp, Sender: e.mine}
	if sub >= pimDFMsgBack {
		m.Target, m.TargetMetric = e.best, e.bestM
		m.Interval = uint16(pimDFBackoff / time.Millisecond)
	}
	// a neighbor that has not heard a Hello from us ignores the message
	hello := i.helloTx == 0
	for _, n := range i.nbrs {
		hello = hello || !n.greeted
	}
	if hello {
		p.sendHello(i, i.holdtime())
	}
	p.multicastPIM(i, m.encode())
	i.dfTx++
}

func (p *PIM) dfWins(rp netip.Addr, i *pimIface, e *dfElection) {
	p.setDF(rp, i, e, i.addr(), e.mine)
	p.dfTo(e, dfWin)
	e.nextWin = time.Now().Add(pimJPEvery)
	p.dfSend(rp, i, e, pimDFMsgWinner)
}

// syncDF follows the RP addresses, the interfaces and the unicast routes.
func (p *PIM) syncDF() {
	rps := p.bidirRPs()
	for rp := range p.df {
		if !rps[rp] {
			delete(p.df, rp)
		}
	}
	for rp := range rps {
		d := p.df[rp]
		if d == nil {
			d = &dfRP{ifs: map[*pimIface]*dfElection{}}
			p.df[rp] = d
		}
		d.rpf, d.local = rpfInfo{}, p.isLocal(rp)
		if !d.local {
			if r, ok := p.rpfFor(rp); ok {
				d.rpf = r
			}
		}
		for i := range d.ifs {
			if i.gone || i.cfg.ProxyService {
				delete(d.ifs, i)
			}
		}
		for _, i := range p.ifaces {
			// the link the RP address belongs to is the root of the tree: no election
			if i.cfg.ProxyService || d.rpf.connected && d.rpf.ifc == i {
				delete(d.ifs, i)
				continue
			}
			p.dfFollow(rp, d, i)
		}
	}
}

// dfFollow takes over a changed route to the RP address.
func (p *PIM) dfFollow(rp netip.Addr, d *dfRP, i *pimIface) {
	m, via := d.metric(i), netip.Addr{}
	if d.rpf.ifc == i {
		via = d.rpf.nbr
	}
	e := d.ifs[i]
	if e == nil {
		e = &dfElection{mine: m, via: via}
		d.ifs[i] = e
		p.dfTo(e, dfOffer)
		return
	}
	old, oldVia := e.mine, e.via
	e.mine, e.via = m, via
	if m != old {
		worse := old.Pref < m.Pref || old.Pref == m.Pref && old.Metric < m.Metric
		switch {
		case e.acting() && m == dfInfinite:
			p.setDF(rp, i, e, netip.Addr{}, dfMetric{})
			p.dfTo(e, dfOffer)
			return
		case e.state == dfOffer && worse:
			e.count = 0
			p.dfLower(e, p.dfLow())
		case e.state == dfLose && m != dfInfinite && (!e.df.IsValid() || dfBetter(m, i.addr(), e.dfM, e.df)):
			p.dfTo(e, dfOffer)
			return
		case e.state == dfWin:
			e.dfM = m
			if worse { // the others may be better now: announce it
				e.count = 0
				p.dfArm(e, p.dfLow())
			}
		case e.state == dfBackoff:
			e.dfM = m
			if dfBetter(m, i.addr(), e.bestM, e.best) {
				p.dfTo(e, dfWin)
			}
		}
	}
	// the next hop moved away from the forwarder: it may be dead (RFC 5015 3.5.2.6)
	if e.state == dfLose && via.IsValid() && oldVia.IsValid() && via != oldVia && via != e.df {
		p.dfTo(e, dfOffer)
	}
}

// dfNbrLost: a neighbor went away or restarted.
func (p *PIM) dfNbrLost(i *pimIface, nbr netip.Addr) {
	for rp, d := range p.df {
		e := d.ifs[i]
		switch {
		case e == nil:
		case e.state == dfBackoff && e.best == nbr:
			p.dfTo(e, dfWin)
		case !e.acting() && e.df == nbr:
			p.setDF(rp, i, e, netip.Addr{}, dfMetric{})
			p.dfTo(e, dfOffer)
		}
	}
}

// dfNbrNew tells a new neighbor who forwards; two routers that did not hear each other
// may both have won.
func (p *PIM) dfNbrNew(i *pimIface) {
	for _, d := range p.df {
		if e := d.ifs[i]; e != nil && e.state == dfWin {
			e.count = pimDFRobust - 1
			p.dfLower(e, p.dfLow())
		}
	}
}

func (p *PIM) dfTimers(now time.Time) {
	for rp, d := range p.df {
		for i, e := range d.ifs {
			if e.state == dfWin && e.dft.IsZero() && now.After(e.nextWin) {
				// RFC 5015 3.5.6: ends an election that lost messages left with two winners
				e.nextWin = now.Add(pimJPEvery)
				p.dfSend(rp, i, e, pimDFMsgWinner)
			}
			if e.dft.IsZero() || now.Before(e.dft) {
				continue
			}
			switch e.state {
			case dfOffer:
				switch {
				case e.count < pimDFRobust:
					p.dfSend(rp, i, e, pimDFMsgOffer)
					e.count++
					p.dfArm(e, p.dfLow())
				case e.mine != dfInfinite:
					p.dfWins(rp, i, e)
				default:
					p.setDF(rp, i, e, netip.Addr{}, dfMetric{})
					p.dfTo(e, dfLose)
				}
			case dfWin:
				e.dft = time.Time{}
				if e.count < pimDFRobust {
					p.dfSend(rp, i, e, pimDFMsgWinner)
					e.count++
					p.dfArm(e, p.dfLow())
				}
			case dfBackoff:
				p.dfSend(rp, i, e, pimDFMsgPass)
				p.setDF(rp, i, e, e.best, e.bestM)
				p.dfTo(e, dfLose)
			default:
				e.dft = time.Time{}
			}
		}
	}
}

// recvDF is the state machine of RFC 5015 3.5.3.5 for a message.
func (p *PIM) recvDF(i *pimIface, src netip.Addr, m *pimDFMsg) {
	i.dfRx++
	d := p.df[m.RP]
	if d == nil || d.ifs[i] == nil {
		return
	}
	e := d.ifs[i]
	me := i.addr()
	if m.Sub == pimDFMsgOffer {
		better := dfBetter(m.Sender, src, e.mine, me)
		switch {
		case better && e.acting():
			if e.state == dfBackoff && src != e.best && !dfBetter(m.Sender, src, e.bestM, e.best) {
				p.dfSend(m.RP, i, e, pimDFMsgBack) // we wait for a better one already
				return
			}
			first := e.state != dfBackoff || src != e.best
			e.best, e.bestM = src, m.Sender
			if first {
				e.state = dfBackoff
				p.dfArm(e, pimDFBackoff)
			}
			p.dfSend(m.RP, i, e, pimDFMsgBack)
		case better:
			e.state, e.count = dfOffer, 0
			p.dfArm(e, pimDFRobust*pimDFOffer)
		case e.state == dfWin:
			p.dfSend(m.RP, i, e, pimDFMsgWinner)
		case e.state == dfBackoff:
			p.dfTo(e, dfWin)
			p.dfSend(m.RP, i, e, pimDFMsgWinner)
		case e.state == dfLose:
			p.dfTo(e, dfOffer)
		default:
			e.count = 0
			p.dfLower(e, p.dfLow())
		}
		return
	}
	// who forwards from now on, and whose metric counts
	fwd, fwdM, target, targetM := src, m.Sender, src, m.Sender
	switch m.Sub {
	case pimDFMsgPass:
		fwd, fwdM, target, targetM = m.Target, m.TargetMetric, m.Target, m.TargetMetric
	case pimDFMsgBack:
		target, targetM = m.Target, m.TargetMetric
	}
	wait := time.Duration(m.Interval) * time.Millisecond
	switch us := i.owns(target); {
	case us && e.state == dfOffer && m.Sub == pimDFMsgPass:
		p.dfWins(m.RP, i, e)
	case us && e.state == dfOffer: // Backoff: the forwarder will pass it on to us
		p.setDF(m.RP, i, e, src, m.Sender)
		e.count = 0
		p.dfArm(e, wait+p.dfLow())
	case us:
		p.setDF(m.RP, i, e, src, m.Sender)
		p.dfTo(e, dfOffer)
	case dfBetter(targetM, target, e.mine, me):
		if e.state == dfOffer && m.Sub == pimDFMsgBack {
			p.setDF(m.RP, i, e, src, m.Sender)
			e.count = 0
			p.dfArm(e, wait+p.dfLow())
			return
		}
		p.setDF(m.RP, i, e, fwd, fwdM)
		p.dfTo(e, dfLose)
	case e.state == dfOffer:
		p.setDF(m.RP, i, e, fwd, fwdM)
		e.count = 0
		p.dfLower(e, p.dfLow())
	default:
		p.setDF(m.RP, i, e, fwd, fwdM)
		p.dfTo(e, dfOffer)
	}
}

// ---- trees

// anySource: hosts on i asked for the group, or for sources of it. A bidirectional tree
// carries all sources together.
func (i *pimIface) anySource(g netip.Addr) bool {
	if i.localStar(g) {
		return true
	}
	for _, m := range i.members {
		if m.G == g {
			return true
		}
	}
	grp := i.igmp.groups[g]
	return grp != nil && len(grp.srcs) > 0
}

// bidirOif: i is a branch of the group's tree away from the RP address.
func (p *PIM) bidirOif(rp, g netip.Addr, i *pimIface, now time.Time) bool {
	if !p.dfOn(rp, i) {
		return false
	}
	s := p.stars[g]
	return s != nil && s.down[i].joined(now) || i.anySource(g)
}

// bidirRPF is the upstream of a group's tree: the interface toward the RP address and the
// forwarder there. No neighbor: the RP address is ours or on that link, or nobody was elected.
func (p *PIM) bidirRPF(rp netip.Addr) rpfInfo {
	d := p.df[rp]
	if d == nil || d.rpf.ifc == nil {
		return rpfInfo{}
	}
	r := d.rpf
	r.nbr = netip.Addr{}
	if e := d.ifs[r.ifc]; e != nil && !e.acting() && r.ifc.nbrs[e.df] != nil {
		r.nbr = e.df
	}
	return r
}

// bidirTakes: packets that arrive on the interface belong to the tree.
func (p *PIM) bidirTakes(g netip.Addr, vif int) bool {
	r, ok := p.rpChoice(g)
	i := p.byVif[vif]
	return ok && i != nil && p.df[r.addr] != nil && (p.df[r.addr].rpf.ifc == i || p.dfOn(r.addr, i))
}

// bidirEntry forwards a source along the group's tree: in from where its packets come,
// out to the rest. What arrives where this router is not the forwarder is dropped.
func (p *PIM) bidirEntry(sg *pimSG, now time.Time) (mfcEntry, bool) {
	r, ok := p.rpChoice(sg.g)
	if !sg.data || !ok || p.df[r.addr] == nil {
		return mfcEntry{}, false
	}
	up := p.df[r.addr].rpf.ifc
	e := mfcEntry{iif: sg.inVif}
	if !p.bidirTakes(sg.g, sg.inVif) {
		if up == nil {
			return e, sg.inVif >= 0
		}
		e.iif = up.vif
	}
	for _, i := range p.ifaces {
		if i.vif != e.iif && (i == up || p.bidirOif(r.addr, sg.g, i, now)) {
			e.oifs = append(e.oifs, i.vif)
		}
	}
	slices.Sort(e.oifs)
	return e, true
}

// ---- status

// PIMDFStatus is one line of "show ip pim interface df".
type PIMDFStatus struct {
	Interface string `json:"interface"`
	RP        string `json:"rp"`
	DF        string `json:"df,omitempty"`
	Self      bool   `json:"self,omitempty"`
	State     string `json:"state"` // Offer, Lose, Win, Backoff; RP link: no election there
	Pref      uint32 `json:"preference"`
	Metric    uint32 `json:"metric"`
	Uptime    string `json:"uptime,omitempty"`
}

func (p *PIM) dfStatus(now time.Time) (out []PIMDFStatus) {
	for rp, d := range p.df {
		if d.rpf.connected {
			out = append(out, PIMDFStatus{Interface: d.rpf.ifc.ifc.Name, RP: rp.String(), State: "RP link"})
		}
		for i, e := range d.ifs {
			s := PIMDFStatus{Interface: i.ifc.Name, RP: rp.String(), State: e.state.String(), Self: e.acting()}
			if e.df.IsValid() {
				s.DF, s.Pref, s.Metric = e.df.String(), e.dfM.Pref, e.dfM.Metric
				s.Uptime = now.Sub(e.since).Round(time.Second).String()
			}
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b PIMDFStatus) int {
		return cmp.Or(cmp.Compare(a.RP, b.RP), cmp.Compare(a.Interface, b.Interface))
	})
	return out
}
