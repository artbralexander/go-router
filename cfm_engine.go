package main

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
)

// The state machines of connectivity fault management: continuity check with the state of
// the remote MEPs and defects, loopback and linktrace, and the answers to delay and loss
// measurement (oam_pm.go has the asking side). It does no I/O and takes the time as an
// argument; cfmHost is the router around it. The caller holds one lock around every call.

type cfmHost interface {
	// Send puts a frame on a port: out through it, or into the bridge as if received there
	Send(port string, up bool, frame []byte)
	MAC(port string) (mac6, bool)
	// Status is whether the interface is up, and whether frames of the VLAN pass the port
	Status(port string, vlan int) (up, forwarding bool)
	// Egress is the port behind which an address is, and its tag; ok is false when the
	// address is not known
	Egress(p *cfmPoint, mac mac6) (port string, vid int, ok bool)
	Alarm(a cfmAlarm)
	// Changed is called when a remote MEP or a defect came or went
	Changed()
}

type cfmAlarm struct {
	Domain, Service, Interface string
	Level, VLAN, MPID          int
	Defect                     int // the highest one; 0: none any more
	Index                      [3]int
}

type cfmRMEP struct {
	mpid        int
	mac         mac6
	up          bool // CCMs arrive
	seen        bool // at least one arrived
	rdi         bool
	port, iface uint8
	sender      string
	last, since time.Time
	expect      time.Time // when a CCM must have come, for one that never came
	seq         uint32
	rx, lost    uint64
	static      bool
}

type cfmMEPState struct {
	p     cfmPoint
	id    [48]byte
	mac   mac6
	index [3]int // of domain, service and MEP in the configuration, for SNMP
	seq   uint32
	next  time.Time
	rmeps map[int]*cfmRMEP

	errUntil, xconUntil time.Time // the wrong CCMs keep the defect alive this long
	defects             uint8     // bit per defect
	rdi                 bool      // what the CCMs say
	deaf                bool      // an up MEP whose port is down or blocked

	// the fault notification generator
	fngPresent bool // an alarm was raised
	fngSince   time.Time
	fngGone    time.Time
	reported   int

	tx, rx, badRx, lbrTx, lbrRx, ltrTx, dmrTx, slrTx uint64
	slr                                              map[slKey]*slCount
}

type cfmMIPState struct {
	p            cfmPoint
	mac          mac6
	lbrTx, ltrTx uint64
}

// cfmError is a line of "show ethernet cfm errors".
type cfmError struct {
	at         time.Time
	mep        string // key of the local MEP
	mpid       int
	mac        mac6
	reason     string
	detail     string
	persistent bool // it goes when it ends, not with time
}

type cfmSpot struct {
	port string
	vid  int
}

type cfmTrace struct {
	ID      uint32
	At      time.Time
	Target  mac6
	MPID    int
	TTL     int
	Domain  string
	Service string
	Level   int
	of      string
	via     string
	Hops    []cfmHop
}

type cfmHop struct {
	ltrMsg
	from   mac6
	sender string
}

type cfmEngine struct {
	host  cfmHost
	conf  *CFMConfig
	name  string // of the router, for the sender ID TLV
	plan  []cfmPoint
	meps  map[string]*cfmMEPState
	mips  map[string]*cfmMIPState
	spots map[cfmSpot][]string // keys of the points
	errs  map[string]*cfmError
	next  uint32 // transaction identifiers
	wait  map[oamAsk]func(from mac6, m *cfmMEPState, p *oamPDU, stamp time.Time)
	trace map[uint32]*cfmTrace
	order []uint32 // of the traces, oldest first

	lbTokens, ltTokens cfmBucket
	clock              func() time.Time
	bad                uint64 // frames that could not be read
	stray              uint64 // frames for no maintenance point
}

// cfmBucket limits what others can make the router do.
type cfmBucket struct {
	n    float64
	last time.Time
}

func (b *cfmBucket) take(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.n = burst
	} else {
		b.n = min(burst, b.n+now.Sub(b.last).Seconds()*rate)
	}
	b.last = now
	if b.n < 1 {
		return false
	}
	b.n--
	return true
}

func newCFMEngine(h cfmHost) *cfmEngine {
	return &cfmEngine{host: h, conf: &CFMConfig{}, meps: map[string]*cfmMEPState{}, mips: map[string]*cfmMIPState{}, spots: map[cfmSpot][]string{},
		errs: map[string]*cfmError{}, wait: map[oamAsk]func(mac6, *cfmMEPState, *oamPDU, time.Time){}, trace: map[uint32]*cfmTrace{}, next: rand.Uint32(), clock: time.Now}
}

// configure takes a new plan. A MEP whose settings are the same keeps its state.
func (e *cfmEngine) configure(conf *CFMConfig, name string, plan []cfmPoint, now time.Time) {
	if conf == nil {
		conf = &CFMConfig{}
	}
	e.conf, e.name, e.plan = conf, name, plan
	old, oldMIP := e.meps, e.mips
	e.meps, e.mips, e.spots = map[string]*cfmMEPState{}, map[string]*cfmMIPState{}, map[cfmSpot][]string{}
	for i := range plan {
		p := &plan[i]
		mac, ok := e.host.MAC(p.Port)
		if !ok && p.Idle == "" {
			p.Idle = "the interface does not exist"
		}
		if p.Idle != "" {
			continue
		}
		k := p.key()
		e.spots[cfmSpot{p.Port, p.VID}] = append(e.spots[cfmSpot{p.Port, p.VID}], k)
		if !p.mep() {
			m := oldMIP[k]
			if m == nil {
				m = &cfmMIPState{}
			}
			m.p, m.mac = *p, cfmUpMAC(mac)
			e.mips[k] = m
			continue
		}
		if p.Up {
			mac = cfmUpMAC(mac)
		}
		id, err := p.domain.maid(p.service)
		if err != nil {
			continue
		}
		m := old[k]
		if m == nil || m.id != id || m.mac != mac || m.p.service.CC != p.service.CC || m.p.service.Interval != p.service.Interval {
			if m != nil {
				e.forget(m)
			}
			m = &cfmMEPState{rmeps: map[int]*cfmRMEP{}, next: now, slr: map[slKey]*slCount{}}
		}
		delete(old, k)
		m.p, m.id, m.mac = *p, id, mac
		m.index = e.indexOf(p)
		e.meps[k] = m
		e.staticRMEPs(m, now)
	}
	for _, m := range old {
		e.forget(m)
	}
}

func (e *cfmEngine) indexOf(p *cfmPoint) [3]int {
	ix := [3]int{0, 0, p.MPID}
	for i := range e.conf.Domains {
		if e.conf.Domains[i].Name == p.Domain {
			ix[0] = i + 1
			for j := range e.conf.Domains[i].Services {
				if e.conf.Domains[i].Services[j].Name == p.Service {
					ix[1] = j + 1
				}
			}
		}
	}
	return ix
}

func (e *cfmEngine) forget(m *cfmMEPState) {
	for k, x := range e.errs {
		if x.mep == m.p.key() {
			delete(e.errs, k)
		}
	}
	if m.fngPresent {
		e.host.Alarm(m.alarm(0))
	}
}

func (m *cfmMEPState) alarm(defect int) cfmAlarm {
	return cfmAlarm{Domain: m.p.Domain, Service: m.p.Service, Interface: m.p.Port, Level: m.p.Level, VLAN: m.p.VLAN, MPID: m.p.MPID, Defect: defect, Index: m.index}
}

// staticRMEPs makes the remote MEPs that the service lists.
func (e *cfmEngine) staticRMEPs(m *cfmMEPState, now time.Time) {
	ids := m.p.service.MPIDs
	for id, r := range m.rmeps {
		r.static = slices.Contains(ids, id)
		if ids != nil && !r.static || !r.seen && !r.static {
			delete(m.rmeps, id)
			delete(e.errs, m.p.key()+fmt.Sprint(" lost ", id))
		}
	}
	for _, id := range ids {
		if id != m.p.MPID && m.rmeps[id] == nil {
			m.rmeps[id] = &cfmRMEP{mpid: id, static: true, since: now, expect: now.Add(m.p.service.lossAfter())}
		}
	}
}

func (m *cfmMEPState) attrs() []any {
	return []any{"proto", "cfm", "domain", m.p.Domain, "level", m.p.Level, "service", m.p.Service, "if", m.p.Port, "mpid", m.p.MPID}
}

func (e *cfmEngine) fault(m *cfmMEPState, key string, x cfmError, now time.Time) bool {
	k := m.p.key() + key
	x.mep, x.at = m.p.key(), now
	fresh := e.errs[k] == nil
	if fresh && len(e.errs) >= 1000 {
		return false
	}
	e.errs[k] = &x
	return fresh
}

// ---------------------------------------------------------------- time

// tick does what is due and returns when it wants to be called again.
func (e *cfmEngine) tick(now time.Time) time.Time {
	next := now.Add(time.Minute)
	sooner := func(t time.Time) {
		if t.After(now) && t.Before(next) {
			next = t
		}
	}
	for _, m := range e.meps {
		s := m.p.service
		if s.CC && !m.next.After(now) {
			e.sendCCM(m)
			period := ccmPeriods[s.period()]
			if m.next = m.next.Add(period); !m.next.After(now) { // late: do not send a burst
				m.next = now.Add(period)
			}
		}
		if s.CC {
			sooner(m.next)
		}
		for id, r := range m.rmeps {
			if m.deaf { // the bridge gives a port that is down nothing: silence says nothing
				r.last, r.expect = now, now.Add(s.lossAfter())
			}
			switch {
			case r.up:
				if limit := r.last.Add(s.lossAfter()); !limit.After(now) {
					r.up, r.since = false, now
					e.fault(m, fmt.Sprint(" lost ", id), cfmError{mpid: id, mac: r.mac, reason: "Lifetime Timer Expired", persistent: true}, now)
					slog.Warn("CFM: remote MEP down, its continuity checks stopped", append(m.attrs(), "remote-mpid", id, "remote-mac", mac6Text(r.mac))...)
					e.host.Changed()
				} else {
					sooner(limit)
				}
			case r.seen && !r.static:
				hold := r.since.Add(time.Duration(orInt(m.p.domain.Archive, cfmDefArchive)) * time.Minute)
				if !hold.After(now) {
					delete(m.rmeps, id)
					delete(e.errs, m.p.key()+fmt.Sprint(" lost ", id))
				} else {
					sooner(hold)
				}
			case !r.seen && s.Static && s.CC:
				if !r.expect.After(now) {
					if e.fault(m, fmt.Sprint(" lost ", id), cfmError{mpid: id, reason: "Remote MEP Missing", persistent: true}, now) {
						slog.Warn("CFM: a configured remote MEP is missing", append(m.attrs(), "remote-mpid", id)...)
						e.host.Changed()
					}
				} else {
					sooner(r.expect)
				}
			}
		}
		for _, t := range []time.Time{m.errUntil, m.xconUntil} {
			sooner(t)
		}
		e.judge(m, now, sooner)
	}
	hold := time.Duration(orInt(e.conf.CacheHold, cfmDefCacheAge)) * time.Minute
	for len(e.order) > 0 && now.Sub(e.trace[e.order[0]].At) > hold {
		delete(e.trace, e.order[0])
		e.order = e.order[1:]
	}
	for k, x := range e.errs {
		if !x.persistent && now.Sub(x.at) > time.Hour {
			delete(e.errs, k)
		}
	}
	return next
}

// judge works out a MEP's defects and runs its fault alarm (802.1Q clause 20.37).
func (e *cfmEngine) judge(m *cfmMEPState, now time.Time, sooner func(time.Time)) {
	s := m.p.service
	var d uint8
	if s.CC {
		for _, r := range m.rmeps {
			if !r.up && (r.seen || s.Static && !r.expect.After(now)) {
				d |= 1 << cfmDefRemote
			}
			if r.up && r.rdi {
				d |= 1 << cfmDefRDI
			}
			if r.up && (r.port == 1 || r.iface > 1) {
				d |= 1 << cfmDefMAC
			}
		}
		if m.errUntil.After(now) {
			d |= 1 << cfmDefError
		}
		if m.xconUntil.After(now) {
			d |= 1 << cfmDefXcon
		}
	}
	if d != m.defects {
		if d&^m.defects&(1<<cfmDefRDI) != 0 {
			slog.Warn("CFM: a remote MEP reports a defect (RDI)", m.attrs()...)
		}
		m.defects = d
		e.host.Changed()
	}
	m.rdi = d&^(1<<cfmDefRDI) != 0

	high := 0
	for i := cfmDefXcon; i >= e.conf.Alarm.lowest() && high == 0; i-- {
		if d&(1<<i) != 0 {
			high = i
		}
	}
	delay := time.Duration(orInt(e.conf.Alarm.Delay, cfmDefDelay)) * time.Millisecond
	reset := time.Duration(orInt(e.conf.Alarm.Reset, cfmDefReset)) * time.Millisecond
	if high == 0 {
		m.fngSince = time.Time{}
		if !m.fngPresent {
			return
		}
		if m.fngGone.IsZero() {
			m.fngGone = now
		}
		if t := m.fngGone.Add(reset); t.After(now) {
			sooner(t)
			return
		}
		m.fngPresent, m.reported, m.fngGone = false, 0, time.Time{}
		slog.Info("CFM: fault cleared", m.attrs()...)
		e.host.Alarm(m.alarm(0))
		return
	}
	m.fngGone = time.Time{}
	if m.fngPresent {
		if high > m.reported {
			e.raise(m, high)
		}
		return
	}
	if m.fngSince.IsZero() {
		m.fngSince = now
	}
	if t := m.fngSince.Add(delay); t.After(now) {
		sooner(t)
		return
	}
	m.fngPresent = true
	e.raise(m, high)
}

func (e *cfmEngine) raise(m *cfmMEPState, defect int) {
	m.reported = defect
	slog.Warn("CFM: fault alarm", append(m.attrs(), "defect", cfmDefectNames[defect])...)
	e.host.Alarm(m.alarm(defect))
}

func (e *cfmEngine) status(port string, vlan int) (portStatus, ifStatus uint8) {
	up, fwd := e.host.Status(port, vlan)
	portStatus, ifStatus = 1, 2
	if fwd {
		portStatus = 2
	}
	if up {
		ifStatus = 1
	}
	return
}

func (e *cfmEngine) sendCCM(m *cfmMEPState) {
	s := m.p.service
	m.seq++
	c := ccmMsg{RDI: m.rdi, Period: s.period(), Seq: m.seq, MEPID: m.p.MPID, MAID: m.id, Sender: senderTLV(e.name)}
	c.Port, c.Iface = e.status(m.p.Port, m.p.VLAN)
	m.deaf = m.p.Up && (c.Port != 2 || c.Iface != 1)
	m.tx++
	e.emit(m, oamGroup(m.p.Level, false), c.pdu(m.p.Level))
}

func (e *cfmEngine) emit(m *cfmMEPState, dst mac6, p *oamPDU) {
	e.host.Send(m.p.Port, m.p.Up, oamFrame(dst, m.mac, m.p.VID, m.p.service.cos(), p.encode()))
}

// ---------------------------------------------------------------- frames

// oamAsk is a question that waits for replies: the reply's operation and what it repeats of
// the request.
type oamAsk struct {
	op uint8
	id uint64
}

func askOf(p *oamPDU) oamAsk {
	switch p.Op {
	case oamDMM, oamDMR: // the time stamp of the request
		return oamAsk{p.Op, uint64(p.u32(0))<<32 | uint64(p.u32(4))}
	case oamSLR: // the test
		return oamAsk{p.Op, uint64(p.u32(4))}
	}
	return oamAsk{p.Op, uint64(p.u32(0))}
}

// input takes a frame that a classifier caught, without its VLAN tag. stamp is when it
// arrived by the clock of the time stamps on the wire.
func (e *cfmEngine) input(port string, vid, dir int, f []byte, stamp, now time.Time) {
	if len(f) < 18 || f[6]&1 != 0 {
		e.bad++
		return
	}
	p, err := parseOAM(f[14:])
	if err != nil {
		e.bad++
		return
	}
	dst, src := mac6(f[:6]), mac6(f[6:12])
	var mep *cfmMEPState
	var mip *cfmMIPState
	for _, k := range e.spots[cfmSpot{port, vid}] {
		if m := e.meps[k]; m != nil && m.p.Up == (dir == oamDirOut) && m.p.Level >= p.Level && (mep == nil || m.p.Level < mep.p.Level) {
			mep = m
		}
		if m := e.mips[k]; m != nil && m.p.Level == p.Level {
			mip = m
		}
	}
	switch {
	case mep != nil:
		e.atMEP(mep, dst, src, p, stamp, now)
	case mip != nil:
		e.atMIP(mip, dir, dst, src, p, now)
	default:
		e.stray++
	}
}

func (e *cfmEngine) atMEP(m *cfmMEPState, dst, src mac6, p *oamPDU, stamp, now time.Time) {
	if p.Level < m.p.Level {
		if p.Op == oamCCM {
			e.wrongCCM(m, src, p, now, "Cross-connected service: a lower maintenance level")
		}
		return
	}
	if dst != m.mac && dst != oamGroup(p.Level, p.Op == oamLTM) {
		return
	}
	switch p.Op {
	case oamCCM:
		e.ccm(m, src, p, now)
	case oamLBM:
		if e.lbTokens.take(now, 1000, 2000) {
			m.lbrTx++
			e.emit(m, src, &oamPDU{Level: p.Level, Version: p.Version, Op: oamLBR, Flags: p.Flags, Body: p.Body, TLVs: p.TLVs})
		}
	case oamDMM:
		if e.lbTokens.take(now, 1000, 2000) {
			m.dmrTx++
			e.emit(m, src, dmrFor(p, stamp, e.clock()))
		}
	case oamSLM:
		e.answerSLM(m, src, p, now)
	case oamLBR, oamDMR, oamSLR:
		if f := e.wait[askOf(p)]; f != nil {
			f(src, m, p, stamp)
		}
	case oamLTM:
		e.ltmAtMEP(m, p, now)
	case oamLTR:
		e.ltr(src, p)
	}
}

func (e *cfmEngine) wrongCCM(m *cfmMEPState, src mac6, p *oamPDU, now time.Time, why string) {
	c, err := parseCCM(p)
	if err != nil {
		e.bad++
		return
	}
	m.badRx++
	keep := now.Add(max(ccmPeriods[c.Period]*7/2, 100*time.Millisecond))
	if strings.HasPrefix(why, "Cross") {
		m.xconUntil = keep
	} else {
		m.errUntil = keep
	}
	text := fmt.Sprintf("%s, level %d, interval %s", maidText(c.MAID), p.Level, cfmIntervalName(c.Period))
	if e.fault(m, fmt.Sprintf(" bad %s %d", why, c.MEPID), cfmError{mpid: c.MEPID, mac: src, reason: why, detail: text}, now) {
		slog.Warn("CFM: a continuity check does not belong here", append(m.attrs(), "reason", why, "remote-mpid", c.MEPID, "remote-mac", mac6Text(src), "remote-service", text)...)
	}
}

func (e *cfmEngine) ccm(m *cfmMEPState, src mac6, p *oamPDU, now time.Time) {
	c, err := parseCCM(p)
	if err != nil {
		e.bad++
		return
	}
	s := m.p.service
	switch {
	case c.MAID != m.id:
		e.wrongCCM(m, src, p, now, "Cross-connected service: another domain or service name")
		return
	case c.MEPID == m.p.MPID:
		why := "Configuration error: another MEP has this MEP's ID"
		if src == m.mac {
			why = "Configuration error: the MEP hears itself, there is a loop"
		}
		e.wrongCCM(m, src, p, now, why)
		return
	case s.CC && c.Period != s.period():
		e.wrongCCM(m, src, p, now, "Configuration error: another continuity-check interval")
		return
	}
	r := m.rmeps[c.MEPID]
	if r == nil {
		if s.MPIDs != nil {
			e.wrongCCM(m, src, p, now, "Configuration error: the MEP ID is not in the service's list")
			return
		}
		if len(m.rmeps) >= orInt(s.MaxMEPs, cfmDefMaxMEPs) {
			e.wrongCCM(m, src, p, now, "Configuration error: more MEPs than maximum meps")
			return
		}
		r = &cfmRMEP{mpid: c.MEPID}
		m.rmeps[c.MEPID] = r
	}
	m.rx++
	changed := !r.up || r.rdi != c.RDI || r.port != c.Port || r.iface != c.Iface
	if !r.up {
		r.up, r.since = true, now
		delete(e.errs, m.p.key()+fmt.Sprint(" lost ", c.MEPID))
		slog.Info("CFM: remote MEP up", append(m.attrs(), "remote-mpid", c.MEPID, "remote-mac", mac6Text(src))...)
	} else if d := c.Seq - r.seq; c.Seq != 0 && r.seq != 0 && d > 1 && d < 1<<31 {
		r.lost += uint64(d - 1)
	}
	r.seen, r.mac, r.rdi, r.port, r.iface, r.seq, r.last, r.sender = true, src, c.RDI, c.Port, c.Iface, c.Seq, now, senderText(c.Sender)
	r.rx++
	if changed {
		e.host.Changed()
	}
}

// ---------------------------------------------------------------- linktrace

func ltmID(m mac6) (id [8]byte) { copy(id[2:], m[:]); return }

func (e *cfmEngine) reply(port string, vid, cos int, toBridge bool, origin, src mac6, r *ltrMsg, level int) {
	r.Sender = senderTLV(e.name)
	e.host.Send(port, toBridge, oamFrame(origin, src, vid, cos, r.pdu(level).encode()))
}

// side is what a port does with frames of the VLAN, for a reply ingress or egress TLV.
func (e *cfmEngine) side(port string, vlan int, mac mac6) *ltrPort {
	t := &ltrPort{Action: 1, MAC: mac, Name: port}
	if up, fwd := e.host.Status(port, vlan); !up {
		t.Action = 2
	} else if !fwd {
		t.Action = 3
	}
	return t
}

func (e *cfmEngine) ltmAtMEP(m *cfmMEPState, p *oamPDU, now time.Time) {
	q, err := parseLTM(p)
	if err != nil || q.TTL == 0 || q.Origin[0]&1 != 0 || !e.ltTokens.take(now, 20, 40) {
		return
	}
	r := &ltrMsg{ID: q.ID, TTL: q.TTL - 1, Relay: oamRlyHit, Terminal: true, NextID: ltmID(m.mac)}
	if v := p.tlv(oamTLVLTMEgressID); len(v) == 8 {
		copy(r.LastID[:], v)
	}
	if q.Target != m.mac {
		// the MEP is where the domain ends: it answers if the address is behind it
		port, _, ok := e.host.Egress(&m.p, q.Target)
		if !ok || (port == m.p.Port) != m.p.Up {
			return
		}
		r.Relay = oamRlyFDB
	}
	if m.p.Up {
		r.Egress = e.side(m.p.Port, m.p.VLAN, m.mac)
	} else {
		r.Ingress = e.side(m.p.Port, m.p.VLAN, m.mac)
	}
	m.ltrTx++
	e.reply(m.p.Port, m.p.VID, m.p.service.cos(), m.p.Up, q.Origin, m.mac, r, p.Level)
}

func (e *cfmEngine) atMIP(m *cfmMIPState, dir int, dst, src mac6, p *oamPDU, now time.Time) {
	switch p.Op {
	case oamLBM:
		if dst == m.mac && e.lbTokens.take(now, 1000, 2000) {
			m.lbrTx++
			e.host.Send(m.p.Port, dir == oamDirOut, oamFrame(src, m.mac, m.p.VID, 7,
				(&oamPDU{Level: p.Level, Version: p.Version, Op: oamLBR, Flags: p.Flags, Body: p.Body, TLVs: p.TLVs}).encode()))
		}
	case oamLTM:
		e.ltmAtMIP(m, dir, src, p, now)
	}
}

func (e *cfmEngine) ltmAtMIP(m *cfmMIPState, dir int, src mac6, p *oamPDU, now time.Time) {
	q, err := parseLTM(p)
	if err != nil || q.TTL == 0 || q.Origin[0]&1 != 0 || !e.ltTokens.take(now, 20, 40) {
		return
	}
	r := &ltrMsg{ID: q.ID, TTL: q.TTL - 1, Relay: oamRlyHit, NextID: ltmID(m.mac)}
	if v := p.tlv(oamTLVLTMEgressID); len(v) == 8 {
		copy(r.LastID[:], v)
	}
	answer := func() {
		m.ltrTx++
		e.reply(m.p.Port, m.p.VID, 7, dir == oamDirOut, q.Origin, m.mac, r, p.Level)
	}
	here := e.side(m.p.Port, m.p.VLAN, m.mac)
	if q.Target == m.mac {
		if dir == oamDirIn {
			r.Ingress = here
		} else {
			r.Egress = here
		}
		answer()
		return
	}
	port, vid, ok := e.host.Egress(&m.p, q.Target)
	forward := func(port string, vid int, up bool) {
		if q.TTL < 2 {
			return
		}
		r.Forwarded = true
		n := *q
		n.TTL--
		e.host.Send(port, up, oamFrame(oamGroup(p.Level, true), m.mac, vid, 7, n.pdu(p.Level, r.NextID).encode()))
	}
	r.Relay = oamRlyFDB
	if dir == oamDirOut {
		// the frame was flooded: only the port towards the target answers
		if ok && port != m.p.Port && !cfmTransparent(&m.p) {
			return
		}
		if !ok && !cfmTransparent(&m.p) {
			return
		}
		r.Egress = here
		forward(m.p.Port, m.p.VID, false)
		answer()
		return
	}
	r.Ingress = here
	if cfmTransparent(&m.p) { // a point to point circuit: everything goes to the other end
		forward(m.p.Port, m.p.VID, true)
		answer()
		return
	}
	if !ok || port == m.p.Port {
		return
	}
	for _, k := range e.spots[cfmSpot{port, vid}] {
		if o := e.meps[k]; o != nil && o.p.Up && o.p.Level >= p.Level { // the domain ends at that port
			if o.p.Level == p.Level {
				r.Egress, r.Terminal = e.side(port, m.p.VLAN, o.mac), true
				if o.mac == q.Target {
					r.Relay = oamRlyHit
				}
				answer()
			}
			return
		}
		if o := e.mips[k]; o != nil && o.p.Level == p.Level {
			r.Egress = e.side(port, m.p.VLAN, o.mac)
			if o.mac == q.Target {
				r.Relay = oamRlyHit
				answer()
				return
			}
		}
	}
	if up, fwd := e.host.Status(port, m.p.VLAN); up && fwd {
		forward(port, vid, false)
	}
	answer()
}

// cfmTransparent: what an xconnect receives goes to its other end, whatever the address.
func cfmTransparent(p *cfmPoint) bool { return p.VLAN == 0 && p.bridgeID == 0 }

func (e *cfmEngine) ltr(src mac6, p *oamPDU) {
	r, err := parseLTR(p)
	if err != nil {
		e.bad++
		return
	}
	t := e.trace[r.ID]
	if t == nil || len(t.Hops) >= 255 || t.Level != p.Level {
		return
	}
	r.Sender = nil
	t.Hops = append(t.Hops, cfmHop{ltrMsg: *r, from: src, sender: senderText(p.tlv(oamTLVSender))})
	// the nearest first; what a hop with two ports says stays in the order it came
	slices.SortStableFunc(t.Hops, func(a, b cfmHop) int { return int(b.TTL) - int(a.TTL) })
}

// startTrace sends a linktrace message.
func (e *cfmEngine) startTrace(m *cfmMEPState, target mac6, mpid, ttl int, now time.Time) *cfmTrace {
	e.next++
	t := &cfmTrace{ID: e.next, At: now, Target: target, MPID: mpid, TTL: ttl, Domain: m.p.Domain, Service: m.p.Service, Level: m.p.Level,
		of: m.p.service.of(), via: m.p.Port}
	e.trace[t.ID] = t
	e.order = append(e.order, t.ID)
	for len(e.order) > orInt(e.conf.CacheSize, cfmDefCache) {
		delete(e.trace, e.order[0])
		e.order = e.order[1:]
	}
	q := ltmMsg{ID: t.ID, TTL: uint8(ttl), Origin: m.mac, Target: target}
	e.emit(m, oamGroup(m.p.Level, true), q.pdu(m.p.Level, ltmID(m.mac)))
	return t
}

// sendLBM sends a loopback message; f gets each answer.
func (e *cfmEngine) sendLBM(m *cfmMEPState, target mac6, data []byte, f func(from mac6, m *cfmMEPState, p *oamPDU, stamp time.Time)) oamAsk {
	e.next++
	k := oamAsk{oamLBR, uint64(e.next)}
	e.wait[k] = f
	e.emit(m, target, lbPDU(oamLBM, m.p.Level, e.next, data))
	return k
}

// ---------------------------------------------------------------- synthetic loss

type slKey struct {
	from mac6
	test uint32
}

// slCount counts the replies of one test, for the TxFCb field.
type slCount struct {
	n    uint32
	last time.Time
}

func (e *cfmEngine) answerSLM(m *cfmMEPState, src mac6, p *oamPDU, now time.Time) {
	q, err := parseSL(p)
	if err != nil || !e.lbTokens.take(now, 1000, 2000) {
		return
	}
	k := slKey{src, q.Test}
	c := m.slr[k]
	if c == nil {
		for o, x := range m.slr {
			if now.Sub(x.last) > 5*time.Minute {
				delete(m.slr, o)
			}
		}
		if len(m.slr) >= 1000 {
			return
		}
		c = &slCount{}
		m.slr[k] = c
	}
	c.n++
	c.last = now
	q.Responder, q.TxB = m.p.MPID, c.n
	m.slrTx++
	r := q.pdu(oamSLR, p.Level, p.TLVs)
	r.Version, r.Flags = p.Version, p.Flags
	e.emit(m, src, r)
}

// ---------------------------------------------------------------- questions

// find picks the local MEP for an exec command, a probe or a track object.
func (e *cfmEngine) find(domain, service string, vlan int, port bool, iface string, source int) (*cfmMEPState, error) {
	d := e.conf.domain(domain)
	if d == nil {
		return nil, fmt.Errorf("no domain %s", domain)
	}
	var best *cfmMEPState
	for _, m := range e.meps {
		if m.p.Domain != domain || service != "" && m.p.Service != service || vlan != 0 && m.p.VLAN != vlan || port && !m.p.service.Port ||
			iface != "" && m.p.Port != iface || source != 0 && m.p.MPID != source {
			continue
		}
		if best == nil || m.p.MPID < best.p.MPID || m.p.MPID == best.p.MPID && ifaceLess(m.p.Port, best.p.Port) {
			best = m
		}
	}
	if best == nil {
		for _, p := range e.plan {
			if p.mep() && p.Domain == domain && p.Idle != "" && (service == "" || p.Service == service) && (vlan == 0 || p.VLAN == vlan) {
				return nil, fmt.Errorf("MEP %d on %s does not run: %s", p.MPID, p.Port, p.Idle)
			}
		}
		return nil, fmt.Errorf("no local MEP in domain %s for that service", domain)
	}
	return best, nil
}

// target is the address of a remote MEP.
func (m *cfmMEPState) target(mpid int) (mac6, error) {
	r := m.rmeps[mpid]
	if r == nil || !r.seen {
		return mac6{}, fmt.Errorf("the address of MEP %d is not known: no continuity check came from it", mpid)
	}
	return r.mac, nil
}

// healthy is the state of a track object: a remote MEP, or with mpid 0 all the service's
// MEPs, are heard and the local MEP has no defect that says otherwise.
func (e *cfmEngine) healthy(domain, service string, mpid int) (bool, string) {
	why := "no local MEP in the service"
	for _, m := range e.meps {
		if m.p.Domain != domain || m.p.Service != service {
			continue
		}
		if mpid != 0 {
			switch r := m.rmeps[mpid]; {
			case r == nil || !r.seen:
				why = "never heard"
			case !r.up:
				why = "continuity checks stopped"
			case r.iface > 1:
				why = "its interface is down"
			case r.rdi:
				why = "it reports a defect (RDI)"
			default:
				return true, "heard on " + m.p.Port
			}
			continue
		}
		switch {
		case m.defects != 0:
			return false, "defects: " + strings.Join(cfmDefects(m.defects), ", ")
		case !slices.ContainsFunc(mapsValues(m.rmeps), func(r *cfmRMEP) bool { return r.up }):
			why = "no remote MEP is heard"
		default:
			return true, "no defect"
		}
	}
	return false, why
}

func cfmDefects(d uint8) []string {
	out := []string{}
	for i := cfmDefXcon; i >= cfmDefRDI; i-- {
		if d&(1<<i) != 0 {
			out = append(out, cfmDefectNames[i])
		}
	}
	return out
}

func mapsValues[K comparable, V any](m map[K]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
