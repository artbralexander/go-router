package main

// The PTP engine (IEEE 1588-2019): an ordinary or boundary clock with its ports, the best
// master clock algorithm, the port states, sync and delay measurement. No I/O: messages come
// in with the time of the port's clock (input), sent event messages report theirs (sent),
// time passes with tick, and everything goes out through ptpEnv, which must not call back.
// The offsets go to the discipline of the port's clock (ptp_servo.go).
//
// Time inside is PTP time in nanoseconds. A port whose stamps come from the system clock
// (UTC) adds the UTC offset; a network card's clock runs on PTP time itself.
//
// Until its clock is locked to the master, the router announces itself, with a class nobody
// prefers, and not the grandmaster: time it does not have yet it does not pass on as good.

import (
	"cmp"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"
)

type ptpRole int

const (
	ptpDynamic ptpRole = iota
	ptpMasterOnly
	ptpSlaveOnly
)

type ptpPortState int

const (
	ptpFaulty ptpPortState = iota
	ptpListening
	ptpPreMaster
	ptpMaster
	ptpPassive
	ptpUncalibrated
	ptpSlave
)

func (s ptpPortState) String() string {
	return [...]string{"Faulty", "Listening", "Pre-Master", "Master", "Passive", "Uncalibrated", "Slave"}[s]
}

const (
	ptpMaxForeign  = 5
	ptpMaxRate     = 2048 // answered requests a second and port
	ptpMaxPending  = 256  // sent messages whose time stamp is waited for
	ptpStampWait   = time.Second
	ptpDelayWindow = 10 // samples of the median
	ptpClassOwn    = 248
	ptpClassLost   = 165 // G.8275.1: the time is out of the holdover specification
	ptpClassSlave  = 255
	ptpDefaultUTC  = 37 // TAI-UTC since 2017
)

// ptpClockCfg is what the engine needs of the configuration.
type ptpClockCfg struct {
	Domain    uint8
	Priority1 uint8
	Priority2 uint8
	LocalPrio uint8
	UTC       int           // TAI-UTC when no master tells
	Persist   time.Duration // how long the time counts after the master is gone
	Class     uint8         // of a clock with a source of time of its own; only the tests have one
}

type ptpPortCfg struct {
	Role      ptpRole
	Telecom   bool // G.8275.1
	LocalPrio uint8
	Unicast   bool
	Sources   []ptpSource  // unicast: masters
	Dests     []netip.Addr // unicast: slaves
	P2P       bool
	Sync      int8 // log2 of seconds
	Announce  int8
	DelayReq  int8
	Timeout   int
	Asymmetry float64 // ns, how much longer master to slave takes than the mean
}

type ptpSource struct {
	Addr netip.Addr
	Prio int
}

// ptpEnv is the world of the engine. send must not block and not call back.
type ptpEnv interface {
	// send passes a message on; to is not valid for the multicast group of its kind.
	send(port int, m *ptpMsg, to netip.Addr)
}

// ptpTimebase is the clock behind a port's time stamps.
type ptpTimebase struct {
	Name string // "system", or ptp0
	UTC  bool   // it shows UTC: the system clock
	Disc *ptpDisc

	// Unset: the clock of a card that nobody has set since the router started. Its time (often
	// 1970) must not be given out: a slave would take it for its first right time.
	Unset bool
}

// ptpDS is one side of the data set comparison (9.3.4).
type ptpDS struct {
	GM        ptpClockID
	P1, P2    uint8
	Quality   ptpQuality
	LocalPrio uint8
	Steps     uint16
	Sender    ptpPortID
	Receiver  ptpPortID
}

type ptpForeign struct {
	port   *ptpPort
	src    ptpPortID
	from   netip.Addr
	ds     ptpDS
	flags  uint16
	utc    int16
	source uint8 // timeSource
	prio   int
	heard  []time.Time // the last Announces
	wait   time.Duration
}

// good: at least two Announces within four intervals (9.3.2.4.4).
func (f *ptpForeign) good(now time.Time) bool {
	n := 0
	for _, t := range f.heard {
		if now.Sub(t) <= 4*f.wait {
			n++
		}
	}
	return n >= 2
}

type ptpStamp struct {
	seq  uint16
	at   int64 // PTP time
	corr float64
}

type ptpTXKey struct {
	typ uint8
	seq uint16
	to  netip.Addr
}

type ptpTX struct {
	req  *ptpMsg // the request that a Pdelay_Resp answers
	when time.Time
}

type ptpPeerDelay struct {
	seq        uint16
	open       bool
	t1, t2, t4 int64 // raw time stamps
	corr       float64
	have1      bool
	from       ptpPortID
	fu         *ptpMsg // came before t1 or the answer was read
	answered   bool
}

type ptpPort struct {
	ptpPortCfg
	id    ptpPortID
	index int
	name  string
	tb    *ptpTimebase
	up    bool
	state ptpPortState

	foreign  []*ptpForeign
	announce time.Time // receipt timeout
	qualify  time.Time // of Pre-Master

	nextAnnounce, nextSync, nextDelay time.Time
	seq                               map[ptpTXKey]uint16 // the next one by type and receiver
	tx                                map[ptpTXKey]*ptpTX

	sync     *ptpStamp // waits for its Follow_Up
	early    *ptpStamp // a Follow_Up that overtook its Sync
	last     *ptpStamp // the last complete Sync: at is t2, corr is t2-t1
	delaySeq uint16
	delayT3  int64
	delaySt  int // 0 none, 1 waits for t3 and answer, 2 has t3
	delayT4  *ptpStamp
	delayLog int8 // the master's logMinDelayReqInterval
	delays   []float64
	delay    float64
	peer     ptpPeerDelay
	peerID   ptpPortID
	peers    time.Time // last time that two neighbors answered

	tokens int
	refill time.Time

	In, Out  map[uint8]uint64
	Ignored  uint64 // another domain or profile, or not from a configured address
	Bad      uint64
	Limited  uint64
	NoStamp  uint64
	LastSync time.Time
	syncWait time.Duration // between two Syncs, as the master says
}

type ptpEngine struct {
	mu    sync.Mutex
	cfg   ptpClockCfg
	env   ptpEnv
	id    ptpClockID
	ports []*ptpPort
	now   time.Time
	rnd   func() float64

	parent *ptpForeign
	utc    int         // TAI-UTC in use between system clock and PTP time
	source uint8       // timeSource of our own time
	synced func() bool // the system clock is right by other means (NTP)

	lostAt    time.Time // the last master went
	lostFlags uint16
	lostClass uint8
	lostTB    *ptpTimebase
	Changes   int // of the parent
}

func newPTPEngine(id ptpClockID, cfg ptpClockCfg, env ptpEnv) *ptpEngine {
	return &ptpEngine{id: id, cfg: cfg, env: env, utc: cfg.UTC, rnd: rand.Float64, synced: func() bool { return false }}
}

func (e *ptpEngine) addPort(name string, c ptpPortCfg, tb *ptpTimebase) *ptpPort {
	p := &ptpPort{ptpPortCfg: c, name: name, index: len(e.ports), tb: tb, id: ptpPortID{e.id, uint16(len(e.ports) + 1)},
		seq: map[ptpTXKey]uint16{}, tx: map[ptpTXKey]*ptpTX{}, In: map[uint8]uint64{}, Out: map[uint8]uint64{}, delayLog: c.DelayReq}
	e.ports = append(e.ports, p)
	return p
}

func ptpInterval(log int8) time.Duration {
	return time.Duration(math.Pow(2, float64(min(max(log, -7), 7))) * float64(time.Second))
}

// setUp is told when a port can send and receive, and with which clock.
func (e *ptpEngine) setUp(port int, up bool, tb *ptpTimebase, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	p := e.ports[port]
	if p.up == up && p.tb == tb {
		return
	}
	p.up, p.tb = up, tb
	p.foreign = nil
	p.resetSlave()
	p.resetPeer()
	clear(p.tx)
	if up {
		e.listen(p)
	} else {
		p.state = ptpFaulty
	}
	e.decide()
}

func (e *ptpEngine) listen(p *ptpPort) {
	p.state = ptpListening
	w := ptpInterval(p.Announce)
	p.announce = e.now.Add(time.Duration(p.Timeout)*w + time.Duration(e.rnd()*float64(w)))
}

// resetSlave forgets what was measured toward the master. With peer delay the path to the
// neighbor stays as long as it was.
func (p *ptpPort) resetSlave() {
	p.sync, p.early, p.last, p.delayT4, p.delaySt = nil, nil, nil, nil, 0
	if !p.P2P {
		p.delays, p.delay = nil, 0
	}
}

func (p *ptpPort) resetPeer() {
	p.peer = ptpPeerDelay{}
	if p.P2P {
		p.delays, p.delay = nil, 0
	}
}

// ptp turns a raw time stamp of the port into PTP time.
func (e *ptpEngine) ptp(p *ptpPort, raw int64) int64 {
	if p.tb != nil && p.tb.UTC {
		return raw + int64(e.utc)*1e9
	}
	return raw
}

// ---------------------------------------------------------------- best master clock algorithm

// Results of the comparison: a better by its grandmaster, a better by the path only.
const (
	ptpABetter     = -2
	ptpABetterPath = -1
)

// ptpCompare is the data set comparison (9.3.4, figures 34 and 35), negative if a is better.
// Telecom is G.8275.1's variant: no priority1, the local priority, and grandmasters of
// class 127 or better are all as good, so that the nearest wins.
func ptpCompare(a, b *ptpDS, telecom bool) int {
	switch {
	case a == nil && b == nil:
		return 0
	case b == nil:
		return -2
	case a == nil:
		return 2
	}
	sign := func(x int) int { return min(max(x, -1), 1) }
	if a.GM == b.GM && !telecom {
		return ptpComparePath(a, b)
	}
	c := 0
	if !telecom {
		c = cmp.Compare(a.P1, b.P1)
	}
	c = cmp.Or(c, cmp.Compare(a.Quality.Class, b.Quality.Class), cmp.Compare(a.Quality.Accuracy, b.Quality.Accuracy),
		cmp.Compare(a.Quality.Variance, b.Quality.Variance), cmp.Compare(a.P2, b.P2))
	if telecom {
		c = cmp.Or(c, cmp.Compare(a.LocalPrio, b.LocalPrio))
		if c == 0 && (a.Quality.Class <= 127 || a.GM == b.GM) {
			return ptpComparePath(a, b)
		}
	}
	return 2 * sign(cmp.Or(c, slices.Compare(a.GM[:], b.GM[:])))
}

func ptpComparePath(a, b *ptpDS) int {
	if a.Steps > b.Steps || a.Steps == b.Steps && a.Sender.compare(b.Sender) > 0 ||
		a.Steps == b.Steps && a.Sender == b.Sender && a.Receiver.Port > b.Receiver.Port {
		return -ptpComparePath(b, a)
	}
	switch {
	case int(a.Steps)+1 < int(b.Steps):
		return ptpABetter
	case a.Steps < b.Steps: // b is one further away: is it behind the port that hears it?
		if b.Receiver.compare(b.Sender) < 0 {
			return ptpABetter
		}
		return ptpABetterPath
	case a.Steps == b.Steps && a.Sender == b.Sender && a.Receiver == b.Receiver:
		return 0
	}
	return ptpABetterPath
}

func (e *ptpEngine) ownClass() uint8 {
	if e.cfg.Class != 0 {
		return e.cfg.Class
	}
	for _, p := range e.ports {
		if p.Role != ptpSlaveOnly {
			return ptpClassOwn
		}
	}
	return ptpClassSlave
}

func (e *ptpEngine) own() *ptpDS {
	me := ptpPortID{Clock: e.id}
	return &ptpDS{GM: e.id, P1: e.cfg.Priority1, P2: e.cfg.Priority2, Quality: ptpQuality{e.ownClass(), 0xfe, 0xffff},
		LocalPrio: e.cfg.LocalPrio, Sender: me, Receiver: me}
}

// best is Erbest of a port.
func (e *ptpEngine) best(p *ptpPort) (b *ptpForeign) {
	for _, f := range p.foreign {
		if !f.good(e.now) {
			continue
		}
		if b == nil || f.prio > b.prio || f.prio == b.prio && ptpCompare(&f.ds, &b.ds, p.Telecom) < 0 {
			b = f
		}
	}
	return b
}

func ptpDSOf(f *ptpForeign) *ptpDS {
	if f == nil {
		return nil
	}
	return &f.ds
}

// decide runs the state decision (9.3.3) for every port.
func (e *ptpEngine) decide() {
	telecom := slices.ContainsFunc(e.ports, func(p *ptpPort) bool { return p.Telecom })
	ebest := (*ptpForeign)(nil)
	erbest := make([]*ptpForeign, len(e.ports))
	for i, p := range e.ports {
		if !p.up || p.Role == ptpMasterOnly {
			continue
		}
		erbest[i] = e.best(p)
		if f := erbest[i]; f != nil && ptpCompare(&f.ds, ptpDSOf(ebest), telecom) < 0 {
			ebest = f
		}
	}
	own := e.own()
	if ebest != nil && own.Quality.Class != ptpClassSlave && ptpCompare(own, &ebest.ds, telecom) < 0 {
		// we are the better clock; only a port that may be nothing but a slave still follows
		if ebest.port.Role != ptpSlaveOnly {
			ebest = nil
			for i, p := range e.ports {
				if f := erbest[i]; p.Role == ptpSlaveOnly && f != nil && ptpCompare(&f.ds, ptpDSOf(ebest), telecom) < 0 {
					ebest = f
				}
			}
		}
	}
	if e.parent != ebest {
		e.newParent(ebest)
	}
	if ebest != nil {
		if ebest.flags&ptpFlagPTPTimescale == 0 {
			e.utc = 0 // the master's time is what the system clock should show
		} else if ebest.flags&ptpFlagUTCValid != 0 {
			e.utc = int(ebest.utc)
		} else {
			e.utc = e.cfg.UTC
		}
	}
	for i, p := range e.ports {
		if !p.up {
			continue
		}
		f := erbest[i]
		switch {
		case ebest != nil && ebest.port == p:
			if p.state != ptpUncalibrated && p.state != ptpSlave {
				p.state = ptpUncalibrated
			}
		case p.Role == ptpMasterOnly:
			e.master(p, 0)
		case p.Role == ptpSlaveOnly:
			switch {
			case f != nil:
				p.state = ptpPassive
			case p.state != ptpListening:
				e.listen(p)
			}
		case f == nil && p.state == ptpListening && e.now.Before(p.announce):
		case ebest == nil:
			e.master(p, 0)
		case f != nil && ptpCompare(&ebest.ds, &f.ds, telecom) == ptpABetterPath:
			p.state = ptpPassive
		default:
			e.master(p, time.Duration(ebest.ds.Steps+1)*ptpInterval(p.Announce))
		}
	}
}

func (e *ptpEngine) master(p *ptpPort, wait time.Duration) {
	switch p.state {
	case ptpMaster:
	case ptpPreMaster:
		if p.tb != nil && p.tb.Unset {
			p.qualify = maxTime(p.qualify, e.now.Add(time.Second))
		}
		if !e.now.Before(p.qualify) {
			p.state = ptpMaster
			p.nextAnnounce, p.nextSync = e.now, e.now
		}
	default:
		p.state, p.qualify = ptpPreMaster, e.now.Add(min(wait, time.Minute))
		if wait == 0 {
			e.master(p, 0)
		}
	}
}

func (e *ptpEngine) newParent(f *ptpForeign) {
	old := e.parent
	e.parent = f
	e.Changes++
	if old != nil {
		old.port.resetSlave()
		if f == nil {
			e.lostAt, e.lostFlags, e.lostClass, e.lostTB = e.now, old.flags, old.ds.Quality.Class, old.port.tb
		}
		if old.port.tb != nil {
			old.port.tb.Disc.restart()
		}
	}
	if f != nil {
		f.port.resetSlave()
		f.port.delayLog = f.port.DelayReq
		f.port.nextDelay = e.now
		f.port.state = ptpUncalibrated
	}
}

// locked reports whether port p's clock has the time of the grandmaster.
func (e *ptpEngine) locked(p *ptpPort) bool {
	if e.parent == nil || e.parent.port.tb == nil || p.tb == nil {
		return false
	}
	return e.parent.port.tb.Disc.state == ptpLocked && p.tb.Disc.state == ptpLocked
}

// timeProperties are the flags, the offset and the source of the time we give out.
func (e *ptpEngine) timeProperties(p *ptpPort) (flags uint16, utc int16, source uint8) {
	if e.locked(p) {
		return e.parent.flags & ptpTimeFlags, e.parent.utc, e.parent.source
	}
	flags, utc, source = ptpFlagPTPTimescale, int16(e.utc), 0xa0
	if e.synced() {
		flags |= ptpFlagUTCValid
		source = 0x50
	} else if e.holding() {
		flags |= e.lostFlags & (ptpFlagUTCValid | ptpFlagLeap61 | ptpFlagLeap59)
	}
	if e.utc == 0 { // the last master's time was not PTP time: ours is not either
		flags &^= ptpFlagPTPTimescale | ptpFlagUTCValid
	}
	return flags, utc, source
}

// holding: the last master is gone, but not for long.
func (e *ptpEngine) holding() bool {
	return e.parent == nil && !e.lostAt.IsZero() && e.now.Sub(e.lostAt) < e.cfg.Persist
}

// ---------------------------------------------------------------- receiving

// input takes a message that port received at its clock's time raw (hasStamp) from an address.
func (e *ptpEngine) input(port int, b []byte, raw int64, hasStamp bool, from netip.Addr, now time.Time) {
	m, err := parsePTP(b)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	p := e.ports[port]
	if !p.up {
		return
	}
	if err != nil {
		p.Bad++
		return
	}
	if m.Domain != e.cfg.Domain || m.SdoID != 0 || m.Source.Clock == e.id ||
		p.Unicast && !p.knows(from) {
		p.Ignored++
		return
	}
	p.In[m.Type]++
	if ptpIsEvent(m.Type) && !hasStamp {
		p.NoStamp++
		return
	}
	switch m.Type {
	case ptpAnnounce:
		e.onAnnounce(p, m, from)
	case ptpSync, ptpFollowUp:
		e.onSync(p, m, raw, from)
	case ptpDelayReq:
		e.onDelayReq(p, m, raw, from)
	case ptpDelayResp:
		e.onDelayResp(p, m)
	case ptpPdelayReq:
		if p.P2P && p.take(e.now) {
			resp := &ptpMsg{Type: ptpPdelayResp, Flags: ptpFlagTwoStep, Seq: m.Seq, Time: e.ptp(p, raw), Req: m.Source, Interval: 0x7f}
			e.sendEvent(p, resp, p.reply(from), m)
		}
	case ptpPdelayResp, ptpPdelayRespFU:
		e.onPdelay(p, m, raw)
	}
}

// knows reports whether a unicast port may talk to an address.
func (p *ptpPort) knows(a netip.Addr) bool {
	return slices.Contains(p.Dests, a) || slices.ContainsFunc(p.Sources, func(s ptpSource) bool { return s.Addr == a })
}

// reply is where an answer goes: the sender on a unicast port, the group else.
func (p *ptpPort) reply(from netip.Addr) netip.Addr {
	if p.Unicast {
		return from
	}
	return netip.Addr{}
}

// take is the limit on answers.
func (p *ptpPort) take(now time.Time) bool {
	if now.Sub(p.refill) >= time.Second {
		p.refill, p.tokens = now, ptpMaxRate
	}
	if p.tokens == 0 {
		p.Limited++
		return false
	}
	p.tokens--
	return true
}

func (e *ptpEngine) onAnnounce(p *ptpPort, m *ptpMsg, from netip.Addr) {
	if p.Role == ptpMasterOnly || m.Flags&ptpFlagAlternate != 0 || m.StepsRemoved >= 255 || m.GM == e.id {
		p.Ignored++
		return
	}
	i := slices.IndexFunc(p.foreign, func(f *ptpForeign) bool { return f.src == m.Source })
	if i < 0 && len(p.foreign) >= ptpMaxForeign {
		// a flood of clocks must not push out the ones in use: the worst one goes
		worst := -1
		for j, f := range p.foreign {
			if f != e.parent && (worst < 0 || ptpCompare(&p.foreign[worst].ds, &f.ds, p.Telecom) < 0) {
				worst = j
			}
		}
		n := ptpDS{GM: m.GM, P1: m.Priority1, P2: m.Priority2, Quality: m.Quality, LocalPrio: p.LocalPrio, Steps: m.StepsRemoved, Sender: m.Source, Receiver: p.id}
		if ptpCompare(&n, &p.foreign[worst].ds, p.Telecom) >= 0 {
			p.Limited++
			return
		}
		p.foreign = slices.Delete(p.foreign, worst, worst+1)
	}
	if i < 0 {
		p.foreign = append(p.foreign, &ptpForeign{port: p, src: m.Source, from: from})
		i = len(p.foreign) - 1
		for _, s := range p.Sources {
			if s.Addr == from {
				p.foreign[i].prio = s.Prio
			}
		}
	}
	f := p.foreign[i]
	f.ds = ptpDS{GM: m.GM, P1: m.Priority1, P2: m.Priority2, Quality: m.Quality, LocalPrio: p.LocalPrio, Steps: m.StepsRemoved, Sender: m.Source, Receiver: p.id}
	f.flags, f.utc, f.source = m.Flags, m.UTCOffset, m.TimeSource
	f.wait = max(ptpInterval(p.Announce), ptpInterval(min(max(m.Interval, -3), 4)))
	if f.heard = append(f.heard, e.now); len(f.heard) > 4 {
		f.heard = f.heard[1:]
	}
	e.decide()
}

func (e *ptpEngine) onSync(p *ptpPort, m *ptpMsg, raw int64, from netip.Addr) {
	if e.parent == nil || e.parent.port != p || m.Source != e.parent.src || p.Unicast && from != e.parent.from {
		p.Ignored++
		return
	}
	p.LastSync, p.syncWait = e.now, ptpInterval(min(max(m.Interval, -7), 4))
	s := &ptpStamp{seq: m.Seq, corr: ptpCorrNS(m.Correction)}
	if m.Type == ptpSync {
		s.at = e.ptp(p, raw)
		switch {
		case m.Flags&ptpFlagTwoStep == 0:
			p.sync = nil
			e.synchronised(p, s.at, m.Time, s.corr)
		case p.early != nil && p.early.seq == m.Seq:
			f := p.early
			p.sync, p.early = nil, nil
			e.synchronised(p, s.at, f.at, s.corr+f.corr)
		default:
			p.sync = s
		}
		return
	}
	s.at = m.Time
	if p.sync != nil && p.sync.seq == m.Seq {
		y := p.sync
		p.sync, p.early = nil, nil
		e.synchronised(p, y.at, s.at, y.corr+s.corr)
	} else {
		p.early = s
	}
}

// synchronised has a complete Sync: it left at t1 and arrived at t2.
func (e *ptpEngine) synchronised(p *ptpPort, t2, t1 int64, corr float64) {
	p.last = &ptpStamp{at: t2, corr: float64(t2-t1) - corr}
	if len(p.delays) == 0 {
		return // the first delay is on its way
	}
	d := p.tb.Disc
	if t1 < ptpEarliest {
		d.restart()
		d.why = "the master's time is not a date of today: it has not been set"
		return
	}
	d.master, d.class0 = e.parent.ds.GM, e.parent.ds.Quality.Class
	stepped := d.sample(p.last.corr-p.delay-p.Asymmetry, t2, e.now)
	if stepped {
		e.clockStepped(p.tb)
	}
	switch {
	case d.state == ptpLocked:
		p.state = ptpSlave
	case p.state == ptpSlave:
		p.state = ptpUncalibrated
	}
}

// clockStepped voids the stamps taken with a clock before it was set.
func (e *ptpEngine) clockStepped(tb *ptpTimebase) {
	for _, q := range e.ports {
		if q.tb == tb {
			q.resetSlave()
			q.peer = ptpPeerDelay{}
			q.nextDelay = e.now
			clear(q.tx)
		}
	}
}

func (e *ptpEngine) onDelayReq(p *ptpPort, m *ptpMsg, raw int64, from netip.Addr) {
	if p.P2P || p.state != ptpMaster || !p.take(e.now) {
		return
	}
	r := &ptpMsg{Type: ptpDelayResp, Seq: m.Seq, Correction: m.Correction, Time: e.ptp(p, raw), Req: m.Source, Interval: p.DelayReq}
	to := p.reply(from)
	if m.Flags&ptpFlagUnicast != 0 && from.IsValid() { // a slave that asks alone is answered alone
		to = from
	}
	e.send(p, r, to)
}

func (e *ptpEngine) onDelayResp(p *ptpPort, m *ptpMsg) {
	if p.P2P || e.parent == nil || e.parent.port != p || m.Source != e.parent.src || m.Req != p.id || p.delaySt == 0 || m.Seq != p.delaySeq {
		return
	}
	p.delayLog = min(max(m.Interval, -7), 5)
	p.delayT4 = &ptpStamp{seq: m.Seq, at: m.Time, corr: ptpCorrNS(m.Correction)}
	e.delayDone(p)
}

func (e *ptpEngine) delayDone(p *ptpPort) {
	if p.delaySt != 2 || p.delayT4 == nil || p.last == nil {
		return
	}
	back := float64(p.delayT4.at-p.delayT3) - p.delayT4.corr
	p.delaySt, p.delayT4 = 0, nil
	p.addDelay((p.last.corr + back) / 2)
}

// addDelay takes a path delay; the median of the last ones counts.
func (p *ptpPort) addDelay(d float64) {
	if p.delays = append(p.delays, d); len(p.delays) > ptpDelayWindow {
		p.delays = p.delays[1:]
	}
	s := slices.Sorted(slices.Values(p.delays))
	p.delay = max((s[(len(s)-1)/2]+s[len(s)/2])/2, 0)
}

func (e *ptpEngine) onPdelay(p *ptpPort, m *ptpMsg, raw int64) {
	q := &p.peer
	if !p.P2P || m.Req != p.id || !q.open || m.Seq != q.seq {
		return
	}
	if m.Type == ptpPdelayResp {
		if q.answered {
			if m.Source != q.from { // two neighbors: the delay to which one?
				p.peers = e.now
				p.delays, p.delay = nil, 0
				q.open = false
			}
			return
		}
		q.answered, q.from, q.t4, q.t2, q.corr = true, m.Source, raw, m.Time, ptpCorrNS(m.Correction)
		if m.Flags&ptpFlagTwoStep == 0 {
			q.fu = &ptpMsg{Time: q.t2} // the correction has the whole stay at the neighbor
		}
	} else if q.fu == nil {
		q.fu = m
	}
	e.peerDone(p)
}

func (e *ptpEngine) peerDone(p *ptpPort) {
	q := &p.peer
	if !q.open || !q.have1 || !q.answered || q.fu == nil || q.fu.Source != (ptpPortID{}) && q.fu.Source != q.from {
		return
	}
	d := (float64(q.t4-q.t1) - float64(q.fu.Time-q.t2) - q.corr - ptpCorrNS(q.fu.Correction)) / 2
	q.open = false
	if q.from != p.peerID {
		p.peerID, p.delays = q.from, nil
	}
	if e.now.Sub(p.peers) > 10*time.Second || p.peers.IsZero() {
		p.addDelay(d)
	}
}

// ---------------------------------------------------------------- sending

func (e *ptpEngine) send(p *ptpPort, m *ptpMsg, to netip.Addr) {
	m.Domain, m.Source, m.Minor = e.cfg.Domain, p.id, 1
	if to.IsValid() {
		m.Flags |= ptpFlagUnicast
	}
	p.Out[m.Type]++
	e.env.send(p.index, m, to)
}

// sendEvent sends a message whose moment of leaving matters; sent finishes it.
func (e *ptpEngine) sendEvent(p *ptpPort, m *ptpMsg, to netip.Addr, req *ptpMsg) {
	if len(p.tx) >= ptpMaxPending {
		p.NoStamp++
		return
	}
	p.tx[ptpTXKey{m.Type, m.Seq, to}] = &ptpTX{req: req, when: e.now}
	e.send(p, m, to)
}

func (p *ptpPort) nextSeq(typ uint8, to netip.Addr) uint16 {
	k := ptpTXKey{typ: typ, to: to}
	p.seq[k]++
	return p.seq[k]
}

// sent reports when an event message left, by the port's clock.
func (e *ptpEngine) sent(port int, typ uint8, seq uint16, to netip.Addr, raw int64, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	p := e.ports[port]
	k := ptpTXKey{typ, seq, to}
	x := p.tx[k]
	if x == nil {
		return
	}
	delete(p.tx, k)
	switch typ {
	case ptpSync:
		if p.state == ptpMaster {
			e.send(p, &ptpMsg{Type: ptpFollowUp, Seq: seq, Time: e.ptp(p, raw), Interval: p.Sync}, to)
		}
	case ptpPdelayResp:
		e.send(p, &ptpMsg{Type: ptpPdelayRespFU, Seq: seq, Time: e.ptp(p, raw), Req: x.req.Source, Correction: x.req.Correction, Interval: 0x7f}, to)
	case ptpDelayReq:
		if p.delaySt == 1 && seq == p.delaySeq {
			p.delaySt, p.delayT3 = 2, e.ptp(p, raw)
			e.delayDone(p)
		}
	case ptpPdelayReq:
		if p.peer.open && p.peer.seq == seq {
			p.peer.t1, p.peer.have1 = raw, true
			e.peerDone(p)
		}
	}
}

// tick does what is due and says when to come again.
func (e *ptpEngine) tick(now time.Time) time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	due := false // the state decision
	for _, p := range e.ports {
		if !p.up {
			continue
		}
		p.foreign = slices.DeleteFunc(p.foreign, func(f *ptpForeign) bool {
			if now.Sub(f.heard[len(f.heard)-1]) <= time.Duration(p.Timeout)*f.wait {
				return false
			}
			due = true
			return true
		})
		if p.state == ptpListening && !now.Before(p.announce) || p.state == ptpPreMaster && !now.Before(p.qualify) {
			due = true
		}
		for k, x := range p.tx {
			if now.Sub(x.when) > ptpStampWait {
				delete(p.tx, k)
				p.NoStamp++
			}
		}
	}
	if due {
		e.decide()
	}
	if e.parent != nil {
		e.lostAt = time.Time{}
	} else if !e.lostAt.IsZero() && !e.holding() { // too long ago: this is our own time now
		e.lostAt, e.utc = time.Time{}, e.cfg.UTC
		if e.lostTB != nil {
			e.lostTB.Disc.free()
		}
	}
	next := now.Add(time.Second)
	at := func(t time.Time) {
		if t.Before(next) {
			next = t
		}
	}
	// every sets the next time of something that repeats, without catching up on what was missed
	every := func(t *time.Time, iv time.Duration) {
		if *t = t.Add(iv); t.Before(now) {
			*t = now.Add(iv)
		}
		at(*t)
	}
	for _, p := range e.ports {
		if !p.up {
			continue
		}
		switch p.state {
		case ptpMaster:
			if !now.Before(p.nextAnnounce) {
				e.sendAnnounce(p)
				every(&p.nextAnnounce, ptpInterval(p.Announce))
			}
			if !now.Before(p.nextSync) {
				for _, to := range p.receivers() {
					e.sendEvent(p, &ptpMsg{Type: ptpSync, Flags: ptpFlagTwoStep, Seq: p.nextSeq(ptpSync, to), Interval: p.Sync}, to, nil)
				}
				every(&p.nextSync, ptpInterval(p.Sync))
			}
			at(p.nextAnnounce)
			at(p.nextSync)
		case ptpPreMaster:
			at(p.qualify)
		case ptpUncalibrated, ptpSlave:
			if !p.P2P && p.last != nil && !now.Before(p.nextDelay) {
				to := netip.Addr{}
				if p.Unicast {
					to = e.parent.from
				}
				p.delaySeq = p.nextSeq(ptpDelayReq, netip.Addr{})
				p.delaySt, p.delayT4 = 1, nil
				e.sendEvent(p, &ptpMsg{Type: ptpDelayReq, Seq: p.delaySeq, Interval: 0x7f}, to, nil)
				iv := ptpInterval(max(p.delayLog, p.DelayReq))
				p.nextDelay = now.Add(time.Duration(2 * e.rnd() * float64(iv)))
			}
			if !p.P2P {
				at(p.nextDelay)
			}
			// a master that announces but sends no time any more
			if d := p.tb.Disc; (d.state == ptpLocked || d.state == ptpFreqLocked) && now.Sub(p.LastSync) > max(4*p.syncWait, 5*time.Second) {
				d.restart()
				d.why = "the master sends no Sync messages"
				p.state = ptpUncalibrated
			}
		}
		if p.P2P {
			if !now.Before(p.nextDelay) {
				p.peer = ptpPeerDelay{seq: p.nextSeq(ptpPdelayReq, netip.Addr{}), open: true}
				e.sendEvent(p, &ptpMsg{Type: ptpPdelayReq, Seq: p.peer.seq, Interval: 0x7f}, netip.Addr{}, nil)
				every(&p.nextDelay, ptpInterval(p.DelayReq))
			}
			at(p.nextDelay)
		}
	}
	return maxTime(next, now.Add(time.Millisecond))
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// receivers are the addresses that a master port serves; an invalid one is the group.
func (p *ptpPort) receivers() []netip.Addr {
	if p.Unicast {
		return p.Dests
	}
	return []netip.Addr{{}}
}

func (e *ptpEngine) sendAnnounce(p *ptpPort) {
	ds, steps := e.own(), uint16(0)
	if e.locked(p) {
		x := e.parent.ds
		ds, steps = &x, x.Steps+1
	} else if p.Telecom && e.holding() && e.lostClass < ptpClassOwn { // never better than what it had
		ds.Quality.Class = ptpClassLost
	}
	flags, utc, source := e.timeProperties(p)
	for _, to := range p.receivers() {
		e.send(p, &ptpMsg{Type: ptpAnnounce, Flags: flags, Seq: p.nextSeq(ptpAnnounce, to), Interval: p.Announce, UTCOffset: utc,
			Priority1: ds.P1, Quality: ds.Quality, Priority2: ds.P2, GM: ds.GM, StepsRemoved: steps, TimeSource: source}, to)
	}
}

// reconfigure changes what a running clock can take: priorities, intervals, addresses.
func (e *ptpEngine) reconfigure(cfg ptpClockCfg, ports []ptpPortCfg) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.parent == nil && e.utc == e.cfg.UTC {
		e.utc = cfg.UTC
	}
	e.cfg = cfg
	for i, p := range e.ports {
		was := p.ptpPortCfg
		p.ptpPortCfg = ports[i]
		if was.Announce != p.Announce || was.Sync != p.Sync { // not after the old, perhaps long wait
			p.nextAnnounce, p.nextSync = e.now, e.now
		}
		p.foreign = slices.DeleteFunc(p.foreign, func(f *ptpForeign) bool {
			if !p.Unicast {
				f.ds.LocalPrio = p.LocalPrio
				return false
			}
			for _, s := range p.Sources {
				if s.Addr == f.from {
					f.prio = s.Prio
					return false
				}
			}
			return true
		})
	}
	e.decide()
}
