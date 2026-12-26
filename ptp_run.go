package main

// The running PTP clock: the engine (ptp.go) with its sockets, time stamps and clocks. One
// goroutine ticks the engine and once a second looks after the rest: ports that came or went,
// clocks that have to follow another one, and who sets the system clock. A port has one
// goroutine that sends, so that the engine never waits, and one or two that receive.
//
// What follows what: the clock behind the port that has a master is the leader. Without a
// master the system clock leads. The other clocks (cards of other ports, and the system clock
// when the leader is a card's) are compared with it once a second and steered after it.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// ptpConn are the sockets of a port (ptp_linux.go; the tests have their own).
type ptpConn interface {
	index() int // of the interface it was opened on
	// send sends a message and waits for the time stamp of an event message; one goroutine only
	send(b []byte, typ uint8, to netip.Addr) (at int64, stamped bool, err error)
	// receive runs until Close
	receive(got func(b []byte, at int64, stamped bool, from netip.Addr)) error
	Close()
}

// ptpPHC is the clock of a network card.
type ptpPHC interface {
	ptpSteer
	Rate() float64
	Compare() (phc, sys int64, err error)
	Close()
}

// ptpOS is what the runner needs of the system.
type ptpOS struct {
	open   func(pl ptpPortPlan, hw, sched bool) (ptpConn, error)
	hwInfo func(iface string) (dev, why string)
	hwOn   func(iface string, l2 bool) (restore func(), err error)
	phc    func(dev string) (ptpPHC, error)
	iface  func(name string) (index int, up bool, mac net.HardwareAddr)
}

var ptpKernel = ptpOS{open: openPTPSocks, hwInfo: ptpHWInfo, hwOn: ptpHWOn, phc: openPHC, iface: ptpIface}

func ptpIface(name string) (int, bool, net.HardwareAddr) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, false, nil
	}
	return i.Index, i.Flags&net.FlagUp != 0, i.HardwareAddr
}

type ptpOut struct {
	b   []byte
	typ uint8
	seq uint16
	to  netip.Addr
}

// ptpPortRun is a port that is in the engine.
type ptpPortRun struct {
	pl      ptpPortPlan
	n       int // in the engine
	q       chan ptpOut
	conn    ptpConn // nil: closed
	restore func()
	hw      string // the card's clock in use
	noHW    string // why not
	sched   bool
	missed  int // event messages without a time stamp in a row
	err     string
	again   time.Time // open not before
	dropped uint64
	sendErr string
	sendBad uint64
}

type ptpBase struct {
	*ptpTimebase
	phc ptpPHC // nil: the system clock
}

type ptpRun struct {
	os  ptpOS
	sys *sysClock
	now func() time.Time

	mu     sync.Mutex // the fields below; taken before the engine's lock
	plan   *ptpPlan
	eng    *ptpEngine
	ports  []*ptpPortRun
	bases  map[string]*ptpBase // by name; "system" is always there
	lead   *ptpTimebase
	usable time.Time // last time that the system clock had something to follow
	wake   chan struct{}
	quit   bool
}

const ptpSystem = "system"

func newPTPRun(sys *sysClock, os ptpOS) *ptpRun {
	r := &ptpRun{os: os, sys: sys, now: time.Now, wake: make(chan struct{}, 1), bases: map[string]*ptpBase{}}
	d := newPTPDisc(ptpSysSteer{sys}, ptpServoSW)
	d.allow = func(off float64, steady time.Duration) string { return r.claim(d, off, steady) }
	r.bases[ptpSystem] = &ptpBase{ptpTimebase: &ptpTimebase{Name: ptpSystem, UTC: true, Disc: d}}
	r.lead = r.bases[ptpSystem].ptpTimebase
	return r
}

// claim is the discipline's question whether it may change the system clock. The engine's lock
// is held: r.plan does not change without it.
func (r *ptpRun) claim(d *ptpDisc, off float64, steady time.Duration) string {
	if r.plan == nil || !r.plan.Steer {
		return "the system clock is not changed: \"clock protocol ptp\" is not configured"
	}
	if r.sys.ownedByPTP() {
		return ""
	}
	why, right := r.sys.claim(off, steady, d.force)
	if why != "" {
		return why
	}
	if d.settled = right; right { // a clock that was right is not stepped
		d.setClass = 0
	}
	d.base = r.sys.kern.Rate()
	d.setPPB = d.base
	return ""
}

// send is the engine's way out (ptpEnv); its lock is held, and it must not wait.
func (p *ptpPortRun) push(m *ptpMsg, to netip.Addr) {
	select {
	case p.q <- ptpOut{m.pack(), m.Type, m.Seq, to}:
	default:
		p.dropped++
	}
}

type ptpRunEnv struct{ ports []*ptpPortRun }

func (e *ptpRunEnv) send(port int, m *ptpMsg, to netip.Addr) { e.ports[port].push(m, to) }

// shape is what cannot be changed in a running port.
func (p ptpPortPlan) shape() string {
	return fmt.Sprint(p.Name, p.Transport, p.Iface, p.VRF, p.Loopback, p.Software, p.Cfg.Role, p.Cfg.Telecom, p.Cfg.Unicast, p.Cfg.P2P)
}

func (p *ptpPlan) shape() (s []string) {
	s = append(s, fmt.Sprint(p.Clock.Domain))
	for _, q := range p.Ports {
		if q.Why == "" {
			s = append(s, q.shape())
		}
	}
	return s
}

// apply takes a configuration. Priorities, intervals and addresses change in place; other ports
// or another domain begin anew. The clocks keep their frequency and their owner either way.
func (r *ptpRun) apply(pl *ptpPlan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eng != nil && slices.Equal(r.plan.shape(), pl.shape()) {
		r.eng.mu.Lock()
		r.plan = pl
		r.eng.mu.Unlock()
		var cfg []ptpPortCfg
		for _, p := range r.ports {
			i := slices.IndexFunc(pl.Ports, func(q ptpPortPlan) bool { return q.Name == p.pl.Name })
			p.pl = pl.Ports[i]
			cfg = append(cfg, p.pl.Cfg)
		}
		r.eng.reconfigure(pl.Clock, cfg)
		r.poke()
		return
	}
	r.closePorts()
	old := r.eng
	if old != nil {
		old.mu.Lock()
		if old.parent != nil {
			old.newParent(nil)
		}
	}
	r.plan = pl
	if old != nil {
		old.mu.Unlock()
	}
	r.ports = nil
	for _, q := range pl.Ports {
		if q.Why == "" {
			r.ports = append(r.ports, &ptpPortRun{pl: q, n: len(r.ports), q: make(chan ptpOut, 512)})
		}
	}
	e := newPTPEngine(r.clockID(), pl.Clock, &ptpRunEnv{r.ports})
	e.synced = func() bool { return !r.sys.ownedByPTP() && r.sys.right() }
	for _, p := range r.ports {
		e.addPort(p.pl.Name, p.pl.Cfg, r.bases[ptpSystem].ptpTimebase)
	}
	if old != nil { // the time does not get worse because a port was added
		old.mu.Lock()
		e.lostAt, e.lostFlags, e.lostClass, e.lostTB, e.utc, e.now = old.lostAt, old.lostFlags, old.lostClass, old.lostTB, old.utc, old.now
		old.mu.Unlock()
	}
	r.eng = e
	r.poke()
}

func (r *ptpRun) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// clockID is made from the address of the first port's interface, or of any other one.
func (r *ptpRun) clockID() ptpClockID {
	for _, p := range r.ports {
		if !p.pl.Loopback {
			if _, _, mac := r.os.iface(p.pl.Iface); mac != nil {
				if id, ok := ptpClockIDFrom(mac); ok {
					return id
				}
			}
		}
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 && !isLoopbackName(i.Name) {
			if id, ok := ptpClockIDFrom(i.HardwareAddr); ok {
				return id
			}
		}
	}
	return ptpClockID{2, 0, 0, 0xff, 0xfe, 0, 0, 1}
}

func (r *ptpRun) run(ctx context.Context) error {
	r.mu.Lock()
	r.quit = false
	r.mu.Unlock()
	defer r.stop()
	next := time.NewTimer(0)
	defer next.Stop()
	second := time.NewTicker(time.Second)
	defer second.Stop()
	r.second()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-second.C:
			r.second()
		case <-r.wake:
		case <-next.C:
		}
		r.mu.Lock()
		e := r.eng
		r.mu.Unlock()
		now := r.now()
		next.Reset(max(e.tick(now).Sub(now), 0))
	}
}

// stop closes everything. The clocks stay at the frequency found, and NTP gets the system clock.
func (r *ptpRun) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.quit = true
	r.closePorts()
	if r.eng != nil {
		r.eng.mu.Lock()
		for _, b := range r.bases {
			b.Disc.hold()
			b.Disc.free()
		}
		r.eng.mu.Unlock()
	}
	r.sys.release("PTP was stopped")
	for n, b := range r.bases {
		if b.phc != nil {
			b.phc.Close()
			delete(r.bases, n)
		}
	}
	r.lead = r.bases[ptpSystem].ptpTimebase
}

func (r *ptpRun) closePorts() {
	for _, p := range r.ports {
		r.closePort(p, "")
	}
}

func (r *ptpRun) closePort(p *ptpPortRun, why string) {
	p.err = why
	if p.conn == nil {
		return
	}
	p.conn.Close()
	p.conn = nil
	if p.restore != nil {
		p.restore()
		p.restore = nil
	}
	p.hw = ""
	r.eng.setUp(p.n, false, r.eng.ports[p.n].tb, r.now())
	if why != "" {
		slog.Warn("ptp: port closed", "proto", "ptp", "port", p.pl.Name, "interface", p.pl.Iface, "why", why)
	}
}

// second is the work of every second.
func (r *ptpRun) second() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.quit {
		return
	}
	now := r.now()
	for _, p := range r.ports {
		if p.conn != nil {
			if idx, up, _ := r.os.iface(p.pl.Iface); idx != p.conn.index() || !up {
				r.closePort(p, "interface "+p.pl.Iface+" went away")
				p.again = now
			}
		}
		if p.conn == nil && !now.Before(p.again) {
			p.again = now.Add(2 * time.Second)
			r.openPort(p, now)
		}
	}
	r.align(now)
	r.owner(now)
}

func (r *ptpRun) base(dev string) (*ptpBase, error) {
	if b := r.bases[dev]; b != nil {
		return b, nil
	}
	c, err := r.os.phc(dev)
	if err != nil {
		return nil, err
	}
	d := newPTPDisc(c, ptpServoHW)
	d.base = c.Rate()
	d.setPPB = d.base
	b := &ptpBase{ptpTimebase: &ptpTimebase{Name: dev, Disc: d, Unset: true}, phc: c}
	r.bases[dev] = b
	return b, nil
}

func (r *ptpRun) openPort(p *ptpPortRun, now time.Time) {
	b := r.bases[ptpSystem]
	if idx, up, _ := r.os.iface(p.pl.Iface); idx == 0 || !up { // before the card is told to stamp
		p.err = "interface " + p.pl.Iface + map[bool]string{true: " does not exist", false: " is down"}[idx == 0]
		return
	}
	switch {
	case p.pl.Software:
		p.noHW = "\"time-stamping software\""
	case p.pl.Loopback:
		p.noHW = "the messages may leave through any interface"
	case p.hw == "" && p.missed == 0: // not found wanting before
		var dev string
		if dev, p.noHW = r.os.hwInfo(p.pl.Iface); dev != "" {
			restore, err := r.os.hwOn(p.pl.Iface, p.pl.Transport == "ethernet")
			if err == nil {
				var hb *ptpBase
				if hb, err = r.base(dev); err == nil {
					b, p.restore, p.hw = hb, restore, dev
				} else {
					restore()
				}
			}
			if err != nil {
				p.noHW = err.Error()
			}
		}
	}
	c, err := r.os.open(p.pl, p.hw != "", p.sched)
	if err != nil {
		if p.restore != nil {
			p.restore()
			p.restore = nil
		}
		p.hw = ""
		if p.err != err.Error() {
			slog.Warn("ptp: port not open yet", "proto", "ptp", "port", p.pl.Name, "interface", p.pl.Iface, "err", err)
		}
		p.err = err.Error()
		return
	}
	for old := true; old; { // what was meant for the last sockets, whose sender may still be there
		select {
		case <-p.q:
		default:
			old = false
		}
	}
	p.conn, p.err, p.sendErr = c, "", ""
	p.missed = 0
	slog.Info("ptp: port open", "proto", "ptp", "port", p.pl.Name, "interface", p.pl.Iface, "time_stamps", orStr(p.hw, "software"))
	e := r.eng
	e.setUp(p.n, true, b.ptpTimebase, now)
	done := make(chan struct{})
	hard := p.hw != ""
	go func() {
		defer close(done)
		bare := 0 // event messages in a row that the card did not stamp
		err := c.receive(func(m []byte, at int64, stamped bool, from netip.Addr) {
			if hard && len(m) > 0 && ptpIsEvent(m[0]&15) {
				if bare++; stamped {
					bare = 0
				} else if bare == ptpMaxBare {
					r.noStamps(p, c, "received")
					return
				}
			}
			e.input(p.n, m, at, stamped, from, r.now())
			r.poke()
		})
		r.lost(p, c, err)
	}()
	go r.sender(p, c, e, done)
}

// lost is told that the sockets c do not work any more.
func (r *ptpRun) lost(p *ptpPortRun, c ptpConn, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p.conn != c {
		return // closed on purpose
	}
	r.closePort(p, orStr(errText(err), "the socket was closed"))
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (r *ptpRun) sender(p *ptpPortRun, c ptpConn, e *ptpEngine, done <-chan struct{}) {
	missed := 0
	for {
		var o ptpOut
		select {
		case <-done:
			return
		case o = <-p.q:
		}
		at, stamped, err := c.send(o.b, o.typ, o.to)
		if err != nil {
			r.mu.Lock()
			if p.conn == c { // else it was closed meanwhile
				p.sendBad++
				p.sendErr = err.Error()
			}
			r.mu.Unlock()
			continue
		}
		if !ptpIsEvent(o.typ) {
			continue
		}
		if stamped {
			missed = 0
			e.sent(p.n, o.typ, o.seq, o.to, at, r.now())
			r.poke()
			continue
		}
		if missed++; missed < 5 {
			continue
		}
		missed = 0
		r.noStamps(p, c, "sent")
	}
}

// ptpMaxBare is after how many messages without a time stamp the card is not trusted to give any. A
// card may miss some: many stamp one message at a time.
const ptpMaxBare = 16

// noStamps: the driver sends, or receives, without telling when. The next best stamps are taken
// from now on.
func (r *ptpRun) noStamps(p *ptpPortRun, c ptpConn, what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p.conn != c {
		return
	}
	switch {
	case p.hw != "":
		dev := p.hw
		r.closePort(p, p.hw+" gives no time stamps of "+what+" messages: software time stamps are used")
		p.noHW, p.missed = "the card gives no time stamps of "+what+" messages", 1
		r.forget(dev)
	case !p.sched:
		p.sched = true
		r.closePort(p, "the driver gives no time stamps of sent messages: those of the send queue are used")
		p.missed = 1
	default:
		return // nothing else is left; the engine counts what is missing
	}
	p.again = time.Time{}
}

// forget lets go of a card's clock that no port uses any more.
func (r *ptpRun) forget(dev string) {
	b := r.bases[dev]
	if b == nil || b.phc == nil || slices.ContainsFunc(r.ports, func(p *ptpPortRun) bool { return p.hw == dev }) {
		return
	}
	r.eng.mu.Lock()
	if r.eng.lostTB == b.ptpTimebase {
		r.eng.lostTB = nil
	}
	r.eng.mu.Unlock()
	if r.lead == b.ptpTimebase {
		r.lead = r.bases[ptpSystem].ptpTimebase
	}
	b.phc.Close()
	delete(r.bases, dev)
}

// ---------------------------------------------------------------- clocks

// align steers the clocks that no port measures after the leading one.
func (r *ptpRun) align(now time.Time) {
	e := r.eng
	type reading struct{ tb, sys int64 }
	at := map[string]reading{}
	for n, b := range r.bases {
		if b.phc == nil {
			continue
		}
		c, s, err := b.phc.Compare()
		if err != nil {
			slog.Debug("ptp: clocks not compared", "proto", "ptp", "clock", n, "err", err)
			continue
		}
		at[n] = reading{c, s}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	defer func() {
		for _, b := range r.bases {
			b.Unset = b.Unset && !b.Disc.settled
		}
	}()
	lead := r.bases[ptpSystem].ptpTimebase
	if e.parent != nil && e.parent.port.tb != nil {
		lead = e.parent.port.tb
	} else if e.holding() && e.lostTB != nil && r.bases[e.lostTB.Name] != nil {
		lead = e.lostTB
	}
	if lead != r.lead {
		for _, b := range r.bases {
			if b.ptpTimebase != lead {
				b.Disc.restart()
			}
		}
		r.lead = lead
	}
	sys := r.bases[ptpSystem]
	sys.Disc.class = ptpServoSW
	if !lead.UTC {
		sys.Disc.class = ptpServoHW
	}
	if lead.UTC && e.parent == nil && r.sys.ownedByPTP() && !e.holding() {
		return
	}
	switch s := lead.Disc.state; {
	case lead.UTC && e.parent == nil: // our own time
	case s == ptpLocked, s == ptpFreqLocked, s == ptpHoldover:
	default:
		return // nothing to follow yet
	}
	utc := int64(e.utc) * 1e9
	ahead := func(b *ptpTimebase) (int64, int64, bool) { // of the system clock, in PTP time
		if b.UTC {
			return 0, now.UnixNano(), true
		}
		x, ok := at[b.Name]
		return x.tb - (x.sys + utc), x.tb, ok
	}
	ref, _, ok := ahead(lead)
	if !ok {
		return
	}
	for _, b := range r.bases {
		if b.ptpTimebase == lead {
			continue
		}
		b.Disc.master, b.Disc.class0 = lead.Disc.master, lead.Disc.class0
		own := lead.UTC && e.parent == nil // our own time, which NTP may step
		if own {
			b.Disc.settled = false
		}
		if off, t, ok := ahead(b.ptpTimebase); ok && b.Disc.sample(float64(off-ref), t, now) {
			e.clockStepped(b.ptpTimebase)
		}
		b.Unset = b.Unset && !b.Disc.settled
		if own && !r.sys.right() { // nobody has set our time: the first master may
			b.Disc.settled = false
		}
	}
}

// owner looks after the system clock: it tells the kernel and NTP how good the time is, and
// gives the clock back when PTP has nothing to offer.
func (r *ptpRun) owner(now time.Time) {
	if !r.sys.ownedByPTP() {
		r.usable = now
		return
	}
	e := r.eng
	e.mu.Lock()
	d := r.bases[ptpSystem].Disc
	state := d.state
	if state == ptpAcquiring || state == ptpFreqLocked || state == ptpLocked {
		r.usable = now
	}
	lost := now.Sub(r.usable)
	why := ""
	switch {
	case !r.plan.Steer:
		why = "\"clock protocol ptp\" was removed"
	case state == ptpFree || lost > r.plan.Clock.Persist:
		why = "no master to follow for " + r.plan.Clock.Persist.String()
	}
	if why != "" {
		d.hold()
		d.free()
	}
	off := math.Abs(d.offset)
	leap, class, delay := 0, uint8(ptpClassOwn), 0.0
	if f := e.parent; f != nil {
		class, delay = f.ds.Quality.Class, f.port.delay
		if ptpLeapDay(now) {
			switch {
			case f.flags&ptpFlagLeap61 != 0:
				leap = 1
			case f.flags&ptpFlagLeap59 != 0:
				leap = -1
			}
		}
	}
	e.mu.Unlock()
	if why != "" {
		r.sys.release(why)
		return
	}
	switch state {
	case ptpLocked:
		est := time.Duration(off) + time.Microsecond
		if err := r.sys.kern.Status(leap, est+time.Duration(delay)+time.Millisecond, est); err != nil {
			slog.Debug("ptp: kernel clock state", "proto", "ptp", "err", err)
		}
		ref := &clockRef{ID: "PTP", Delay: 2 * delay / 1e9, Disp: (off + 1000) / 1e9, At: now}
		if class == 6 || class == 7 { // a primary reference, or one that has just lost it
			ref.Stratum = 1
		}
		r.sys.ref.Store(ref)
	case ptpHoldover: // good for a while: the error grows as that of an ordinary oscillator may
		if o := r.sys.ref.Load(); o != nil {
			x := *o
			x.Disp += 15e-6
			r.sys.ref.Store(&x)
		}
	default:
		if off > ptpJump {
			r.sys.ref.Store(nil)
		}
	}
}

// ptpLeapDay: leap seconds come at the end of June or December only. A master that announces
// one on another day does not make the kernel insert it.
func ptpLeapDay(t time.Time) bool {
	t = t.UTC()
	return t.Month() == time.June && t.Day() == 30 || t.Month() == time.December && t.Day() == 31
}

// step accepts the time of a master that is refused because it is far away: once, within a minute.
func (r *ptpRun) step() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eng == nil {
		return errors.New("ptp is not running")
	}
	e := r.eng
	e.mu.Lock()
	defer e.mu.Unlock()
	refused := false
	for n, b := range r.bases {
		d := b.Disc
		refused = refused || d.refused || n == ptpSystem && r.plan.Steer && d.state == ptpMeasuring && math.Abs(d.offset) > ptpJump
	}
	if !refused {
		return errors.New("no master is refused: there is nothing to accept")
	}
	for _, b := range r.bases {
		b.Disc.force, b.Disc.until = true, r.now().Add(time.Minute)
	}
	return nil
}
