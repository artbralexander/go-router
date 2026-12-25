package main

import (
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"time"
)

// Link OAM (IEEE 802.3 clause 57, IOS "ethernet oam"), see docs/ethernet-oam.md. The two
// ends of a link find each other with OAMPDUs, tell each other when something is wrong,
// and one can ask the other to send back whatever it gets. The engine is pure:
// linkoam_run.go gives it the ports, the frames, the counters and the time.

// LinkOAMConfig holds the "ethernet oam ..." lines of the interfaces.
type LinkOAMConfig struct {
	Ports []LinkOAMPort `json:"ports"`
}

// LinkOAMPort is one interface. Zero values are the defaults.
type LinkOAMPort struct {
	Interface string `json:"interface"`
	Enabled   bool   `json:"enabled,omitempty"`  // ethernet oam
	Passive   bool   `json:"passive,omitempty"`  // mode passive
	MaxRate   int    `json:"max_rate,omitempty"` // OAMPDUs a second, default 10
	MinRate   int    `json:"min_rate,omitempty"` // at least one in so many seconds, default 1
	Timeout   int    `json:"timeout,omitempty"`  // seconds of silence that end a session, default 5

	NoMonitor    bool          `json:"no_monitor,omitempty"` // no ethernet oam link-monitor on
	Frame        LinkOAMWindow `json:"frame,omitzero"`
	FramePeriod  LinkOAMWindow `json:"frame_period,omitzero"`
	FrameSeconds LinkOAMWindow `json:"frame_seconds,omitzero"`
	CRC          LinkOAMWindow `json:"receive_crc,omitzero"`
	HighDisable  bool          `json:"high_threshold_disable,omitempty"` // high-threshold action error-disable-interface

	RemoteDisable []string `json:"remote_failure_disable,omitempty"` // remote-failure KIND action error-disable-interface

	Loopback        bool `json:"remote_loopback,omitempty"` // remote-loopback supported
	LoopbackTimeout int  `json:"remote_loopback_timeout,omitempty"`
}

// LinkOAMWindow is one kind of error: so many (low: an event, high: the action) in a window.
type LinkOAMWindow struct {
	Window int `json:"window,omitempty"`
	Low    int `json:"low,omitempty"`
	High   int `json:"high,omitempty"` // 0: none
}

const (
	lkFaultLink     = "link-fault"
	lkFaultGasp     = "dying-gasp"
	lkFaultCritical = "critical-event"

	errOAMRemote  = "oam-remote-failure"
	errOAMMonitor = "link-monitor-failure"

	lkEventsKept = 50
)

var lkFaults = []struct {
	name string
	flag uint16
	help string
}{
	{lkFaultLink, lkLinkFault, "The other end does not receive"},
	{lkFaultGasp, lkDyingGasp, "The other end is about to go down"},
	{lkFaultCritical, lkCritical, "The other end reports a critical event"},
}

// lkMonitors are the kinds of errors. scale is what one unit of the window is: 100 ms, or
// frames.
var lkMonitors = []struct {
	name, help, unit   string
	event              uint8
	minWin, maxWin     int
	defWin, defLow     int
	windowHelp, counts string
}{
	{"frame", "Frames received with an error, in a time", "100 ms", lkEvFrame, 10, 600, 100, 1, "Units of 100 milliseconds (default 100)", "errored frames"},
	{"frame-period", "Frames received with an error, among a number of frames", "10000 frames", lkEvFramePeriod, 1, 65535, 1000, 1, "Units of 10000 frames (default 1000)", "errored frames"},
	{"frame-seconds", "Seconds in which a frame with an error was received", "100 ms", lkEvFrameSeconds, 100, 9000, 600, 1, "Units of 100 milliseconds (default 600)", "errored seconds"},
	{"receive-crc", "Frames received with a wrong checksum, in a time", "100 ms", 0, 10, 1800, 100, 10, "Units of 100 milliseconds (default 100)", "checksum errors"},
}

func (p *LinkOAMPort) monitor(i int) *LinkOAMWindow {
	return []*LinkOAMWindow{&p.Frame, &p.FramePeriod, &p.FrameSeconds, &p.CRC}[i]
}

// settle takes out what only states a default, and reports whether nothing is left.
func (c *LinkOAMConfig) settle() bool {
	def := func(v *int, d int) {
		if *v == d {
			*v = 0
		}
	}
	c.Ports = slices.DeleteFunc(c.Ports, func(p LinkOAMPort) bool {
		return reflect.DeepEqual(p, LinkOAMPort{Interface: p.Interface})
	})
	for i := range c.Ports {
		p := &c.Ports[i]
		def(&p.MaxRate, 10)
		def(&p.MinRate, 1)
		def(&p.Timeout, 5)
		def(&p.LoopbackTimeout, 2)
		for j, m := range lkMonitors {
			w := p.monitor(j)
			def(&w.Window, m.defWin)
			def(&w.Low, m.defLow)
		}
		slices.Sort(p.RemoteDisable)
	}
	c.Ports = slices.DeleteFunc(c.Ports, func(p LinkOAMPort) bool {
		return reflect.DeepEqual(p, LinkOAMPort{Interface: p.Interface})
	})
	return len(c.Ports) == 0
}

func (c *LinkOAMConfig) port(name string) *LinkOAMPort {
	if c == nil {
		return nil
	}
	for i := range c.Ports {
		if c.Ports[i].Interface == name {
			return &c.Ports[i]
		}
	}
	return nil
}

func (c *LinkOAMConfig) running() bool {
	return c != nil && slices.ContainsFunc(c.Ports, func(p LinkOAMPort) bool { return p.Enabled })
}

func (c *LinkOAMConfig) validate() error {
	if c == nil {
		return nil
	}
	for i := range c.Ports {
		p := &c.Ports[i]
		at := "interface " + p.Interface + ": ethernet oam"
		if err := validIfname(p.Interface); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if c.port(p.Interface) != p {
			return fmt.Errorf("%s: there twice", at)
		}
		if p.MaxRate < 0 || p.MaxRate > 10 || p.MinRate < 0 || p.MinRate > 10 || p.Timeout != 0 && (p.Timeout < 2 || p.Timeout > 30) ||
			p.LoopbackTimeout < 0 || p.LoopbackTimeout > 10 {
			return fmt.Errorf("%s: max-rate 1-10, min-rate 1-10, timeout 2-30, remote-loopback timeout 1-10", at)
		}
		for j, m := range lkMonitors {
			w := p.monitor(j)
			if w.Window != 0 && (w.Window < m.minWin || w.Window > m.maxWin) || w.Low < 0 || w.Low > 65535 || w.High < 0 || w.High > 65535 {
				return fmt.Errorf("%s link-monitor %s: window %d-%d, thresholds 1-65535", at, m.name, m.minWin, m.maxWin)
			}
		}
		for j, k := range p.RemoteDisable {
			if !slices.Contains([]string{lkFaultLink, lkFaultGasp, lkFaultCritical}, k) || slices.Contains(p.RemoteDisable[:j], k) {
				return fmt.Errorf("%s remote-failure %q: unknown, or there twice", at, k)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- the engine

// lkCounters are what the driver of a port counted.
type lkCounters struct{ Frames, Errors, CRC uint64 }

type lkHost interface {
	Send(port string, frame []byte)
	Counters(port string) (c lkCounters, ok bool) // not ok: the kernel has not said yet
	// Loop opens or closes the port for remote loopback: lkOpen, lkLooping or lkClosed
	Loop(port string, mode int) error
	Disable(port, cause, why string)
}

const (
	lkOpen    = 0
	lkLooping = 1 // everything that arrives goes back, nothing else leaves
	lkClosed  = 2 // nothing but test frames leaves, nothing that arrives is taken
)

type lkState string

const (
	lkDown      lkState = "link down"
	lkSearch    lkState = "active send local"
	lkWait      lkState = "passive wait"
	lkFound     lkState = "send local and remote"
	lkLocalOK   lkState = "send local and remote ok"
	lkOperative lkState = "operational"
)

type lkLogged struct {
	at     time.Time
	remote bool
	what   string
}

type lkMonitorState struct {
	start   time.Time
	base    lkCounters
	seconds int // errored ones
	events  uint32
}

type lkPort struct {
	conf  LinkOAMPort
	iface snapIface
	state lkState
	up    bool

	revision uint16
	next     time.Time // the next information OAMPDU
	heard    time.Time
	mac      mac6
	peer     *lkInfo
	flags    uint16 // of the peer's last OAMPDU
	bad      uint16 // our own link fault, dying gasp, critical event
	tokens   cfmBucket
	out      cfmBucket // max-rate

	loop     int       // lkOpen...
	asked    time.Time // when we asked the peer for a loopback, until it answered
	leaving  bool      // we asked it to stop
	loopNote string

	seq     uint16
	lastSeq int // of the peer's event notifications, -1 none
	repeat  []lkPDU
	mon     [4]lkMonitorState
	sec     time.Time // the second that is being looked at
	secErr  uint64
	log     []lkLogged

	tx, rx                               [6]uint64 // by code, the last is any other
	malformed, looped, dropped, sessions uint64
}

type lkEngine struct {
	h     lkHost
	ports map[string]*lkPort
	t0    time.Time
	now   time.Time // of what is being looked at
}

func lkCode(c uint8) uint8 {
	if c > lkCodeLoopback {
		return 5
	}
	return c
}

func newLKEngine(h lkHost) *lkEngine { return &lkEngine{h: h, ports: map[string]*lkPort{}} }

func (e *lkEngine) configure(c *LinkOAMConfig, now time.Time) {
	e.now = now
	if e.t0.IsZero() {
		e.t0 = now
	}
	for name, p := range e.ports {
		if n := c.port(name); n == nil || !n.Enabled {
			e.end(name, p, "ethernet oam was removed")
			delete(e.ports, name)
		}
	}
	if c == nil {
		return
	}
	for _, n := range c.Ports {
		if !n.Enabled {
			continue
		}
		p := e.ports[n.Interface]
		if p == nil {
			p = &lkPort{state: lkDown, lastSeq: -1}
			e.ports[n.Interface] = p
		} else {
			if p.conf.Passive != n.Passive || p.conf.Loopback != n.Loopback {
				p.revision++
				p.next = time.Time{}
			}
			if p.loop != lkOpen && !n.Loopback {
				e.end(n.Interface, p, "remote-loopback is not configured any more")
			}
		}
		for i := range p.mon {
			if *p.conf.monitor(i) != *n.monitor(i) || p.conf.NoMonitor != n.NoMonitor {
				p.mon[i] = lkMonitorState{events: p.mon[i].events}
			}
		}
		p.conf = n
		p.conf.RemoteDisable = slices.Clone(n.RemoteDisable)
	}
}

func (e *lkEngine) setPorts(ifs map[string]snapIface) {
	for name, p := range e.ports {
		i := ifs[name]
		if i.Flaps != p.iface.Flaps && p.up && i.Up { // it went down and up between two looks
			p.up = false
			e.end(name, p, "the link went down")
		}
		p.iface = i
	}
}

func (p *lkPort) note(now time.Time, remote bool, f string, a ...any) {
	if len(p.log) >= lkEventsKept {
		p.log = slices.Delete(p.log, 0, 1)
	}
	p.log = append(p.log, lkLogged{now, remote, fmt.Sprintf(f, a...)})
}

// end closes the session: the peer is gone or not wanted any more.
func (e *lkEngine) end(name string, p *lkPort, why string) {
	if p.loop != lkOpen {
		if p.loop == lkClosed && p.up {
			e.emit(name, p, &lkPDU{Code: lkCodeLoopback, Command: lkLoopDisable})
		}
		e.setLoop(name, p, lkOpen, why)
	}
	if p.state == lkOperative {
		slog.Warn("link oam: session down", "proto", "oam", "if", name, "why", why)
	}
	p.peer, p.flags, p.lastSeq, p.repeat, p.asked, p.leaving = nil, 0, -1, nil, time.Time{}, false
	p.state = lkDown
}

func (e *lkEngine) setLoop(name string, p *lkPort, mode int, why string) bool {
	if p.loop == mode {
		return true
	}
	if err := e.h.Loop(name, mode); err != nil {
		slog.Warn("link oam: remote loopback", "proto", "oam", "if", name, "err", err)
		if mode != lkOpen {
			return false
		}
	}
	p.loop, p.loopNote = mode, why
	p.revision++
	p.next = time.Time{}
	what := map[int]string{lkOpen: "the port carries traffic again", lkLooping: "the port sends back what it receives", lkClosed: "the port is closed for a loopback test"}[mode]
	slog.Warn("link oam: remote loopback: "+what, "proto", "oam", "if", name, "why", why)
	return true
}

func (p *lkPort) info() *lkInfo {
	i := &lkInfo{Revision: p.revision, Config: lkCfgEvents, MaxPDU: lkMaxPDU}
	copy(i.OUI[:], p.iface.MAC)
	if !p.conf.Passive {
		i.Config |= lkCfgActive
	}
	if p.conf.Loopback {
		i.Config |= lkCfgLoopback
	}
	switch p.loop {
	case lkLooping:
		i.State = lkParserLoop | lkMuxDiscard
	case lkClosed:
		i.State = lkParserDiscard
	}
	return i
}

// emit sends an OAMPDU with the flags of the port, unless there were too many. A loopback
// control is always sent.
func (e *lkEngine) emit(name string, p *lkPort, d *lkPDU) bool {
	if rate := float64(orInt(p.conf.MaxRate, 10)); !p.out.take(e.now, rate, rate) && d.Code != lkCodeLoopback {
		return false
	}
	d.Flags |= p.bad
	switch p.state {
	case lkLocalOK, lkOperative:
		d.Flags |= lkLocalStable
	default:
		d.Flags |= lkLocalEval
	}
	if p.peer != nil {
		if p.flags&lkLocalEval != 0 {
			d.Flags |= lkRemoteEval
		}
		if p.flags&lkLocalStable != 0 {
			d.Flags |= lkRemoteStable
		}
	}
	p.tx[lkCode(d.Code)]++
	e.h.Send(name, d.frame(mac6Of(p.iface.MAC)))
	return true
}

func (e *lkEngine) sendInfo(name string, p *lkPort, now time.Time) {
	d := &lkPDU{Code: lkCodeInfo, Local: p.info()}
	if p.peer != nil {
		d.Remote = p.peer
	}
	p.next = now.Add(time.Duration(orInt(p.conf.MinRate, 1)) * time.Second)
	e.emit(name, p, d)
}

func (p *lkPort) mayTalk() bool { return p.state != lkDown && p.state != lkWait }

// step moves the discovery on after something was heard.
func (e *lkEngine) step(name string, p *lkPort, now time.Time) {
	was := p.state
	switch {
	case p.peer == nil:
		p.state = lkSearch
		if p.conf.Passive {
			p.state = lkWait
		}
	case p.conf.Passive && p.peer.Config&lkCfgActive == 0: // cannot be: nobody would begin
		p.state = lkFound
	case p.flags&lkLocalStable == 0:
		p.state = lkLocalOK
	default:
		p.state = lkOperative
	}
	if p.state == was {
		return
	}
	p.next = time.Time{}
	if p.state == lkOperative {
		p.sessions++
		slog.Info("link oam: session up", "proto", "oam", "if", name, "peer", mac6Text(p.mac))
		p.note(now, false, "session with %s is up", mac6Text(p.mac))
	} else if was == lkOperative {
		slog.Warn("link oam: session down", "proto", "oam", "if", name, "why", "the other end began discovery again")
		p.note(now, false, "session is down: the other end began discovery again")
		if p.loop != lkOpen {
			e.setLoop(name, p, lkOpen, "the session ended")
		}
	}
}

func (e *lkEngine) receive(name string, f []byte, now time.Time) {
	e.now = now
	p := e.ports[name]
	if p == nil || !p.up {
		return
	}
	src, d, ok, err := parseLinkOAM(f)
	if !ok {
		return
	}
	if err != nil {
		p.malformed++
		return
	}
	if src == mac6Of(p.iface.MAC) { // the link comes back to this port
		p.looped++
		return
	}
	if !p.tokens.take(now, 20, 50) { // the standard allows ten a second
		p.dropped++
		return
	}
	p.rx[lkCode(d.Code)]++
	if p.peer != nil && src != p.mac {
		p.dropped++ // two devices on one link: the first one counts until it is silent
		return
	}
	p.heard = now
	if p.peer != nil || d.Code == lkCodeInfo && d.Local != nil {
		e.faults(name, p, d.Flags, now)
		p.flags = d.Flags
	}
	switch d.Code {
	case lkCodeInfo:
		if d.Local == nil {
			break
		}
		changed := p.peer == nil || *p.peer != *d.Local
		p.mac, p.peer = src, d.Local
		e.step(name, p, now)
		e.answered(name, p, now)
		if changed && p.mayTalk() {
			p.next = time.Time{}
		}
	case lkCodeEvent:
		if p.state != lkOperative || int(d.Seq) == p.lastSeq {
			break
		}
		p.lastSeq = int(d.Seq)
		for _, ev := range d.Events {
			text := fmt.Sprintf("event %d", ev.Type)
			switch ev.Type {
			case lkEvSymbol:
				text = fmt.Sprintf("%d errored symbols among %d", ev.Errors, ev.Window)
			case lkEvFrame:
				text = fmt.Sprintf("%d errored frames in %g s", ev.Errors, float64(ev.Window)/10)
			case lkEvFramePeriod:
				text = fmt.Sprintf("%d errored frames among %d", ev.Errors, ev.Window)
			case lkEvFrameSeconds:
				text = fmt.Sprintf("%d errored seconds in %g s", ev.Errors, float64(ev.Window)/10)
			}
			p.note(now, true, "%s (threshold %d)", text, ev.Threshold)
			slog.Warn("link oam: the other end reports errors", "proto", "oam", "if", name, "event", text)
			callHome.note(chPoint{Group: "interface", Object: name, Interface: name, Severity: sevWarning, Text: "link OAM: the other end received " + text})
		}
	case lkCodeLoopback:
		e.control(name, p, d.Command, now)
	}
	if p.mayTalk() && !now.Before(p.next) {
		e.sendInfo(name, p, now)
	}
}

// faults looks at the three flags with which the other end reports a failure.
func (e *lkEngine) faults(name string, p *lkPort, flags uint16, now time.Time) {
	for _, f := range lkFaults {
		on, was := flags&f.flag != 0, p.flags&f.flag != 0
		if on == was {
			continue
		}
		if !on {
			p.note(now, true, "%s is over", f.name)
			slog.Info("link oam: remote failure is over", "proto", "oam", "if", name, "failure", f.name)
			continue
		}
		p.note(now, true, "%s", f.name)
		slog.Warn("link oam: remote failure", "proto", "oam", "if", name, "failure", f.name)
		callHome.note(chPoint{Group: "interface", Object: name, Interface: name, Severity: sevError, Text: "link OAM: the other end reports " + f.name})
		if slices.Contains(p.conf.RemoteDisable, f.name) {
			e.h.Disable(name, errOAMRemote, "the other end reports "+f.name)
		}
	}
}

// control is a loopback request of the other end.
func (e *lkEngine) control(name string, p *lkPort, cmd uint8, now time.Time) {
	if p.state != lkOperative || p.peer.Config&lkCfgActive == 0 || !p.conf.Loopback {
		return
	}
	switch cmd {
	case lkLoopEnable:
		if p.loop == lkClosed { // both asked: the higher address wins
			me := mac6Of(p.iface.MAC)
			if p.asked.IsZero() || slices.Compare(me[:], p.mac[:]) > 0 {
				return
			}
			p.asked = time.Time{}
		}
		if e.setLoop(name, p, lkLooping, "asked by "+mac6Text(p.mac)) {
			p.note(now, true, "remote loopback begins")
		}
	case lkLoopDisable:
		if p.loop == lkLooping {
			e.setLoop(name, p, lkOpen, "ended by "+mac6Text(p.mac))
			p.note(now, true, "remote loopback ends")
		}
	}
}

// answered looks whether the other end did what startLoop or stopLoop asked for.
func (e *lkEngine) answered(name string, p *lkPort, now time.Time) {
	if p.loop != lkClosed || p.peer == nil {
		return
	}
	loops := p.peer.State&3 == lkParserLoop
	switch {
	case !p.asked.IsZero() && loops:
		p.asked = time.Time{}
		p.note(now, false, "the other end is in loopback")
	case p.asked.IsZero() && !loops:
		if !p.leaving {
			p.note(now, false, "the other end left the loopback by itself")
		}
		p.leaving = false
		e.setLoop(name, p, lkOpen, "the other end is not in loopback any more")
	}
}

func (e *lkEngine) startLoop(name string, now time.Time) error {
	e.now = now
	p := e.ports[name]
	switch {
	case p == nil:
		return fmt.Errorf("ethernet oam does not run on %s", name)
	case !p.conf.Loopback:
		return fmt.Errorf("%s: configure \"ethernet oam remote-loopback supported\" at both ends", name)
	case p.conf.Passive:
		return fmt.Errorf("%s: this end is passive and cannot ask for a loopback", name)
	case p.state != lkOperative:
		return fmt.Errorf("%s: no session with the other end (%s)", name, p.state)
	case p.peer.Config&lkCfgLoopback == 0:
		return fmt.Errorf("%s: the other end does not support remote loopback", name)
	case p.loop == lkLooping:
		return fmt.Errorf("%s: the other end has this port in loopback", name)
	case p.loop == lkClosed:
		return fmt.Errorf("%s: a loopback is running", name)
	}
	if !e.setLoop(name, p, lkClosed, "asked here") {
		return fmt.Errorf("%s: the classifiers are not on the port, so the loopback would not be safe", name)
	}
	p.asked, p.leaving = now, false
	e.emit(name, p, &lkPDU{Code: lkCodeLoopback, Command: lkLoopEnable})
	return nil
}

func (e *lkEngine) stopLoop(name string, now time.Time) error {
	e.now = now
	p := e.ports[name]
	if p == nil || p.loop != lkClosed {
		return fmt.Errorf("%s: no loopback was started here", name)
	}
	p.leaving, p.asked = true, time.Time{}
	e.emit(name, p, &lkPDU{Code: lkCodeLoopback, Command: lkLoopDisable})
	return nil
}

// gasp tells every peer that this router goes down.
func (e *lkEngine) gasp(now time.Time) {
	e.now = now
	for name, p := range e.ports {
		if p.mayTalk() {
			p.bad |= lkDyingGasp
			for range 3 {
				e.sendInfo(name, p, now)
			}
		}
	}
}

func (e *lkEngine) tick(now time.Time) {
	e.now = now
	for name, p := range e.ports {
		if p.iface.Up != p.up {
			if p.up = p.iface.Up; !p.up {
				if p.state == lkOperative {
					p.note(now, false, "the link went down")
				}
				e.end(name, p, "the link went down")
			} else {
				p.heard, p.bad = now, 0
				p.mon, p.sec = [4]lkMonitorState{{events: p.mon[0].events}, {events: p.mon[1].events}, {events: p.mon[2].events}, {events: p.mon[3].events}}, time.Time{}
			}
		}
		if !p.up {
			continue
		}
		if p.peer != nil && now.Sub(p.heard) >= time.Duration(orInt(p.conf.Timeout, 5))*time.Second {
			if p.state == lkOperative {
				p.note(now, false, "the other end fell silent")
				callHome.note(chPoint{Group: "interface", Object: name, Interface: name, Severity: sevWarning, Text: "link OAM: the other end fell silent"})
			}
			e.end(name, p, "the other end fell silent")
		}
		e.step(name, p, now)
		if p.loop == lkClosed && !p.asked.IsZero() && now.Sub(p.asked) >= time.Duration(orInt(p.conf.LoopbackTimeout, 2))*time.Second {
			p.asked = time.Time{}
			p.note(now, false, "the other end did not go into loopback")
			e.emit(name, p, &lkPDU{Code: lkCodeLoopback, Command: lkLoopDisable})
			e.setLoop(name, p, lkOpen, "the other end did not answer")
		}
		if p.loop != lkOpen { // the classifiers open the port when nobody says this any more
			if err := e.h.Loop(name, p.loop); err != nil {
				slog.Debug("link oam", "proto", "oam", "if", name, "err", err)
			}
		}
		e.monitor(name, p, now)
		if len(p.repeat) > 0 && p.state == lkOperative {
			if d := p.repeat[0]; e.emit(name, p, &d) {
				p.repeat = p.repeat[1:]
			}
		}
		if p.mayTalk() && !now.Before(p.next) {
			e.sendInfo(name, p, now)
		}
	}
}

// monitor compares the counters of the port with the thresholds, once a second.
func (e *lkEngine) monitor(name string, p *lkPort, now time.Time) {
	if p.conf.NoMonitor || !p.sec.IsZero() && now.Sub(p.sec) < time.Second {
		return
	}
	c, ok := e.h.Counters(name)
	if !ok {
		return
	}
	second := !p.sec.IsZero() && c.Errors > p.secErr
	p.sec, p.secErr = now, c.Errors
	var evs []lkEvent
	high := ""
	for i, m := range lkMonitors {
		s, conf := &p.mon[i], p.conf.monitor(i)
		if s.start.IsZero() || c.Frames < s.base.Frames || c.Errors < s.base.Errors || c.CRC < s.base.CRC { // new, or the driver began again
			s.start, s.base, s.seconds = now, c, 0
			continue
		}
		if second {
			s.seconds++
		}
		win := uint64(orInt(conf.Window, m.defWin))
		var n, total uint64
		wire := win
		if m.event == lkEvFramePeriod {
			if wire = win * 10000; c.Frames-s.base.Frames < wire {
				continue
			}
		} else if now.Sub(s.start) < time.Duration(win)*100*time.Millisecond {
			continue
		}
		switch m.name {
		case "frame-seconds":
			n = uint64(s.seconds)
		case "receive-crc":
			n, total = c.CRC-s.base.CRC, c.CRC
		default:
			n, total = c.Errors-s.base.Errors, c.Errors
		}
		s.start, s.base, s.seconds = now, c, 0
		low := uint64(orInt(conf.Low, m.defLow))
		over := conf.High > 0 && n >= uint64(conf.High)
		if n < low && !over {
			continue
		}
		s.events++
		text := fmt.Sprintf("%d %s in a window of %d x %s", n, m.counts, win, m.unit)
		p.note(now, false, "%s (threshold %d)", text, low)
		slog.Warn("link oam: errors on the link", "proto", "oam", "if", name, "event", text)
		callHome.note(chPoint{Group: "interface", Object: name, Interface: name, Severity: sevWarning, Text: "link OAM: " + text})
		if m.event != 0 {
			evs = append(evs, lkEvent{Type: m.event, Stamp: uint16(now.Sub(e.t0) / (100 * time.Millisecond)), Window: wire, Threshold: low, Errors: n, Total: max(total, n), Events: s.events})
		}
		if over && p.conf.HighDisable {
			high = text
		}
	}
	if len(evs) > 0 && p.state == lkOperative { // three times: the link loses frames
		p.seq++
		d := lkPDU{Code: lkCodeEvent, Seq: p.seq, Events: evs}
		if len(p.repeat) < 30 {
			p.repeat = append(p.repeat, d, d, d)
		}
	}
	if high != "" {
		if p.mayTalk() {
			p.bad |= lkCritical
			e.sendInfo(name, p, now)
		}
		e.h.Disable(name, errOAMMonitor, high)
	}
}
