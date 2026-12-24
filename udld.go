package main

import (
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"
)

// UniDirectional Link Detection (RFC 5171, IOS "udld"). See docs/switching.md. Each end of
// a link tells whom it hears. A neighbor that is heard and does not hear this port, or
// hears somebody else instead, means that the two fibres do not lead to the same place:
// the port is err-disabled, before spanning tree makes a loop of it. The engine is pure:
// snap.go gives it the ports, the messages and the time.

// UDLDConfig is "udld ..." and "udld port ..." of the interfaces.
type UDLDConfig struct {
	Mode     string            `json:"mode,omitempty"`     // for fibre ports: normal ("udld enable") or aggressive
	Interval int               `json:"interval,omitempty"` // "udld message time", default 15
	Ports    map[string]string `json:"ports,omitempty"`    // normal, aggressive or disable
}

const (
	udldNormal     = "normal"
	udldAggressive = "aggressive"
	udldOff        = "disable"

	udldDefInterval = 15
	udldMfast       = 7               // seconds, RFC 5171 7.1
	udldDetectTime  = 5 * time.Second // the detection phase
	udldLinkUpTrain = 5               // probes a second apart after link up
	udldFastProbes  = 4               // probes at Mfast after a detection
	udldHoldRatio   = 3               // holdtime / message interval
	udldRetries     = 8               // aggressive mode's last attempts, a second apart
	udldMaxNbrs     = 32
	udldSure        = 8 * time.Second // how long a neighbor must fail to hear us
	udldSureMsgs    = 3               // and in how many messages
)

func (u *UDLDConfig) validate() error {
	if u == nil {
		return nil
	}
	if u.Mode != "" && u.Mode != udldNormal && u.Mode != udldAggressive {
		return fmt.Errorf("udld: unknown mode %q", u.Mode)
	}
	if u.Interval < 0 || u.Interval > 90 {
		return fmt.Errorf("udld message time must be 1-90 seconds")
	}
	for p, m := range u.Ports {
		if m != udldNormal && m != udldAggressive && m != udldOff {
			return fmt.Errorf("interface %s: unknown UDLD mode %q", p, m)
		}
	}
	return nil
}

// mode is how UDLD runs on a port, "" for not at all. The global command is for fibre
// ports only, as on IOS: on copper, autonegotiation finds a broken pair by itself.
func (u *UDLDConfig) mode(port string, fibre bool) string {
	if u == nil {
		return ""
	}
	switch m := u.Ports[port]; m {
	case udldOff:
		return ""
	case "":
		if fibre {
			return u.Mode
		}
		return ""
	default:
		return m
	}
}

func (u *UDLDConfig) running() bool {
	if u == nil {
		return false
	}
	if u.Mode != "" {
		return true
	}
	for _, m := range u.Ports {
		if m != udldOff {
			return true
		}
	}
	return false
}

type udldPhase int

const (
	udldDown     udldPhase = iota
	udldLinkUp             // nobody heard yet: a train of probes
	udldDetect             // the echo train
	udldAdvert             // steady state
	udldLastTry            // aggressive mode, the neighbor fell silent
	udldDisabled           // the port is being shut down
)

const (
	udldUnknown      = "Unknown"
	udldBidir        = "Bidirectional"
	udldUndetermined = "Undetermined"
	udldUni          = "Unidirectional"
	udldLoop         = "Transmit-to-receive loop"
	udldMismatch     = "Neighbor mismatch"
)

type udldEngine struct {
	cfg     *Config
	device  string
	send    func(port string, pid uint16, payload []byte)
	disable func(port, why string)
	enable  func(port string)
	ports   map[string]*udldPort
	bad     uint64
}

type udldPort struct {
	iface snapIface
	mode  string
	phase udldPhase
	state string
	bidir bool // the link was found bidirectional since it came up
	next  time.Time
	left  int // probes left of a train
	seq   uint32
	ends  time.Time // of the detection
	start time.Time
	nbrs  map[UDLDID]*udldNbr
}

type udldNbr struct {
	m       *UDLDMsg
	expires time.Time
	heard   time.Time
	echoed  bool
	mute    int       // messages in a row that do not name this port
	muteAt  time.Time // the first of them
}

func newUDLDEngine(device string, send func(string, uint16, []byte), disable func(port, why string), enable func(port string)) *udldEngine {
	return &udldEngine{cfg: &Config{}, device: device, send: send, disable: disable, enable: enable, ports: map[string]*udldPort{}}
}

func (i UDLDID) clean() UDLDID {
	return UDLDID{wireText([]byte(i.Device)), wireText([]byte(i.Port))}
}

func (i UDLDID) text() string { c := i.clean(); return c.Device + " " + c.Port }

func (e *udldEngine) slow() int { return orInt(e.cfg.UDLD.Interval, udldDefInterval) }
func (e *udldEngine) fast() int { return min(udldMfast, e.slow()) }

// configure takes the configuration; a port that no longer runs UDLD tells its neighbors
// and, if UDLD had shut it down, comes up again.
func (e *udldEngine) configure(c *Config) {
	old := e.cfg
	e.cfg = c
	for name, p := range e.ports {
		m := c.UDLD.mode(name, p.iface.Fibre)
		if m == "" {
			e.cfg = old
			e.leave(p)
			e.cfg = c
			delete(e.ports, name)
			e.enable(name)
			continue
		}
		p.mode = m
	}
	if old.UDLD != nil {
		for name, m := range old.UDLD.Ports { // err-disabled and not in the table
			if m != udldOff && c.UDLD.mode(name, false) == "" && e.ports[name] == nil {
				e.enable(name)
			}
		}
	}
}

func (e *udldEngine) leave(p *udldPort) {
	if p.phase != udldDown && p.phase != udldDisabled {
		e.emit(p, udldFlush, 0)
	}
}

// stop tells every neighbor to forget this device: a port in aggressive mode would shut
// down when it falls silent.
func (e *udldEngine) stop() {
	for _, p := range e.ports {
		e.leave(p)
	}
}

func (e *udldEngine) setPorts(ifs map[string]snapIface, now time.Time) {
	for name := range e.ports {
		if _, ok := ifs[name]; !ok {
			delete(e.ports, name)
		}
	}
	for name, i := range ifs {
		p := e.ports[name]
		mode := e.cfg.UDLD.mode(name, i.Fibre)
		if mode == "" {
			if p != nil {
				e.leave(p)
				delete(e.ports, name)
				e.enable(name)
			}
			continue
		}
		if p == nil {
			p = &udldPort{nbrs: map[UDLDID]*udldNbr{}, state: udldUnknown}
			e.ports[name] = p
		}
		p.mode = mode
		flapped := i.Flaps != p.iface.Flaps
		p.iface = i
		switch {
		case !i.Up && p.phase == udldDisabled:
			p.phase = udldDown // the state still tells why
			clear(p.nbrs)
		case !i.Up && p.phase != udldDown:
			p.phase, p.state, p.bidir = udldDown, udldUnknown, false
			clear(p.nbrs)
		case i.Up && (p.phase == udldDown || flapped):
			p.phase, p.state, p.bidir = udldLinkUp, udldUnknown, false
			p.left, p.next, p.seq = udldLinkUpTrain, now, 0
			clear(p.nbrs)
		}
	}
}

func (e *udldEngine) id(p *udldPort) UDLDID { return UDLDID{e.device, p.iface.Name} }

func (e *udldEngine) emit(p *udldPort, op int, flags byte) {
	m := &UDLDMsg{Op: op, Flags: flags, ID: e.id(p), Timeout: int(udldDetectTime / time.Second), Name: orStr(e.cfg.Hostname, "bgprouter"), Interval: e.slow()}
	if p.phase != udldAdvert || p.left > 0 || p.state != udldBidir {
		m.Interval = e.fast()
	}
	if op != udldFlush {
		m.HasEcho = true
		for id := range p.nbrs {
			m.Echo = append(m.Echo, id)
		}
		slices.SortFunc(m.Echo, func(a, b UDLDID) int { return strings.Compare(a.Device+"\x00"+a.Port, b.Device+"\x00"+b.Port) })
	}
	p.seq++
	m.Seq = p.seq
	e.send(p.iface.Name, snapUDLD, m.Encode())
}

// detect starts the detection phase: an echo now and every second.
func (e *udldEngine) detect(p *udldPort, now time.Time) {
	p.phase, p.start, p.ends, p.seq = udldDetect, now, now.Add(udldDetectTime), 0
	for _, n := range p.nbrs {
		n.echoed = n.echoed && n.heard.Equal(now)
	}
	e.emit(p, udldEcho, 0)
	p.next = now.Add(time.Second)
}

func (e *udldEngine) receive(port string, b []byte, now time.Time) {
	p := e.ports[port]
	if p == nil || p.phase == udldDown || p.phase == udldDisabled {
		return
	}
	m, err := ParseUDLD(b)
	if err != nil {
		e.bad++
		return
	}
	me := e.id(p)
	if m.ID == me {
		e.fail(p, udldLoop, "it receives what it sends")
		return
	}
	if m.Op == udldFlush {
		if _, ok := p.nbrs[m.ID]; ok {
			delete(p.nbrs, m.ID)
			if len(p.nbrs) == 0 { // it left on purpose: that is no failure
				p.phase, p.state, p.bidir = udldAdvert, udldUnknown, false
				p.left, p.next = 0, now
			}
		}
		return
	}
	n := p.nbrs[m.ID]
	isNew := n == nil
	if isNew {
		if len(p.nbrs) >= udldMaxNbrs {
			return
		}
		n = &udldNbr{}
		p.nbrs[m.ID] = n
		slog.Info("UDLD neighbor", "proto", "udld", "if", port, "device", m.ID.text(), "name", m.Name)
	}
	n.m, n.heard = m, now
	n.expires = now.Add(time.Duration(orInt(m.Interval, udldDefInterval)*udldHoldRatio) * time.Second)
	if slices.Contains(m.Echo, me) {
		n.echoed, n.mute = true, 0
	} else {
		if n.mute == 0 {
			n.muteAt = now
		}
		n.mute++
		n.echoed = false
	}
	switch {
	case isNew, p.phase == udldLastTry, p.phase == udldLinkUp:
		e.detect(p, now)
	case p.phase == udldAdvert && (m.Flags&udldFlagRSY != 0 || !n.echoed):
		e.detect(p, now) // it starts over, or it lost us
	}
}

func (e *udldEngine) fail(p *udldPort, state, why string) {
	p.phase, p.state = udldDisabled, state
	slog.Warn("UDLD shuts the port down", "proto", "udld", "if", p.iface.Name, "state", state, "reason", why)
	e.disable(p.iface.Name, why)
}

func (e *udldEngine) tick(now time.Time) {
	for _, p := range e.ports {
		if p.phase == udldDown || p.phase == udldDisabled {
			continue
		}
		had := len(p.nbrs)
		for id, n := range p.nbrs {
			if !n.expires.After(now) {
				delete(p.nbrs, id)
			}
		}
		if had > 0 && len(p.nbrs) == 0 {
			e.lost(p, now)
		}
		if p.phase == udldDetect && !now.Before(p.ends) {
			e.determine(p, now)
		}
		if p.phase == udldDisabled || now.Before(p.next) {
			continue
		}
		second := now.Add(time.Second)
		switch p.phase {
		case udldDetect:
			e.emit(p, udldEcho, 0)
			p.next = second
		case udldLinkUp:
			e.emit(p, udldProbe, udldFlagRT|udldFlagRSY)
			p.next = second
			if p.left--; p.left <= 0 {
				p.phase, p.left = udldAdvert, 0
				p.next = now.Add(time.Duration(e.fast()) * time.Second)
			}
		case udldLastTry:
			if p.left == 0 {
				e.fail(p, udldUndetermined, "aggressive mode: the neighbor is silent")
				continue
			}
			e.emit(p, udldProbe, udldFlagRT|udldFlagRSY)
			p.left--
			p.next = second
		case udldAdvert:
			flags := byte(udldFlagRT)
			if len(p.nbrs) == 0 {
				flags |= udldFlagRSY
			}
			iv := e.fast()
			if p.state == udldBidir && p.left <= 0 {
				iv = e.slow()
			}
			e.emit(p, udldProbe, flags)
			p.left = max(p.left-1, 0)
			p.next = now.Add(time.Duration(iv) * time.Second)
		}
	}
}

// lost is called when the last neighbor's holdtime ran out.
func (e *udldEngine) lost(p *udldPort, now time.Time) {
	if p.mode == udldAggressive && p.bidir {
		p.phase, p.left, p.next, p.state = udldLastTry, udldRetries, now, udldUndetermined
		slog.Warn("UDLD: the neighbor is silent, trying to reach it", "proto", "udld", "if", p.iface.Name)
		return
	}
	if p.bidir { // normal mode only acts on what it was told
		slog.Warn("UDLD: the neighbor is silent", "proto", "udld", "if", p.iface.Name)
	}
	p.phase, p.left, p.next = udldAdvert, 0, now
	p.state = udldUndetermined
}

// determine ends a detection.
func (e *udldEngine) determine(p *udldPort, now time.Time) {
	echoed, again := false, false
	for _, n := range p.nbrs {
		echoed = echoed || n.echoed
	}
	for _, n := range p.nbrs {
		switch {
		case n.echoed:
		case n.mute >= udldSureMsgs && now.Sub(n.muteAt) >= udldSure:
			who := n.m.ID.text()
			if n.m.Name != "" {
				who = n.m.Name + " " + wireText([]byte(n.m.ID.Port))
			}
			if len(n.m.Echo) == 0 {
				e.fail(p, udldUni, who+" does not hear this port")
			} else {
				e.fail(p, udldMismatch, who+" hears "+n.m.Echo[0].text()+" instead of this port")
			}
			return
		case n.heard.Before(p.start) && echoed: // an entry of a device that is gone
		default:
			again = true
		}
	}
	if again {
		p.ends = now.Add(udldDetectTime)
		return
	}
	if !p.bidir || p.state != udldBidir {
		slog.Info("UDLD: link is bidirectional", "proto", "udld", "if", p.iface.Name)
	}
	p.phase, p.state, p.bidir = udldAdvert, udldBidir, true
	p.left, p.next, p.seq = udldFastProbes, now, 0
}

// UDLDStatus is /api/udld.
type UDLDStatus struct {
	Enabled bool       `json:"enabled"`
	Mode    string     `json:"mode,omitempty"`
	Device  string     `json:"device_id"`
	Message int        `json:"message_time"`
	Bad     uint64     `json:"bad"`
	Ports   []UDLDPort `json:"ports"`
}

type UDLDPort struct {
	Interface string         `json:"interface"`
	Mode      string         `json:"mode"`
	State     string         `json:"state"`
	Phase     string         `json:"phase"`
	Interval  int            `json:"message_interval"`
	Timeout   int            `json:"timeout_interval"`
	Note      string         `json:"note,omitempty"`
	Neighbors []UDLDNeighbor `json:"neighbors"`
}

type UDLDNeighbor struct {
	ID       UDLDID   `json:"id"`
	Name     string   `json:"name,omitempty"`
	State    string   `json:"state"`
	Expires  int      `json:"expires"` // seconds
	Interval int      `json:"message_interval"`
	Timeout  int      `json:"timeout_interval,omitempty"`
	Seq      uint32   `json:"sequence,omitempty"`
	Echo     []UDLDID `json:"echo"`
}

func (e *udldEngine) status(now time.Time) UDLDStatus {
	st := UDLDStatus{Device: e.device, Bad: e.bad, Ports: []UDLDPort{}, Enabled: e.cfg.UDLD.running()}
	if !st.Enabled {
		return st
	}
	st.Mode, st.Message = e.cfg.UDLD.Mode, e.slow()
	for name, p := range e.ports {
		x := UDLDPort{Interface: name, Mode: p.mode, State: p.state, Interval: e.fast(), Timeout: int(udldDetectTime / time.Second), Neighbors: []UDLDNeighbor{}}
		switch p.phase {
		case udldDown:
			x.Phase = "Link down"
			if p.state != udldUnknown {
				x.Phase = "Disabled port"
			}
		case udldLinkUp:
			x.Phase = "Link up"
		case udldDetect:
			x.Phase = "Detection"
		case udldLastTry:
			x.Phase = "Trying to reach a silent neighbor"
		case udldDisabled:
			x.Phase = "Disabled port"
		case udldAdvert:
			x.Phase = "Advertisement"
			switch {
			case len(p.nbrs) == 1:
				x.Phase += " - Single neighbor detected"
			case len(p.nbrs) > 1:
				x.Phase += " - Multiple neighbors detected"
			}
			if p.state == udldBidir && p.left == 0 {
				x.Interval = e.slow()
			}
		}
		for id, n := range p.nbrs {
			s := udldUnknown
			if n.echoed {
				s = udldBidir
			}
			y := UDLDNeighbor{ID: id.clean(), Name: n.m.Name, State: s, Expires: max(int(n.expires.Sub(now)/time.Second), 0), Interval: n.m.Interval, Timeout: n.m.Timeout, Seq: n.m.Seq, Echo: []UDLDID{}}
			for _, i := range n.m.Echo {
				y.Echo = append(y.Echo, i.clean())
			}
			x.Neighbors = append(x.Neighbors, y)
		}
		slices.SortFunc(x.Neighbors, func(a, b UDLDNeighbor) int {
			return strings.Compare(a.ID.Device+"\x00"+a.ID.Port, b.ID.Device+"\x00"+b.ID.Port)
		})
		st.Ports = append(st.Ports, x)
	}
	slices.SortFunc(st.Ports, func(a, b UDLDPort) int { return ifaceCmp(a.Interface, b.Interface) })
	return st
}

// ---------------------------------------------------------------- grammar

func (b *iosB) udld() *UDLDConfig {
	if b.c.UDLD == nil {
		b.c.UDLD = &UDLDConfig{}
	}
	return b.c.UDLD
}

func udldGrammar() *cliNode {
	mode := func(m string) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error { b.udld().Mode = m; return nil }
	}
	return kw("udld", "Unidirectional link detection",
		kw("enable", "Normal mode on every fibre port").set(mode(udldNormal)).key(1),
		kw("aggressive", "Aggressive mode on every fibre port: also shut a port down when its neighbor falls silent").set(mode(udldAggressive)).key(1),
		kw("message", "Set UDLD message parameters",
			kw("time", "Time between messages on links found bidirectional",
				param("<1-90>", "Seconds (default 15)").set(func(b *iosB, t []string) error { b.udld().Interval = atoi(t[3]); return nil }))))
}

func udldInterfaceGrammar() *cliNode {
	mode := func(m string) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error {
			u := b.udld()
			if u.Ports == nil {
				u.Ports = map[string]string{}
			}
			u.Ports[b.iface] = m
			return nil
		}
	}
	return kw("udld", "Unidirectional link detection",
		kw("port", "UDLD on this interface, whatever its medium",
			kw("aggressive", "Also shut the port down when its neighbor falls silent").set(mode(udldAggressive)).key(2),
			kw("disable", "No UDLD here, although it is enabled for fibre ports").set(mode(udldOff)).key(2)).set(mode(udldNormal)).key(2))
}

func renderUDLD(w func(depth int, f string, a ...any), sep func(), u *UDLDConfig) {
	if u == nil || u.Mode == "" && u.Interval == 0 {
		return
	}
	switch u.Mode {
	case udldNormal:
		w(0, "udld enable")
	case udldAggressive:
		w(0, "udld aggressive")
	}
	if u.Interval != 0 {
		w(0, "udld message time %d", u.Interval)
	}
	sep()
}

func udldInterfaceLines(c *Config, add func(ref, line string)) {
	if c.UDLD == nil {
		return
	}
	for _, p := range slices.Sorted(maps.Keys(c.UDLD.Ports)) {
		if m := c.UDLD.Ports[p]; m == udldNormal {
			add(p, "udld port")
		} else {
			add(p, "udld port "+m)
		}
	}
}

// ---------------------------------------------------------------- show

func udldShowNode() *cliNode {
	return kw("udld", "UDLD information",
		kw("neighbors", "Neighbors of every port").do(func(c *cliCtx, _ []string) error {
			st, err := c.udldStatus()
			if err != nil || !st.Enabled {
				return err
			}
			w := c.tab()
			fmt.Fprintln(w, "Port\tDevice Name\tDevice ID\tPort ID\tNeighbor State")
			for _, p := range st.Ports {
				for _, n := range p.Neighbors {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.Interface, n.Name, n.ID.Device, n.ID.Port, n.State)
				}
			}
			return w.Flush()
		}),
		interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showUDLD(a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.showUDLD("") })
}

func (c *cliCtx) udldStatus() (UDLDStatus, error) {
	var st UDLDStatus
	err := c.get("/api/udld", &st)
	if err == nil && !st.Enabled {
		fmt.Fprintln(c.out, "% UDLD is not enabled (configure: udld port, on an interface, or udld enable for fibre ports)")
	}
	return st, err
}

func (c *cliCtx) showUDLD(iface string) error {
	st, err := c.udldStatus()
	if err != nil || !st.Enabled {
		return err
	}
	w := c.out
	for _, p := range st.Ports {
		if iface != "" && p.Interface != iface {
			continue
		}
		mode := "Enabled"
		if p.Mode == udldAggressive {
			mode = "Enabled / in aggressive mode"
		}
		fmt.Fprintf(w, "\nInterface %s\n---\nPort enable administrative configuration setting: %s\nPort enable operational state: %s\n", p.Interface, mode, mode)
		fmt.Fprintf(w, "Current bidirectional state: %s\nCurrent operational state: %s\nMessage interval: %d\nTime out interval: %d\n", p.State, p.Phase, p.Interval, p.Timeout)
		if p.Note != "" {
			fmt.Fprintf(w, "Note: %s\n", p.Note)
		}
		if len(p.Neighbors) == 0 {
			fmt.Fprintln(w, "No neighbor cache information stored")
		}
		for i, n := range p.Neighbors {
			fmt.Fprintf(w, "\n    Entry %d\n    ---\n    Expiration time: %d\n    Current neighbor state: %s\n    Device ID: %s\n    Port ID: %s\n", i+1, n.Expires, n.State, n.ID.Device, n.ID.Port)
			for j, x := range n.Echo {
				fmt.Fprintf(w, "    Neighbor echo %d device: %s\n    Neighbor echo %d port: %s\n", j+1, x.Device, j+1, x.Port)
			}
			fmt.Fprintf(w, "    Message interval: %d\n    Time out interval: %d\n    CDP Device name: %s\n", n.Interval, n.Timeout, n.Name)
		}
	}
	return nil
}
