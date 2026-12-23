package main

// Storm control (IOS "storm-control"): a limit on the broadcast, multicast and unicast
// traffic a port accepts. See docs/switching.md. The program is in storm_bpf.go; the
// daemon turns percentages into rates as the link speed changes, and acts on storms.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// StormControlConf is one interface's "storm-control" lines.
type StormControlConf struct {
	Interface string      `json:"interface"`
	Broadcast *StormLevel `json:"broadcast,omitempty"`
	Multicast *StormLevel `json:"multicast,omitempty"`
	Unicast   *StormLevel `json:"unicast,omitempty"`
	Shutdown  bool        `json:"shutdown,omitempty"` // action shutdown: err-disable the port
	Trap      bool        `json:"trap,omitempty"`     // action trap: SNMP notification
}

// StormLevel is a rising and a falling threshold.
type StormLevel struct {
	Unit    string `json:"unit,omitempty"` // "" (percent of the link speed, in hundredths), bps or pps
	Rising  uint64 `json:"rising"`
	Falling uint64 `json:"falling"`
}

var stormKindNames = [stormKinds]string{"broadcast", "multicast", "unicast"}

func (s *StormControlConf) level(kind int) **StormLevel {
	return []**StormLevel{&s.Broadcast, &s.Multicast, &s.Unicast}[kind]
}

func (s *StormControlConf) active() bool {
	return s.Broadcast != nil || s.Multicast != nil || s.Unicast != nil
}

const stormMaxRate = 1_000_000_000_000

func (l *StormLevel) validate() error {
	limit := uint64(stormMaxRate)
	switch l.Unit {
	case "":
		limit = 10000
	case "bps", "pps":
	default:
		return fmt.Errorf("unknown unit %q", l.Unit)
	}
	if l.Rising > limit || l.Falling > l.Rising {
		return fmt.Errorf("the thresholds are at most 100 percent (or 1000g), and the falling one is not above the rising one")
	}
	return nil
}

func validateStorm(c *Config) error {
	seen := map[string]bool{}
	for i := range c.StormControl {
		s := &c.StormControl[i]
		if seen[s.Interface] {
			return fmt.Errorf("storm-control: interface %s twice", s.Interface)
		}
		seen[s.Interface] = true
		if err := validIfname(s.Interface); err != nil {
			return fmt.Errorf("storm-control: %w", err)
		}
		for k := range stormKinds {
			if l := *s.level(k); l != nil {
				if err := l.validate(); err != nil {
					return fmt.Errorf("storm-control %s %s: %w", s.Interface, stormKindNames[k], err)
				}
			}
		}
		if !s.active() {
			continue
		}
		if why := spanNotEthernet(c, s.Interface); why != "" || managedRE.MatchString(s.Interface) && !poIfRE.MatchString(s.Interface) {
			return fmt.Errorf("storm-control %s: needs a physical port or a port-channel", s.Interface)
		}
		if p := c.L2.port(s.Interface); p != nil && p.ChannelGroup != 0 {
			return fmt.Errorf("storm-control %s: the port is a member of port-channel %d; configure it there", s.Interface, p.ChannelGroup)
		}
	}
	return nil
}

// perSecond turns a level into frames or octets a second on a link of speed Mb/s.
func (l *StormLevel) perSecond(speed int) (rise, fall uint64, octets bool) {
	switch l.Unit {
	case "pps":
		return l.Rising, l.Falling, false
	case "bps":
		return l.Rising / 8, l.Falling / 8, true
	}
	if l.Rising == 10000 { // 100 percent is no limit
		return math.MaxUint64, math.MaxUint64, true
	}
	perHundredth := uint64(speed) * 1_000_000 / 8 / 10000
	return l.Rising * perHundredth, l.Falling * perHundredth, true
}

type stormEngine struct {
	mu      sync.Mutex
	open    func() (tcBackend, error)
	now     func() int64 // the clock of bpf_ktime_get_ns
	speed   func(port string) int
	err     string
	be      tcBackend
	confs   []StormControlConf
	ports   tcPorts
	have    map[string]string // map key -> thresholds written
	seen    map[string]uint64 // map key -> events acted on
	storm   map[string]bool   // map key -> reported and not over yet
	bad     map[string]error
	speeds  map[string]int
	disable func(iface, cause, why string) error
	enable  func(iface, cause string) error
	ticks   int
	stop    chan struct{}
	done    chan struct{}
}

func newStormEngine(open func() (tcBackend, error)) *stormEngine {
	e := &stormEngine{open: open, now: monotonicNS, speed: linkSpeed, disable: errDisabled.disable, enable: errDisabled.clear}
	e.reset()
	return e
}

func (e *stormEngine) reset() {
	e.confs, e.ports, e.err = nil, tcPorts{}, ""
	e.have, e.seen, e.storm, e.bad, e.speeds = map[string]string{}, map[string]uint64{}, map[string]bool{}, map[string]error{}, map[string]int{}
}

// linkSpeed is the port's speed in Mb/s, 0 when the driver does not tell.
func linkSpeed(port string) int {
	b, err := os.ReadFile("/sys/class/net/" + port + "/speed")
	if err != nil {
		return 0
	}
	return max(atoi(strings.TrimSpace(string(b))), 0)
}

func (e *stormEngine) configure(c *Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	// ports on which "action shutdown" is no longer configured come back up
	for i := range e.confs {
		old := &e.confs[i]
		if old.Shutdown && !slices.ContainsFunc(c.StormControl, func(s StormControlConf) bool {
			return s.Interface == old.Interface && s.Shutdown && s.active()
		}) {
			if err := e.enable(old.Interface, errStorm); err != nil {
				slog.Warn("storm control: the port does not come up", "interface", old.Interface, "err", err)
			}
		}
	}
	e.confs = slices.Clone(c.StormControl)
	if e.be == nil {
		be, err := e.open()
		if err == nil {
			if err = be.Load(stormMaps, stormProgs); err != nil {
				be.Close()
			}
		}
		if err != nil {
			e.err = err.Error()
			return err
		}
		e.be, e.err = be, ""
		be.Sweep(0, e.want())
	}
	return e.sync(true)
}

func (e *stormEngine) want() map[string]bool {
	out := map[string]bool{}
	for i := range e.confs {
		if e.confs[i].active() {
			out[e.confs[i].Interface] = true
		}
	}
	return out
}

// sync writes the thresholds and attaches the program.
func (e *stormEngine) sync(check bool) error {
	keys := map[string]bool{}
	var firstErr error
	for i := range e.confs {
		s := &e.confs[i]
		idx := e.be.Index(s.Interface)
		if idx == 0 || !s.active() {
			continue
		}
		speed := e.speed(s.Interface)
		if speed == 0 { // no link, or a virtual device
			speed = orInt(e.speeds[s.Interface], 1000)
		}
		e.speeds[s.Interface] = speed
		for k := range stormKinds {
			l := *s.level(k)
			if l == nil {
				continue
			}
			key := string(stormKey(idx, k))
			keys[key] = true
			rise, fall, octets := l.perSecond(speed)
			want := string(ne64(rise, fall)) + string(ne32(uint32(b2i(octets))))
			if e.have[key] == want {
				continue
			}
			v := make([]byte, smLen)
			if old := e.be.Get(0, []byte(key)); e.have[key] != "" && len(old) == smLen {
				copy(v, old) // the counters go on
			}
			copy(v, want)
			copy(v[smBlocked:], ne32(0))
			if err := e.be.Put(0, []byte(key), v); err != nil {
				firstErr = err
				continue
			}
			e.have[key] = want
		}
	}
	for key := range e.have {
		if !keys[key] {
			if err := e.be.Del(0, []byte(key)); err != nil {
				firstErr = err
			}
			delete(e.have, key)
			delete(e.seen, key)
			delete(e.storm, key)
		}
	}
	e.bad = e.ports.sync(e.be, e.want(), check)
	for p, err := range e.bad {
		if err != errNoIface {
			firstErr = fmt.Errorf("%s: %w", p, err)
		}
	}
	return firstErr
}

func ne64(vs ...uint64) []byte {
	var b []byte
	for _, v := range vs {
		b = append(b, ne32(uint32(v), uint32(v>>32))...)
	}
	return b
}

func (e *stormEngine) start() {
	e.stop, e.done = make(chan struct{}), make(chan struct{})
	go tcLoop(e.stop, e.done, e.tick)
}

// snmpStormHook sends the notification of "storm-control action trap".
var snmpStormHook atomic.Pointer[func(iface string, index, kind, status int)]

func (e *stormEngine) tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.be == nil {
		return
	}
	e.ticks++
	if err := e.sync(e.ticks%5 == 0); err != nil && err.Error() != e.err {
		e.err = err.Error()
		slog.Warn("storm control not fully in effect", "err", err)
	} else if err == nil {
		e.err = ""
	}
	now := uint64(e.now())
	for i := range e.confs {
		s := &e.confs[i]
		idx := e.be.Index(s.Interface)
		if idx == 0 {
			continue
		}
		for k := range stormKinds {
			key := string(stormKey(idx, k))
			v := e.be.Get(0, []byte(key))
			if len(v) != smLen || *s.level(k) == nil {
				continue
			}
			st := parseStormState(v)
			if e.storm[key] && !st.filtering(now) {
				delete(e.storm, key)
				slog.Info("storm over", "interface", s.Interface, "traffic", stormKindNames[k], "dropped", st.Drops)
			}
			if st.Events == e.seen[key] {
				continue
			}
			e.seen[key] = st.Events
			if e.storm[key] {
				continue // the same storm, on and off around the threshold
			}
			e.storm[key] = true
			slog.Warn("storm detected", "interface", s.Interface, "traffic", stormKindNames[k], "action", s.action())
			callHome.note(chPoint{Group: "interface", Object: s.Interface, Interface: s.Interface, Severity: sevWarning,
				Text: stormKindNames[k] + " storm: traffic above the storm-control level is dropped"})
			status := 3 // trafficTypeFiltered
			if s.Shutdown {
				status = 5
				if err := e.disable(s.Interface, errStorm, stormKindNames[k]+" traffic above the storm-control level"); err != nil {
					slog.Warn("storm control: cannot shut the port down", "interface", s.Interface, "err", err)
				}
			}
			if f := snmpStormHook.Load(); f != nil && s.Trap {
				(*f)(s.Interface, idx, k, status)
			}
		}
	}
}

func (s *StormControlConf) action() string {
	switch {
	case s.Shutdown && s.Trap:
		return "shutdown, trap"
	case s.Shutdown:
		return "shutdown"
	case s.Trap:
		return "trap"
	}
	return "none"
}

// shutdown leaves the program in force when the router is only restarting.
func (e *stormEngine) shutdown(restart bool) {
	if e.stop != nil {
		close(e.stop)
		<-e.done
		e.stop = nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.confs {
		if e.confs[i].Shutdown {
			_ = e.enable(e.confs[i].Interface, errStorm)
		}
	}
	if e.be != nil {
		if !restart {
			e.ports.sync(e.be, nil, false)
		}
		e.be.Close()
		e.be = nil
	}
	e.reset()
}

// StormStatus is one interface and kind of traffic in /api/storm-control.
type StormStatus struct {
	Interface string     `json:"interface"`
	Traffic   string     `json:"traffic"`
	Level     StormLevel `json:"level"`
	State     string     `json:"state"`   // forwarding, blocking, link down, err-disabled, not enforced
	Current   uint64     `json:"current"` // in the unit of the level, over the last second
	Action    string     `json:"action"`
	Dropped   uint64     `json:"dropped"`
	Storms    uint64     `json:"storms"`
	Speed     int        `json:"speed,omitempty"` // Mb/s that percentages refer to
	Error     string     `json:"error,omitempty"`
}

func (e *stormEngine) status() []StormStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []StormStatus{}
	now := uint64(e.now())
	for i := range e.confs {
		s := &e.confs[i]
		for k := range stormKinds {
			l := *s.level(k)
			if l == nil {
				continue
			}
			st := StormStatus{Interface: s.Interface, Traffic: stormKindNames[k], Level: *l, State: "forwarding", Action: s.action()}
			if l.Unit == "" {
				st.Speed = e.speeds[s.Interface]
			}
			switch err := e.bad[s.Interface]; {
			case e.be == nil:
				st.State, st.Error = "not enforced", e.err
			case err != nil:
				st.State, st.Error = "not enforced", err.Error()
			default:
				idx := e.be.Index(s.Interface)
				if v := e.be.Get(0, stormKey(idx, k)); len(v) == smLen {
					x := parseStormState(v)
					st.Dropped, st.Storms = x.Drops, x.Events
					cur := x.rate(now)
					switch l.Unit {
					case "bps":
						cur *= 8
					case "":
						cur = uint64(math.Round(float64(cur) * 8 * 10000 / (float64(max(st.Speed, 1)) * 1e6)))
					}
					st.Current = cur
					if x.filtering(now) {
						st.State = "blocking"
					}
				}
			}
			if errDisabled.has(s.Interface, errStorm) {
				st.State = "err-disabled"
			} else if st.State == "forwarding" && !(portSecKernel{}).carrier(s.Interface) {
				st.State = "link down"
			}
			out = append(out, st)
		}
	}
	slices.SortStableFunc(out, func(a, b StormStatus) int { return strings.Compare(a.Interface, b.Interface) })
	return out
}

// recovered is called when an err-disabled port comes back: a storm that still goes on
// is a new one.
func (e *stormEngine) recovered(iface string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.be == nil {
		return
	}
	for k := range stormKinds {
		key := stormKey(e.be.Index(iface), k)
		delete(e.storm, string(key))
		if v := e.be.Get(0, key); len(v) == smLen {
			copy(v[smBlocked:], ne32(0))
			copy(v[smCount:], ne64(0))
			_ = e.be.Put(0, key, v)
		}
	}
}

var stormRT = newStormEngine(openTCBackend)

func init() { errDisabled.onRecover(errStorm, stormRT.recovered) }

func (r *Router) stormUnit() *unit {
	configure := func(c *Config) {
		if err := stormRT.configure(c); err != nil {
			slog.Warn("storm control not in effect", "err", err)
		}
	}
	u := &unit{name: "storm-control", class: classUpdate, deps: []string{"layer2"},
		spec: func(c *Config) any {
			if len(c.StormControl) == 0 {
				return nil
			}
			return c.StormControl
		},
		start: func(c *Config) error {
			configure(c)
			stormRT.start()
			r.onStop("storm-control", func() { stormRT.shutdown(restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error { configure(c); return nil }
	return u
}

func registerStormAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/storm-control", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(stormRT.status())
	})
}

// stormVPPModes hands the ports to the kernel, whose classifier counts the frames.
func stormVPPModes(c *Config, set func(name, why string)) {
	for i := range c.StormControl {
		if c.StormControl[i].active() {
			set(c.StormControl[i].Interface, "storm-control")
		}
	}
}

// ---------------------------------------------------------------- levels as text

// parseStormLevel reads "50.00", or "10m" for bps and pps.
func parseStormLevel(unit, s string) (uint64, error) {
	bad := fmt.Errorf("bad level %q", s)
	if unit == "" {
		whole, frac, dot := strings.Cut(s, ".")
		if dot && (len(frac) == 0 || len(frac) > 2) || len(whole) == 0 || len(whole) > 3 {
			return 0, bad
		}
		v, err := strconv.ParseUint(whole+(frac + "00")[:2], 10, 32)
		if err != nil || v > 10000 {
			return 0, bad
		}
		return v, nil
	}
	mult := uint64(1)
	if n := len(s); n > 1 {
		if m := map[byte]uint64{'k': 1e3, 'm': 1e6, 'g': 1e9}[s[n-1]|0x20]; m != 0 {
			mult, s = m, s[:n-1]
		}
	}
	whole, frac, dot := strings.Cut(s, ".")
	if dot && (len(frac) == 0 || len(frac) > 9) {
		return 0, bad
	}
	v, err := strconv.ParseUint(whole, 10, 40)
	if err != nil || v > stormMaxRate/mult {
		return 0, bad
	}
	v *= mult
	if dot {
		f, err := strconv.ParseUint(frac, 10, 32)
		if err != nil {
			return 0, bad
		}
		for range frac {
			if mult%10 != 0 {
				return 0, bad // a fraction of a bit
			}
			mult /= 10
		}
		v += f * mult
	}
	if v > stormMaxRate {
		return 0, bad
	}
	return v, nil
}

func stormLevelText(unit string, v uint64) string {
	if unit == "" {
		return fmt.Sprintf("%d.%02d", v/100, v%100)
	}
	for _, m := range []struct {
		n uint64
		s string
	}{{1e9, "g"}, {1e6, "m"}, {1e3, "k"}} {
		if v != 0 && v%m.n == 0 {
			return strconv.FormatUint(v/m.n, 10) + m.s
		}
	}
	return strconv.FormatUint(v, 10)
}

// ---------------------------------------------------------------- grammar

func (b *iosB) storm() *StormControlConf {
	for i := range b.c.StormControl {
		if b.c.StormControl[i].Interface == b.iface {
			return &b.c.StormControl[i]
		}
	}
	b.c.StormControl = append(b.c.StormControl, StormControlConf{Interface: b.iface})
	return &b.c.StormControl[len(b.c.StormControl)-1]
}

func stormGrammar() *cliNode {
	level := func(kind int, unit string) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			at := 3
			if unit != "" {
				at = 4
			}
			hi, err := parseStormLevel(unit, t[at])
			lo := hi
			if err == nil && len(t) > at+1 {
				lo, err = parseStormLevel(unit, t[at+1])
			}
			if err != nil {
				return err
			}
			*b.storm().level(kind) = &StormLevel{Unit: unit, Rising: hi, Falling: lo}
			return nil
		}
	}
	thresholds := func(kind int, unit, form, help string) *cliNode {
		set := level(kind, unit)
		return param(form, "Rising threshold: "+help, param(form, "Falling threshold (default: the rising one)").set(set).key(3)).set(set).key(3)
	}
	traffic := func(kind int, help string) *cliNode {
		return kw(stormKindNames[kind], help, kw("level", "Traffic above this level is dropped",
			kw("bps", "In bits per second", thresholds(kind, "bps", "RATE[k|m|g]", "bits per second")),
			kw("pps", "In packets per second", thresholds(kind, "pps", "RATE[k|m|g]", "packets per second")),
			thresholds(kind, "", "PERCENT", "percent of the link speed")))
	}
	action := func(word, help string, f func(s *StormControlConf)) *cliNode {
		return kw(word, help).set(func(b *iosB, _ []string) error { f(b.storm()); return nil }).many()
	}
	return kw("storm-control", "Limit the broadcast, multicast or unicast traffic a port accepts",
		traffic(stormBroadcast, "Broadcast frames"),
		traffic(stormMulticast, "Multicast frames"),
		traffic(stormUnicast, "Unicast frames"),
		kw("action", "What to do when a storm is detected, besides dropping",
			action("shutdown", "Err-disable the port", func(s *StormControlConf) { s.Shutdown = true }),
			action("trap", "Send an SNMP notification", func(s *StormControlConf) { s.Trap = true })))
}

func stormInterfaceLines(c *Config, add func(ref, line string)) {
	for i := range c.StormControl {
		s := &c.StormControl[i]
		for k := range stormKinds {
			l := *s.level(k)
			if l == nil {
				continue
			}
			line := "storm-control " + stormKindNames[k] + " level "
			if l.Unit != "" {
				line += l.Unit + " "
			}
			line += stormLevelText(l.Unit, l.Rising)
			if l.Falling != l.Rising {
				line += " " + stormLevelText(l.Unit, l.Falling)
			}
			add(s.Interface, line)
		}
		if s.Shutdown {
			add(s.Interface, "storm-control action shutdown")
		}
		if s.Trap {
			add(s.Interface, "storm-control action trap")
		}
	}
}

// ---------------------------------------------------------------- show

func stormShowNode() *cliNode {
	show := func(kind string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			iface := ""
			if len(a) > 0 {
				iface = a[0]
			}
			return c.showStorm(iface, kind)
		}
	}
	kinds := func() []*cliNode {
		var out []*cliNode
		for _, k := range stormKindNames {
			out = append(out, kw(k, "Only "+k+" traffic").do(show(k)))
		}
		return out
	}
	return kw("storm-control", "Storm control levels and state",
		append(kinds(), interfaceParam("Interface name", kinds()...).do(show("")))...).do(show(""))
}

func (c *cliCtx) showStorm(iface, kind string) error {
	var st []StormStatus
	if err := c.get("/api/storm-control", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tFilter State\tUpper\tLower\tCurrent\tAction\tType\tDropped")
	fmt.Fprintln(w, "---------\t------------\t-----\t-----\t-------\t------\t----\t-------")
	errs := map[string]bool{}
	for _, s := range st {
		if iface != "" && s.Interface != iface || kind != "" && s.Traffic != kind {
			continue
		}
		text := func(v uint64) string {
			t := stormLevelText(s.Level.Unit, v)
			if s.Level.Unit == "" {
				return t + "%"
			}
			return t + " " + s.Level.Unit
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", s.Interface, psTitle(s.State), text(s.Level.Rising), text(s.Level.Falling), text(s.Current), s.Action, s.Traffic[:1], s.Dropped)
		if s.Error != "" {
			errs[s.Interface+": "+s.Error] = true
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for m := range errs {
		fmt.Fprintf(c.out, "%% Storm control is not enforced on %s\n", m)
	}
	return nil
}
