package main

// Err-disabled ports (IOS "errdisable"). A feature that shuts a port down because of
// what it saw there (port security, storm control, UDLD, BPDU guard, port access control)
// does so through this registry, so that two causes on one port do not undo each other, "show interfaces status
// err-disabled" shows every such port, and "errdisable recovery" brings them back.
//
// A port comes up again when its last cause is gone: by the recovery timer, "clear
// errdisable interface", "shutdown" followed by "no shutdown", or because the feature is
// taken off the port.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	errPortSec = "psecure-violation"
	errStorm   = "storm-control"
	errUDLD    = "udld"
	errBPDU    = "bpduguard"
	errDot1x   = "security-violation"
	errCoA     = "coa-disable"
	// errOAMRemote and errOAMMonitor are in linkoam.go

	errDisDefaultInterval = 300
)

var errDisCauses = []struct{ name, help string }{
	{errPortSec, "Port security violation"},
	{errStorm, "Storm control threshold exceeded, with \"storm-control action shutdown\""},
	{errUDLD, "Unidirectional link found by UDLD"},
	{errBPDU, "BPDU received on a port with BPDU guard"},
	{errDot1x, "802.1X or MAB: more devices on the port than it admits"},
	{errCoA, "Port disabled by the RADIUS server (CoA disable-host-port)"},
	{errOAMRemote, "The other end of the link reported a failure (ethernet oam remote-failure)"},
	{errOAMMonitor, "Too many errors on the link (ethernet oam link-monitor high-threshold)"},
}

// ErrDisableConfig is "errdisable recovery ...".
type ErrDisableConfig struct {
	Recovery []string `json:"recovery,omitempty"` // causes that recover by themselves
	Interval int      `json:"interval,omitempty"` // seconds, default 300
}

func (e *ErrDisableConfig) validate() error {
	if e == nil {
		return nil
	}
	if e.Interval != 0 && (e.Interval < 30 || e.Interval > 86400) {
		return fmt.Errorf("errdisable recovery interval must be 30-86400 seconds")
	}
	for i, c := range e.Recovery {
		if !slices.ContainsFunc(errDisCauses, func(x struct{ name, help string }) bool { return x.name == c }) || slices.Contains(e.Recovery[:i], c) {
			return fmt.Errorf("errdisable recovery cause %q is unknown or there twice", c)
		}
	}
	return nil
}

// errDisable: whoever changes something here holds dot1xL2 first, which keeps the layer 2
// planner out. Its commands are made from the ports held down when it began, so an "up" of
// it could undo a shutdown, and a "down" a recovery. The planner only calls held.
type errDisable struct {
	mu       sync.Mutex
	link     func(iface string, up bool) error
	mayUp    func(iface string) bool // nil: always (see raise)
	now      func() time.Time
	after    func(d time.Duration, f func()) func() // returns how to cancel it
	cancel   func()
	interval time.Duration
	auto     map[string]bool
	ports    map[string]map[string]time.Time // port -> cause -> since
	told     map[string]func(iface string)   // cause -> the feature, when a port recovers
}

func newErrDisable(link func(string, bool) error) *errDisable {
	return &errDisable{link: link, now: time.Now, interval: errDisDefaultInterval * time.Second, auto: map[string]bool{},
		ports: map[string]map[string]time.Time{}, told: map[string]func(string){},
		after: func(d time.Duration, f func()) func() { t := time.AfterFunc(d, f); return func() { t.Stop() } }}
}

var errDisabled = newErrDisable(setLinkState)

func setLinkState(iface string, up bool) error {
	st := "down"
	if up {
		st = "up"
	}
	if out, err := exec.Command("ip", "link", "set", "dev", iface, st).CombinedOutput(); err != nil {
		return fmt.Errorf("ip link: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// onRecover names the feature behind a cause: f is called, with no lock held, when one
// of its ports recovers by the timer or a command.
func (e *errDisable) onRecover(cause string, f func(iface string)) {
	e.mu.Lock()
	e.told[cause] = f
	e.mu.Unlock()
}

// raise brings up a port that no cause holds down. A port that port access control has not
// closed yet stays down: that raises it itself (dot1x_ports.go).
func (e *errDisable) raise(iface string) error {
	dot1xL2.Lock()
	defer dot1xL2.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.up(iface)
}

func (e *errDisable) up(iface string) error {
	if len(e.ports[iface]) > 0 || e.mayUp != nil && !e.mayUp(iface) {
		return nil
	}
	return e.link(iface, true)
}

// disable shuts a port down for a cause.
func (e *errDisable) disable(iface, cause, why string) error {
	dot1xL2.Lock()
	defer dot1xL2.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ports[iface] == nil {
		e.ports[iface] = map[string]time.Time{}
	}
	if _, ok := e.ports[iface][cause]; !ok {
		e.ports[iface][cause] = e.now()
		slog.Warn("port err-disabled", "interface", iface, "cause", cause, "reason", why)
		callHome.note(chPoint{Group: "interface", Object: iface, Interface: iface, Severity: sevError, Text: "err-disabled by " + cause + ": " + why})
	}
	e.arm()
	return e.link(iface, false)
}

// clear is the feature taking its cause back (it is no longer configured on the port).
func (e *errDisable) clear(iface, cause string) error {
	dot1xL2.Lock()
	defer dot1xL2.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.ports[iface]
	if _, ok := p[cause]; !ok {
		return nil
	}
	delete(p, cause)
	if len(p) > 0 {
		return nil
	}
	delete(e.ports, iface)
	return e.up(iface)
}

// has reports whether a cause holds a port down.
func (e *errDisable) has(iface, cause string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.ports[iface][cause]
	return ok
}

// held are the ports that must stay down.
func (e *errDisable) held() map[string]bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]bool{}
	for p := range e.ports {
		out[p] = true
	}
	return out
}

// recover ends the causes for which want says so. up is false for a port that was shut
// down by the configuration: "no shutdown" brings that one up.
func (e *errDisable) recover(iface string, up bool, how string, want func(cause string, since time.Time) bool) error {
	dot1xL2.Lock()
	e.mu.Lock()
	var told []func(string)
	ended := false
	for cause, since := range e.ports[iface] {
		if want(cause, since) {
			delete(e.ports[iface], cause)
			ended = true
			if f := e.told[cause]; f != nil {
				told = append(told, f)
			}
			slog.Info("port recovers from err-disable", "interface", iface, "cause", cause, "by", how)
		}
	}
	var err error
	if ended && len(e.ports[iface]) == 0 {
		delete(e.ports, iface)
		if up {
			err = e.up(iface)
		}
	}
	e.arm()
	e.mu.Unlock()
	dot1xL2.Unlock()
	for _, f := range told {
		f(iface)
	}
	return err
}

func (e *errDisable) due(cause string, since time.Time) (time.Time, bool) {
	return since.Add(e.interval), e.auto[cause]
}

// arm sets the timer for the next recovery.
func (e *errDisable) arm() {
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	var next time.Time
	for _, p := range e.ports {
		for cause, since := range p {
			if t, ok := e.due(cause, since); ok && (next.IsZero() || t.Before(next)) {
				next = t
			}
		}
	}
	if !next.IsZero() {
		e.cancel = e.after(max(next.Sub(e.now()), 0), e.expire)
	}
}

func (e *errDisable) expire() {
	now := e.now()
	for p := range e.held() {
		if err := e.recover(p, true, "errdisable recovery timer", func(cause string, since time.Time) bool {
			t, ok := e.due(cause, since)
			return ok && !t.After(now)
		}); err != nil {
			slog.Warn("err-disabled port does not come up", "interface", p, "err", err)
		}
	}
}

// configure takes the recovery settings, and forgets the causes of ports that are now
// administratively down.
func (e *errDisable) configure(conf *ErrDisableConfig, shutdown []string) {
	e.mu.Lock()
	e.interval, e.auto = errDisDefaultInterval*time.Second, map[string]bool{}
	if conf != nil {
		e.interval = time.Duration(orInt(conf.Interval, errDisDefaultInterval)) * time.Second
		for _, c := range conf.Recovery {
			e.auto[c] = true
		}
	}
	e.arm()
	e.mu.Unlock()
	for _, p := range shutdown {
		_ = e.recover(p, false, "shutdown", func(string, time.Time) bool { return true })
	}
}

// ErrDisableStatus is /api/errdisable.
type ErrDisableStatus struct {
	Interval int              `json:"interval"`
	Recovery []string         `json:"recovery"`
	Ports    []ErrDisablePort `json:"ports"`
}

type ErrDisablePort struct {
	Interface string `json:"interface"`
	Cause     string `json:"cause"`
	Since     string `json:"since"`
	Recovers  int    `json:"recovers_in,omitempty"` // seconds, 0: not by itself
}

func (e *errDisable) status() ErrDisableStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := ErrDisableStatus{Interval: int(e.interval / time.Second), Recovery: []string{}, Ports: []ErrDisablePort{}}
	for _, c := range errDisCauses {
		if e.auto[c.name] {
			st.Recovery = append(st.Recovery, c.name)
		}
	}
	for p, causes := range e.ports {
		for c, since := range causes {
			x := ErrDisablePort{Interface: p, Cause: c, Since: since.UTC().Format(time.RFC3339)}
			if t, ok := e.due(c, since); ok {
				x.Recovers = max(int(t.Sub(e.now())/time.Second), 1)
			}
			st.Ports = append(st.Ports, x)
		}
	}
	slices.SortFunc(st.Ports, func(a, b ErrDisablePort) int {
		return strings.Compare(a.Interface+" "+a.Cause, b.Interface+" "+b.Cause)
	})
	return st
}

func (r *Router) errDisableUnit() *unit {
	shut := func(c *Config) []string {
		var out []string
		for _, ic := range c.Interfaces {
			if ic.Shutdown {
				out = append(out, ic.Name)
			}
		}
		return out
	}
	// before the links unit: "shutdown" ends the err-disable, "no shutdown" then finds a
	// port that is only administratively down
	u := &unit{name: "errdisable", class: classUpdate,
		spec: func(c *Config) any {
			// always there, idle without configuration: "no shutdown" on the last port that
			// was shut is not a stop reported as disruptive
			return struct {
				C *ErrDisableConfig
				S []string
			}{c.ErrDisable, shut(c)}
		},
		start: func(c *Config) error { errDisabled.configure(c.ErrDisable, shut(c)); return nil },
		stop:  func() { errDisabled.configure(nil, nil) }}
	u.update = func(_, c *Config) error { return u.start(c) }
	return u
}

func registerErrDisableAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/errdisable", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(errDisabled.status())
	})
	mux.Handle("POST /api/errdisable/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		iface := req.URL.Query().Get("interface")
		if !errDisabled.held()[iface] {
			http.Error(w, iface+" is not err-disabled", http.StatusBadRequest)
			return
		}
		if err := errDisabled.recover(iface, true, "clear errdisable", func(string, time.Time) bool { return true }); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("\"ok\"\n"))
	}))
}

// ---------------------------------------------------------------- grammar and show

func errDisableGrammar() *cliNode {
	conf := func(b *iosB) *ErrDisableConfig {
		if b.c.ErrDisable == nil {
			b.c.ErrDisable = &ErrDisableConfig{}
		}
		return b.c.ErrDisable
	}
	add := func(b *iosB, cause string) {
		if e := conf(b); !slices.Contains(e.Recovery, cause) {
			e.Recovery = append(e.Recovery, cause)
		}
	}
	causes := []*cliNode{kw("all", "Every cause").set(func(b *iosB, _ []string) error {
		for _, c := range errDisCauses {
			add(b, c.name)
		}
		return nil
	}).many()}
	for _, c := range errDisCauses {
		causes = append(causes, kw(c.name, c.help).set(func(b *iosB, _ []string) error { add(b, c.name); return nil }).many())
	}
	return kw("errdisable", "Ports shut down by a protection feature",
		kw("recovery", "Bring such ports up again after a time",
			kw("cause", "For which cause", causes...),
			kw("interval", "Time a port stays down",
				param("<30-86400>", "Seconds (default 300)").set(func(b *iosB, t []string) error {
					e := conf(b)
					if e.Interval = atoi(t[3]); e.Interval == errDisDefaultInterval {
						e.Interval = 0
					}
					return nil
				}))))
}

func renderErrDisable(w func(depth int, f string, a ...any), sep func(), c *Config) {
	e := c.ErrDisable
	if e == nil {
		return
	}
	for _, x := range e.Recovery {
		w(0, "errdisable recovery cause %s", x)
	}
	if e.Interval != 0 {
		w(0, "errdisable recovery interval %d", e.Interval)
	}
	sep()
}

func errDisableShowNode() *cliNode {
	return kw("errdisable", "Err-disabled ports",
		kw("recovery", "Which causes recover by themselves, and when").do(func(c *cliCtx, _ []string) error {
			var st ErrDisableStatus
			if err := c.get("/api/errdisable", &st); err != nil {
				return err
			}
			w := c.out
			fmt.Fprintf(w, "%-29s%s\n%-29s%s\n", "ErrDisable Reason", "Timer Status", "-----------------", "--------------")
			for _, x := range errDisCauses {
				on := "Disabled"
				if slices.Contains(st.Recovery, x.name) {
					on = "Enabled"
				}
				fmt.Fprintf(w, "%-29s%s\n", x.name, on)
			}
			fmt.Fprintf(w, "\nTimer interval: %d seconds\n\nInterfaces that will be enabled at the next timeout:\n\n", st.Interval)
			any := false
			for _, p := range st.Ports {
				if p.Recovers == 0 {
					continue
				}
				if !any {
					fmt.Fprintf(w, "%-12s%-22s%s\n", "Interface", "Errdisable reason", "Time left(sec)")
					fmt.Fprintf(w, "%-12s%-22s%s\n", "---------", "-----------------", "--------------")
				}
				any = true
				fmt.Fprintf(w, "%-12s%-22s%d\n", p.Interface, p.Cause, p.Recovers)
			}
			return nil
		}))
}

func errDisableClearNode() *cliNode {
	return kw("errdisable", "Err-disabled ports",
		kw("interface", "Bring a port up again", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error {
			return c.post("/api/errdisable/clear?interface=" + a[0])
		})))
}

// showErrDisabledPorts is "show interfaces status err-disabled".
func (c *cliCtx) showErrDisabledPorts() error {
	var st ErrDisableStatus
	if err := c.get("/api/errdisable", &st); err != nil {
		return err
	}
	desc := c.ifaceDescriptions()
	w := c.tab()
	fmt.Fprintln(w, "Port\tName\tStatus\tReason\tSince")
	for _, p := range st.Ports {
		fmt.Fprintf(w, "%s\t%s\terr-disabled\t%s\t%s\n", p.Interface, desc[p.Interface], p.Cause, p.Since)
	}
	return w.Flush()
}
