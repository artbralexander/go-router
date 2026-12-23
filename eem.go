package main

// Embedded event manager (docs/system.md#event-manager), IOS EEM applets:
//
//	event manager applet VRRP-MASTER
//	 description run the takeover script
//	 event syslog pattern "VRRP state.*group=1 .*state=master" occurs 1 period 60 maxrun 30
//	 action 1.0 syslog msg "became master: $_syslog_msg"
//	 action 2.0 cli command "clear ip nat translation *"
//	 action 3.0 script /config/scripts/master.sh
//
// An applet has one event: a log line matching a regular expression (IOS "event syslog
// pattern", against the router's own log lines as "show logging" prints them), a track
// object changing state ("event track N state up|down|any"), or none ("event none":
// run by hand with "event manager run NAME"). Its actions run in label order:
// "cli command" lines as one CLI session on the router's API socket (as root,
// privilege 15, configuration commands included, as on IOS), "syslog msg" writes a log
// line, "wait" pauses and "script" (an extension, VyOS's transition-script) runs a
// program with the event in its environment. An applet runs at most once at a time
// (events during a run are counted as skipped) and is cancelled after maxrun seconds
// (20 by default). Every run is logged and kept in "show event manager history events".

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EEMConfig is "event manager applet ..." (top-level "event_manager").
type EEMConfig struct {
	Applets []EEMApplet `json:"applets,omitempty"`
}

// EEMApplet is one applet.
type EEMApplet struct {
	Name        string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Event       *EEMEvent   `json:"event,omitempty"`
	Actions     []EEMAction `json:"actions,omitempty"`
}

// EEMEvent is the applet's trigger.
type EEMEvent struct {
	Type    string `json:"type"`              // syslog | track | ipsla | none
	Pattern string `json:"pattern,omitempty"` // syslog: regular expression
	Occurs  int    `json:"occurs,omitempty"`  // syslog: matches needed (default 1)
	Period  int    `json:"period,omitempty"`  // syslog: within seconds (0: any time)
	Track   int    `json:"track,omitempty"`   // track: object number
	State   string `json:"state,omitempty"`   // track: up | down | any
	SLA     int    `json:"ip_sla,omitempty"`  // ipsla: operation
	React   string `json:"react,omitempty"`   // ipsla: only this element ("": any)
	MaxRun  int    `json:"maxrun,omitempty"`  // seconds an applet may run (default 20)
}

// EEMAction is one action; they run in label order.
type EEMAction struct {
	Label string `json:"label"`
	Kind  string `json:"kind"` // cli | syslog | wait | script
	Arg   string `json:"arg"`  // the command, message, seconds or program and arguments
}

const (
	eemDefaultMaxRun = 20
	eemMaxActions    = 64
	eemHistory       = 32
	eemOutputMax     = 4096
)

var eemLabelRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

func (k *EEMConfig) validate() error {
	if k == nil {
		return nil
	}
	seen := map[string]bool{}
	for i := range k.Applets {
		a := &k.Applets[i]
		where := "event manager applet " + a.Name
		if !kronNameRE.MatchString(a.Name) {
			return fmt.Errorf("event manager applet %q: name of 1-32 letters, digits, '.', '_' or '-'", a.Name)
		}
		if seen[a.Name] {
			return fmt.Errorf("%s is configured twice", where)
		}
		seen[a.Name] = true
		if len(a.Description) > 240 {
			return fmt.Errorf("%s: description longer than 240 characters", where)
		}
		e := a.Event
		if e == nil {
			return fmt.Errorf("%s: no event (event syslog, event track, event ipsla or event none)", where)
		}
		switch e.Type {
		case "syslog":
			if e.Pattern == "" || strings.ContainsAny(e.Pattern, "\"\r\n") {
				return fmt.Errorf("%s: a syslog pattern of one line, without '\"'", where)
			}
			if _, err := regexp.Compile(e.Pattern); err != nil {
				return fmt.Errorf("%s: pattern: %w", where, err)
			}
			if e.Occurs < 0 || e.Occurs > 32000 || e.Period < 0 || e.Period > 4294967 {
				return fmt.Errorf("%s: occurs 1-32000, period 1-4294967 seconds", where)
			}
		case "track":
			if e.Track < 1 || e.Track > 1000 || (e.State != "up" && e.State != "down" && e.State != "any") {
				return fmt.Errorf("%s: event track 1-1000 state up|down|any", where)
			}
		case "ipsla":
			if _, ok := slaElements[e.React]; e.SLA < 1 || e.React != "" && !ok {
				return fmt.Errorf("%s: event ipsla operation-id N [reaction-type ELEMENT]", where)
			}
		case "none":
		default:
			return fmt.Errorf("%s: unknown event %q", where, e.Type)
		}
		if e.Type != "syslog" && (e.Pattern != "" || e.Occurs != 0 || e.Period != 0) || e.Type != "track" && (e.Track != 0 || e.State != "") ||
			e.Type != "ipsla" && (e.SLA != 0 || e.React != "") {
			return fmt.Errorf("%s: settings of another event type", where)
		}
		if e.MaxRun < 0 || e.MaxRun > 31536000 {
			return fmt.Errorf("%s: maxrun 1-31536000 seconds", where)
		}
		if len(a.Actions) > eemMaxActions {
			return fmt.Errorf("%s: at most %d actions", where, eemMaxActions)
		}
		labels := map[string]bool{}
		for _, ac := range a.Actions {
			if !eemLabelRE.MatchString(ac.Label) || len(ac.Label) > 16 {
				return fmt.Errorf("%s: action label %q: numbers separated by dots (1.0, 2, 10.5)", where, ac.Label)
			}
			if labels[ac.Label] {
				return fmt.Errorf("%s: action %s is configured twice", where, ac.Label)
			}
			labels[ac.Label] = true
			if ac.Arg == "" || len(ac.Arg) > 512 || strings.ContainsAny(ac.Arg, "\"\r\n\x00") {
				return fmt.Errorf("%s: action %s: one line of up to 512 characters, without '\"'", where, ac.Label)
			}
			switch ac.Kind {
			case "cli", "syslog":
			case "wait":
				if n, err := strconv.Atoi(ac.Arg); err != nil || n < 1 || n > 31536000 {
					return fmt.Errorf("%s: action %s wait: 1-31536000 seconds", where, ac.Label)
				}
			case "script":
				if p := strings.Fields(ac.Arg)[0]; !filepath.IsAbs(p) && !strings.HasPrefix(p, "/") {
					return fmt.Errorf("%s: action %s script: an absolute path", where, ac.Label)
				}
			default:
				return fmt.Errorf("%s: action %s: unknown action %q", where, ac.Label, ac.Kind)
			}
		}
	}
	return nil
}

// eemLabelLess orders labels by their numbers: 2.0 before 10.0 (IOS compares them as
// strings; numbers are what people mean).
func eemLabelCmp(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x - y
		}
	}
	return len(pa) - len(pb)
}

func (e *EEMEvent) maxRun() time.Duration {
	if e == nil || e.MaxRun == 0 {
		return eemDefaultMaxRun * time.Second
	}
	return time.Duration(e.MaxRun) * time.Second
}

// eemEventText is the event as the configuration spells it (without "event ").
func (e *EEMEvent) text() string {
	var s string
	switch e.Type {
	case "syslog":
		s = `syslog pattern "` + e.Pattern + `"`
		if e.Occurs != 0 {
			s += fmt.Sprintf(" occurs %d", e.Occurs)
		}
		if e.Period != 0 {
			s += fmt.Sprintf(" period %d", e.Period)
		}
	case "track":
		s = fmt.Sprintf("track %d state %s", e.Track, e.State)
	case "ipsla":
		s = fmt.Sprintf("ipsla operation-id %d", e.SLA)
		if e.React != "" {
			s += " reaction-type " + e.React
		}
	default:
		s = "none"
	}
	if e.MaxRun != 0 {
		s += fmt.Sprintf(" maxrun %d", e.MaxRun)
	}
	return s
}

// ---------------------------------------------------------------- engine

// EEMStatus is an applet in "show event manager policy registered".
type EEMStatus struct {
	Name       string    `json:"name"`
	Event      string    `json:"event"`
	Runs       int       `json:"runs"`
	Failures   int       `json:"failures"`
	Skipped    int       `json:"skipped"` // events while it was running
	Running    bool      `json:"running"`
	LastRun    time.Time `json:"last_run,omitzero"`
	LastResult string    `json:"last_result,omitempty"`
}

// EEMRun is a run in "show event manager history events".
type EEMRun struct {
	Time     time.Time `json:"time"`
	Applet   string    `json:"applet"`
	Trigger  string    `json:"trigger"` // what fired it
	Duration float64   `json:"duration_seconds"`
	Result   string    `json:"result"`
	Output   string    `json:"output,omitempty"`
}

type eemApplet struct {
	a       EEMApplet
	re      *regexp.Regexp
	hits    []time.Time // syslog matches within the period
	untrack func()
	st      EEMStatus
}

type eemEngine struct {
	mu      sync.Mutex
	applets map[string]*eemApplet
	hist    []EEMRun
	cli     func(ctx context.Context, cmds []string) (string, error)
	exec    func(ctx context.Context, argv []string, env []string) (string, error)
	sub     func(id int, who string, cb func(up bool)) func()
	now     func() time.Time
	lines   chan string
	stop    chan struct{}
	wg      sync.WaitGroup
}

var eem = &eemEngine{applets: map[string]*eemApplet{}, now: time.Now, exec: eemExec}

// eemTap receives every log line the hub writes (syslog.go); nil while no applet
// watches the log.
var eemTap atomic.Pointer[func(line string)]

// eemSelf marks the engine's own log lines, which never trigger an applet.
const eemSelf = "eem:"

// configure applies the applets; unchanged ones keep their state and counters.
func (e *eemEngine) configure(k *EEMConfig, cli func(context.Context, []string) (string, error), sub func(int, string, func(bool)) func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cli, e.sub = cli, sub
	want := map[string]bool{}
	syslog := false
	if k != nil {
		for _, a := range k.Applets {
			want[a.Name] = true
			cur := e.applets[a.Name]
			if cur != nil && eemSameEvent(cur.a.Event, a.Event) {
				cur.a = a // actions and description change in place
				cur.st.Event = a.Event.text()
			} else {
				if cur != nil && cur.untrack != nil {
					cur.untrack()
				}
				cur = &eemApplet{a: a, st: EEMStatus{Name: a.Name, Event: a.Event.text()}}
				if a.Event.Type == "syslog" {
					cur.re = regexp.MustCompile(a.Event.Pattern)
				}
				if a.Event.Type == "track" && sub != nil {
					name, state := a.Name, a.Event.State
					cur.untrack = sub(a.Event.Track, "eem "+name, func(up bool) {
						if state == "any" || up == (state == "up") {
							e.trigger(name, fmt.Sprintf("track %d %s", a.Event.Track, map[bool]string{true: "up", false: "down"}[up]),
								map[string]string{"_event_type": "track", "_track_number": strconv.Itoa(a.Event.Track), "_track_state": map[bool]string{true: "up", false: "down"}[up]})
						}
					})
				}
				e.applets[a.Name] = cur
			}
			if a.Event.Type == "syslog" {
				syslog = true
			}
		}
	}
	for n, a := range e.applets {
		if !want[n] {
			if a.untrack != nil {
				a.untrack()
			}
			delete(e.applets, n)
		}
	}
	// the log watcher runs while an applet watches the log
	switch {
	case syslog && e.stop == nil:
		e.lines, e.stop = make(chan string, 256), make(chan struct{})
		lines, stop := e.lines, e.stop
		f := func(line string) {
			select {
			case lines <- line:
			default: // never block the logger; a burst beyond the queue is not matched
			}
		}
		eemTap.Store(&f)
		e.wg.Add(1)
		go e.watch(lines, stop)
	case !syslog && e.stop != nil:
		eemTap.Store(nil)
		close(e.stop)
		e.stop = nil
	}
}

func eemSameEvent(a, b *EEMEvent) bool {
	return a != nil && b != nil && *a == *b
}

// watch matches log lines against the syslog applets.
func (e *eemEngine) watch(lines chan string, stop chan struct{}) {
	defer e.wg.Done()
	for {
		select {
		case <-stop:
			return
		case l := <-lines:
			e.match(l)
		}
	}
}

// eemLineMsg is a log line without its time and level: what a pattern sees.
func eemLineMsg(line string) string {
	for _, p := range []string{"time=", "level="} {
		if strings.HasPrefix(line, p) {
			if i := strings.IndexByte(line, ' '); i > 0 {
				line = line[i+1:]
			}
		}
	}
	return line
}

func (e *eemEngine) match(line string) {
	msg := eemLineMsg(line)
	if strings.HasPrefix(msg, `msg="`+eemSelf) || strings.HasPrefix(msg, "msg="+eemSelf) {
		return
	}
	now := e.now()
	var fire []string
	e.mu.Lock()
	for name, a := range e.applets {
		if a.re == nil || !a.re.MatchString(msg) {
			continue
		}
		ev := a.a.Event
		if ev.Period > 0 {
			cut := now.Add(-time.Duration(ev.Period) * time.Second)
			a.hits = slices.DeleteFunc(a.hits, func(t time.Time) bool { return t.Before(cut) })
		}
		a.hits = append(a.hits, now)
		if len(a.hits) >= max(ev.Occurs, 1) {
			a.hits = nil
			fire = append(fire, name)
		}
	}
	e.mu.Unlock()
	slices.Sort(fire)
	for _, n := range fire {
		e.trigger(n, "syslog: "+msg, map[string]string{"_event_type": "syslog", "_syslog_msg": msg})
	}
}

// trigger runs an applet in the background unless it is running.
func (e *eemEngine) trigger(name, why string, vars map[string]string) bool {
	e.mu.Lock()
	a := e.applets[name]
	if a == nil {
		e.mu.Unlock()
		return false
	}
	if a.st.Running {
		a.st.Skipped++
		e.mu.Unlock()
		slog.Info(eemSelf+" applet still running, event skipped", "applet", name)
		return false
	}
	a.st.Running = true
	ap, cli, run := a.a, e.cli, e.exec
	e.mu.Unlock()
	go e.run(ap, why, vars, cli, run)
	return true
}

// slaReaction runs the applets that wait for a reaction of an IP SLA operation.
func (e *eemEngine) slaReaction(ev SLAReactEvent) {
	var fire []string
	e.mu.Lock()
	for name, a := range e.applets {
		if x := a.a.Event; x.Type == "ipsla" && x.SLA == ev.SLA && (x.React == "" || x.React == ev.Element) {
			fire = append(fire, name)
		}
	}
	e.mu.Unlock()
	slices.Sort(fire)
	for _, n := range fire {
		e.trigger(n, ev.text(), map[string]string{"_event_type": "ipsla", "_ipsla_oper_id": strconv.Itoa(ev.SLA), "_ipsla_react_type": ev.Element,
			"_ipsla_condition": ev.state(), "_ipsla_measured_value": strconv.Itoa(ev.Value), "_ipsla_dest_ip_address": ev.Target,
			"_ipsla_group_name": ev.Tag, "_ipsla_threshold_rising": strconv.Itoa(ev.Upper), "_ipsla_threshold_falling": strconv.Itoa(ev.Lower)})
	}
}

// eemExpand replaces $_name with the event's variables (IOS's built-ins).
func eemExpand(s string, vars map[string]string) string {
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return len(b) - len(a) }) // $_track_number before $_track
	for _, k := range keys {
		s = strings.ReplaceAll(s, "$"+k, vars[k])
	}
	return s
}

func (e *eemEngine) run(a EEMApplet, why string, vars map[string]string, cli func(context.Context, []string) (string, error),
	run func(context.Context, []string, []string) (string, error)) {
	start := e.now()
	vars["_event_pub_time"] = start.Format(time.RFC3339)
	ctx, cancel := context.WithTimeout(context.Background(), a.Event.maxRun())
	defer cancel()
	slog.Info(eemSelf+" running applet", "applet", a.Name, "event", why)
	acts := slices.Clone(a.Actions)
	slices.SortStableFunc(acts, func(x, y EEMAction) int { return eemLabelCmp(x.Label, y.Label) })
	var out strings.Builder
	var err error
	var batch []string // consecutive cli actions: one session
	flush := func() {
		if len(batch) == 0 || err != nil {
			batch = nil
			return
		}
		if cli == nil {
			err = errors.New("no CLI")
		} else {
			var o string
			o, err = cli(ctx, batch)
			out.WriteString(o)
		}
		batch = nil
	}
	for _, ac := range acts {
		if err != nil {
			break
		}
		arg := eemExpand(ac.Arg, vars)
		if ac.Kind != "cli" {
			flush()
			if err != nil {
				break
			}
		}
		switch ac.Kind {
		case "cli":
			batch = append(batch, arg)
		case "syslog":
			slog.Info("EEM applet "+a.Name+": "+arg, "applet", a.Name) // a pattern may match it, as on IOS
		case "wait":
			n, _ := strconv.Atoi(arg)
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-time.After(time.Duration(n) * time.Second):
			}
		case "script":
			env := []string{"EEM_APPLET=" + a.Name}
			for k, v := range vars {
				env = append(env, "EEM"+strings.ToUpper(k)+"="+v)
			}
			slices.Sort(env)
			var o string
			o, err = run(ctx, strings.Fields(arg), env)
			out.WriteString(o)
		}
	}
	flush()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("cancelled after maxrun %s", a.Event.maxRun())
	}
	o := out.String()
	if len(o) > eemOutputMax {
		o = o[len(o)-eemOutputMax:]
	}
	res := "ok"
	if err != nil {
		res = "failed: " + err.Error()
		slog.Warn(eemSelf+" applet failed", "applet", a.Name, "err", err, "output", lastLine(o))
	} else {
		slog.Info(eemSelf+" applet done", "applet", a.Name)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hist = append(e.hist, EEMRun{Time: start, Applet: a.Name, Trigger: why, Duration: e.now().Sub(start).Seconds(), Result: res, Output: o})
	if len(e.hist) > eemHistory {
		e.hist = e.hist[len(e.hist)-eemHistory:]
	}
	if ap := e.applets[a.Name]; ap != nil {
		ap.st.Running = false
		ap.st.Runs++
		ap.st.LastRun, ap.st.LastResult = start, res
		if err != nil {
			ap.st.Failures++
		}
	}
}

// eemExec runs a script action: as the router (root), output kept, cancelled at maxrun.
func eemExec(ctx context.Context, argv, env []string) (string, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), env...)
	cmd.WaitDelay = 2 * time.Second // a child holding the output open does not hang the run
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runByHand is "event manager run NAME".
func (e *eemEngine) runByHand(name string) error {
	e.mu.Lock()
	a := e.applets[name]
	e.mu.Unlock()
	if a == nil {
		return fmt.Errorf("applet %s is not configured", name)
	}
	if a.a.Event.Type != "none" {
		return fmt.Errorf("applet %s has an event of its own (event %s); only applets with event none run by hand", name, a.a.Event.Type)
	}
	if !e.trigger(name, "event manager run", map[string]string{"_event_type": "none"}) {
		return fmt.Errorf("applet %s is running", name)
	}
	return nil
}

func (e *eemEngine) status() []EEMStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []EEMStatus{}
	for _, a := range e.applets {
		out = append(out, a.st)
	}
	slices.SortFunc(out, func(a, b EEMStatus) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (e *eemEngine) history() []EEMRun {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]EEMRun{}, e.hist...)
}

// cliRunAs runs commands with the router's own CLI on its API socket, as kron does,
// with USER set to who (the log names it).
func cliRunAs(api, who string) func(ctx context.Context, cmds []string) (string, error) {
	return func(ctx context.Context, cmds []string) (string, error) {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		args := []string{"cli", "-a", api}
		for _, c := range cmds {
			args = append(args, "-c", c)
		}
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Env = append(os.Environ(), "BGPROUTER_API="+api, "USER="+who)
		out, err := cmd.CombinedOutput()
		if err == nil && eemCLIError(string(out)) {
			err = errors.New("a command reported an error")
		}
		return string(out), err
	}
}

// eemCLIError: a "% " line other than the reminder that the configuration is not saved.
func eemCLIError(out string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "% ") && !strings.Contains(l, "write memory") {
			return true
		}
	}
	return false
}
