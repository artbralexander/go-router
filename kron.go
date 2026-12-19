package main

// Command scheduler (docs/system.md#scheduled-commands), IOS kron:
//
//	kron policy-list BACKUP
//	 cli write memory
//	 cli archive config
//	kron occurrence NIGHTLY at 02:30 recurring
//	 policy-list BACKUP
//	kron occurrence HOURLY in 1:00 recurring       ! [[DD:]HH:]MM
//	kron occurrence ONCE at 23:00 sat oneshot
//
// An occurrence runs its policy lists' commands as one non-interactive CLI session on
// the router's own API socket: as root, privilege 15, the way "bgprouter cli -c" runs.
// Only exec commands are allowed (as on IOS, no "configure"); a command that asks a
// question gets no answer and stops. Every run is logged with its result, and "show kron
// schedule" shows the next run and the last result.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// KronConfig is the scheduler's configuration.
type KronConfig struct {
	PolicyLists []KronPolicyList `json:"policy_lists,omitempty"`
	Occurrences []KronOccurrence `json:"occurrences,omitempty"`
}

// KronPolicyList is "kron policy-list NAME" with its "cli" lines.
type KronPolicyList struct {
	Name     string   `json:"name"`
	Commands []string `json:"commands,omitempty"`
}

// KronOccurrence is "kron occurrence NAME in [[DD:]HH:]MM|at HH:MM [DAY] oneshot|recurring".
type KronOccurrence struct {
	Name        string   `json:"name"`
	In          int      `json:"in_minutes,omitempty"` // "in": the interval
	At          string   `json:"at,omitempty"`         // "at": HH:MM in the router's time zone
	Day         string   `json:"day,omitempty"`        // with at: mon..sun; empty: every day
	Recurring   bool     `json:"recurring,omitempty"`  // false: oneshot
	PolicyLists []string `json:"policy_lists,omitempty"`
}

var (
	kronNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)
	kronDays   = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
)

const (
	kronMaxCommands = 64
	kronRunTimeout  = 5 * time.Minute
	kronOutputMax   = 4096
)

func (k *KronConfig) validate() error {
	if k == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, p := range k.PolicyLists {
		if !kronNameRE.MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("kron policy-list %q: bad or repeated name", p.Name)
		}
		seen[p.Name] = true
		if len(p.Commands) > kronMaxCommands {
			return fmt.Errorf("kron policy-list %s: at most %d commands", p.Name, kronMaxCommands)
		}
		for _, c := range p.Commands {
			if err := kronCommandOK(c); err != nil {
				return fmt.Errorf("kron policy-list %s: %w", p.Name, err)
			}
		}
	}
	occ := map[string]bool{}
	for _, o := range k.Occurrences {
		if !kronNameRE.MatchString(o.Name) || occ[o.Name] {
			return fmt.Errorf("kron occurrence %q: bad or repeated name", o.Name)
		}
		occ[o.Name] = true
		switch {
		case o.In > 0 && o.At != "":
			return fmt.Errorf("kron occurrence %s: in or at, not both", o.Name)
		case o.In > 0:
			if o.In > 31*24*60 || o.Day != "" {
				return fmt.Errorf("kron occurrence %s: the interval is at most 31 days, without a day", o.Name)
			}
		case o.At != "":
			if _, _, err := kronClock(o.At); err != nil {
				return fmt.Errorf("kron occurrence %s: %w", o.Name, err)
			}
			if o.Day != "" && !slices.Contains(kronDays, o.Day) {
				return fmt.Errorf("kron occurrence %s: day must be one of %s", o.Name, strings.Join(kronDays, " "))
			}
		default:
			return fmt.Errorf("kron occurrence %s: needs \"in\" or \"at\"", o.Name)
		}
		if len(o.PolicyLists) == 0 {
			return fmt.Errorf("kron occurrence %s: no policy-list", o.Name)
		}
		for _, p := range o.PolicyLists {
			if !seen[p] {
				return fmt.Errorf("kron occurrence %s: policy-list %s is not defined", o.Name, p)
			}
		}
	}
	return nil
}

// kronCommandOK allows exec commands only.
func kronCommandOK(c string) error {
	f := strings.Fields(strings.ToLower(c))
	if len(f) == 0 || len(c) > 512 || strings.ContainsAny(c, "\r\n\x00") {
		return fmt.Errorf("cli %q: one exec command per line", c)
	}
	if strings.HasPrefix("configure", f[0]) && len(f[0]) >= 4 || f[0] == "conf" {
		return errors.New("cli: configuration commands are not allowed in a policy list (exec commands only)")
	}
	return nil
}

// kronClock parses HH:MM.
func kronClock(s string) (h, m int, err error) {
	hs, ms, ok := strings.Cut(s, ":")
	h, e1 := strconv.Atoi(hs)
	m, e2 := strconv.Atoi(ms)
	if !ok || e1 != nil || e2 != nil || h < 0 || h > 23 || m < 0 || m > 59 || len(ms) != 2 {
		return 0, 0, fmt.Errorf("at %q: must be HH:MM", s)
	}
	return h, m, nil
}

// parseKronIn parses [[DD:]HH:]MM into minutes.
func parseKronIn(s string) (int, error) {
	parts := strings.Split(s, ":")
	if len(parts) > 3 {
		return 0, fmt.Errorf("in %q: must be [[DD:]HH:]MM", s)
	}
	mult := []int{1, 60, 24 * 60}
	total := 0
	for i := range parts {
		v, err := strconv.Atoi(parts[len(parts)-1-i])
		if err != nil || v < 0 {
			return 0, fmt.Errorf("in %q: must be [[DD:]HH:]MM", s)
		}
		total += v * mult[i]
	}
	if total == 0 {
		return 0, fmt.Errorf("in %q: must be at least a minute", s)
	}
	return total, nil
}

// kronInText renders minutes as IOS does: MM, HH:MM or DD:HH:MM.
func kronInText(min int) string {
	d, h, m := min/(24*60), min/60%24, min%60
	switch {
	case d > 0:
		return fmt.Sprintf("%d:%02d:%02d", d, h, m)
	case h > 0:
		return fmt.Sprintf("%d:%02d", h, m)
	}
	return strconv.Itoa(m)
}

// next is when an occurrence runs after now (from: when its timer started, for "in").
func (o KronOccurrence) next(now, from time.Time, loc *time.Location) time.Time {
	if o.In > 0 {
		iv := time.Duration(o.In) * time.Minute
		t := from.Add(iv)
		for !t.After(now) {
			t = t.Add(iv)
		}
		return t
	}
	h, m, _ := kronClock(o.At)
	n := now.In(loc)
	t := time.Date(n.Year(), n.Month(), n.Day(), h, m, 0, 0, loc)
	for !t.After(now) || (o.Day != "" && kronDays[t.Weekday()] != o.Day) {
		t = time.Date(t.Year(), t.Month(), t.Day()+1, h, m, 0, 0, loc)
	}
	return t
}

// KronStatus is "show kron schedule" for one occurrence.
type KronStatus struct {
	Name       string    `json:"name"`
	Schedule   string    `json:"schedule"`
	Next       time.Time `json:"next,omitzero"`
	Done       bool      `json:"done,omitempty"` // a oneshot that ran
	Runs       uint64    `json:"runs"`
	Failures   uint64    `json:"failures"`
	LastRun    time.Time `json:"last_run,omitzero"`
	LastResult string    `json:"last_result,omitempty"`
	LastOutput string    `json:"last_output,omitempty"`
}

// kronEngine runs the occurrences.
type kronEngine struct {
	mu   sync.Mutex
	occ  map[string]*kronTimer
	run  func(ctx context.Context, cmds []string) (string, error)
	now  func() time.Time
	wait func(d time.Duration) <-chan time.Time
}

type kronTimer struct {
	o      KronOccurrence
	cmds   []string
	cancel context.CancelFunc
	st     KronStatus
}

var kron = &kronEngine{occ: map[string]*kronTimer{}, now: time.Now, wait: time.After}

// kronCmds are an occurrence's commands, in policy-list order.
func kronCmds(k *KronConfig, o KronOccurrence) []string {
	var out []string
	for _, n := range o.PolicyLists {
		for _, p := range k.PolicyLists {
			if p.Name == n {
				out = append(out, p.Commands...)
			}
		}
	}
	return out
}

func (o KronOccurrence) schedule() string {
	kind := "oneshot"
	if o.Recurring {
		kind = "recurring"
	}
	if o.In > 0 {
		return "in " + kronInText(o.In) + " " + kind
	}
	s := "at " + o.At
	if o.Day != "" {
		s += " " + o.Day
	}
	return s + " " + kind
}

// configure starts, keeps or stops the occurrences; an unchanged one keeps its timer.
func (e *kronEngine) configure(k *KronConfig, run func(context.Context, []string) (string, error)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.run = run
	want := map[string]bool{}
	if k != nil {
		for _, o := range k.Occurrences {
			want[o.Name] = true
			cmds := kronCmds(k, o)
			if t := e.occ[o.Name]; t != nil {
				if slices.Equal(t.o.PolicyLists, o.PolicyLists) && t.o.In == o.In && t.o.At == o.At && t.o.Day == o.Day && t.o.Recurring == o.Recurring {
					t.cmds = cmds // a policy list's commands change in place
					continue
				}
				t.cancel()
			}
			e.startLocked(o, cmds)
		}
	}
	for n, t := range e.occ {
		if !want[n] {
			t.cancel()
			delete(e.occ, n)
		}
	}
}

func (e *kronEngine) startLocked(o KronOccurrence, cmds []string) {
	ctx, cancel := context.WithCancel(context.Background())
	t := &kronTimer{o: o, cmds: cmds, cancel: cancel, st: KronStatus{Name: o.Name, Schedule: o.schedule()}}
	e.occ[o.Name] = t
	from := e.now()
	go func() {
		for {
			next := o.next(e.now(), from, sysLocation())
			e.mu.Lock()
			t.st.Next = next
			e.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-e.wait(next.Sub(e.now())):
			}
			if ctx.Err() != nil {
				return
			}
			from = next
			e.fire(ctx, t)
			if !o.Recurring {
				e.mu.Lock()
				t.st.Done, t.st.Next = true, time.Time{}
				e.mu.Unlock()
				return
			}
		}
	}()
}

// fire runs an occurrence's commands once.
func (e *kronEngine) fire(ctx context.Context, t *kronTimer) {
	e.mu.Lock()
	cmds, run := slices.Clone(t.cmds), e.run
	e.mu.Unlock()
	rctx, cancel := context.WithTimeout(ctx, kronRunTimeout)
	defer cancel()
	slog.Info("kron: running occurrence", "occurrence", t.o.Name, "commands", len(cmds))
	out, err := run(rctx, cmds)
	if len(out) > kronOutputMax {
		out = out[len(out)-kronOutputMax:]
	}
	e.mu.Lock()
	t.st.Runs++
	t.st.LastRun, t.st.LastOutput = e.now(), out
	if err != nil {
		t.st.Failures++
		t.st.LastResult = "failed: " + err.Error()
	} else {
		t.st.LastResult = "ok"
	}
	e.mu.Unlock()
	if err != nil {
		slog.Warn("kron: occurrence failed", "occurrence", t.o.Name, "err", err, "output", lastLine(out))
	} else {
		slog.Info("kron: occurrence done", "occurrence", t.o.Name)
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func (e *kronEngine) status() []KronStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []KronStatus{}
	for _, t := range e.occ {
		out = append(out, t.st)
	}
	slices.SortFunc(out, func(a, b KronStatus) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// kronCLI runs commands with the router's own CLI on its API socket.
func kronCLI(api string) func(ctx context.Context, cmds []string) (string, error) {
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
		cmd.Env = append(os.Environ(), "BGPROUTER_API="+api, "USER=kron")
		out, err := cmd.CombinedOutput()
		if err == nil && strings.Contains(string(out), "\n% ") || strings.HasPrefix(string(out), "% ") {
			err = errors.New("a command reported an error")
		}
		return string(out), err
	}
}
