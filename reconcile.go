package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// ============================================================================
// Incremental configuration. The router is a list of units in dependency order,
// each owning one protocol instance, service or resource. Applying a
// configuration compares, unit by unit, the part of it the unit depends on:
//
//   - unchanged: the unit is not touched;
//   - newly wanted or no longer wanted: started or stopped;
//   - changed: updated in place if the unit can, restarted if it cannot;
//   - unchanged, but the system no longer matches it: resynchronised.
//
// Startup, configuration changes, rollback and shutdown all go through here.
// Stops run first, in reverse dependency order, then everything else forwards.
// If a step fails, the units are reconciled back to the previous configuration.
// ============================================================================

// Disruption classes, as documented in docs/reconfiguration.md.
const (
	classUpdate   = 1 // applied to the running instance
	classResource = 2 // one resource or service is restarted
	classProtocol = 3 // one protocol instance is restarted
	classFull     = 4 // the whole router restarts
)

type unit struct {
	name  string
	class int // what restarting it costs
	// spec is the part of a configuration the unit is built from; nil means the unit
	// is not configured.
	spec func(*Config) any
	// deps names units this one holds on to: when one of them is started, stopped or
	// restarted, this unit is restarted too. With resync set it is resynchronised
	// instead, also after a dependency was only updated.
	deps   []string
	resync bool
	start  func(*Config) error
	stop   func()
	// restart says why going from old to new needs a restart; "" means update can do it.
	restart func(old, new *Config) string
	update  func(old, new *Config) error
	// drift says how the system differs from what the unit set up for this
	// configuration ("": not at all); the unit is then resynchronised even though its
	// part of the configuration is unchanged.
	drift func(*Config) string
}

// A planned change to one unit.
type unitChange struct {
	Unit   string `json:"unit"`
	Action string `json:"action"` // start, stop, restart, update, resync
	Class  int    `json:"class"`
	Reason string `json:"reason"`
}

func (c unitChange) disruptive() bool { return c.Action == "stop" || c.Action == "restart" }

type reconciler struct {
	mu    sync.Mutex // one reconciliation at a time
	units func(old, new *Config) []*unit
	// running is the configuration each running unit was last given.
	running map[string]*Config
	// dirty units failed half way through an update and must be restarted.
	dirty map[string]bool
	// known keeps every running unit, so one whose configuration is gone can be stopped.
	known map[string]*unit
	order []string
	// check runs after a change to catch what start cannot report (a listener that
	// fails once its goroutine runs).
	check func(started []string) error
	// settle waits until the kernel has done what the units ordered (Router.flushFIBs): the
	// next step may remove the device a route leads to, or need one that a route leads to.
	settle func()
}

func (r *reconciler) settled() {
	if r.settle != nil {
		r.settle()
	}
	curAlarm.Load().progress() // a live upgrade on trial (live_alarm.go)
}

func newReconciler(units func(old, new *Config) []*unit) *reconciler {
	return &reconciler{units: units, running: map[string]*Config{}, dirty: map[string]bool{}, known: map[string]*unit{}}
}

func specJSON(u *unit, c *Config) (string, bool) {
	if c == nil {
		return "", false
	}
	v := u.spec(c)
	if v == nil {
		return "", false
	}
	if rv := reflect.ValueOf(v); (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Slice || rv.Kind() == reflect.Map) && rv.IsNil() {
		return "", false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err.Error(), true
	}
	return string(b), true
}

// changedPaths names the settings that differ between two marshalled specs.
func changedPaths(a, b string) string {
	var x, y any
	_ = json.Unmarshal([]byte(a), &x)
	_ = json.Unmarshal([]byte(b), &y)
	var out []string
	var walk func(path string, x, y any)
	walk = func(path string, x, y any) {
		if reflect.DeepEqual(x, y) {
			return
		}
		mx, okx := x.(map[string]any)
		my, oky := y.(map[string]any)
		if okx && oky {
			keys := map[string]bool{}
			for k := range mx {
				keys[k] = true
			}
			for k := range my {
				keys[k] = true
			}
			for k := range keys {
				walk(strings.TrimPrefix(path+"."+k, "."), mx[k], my[k])
			}
			return
		}
		if path == "" {
			path = "settings"
		}
		out = append(out, path)
	}
	walk("", x, y)
	slices.Sort(out)
	if len(out) > 6 {
		out = append(out[:6], fmt.Sprintf("and %d more", len(out)-6))
	}
	return strings.Join(out, ", ")
}

// merged lists the units of the target configuration plus running ones it no longer
// names, keeping dependency order.
func (r *reconciler) merged(target *Config) []*unit {
	var old *Config
	for _, c := range r.running {
		old = c
		break
	}
	units := r.units(old, target)
	have := map[string]bool{}
	for _, u := range units {
		have[u.name] = true
	}
	// a running unit the list no longer mentions goes where it was: after whatever
	// preceded it last time
	for i, name := range r.order {
		if have[name] || r.known[name] == nil {
			continue
		}
		at := 0
		for j := i - 1; j >= 0; j-- {
			if k := slices.IndexFunc(units, func(u *unit) bool { return u.name == r.order[j] }); k >= 0 {
				at = k + 1
				break
			}
		}
		gone := *r.known[name]
		gone.spec = func(*Config) any { return nil }
		units = slices.Insert(units, at, &gone)
		have[name] = true
	}
	return units
}

func (r *reconciler) planLocked(units []*unit, target *Config) []unitChange {
	var out []unitChange
	cycled := map[string]bool{}  // started, stopped or restarted
	touched := map[string]bool{} // those, and the ones updated in place
	for _, u := range units {
		cur := r.running[u.name]
		var was string
		if cur != nil {
			was, _ = specJSON(r.known[u.name], cur)
		}
		now, wanted := specJSON(u, target)
		// an update of a device can undo what a resynchronising unit set on it
		deps := cycled
		if u.resync {
			deps = touched
		}
		dep := ""
		for _, d := range u.deps {
			if deps[d] {
				dep = d
				break
			}
		}
		c := unitChange{Unit: u.name, Class: u.class}
		switch {
		case cur == nil && !wanted:
			continue
		case cur == nil:
			c.Action, c.Reason = "start", "configured"
		case !wanted:
			c.Action, c.Reason = "stop", "removed from the configuration"
		case r.dirty[u.name]:
			c.Action, c.Reason = "restart", "an earlier update failed"
		case dep != "" && u.resync:
			c.Action, c.Class, c.Reason = "resync", classUpdate, dep+" changed"
		case dep != "":
			c.Action, c.Reason = "restart", "depends on "+dep
		case was == now:
			why := ""
			if u.drift != nil {
				why = u.drift(target)
			}
			if why == "" {
				continue
			}
			c.Action, c.Class, c.Reason = "resync", classUpdate, why
		default:
			why := ""
			if u.restart != nil {
				why = u.restart(cur, target)
			} else if u.update == nil {
				why = "changed: " + changedPaths(was, now)
			}
			if why != "" {
				c.Action, c.Reason = "restart", why
			} else {
				c.Action, c.Class, c.Reason = "update", classUpdate, "changed: "+changedPaths(was, now)
			}
		}
		if c.Action == "start" || c.Action == "stop" || c.Action == "restart" {
			cycled[u.name] = true
		}
		touched[u.name] = true
		out = append(out, c)
	}
	return out
}

// plan reports what apply would do, without doing it.
func (r *reconciler) plan(target *Config) []unitChange {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.planLocked(r.merged(target), target)
}

// run makes the running units match target and reports what it changed. On an error
// some units have changed; the caller reconciles back.
func (r *reconciler) run(target *Config, log bool) ([]unitChange, error) {
	units := r.merged(target)
	changes := r.planLocked(units, target)
	action := map[string]unitChange{}
	for _, c := range changes {
		action[c.Unit] = c
		if log && c.disruptive() {
			slog.Warn("configuration change disrupts", "unit", c.Unit, "action", c.Action, "class", c.Class, "reason", c.Reason)
		} else if log {
			slog.Info("configuration change", "unit", c.Unit, "action", c.Action, "reason", c.Reason)
		}
	}
	if len(changes) > 0 {
		r.settled()
	}
	for i := len(units) - 1; i >= 0; i-- {
		u := units[i]
		if a := action[u.name].Action; a == "stop" || a == "restart" {
			if k := r.known[u.name]; k.stop != nil {
				k.stop()
				r.settled()
			}
			delete(r.running, u.name)
			delete(r.dirty, u.name)
			if a == "stop" {
				delete(r.known, u.name)
			}
		}
	}
	r.order = r.order[:0]
	for _, u := range units {
		r.order = append(r.order, u.name)
	}
	var started []string
	for _, u := range units {
		c := action[u.name]
		switch c.Action {
		case "start", "restart":
			if err := u.start(target); err != nil {
				// take back what the start did before it failed (listeners, goroutines,
				// kernel objects): the rollback starts the unit again from nothing
				if u.stop != nil {
					u.stop()
					r.settled()
				}
				return changes, fmt.Errorf("%s: %w", u.name, err)
			}
			r.settled()
			started = append(started, u.name)
		case "update", "resync":
			if u.update != nil {
				if err := u.update(r.running[u.name], target); err != nil {
					r.dirty[u.name] = true
					return changes, fmt.Errorf("%s: %w", u.name, err)
				}
				r.settled()
			}
		case "stop":
			continue
		default:
			if r.running[u.name] == nil {
				continue
			}
		}
		r.running[u.name], r.known[u.name] = target, u
	}
	if r.check != nil {
		if err := r.check(started); err != nil {
			return changes, err
		}
	}
	return changes, nil
}

// apply moves to target. If that fails, the units are put back to previous (nil at
// startup, which stops what was started) and the error says so.
func (r *reconciler) apply(previous, target *Config) ([]unitChange, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	changes, err := r.run(target, previous != nil)
	if err == nil {
		return changes, nil
	}
	if previous == nil {
		r.stopLocked()
		return changes, err
	}
	slog.Error("configuration change failed, rolling back", "err", err)
	if _, rerr := r.run(previous, true); rerr != nil {
		slog.Error("rollback failed; the affected parts stay down until the next change", "err", rerr)
		return changes, fmt.Errorf("%w (and the rollback failed: %v)", err, rerr)
	}
	return changes, err
}

func (r *reconciler) stopLocked() {
	for i := len(r.order) - 1; i >= 0; i-- {
		name := r.order[i]
		if r.running[name] == nil {
			continue
		}
		if k := r.known[name]; k.stop != nil {
			k.stop()
			r.settled()
		}
		delete(r.running, name)
		delete(r.known, name)
	}
	clear(r.dirty)
}

// close stops every unit.
func (r *reconciler) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
}
