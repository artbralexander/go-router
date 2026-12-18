package main

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// equivRig runs the router's real units (names, specs, dependencies, restart rules)
// through the reconciler with start, stop and update replaced by a record of the
// configuration each unit was last given.
type equivRig struct {
	r     *Router
	rec   *reconciler
	state map[string]string // unit -> spec it runs with
}

func newEquivRig() *equivRig {
	e := &equivRig{r: &Router{st: newUnitState()}, state: map[string]string{}}
	e.rec = newReconciler(e.units)
	return e
}

func (e *equivRig) units(old, target *Config) []*unit {
	list := e.r.units(old, target)
	for _, u := range list {
		name, spec := u.name, u.spec
		set := func(c *Config) {
			j, _ := specJSON(&unit{spec: spec}, c)
			e.state[name] = j
		}
		u.start = func(c *Config) error { set(c); return nil }
		u.stop = func() { delete(e.state, name) }
		if u.update != nil {
			u.update = func(_, c *Config) error { set(c); return nil }
		}
	}
	return list
}

// The running units after a series of changes are the ones a fresh start of the
// final configuration runs, each with the same settings; and changes that the
// router can make in place do not restart anything. That is what makes a rollback
// or "configure replace" (both applied as an ordinary change) safe to rely on.
func TestIncrementalChangesEqualAFreshStart(t *testing.T) {
	load := func(name string) *Config {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		c, err := configFromBytes(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return c
	}
	lab := load("lab/gorouter.json")
	labText := renderIOS(lab)
	edit := func(name string, f func(string) string) *Config {
		t.Helper()
		c, err := parseIOS(f(labText))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return c
	}
	afterFirst := func(prefix, add string) func(string) string {
		return func(s string) string {
			lines := strings.Split(s, "\n")
			i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) })
			if i < 0 {
				t.Fatalf("no line %q in the lab configuration", prefix)
			}
			return strings.Join(slices.Insert(lines, i+1, add), "\n")
		}
	}
	steps := []struct {
		name  string
		cfg   *Config
		quiet bool // must not stop or restart anything
	}{
		{"lab", lab, false},
		{"interface description", edit("description", afterFirst("interface ", " description changed")), true},
		{"static route", edit("static", func(s string) string {
			return strings.Replace(s, "\nend", "\nip route 198.51.100.0 255.255.255.0 Null0\nend", 1)
		}), true},
		// IS-IS restarts to send its new dynamic hostname (reconfig_igp.go)
		{"hostname", edit("hostname", func(s string) string { return strings.Replace(s, "hostname ", "hostname x", 1) }), false},
		{"home router", load("testdata/config-compat/v0.3.0-home.cfg"), false},
		{"vm image", load("testdata/config-compat/v0.3.0-vm.json"), false},
		{"lab again", lab, false},
		{"lab with a static route", edit("static", func(s string) string {
			return strings.Replace(s, "\nend", "\nip route 198.51.100.0 255.255.255.0 Null0\nend", 1)
		}), true},
	}
	inc := newEquivRig()
	var prev *Config
	for _, s := range steps {
		changes, err := inc.rec.apply(prev, s.cfg)
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if s.quiet {
			for _, c := range changes {
				if c.disruptive() {
					t.Errorf("%s: %s %s (%s)", s.name, c.Action, c.Unit, c.Reason)
				}
			}
		}
		fresh := newEquivRig()
		if _, err := fresh.rec.apply(nil, s.cfg); err != nil {
			t.Fatalf("%s from nothing: %v", s.name, err)
		}
		if !maps.Equal(inc.state, fresh.state) {
			for _, n := range slices.Sorted(maps.Keys(fresh.state)) {
				if inc.state[n] != fresh.state[n] {
					t.Errorf("%s: unit %s runs with\n  %s\nafter the changes, and with\n  %s\nafter a fresh start", s.name, n, inc.state[n], fresh.state[n])
				}
			}
			for n := range inc.state {
				if _, ok := fresh.state[n]; !ok {
					t.Errorf("%s: unit %s still runs after the changes but not after a fresh start", s.name, n)
				}
			}
		}
		if len(fresh.state) == 0 {
			t.Fatalf("%s: no unit runs", s.name)
		}
		// nothing more to do: a second apply of the same configuration changes nothing
		if again, _ := inc.rec.apply(s.cfg, s.cfg); len(again) > 0 {
			t.Errorf("%s: applying it again still changes %v", s.name, again)
		}
		prev = s.cfg
	}
}
