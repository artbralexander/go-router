package main

// Role-based CLI (docs/roles.md): parser views, command privilege levels and enable
// secrets. This file holds the model, its validation and the decision "may this session
// use this command"; role_guard.go enforces it on the HTTP API, cli_host.go runs the CLI
// of a restricted session inside the daemon.

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
)

// RolesConfig is "parser view", "privilege" and "enable secret".
type RolesConfig struct {
	Enable     []EnableSecret  `json:"enable,omitempty"`
	Views      []ParserView    `json:"views,omitempty"`
	Privileges []PrivilegeRule `json:"privileges,omitempty"`
}

// EnableSecret is "enable secret [level N] SECRET".
type EnableSecret struct {
	Level  int    `json:"level,omitempty"` // 0 means 15
	Secret string `json:"secret"`          // a $6$ hash once parsed
}

// ParserView is "parser view NAME [superview]".
type ParserView struct {
	Name     string        `json:"name"`
	Super    bool          `json:"superview,omitempty"`
	Secret   string        `json:"secret,omitempty"`   // a $6$ hash once parsed
	Commands []ViewCommand `json:"commands,omitempty"` // not in a superview
	Views    []string      `json:"views,omitempty"`    // a superview's members
}

// ViewCommand is "commands MODE include|include-exclusive|exclude [all] COMMAND".
type ViewCommand struct {
	Mode    string `json:"mode"`
	Action  string `json:"action"`
	All     bool   `json:"all,omitempty"`
	Command string `json:"command"` // keywords in full
}

// PrivilegeRule is "privilege MODE [all] level N COMMAND".
type PrivilegeRule struct {
	Mode    string `json:"mode"`
	All     bool   `json:"all,omitempty"`
	Level   int    `json:"level"`
	Command string `json:"command"`
}

const rootView = "root" // the unrestricted view, as IOS calls it

var viewNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// roleModes are the MODE words of "commands" and "privilege", with the configuration
// modes each stands for. Every other sub-mode is reached with "all" on the command that
// enters it.
var roleModes = []struct {
	name, help string
	modes      []string
}{
	{"exec", "Exec mode", nil},
	{"configure", "Global configuration mode", []string{modeGlobal}},
	{"interface", "Interface configuration mode", []string{modeIf}},
	{"router", "Router configuration mode and its address families", []string{modeBGP, modeBGPAF, modeBGPVRF, modeOSPF, modeOSPF6, modeISIS, modeISISAF, modeMDNS}},
	{"vrf", "VRF configuration mode", []string{modeVRF}},
	{"vlan", "VLAN configuration mode", []string{modeVLAN}},
	{"route-map", "Route map configuration mode", []string{modeRouteMap}},
	{"line", "Line configuration mode", []string{modeLine}},
}

// roleModeOf is the MODE word of a configuration mode ("" when it has none).
func roleModeOf(mode string) string {
	for _, m := range roleModes {
		if slices.Contains(m.modes, mode) {
			return m.name
		}
	}
	return ""
}

func validRoleMode(name string) bool {
	for _, m := range roleModes {
		if m.name == name {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- commands as tokens

// roleTok is a word of a command: a keyword in full, or a parameter's value.
type roleTok struct {
	word  string
	param bool
	wild  bool // a parameter not typed yet (help): it may become any value
}

// roleToks tells the keywords of a canonical command from its parameters.
func roleToks(root *cliNode, canon []string) []roleTok {
	var out []roleTok
	n := root
	for _, w := range canon {
		if n == nil {
			out = append(out, roleTok{word: w}) // unknown: a keyword no rule names
			continue
		}
		first, _, _ := strings.Cut(w, " ")
		m := matchChildren(n, first)
		if len(m) != 1 {
			n = nil
			out = append(out, roleTok{word: w})
			continue
		}
		n = m[0]
		if !n.param {
			out = append(out, roleTok{word: n.word})
			continue
		}
		for _, f := range strings.Fields(mapIfaceText(w, linuxName)) {
			out = append(out, roleTok{word: f, param: true})
		}
	}
	return out
}

// canonRoleCommand spells a rule's command in full; known is false when no mode the rule
// speaks of has it (the rule is kept as typed: a later release may have renamed it).
func canonRoleCommand(mode, cmd string) (canon string, known bool) {
	cmd = strings.Join(strings.Fields(cmd), " ")
	var roots []*cliNode
	if mode == "exec" {
		roots = []*cliNode{cliTree()}
	}
	for _, m := range roleModes {
		if m.name == mode {
			for _, x := range m.modes {
				roots = append(roots, iosGrammar()[x])
			}
		}
	}
	for _, g := range roots {
		if _, c, _, err := parseCanon(g, cmd, true); err == nil && len(c) > 0 {
			return strings.Join(c, " "), true
		}
	}
	return cmd, false
}

// ---------------------------------------------------------------- validation

func (c *Config) validateRoles() error {
	r := c.Roles
	hash := func(who string, s *string) error {
		if *s == "" || *s == redacted || isCryptHash(*s) {
			return nil
		}
		if strings.ContainsAny(*s, "\r\n") {
			return fmt.Errorf("%s: a one-line secret is required", who)
		}
		if err := c.passwordPolicy(who, *s); err != nil {
			return err
		}
		h, err := hashSecret(*s)
		*s = h
		return err
	}
	views := map[string]*ParserView{}
	if r != nil {
		levels := map[int]bool{}
		for i := range r.Enable {
			e := &r.Enable[i]
			if e.Level == privAdmin {
				e.Level = 0 // the default, one canonical form
			}
			if e.Level < 0 || e.Level > privAdmin {
				return fmt.Errorf("enable secret: level must be 1-15")
			}
			if e.Secret == "" {
				return errors.New("enable secret: a secret is required")
			}
			if levels[e.Level] {
				return fmt.Errorf("enable secret: level %d is given twice", orInt(e.Level, privAdmin))
			}
			levels[e.Level] = true
			if err := hash("enable secret", &e.Secret); err != nil {
				return err
			}
		}
		slices.SortStableFunc(r.Enable, func(a, b EnableSecret) int { return orInt(a.Level, privAdmin) - orInt(b.Level, privAdmin) })
		for i := range r.Views {
			v := &r.Views[i]
			if !viewNameRE.MatchString(v.Name) || strings.EqualFold(v.Name, rootView) {
				return fmt.Errorf("parser view %q: letters, digits, dots, - and _; \"root\" is the unrestricted view", v.Name)
			}
			if views[v.Name] != nil {
				return fmt.Errorf("parser view %s is defined twice", v.Name)
			}
			views[v.Name] = v
			if err := hash("parser view "+v.Name, &v.Secret); err != nil {
				return err
			}
			if v.Super && len(v.Commands) > 0 {
				return fmt.Errorf("parser view %s: a superview takes views, not commands", v.Name)
			}
			if !v.Super && len(v.Views) > 0 {
				return fmt.Errorf("parser view %s: only a superview takes views", v.Name)
			}
			for j := range v.Commands {
				x := &v.Commands[j]
				if !validRoleMode(x.Mode) || !slices.Contains([]string{"include", "include-exclusive", "exclude"}, x.Action) || strings.TrimSpace(x.Command) == "" {
					return fmt.Errorf("parser view %s: a command needs a mode, include, include-exclusive or exclude, and its words", v.Name)
				}
				if x.Action == "exclude" {
					x.All = false // it always takes what is below along
				}
				x.Command, _ = canonRoleCommand(x.Mode, x.Command)
			}
		}
		for _, v := range r.Views {
			for _, m := range v.Views {
				if w := views[m]; w == nil || w.Super {
					return fmt.Errorf("parser view %s: no view %s (a superview cannot hold a superview)", v.Name, m)
				}
			}
		}
		for i := range r.Privileges {
			p := &r.Privileges[i]
			if !validRoleMode(p.Mode) || p.Level < 0 || p.Level > privAdmin || strings.TrimSpace(p.Command) == "" {
				return errors.New("privilege: give a mode, a level (0-15) and a command")
			}
			p.Command, _ = canonRoleCommand(p.Mode, p.Command)
		}
		if len(r.Enable)+len(r.Views)+len(r.Privileges) == 0 {
			c.Roles = nil
		}
	}
	need := func(who, view string) error {
		if view != "" && views[view] == nil {
			return fmt.Errorf("%s: no parser view %s", who, view)
		}
		return nil
	}
	if w := c.Web; w != nil {
		if err := need("username "+w.Username, w.View); err != nil {
			return err
		}
		if w.View != "" {
			w.Privilege = 0 // the view decides
		}
		for i := range w.Users {
			if err := need("username "+w.Users[i].Name, w.Users[i].View); err != nil {
				return err
			}
			if w.Users[i].View != "" {
				w.Users[i].Privilege = 0
			}
		}
	}
	for i := range c.Users { // web_users.go
		if err := need("username "+c.Users[i].Name, c.Users[i].View); err != nil {
			return err
		}
		if c.Users[i].View != "" {
			c.Users[i].Privilege = 0
		}
	}
	if c.SSH != nil {
		for i := range c.SSH.Users {
			u := &c.SSH.Users[i]
			if err := need("username "+u.Name+" ssh", u.View); err != nil {
				return err
			}
			if u.View != "" {
				u.Privilege = 0
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- decisions

type roleRule struct {
	toks      []string
	all       bool
	exclude   bool
	exclusive bool
	level     int
}

func newRoleRule(cmd string) roleRule {
	return roleRule{toks: strings.Fields(mapIfaceText(cmd, linuxName))}
}

// covers reports whether a command begins with the rule's words, and whether only
// parameters follow them.
func (r roleRule) covers(t []roleTok) (subtree, exact bool) {
	if len(r.toks) > len(t) {
		return false, false
	}
	for i, w := range r.toks {
		if t[i].wild || t[i].word != w {
			return false, false
		}
	}
	return true, !slices.ContainsFunc(t[len(r.toks):], func(x roleTok) bool { return !x.param })
}

// leads reports whether a command can still grow into one the rule names.
func (r roleRule) leads(t []roleTok) bool {
	if len(r.toks) <= len(t) {
		return false
	}
	for i := range t {
		if !t[i].wild && t[i].word != r.toks[i] {
			return false
		}
	}
	return true
}

type verdict int

const (
	vNone  verdict = iota // no rule speaks of it
	vAllow                // the command and its parameters
	vAll                  // and everything beneath
	vDeny
)

// compiledView is one view that is not a superview.
type compiledView struct {
	rules   map[string][]roleRule // by MODE word
	foreign map[string][]roleRule // what other views hold with include-exclusive
}

func (v *compiledView) decide(mode string, t []roleTok) verdict {
	for _, r := range v.foreign[mode] {
		if sub, exact := r.covers(t); sub && (r.all || exact) {
			return vDeny
		}
	}
	best, res := -1, vNone
	for _, r := range v.rules[mode] {
		sub, exact := r.covers(t)
		if !sub || !r.exclude && !r.all && !exact {
			continue
		}
		n := len(r.toks)
		if n < best || n == best && res == vDeny {
			continue
		}
		switch {
		case r.exclude:
			res = vDeny
		case r.all:
			res = vAll
		case n > best || res != vAll:
			res = vAllow
		}
		best = n
	}
	return res
}

// reach reports whether a rule names something beneath t.
func (v *compiledView) reach(mode string, t []roleTok) bool {
	return slices.ContainsFunc(v.rules[mode], func(r roleRule) bool { return !r.exclude && r.leads(t) })
}

// cfgStep is one line on the way from the top of the configuration to the line in
// question: the mode it is in, and its words.
type cfgStep struct {
	mode string
	toks []roleTok
}

// cliPolicy is what a restricted session may do. A nil policy restricts nothing.
type cliPolicy struct {
	view    string
	members []*compiledView // of the view; several for a superview, none for a missing one
	level   int             // without a view: the session's privilege level
	levels  map[string][]roleRule
}

// alwaysAllowed: a session can always end, change its role and ask what it is.
func alwaysAllowed(t []roleTok) bool {
	if len(t) == 0 {
		return true
	}
	switch t[0].word {
	case "exit", "quit", "logout", "enable", "disable":
		return true
	case "show":
		return len(t) == 2 && t[1].word == "privilege" || len(t) == 3 && t[1].word == "parser" && t[2].word == "view"
	}
	return false
}

// execDefaultLevel is the level of an exec command that no "privilege" line names. It is
// what a user below level 15 could always do.
func execDefaultLevel(t []roleTok) int {
	if len(t) > 0 {
		switch t[0].word {
		case "show", "ping", "traceroute", "mtr", "terminal":
			return 1
		}
	}
	return privAdmin
}

// levelOf is the level a command needs: base, changed by the rules that cover it, the
// longest last. Without "all" a rule can only raise what is beneath the command it names.
func (p *cliPolicy) levelOf(mode string, t []roleTok, base int) (lvl int, all bool) {
	lvl = base
	for _, r := range p.levels[mode] { // sorted by length
		sub, exact := r.covers(t)
		switch {
		case !sub:
		case r.all || exact:
			lvl, all = r.level, r.all
		case r.level > lvl:
			lvl, all = r.level, false
		}
	}
	return lvl, all
}

// allowExec decides on an exec command. elevate: the command needs level 15 by default
// and a rule gives it to this session, so its requests run with full rights.
func (p *cliPolicy) allowExec(t []roleTok) (ok, elevate bool) {
	if p == nil || alwaysAllowed(t) {
		return true, false
	}
	if p.view != "" {
		for _, v := range p.members {
			if d := v.decide("exec", t); d == vAllow || d == vAll {
				return true, true
			}
		}
		return false, false
	}
	base := execDefaultLevel(t)
	lvl, _ := p.levelOf("exec", t, base)
	return lvl <= p.level, lvl <= p.level && base > p.level
}

// execMay reports whether help shows a word: the command, or one it leads to, is allowed.
func (p *cliPolicy) execMay(t []roleTok) bool {
	if ok, _ := p.allowExec(t); ok {
		return true
	}
	if len(t) == 1 && t[0].word == "show" || len(t) == 2 && t[0].word == "show" && t[1].word == "parser" {
		return true
	}
	if p.view != "" {
		return slices.ContainsFunc(p.members, func(v *compiledView) bool { return v.decide("exec", t) != vDeny && v.reach("exec", t) })
	}
	return p.levelReach("exec", t)
}

func (p *cliPolicy) levelReach(mode string, t []roleTok) bool {
	return slices.ContainsFunc(p.levels[mode], func(r roleRule) bool { return r.level <= p.level && r.leads(t) })
}

// allowConfig decides on a configuration line, given the lines it is under.
func (p *cliPolicy) allowConfig(path []cfgStep) bool { return p.config(path, false) }

// configMay is allowConfig for help: the last line may still grow.
func (p *cliPolicy) configMay(path []cfgStep) bool { return p.config(path, true) }

func (p *cliPolicy) config(path []cfgStep, may bool) bool {
	if p == nil {
		return true
	}
	if len(path) == 0 {
		return false
	}
	if p.view == "" {
		base := privAdmin
		for i, s := range path {
			mode := roleModeOf(s.mode)
			lvl, all := p.levelOf(mode, s.toks, base)
			if lvl > p.level && !(may && i == len(path)-1 && p.levelReach(mode, s.toks)) {
				return false
			}
			if all || base < privAdmin && lvl <= base {
				base = lvl // "all" gives what is beneath the same level
			} else {
				base = privAdmin
			}
		}
		return true
	}
	return slices.ContainsFunc(p.members, func(v *compiledView) bool {
		under := false // an "all" rule covers a line above
		for i, s := range path {
			mode := roleModeOf(s.mode)
			switch v.decide(mode, s.toks) {
			case vDeny:
				return false
			case vAll:
				under = true
			case vNone:
				if !under && !(may && i == len(path)-1 && v.reach(mode, s.toks)) {
					return false
				}
			}
		}
		return true
	})
}

// ---------------------------------------------------------------- the rules in force

// roleRules is a configuration's roles, ready to decide.
type roleRules struct {
	cfg     *RolesConfig
	views   map[string][]*compiledView // by name; a superview has several
	secrets map[string]string          // view secrets
	enable  map[int]string
	levels  map[string][]roleRule
	ssh     map[string]string // SSH user -> view
}

// roleRT is what the "roles" unit installed; nil without any role.
var roleRT atomic.Pointer[roleRules]

// rolesSpec is the roles unit's slice of the configuration.
func rolesSpec(c *Config) any {
	ssh := map[string]string{}
	if c.SSH != nil {
		for _, u := range c.SSH.Users {
			if u.View != "" {
				ssh[u.Name] = u.View
			}
		}
	}
	if c.Roles == nil {
		return nil
	}
	return struct {
		R   *RolesConfig
		SSH map[string]string
	}{c.Roles, ssh}
}

func compileRoles(c *Config) *roleRules {
	if c == nil || c.Roles == nil {
		return nil
	}
	r := &roleRules{cfg: c.Roles, views: map[string][]*compiledView{}, secrets: map[string]string{}, enable: map[int]string{},
		levels: map[string][]roleRule{}, ssh: map[string]string{}}
	single := map[string]*compiledView{}
	for _, v := range c.Roles.Views {
		r.secrets[v.Name] = v.Secret
		if v.Super {
			continue
		}
		cv := &compiledView{rules: map[string][]roleRule{}, foreign: map[string][]roleRule{}}
		for _, x := range v.Commands {
			rule := newRoleRule(x.Command)
			rule.all, rule.exclude, rule.exclusive = x.All, x.Action == "exclude", x.Action == "include-exclusive"
			cv.rules[x.Mode] = append(cv.rules[x.Mode], rule)
		}
		single[v.Name] = cv
		r.views[v.Name] = []*compiledView{cv}
	}
	for name, cv := range single {
		for other, ov := range single {
			if other == name {
				continue
			}
			for mode, rules := range ov.rules {
				for _, x := range rules {
					if x.exclusive {
						cv.foreign[mode] = append(cv.foreign[mode], x)
					}
				}
			}
		}
	}
	for _, v := range c.Roles.Views {
		if v.Super {
			r.views[v.Name] = []*compiledView{}
			for _, m := range v.Views {
				if cv := single[m]; cv != nil {
					r.views[v.Name] = append(r.views[v.Name], cv)
				}
			}
		}
	}
	for _, e := range c.Roles.Enable {
		r.enable[orInt(e.Level, privAdmin)] = e.Secret
	}
	for _, x := range c.Roles.Privileges {
		rule := newRoleRule(x.Command)
		rule.all, rule.level = x.All, x.Level
		r.levels[x.Mode] = append(r.levels[x.Mode], rule)
	}
	for _, l := range r.levels {
		slices.SortStableFunc(l, func(a, b roleRule) int { return len(a.toks) - len(b.toks) })
	}
	if c.SSH != nil {
		for _, u := range c.SSH.Users {
			if u.View != "" {
				r.ssh[u.Name] = u.View
			}
		}
	}
	return r
}

// hasView reports whether a view exists.
func (r *roleRules) hasView(name string) bool {
	if r == nil {
		return false
	}
	_, ok := r.views[name]
	return ok
}

func (r *roleRules) sshView(user string) string {
	if r == nil {
		return ""
	}
	return r.ssh[user]
}

// policy is what a session with this level and view may do; nil: everything. A view that
// no longer exists allows nothing.
func (r *roleRules) policy(level int, view string) *cliPolicy {
	if view != "" {
		p := &cliPolicy{view: view}
		if r != nil {
			p.members = r.views[view]
		}
		return p
	}
	if level >= privAdmin {
		return nil
	}
	p := &cliPolicy{level: max(level, 1)} // level 0 looks like level 1, as before roles
	if r != nil {
		p.levels = r.levels
	}
	return p
}

// hosted reports whether the daemon runs the CLI of such a session: always in a view, and
// below level 15 when there is anything that could change what the session may do.
func (r *roleRules) hosted(level int, view string) bool {
	return view != "" || level < privAdmin && r != nil && (len(r.enable) > 0 || len(r.levels) > 0)
}

// closesAPI reports whether such a session must not read the HTTP API itself: in a view,
// and when a "privilege" line takes something from its level that it could read there.
func (r *roleRules) closesAPI(level int, view string) bool {
	if view != "" {
		return true
	}
	if level >= privAdmin || r == nil {
		return false
	}
	for _, rules := range r.levels {
		if slices.ContainsFunc(rules, func(x roleRule) bool { return x.level > level }) {
			return true
		}
	}
	return false
}
