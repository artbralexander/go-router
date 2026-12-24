package main

// "enable", "enable view", "disable" and "show parser view" (docs/roles.md). Passwords are
// checked by the daemon: these commands do something only in a session that runs there
// (cli_host.go). An unrestricted user may look at the router through a view without its
// password.

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

func enableNodes() []*cliNode {
	return []*cliNode{
		kw("enable", "Turn on privileged commands",
			param("<0-15>", "Privilege level").do(func(c *cliCtx, a []string) error { return c.enableLevel(atoi(a[0])) }),
			kw("view", "Enter a parser view", param("WORD", "View name (default: root, the unrestricted view)").
				do(func(c *cliCtx, a []string) error { return c.enableView(a[0]) })).
				do(func(c *cliCtx, _ []string) error { return c.enableView(rootView) }),
		).do(func(c *cliCtx, _ []string) error { return c.enableLevel(privAdmin) }),
		kw("disable", "Turn off privileged commands",
			param("<0-15>", "Privilege level").do(func(c *cliCtx, a []string) error { return c.disableLevel(atoi(a[0])) }),
		).do(func(c *cliCtx, _ []string) error { return c.disableLevel(1) }),
	}
}

func (c *cliCtx) enableLevel(n int) error {
	h := c.hosted
	if h == nil {
		return nil // the CLI program: level 15 already, or a read-only user without roles
	}
	level, view := h.role()
	if view == "" && n <= level {
		h.setRole(n, "")
		return nil
	}
	secret := ""
	if r := roleRT.Load(); r != nil {
		secret = r.enable[n]
	}
	if secret == "" {
		return errors.New("No password set")
	}
	if err := h.challenge(fmt.Sprintf("level %d", n), secret); err != nil {
		return err
	}
	h.setRole(n, "")
	return nil
}

func (c *cliCtx) disableLevel(n int) error {
	h := c.hosted
	if h == nil {
		return nil
	}
	level, view := h.role()
	if view != "" {
		return errors.New("a view has no privilege levels: exit ends it")
	}
	if n > level {
		return fmt.Errorf("the session is at level %d already", level)
	}
	h.setRole(n, "")
	return nil
}

func (c *cliCtx) enableView(name string) error {
	if strings.EqualFold(name, rootView) {
		return c.enableLevel(privAdmin)
	}
	h := c.hosted
	if h == nil {
		return c.enterView(name) // cli_attach.go
	}
	level, view := h.role()
	r := roleRT.Load()
	if view == "" && level >= privAdmin {
		if !r.hasView(name) {
			return fmt.Errorf("no parser view %s", name)
		}
		h.setRole(privAdmin, name)
		return nil
	}
	// one answer for a wrong password, a view without one and a view that does not exist:
	// the user is not told which views there are
	secret := ""
	if r != nil {
		secret = r.secrets[name]
	}
	if err := h.challenge("view "+name, secret); err != nil {
		return err
	}
	h.setRole(privAdmin, name)
	return nil
}

// ---------------------------------------------------------------- passwords

// noSecret stands for a secret that nothing matches, so that a missing one takes as long.
const noSecret = "$6$xxxxxxxxxxxxxxxx$none"

var errBadSecret = errors.New("Bad secrets")

// challenge asks for a password, three times as IOS does.
func (h *hostedCLI) challenge(what, secret string) error {
	if !isCryptHash(secret) {
		secret = noSecret
	}
	for i := 0; i < 3; i++ {
		if err := enableTries.wait(h.user); err != nil {
			return err
		}
		pw, err := h.input("Password: ", true)
		if err != nil {
			return errors.New("aborted")
		}
		if enableTries.check(h.user, func() bool { return webPasswordMatches(secret, pw) }) {
			slog.Info("cli: enable", "user", h.user, "from", h.remote, "to", what)
			return nil
		}
		slog.Warn("cli: enable failed, wrong password", "user", h.user, "from", h.remote, "to", what)
	}
	return errBadSecret
}

// tryLimit slows down guessing: after three failures of a user, in whatever sessions, each
// further one doubles the wait, up to five minutes.
type tryLimit struct {
	mu    sync.Mutex
	now   func() time.Time
	users map[string]*tryState
}

type tryState struct {
	n     int
	until time.Time
}

const (
	tryFree    = 3
	tryMaxWait = 5 * time.Minute
)

var enableTries = &tryLimit{now: time.Now, users: map[string]*tryState{}}

func (t *tryLimit) wait(user string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.users[user]; s != nil {
		if d := s.until.Sub(t.now()); d > 0 {
			return fmt.Errorf("too many wrong passwords: wait %s", (d + time.Second - 1).Truncate(time.Second))
		}
	}
	return nil
}

// check runs one attempt. The lock is held meanwhile, so that attempts from many sessions
// at once count one after another; one made while the user has to wait fails unread.
func (t *tryLimit) check(user string, ok func() bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.users[user]
	if s != nil && t.now().Before(s.until) {
		return false
	}
	if ok() {
		delete(t.users, user)
		return true
	}
	if s == nil {
		s = &tryState{}
		t.users[user] = s // user names are logins that exist: the map stays small
	}
	s.n++
	if s.n >= tryFree {
		s.until = t.now().Add(min(time.Second<<min(s.n-tryFree, 20), tryMaxWait))
	}
	return false
}

// ---------------------------------------------------------------- show

// RoleView is a parser view in GET /api/roles.
type RoleView struct {
	Name     string        `json:"name"`
	Super    bool          `json:"superview,omitempty"`
	Secret   bool          `json:"secret"` // it has a password
	Commands []ViewCommand `json:"commands,omitempty"`
	Unknown  []string      `json:"unknown,omitempty"` // rules that name no command of this release
	Views    []string      `json:"views,omitempty"`
	Users    []string      `json:"users,omitempty"`
}

// RolesStatus answers GET /api/roles.
type RolesStatus struct {
	EnableLevels []int           `json:"enable_levels"` // levels with an enable secret
	Views        []RoleView      `json:"views"`
	Privileges   []PrivilegeRule `json:"privileges"`
}

func rolesStatus(c *Config) RolesStatus {
	st := RolesStatus{EnableLevels: []int{}, Views: []RoleView{}, Privileges: []PrivilegeRule{}}
	if c == nil || c.Roles == nil {
		return st
	}
	for _, e := range c.Roles.Enable {
		st.EnableLevels = append(st.EnableLevels, orInt(e.Level, privAdmin))
	}
	st.Privileges = append(st.Privileges, c.Roles.Privileges...)
	for _, v := range c.Roles.Views {
		s := RoleView{Name: v.Name, Super: v.Super, Secret: v.Secret != "", Commands: v.Commands, Views: v.Views}
		for _, x := range v.Commands {
			if _, known := canonRoleCommand(x.Mode, x.Command); !known {
				s.Unknown = append(s.Unknown, x.Mode+" "+x.Command)
			}
		}
		if w := c.Web; w != nil {
			if w.View == v.Name {
				s.Users = append(s.Users, w.Username)
			}
			for _, u := range w.Users {
				if u.View == v.Name {
					s.Users = append(s.Users, u.Name)
				}
			}
		}
		for _, u := range c.Users { // web_users.go
			if u.View == v.Name {
				s.Users = append(s.Users, u.Name)
			}
		}
		if c.SSH != nil {
			for _, u := range c.SSH.Users {
				if u.View == v.Name {
					s.Users = append(s.Users, u.Name+" (ssh)")
				}
			}
		}
		st.Views = append(st.Views, s)
	}
	return st
}

func parserShowNode() *cliNode {
	return kw("parser", "Parser information",
		kw("view", "The parser view of this session",
			kw("all", "All views and their commands").do(func(c *cliCtx, _ []string) error { return c.showParserViews() }),
		).do(func(c *cliCtx, _ []string) error {
			view := ""
			if c.hosted != nil {
				_, view = c.hosted.role()
			}
			fmt.Fprintf(c.out, "Current view is '%s'\n", orStr(view, rootView))
			return nil
		}), macroShowNode()) // climacro.go
}

func (c *cliCtx) showParserViews() error {
	if c.hosted != nil && c.hosted.policy() != nil {
		return errors.New("only the root view lists the views")
	}
	var st RolesStatus
	if err := c.get("/api/roles", &st); err != nil {
		return err
	}
	if len(st.Views)+len(st.Privileges)+len(st.EnableLevels) == 0 {
		fmt.Fprintln(c.out, "No parser views, privilege lines or enable secrets are configured")
		return nil
	}
	for _, v := range st.Views {
		kind := "View"
		if v.Super {
			kind = "Superview"
		}
		pw := "no password: enable view cannot enter it"
		if v.Secret {
			pw = "password set"
		}
		fmt.Fprintf(c.out, "%s %s, %s\n", kind, v.Name, pw)
		if len(v.Users) > 0 {
			fmt.Fprintf(c.out, "  users: %s\n", strings.Join(v.Users, ", "))
		}
		if v.Super {
			fmt.Fprintf(c.out, "  views: %s\n", orStr(strings.Join(v.Views, ", "), "none"))
		}
		for _, x := range v.Commands {
			fmt.Fprintf(c.out, "  %s\n", x)
		}
		for _, u := range v.Unknown {
			fmt.Fprintf(c.out, "  warning: no such command: %s\n", u)
		}
	}
	for _, p := range st.Privileges {
		fmt.Fprintln(c.out, p)
	}
	if len(st.EnableLevels) > 0 {
		var ls []string
		for _, l := range st.EnableLevels {
			ls = append(ls, strconv.Itoa(l))
		}
		fmt.Fprintf(c.out, "Enable secrets for level %s\n", strings.Join(ls, ", "))
	}
	return nil
}

func (x ViewCommand) String() string {
	all := ""
	if x.All {
		all = "all "
	}
	return "commands " + x.Mode + " " + x.Action + " " + all + x.Command
}

func (p PrivilegeRule) String() string {
	all := ""
	if p.All {
		all = "all "
	}
	return fmt.Sprintf("privilege %s %slevel %d %s", p.Mode, all, p.Level, p.Command)
}
