package main

// IOS grammar and rendering of the role-based CLI (roles.go):
//
//	enable secret [level N] SECRET
//	parser view NAME [superview]
//	 secret SECRET
//	 commands MODE include|include-exclusive|exclude [all] COMMAND
//	 view NAME                                  (superview)
//	privilege MODE [all] level N COMMAND
//	username NAME view VIEW secret SECRET       (web UI)
//	username NAME ssh view VIEW

import (
	"fmt"
	"slices"
	"strings"
)

const modeParserView = "config-view"

func (b *iosB) roles() *RolesConfig {
	if b.c.Roles == nil {
		b.c.Roles = &RolesConfig{}
	}
	return b.c.Roles
}

func addRoleGrammar(g map[string]*cliNode) {
	modePrompt[modeParserView] = "config-view"
	global := g[modeGlobal]
	secretSet := func(level func(t []string) int, at int) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			r, n := b.roles(), level(t)
			if n == privAdmin {
				n = 0
			}
			r.Enable = slices.DeleteFunc(r.Enable, func(e EnableSecret) bool { return e.Level == n })
			r.Enable = append(r.Enable, EnableSecret{Level: n, Secret: t[at]})
			return nil
		}
	}
	modes := func(leaf func(mode string) []*cliNode) []*cliNode {
		var out []*cliNode
		for _, m := range roleModes {
			out = append(out, kw(m.name, m.help, leaf(m.name)...))
		}
		return out
	}
	privilege := func(b *iosB, t []string) error {
		p := PrivilegeRule{Mode: t[1], All: t[2] == "all", Command: t[len(t)-1], Level: atoi(t[len(t)-2])}
		p.Command, _ = canonRoleCommand(p.Mode, p.Command)
		r := b.roles()
		for _, o := range r.Privileges {
			if o == p {
				return nil
			}
			if o.Mode == p.Mode && o.Command == p.Command {
				return fmt.Errorf("this command has a level already: remove \"%s\" first", o)
			}
		}
		r.Privileges = append(r.Privileges, p)
		return nil
	}
	global.children = append(global.children,
		kw("enable", "Modify enable password parameters",
			kw("secret", "Assign the password that \"enable\" asks for",
				kw("level", "Set the password of a level", param("<1-15>", "Level number",
					param("LINE", "The password, or a $6$ hash").set(secretSet(func(t []string) int { return atoi(t[3]) }, 4)).key(4))),
				param("LINE", "The password, or a $6$ hash").set(secretSet(func([]string) int { return privAdmin }, 2)).key(2))),
		kw("parser", "Configure parser",
			kw("view", "A view: the commands that a role may use",
				param("WORD", "View name",
					kw("superview", "A view made of other views").set(func(b *iosB, t []string) error { return b.enterView(t[2], true) }).enter(modeParserView).key(3),
				).set(func(b *iosB, t []string) error { return b.enterView(t[2], false) }).enter(modeParserView).key(3))),
		kw("privilege", "Command privilege parameters", modes(func(string) []*cliNode {
			level := func() *cliNode {
				return kw("level", "Set the privilege level of a command", param("<0-15>", "Privilege level",
					param("LINE", "The command: its first words").set(privilege).many()))
			}
			return []*cliNode{kw("all", "Everything that begins with these words too", level()), level()}
		})...))
	user := childNamed(global, "username").children[0]
	user.children = append(user.children, kw("view", "Limit the user to a parser view",
		param("WORD", "View name", kw("secret", "Specify the password (web UI)",
			param("LINE", "The password, or a $6$ hash").set(func(b *iosB, t []string) error {
				b.webUser(t[1], t[5], privAdmin)
				w := b.web()
				if w.Username == t[1] {
					w.View = t[3]
				}
				for i := range w.Users {
					if w.Users[i].Name == t[1] {
						w.Users[i].View = t[3]
					}
				}
				return nil
			}).key(2)))))
	ssh := childNamed(user, "ssh")
	ssh.children = append(ssh.children, kw("view", "Limit the SSH user's CLI to a parser view",
		param("WORD", "View name").set(func(b *iosB, t []string) error { b.sshUser(t[1]).View = t[4]; return nil })))

	action := func(word, help string) *cliNode {
		f := func(b *iosB, t []string) error {
			v := &b.roles().Views[b.roleView]
			x := ViewCommand{Mode: t[1], Action: t[2], All: len(t) == 5, Command: t[len(t)-1]}
			if v.Super {
				return fmt.Errorf("a superview takes views, not commands")
			}
			x.Command, _ = canonRoleCommand(x.Mode, x.Command)
			if !slices.Contains(v.Commands, x) {
				v.Commands = append(v.Commands, x)
			}
			return nil
		}
		n := kw(word, help, param("LINE", "The command: its first words").set(f).many())
		if word != "exclude" {
			n.children = append(n.children, kw("all", "Everything that begins with these words too", param("LINE", "The command: its first words").set(f).many()))
		}
		return n
	}
	g[modeParserView] = kw("", "",
		kw("secret", "The password of the view (enable view)", param("LINE", "The password, or a $6$ hash").set(func(b *iosB, t []string) error {
			b.roles().Views[b.roleView].Secret = t[1]
			return nil
		})),
		kw("commands", "Commands of the view", modes(func(string) []*cliNode {
			return []*cliNode{
				action("include", "Add a command to the view"),
				action("include-exclusive", "Add a command that no other view may have"),
				action("exclude", "Take a command, and all beneath it, from the view"),
			}
		})...),
		kw("view", "Add a view to this superview", param("WORD", "View name").set(func(b *iosB, t []string) error {
			v := &b.roles().Views[b.roleView]
			if !v.Super {
				return fmt.Errorf("only a superview takes views")
			}
			v.Views = appendUnique(v.Views, t[1])
			return nil
		}).many()))
}

func (b *iosB) enterView(name string, super bool) error {
	r := b.roles()
	b.roleView = slices.IndexFunc(r.Views, func(v ParserView) bool { return v.Name == name })
	if b.roleView < 0 {
		r.Views = append(r.Views, ParserView{Name: name})
		b.roleView = len(r.Views) - 1
	}
	if super {
		r.Views[b.roleView].Super = true
	}
	return nil
}

// roleSpelling writes the command inside a "commands" or "privilege" line in full, so
// that the line reads as the router shows it. unknown is a command that does not exist.
func roleSpelling(mode string, canon []string) (out []string, unknown string) {
	at := 0
	switch {
	case mode == modeParserView && len(canon) >= 4 && canon[0] == "commands":
		at = 1
	case mode == modeGlobal && len(canon) >= 5 && canon[0] == "privilege":
		at = 1
	default:
		return canon, ""
	}
	last := len(canon) - 1
	cmd, known := canonRoleCommand(canon[at], canon[last])
	if !known {
		unknown = canon[last]
	}
	return append(slices.Clone(canon[:last]), cmd), unknown
}

// spellRole is roleSpelling for a typed line, with a note about a command that does not
// exist: a misspelled "exclude" would hide nothing.
func (s *cfgSession) spellRole(mode string, canon []string, partial bool) []string {
	out, unknown := roleSpelling(mode, canon)
	if unknown != "" && !partial && s.c != nil && s.c.out != nil {
		fmt.Fprintf(s.c.out, "Note: this release has no command \"%s\" in mode %s; the line is kept but matches nothing\n", unknown, canon[1])
	}
	return out
}

func renderRoles(w func(depth int, f string, a ...any), c *Config) {
	r := c.Roles
	if r == nil {
		return
	}
	for _, e := range r.Enable {
		if e.Level == 0 {
			w(0, "enable secret %s", e.Secret)
		} else {
			w(0, "enable secret level %d %s", e.Level, e.Secret)
		}
	}
	block := func(v ParserView) {
		if v.Super {
			w(0, "parser view %s superview", v.Name)
		} else {
			w(0, "parser view %s", v.Name)
		}
		if v.Secret != "" {
			w(1, "secret %s", v.Secret)
		}
		for _, x := range v.Commands {
			w(1, "%s", x)
		}
		for _, m := range v.Views {
			w(1, "view %s", m)
		}
	}
	for _, v := range r.Views {
		block(v)
	}
	for _, p := range r.Privileges {
		w(0, "%s", strings.TrimSpace(p.String()))
	}
}
