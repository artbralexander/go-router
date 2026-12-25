package main

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// ============================================================================
// SSH users while there is no "ip ssh server". Config.SSH means "the SSH server runs"
// everywhere, so users typed before it (or left when it is removed) wait in
// Config.SSHUsers, as web users do in Config.Users (web_users.go). They have no account
// and nobody can log in with them.
//
// Older releases ignored such lines whatever they said, so a configuration text with a
// line that is not right still loads: that user is left out as a whole (without its view
// or level it would get more rights than meant). Who types such a line is told at once.
// ============================================================================

// settleSSHUsers gives the SSH users their place, before anything else reads the
// configuration. The server's own users win.
func (c *Config) settleSSHUsers() {
	if c.SSH == nil {
		return
	}
	for _, u := range c.SSHUsers {
		if !slices.ContainsFunc(c.SSH.Users, func(x SSHUser) bool { return x.Name == u.Name }) {
			c.SSH.Users = append(c.SSH.Users, u)
		}
	}
	c.SSHUsers = nil
}

// sshUsers are the SSH users, with or without a server.
func (c *Config) sshUsers() []SSHUser {
	if c.SSH != nil {
		return c.SSH.Users
	}
	return c.SSHUsers
}

// check validates one user and brings it into its stored form.
func (u *SSHUser) check() error {
	if !sshNameRE.MatchString(u.Name) {
		return fmt.Errorf("user name %q is not valid (lowercase letters, digits, - and _)", u.Name)
	}
	if strings.ContainsAny(u.Secret, "\r\n") {
		return fmt.Errorf("user %s: secret must be one line", u.Name)
	}
	for _, k := range u.Keys {
		if strings.ContainsAny(k, "\r\n") {
			return fmt.Errorf("user %s: key must be one line", u.Name)
		}
		if err := checkSSHKey(k); err != nil {
			return fmt.Errorf("user %s: %w", u.Name, err)
		}
	}
	if u.Privilege < 0 || u.Privilege > privAdmin {
		return fmt.Errorf("user %s: privilege must be 1-15", u.Name)
	}
	if u.Privilege == privAdmin {
		u.Privilege = 0
	}
	if u.Secret == "" && len(u.Keys) == 0 {
		return fmt.Errorf("user %s needs a secret or a public key", u.Name)
	}
	if u.Secret != "" && !strings.HasPrefix(u.Secret, "$6$") {
		h, err := hashSecret(u.Secret)
		if err != nil {
			return err
		}
		u.Secret = h
	}
	return nil
}

func checkSSHUsers(users []SSHUser) error {
	seen := map[string]bool{}
	for i := range users {
		if seen[users[i].Name] {
			return fmt.Errorf("user %q is defined twice", users[i].Name)
		}
		if err := users[i].check(); err != nil {
			return err
		}
		seen[users[i].Name] = true
	}
	return nil
}

// idleSSHUsers keeps the users of a configuration text without "ip ssh server" that are
// right.
func (b *iosB) idleSSHUsers() {
	c := b.c
	if c.SSH == nil {
		return
	}
	for _, u := range c.SSH.Users {
		if err := c.idleSSHProblem(u); err != nil {
			slog.Warn("ssh user ignored: there is no \"ip ssh server\", and the user is not valid", "proto", "ssh", "user", u.Name, "err", err)
			continue
		}
		c.SSHUsers = append(c.SSHUsers, u)
	}
	c.SSH = nil // the other ssh lines are accepted and do nothing: docs/configuration.md
}

// idleSSHProblem says what "ip ssh server" would refuse about a user.
func (c *Config) idleSSHProblem(u SSHUser) error {
	if u.Secret != "" && !isCryptHash(u.Secret) {
		if err := c.passwordPolicy("username "+u.Name+" ssh", u.Secret); err != nil {
			return err
		}
		u.Secret = "$6$" // only checked here
	}
	if u.View != "" && (c.Roles == nil || !slices.ContainsFunc(c.Roles.Views, func(v ParserView) bool { return v.Name == u.View })) {
		return fmt.Errorf("user %s: no parser view %s", u.Name, u.View)
	}
	return u.check()
}

// sshUserNotes are the users of a configuration being edited that idleSSHUsers would
// leave out, for the operator who types them (cfgSession.sessionNote prints them).
func sshUserNotes(tree []*cfgLine) []string {
	var text []string
	for _, l := range tree {
		switch {
		case l.text == "ip ssh server" || strings.HasPrefix(l.text, "ip ssh server "):
			return nil // they are checked, and refused
		case strings.HasPrefix(l.text, "username ") && len(strings.Fields(l.text)) > 3 && strings.Fields(l.text)[2] == "ssh",
			strings.HasPrefix(l.text, "security passwords min-length "):
			text = append(text, l.text)
		case strings.HasPrefix(l.text, "parser view "):
			text = append(text, l.text)
		}
	}
	b := &iosB{c: &Config{}}
	for _, l := range text {
		f := strings.Fields(l)
		switch f[0] {
		case "security":
			b.c.System = &SystemConfig{PasswordMinLength: atoi(f[len(f)-1])}
		case "parser":
			if b.c.Roles == nil {
				b.c.Roles = &RolesConfig{}
			}
			b.c.Roles.Views = append(b.c.Roles.Views, ParserView{Name: f[2]})
		case "username":
			u := b.sshUser(f[1])
			switch v := strings.Join(f[4:], " "); f[3] {
			case "secret":
				u.Secret = v
			case "public-key":
				u.Keys = append(u.Keys, v)
			case "privilege":
				u.Privilege = atoi(v)
			case "view":
				u.View = v
			}
		}
	}
	var out []string
	for _, u := range b.ssh().Users {
		if err := b.c.idleSSHProblem(u); err != nil {
			out = append(out, fmt.Sprintf("username %s ssh is not kept: %v", u.Name, err))
		}
	}
	return out
}
