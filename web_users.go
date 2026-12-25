package main

import (
	"reflect"
	"slices"
)

// ============================================================================
// Users of the web UI (and of RESTCONF) while there is no "ip http server". As on IOS,
// "username NAME secret PASSWORD" is accepted at any time. Config.Web means "the web
// server runs" everywhere, so such users wait in Config.Users: settleUsers moves them
// into Web when a server is configured and out when it is removed, before anything
// else reads the configuration. Only gNMI lets them in meanwhile (loginUsers).
// ============================================================================

// settleUsers gives the web users their place.
func (c *Config) settleUsers() {
	w := c.Web
	if w != nil && w.Listen == "" {
		rest := *w
		rest.Username, rest.Password, rest.Privilege, rest.View, rest.Users = "", "", 0, "", nil
		if w.Username == "" || w.Password == "" || !reflect.DeepEqual(rest, WebConfig{}) {
			return // settings of a server that is not there: refused by validateServices
		}
		c.Web = nil
		c.Users = append(webUsersOf(w), c.Users...)
	}
	if c.Web == nil || len(c.Users) == 0 {
		return
	}
	// a server was configured: its own users come first and win
	users := c.Users
	c.Users = nil
	have := func(name string) bool {
		return name == w.Username || slices.ContainsFunc(w.Users, func(u WebUser) bool { return u.Name == name })
	}
	if w.Password == "" && (w.Username == "" || w.Username == users[0].Name) {
		u := users[0]
		w.Username, w.Password, w.Privilege, w.View = u.Name, u.Password, u.Privilege, u.View
		users = users[1:]
	}
	for _, u := range users {
		if !have(u.Name) {
			w.Users = append(w.Users, u)
		}
	}
}

// webUsersOf lists a server's users, the first one first.
func webUsersOf(w *WebConfig) []WebUser {
	return append([]WebUser{{Name: w.Username, Password: w.Password, Privilege: w.Privilege, View: w.View}}, w.Users...)
}

// idleWeb is Config.Users as the server they would belong to, nil without any.
func (c *Config) idleWeb() *WebConfig {
	if len(c.Users) == 0 {
		return nil
	}
	u := c.Users[0]
	return &WebConfig{Username: u.Name, Password: u.Password, Privilege: u.Privilege, View: u.View, Users: slices.Clone(c.Users[1:])}
}

// validateIdleUsers checks and hashes Config.Users exactly as a server's.
func (c *Config) validateIdleUsers() error {
	w := c.idleWeb()
	if w == nil {
		return nil
	}
	if err := w.hashPassword(c); err != nil {
		return err
	}
	if err := w.validateUsers(c); err != nil {
		return err
	}
	c.Users = webUsersOf(w)
	return nil
}
