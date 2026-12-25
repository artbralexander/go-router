package main

// Remote AAA configuration (docs/aaa.md): RADIUS and TACACS+ servers, server groups,
// and the method lists for login authentication, exec and command authorization, and
// exec and command accounting. Nothing here does anything until "aaa new-model".

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// AAAConfig is "aaa new-model" and everything under it.
type AAAConfig struct {
	NewModel bool           `json:"new_model,omitempty"`
	Radius   []RadiusServer `json:"radius_servers,omitempty"`
	Tacacs   []TacacsServer `json:"tacacs_servers,omitempty"`
	Groups   []AAAGroup     `json:"groups,omitempty"`
	// ip radius|tacacs source-interface: the source of the built-in groups "radius"
	// and "tacacs+", and of named groups without their own
	RadiusSource string `json:"radius_source_interface,omitempty"`
	TacacsSource string `json:"tacacs_source_interface,omitempty"`

	Authentication []AAAList `json:"authentication,omitempty"`         // aaa authentication login NAME
	AuthorExec     []AAAList `json:"authorization_exec,omitempty"`     // aaa authorization exec NAME
	AuthorCommands []AAAList `json:"authorization_commands,omitempty"` // aaa authorization commands N NAME
	AcctExec       []AAAList `json:"accounting_exec,omitempty"`        // aaa accounting exec NAME start-stop
	AcctCommands   []AAAList `json:"accounting_commands,omitempty"`    // aaa accounting commands N NAME stop-only|start-stop

	AuthPPP []AAAList `json:"authentication_ppp,omitempty"` // aaa authentication ppp NAME: PPPoE server and LNS (ppp_aaa.go)

	// port access control (dot1x_config.go), whose lists are named "default"
	Dot1x         []AAAList     `json:"authentication_dot1x,omitempty"`      // aaa authentication dot1x default
	AuthorNetwork []AAAList     `json:"authorization_network,omitempty"`     // aaa authorization network NAME: also PPP users
	AcctDot1x     []AAAList     `json:"accounting_dot1x,omitempty"`          // aaa accounting dot1x default start-stop
	AcctNewInfo   bool          `json:"accounting_update_newinfo,omitempty"` // aaa accounting update newinfo
	AcctUpdate    int           `json:"accounting_update_minutes,omitempty"` // aaa accounting update periodic N
	AcctNetwork   []AAAList     `json:"accounting_network,omitempty"`        // aaa accounting network NAME: VPN clients (vpn_acct.go), PPP users
	AttrLists     []AAAAttrList `json:"attribute_lists,omitempty"`           // aaa attribute list NAME (vpn_user.go)
	// DynAuthor is "aaa server radius dynamic-author" (dot1x_coa.go)
	DynAuthor *RadiusDynAuthor `json:"dynamic_author,omitempty"`

	// HTTP is "ip http authentication aaa ...": the web UI logs in through a method list
	HTTP *AAAHTTP `json:"http,omitempty"`
	// VTY are the named lists "line vty" uses instead of the default ones
	VTY *AAALine `json:"vty,omitempty"`
	// MaxFail is "aaa local authentication attempts max-fail N": a local user is
	// locked out after N failed logins in a row, until "clear aaa local user lockout"
	MaxFail int `json:"local_max_fail,omitempty"`
}

// RadiusServer is "radius server NAME".
type RadiusServer struct {
	Name       string `json:"name"`
	Address    string `json:"address"`
	AuthPort   int    `json:"auth_port,omitempty"` // default 1812
	AcctPort   int    `json:"acct_port,omitempty"` // default 1813
	Key        string `json:"key"`
	Timeout    int    `json:"timeout,omitempty"`    // seconds per try, default 5
	Retransmit int    `json:"retransmit,omitempty"` // further tries, default 3 (-1: none)
}

// TacacsServer is "tacacs server NAME".
type TacacsServer struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port,omitempty"` // default 49
	Key     string `json:"key"`
	Timeout int    `json:"timeout,omitempty"` // seconds, default 5
	Login   string `json:"login,omitempty"`   // "pap" or "" (ASCII login)
}

// AAAGroup is "aaa group server radius|tacacs+ NAME".
type AAAGroup struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"` // radius or tacacs+
	Servers []string `json:"servers,omitempty"`
	VRF     string   `json:"vrf,omitempty"`              // ip vrf forwarding
	Source  string   `json:"source_interface,omitempty"` // ip radius|tacacs source-interface
}

// AAAList is one method list. Methods are tried in order; the next one is used only
// when the one before could not answer (no server reachable), never after a reject.
type AAAList struct {
	Name    string   `json:"name"`            // "default" or a list name
	Level   int      `json:"level,omitempty"` // commands lists: privilege level 0-15
	Methods []string `json:"methods"`         // "group NAME", "local", "if-authenticated", "none"
	Mode    string   `json:"mode,omitempty"`  // accounting: start-stop or stop-only
}

// AAAHTTP is "ip http authentication aaa [login-authentication LIST]".
type AAAHTTP struct {
	Login string `json:"login,omitempty"` // default: "default"
	Exec  string `json:"exec,omitempty"`  // exec-authorization list, default: "default"
}

// AAALine names the lists of "line vty".
type AAALine struct {
	AuthorExec     string `json:"authorization_exec,omitempty"`
	AuthorCommands string `json:"authorization_commands,omitempty"` // for level 15
	AcctExec       string `json:"accounting_exec,omitempty"`
	AcctCommands   string `json:"accounting_commands,omitempty"` // for level 15
}

const (
	aaaRadiusAuthPort = 1812
	aaaRadiusAcctPort = 1813
	aaaTacacsPort     = 49
	aaaTimeout        = 5
	aaaRetransmit     = 3
)

var aaaNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$`)

// aaaSecond is a second, except for a test whose servers are not going to answer.
var aaaSecond atomic.Int64

func init() { aaaSecond.Store(int64(time.Second)) }

func aaaWait(seconds int) time.Duration {
	return time.Duration(seconds) * time.Duration(aaaSecond.Load())
}

// aaaServerLacks says why a server cannot be asked yet, "" when it can.
func aaaServerLacks(addr, key string) string {
	switch {
	case addr == "" && key == "":
		return "no address and no key"
	case addr == "":
		return "no address"
	case key == "":
		return "no key"
	}
	return ""
}

func (s RadiusServer) lacks() string { return aaaServerLacks(s.Address, s.Key) }
func (s TacacsServer) lacks() string { return aaaServerLacks(s.Address, s.Key) }

func (s RadiusServer) authPort() int { return orInt(s.AuthPort, aaaRadiusAuthPort) }
func (s RadiusServer) acctPort() int { return orInt(s.AcctPort, aaaRadiusAcctPort) }
func (s RadiusServer) timeout() int  { return orInt(s.Timeout, aaaTimeout) }
func (s RadiusServer) tries() int {
	switch {
	case s.Retransmit < 0:
		return 1
	case s.Retransmit == 0:
		return 1 + aaaRetransmit
	}
	return 1 + s.Retransmit
}
func (s TacacsServer) port() int    { return orInt(s.Port, aaaTacacsPort) }
func (s TacacsServer) timeout() int { return orInt(s.Timeout, aaaTimeout) }

// group finds a server group; "radius" and "tacacs+" are the built-in groups of every
// server of that type.
func (a *AAAConfig) group(name string) (AAAGroup, bool) {
	for _, g := range a.Groups {
		if g.Name == name {
			return g, true
		}
	}
	switch name {
	case "radius":
		g := AAAGroup{Name: name, Type: "radius", Source: a.RadiusSource}
		for _, s := range a.Radius {
			g.Servers = append(g.Servers, s.Name)
		}
		return g, true
	case "tacacs+":
		g := AAAGroup{Name: name, Type: "tacacs+", Source: a.TacacsSource}
		for _, s := range a.Tacacs {
			g.Servers = append(g.Servers, s.Name)
		}
		return g, true
	}
	return AAAGroup{}, false
}

func (a *AAAConfig) source(g AAAGroup) string {
	if g.Source != "" {
		return g.Source
	}
	if g.Type == "radius" {
		return a.RadiusSource
	}
	return a.TacacsSource
}

// list finds a method list by name (and level for command lists).
func findAAAList(lists []AAAList, name string, level int) (AAAList, bool) {
	for _, l := range lists {
		if l.Name == name && l.Level == level {
			return l, true
		}
	}
	return AAAList{}, false
}

func (a *AAAConfig) validate(c *Config) error {
	if a == nil {
		return nil
	}
	seen := map[string]bool{}
	for i := range a.Radius {
		s := &a.Radius[i]
		if err := aaaCheckServer("radius server", s.Name, s.Address, s.Key, seen); err != nil {
			return err
		}
		for _, p := range []int{s.AuthPort, s.AcctPort} {
			if p < 0 || p > 65535 {
				return fmt.Errorf("radius server %s: port %d out of range", s.Name, p)
			}
		}
		if s.Timeout < 0 || s.Timeout > 1000 {
			return fmt.Errorf("radius server %s: timeout must be 1-1000 seconds", s.Name)
		}
		if s.Retransmit < -1 || s.Retransmit > 100 {
			return fmt.Errorf("radius server %s: retransmit must be 0-100", s.Name)
		}
	}
	seen = map[string]bool{}
	for i := range a.Tacacs {
		s := &a.Tacacs[i]
		if err := aaaCheckServer("tacacs server", s.Name, s.Address, s.Key, seen); err != nil {
			return err
		}
		if s.Port < 0 || s.Port > 65535 {
			return fmt.Errorf("tacacs server %s: port %d out of range", s.Name, s.Port)
		}
		if s.Timeout < 0 || s.Timeout > 1000 {
			return fmt.Errorf("tacacs server %s: timeout must be 1-1000 seconds", s.Name)
		}
		if s.Login == "ascii" {
			s.Login = ""
		}
		if s.Login != "" && s.Login != "pap" {
			return fmt.Errorf("tacacs server %s: login-type must be ascii or pap", s.Name)
		}
	}
	seen = map[string]bool{"radius": true, "tacacs+": true}
	for _, g := range a.Groups {
		if !aaaNameRE.MatchString(g.Name) {
			return fmt.Errorf("aaa group server %q: names are letters, digits, _ . + -", g.Name)
		}
		if seen[g.Name] {
			return fmt.Errorf("aaa group server %s: defined twice, or the name of a built-in group", g.Name)
		}
		seen[g.Name] = true
		if g.Type != "radius" && g.Type != "tacacs+" {
			return fmt.Errorf("aaa group server %s: type must be radius or tacacs+", g.Name)
		}
		for _, n := range g.Servers {
			ok := g.Type == "radius" && slices.ContainsFunc(a.Radius, func(s RadiusServer) bool { return s.Name == n }) ||
				g.Type == "tacacs+" && slices.ContainsFunc(a.Tacacs, func(s TacacsServer) bool { return s.Name == n })
			if !ok {
				return fmt.Errorf("aaa group server %s %s: no %s server %s", g.Type, g.Name, strings.TrimSuffix(g.Type, "+"), n)
			}
		}
		if g.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == g.VRF }) {
			return fmt.Errorf("aaa group server %s: ip vrf forwarding %s: no such vrf", g.Name, g.VRF)
		}
		if g.Source != "" {
			if err := validIfname(g.Source); err != nil {
				return fmt.Errorf("aaa group server %s: source-interface: %w", g.Name, err)
			}
		}
	}
	for _, s := range []string{a.RadiusSource, a.TacacsSource} {
		if s != "" {
			if err := validIfname(s); err != nil {
				return fmt.Errorf("ip radius|tacacs source-interface: %w", err)
			}
		}
	}
	lists := len(a.Authentication) + len(a.AuthorExec) + len(a.AuthorCommands) + len(a.AcctExec) + len(a.AcctCommands) +
		len(a.Dot1x) + len(a.AuthorNetwork) + len(a.AcctDot1x) + len(a.AcctNetwork) + len(a.AuthPPP)
	if !a.NewModel && (lists > 0 || a.HTTP != nil || a.VTY != nil || a.MaxFail != 0 || a.DynAuthor != nil) {
		return fmt.Errorf("aaa method lists need \"aaa new-model\"")
	}
	type kind struct {
		what   string
		lists  []AAAList
		extra  []string // methods allowed besides group and local
		local  bool
		tacOnl bool
		acct   bool
		levels bool
		radius bool // RADIUS groups only, and only the default list (port access control)
		named  bool // other lists too (VPN clients, PPP users)
	}
	for _, k := range []kind{
		{what: "aaa authentication login", lists: a.Authentication, local: true},
		{what: "aaa authorization exec", lists: a.AuthorExec, local: true, extra: []string{"if-authenticated", "none"}},
		{what: "aaa authorization commands", lists: a.AuthorCommands, local: true, extra: []string{"if-authenticated", "none"}, tacOnl: true, levels: true},
		{what: "aaa accounting exec", lists: a.AcctExec, acct: true},
		{what: "aaa accounting commands", lists: a.AcctCommands, acct: true, tacOnl: true, levels: true},
		{what: "aaa authentication dot1x", lists: a.Dot1x, radius: true},
		{what: "aaa authentication ppp", lists: a.AuthPPP, radius: true, named: true, local: true, extra: []string{"none"}},
		{what: "aaa authorization network", lists: a.AuthorNetwork, radius: true, named: true, local: true, extra: []string{"if-authenticated", "none"}},
		{what: "aaa accounting dot1x", lists: a.AcctDot1x, radius: true, acct: true},
		{what: "aaa accounting network", lists: a.AcctNetwork, radius: true, acct: true, named: true},
	} {
		names := map[string]bool{}
		for _, l := range k.lists {
			id := fmt.Sprintf("%s %d", l.Name, l.Level)
			if !aaaNameRE.MatchString(l.Name) {
				return fmt.Errorf("%s %q: not a valid list name", k.what, l.Name)
			}
			if names[id] {
				return fmt.Errorf("%s %s: defined twice", k.what, l.Name)
			}
			names[id] = true
			if k.what == "aaa authentication ppp" && pppListAmbiguous(l.Name) {
				return fmt.Errorf("%s %s: \"ppp authentication\" would take this name for a protocol", k.what, l.Name)
			}
			if k.radius && !k.named && l.Name != "default" {
				return fmt.Errorf("%s %s: the only list is default", k.what, l.Name)
			}
			if l.Level < 0 || l.Level > privAdmin || !k.levels && l.Level != 0 {
				return fmt.Errorf("%s %s: level must be 0-15", k.what, l.Name)
			}
			if k.acct {
				if l.Mode != "start-stop" && l.Mode != "stop-only" {
					return fmt.Errorf("%s %s: start-stop or stop-only", k.what, l.Name)
				}
			} else if l.Mode != "" {
				return fmt.Errorf("%s %s: no accounting mode here", k.what, l.Name)
			}
			if len(l.Methods) == 0 || len(l.Methods) > 4 {
				return fmt.Errorf("%s %s: one to four methods", k.what, l.Name)
			}
			for _, m := range l.Methods {
				if g, ok := strings.CutPrefix(m, "group "); ok {
					grp, found := a.group(g)
					if !found {
						return fmt.Errorf("%s %s: no server group %s", k.what, l.Name, g)
					}
					if k.tacOnl && grp.Type != "tacacs+" {
						return fmt.Errorf("%s %s: group %s: only TACACS+ authorizes and accounts commands", k.what, l.Name, g)
					}
					if k.radius && grp.Type != "radius" {
						return fmt.Errorf("%s %s: group %s: a RADIUS group is needed", k.what, l.Name, g)
					}
					continue
				}
				if m == "local" && k.local || slices.Contains(k.extra, m) {
					continue
				}
				return fmt.Errorf("%s %s: method %q is not allowed here", k.what, l.Name, m)
			}
		}
	}
	if h := a.HTTP; h != nil {
		if _, ok := findAAAList(a.Authentication, orStr(h.Login, "default"), 0); !ok {
			return fmt.Errorf("ip http authentication aaa: no \"aaa authentication login %s\"", orStr(h.Login, "default"))
		}
		if _, ok := findAAAList(a.AuthorExec, h.Exec, 0); h.Exec != "" && !ok {
			return fmt.Errorf("ip http authentication aaa exec-authorization %s: no such list", h.Exec)
		}
	}
	if v := a.VTY; v != nil {
		for _, x := range []struct {
			what  string
			name  string
			lists []AAAList
			level int
		}{{"authorization exec", v.AuthorExec, a.AuthorExec, 0}, {"authorization commands 15", v.AuthorCommands, a.AuthorCommands, privAdmin},
			{"accounting exec", v.AcctExec, a.AcctExec, 0}, {"accounting commands 15", v.AcctCommands, a.AcctCommands, privAdmin}} {
			if x.name == "" {
				continue
			}
			if _, ok := findAAAList(x.lists, x.name, x.level); !ok {
				return fmt.Errorf("line vty %s %s: no such list", x.what, x.name)
			}
		}
		if *v == (AAALine{}) {
			a.VTY = nil
		}
	}
	seen = map[string]bool{}
	for _, l := range a.AttrLists {
		if err := l.validate(c); err != nil {
			return err
		}
		if seen[l.Name] {
			return fmt.Errorf("aaa attribute list %s: defined twice", l.Name)
		}
		seen[l.Name] = true
	}
	if a.AcctUpdate < 0 || a.AcctUpdate > 71582 {
		return fmt.Errorf("aaa accounting update periodic must be 1-71582 minutes")
	}
	if err := a.DynAuthor.validate(c); err != nil {
		return fmt.Errorf("aaa server radius dynamic-author: %w", err)
	}
	if a.MaxFail < 0 || a.MaxFail > 65535 {
		return fmt.Errorf("aaa local authentication attempts max-fail must be 1-65535")
	}
	return nil
}

func aaaCheckServer(what, name, addr, key string, seen map[string]bool) error {
	if !aaaNameRE.MatchString(name) {
		return fmt.Errorf("%s %q: names are letters, digits, _ . + -", what, name)
	}
	if seen[name] {
		return fmt.Errorf("%s %s: defined twice", what, name)
	}
	seen[name] = true
	// without an address or a key it is not used: a server is typed line by line
	if _, err := netip.ParseAddr(addr); err != nil && addr != "" {
		return fmt.Errorf("%s %s: address %q is not an IP address", what, name, addr)
	}
	if len(key) > 128 || strings.ContainsAny(key, " \t\r\n") {
		return fmt.Errorf("%s %s: the key is one word of at most 128 characters", what, name)
	}
	return nil
}

// validateAAA checks the AAA area: the aaa settings.
func validateAAA(c *Config) error {
	return c.AAA.validate(c)
}
