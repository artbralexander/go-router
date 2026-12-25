package main

// ============================================================================
// Port access control: IEEE 802.1X authenticator and MAC authentication bypass, as
// the IOS authentication manager. See docs/dot1x.md.
//
//	aaa new-model
//	aaa authentication dot1x default group radius
//	aaa authorization network default group radius
//	dot1x system-auth-control
//	interface eth2
//	 switchport mode access
//	 authentication port-control auto
//	 authentication host-mode multi-auth
//	 dot1x pae authenticator
//	 mab
//
// This file holds the model and its validation. The frames are in eapol_msg.go, the
// kernel programs that close the ports in dot1x_bpf.go, the state machines in
// dot1x.go, what RADIUS is asked and answers in dot1x_radius.go, CoA in dot1x_coa.go.
// ============================================================================

import (
	"fmt"
	"slices"
	"strings"
)

// Dot1xConfig is the global part and the ports.
type Dot1xConfig struct {
	SystemAuthControl bool        `json:"system_auth_control,omitempty"`        // "dot1x system-auth-control"
	CriticalEAPOL     bool        `json:"critical_eapol,omitempty"`             // "dot1x critical eapol"
	GuestSupplicant   bool        `json:"guest_vlan_supplicant,omitempty"`      // "dot1x guest-vlan supplicant"
	RecoveryDelay     int         `json:"critical_recovery_delay_ms,omitempty"` // "authentication critical recovery delay"
	Ports             []Dot1xPort `json:"ports,omitempty"`
}

const (
	dot1xAuto        = "auto"
	dot1xForceUnauth = "force-unauthorized"
	dot1xForceAuth   = "force-authorized" // the default, stored as ""

	dot1xSingleHost  = "single-host" // the default, stored as ""
	dot1xMultiHost   = "multi-host"
	dot1xMultiDomain = "multi-domain"
	dot1xMultiAuth   = "multi-auth"

	dot1xMethod = "dot1x"
	dot1xMAB    = "mab"

	dot1xViolShutdown = "shutdown" // the default, stored as ""
	dot1xViolRestrict = "restrict"
	dot1xViolProtect  = "protect"
	dot1xViolReplace  = "replace"
)

// Defaults of IOS.
const (
	dot1xTxPeriod     = 30
	dot1xQuietPeriod  = 60
	dot1xSuppTimeout  = 30
	dot1xMaxReq       = 2
	dot1xMaxReauthReq = 2
	dot1xReauthTime   = 3600
	dot1xRestart      = 60
	dot1xFailRetry    = 2
)

// Dot1xPort holds an interface's "authentication", "dot1x" and "mab" lines.
type Dot1xPort struct {
	Interface string `json:"interface"`
	Control   string `json:"port_control,omitempty"` // auto, force-unauthorized; "" is force-authorized
	PAE       bool   `json:"pae_authenticator,omitempty"`
	MAB       bool   `json:"mab,omitempty"`
	HostMode  string `json:"host_mode,omitempty"`
	Open      bool   `json:"open,omitempty"` // traffic passes before authentication too
	// Order is the order the methods are tried in, Priority which one may take over a
	// host that another method authorized (default: the order)
	Order     []string `json:"order,omitempty"`
	Priority  []string `json:"priority,omitempty"`
	Violation string   `json:"violation,omitempty"`
	ControlIn bool     `json:"control_direction_in,omitempty"` // only what the hosts send is blocked

	Periodic         bool `json:"periodic,omitempty"`
	Reauth           int  `json:"reauthenticate_seconds,omitempty"`
	ReauthServer     bool `json:"reauthenticate_server,omitempty"` // the server's Session-Timeout
	Restart          int  `json:"restart_seconds,omitempty"`
	Inactivity       int  `json:"inactivity_seconds,omitempty"`
	InactivityServer bool `json:"inactivity_server,omitempty"` // the server's Idle-Timeout

	GuestVLAN      int  `json:"guest_vlan,omitempty"`     // event no-response action authorize vlan
	FailVLAN       int  `json:"auth_fail_vlan,omitempty"` // event fail action authorize vlan
	FailRetry      *int `json:"auth_fail_retry,omitempty"`
	FailNext       bool `json:"fail_next_method,omitempty"`           // event fail action next-method
	Critical       bool `json:"critical,omitempty"`                   // event server dead action authorize
	CriticalVLAN   int  `json:"critical_vlan,omitempty"`              // ... vlan N
	CriticalVoice  bool `json:"critical_voice,omitempty"`             // ... voice
	CriticalReinit int  `json:"critical_reinitialize_vlan,omitempty"` // event server dead action reinitialize vlan
	AliveReinit    bool `json:"server_alive_reinitialize,omitempty"`

	TxPeriod      int `json:"tx_period,omitempty"`
	QuietPeriod   int `json:"quiet_period,omitempty"`
	SuppTimeout   int `json:"supp_timeout,omitempty"`
	ServerTimeout int `json:"server_timeout,omitempty"` // 0: the timeouts of the RADIUS servers
	MaxReq        int `json:"max_req,omitempty"`
	MaxReauthReq  int `json:"max_reauth_req,omitempty"`
}

func (p *Dot1xPort) hostMode() string  { return orStr(p.HostMode, dot1xSingleHost) }
func (p *Dot1xPort) violation() string { return orStr(p.Violation, dot1xViolShutdown) }
func (p *Dot1xPort) control() string   { return orStr(p.Control, dot1xForceAuth) }
func (p *Dot1xPort) failRetry() int {
	if p.FailRetry != nil {
		return *p.FailRetry
	}
	return dot1xFailRetry
}

// methods are what a host goes through, in order: the enabled ones.
func (p *Dot1xPort) methods(system bool) []string {
	order := p.Order
	if len(order) == 0 {
		order = []string{dot1xMethod, dot1xMAB}
	}
	var out []string
	for _, m := range order {
		if m == dot1xMethod && p.PAE && system || m == dot1xMAB && p.MAB {
			out = append(out, m)
		}
	}
	return out
}

// outranks tells whether method a may take a host over from method b.
func (p *Dot1xPort) outranks(a, b string) bool {
	prio := p.Priority
	if len(prio) == 0 {
		prio = p.Order
	}
	if len(prio) == 0 {
		prio = []string{dot1xMethod, dot1xMAB}
	}
	ia, ib := slices.Index(prio, a), slices.Index(prio, b)
	return ia >= 0 && (ib < 0 || ia < ib)
}

func (d *Dot1xConfig) port(name string) *Dot1xPort {
	if d == nil {
		return nil
	}
	for i := range d.Ports {
		if d.Ports[i].Interface == name {
			return &d.Ports[i]
		}
	}
	return nil
}

// enforced tells whether a port is closed until something authorizes it. As on IOS,
// "no dot1x system-auth-control" turns 802.1X off on every port: a port in mode auto is
// then closed only when MAC authentication bypass is on it.
func (d *Dot1xConfig) enforced(p *Dot1xPort) bool {
	switch p.Control {
	case dot1xForceUnauth:
		return true
	case dot1xAuto:
		return d.SystemAuthControl || p.MAB
	}
	return false
}

// dot1xEnforced are the names of the closed ports of a configuration, sorted.
func dot1xEnforced(c *Config) []string {
	var out []string
	if c.Dot1x != nil {
		for i := range c.Dot1x.Ports {
			if p := &c.Dot1x.Ports[i]; c.Dot1x.enforced(p) {
				out = append(out, p.Interface)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (p *Dot1xPort) empty() bool {
	q := *p
	q.Interface = ""
	return q.Control == "" && !q.PAE && !q.MAB && q.HostMode == "" && !q.Open && len(q.Order)+len(q.Priority) == 0 && q.Violation == "" &&
		!q.ControlIn && !q.Periodic && q.Reauth == 0 && !q.ReauthServer && q.Restart == 0 && q.Inactivity == 0 && !q.InactivityServer &&
		q.GuestVLAN == 0 && q.FailVLAN == 0 && q.FailRetry == nil && !q.FailNext && !q.Critical && q.CriticalVLAN == 0 && !q.CriticalVoice &&
		q.CriticalReinit == 0 && !q.AliveReinit && q.TxPeriod == 0 && q.QuietPeriod == 0 && q.SuppTimeout == 0 && q.ServerTimeout == 0 && q.MaxReq == 0 && q.MaxReauthReq == 0
}

// global tells whether there is a setting that belongs to no port.
func (d *Dot1xConfig) global() bool {
	return d.SystemAuthControl || d.CriticalEAPOL || d.GuestSupplicant || d.RecoveryDelay != 0
}

func validateDot1x(c *Config) error {
	d := c.Dot1x
	if d == nil {
		return nil
	}
	if d.RecoveryDelay < 0 || d.RecoveryDelay > 10000 {
		return fmt.Errorf("authentication critical recovery delay: 1-10000 milliseconds")
	}
	// a line that states a default leaves nothing behind
	d.Ports = slices.DeleteFunc(d.Ports, func(p Dot1xPort) bool { return p.empty() })
	if len(d.Ports) == 0 {
		d.Ports = nil
		if !d.global() {
			c.Dot1x = nil
			return nil
		}
	}
	seen := map[string]bool{}
	for i := range d.Ports {
		p := &d.Ports[i]
		if err := p.validate(c); err != nil {
			return fmt.Errorf("interface %s: %w", p.Interface, err)
		}
		if seen[p.Interface] {
			return fmt.Errorf("dot1x: interface %s twice", p.Interface)
		}
		seen[p.Interface] = true
	}
	return nil
}

func (p *Dot1xPort) validate(c *Config) error {
	if err := validIfname(p.Interface); err != nil {
		return err
	}
	for _, x := range []struct {
		what string
		val  *string
		def  string
		ok   []string
	}{
		{"authentication port-control", &p.Control, dot1xForceAuth, []string{dot1xAuto, dot1xForceUnauth}},
		{"authentication host-mode", &p.HostMode, dot1xSingleHost, []string{dot1xMultiHost, dot1xMultiDomain, dot1xMultiAuth}},
		{"authentication violation", &p.Violation, dot1xViolShutdown, []string{dot1xViolRestrict, dot1xViolProtect, dot1xViolReplace}},
	} {
		if *x.val == x.def {
			*x.val = ""
		}
		if *x.val != "" && !slices.Contains(x.ok, *x.val) {
			return fmt.Errorf("%s: %q is not one of %s", x.what, *x.val, strings.Join(append([]string{x.def}, x.ok...), ", "))
		}
	}
	for _, x := range []struct {
		what string
		list []string
	}{{"order", p.Order}, {"priority", p.Priority}} {
		if len(x.list) > 2 || len(x.list) == 2 && x.list[0] == x.list[1] ||
			slices.ContainsFunc(x.list, func(m string) bool { return m != dot1xMethod && m != dot1xMAB }) {
			return fmt.Errorf("authentication %s: dot1x and mab, each once", x.what)
		}
	}
	for _, x := range []struct {
		what     string
		v        int
		min, max int
	}{
		{"authentication timer reauthenticate", p.Reauth, 1, 65535}, {"authentication timer restart", p.Restart, 1, 65535},
		{"authentication timer inactivity", p.Inactivity, 1, 65535},
		{"dot1x timeout tx-period", p.TxPeriod, 1, 65535}, {"dot1x timeout quiet-period", p.QuietPeriod, 1, 65535},
		{"dot1x timeout supp-timeout", p.SuppTimeout, 1, 65535}, {"dot1x timeout server-timeout", p.ServerTimeout, 1, 65535},
		{"dot1x max-req", p.MaxReq, 1, 10}, {"dot1x max-reauth-req", p.MaxReauthReq, 1, 10},
		{"authentication event no-response action authorize vlan", p.GuestVLAN, 1, 4094},
		{"authentication event fail action authorize vlan", p.FailVLAN, 1, 4094},
		{"authentication event server dead action authorize vlan", p.CriticalVLAN, 1, 4094},
		{"authentication event server dead action reinitialize vlan", p.CriticalReinit, 1, 4094},
	} {
		if x.v != 0 && (x.v < x.min || x.v > x.max) {
			return fmt.Errorf("%s: %d-%d", x.what, x.min, x.max)
		}
	}
	if p.FailRetry != nil && (*p.FailRetry < 0 || *p.FailRetry > 5) {
		return fmt.Errorf("authentication event fail retry: 0-5")
	}
	if p.ReauthServer && p.Reauth != 0 || p.InactivityServer && p.Inactivity != 0 {
		return fmt.Errorf("authentication timer: seconds or server, not both")
	}
	if p.FailNext && p.FailVLAN != 0 {
		return fmt.Errorf("authentication event fail: authorize a VLAN or go to the next method, not both")
	}
	if p.CriticalVLAN != 0 {
		p.Critical = true
	}
	if p.Control == "" {
		return nil // nothing is closed: the lines wait for port-control
	}
	// from here on the port is closed: only where a frame cannot get around it
	name := p.Interface
	if name == "lo" || managedRE.MatchString(name) || loopbackRE.MatchString(name) {
		return fmt.Errorf("authentication port-control: needs a physical port, not a port-channel, bridge, VLAN interface, loopback or subinterface")
	}
	for _, ic := range c.Interfaces {
		if ic.Name == name && (ic.GRE != nil || ic.WireGuard != nil) {
			return fmt.Errorf("authentication port-control: needs a physical port, not a tunnel")
		}
	}
	if l := c.L2.port(name); l != nil {
		switch {
		case l.Mode == "trunk":
			return fmt.Errorf("authentication port-control: needs \"switchport mode access\": a trunk carries other switches' hosts")
		case l.ChannelGroup != 0:
			return fmt.Errorf("authentication port-control: not on a member of port-channel %d", l.ChannelGroup)
		}
	}
	// the MPLS fast path is an XDP program: it forwards before the port is checked
	if m := c.MPLS; m != nil && slices.Contains(m.Interfaces, name) || slices.Contains(c.MPLSBGPForwarding, name) {
		return fmt.Errorf("authentication port-control: not on an MPLS interface")
	}
	if p.GuestVLAN != 0 || p.FailVLAN != 0 || p.CriticalVLAN != 0 || p.CriticalReinit != 0 {
		if !dot1xSwitched(c, name) {
			return fmt.Errorf("guest, auth-fail and critical VLANs need \"switchport mode access\"")
		}
		if c.L2.port(name).pvlan() {
			return fmt.Errorf("guest, auth-fail and critical VLANs: not on a private VLAN port, which stays in its VLAN")
		}
	}
	return nil
}

// dot1xSwitched tells whether a port is an access port of the switch, the only kind
// whose VLAN can change; private VLAN ports are access ports that keep theirs.
func dot1xSwitched(c *Config, name string) bool {
	l := c.L2.port(name)
	return l != nil && l.isSwitchport() && l.Mode != "trunk"
}

// dot1xVLANID finds a VLAN a RADIUS server named by number or name. Like IOS it must
// exist on the router: declared, or used by an interface.
func dot1xVLANID(c *Config, s string) (int, error) {
	id := 0
	if n := atoi(s); n > 0 && fmt.Sprint(n) == s {
		id = n
	}
	if l := c.L2; l != nil {
		for _, v := range l.VLANs {
			if v.ID == id || id == 0 && v.Name != "" && v.Name == s {
				if v.Private != "" { // an access port in it would reach everybody
					return 0, fmt.Errorf("VLAN %q is a private VLAN, for ports in a private-vlan mode only", s)
				}
				return v.ID, nil
			}
		}
		for i := range l.Ports {
			if p := &l.Ports[i]; id != 0 && p.isSwitchport() && p.Mode != "trunk" && p.access() == id {
				return id, nil
			}
		}
	}
	for _, ic := range c.Interfaces {
		if id != 0 && ic.Name == fmt.Sprintf("vlan%d", id) {
			return id, nil
		}
	}
	return 0, fmt.Errorf("VLAN %q does not exist here (define it with \"vlan N\")", s)
}

// dot1xWarnings are settings that leave a port open or closed for good.
func dot1xWarnings(c *Config) []string {
	d := c.Dot1x
	if d == nil {
		return nil
	}
	var out []string
	haveList := false
	if a := c.AAA; a != nil && a.NewModel {
		_, haveList = findAAAList(a.Dot1x, "default", 0)
	}
	for i := range d.Ports {
		p := &d.Ports[i]
		if p.Control != dot1xAuto {
			continue
		}
		switch {
		case !d.enforced(p):
			out = append(out, p.Interface+": open, because 802.1X is off (dot1x system-auth-control)")
		case len(p.methods(d.SystemAuthControl)) == 0:
			out = append(out, p.Interface+": closed for good, because it has no method (dot1x pae authenticator, mab)")
		case !haveList:
			out = append(out, p.Interface+": closed for good, because there is no \"aaa authentication dot1x default group radius\"")
		}
	}
	return out
}
