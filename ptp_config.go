package main

// The model of PTP (docs/ptp.md): "ptp clock ordinary|boundary domain N" with its clock ports,
// and what is made of it (planPTP). What cannot work is idle with a reason, never an error.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// PTPConfig is "ptp clock {ordinary | boundary} domain N". There is one clock.
type PTPConfig struct {
	Boundary      bool      `json:"boundary,omitempty"`
	Domain        int       `json:"domain"`
	Priority1     *int      `json:"priority1,omitempty"` // 128
	Priority2     *int      `json:"priority2,omitempty"` // 128
	LocalPriority int       `json:"local_priority,omitempty"`
	UTCOffset     *int      `json:"utc_offset,omitempty"`                      // TAI-UTC when no master tells it: 37
	Persist       int       `json:"time_properties_persist_seconds,omitempty"` // 300
	Ports         []PTPPort `json:"ports,omitempty"`
}

// PTPPort is "clock-port NAME [master | slave] [profile g8275.1] [local-priority N]".
type PTPPort struct {
	Name          string      `json:"name"`
	Role          string      `json:"role,omitempty"`    // master, slave; "" is dynamic
	Profile       string      `json:"profile,omitempty"` // g8275.1
	LocalPriority int         `json:"local_priority,omitempty"`
	Transport     string      `json:"transport,omitempty"` // ipv4, ipv6, ethernet
	Unicast       bool        `json:"unicast,omitempty"`
	Interface     string      `json:"interface,omitempty"`
	Sources       []PTPSource `json:"sources,omitempty"`
	Destinations  []string    `json:"destinations,omitempty"`
	P2P           bool        `json:"peer_delay,omitempty"`          // delay-mechanism p2p
	Sync          *int        `json:"sync_interval,omitempty"`       // log2 of seconds
	Announce      *int        `json:"announce_interval,omitempty"`   //
	DelayReq      *int        `json:"delay_req_interval,omitempty"`  //
	Timeout       int         `json:"announce_timeout,omitempty"`    // in announce intervals: 3
	Asymmetry     int         `json:"delay_asymmetry_ns,omitempty"`  // master to slave takes so much longer than the mean
	Software      bool        `json:"software_timestamps,omitempty"` // time-stamping software
}

// PTPSource is "clock source ADDRESS [PRIORITY]".
type PTPSource struct {
	Address  string `json:"address"`
	Priority int    `json:"priority,omitempty"` // 0-2, 2 is preferred
}

const (
	ptpTelecom     = "g8275.1"
	ptpMaxPorts    = 32
	ptpMaxUnicast  = 64
	ptpDefPersist  = 300
	ptpProtocolPTP = "ptp" // SystemConfig.ClockProtocol
)

// ptpRange checks a number that may be missing.
func ptpRange(what string, v *int, lo, hi int) error {
	if v != nil && (*v < lo || *v > hi) {
		return fmt.Errorf("%s must be %d to %d", what, lo, hi)
	}
	return nil
}

func (p *PTPConfig) validate() error {
	if p == nil {
		return nil
	}
	if p.Domain < 0 || p.Domain > 127 {
		return fmt.Errorf("domain must be 0-127")
	}
	for _, e := range []error{ptpRange("priority1", p.Priority1, 0, 255), ptpRange("priority2", p.Priority2, 0, 255),
		ptpRange("utc-offset", p.UTCOffset, 0, 255)} {
		if e != nil {
			return e
		}
	}
	if p.LocalPriority < 0 || p.LocalPriority > 255 {
		return fmt.Errorf("local-priority must be 1-255")
	}
	if p.Persist < 0 || p.Persist > 1000000 {
		return fmt.Errorf("time-properties persist must be 1-1000000 seconds")
	}
	if len(p.Ports) > ptpMaxPorts {
		return fmt.Errorf("at most %d clock ports", ptpMaxPorts)
	}
	seen := map[string]bool{}
	for i := range p.Ports {
		q := &p.Ports[i]
		if err := q.validate(); err != nil {
			return fmt.Errorf("clock-port %s: %w", q.Name, err)
		}
		if seen[q.Name] {
			return fmt.Errorf("clock-port %s is configured twice", q.Name)
		}
		seen[q.Name] = true
	}
	return nil
}

func (q *PTPPort) validate() error {
	if err := validObjName(q.Name); err != nil {
		return errors.New("the name is 1-64 letters, digits, '-', '_' or '.'")
	}
	if !slices.Contains([]string{"", "master", "slave"}, q.Role) {
		return fmt.Errorf("role %q is not master or slave", q.Role)
	}
	if q.Profile != "" && q.Profile != ptpTelecom {
		return fmt.Errorf("profile %q is not known (%s)", q.Profile, ptpTelecom)
	}
	if !slices.Contains([]string{"", "ipv4", "ipv6", "ethernet"}, q.Transport) {
		return fmt.Errorf("transport %q is not ipv4, ipv6 or ethernet", q.Transport)
	}
	if q.LocalPriority < 0 || q.LocalPriority > 255 {
		return fmt.Errorf("local-priority must be 1-255")
	}
	if q.Transport != "" || q.Interface != "" {
		if err := validIfname(q.Interface); err != nil {
			return fmt.Errorf("transport interface: %w", err)
		}
	}
	for _, e := range []error{ptpRange("sync interval", q.Sync, -7, 1), ptpRange("announce interval", q.Announce, -3, 3),
		ptpRange("delay-req interval", q.DelayReq, -7, 3)} {
		if e != nil {
			return e
		}
	}
	if q.Timeout < 0 || q.Timeout > 10 || q.Timeout == 1 {
		return fmt.Errorf("announce timeout must be 2-10")
	}
	if q.Asymmetry < -1e9 || q.Asymmetry > 1e9 {
		return fmt.Errorf("delay-asymmetry must be within a second")
	}
	if len(q.Sources) > ptpMaxUnicast || len(q.Destinations) > ptpMaxUnicast {
		return fmt.Errorf("at most %d clock sources and destinations", ptpMaxUnicast)
	}
	seen := map[string]bool{}
	addr := func(what string, s *string) error {
		a, err := netip.ParseAddr(*s)
		if err != nil || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" {
			return fmt.Errorf("%s: bad address %q", what, *s)
		}
		*s = a.Unmap().String()
		if seen[what+*s] {
			return fmt.Errorf("%s %s is configured twice", what, *s)
		}
		seen[what+*s] = true
		return nil
	}
	for i := range q.Sources {
		if err := addr("clock source", &q.Sources[i].Address); err != nil {
			return err
		}
		if p := q.Sources[i].Priority; p < 0 || p > 2 {
			return fmt.Errorf("clock source %s: priority must be 0-2", q.Sources[i].Address)
		}
	}
	for i := range q.Destinations {
		if err := addr("clock destination", &q.Destinations[i]); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validatePTP() error {
	if s := c.System; s != nil && s.ClockProtocol != "" && s.ClockProtocol != ptpProtocolPTP {
		return fmt.Errorf("clock protocol %q is not ntp or ptp", s.ClockProtocol)
	}
	if err := c.PTP.validate(); err != nil {
		return fmt.Errorf("ptp clock: %w", err)
	}
	return nil
}

// ptpSteersClock is "clock protocol ptp".
func (c *Config) ptpSteersClock() bool {
	return c.System != nil && c.System.ClockProtocol == ptpProtocolPTP
}

// ---------------------------------------------------------------- plan

// ptpPortPlan is a clock port as it runs.
type ptpPortPlan struct {
	Name      string
	Cfg       ptpPortCfg
	Transport string // ipv4, ipv6, ethernet
	Iface     string
	VRF       string
	Loopback  bool // unicast from this interface's address, wherever the routes go
	Software  bool
	Why       string // it does nothing, because...
}

// ptpPlan is the clock as it runs; it depends on the configuration only.
type ptpPlan struct {
	Boundary bool
	Clock    ptpClockCfg
	Ports    []ptpPortPlan
	Steer    bool // clock protocol ptp
}

func ptpInt(v *int, def int) int {
	if v == nil {
		return def
	}
	return *v
}

// planPTP works out the ports; nil without a clock.
func planPTP(c *Config) *ptpPlan {
	p := c.PTP
	if p == nil {
		return nil
	}
	pl := &ptpPlan{Boundary: p.Boundary, Steer: c.ptpSteersClock(), Clock: ptpClockCfg{Domain: uint8(p.Domain),
		Priority1: uint8(ptpInt(p.Priority1, 128)), Priority2: uint8(ptpInt(p.Priority2, 128)), LocalPrio: uint8(orInt(p.LocalPriority, 128)),
		UTC: ptpInt(p.UTCOffset, ptpDefaultUTC), Persist: time.Duration(orInt(p.Persist, ptpDefPersist)) * time.Second}}
	l2 := map[string]string{}
	if c.L2 != nil {
		for _, q := range c.L2.Ports {
			switch {
			case q.ChannelGroup != 0:
				l2[q.Name] = "a member of a port channel"
			case q.Mode != "" || q.Switchport || q.BridgeGroup != 0:
				l2[q.Name] = "a layer 2 port: use the VLAN or bridge interface"
			}
		}
	}
	used := map[string]string{}
	active, telecom := "", ""
	for _, q := range p.Ports {
		x := ptpPortPlan{Name: q.Name, Transport: q.Transport, Iface: q.Interface, VRF: c.vrfOf(q.Interface), Software: q.Software,
			Loopback: q.Unicast && isLoopbackName(q.Interface)}
		x.Cfg = ptpPortCfg{Role: map[string]ptpRole{"": ptpDynamic, "master": ptpMasterOnly, "slave": ptpSlaveOnly}[q.Role],
			Telecom: q.Profile != "", LocalPrio: uint8(orInt(q.LocalPriority, 128)), Unicast: q.Unicast, P2P: q.P2P,
			Timeout: orInt(q.Timeout, 3), Asymmetry: float64(q.Asymmetry)}
		def := [3]int{0, 1, 0} // sync, announce, delay request: the default profile (annex I)
		if x.Cfg.Telecom {
			def = [3]int{-4, -3, -4}
		}
		x.Cfg.Sync, x.Cfg.Announce, x.Cfg.DelayReq = int8(ptpInt(q.Sync, def[0])), int8(ptpInt(q.Announce, def[1])), int8(ptpInt(q.DelayReq, def[2]))
		for _, s := range q.Sources {
			x.Cfg.Sources = append(x.Cfg.Sources, ptpSource{netip.MustParseAddr(s.Address), s.Priority})
		}
		for _, s := range q.Destinations {
			x.Cfg.Dests = append(x.Cfg.Dests, netip.MustParseAddr(s))
		}
		x.Why = ptpPortProblem(p, &q, &x)
		if x.Why == "" && l2[q.Interface] != "" {
			x.Why = q.Interface + " is " + l2[q.Interface]
		}
		profile := orStr(q.Profile, "default")
		if x.Why == "" {
			switch other := used[q.Interface]; {
			case other != "":
				x.Why = "clock-port " + other + " uses interface " + q.Interface + " already"
			case !p.Boundary && active != "":
				x.Why = "an ordinary clock has one port, " + active + " (\"ptp clock boundary\" has several)"
			case telecom != "" && telecom != profile:
				x.Why = "all ports of a clock have the same profile"
			}
		}
		if x.Why == "" {
			used[q.Interface], active, telecom = q.Name, orStr(active, q.Name), profile
		}
		pl.Ports = append(pl.Ports, x)
	}
	return pl
}

func isLoopbackName(n string) bool { return n == "lo" || loopbackRE.MatchString(n) }

// ptpPortProblem says what is missing or contradictory in one port.
func ptpPortProblem(p *PTPConfig, q *PTPPort, x *ptpPortPlan) string {
	if q.Transport == "" {
		return "\"transport\" is missing"
	}
	if q.Profile != "" {
		switch {
		case q.Transport != "ethernet":
			return "profile g8275.1 needs \"transport ethernet multicast\""
		case p.Domain < 24 || p.Domain > 43:
			return "profile g8275.1 needs a domain from 24 to 43"
		case q.P2P:
			return "profile g8275.1 has no peer delay"
		}
	}
	if !q.Unicast {
		if isLoopbackName(q.Interface) {
			return "multicast cannot be used on a loopback interface"
		}
		return ""
	}
	switch {
	case q.Transport == "ethernet":
		return "ethernet is multicast only"
	case q.P2P:
		return "peer delay needs multicast"
	}
	for _, a := range slices.Concat(x.Cfg.Dests, func() (o []netip.Addr) {
		for _, s := range x.Cfg.Sources {
			o = append(o, s.Addr)
		}
		return o
	}()) {
		if a.Is4() != (q.Transport == "ipv4") {
			return a.String() + " is not an " + map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[q.Transport] + " address"
		}
	}
	switch {
	case q.Role == "master" && len(q.Destinations) == 0:
		return "\"clock destination\" is missing"
	case q.Role == "slave" && len(q.Sources) == 0:
		return "\"clock source\" is missing"
	case len(q.Destinations)+len(q.Sources) == 0:
		return "\"clock source\" or \"clock destination\" is missing"
	}
	return ""
}

// ---------------------------------------------------------------- firewall

// ptp lets the messages of the clock ports in (firewall_allow.go). A port is configured on its
// interface by name, so that it may be a WAN interface too.
func (a *allowList) ptp() {
	pl := planPTP(a.c)
	if pl == nil {
		return
	}
	for _, p := range pl.Ports {
		if p.Why != "" || p.Transport == "ethernet" {
			continue
		}
		fam := map[string]string{"ipv4": "ip", "ipv6": "ip6"}[p.Transport]
		if !p.Cfg.Unicast {
			a.add("ptp", "%smeta nfproto %s udp dport 319-320", a.ifaces([]string{p.Iface}), p.Transport)
			continue
		}
		in := ""
		if !p.Loopback {
			in = a.ifaces([]string{p.Iface})
		} else if p.VRF != "" {
			in = "iifname " + nftNames([]string{p.VRF}) + " "
		}
		for _, s := range p.Cfg.Sources {
			a.add("ptp", "%s%s saddr %s udp dport 319-320", in, fam, s.Addr)
		}
		for _, d := range p.Cfg.Dests {
			a.add("ptp", "%s%s saddr %s udp dport 319-320", in, fam, d)
		}
	}
}

// ptpVPPModes keeps ports with PTP over Ethernet in the kernel: VPP does not know EtherType
// 0x88F7, so it refuses to hand its frames to Linux. PTP over UDP works through the mirror.
func ptpVPPModes(c *Config, set func(name, why string)) {
	if c.PTP == nil {
		return
	}
	for _, p := range c.PTP.Ports {
		if p.Transport != "ethernet" || p.Interface == "" {
			continue
		}
		name := p.Interface
		if m := subIfaceRE.FindStringSubmatch(name); m != nil {
			name = m[1]
		}
		set(name, "PTP over Ethernet")
	}
}
