package main

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Ethernet connectivity fault management (IEEE 802.1ag, IOS "ethernet cfm"), see
// docs/ethernet-oam.md: the model, its validation, and the plan, which turns domains,
// services and interface lines into maintenance points. The state machines are in
// cfm_engine.go, the kernel and the daemon in cfm_run.go.

// CFMConfig is every "ethernet cfm" line.
type CFMConfig struct {
	Enabled bool        `json:"enabled,omitempty"` // ethernet cfm global
	IEEE    bool        `json:"ieee,omitempty"`    // ethernet cfm ieee: accepted, the only format there is
	Domains []CFMDomain `json:"domains,omitempty"`
	MEPs    []CFMMEP    `json:"meps,omitempty"`
	MIPs    []CFMMIP    `json:"mips,omitempty"`
	Alarm   CFMAlarm    `json:"alarm,omitzero"`
	// traceroute cache
	CacheSize int `json:"traceroute_cache_size,omitempty"` // entries, default 100
	CacheHold int `json:"traceroute_cache_hold,omitempty"` // minutes, default 100
}

// CFMAlarm is "ethernet cfm alarm ...": which defects are reported, and when.
type CFMAlarm struct {
	Notification string `json:"notification,omitempty"` // default mac-remote-error-xcon
	Delay        int    `json:"delay,omitempty"`        // ms, default 2500
	Reset        int    `json:"reset,omitempty"`        // ms, default 10000
}

// CFMDomain is a maintenance domain.
type CFMDomain struct {
	Name     string       `json:"name"`
	Level    int          `json:"level"`
	ID       string       `json:"id,omitempty"`                // "" (the name), null, "dns NAME" or "mac MAC NUMBER"
	Archive  int          `json:"archive_hold_time,omitempty"` // minutes, default 100
	MIPAuto  string       `json:"mip_auto_create,omitempty"`   // "", all or lower-mep-only
	Services []CFMService `json:"services,omitempty"`
}

// CFMService is a maintenance association: one VLAN, link or layer 2 VPN circuit.
type CFMService struct {
	// Name is the short name as IOS writes it: NAME, 0-65535, "vlan-id N", "vpn-id
	// OUI:INDEX" or "icc CODE ID"
	Name         string `json:"name"`
	VLAN         int    `json:"vlan,omitempty"`
	Port         bool   `json:"port,omitempty"`
	BridgeDomain int    `json:"bridge_domain,omitempty"`
	Xconnect     bool   `json:"xconnect,omitempty"`
	Down         bool   `json:"down,omitempty"` // direction down
	CC           bool   `json:"continuity_check,omitempty"`
	Interval     string `json:"interval,omitempty"`       // default 10s
	Loss         int    `json:"loss_threshold,omitempty"` // default 3
	Static       bool   `json:"static_rmep,omitempty"`
	MPIDs        []int  `json:"mpids,omitempty"` // the MEP IDs there are; none is any
	MaxMEPs      int    `json:"max_meps,omitempty"`
	MIPAuto      string `json:"mip_auto_create,omitempty"` // "" (as the domain), all, lower-mep-only or none
	Cos          *int   `json:"cos,omitempty"`             // priority of the CCMs' tag, default 7
}

// CFMMEP is "ethernet cfm mep domain ..." on an interface.
type CFMMEP struct {
	Interface string `json:"interface"`
	Domain    string `json:"domain"`
	MPID      int    `json:"mpid"`
	// one of these names the service
	VLAN    int    `json:"vlan,omitempty"`
	Port    bool   `json:"port,omitempty"`
	Service string `json:"service,omitempty"`
}

// CFMMIP is "ethernet cfm mip level ..." on an interface.
type CFMMIP struct {
	Interface string `json:"interface"`
	Level     int    `json:"level"`
	VLANs     string `json:"vlans,omitempty"` // "" is every VLAN with a service at the level
}

const (
	cfmMIPAll      = "all"
	cfmMIPLower    = "lower-mep-only"
	cfmMIPNone     = "none"
	cfmMaxMPID     = 8191
	cfmDefMaxMEPs  = 100
	cfmDefArchive  = 100
	cfmDefDelay    = 2500
	cfmDefReset    = 10000
	cfmDefCache    = 100
	cfmDefCacheAge = 100
)

var cfmIntervals = []struct {
	name string
	code int
}{{"100ms", 3}, {"1s", 4}, {"10s", 5}, {"1m", 6}, {"10m", 7}}

func cfmIntervalName(code int) string {
	for _, i := range cfmIntervals {
		if i.code == code {
			return i.name
		}
	}
	return map[int]string{1: "3.3ms", 2: "10ms"}[code]
}

// Defects, by rising priority (802.1Q table 20-1).
const (
	cfmDefRDI    = 1
	cfmDefMAC    = 2
	cfmDefRemote = 3
	cfmDefError  = 4
	cfmDefXcon   = 5
)

var cfmDefectNames = [...]string{"", "RDICCM", "MACstatus", "RemoteCCM", "ErrorCCM", "XconCCM"}

// cfmNotifications are the lowest priorities that raise an alarm, by IOS's names.
var cfmNotifications = []struct {
	name string
	low  int
	help string
}{
	{"all", cfmDefRDI, "Every defect"},
	{"mac-remote-error-xcon", cfmDefMAC, "Every defect but RDI (default)"},
	{"remote-error-xcon", cfmDefRemote, "Lost remote MEPs, wrong and cross-connected CCMs"},
	{"error-xcon", cfmDefError, "Wrong and cross-connected CCMs"},
	{"xcon", cfmDefXcon, "Cross-connected CCMs"},
	{"none", 6, "No defect"},
}

func (a CFMAlarm) lowest() int {
	for _, n := range cfmNotifications {
		if n.name == a.Notification {
			return n.low
		}
	}
	return cfmDefMAC
}

func (c *CFMConfig) empty() bool {
	return !c.Enabled && !c.IEEE && len(c.Domains)+len(c.MEPs)+len(c.MIPs) == 0 && c.Alarm == (CFMAlarm{}) && c.CacheSize == 0 && c.CacheHold == 0
}

func (c *CFMConfig) domain(name string) *CFMDomain {
	if c == nil {
		return nil
	}
	for i := range c.Domains {
		if c.Domains[i].Name == name {
			return &c.Domains[i]
		}
	}
	return nil
}

func (d *CFMDomain) service(name string) *CFMService {
	for i := range d.Services {
		if d.Services[i].Name == name {
			return &d.Services[i]
		}
	}
	return nil
}

func (s *CFMService) period() int {
	for _, i := range cfmIntervals {
		if i.name == s.Interval {
			return i.code
		}
	}
	return 5
}

func (s *CFMService) cos() int {
	if s.Cos != nil {
		return *s.Cos
	}
	return 7
}

// of is what the service runs on, in words.
func (s *CFMService) of() string {
	switch {
	case s.VLAN != 0:
		return "vlan " + strconv.Itoa(s.VLAN)
	case s.BridgeDomain != 0:
		return "bridge-domain " + strconv.Itoa(s.BridgeDomain)
	case s.Xconnect:
		return "xconnect"
	}
	return "port"
}

func (s *CFMService) up() bool { return !s.Port && !s.Down }

var (
	cfmNameRE = regexp.MustCompile(`^[\x21-\x7e]{1,43}$`)
	cfmVPNRE  = regexp.MustCompile(`^([0-9a-fA-F]{1,6}):([0-9a-fA-F]{1,8})$`)
	cfmICCRE  = regexp.MustCompile(`^([A-Za-z0-9]{1,6}) ([A-Za-z0-9]{1,12})$`)
	cfmDNSRE  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,43}$`)
)

// maidName is a name as the MAID carries it: format, length, value.
func (d *CFMDomain) maidName() ([]byte, error) {
	kind, arg, _ := strings.Cut(d.ID, " ")
	switch kind {
	case "":
		return append([]byte{4, uint8(len(d.Name))}, d.Name...), nil
	case "null":
		return []byte{1}, nil
	case "dns":
		if !cfmDNSRE.MatchString(arg) {
			return nil, fmt.Errorf("id dns %q: a domain name of at most 43 characters", arg)
		}
		return append([]byte{2, uint8(len(arg))}, arg...), nil
	case "mac":
		m, n, _ := strings.Cut(arg, " ")
		mac, err := parseMACAddr(m)
		num, err2 := strconv.ParseUint(n, 10, 16)
		if err != nil || err2 != nil {
			return nil, fmt.Errorf("id %s: mac MAC-ADDRESS 0-65535", d.ID)
		}
		b, _ := parseMACBytes(mac)
		return binary.BigEndian.AppendUint16(append([]byte{3, 8}, b...), uint16(num)), nil
	}
	return nil, fmt.Errorf("unknown id %q", d.ID)
}

func (s *CFMService) maidName() ([]byte, error) {
	kind, arg, two := strings.Cut(s.Name, " ")
	if !two {
		if n, err := strconv.ParseUint(s.Name, 10, 32); err == nil {
			if n > 65535 {
				return nil, fmt.Errorf("service number %d: 0-65535", n)
			}
			return binary.BigEndian.AppendUint16([]byte{3, 2}, uint16(n)), nil
		}
		return append([]byte{2, uint8(len(s.Name))}, s.Name...), nil
	}
	switch kind {
	case "vlan-id":
		if n := atoi(arg); n >= 1 && n <= 4094 {
			return binary.BigEndian.AppendUint16([]byte{1, 2}, uint16(n)), nil
		}
		return nil, fmt.Errorf("service vlan-id %s: 1-4094", arg)
	case "vpn-id":
		m := cfmVPNRE.FindStringSubmatch(arg)
		if m == nil {
			return nil, fmt.Errorf("service vpn-id %s: OUI:INDEX in hexadecimal digits", arg)
		}
		oui, _ := strconv.ParseUint(m[1], 16, 32)
		idx, _ := strconv.ParseUint(m[2], 16, 32)
		return binary.BigEndian.AppendUint32([]byte{4, 7, uint8(oui >> 16), uint8(oui >> 8), uint8(oui)}, uint32(idx)), nil
	case "icc":
		m := cfmICCRE.FindStringSubmatch(arg)
		if m == nil || len(m[1])+len(m[2]) > 13 {
			return nil, fmt.Errorf("service icc %s: an ICC of at most 6 and an ID of at most 12 letters and digits, together at most 13", arg)
		}
		// Y.1731 annex A: 13 characters, filled up with NUL
		v := make([]byte, 13)
		copy(v, m[1]+m[2])
		return append([]byte{32, 13}, v...), nil
	}
	return nil, fmt.Errorf("unknown service name %q", s.Name)
}

// maid builds the 48 octets of the maintenance association identifier.
func (d *CFMDomain) maid(s *CFMService) (id [48]byte, err error) {
	a, err := d.maidName()
	if err != nil {
		return id, err
	}
	b, err := s.maidName()
	if err != nil {
		return id, err
	}
	if len(a)+len(b) > len(id) {
		return id, fmt.Errorf("the names of domain and service have together more than %d octets", len(id)-4)
	}
	copy(id[:], a)
	copy(id[len(a):], b)
	return id, nil
}

func (c *CFMConfig) validate(cfg *Config) error {
	if c == nil {
		return nil
	}
	oneOf := func(v string, of ...string) bool { return slices.Contains(of, v) }
	ids := map[[48]byte]string{}
	for i := range c.Domains {
		d := &c.Domains[i]
		if !cfmNameRE.MatchString(d.Name) || c.domain(d.Name) != d {
			return fmt.Errorf("ethernet cfm domain %q: bad name (1-43 characters without spaces), or there twice", d.Name)
		}
		if d.Level < 0 || d.Level > 7 {
			return fmt.Errorf("ethernet cfm domain %s: level 0-7", d.Name)
		}
		if d.Archive < 0 || d.Archive > 65535 || !oneOf(d.MIPAuto, "", cfmMIPAll, cfmMIPLower) {
			return fmt.Errorf("ethernet cfm domain %s: bad archive-hold-time or mip auto-create", d.Name)
		}
		if _, err := d.maidName(); err != nil {
			return fmt.Errorf("ethernet cfm domain %s: %w", d.Name, err)
		}
		on := map[string]string{}
		for j := range d.Services {
			s := &d.Services[j]
			at := fmt.Sprintf("ethernet cfm domain %s service %s", d.Name, s.Name)
			if first, _, two := strings.Cut(s.Name, " "); !two && !cfmNameRE.MatchString(s.Name) || two && !oneOf(first, "vlan-id", "vpn-id", "icc") || d.service(s.Name) != s {
				return fmt.Errorf("%s: bad name (1-43 characters without spaces), or there twice", at)
			}
			id, err := d.maid(s)
			if err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
			if o := ids[id]; o != "" {
				return fmt.Errorf("%s: the same identifier as %s", at, o)
			}
			ids[id] = at
			kinds := int(b2i(s.VLAN != 0) + b2i(s.Port) + b2i(s.BridgeDomain != 0) + b2i(s.Xconnect))
			if kinds != 1 || s.VLAN < 0 || s.VLAN > 4094 || s.BridgeDomain < 0 {
				return fmt.Errorf("%s: needs vlan 1-4094, port, bridge-domain or xconnect", at)
			}
			if !s.Port && !s.Xconnect {
				if o := on[s.of()]; o != "" {
					return fmt.Errorf("%s: service %s of the domain is on %s already", at, o, s.of())
				}
				on[s.of()] = s.Name
			}
			if s.Port && s.Down {
				return fmt.Errorf("%s: a port's service is always \"down\"", at)
			}
			if s.Interval != "" && !slices.ContainsFunc(cfmIntervals, func(i struct {
				name string
				code int
			}) bool {
				return i.name == s.Interval
			}) {
				return fmt.Errorf("%s: interval %q: 100ms, 1s, 10s, 1m or 10m", at, s.Interval)
			}
			if s.Loss != 0 && (s.Loss < 2 || s.Loss > 255) || s.MaxMEPs < 0 || s.MaxMEPs > 1000 || s.Cos != nil && (*s.Cos < 0 || *s.Cos > 7) ||
				!oneOf(s.MIPAuto, "", cfmMIPAll, cfmMIPLower, cfmMIPNone) {
				return fmt.Errorf("%s: loss-threshold 2-255, maximum meps 1-1000, cos 0-7", at)
			}
			if len(s.MPIDs) > 1000 || slices.ContainsFunc(s.MPIDs, func(n int) bool { return n < 1 || n > cfmMaxMPID }) {
				return fmt.Errorf("%s: mep mpid 1-%d, at most 1000", at, cfmMaxMPID)
			}
			for _, w := range []string{"vlan-id", "vpn-id", "icc"} { // the CLI would complete it
				if strings.HasPrefix(w, s.Name) {
					return fmt.Errorf("%s: the name is short for the keyword %s", at, w)
				}
			}
		}
	}
	type mepKey struct {
		iface, dom, svc string
		vlan            int
		port            bool
	}
	seen := map[mepKey]bool{}
	mpid := map[string]string{}
	for _, m := range c.MEPs {
		at := fmt.Sprintf("interface %s: ethernet cfm mep domain %s mpid %d", m.Interface, m.Domain, m.MPID)
		if err := validIfname(m.Interface); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if m.MPID < 1 || m.MPID > cfmMaxMPID || m.VLAN < 0 || m.VLAN > 4094 || b2i(m.VLAN != 0)+b2i(m.Port)+b2i(m.Service != "") != 1 {
			return fmt.Errorf("%s: a MEP ID of 1-%d, and vlan, port or service", at, cfmMaxMPID)
		}
		k := mepKey{m.Interface, m.Domain, m.Service, m.VLAN, m.Port}
		if seen[k] {
			return fmt.Errorf("%s: there twice", at)
		}
		seen[k] = true
		if s, _ := c.serviceOf(m); s != nil && !s.Port && !s.Xconnect {
			k := fmt.Sprintf("%s\x00%s\x00%d", m.Domain, s.Name, m.MPID)
			if o := mpid[k]; o != "" {
				return fmt.Errorf("%s: the MEP ID is in use on interface %s", at, o)
			}
			mpid[k] = m.Interface
		}
	}
	mips := map[string]bool{}
	for _, m := range c.MIPs {
		at := fmt.Sprintf("interface %s: ethernet cfm mip level %d", m.Interface, m.Level)
		if err := validIfname(m.Interface); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		k := fmt.Sprintf("%s %d", m.Interface, m.Level)
		if m.Level < 0 || m.Level > 7 || mips[k] {
			return fmt.Errorf("%s: level 0-7, each once", at)
		}
		mips[k] = true
		if m.VLANs != "" {
			if _, err := parseVLANList(m.VLANs); err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
		}
	}
	if a := c.Alarm; a.Notification != "" && !slices.ContainsFunc(cfmNotifications, func(n struct {
		name string
		low  int
		help string
	}) bool {
		return n.name == a.Notification
	}) || a.Delay != 0 && (a.Delay < 2500 || a.Delay > 10000) || a.Reset != 0 && (a.Reset < 2500 || a.Reset > 10000) {
		return fmt.Errorf("ethernet cfm alarm: an unknown notification, or a delay or reset outside 2500-10000 ms")
	}
	if c.CacheSize < 0 || c.CacheSize > 4095 || c.CacheHold < 0 || c.CacheHold > 65535 {
		return fmt.Errorf("ethernet cfm traceroute cache: size 1-4095, hold-time 1-65535 minutes")
	}
	return nil
}

// serviceOf finds the service of a MEP line, or says why there is none.
func (c *CFMConfig) serviceOf(m CFMMEP) (*CFMService, string) {
	d := c.domain(m.Domain)
	if d == nil {
		return nil, "domain " + m.Domain + " is not configured"
	}
	for i := range d.Services {
		s := &d.Services[i]
		switch {
		case m.Service != "":
			if s.Name == m.Service {
				return s, ""
			}
		case m.Port && s.Port, m.VLAN != 0 && s.VLAN == m.VLAN:
			return s, ""
		}
	}
	what := "on the port"
	if m.VLAN != 0 {
		what = "on VLAN " + strconv.Itoa(m.VLAN)
	} else if m.Service != "" {
		what = m.Service
	}
	return nil, "domain " + m.Domain + " has no service " + what
}

// ---------------------------------------------------------------- the plan

// cfmPoint is a maintenance point: a MEP, or a MIP with MPID 0.
type cfmPoint struct {
	Domain   string
	Service  string
	Level    int
	MPID     int
	Up       bool
	Port     string
	VLAN     int  // of the bridge, 0 without
	VID      int  // of the frames on the port, 0 when they have no tag
	Auto     bool // a MIP made by "mip auto-create"
	Idle     string
	domain   *CFMDomain
	service  *CFMService
	bridgeID int // the bridge domain
}

func (p *cfmPoint) mep() bool { return p.MPID != 0 }

func (p *cfmPoint) key() string {
	return fmt.Sprintf("%s\x00%d\x00%d\x00%t\x00%d", p.Port, p.VLAN, p.Level, p.Up, p.MPID)
}

func (p *cfmPoint) direction() string {
	switch {
	case !p.mep():
		return "MIP"
	case p.Up:
		return "Up"
	}
	return "Down"
}

// cfmPortVLANs are the VLANs of a switch port with their flags, nil for other ports.
func cfmPortVLANs(c *Config, name string) map[int]vlanFlags {
	p := c.L2.port(name)
	if p == nil || !p.isSwitchport() || p.ChannelGroup != 0 {
		return nil
	}
	m, err := desiredVLANs(p)
	if err != nil {
		return nil
	}
	return m
}

func cfmBridgeDomain(c *Config, iface string) int {
	if c.L2VPN != nil {
		for _, b := range c.L2VPN.BridgeDomains {
			if slices.Contains(b.Interfaces, iface) {
				return b.ID
			}
		}
	}
	return 0
}

func cfmXconnect(c *Config, iface string) bool {
	return c.L2VPN != nil && slices.ContainsFunc(c.L2VPN.Xconnects, func(x XconnectConfig) bool { return x.Interface == iface })
}

// planCFM lists the maintenance points. One that does not fit what the interface is stays
// idle and says why: the configuration may come in any order.
func planCFM(c *Config) []cfmPoint {
	cf := c.CFM
	if cf == nil || !cf.Enabled {
		return nil
	}
	var out []cfmPoint
	type spot struct {
		port string
		vlan int
	}
	at := map[spot][]*cfmPoint{} // the running points of each place, to compare levels
	for _, m := range cf.MEPs {
		p := cfmPoint{Domain: m.Domain, MPID: m.MPID, Port: m.Interface, VLAN: m.VLAN}
		s, why := cf.serviceOf(m)
		if s == nil {
			p.Idle, p.Service = why, m.Service
			if d := cf.domain(m.Domain); d != nil {
				p.Level = d.Level
			}
			out = append(out, p)
			continue
		}
		d := cf.domain(m.Domain)
		p.domain, p.service, p.Level, p.Service, p.Up, p.VLAN = d, s, d.Level, s.Name, s.up(), s.VLAN
		p.Idle = cfmPlace(c, &p)
		if ids := s.MPIDs; p.Idle == "" && ids != nil && !slices.Contains(ids, m.MPID) {
			p.Idle = fmt.Sprintf("the service lists its MEP IDs (mep mpid), and %d is not among them", m.MPID)
		}
		out = append(out, p)
	}
	for i := range out {
		p := &out[i]
		if p.Idle != "" {
			continue
		}
		k := spot{p.Port, p.VID}
		for _, o := range at[k] {
			switch {
			case o.Level == p.Level:
				p.Idle = fmt.Sprintf("level %d has a MEP here already, %d in domain %s", p.Level, o.MPID, o.Domain)
			case p.Up && !o.Up && o.Level > p.Level, !p.Up && o.Up && p.Level > o.Level:
				p.Idle = fmt.Sprintf("a down MEP must have a lower level than an up MEP on the same port, and domain %s has level %d", o.Domain, o.Level)
			}
		}
		if p.Idle == "" {
			at[k] = append(at[k], p)
		}
	}
	highest := func(port string, vid int) int {
		l := -1
		for _, o := range at[spot{port, vid}] {
			l = max(l, o.Level)
		}
		return l
	}
	mip := map[spot]bool{}
	addMIP := func(p cfmPoint) {
		if p.Idle == "" {
			if h := highest(p.Port, p.VID); h >= p.Level {
				p.Idle = fmt.Sprintf("a MIP must be above the MEPs of the port, and there is one at level %d", h)
			} else if mip[spot{p.Port, p.VID}] {
				p.Idle = "there is a MIP already for the VLAN on this port"
			} else {
				mip[spot{p.Port, p.VID}] = true
			}
		}
		out = append(out, p)
	}
	for _, m := range cf.MIPs {
		vlans := cfmPortVLANs(c, m.Interface)
		if vlans == nil {
			p := cfmPoint{Level: m.Level, Port: m.Interface}
			p.bridgeID = cfmBridgeDomain(c, m.Interface)
			if p.bridgeID == 0 && !cfmXconnect(c, m.Interface) {
				p.Idle = "not a switch port, bridge domain or xconnect: a MIP is a point that frames pass"
			}
			addMIP(p)
			continue
		}
		var want []int
		if m.VLANs != "" {
			want, _ = parseVLANList(m.VLANs)
		} else {
			for i := range cf.Domains {
				if d := &cf.Domains[i]; d.Level == m.Level {
					for _, s := range d.Services {
						if s.VLAN != 0 {
							want = append(want, s.VLAN)
						}
					}
				}
			}
			slices.Sort(want)
			want = slices.Compact(want)
			if len(want) == 0 {
				out = append(out, cfmPoint{Level: m.Level, Port: m.Interface, Idle: fmt.Sprintf("no domain of level %d has a service on a VLAN; name the VLANs", m.Level)})
			}
		}
		for _, v := range want {
			f, ok := vlans[v]
			if !ok {
				if m.VLANs == "" || !strings.Contains(m.VLANs, "-") { // of a range, only those there are
					out = append(out, cfmPoint{Level: m.Level, Port: m.Interface, VLAN: v, Idle: "the port does not carry the VLAN"})
				}
				continue
			}
			p := cfmPoint{Level: m.Level, Port: m.Interface, VLAN: v, VID: v}
			if f.Untagged {
				p.VID = 0
			}
			addMIP(p)
		}
	}
	cfmAutoMIPs(c, highest, func(port string, vid int) bool { return mip[spot{port, vid}] }, addMIP)
	return out
}

// cfmAutoMIPs makes the MIPs of "mip auto-create": on a port, for a VLAN, the lowest
// domain above the port's MEPs whose service or domain wants MIPs.
func cfmAutoMIPs(c *Config, highest func(string, int) int, has func(string, int) bool, add func(cfmPoint)) {
	cf := c.CFM
	if c.L2 == nil {
		return
	}
	type cand struct {
		d *CFMDomain
		s *CFMService
	}
	by := map[int][]cand{}
	any := false
	for i := range cf.Domains {
		d := &cf.Domains[i]
		for j := range d.Services {
			if s := &d.Services[j]; s.VLAN != 0 {
				by[s.VLAN] = append(by[s.VLAN], cand{d, s})
				any = any || d.MIPAuto != "" || s.MIPAuto != ""
			}
		}
	}
	if !any {
		return
	}
	for i := range c.L2.Ports {
		port := c.L2.Ports[i].Name
		vlans := cfmPortVLANs(c, port)
		ids := make([]int, 0, len(by))
		for v := range by {
			if _, ok := vlans[v]; ok {
				ids = append(ids, v)
			}
		}
		slices.Sort(ids)
		for _, v := range ids {
			vid := v
			if vlans[v].Untagged {
				vid = 0
			}
			h := highest(port, vid)
			var best *cand
			below := false // the next lower domain has its MEP here
			cs := by[v]
			slices.SortFunc(cs, func(a, b cand) int { return a.d.Level - b.d.Level })
			for k := range cs {
				// a domain without MIPs of its own does not stand in the way of a higher one
				if how := orStr(cs[k].s.MIPAuto, cs[k].d.MIPAuto); cs[k].d.Level > h && how != "" && how != cfmMIPNone {
					best = &cs[k]
					below = k > 0 && cs[k-1].d.Level == h
					break
				}
			}
			if best == nil || has(port, vid) {
				continue
			}
			how := orStr(best.s.MIPAuto, best.d.MIPAuto)
			if how == cfmMIPAll || how == cfmMIPLower && below {
				add(cfmPoint{Domain: best.d.Name, Service: best.s.Name, Level: best.d.Level, Port: port, VLAN: v, VID: vid, Auto: true, domain: best.d, service: best.s})
			}
		}
	}
}

// cfmPlace finds the frames of a MEP on its port, or says why it cannot be there.
func cfmPlace(c *Config, p *cfmPoint) string {
	if why := spanNotEthernet(c, p.Port); why != "" {
		return "the interface is " + why
	}
	if p.Port == switchBridge || sviRE.MatchString(p.Port) || bgIfRE.MatchString(p.Port) {
		return "a MEP belongs on a port, not on the bridge"
	}
	s := p.service
	switch {
	case s.Port:
		return ""
	case s.BridgeDomain != 0:
		if cfmBridgeDomain(c, p.Port) != s.BridgeDomain {
			return fmt.Sprintf("the interface is not in bridge-domain %d", s.BridgeDomain)
		}
		p.bridgeID = s.BridgeDomain
		return ""
	case s.Xconnect:
		if !cfmXconnect(c, p.Port) {
			return "the interface has no xconnect"
		}
		return ""
	}
	if lp := c.L2.port(p.Port); lp != nil && lp.ChannelGroup != 0 {
		return fmt.Sprintf("the port is a member of port-channel %d; only a \"port\" MEP works on a member", lp.ChannelGroup)
	}
	vlans := cfmPortVLANs(c, p.Port)
	if vlans == nil {
		if p.Up {
			return "an up MEP needs a switch port; use \"direction down\" in the service"
		}
		if _, _, sub := subInterface(p.Port); sub {
			return "the frames of a subinterface have no tag; put the MEP on the port itself, or use \"port\""
		}
		p.VID = p.VLAN
		return ""
	}
	f, ok := vlans[p.VLAN]
	if !ok {
		return fmt.Sprintf("the port does not carry VLAN %d", p.VLAN)
	}
	if p.VID = p.VLAN; f.Untagged {
		p.VID = 0
	}
	return ""
}

// cfmEntries are the classifier's entries for the running points of a port and VLAN.
func cfmEntries(ps []*cfmPoint, mipMAC mac6) (in, out cfmEntry) {
	low := func(l int) uint8 { return uint8(1<<(l+1) - 1) } // the level and those below
	for _, p := range ps {
		switch {
		case !p.mep():
			in.MIP |= 1 << p.Level
			out.MIP |= 1 << p.Level
			in.MAC, out.MAC = mipMAC, mipMAC
		case p.Up:
			out.Punt |= low(p.Level)
			in.Block |= low(p.Level)
		default:
			in.Punt |= low(p.Level)
			out.Block |= low(p.Level)
		}
	}
	return in, out
}

// cfmUpMAC is the address of an up MEP: not the port's own, because the bridge would
// see its own address arrive from outside.
func cfmUpMAC(m mac6) mac6 {
	m[0] = (m[0] ^ 0x40 | 0x02) &^ 1
	return m
}

func (s *CFMService) lossAfter() time.Duration {
	i := ccmPeriods[s.period()]
	return i*time.Duration(orInt(s.Loss, 3)) + i/2
}
