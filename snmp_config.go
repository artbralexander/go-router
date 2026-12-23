package main

// SNMP agent configuration (docs/monitoring.md#snmp): communities, SNMPv3 groups
// and users, trap receivers, the system group's contact and location. The agent
// runs only when a community or a user is configured.

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// SNMPConfig is "snmp-server ...".
type SNMPConfig struct {
	Communities []SNMPCommunity `json:"communities,omitempty"`
	Groups      []SNMPGroup     `json:"groups,omitempty"`
	Users       []SNMPUser      `json:"users,omitempty"`
	Hosts       []SNMPHost      `json:"hosts,omitempty"`
	Location    string          `json:"location,omitempty"`
	Contact     string          `json:"contact,omitempty"`
	EngineID    string          `json:"engine_id,omitempty"`   // hex; empty: generated once and kept
	VRF         string          `json:"vrf,omitempty"`         // the agent listens in this VRF
	VRFs        []string        `json:"vrfs,omitempty"`        // several VRFs, or "default" (svc_vrf.go)
	Traps       []string        `json:"traps,omitempty"`       // enabled notifications (snmpTrapKinds)
	TrapSource  string          `json:"trap_source,omitempty"` // interface whose address traps come from
	// snmp-server inform retries N timeout SECONDS (snmp_inform.go); 0: 3 and 15
	InformRetries int `json:"inform_retries,omitempty"`
	InformTimeout int `json:"inform_timeout,omitempty"`
}

// SNMPCommunity is "snmp-server community NAME ro [ipv6 ACL6] [ACL]". Only read
// access exists: the agent sets nothing.
type SNMPCommunity struct {
	Community string `json:"community"`      // shown, as on IOS: it names the entry
	ACL       string `json:"acl,omitempty"`  // standard access list of permitted managers
	ACL6      string `json:"acl6,omitempty"` // IPv6 access list
}

// SNMPGroup is "snmp-server group NAME v3 noauth|auth|priv [access [ipv6 ACL6] [ACL]]":
// the least security level its users must use, and who may ask.
type SNMPGroup struct {
	Name  string `json:"name"`
	Level string `json:"level"` // noauth, auth or priv
	ACL   string `json:"acl,omitempty"`
	ACL6  string `json:"acl6,omitempty"`
}

// SNMPUser is "snmp-server user NAME GROUP v3 [auth md5|sha PASS [priv aes 128 PASS]]".
type SNMPUser struct {
	Name     string `json:"name"`
	Group    string `json:"group"`
	Auth     string `json:"auth,omitempty"` // md5 or sha; empty: no authentication
	AuthPass string `json:"auth_password,omitempty"`
	Priv     string `json:"priv,omitempty"` // aes128; empty: no privacy
	PrivPass string `json:"priv_password,omitempty"`
}

// SNMPHost is "snmp-server host ADDR [vrf NAME] [traps] version 2c COMMUNITY |
// version 3 noauth|auth|priv USER [udp-port N]".
type SNMPHost struct {
	Address   string `json:"address"`
	VRF       string `json:"vrf,omitempty"`
	Version   string `json:"version"`             // 2c or 3
	Community string `json:"community,omitempty"` // version 2c
	User      string `json:"user,omitempty"`      // version 3
	Level     string `json:"level,omitempty"`     // version 3: noauth, auth or priv
	Port      int    `json:"port,omitempty"`      // 0 means 162
	Informs   bool   `json:"informs,omitempty"`   // acknowledged notifications (snmp_inform.go)
}

// snmpTrapKinds are the notifications "snmp-server enable traps" can turn on.
var snmpTrapKinds = []string{"authentication", "coldstart", "linkdown", "linkup", "bgp", "vrrp", "storm-control"}

func snmpLevelRank(s string) int {
	return map[string]int{"noauth": 0, "auth": 1, "priv": 2}[s]
}

func (s *SNMPConfig) empty() bool {
	return s == nil || len(s.Communities) == 0 && len(s.Users) == 0 && len(s.Groups) == 0 && len(s.Hosts) == 0 &&
		s.Location == "" && s.Contact == "" && s.EngineID == "" && len(s.bind()) == 0 && len(s.Traps) == 0 && s.TrapSource == ""
}

// enabled reports whether the agent runs: some manager can ask it something.
func (s *SNMPConfig) enabled() bool {
	return s != nil && (len(s.Communities) > 0 || len(s.Users) > 0)
}

func (s *SNMPConfig) group(name string) *SNMPGroup {
	for i := range s.Groups {
		if s.Groups[i].Name == name {
			return &s.Groups[i]
		}
	}
	return nil
}

func (s *SNMPConfig) user(name string) *SNMPUser {
	for i := range s.Users {
		if s.Users[i].Name == name {
			return &s.Users[i]
		}
	}
	return nil
}

func (s *SNMPConfig) trapOn(kind string) bool { return s != nil && slices.Contains(s.Traps, kind) }

func validSNMPWord(what, s string) error {
	if s == "" || len(s) > 32 || strings.ContainsAny(s, " \t\"\\\x00") {
		return fmt.Errorf("snmp-server: bad %s %q (1-32 characters, no spaces or quotes)", what, s)
	}
	return nil
}

func (c *Config) validateSNMP() error {
	s := c.SNMP
	if s == nil {
		return nil
	}
	if s.empty() {
		c.SNMP = nil
		return nil
	}
	vrfOK := func(v string) error {
		if v != "" && !slices.ContainsFunc(c.VRFs, func(x VRFConfig) bool { return x.Name == v }) {
			return fmt.Errorf("snmp-server: no VRF %s", v)
		}
		return nil
	}
	acl := func(name string, v6 bool) error {
		if name == "" {
			return nil
		}
		_, err := compileMgmtACL(c, name, v6)
		if err != nil {
			return fmt.Errorf("snmp-server: %w", err)
		}
		return nil
	}
	if err := settleSvcVRFs("snmp-server", &s.VRF, &s.VRFs); err != nil {
		return err
	}
	if len(s.Location) > 255 || len(s.Contact) > 255 {
		return fmt.Errorf("snmp-server: location and contact take up to 255 characters")
	}
	if s.EngineID != "" {
		b, err := hex.DecodeString(s.EngineID)
		if err != nil || len(b) < 5 || len(b) > 32 {
			return fmt.Errorf("snmp-server engineID local: 10 to 64 hexadecimal digits")
		}
		s.EngineID = strings.ToLower(s.EngineID)
	}
	if s.TrapSource != "" {
		if err := validIfname(s.TrapSource); err != nil {
			return fmt.Errorf("snmp-server trap-source: %w", err)
		}
	}
	seen := map[string]bool{}
	for _, m := range s.Communities {
		if err := validSNMPWord("community", m.Community); err != nil {
			return err
		}
		if seen[m.Community] {
			return fmt.Errorf("snmp-server: community configured twice")
		}
		seen[m.Community] = true
		if err := acl(m.ACL, false); err != nil {
			return err
		}
		if err := acl(m.ACL6, true); err != nil {
			return err
		}
	}
	clear(seen)
	for _, g := range s.Groups {
		if err := validSNMPWord("group", g.Name); err != nil {
			return err
		}
		if seen[g.Name] {
			return fmt.Errorf("snmp-server group %s: configured twice", g.Name)
		}
		seen[g.Name] = true
		if _, ok := map[string]bool{"noauth": true, "auth": true, "priv": true}[g.Level]; !ok {
			return fmt.Errorf("snmp-server group %s: level must be noauth, auth or priv", g.Name)
		}
		if err := acl(g.ACL, false); err != nil {
			return err
		}
		if err := acl(g.ACL6, true); err != nil {
			return err
		}
	}
	clear(seen)
	for _, u := range s.Users {
		if err := validSNMPWord("user", u.Name); err != nil {
			return err
		}
		if seen[u.Name] {
			return fmt.Errorf("snmp-server user %s: configured twice", u.Name)
		}
		seen[u.Name] = true
		g := s.group(u.Group)
		if g == nil {
			return fmt.Errorf("snmp-server user %s: no group %s (snmp-server group %s v3 ...)", u.Name, u.Group, u.Group)
		}
		level := "noauth"
		switch u.Auth {
		case "":
			if u.Priv != "" {
				return fmt.Errorf("snmp-server user %s: privacy needs authentication", u.Name)
			}
		case "md5", "sha", "sha-224", "sha-256", "sha-384", "sha-512":
			level = "auth"
			if len(u.AuthPass) < 8 || len(u.AuthPass) > 64 || strings.ContainsAny(u.AuthPass, " \t\"") {
				return fmt.Errorf("snmp-server user %s: the authentication password needs 8 to 64 characters without spaces", u.Name)
			}
		default:
			return fmt.Errorf("snmp-server user %s: authentication must be md5, sha, sha-224, sha-256, sha-384 or sha-512", u.Name)
		}
		switch u.Priv {
		case "":
		case "aes128":
			level = "priv"
			if len(u.PrivPass) < 8 || len(u.PrivPass) > 64 || strings.ContainsAny(u.PrivPass, " \t\"") {
				return fmt.Errorf("snmp-server user %s: the privacy password needs 8 to 64 characters without spaces", u.Name)
			}
		default:
			return fmt.Errorf("snmp-server user %s: privacy must be aes 128", u.Name)
		}
		if snmpLevelRank(level) < snmpLevelRank(g.Level) {
			return fmt.Errorf("snmp-server user %s: group %s needs security level %s", u.Name, g.Name, g.Level)
		}
	}
	for i := range s.Hosts {
		h := &s.Hosts[i]
		a, err := netip.ParseAddr(h.Address)
		if err != nil || a.Zone() != "" {
			return fmt.Errorf("snmp-server host %q: not an IP address", h.Address)
		}
		if err := vrfOK(h.VRF); err != nil {
			return err
		}
		if h.Port == 162 {
			h.Port = 0
		}
		if h.Port < 0 || h.Port > 65535 {
			return fmt.Errorf("snmp-server host %s: bad udp-port", h.Address)
		}
		switch h.Version {
		case "2c":
			if err := validSNMPWord("community", h.Community); err != nil {
				return err
			}
			h.User, h.Level = "", ""
		case "3":
			u := s.user(h.User)
			if u == nil {
				return fmt.Errorf("snmp-server host %s: no user %s", h.Address, h.User)
			}
			have := "noauth"
			if u.Auth != "" {
				have = "auth"
			}
			if u.Priv != "" {
				have = "priv"
			}
			if snmpLevelRank(h.Level) > snmpLevelRank(have) {
				return fmt.Errorf("snmp-server host %s: user %s has no keys for %s", h.Address, h.User, h.Level)
			}
			h.Community = ""
		default:
			return fmt.Errorf("snmp-server host %s: version must be 2c or 3", h.Address)
		}
		for _, o := range s.Hosts[:i] {
			if o.Address == h.Address && o.VRF == h.VRF && o.Port == h.Port {
				return fmt.Errorf("snmp-server host %s: configured twice", h.Address)
			}
		}
	}
	if s.InformRetries < 0 || s.InformRetries > 100 {
		return fmt.Errorf("snmp-server inform retries %d: must be 0 to 100", s.InformRetries)
	}
	if s.InformTimeout < 0 || s.InformTimeout > 42949671 {
		return fmt.Errorf("snmp-server inform timeout %d: out of range", s.InformTimeout)
	}
	for _, t := range s.Traps {
		if !slices.Contains(snmpTrapKinds, t) {
			return fmt.Errorf("snmp-server enable traps: unknown notification %q", t)
		}
	}
	slices.Sort(s.Traps)
	s.Traps = slices.Compact(s.Traps)
	return nil
}
