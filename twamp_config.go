package main

// The model of TWAMP and STAMP: "ip sla server twamp", "ip sla responder twamp" and
// "ip sla responder twamp-light test-session N ...". The operations toward other devices
// ("twamp", "twamp-light") are types of "ip sla N" (sla_config.go, twamp_client.go).
// See docs/policy-routing.md.

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// TWAMPConfig is everything about answering TWAMP and STAMP.
type TWAMPConfig struct {
	Server    *TWAMPServer    `json:"server,omitempty"`
	Responder *TWAMPResponder `json:"responder,omitempty"`
	Light     []TWAMPLight    `json:"light,omitempty"`
}

// TWAMPServer is "ip sla server twamp": the control protocol.
type TWAMPServer struct {
	Port       int      `json:"port,omitempty"`                     // TCP, 0: 862
	Inactivity int      `json:"inactivity_timer_seconds,omitempty"` // 0: 900
	Access     string   `json:"access_group,omitempty"`             // who may connect
	VRF        string   `json:"vrf,omitempty"`
	VRFs       []string `json:"vrfs,omitempty"`
}

// TWAMPResponder is "ip sla responder twamp": the reflector of the sessions that clients of
// the server set up.
type TWAMPResponder struct {
	Timeout int `json:"timeout_seconds,omitempty"` // 0: 900
}

// TWAMPLight is a session without a control protocol.
type TWAMPLight struct {
	ID         int    `json:"id"`
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port,omitempty"` // 0: any port of that host
	VRF        string `json:"vrf,omitempty"`
}

const (
	twampDefaultWait = 900 // seconds: SERVWAIT and REFWAIT of the RFCs
	twampMaxLight    = 100
)

func (s *TWAMPServer) bind() svcVRFs { return svcVRFsOf(s.VRF, s.VRFs) }
func (s *TWAMPServer) port() int     { return orInt(s.Port, twampPort) }
func (s *TWAMPServer) inactivity() time.Duration {
	return time.Duration(orInt(s.Inactivity, twampDefaultWait)) * time.Second
}
func (r *TWAMPResponder) timeout() time.Duration {
	return time.Duration(orInt(r.Timeout, twampDefaultWait)) * time.Second
}

// served reports whether clients can connect: that takes the server, and the responder
// for its test packets.
func (t *TWAMPConfig) served() bool { return t != nil && t.Server != nil && t.Responder != nil }

// idle says why the server or the responder does nothing, "" when it works.
func (t *TWAMPConfig) idle() string {
	switch {
	case t == nil || t.Server == nil && t.Responder == nil:
		return ""
	case t.Responder == nil:
		return "\"ip sla responder twamp\" is missing"
	case t.Server == nil:
		return "\"ip sla server twamp\" is missing"
	}
	return ""
}

func (c *Config) validateTWAMP() error {
	t := c.TWAMP
	if t == nil {
		return nil
	}
	if s := t.Server; s != nil {
		if s.Port < 0 || s.Port > 65535 {
			return fmt.Errorf("ip sla server twamp: port must be 1-65535")
		}
		if s.Inactivity < 0 || s.Inactivity > 6000 {
			return fmt.Errorf("ip sla server twamp: timer inactivity must be 1-6000 seconds")
		}
		if s.Access != "" {
			if err := validObjName(s.Access); err != nil {
				return fmt.Errorf("ip sla server twamp: access-group %q: %v", s.Access, err)
			}
		}
		if err := settleSvcVRFs("ip sla server twamp", &s.VRF, &s.VRFs); err != nil {
			return err
		}
	}
	if r := t.Responder; r != nil && (r.Timeout < 0 || r.Timeout > 604800) {
		return fmt.Errorf("ip sla responder twamp: timeout must be 1-604800 seconds")
	}
	if len(t.Light) > twampMaxLight {
		return fmt.Errorf("ip sla responder twamp-light: at most %d sessions", twampMaxLight)
	}
	ids, peers := map[int]bool{}, map[string]int{}
	for i := range t.Light {
		l := &t.Light[i]
		where := fmt.Sprintf("ip sla responder twamp-light test-session %d", l.ID)
		if l.ID < 1 || l.ID > 65535 || ids[l.ID] {
			return fmt.Errorf("%s: a number of its own, 1-65535", where)
		}
		ids[l.ID] = true
		var as [2]netip.Addr
		for j, s := range []*string{&l.LocalIP, &l.RemoteIP} {
			a, err := netip.ParseAddr(*s)
			if err != nil || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" || a.IsLinkLocalUnicast() && a.Is6() {
				return fmt.Errorf("%s: bad address %q", where, *s)
			}
			as[j] = a.Unmap()
			*s = as[j].String()
		}
		if as[0].Is4() != as[1].Is4() {
			return fmt.Errorf("%s: both addresses must be of one family", where)
		}
		if l.LocalPort < 1 || l.LocalPort > 65535 || l.RemotePort < 0 || l.RemotePort > 65535 {
			return fmt.Errorf("%s: ports must be 1-65535", where)
		}
		if l.VRF != "" {
			if err := validIfname(l.VRF); err != nil {
				return fmt.Errorf("%s vrf: %w", where, err)
			}
		}
		k := fmt.Sprint(l.VRF, " ", l.LocalIP, " ", l.LocalPort, " ", l.RemoteIP, " ", l.RemotePort)
		if o, dup := peers[k]; dup {
			return fmt.Errorf("%s: the same as test-session %d", where, o)
		}
		peers[k] = l.ID
	}
	slices.SortFunc(t.Light, func(a, b TWAMPLight) int { return a.ID - b.ID })
	if t.Server == nil && t.Responder == nil && len(t.Light) == 0 {
		c.TWAMP = nil
	}
	return nil
}

// twampACL compiles the access group of the server; nil lets everybody in. A list that is
// missing or cannot be used lets nobody in, and why says so.
func twampACL(c *Config) (acl *dnsACL, why string) {
	name := ""
	if c.TWAMP != nil && c.TWAMP.Server != nil {
		name = c.TWAMP.Server.Access
	}
	if name == "" {
		return nil, ""
	}
	acl = &dnsACL{}
	if err := checkDNSACL(c, name); err != nil {
		return acl, err.Error() + ": nobody may connect"
	}
	for _, l := range c.Firewall.AccessLists {
		if l.Name == name {
			for _, e := range l.Entries {
				if r, ok := dnsACLEntry(e.Action, e.Source, false); ok {
					acl.rules = append(acl.rules, r)
				}
			}
		}
	}
	for _, l := range c.Firewall.IPv6AccessLists {
		if l.Name == name {
			for _, e := range l.Entries {
				if r, ok := dnsACLEntry(e.Action, e.Source, true); ok {
					acl.rules = append(acl.rules, r)
				}
			}
		}
	}
	return acl, ""
}

// twampSvcBindings is the control server for svc_vrf.go. The test packets need no rule: the
// reflector answers only sessions it knows, each in its VRF.
func twampSvcBindings(c *Config) []svcBinding {
	if !c.TWAMP.served() {
		return nil
	}
	s := c.TWAMP.Server
	return []svcBinding{{name: "ip sla server twamp", vrfs: s.bind(), tcp: []int{s.port()}, line: "ip sla server twamp vrf"}}
}

// twampAllow are the accept rules of the server and the reflectors (firewall_allow.go).
func (a *allowList) twampAllow() {
	t := a.c.TWAMP
	if t == nil {
		return
	}
	if t.served() {
		for _, in := range a.boundMatches(t.Server.bind()) {
			a.add("ip sla server twamp", "%stcp dport %d", in, t.Server.port())
			a.add("ip sla responder twamp", "%sudp dport %d", in, twampPort)
		}
	}
	for _, l := range t.Light {
		fam := "ip"
		if netip.MustParseAddr(l.LocalIP).Is6() {
			fam = "ip6"
		}
		src := ""
		if l.RemotePort != 0 {
			src = fmt.Sprintf("udp sport %d ", l.RemotePort)
		}
		// the peer is named, so a WAN interface is no obstacle
		in := ""
		if l.VRF != "" {
			in = "iifname " + nftNames([]string{l.VRF}) + " "
		}
		a.add("ip sla responder twamp-light", "%s%s saddr %s %s daddr %s %sudp dport %d", in, fam, l.RemoteIP, fam, l.LocalIP, src, l.LocalPort)
	}
}
