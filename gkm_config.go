package main

// The configuration of GETVPN (docs/getvpn.md): "crypto gkm group", as a key server or as a
// member, and the crypto maps that put a group on an interface. planGKM turns it into what
// the engine and the data path need. Nothing that is incomplete is an error: the group does
// not work, with a reason, and an interface whose group does not work stays closed, except
// with "no activate" (fail-open).

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type GKMGroup struct {
	Name    string     `json:"name"`
	Number  *int       `json:"identity_number,omitempty"`
	Address string     `json:"identity_address,omitempty"`
	Servers []string   `json:"servers,omitempty"` // of a member, in order
	Profile string     `json:"client_profile,omitempty"`
	Server  *GKMServer `json:"server_local,omitempty"`
}

// GKMServer is "server local": this router is the group's key server.
type GKMServer struct {
	Profile    string   `json:"ikev2_profile,omitempty"`
	Address    string   `json:"address,omitempty"`
	Unicast    bool     `json:"rekey_unicast,omitempty"` // said, and the only one there is
	Retransmit int      `json:"rekey_retransmit,omitempty"`
	Number     int      `json:"rekey_number,omitempty"`
	AuthList   string   `json:"authorization_address,omitempty"`  // standard access list
	AuthIDs    []string `json:"authorization_identity,omitempty"` // as in IKEProfile.Match
	Limit      int      `json:"client_limit,omitempty"`
	SAs        []GKMSA  `json:"sa_ipsec,omitempty"`
}

type GKMSA struct {
	Seq     int    `json:"sequence"`
	Profile string `json:"profile,omitempty"` // crypto ipsec profile
	List    string `json:"match_address,omitempty"`
}

// GKMFailClose is "crypto map NAME gkm fail-close".
type GKMFailClose struct {
	List     string `json:"match_address,omitempty"` // its deny lines pass without a group
	Activate *bool  `json:"activate,omitempty"`      // nil: yes
}

const (
	gkmDefRetry = 3
	gkmDefTries = 10
	gkmDefLimit = 1000
)

func (m *CryptoMap) gkm() bool {
	return m.FailClose != nil && len(m.Entries) == 0 || slices.ContainsFunc(m.Entries, func(e CryptoMapEntry) bool { return e.GKM })
}

func (m *CryptoMap) failOpen() bool {
	return m.FailClose != nil && m.FailClose.Activate != nil && !*m.FailClose.Activate
}

func (g GKMGroup) id() (ikeID, bool) {
	if g.Number != nil {
		return gkmNumberID(uint32(*g.Number)), true
	}
	a, err := netip.ParseAddr(g.Address)
	return ikeAddrID(a), err == nil
}

// checkGKM checks the values, whether they are used or not.
func (c *IPsecConfig) checkGKM(name func(kind, s string) error) error {
	v4 := func(who, s string) error {
		if a, err := netip.ParseAddr(s); s != "" && (err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast()) {
			return fmt.Errorf("%s %s: not an IPv4 address", who, s)
		}
		return nil
	}
	for i := range c.GKMGroups {
		g := c.GKMGroups[i]
		who := "crypto gkm group"
		if err := name(who, g.Name); err != nil {
			return err
		}
		who += " " + g.Name
		if g.Number != nil && (*g.Number < 0 || *g.Number > 1<<31-1) {
			return fmt.Errorf("%s: identity number must be 0-2147483647", who)
		}
		if g.Number != nil && g.Address != "" {
			return fmt.Errorf("%s: its identity is a number or an address, not both", who)
		}
		if err := v4(who+": identity address", g.Address); err != nil {
			return err
		}
		for i, s := range g.Servers {
			if err := v4(who+": server address", s); err != nil || s == "" {
				return cmp.Or(err, fmt.Errorf("%s: empty server address", who))
			}
			if slices.Contains(g.Servers[:i], s) {
				return fmt.Errorf("%s: server address %s is there twice", who, s)
			}
		}
		s := g.Server
		if s == nil {
			continue
		}
		if err := v4(who+": address", s.Address); err != nil {
			return err
		}
		if s.Retransmit != 0 && (s.Retransmit < 1 || s.Retransmit > 60) || s.Number != 0 && (s.Number < 1 || s.Number > 30) {
			return fmt.Errorf("%s: rekey retransmit must be 1-60 and number 1-30", who)
		}
		if s.Number != 0 && s.Retransmit == 0 {
			s.Retransmit = gkmDefRetry
		}
		if s.Limit < 0 || s.Limit > 10000 {
			return fmt.Errorf("%s: client limit must be 1-10000", who)
		}
		for _, x := range s.AuthIDs {
			if _, err := parseIKEIdent(x, true); err != nil || x == "any" {
				return fmt.Errorf("%s: authorization identity: %w", who, cmp.Or(err, errors.New("any is no authorization")))
			}
		}
		seen := map[int]bool{}
		for _, x := range s.SAs {
			if x.Seq < 1 || x.Seq > 100 || seen[x.Seq] {
				return fmt.Errorf("%s: sa ipsec %d: the number must be 1-100 and there once", who, x.Seq)
			}
			seen[x.Seq] = true
		}
	}
	return nil
}

// checkGKM checks an entry of a crypto map with a group.
func (e CryptoMapEntry) checkGKM(who string, v6, dynamic bool) error {
	x := e
	x.Seq, x.Description, x.GKM, x.Group, x.List = 0, "", false, "", ""
	switch {
	case !e.GKM && e.Group == "":
		return nil
	case !e.GKM:
		return fmt.Errorf("%s: set group is for \"crypto map NAME NUMBER gkm\"", who)
	case dynamic:
		return fmt.Errorf("%s: a dynamic map has no groups", who)
	case v6:
		return fmt.Errorf("%s: GETVPN is for IPv4", who)
	case fmt.Sprintf("%+v", x) != fmt.Sprintf("%+v", CryptoMapEntry{}):
		return fmt.Errorf("%s: its other settings are the key server's", who)
	}
	return nil
}

// ---------------------------------------------------------------- compiled

// gkmPlanPort is an interface with a group.
type gkmPlanPort struct {
	Iface   string
	Map     string
	Group   string
	Open    bool      // fail-open
	Exempt  []cmapBox // always in clear, by this router's own list
	Except  []cmapBox // in clear while there is no policy
	Problem string    // why the group does not work here
	Shut    bool      // the data path cannot be on this interface: only the shield
}

type gkmPlan struct {
	Servers  []gkmServerConf
	Members  []gkmMemberConf
	Conns    []ikeConnConf
	Ports    []gkmPlanPort
	Problems map[string]string // by group
	VRFs     svcVRFs
	Glob     ikeGlobals
}

func (p gkmPlan) empty() bool { return len(p.Servers)+len(p.Conns)+len(p.Ports) == 0 }

func planGKM(c *Config) (p gkmPlan) {
	if c.IPsec == nil {
		return p
	}
	p.Glob = ikeGlobals{}.of(c.IPsec)
	p.Problems = map[string]string{}
	var profiles = map[string]string{} // of the key servers' connections
	for _, g := range c.IPsec.GKMGroups {
		if g.Server == nil {
			continue
		}
		if err := p.server(c, g, profiles); err != nil {
			p.Problems[g.Name] = err.Error()
		}
	}
	for _, b := range c.IPsec.MapBindings {
		if m := c.IPsec.cryptoMap(b.Map, b.IPv6); m != nil && m.gkm() {
			p.port(c, m, b.Interface)
		}
	}
	return p
}

// gkmProfile resolves an IKEv2 profile for a connection of a group.
func (x *ikeConnConf) gkmProfile(c *Config, profile, local string) error {
	if profile == "" {
		return errors.New("its IKEv2 profile is missing")
	}
	k, ok := c.IPsec.ikeProfile(profile)
	if !ok {
		return fmt.Errorf("no crypto ikev2 profile %s", profile)
	}
	x.Life = ikeLife{IKE: 24 * time.Hour, Child: time.Hour, DPD: 30 * time.Second, DPDTry: 5 * time.Second}
	k.NoDPD, k.DPDOnDemand = false, false // each side has to know when it lost the other
	x.V4, x.Outer6 = true, false
	if err := x.ikeParams(c, k, local, false); err != nil {
		return err
	}
	x.ForceEncap = false
	x.IKE = slices.Clone(x.IKE)
	for i := range x.IKE {
		x.IKE[i].KeyWrap = []uint16{kw5649_256, kw5649_128}
	}
	return nil
}

func (p *gkmPlan) server(c *Config, g GKMGroup, profiles map[string]string) error {
	s := g.Server
	id, ok := g.id()
	switch {
	case !ok:
		return errors.New("identity number is missing")
	case len(g.Servers) > 0:
		return errors.New("it has server local and server address: this router is the key server or a member")
	case s.Address == "":
		return errors.New("address ipv4 is missing under server local")
	case len(s.SAs) == 0:
		return errors.New("sa ipsec is missing: there is no policy")
	}
	x := gkmServerConf{Name: g.Name, ID: id, Local: netip.MustParseAddr(s.Address), Retry: time.Duration(cmp.Or(s.Retransmit, gkmDefRetry)) * time.Second,
		Tries: cmp.Or(s.Number, gkmDefTries), Max: cmp.Or(s.Limit, gkmDefLimit)}
	x.VRF = c.vrfOf(c.gkmIfaceOf(x.Local))
	var lists [][]cmapRule
	for _, e := range s.SAs {
		fail := func(err error) error { return fmt.Errorf("sa ipsec %d: %w", e.Seq, err) }
		if e.List == "" {
			return fail(errors.New("match address is missing"))
		}
		rules, err := cmapRules(c.Firewall, e.List, false)
		if err != nil {
			return fail(err)
		}
		suite, life, err := c.IPsec.gkmSuite(e.Profile)
		if err != nil {
			return fail(err)
		}
		if lists != nil && suite != x.Suite {
			return fail(errors.New("all entries of a group have the same algorithms"))
		}
		if lists = append(lists, rules); x.Life == 0 || life < x.Life {
			x.Suite, x.Life = suite, life
		}
	}
	flows, items, err := cmapCompile(lists)
	if err != nil {
		return err
	}
	if len(flows) > gkmMaxSAs {
		return fmt.Errorf("its lists permit %d combinations of networks, each of which has a key: at most %d", len(flows), gkmMaxSAs)
	}
	for _, f := range flows {
		x.SAs = append(x.SAs, f.Box)
	}
	for _, i := range items {
		x.Steps = append(x.Steps, gkmStep{i.Box, i.Flow})
	}
	if s.AuthList != "" {
		if x.Nets, err = c.gkmNets(s.AuthList); err != nil {
			return err
		}
	}
	for _, s := range s.AuthIDs {
		m, err := parseIKEIdent(s, true)
		if err != nil {
			return err
		}
		x.IDs = append(x.IDs, m)
	}
	conn := ikeConnConf{Name: "gkm server " + x.Local.String(), Source: x.Local.String(), VRF: x.VRF, Dynamic: true, GKM: gkmConn{Server: true}}
	if err := conn.gkmProfile(c, s.Profile, x.Local.String()); err != nil {
		return err
	}
	for _, o := range p.Servers {
		if o.Local == x.Local && o.VRF == x.VRF && o.ID == x.ID {
			return fmt.Errorf("group %s has the same identity", o.Name)
		}
	}
	switch old, ok := profiles[conn.Name]; {
	case !ok:
		profiles[conn.Name] = s.Profile
		p.Conns = append(p.Conns, conn)
		p.VRFs = appendUnique(p.VRFs, orStr(x.VRF, svcVRFDefault))
	case old != s.Profile:
		return fmt.Errorf("another group with the address %s has ikev2 profile %s: they need the same, or addresses of their own", x.Local, old)
	}
	p.Servers = append(p.Servers, x)
	return nil
}

// gkmSuite is what an IPsec profile means for a group.
func (c *IPsecConfig) gkmSuite(name string) (s ikeSuite, life time.Duration, err error) {
	f, ok := c.profile(name)
	if !ok {
		return s, 0, fmt.Errorf("no crypto ipsec profile %s", cmp.Or(name, "is set"))
	}
	var x ikeConnConf
	if err := x.espParams(c, f.IPsecParams); err != nil {
		return s, 0, err
	}
	for _, n := range f.TransformSets {
		if t, _ := ipsecFind(c.TransformSets, n, func(t TransformSet) string { return t.Name }); t.Mode != "" {
			return s, 0, fmt.Errorf("transform-set %s: a group keeps the packets' addresses in tunnel mode, there is no transport mode", n)
		}
	}
	for _, e := range x.ESP {
		for _, a := range e.Encr {
			if !a.aead() && len(e.Integ) > 0 && !e.ESN {
				return ikeSuite{Encr: a, Integ: e.Integ[0]}, x.Life.Child, nil
			}
		}
	}
	return s, 0, errors.New("a group needs a transform-set with esp-aes and an hmac, without esn: AES-GCM is not safe when many routers send with one key")
}

func (c *Config) gkmNets(list string) (out []gkmNetRule, err error) {
	if c.Firewall != nil {
		for _, l := range c.Firewall.AccessLists {
			if l.Name != list {
				continue
			}
			for _, e := range l.Entries {
				p := any4
				if e.Source != "any" {
					if p, err = netip.ParsePrefix(e.Source); err != nil {
						return nil, fmt.Errorf("authorization address: access list %s: %w", list, err)
					}
				}
				out = append(out, gkmNetRule{e.Action == "permit", p.Masked()})
			}
		}
	}
	if out == nil {
		return nil, fmt.Errorf("authorization address: no standard access list %s with entries", list)
	}
	return out, nil
}

// gkmIfaceOf is the interface that has an address in the configuration.
func (c *Config) gkmIfaceOf(a netip.Addr) string {
	for _, ic := range c.Interfaces {
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr() == a {
				return ic.Name
			}
		}
	}
	return ""
}

// gkmExempt reads the lists of a member. They only say what is left alone: a deny line
// does, as on IOS. A permit line may follow the last of them, where it says nothing.
func gkmExempt(f *FirewallConfig, list string) (out []cmapBox, err error) {
	if list == "" {
		return nil, nil
	}
	if f == nil {
		return nil, fmt.Errorf("no extended access list %s", list)
	}
	p, err := lookupACL(f, list, false)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("no extended access list %s with entries", list)
	}
	permit := false
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Implicit {
			continue
		}
		if r.Permit {
			permit = true
			continue
		}
		if permit {
			return nil, fmt.Errorf("access list %s: %s: a member's list has deny lines first, for what is left in clear; the group's own policy is the key server's", list, r.Text)
		}
		boxes, err := cmapBoxes(r, false)
		if err != nil {
			return nil, fmt.Errorf("access list %s: %s: %w", list, r.Text, err)
		}
		if out = append(out, boxes...); len(out) > gkmMaxItems {
			return nil, fmt.Errorf("access list %s has more than %d combinations of networks", list, gkmMaxItems)
		}
	}
	return out, nil
}

func (p *gkmPlan) port(c *Config, m *CryptoMap, iface string) {
	x := gkmPlanPort{Iface: iface, Map: m.Name, Open: m.failOpen()}
	defer func() { p.Ports = append(p.Ports, x) }()
	fail := func(format string, a ...any) {
		if x.Problem == "" {
			x.Problem = fmt.Sprintf(format, a...)
		}
	}
	if m.FailClose != nil {
		var err error
		if x.Except, err = gkmExempt(c.Firewall, m.FailClose.List); err != nil {
			fail("fail-close: %v", err)
		}
	}
	if why := gkmIfaceProblem(c, iface); why != "" {
		x.Shut = true
		fail("%s", why)
	}
	if len(m.Entries) != 1 {
		fail("a crypto map for a group has one entry, this one has %d", len(m.Entries))
		return
	}
	e := m.Entries[0]
	x.Group = e.Group
	var err error
	if x.Exempt, err = gkmExempt(c.Firewall, e.List); err != nil {
		fail("match address: %v", err)
	}
	if e.Group == "" {
		fail("set group is missing")
		return
	}
	g, ok := ipsecFind(c.IPsec.GKMGroups, e.Group, func(g GKMGroup) string { return g.Name })
	if !ok {
		fail("no crypto gkm group %s", e.Group)
		return
	}
	if slices.ContainsFunc(p.Members, func(o gkmMemberConf) bool { return o.Name == g.Name }) {
		return // on another interface too: one registration
	}
	if x.Problem != "" {
		return
	}
	if err := p.member(c, g, cmp.Or(m.LocalAddress, iface)); err != nil {
		p.Problems[g.Name] = err.Error()
	}
	fail("%s", p.Problems[g.Name])
}

func (p *gkmPlan) member(c *Config, g GKMGroup, source string) error {
	id, ok := g.id()
	switch {
	case g.Server != nil:
		return errors.New("this router is the group's key server: a member needs a group with server address")
	case !ok:
		return errors.New("identity number is missing")
	case len(g.Servers) == 0:
		return errors.New("server address ipv4 is missing")
	case g.Profile == "":
		return errors.New("client protocol gikev2 is missing")
	case c.vrfOf(source) != "":
		return fmt.Errorf("local-address %s is in a VRF", source)
	}
	mem := gkmMemberConf{Name: g.Name, ID: id}
	local, _ := tunnelSourceFamily(c.Interfaces, source, false)
	var conn ikeConnConf
	for i, s := range g.Servers {
		x := ikeConnConf{Name: gkmMemberConnName(g.Name), Source: source, Remote: netip.MustParseAddr(s)}
		if c.gkmIfaceOf(x.Remote) != "" {
			return fmt.Errorf("server address %s is this router's own", s)
		}
		if err := x.gkmProfile(c, g.Profile, local); err != nil {
			return err
		}
		mem.Servers = append(mem.Servers, x.Remote)
		// each server has its key and, without a match line, its address as identity
		ring := ikeRingKey{Name: s, Net: netip.PrefixFrom(x.Remote, 32), Local: x.PSKLocal, Remote: x.PSKRemote}
		x.PSKLocal, x.PSKRemote = nil, nil
		if i == 0 {
			conn = x
		} else {
			for _, id := range x.RemoteIDs {
				if !slices.Contains(conn.RemoteIDs, id) {
					conn.RemoteIDs = append(conn.RemoteIDs, id)
				}
			}
		}
		if ring.Local != nil || ring.Remote != nil {
			conn.Ring = append(conn.Ring, ring)
		}
	}
	conn.GKM = gkmConn{Member: g.Name, Servers: mem.Servers}
	p.Members = append(p.Members, mem)
	p.Conns = append(p.Conns, conn)
	p.VRFs = appendUnique(p.VRFs, svcVRFDefault)
	return nil
}

// gkmIfaceProblem says why the data path cannot be on an interface.
func gkmIfaceProblem(c *Config, name string) string {
	if v := c.vrfOf(name); v != "" {
		return "the interface is in VRF " + v + ": groups work in the global table"
	}
	for _, ic := range c.Interfaces {
		if ic.Name == name && (ic.GRE != nil || ic.WireGuard != nil) {
			return "a tunnel has no Ethernet header: put the group on the physical interface"
		}
	}
	for _, x := range c.PPPoE {
		if x.Device == name {
			return "PPPoE has no Ethernet header"
		}
	}
	return ""
}

// gkmWarnings are said when a configuration is applied.
func gkmWarnings(p gkmPlan) (out []string) {
	for g, why := range p.Problems {
		out = append(out, fmt.Sprintf("crypto gkm group %s does not work: %s", g, why))
	}
	for _, x := range p.Ports {
		if x.Problem != "" {
			then := "nothing passes that its lists do not leave in clear"
			if x.Open {
				then = "its traffic passes in clear (no activate)"
			}
			out = append(out, fmt.Sprintf("interface %s: crypto map %s: %s; %s", x.Iface, x.Map, x.Problem, then))
		}
	}
	slices.Sort(out)
	return out
}

// gkmAllow lets the key exchange in, and the ESP packets on their way through the kernel.
func (a *allowList) gkmAllow() {
	p := planGKM(a.c)
	for _, s := range p.Servers {
		a.add("getvpn key server", "ip daddr %s udp dport %d", s.Local, gkmUDPPort)
	}
	for _, m := range p.Members {
		for _, s := range m.Servers {
			a.add("getvpn key server", "ip saddr %s udp sport %d udp dport %d", s, gkmUDPPort, gkmUDPPort)
		}
	}
	if len(p.Ports) > 0 {
		a.add("getvpn esp", "ip daddr %s meta l4proto %d", gkmNet, protoESP)
	}
}

// gkmActive says whether an interface has a group: then the firewall has to let its
// packets through the group device.
func (c *IPsecConfig) gkmActive() bool {
	return c != nil && slices.ContainsFunc(c.MapBindings, func(b CryptoMapBinding) bool {
		m := c.cryptoMap(b.Map, b.IPv6)
		return m != nil && m.gkm()
	})
}

func gkmForwardRule() string {
	return fmt.Sprintf(`iifname "%s*" oifname "%s*" accept comment "getvpn: on the way to be encrypted"`, gkmDevPrefix, gkmDevPrefix)
}

func (g GKMGroup) identityText() string {
	switch {
	case g.Number != nil:
		return fmt.Sprintf("number %d", *g.Number)
	case g.Address != "":
		return "address " + g.Address
	}
	return ""
}

func gkmBoxTexts(list []cmapBox) string {
	var s []string
	for _, b := range list {
		s = append(s, b.String())
	}
	return strings.Join(s, "; ")
}
