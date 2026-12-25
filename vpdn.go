package main

// "vpdn enable" and "vpdn-group": L2TP version 2, see docs/l2tp.md. Model, validation,
// grammar and rendering; the engine is in l2tp2.go, the runtime in vpdn_run.go.
//
//	vpdn enable
//	vpdn-group NAME
//	 accept-dialin                              this router is the LNS
//	  protocol l2tp
//	  virtual-template N
//	 request-dialin                             this router is the LAC
//	  protocol l2tp
//	 initiate-to ip ADDRESS                     LAC: the LNS; more lines are tried in turn
//	 terminate-from hostname NAME               LNS: only for this LAC
//	 local name NAME
//	 source-ip ADDRESS
//	 vpn vrf NAME                               the tunnel's packets are in this VRF
//	 session-limit N
//	 l2tp tunnel password [0] SECRET
//	 no l2tp tunnel authentication
//	 l2tp tunnel hello SECONDS
//	 l2tp tunnel receive-window N
//	 l2tp hidden
//	 l2tp security crypto-profile PROFILE       IKEv2, transport mode
//	interface Virtual-TemplateN                 the PPP sessions of an LNS group
//	 ip unnumbered IF | ip address A M
//	 peer default ip address pool POOL
//	 peer default ipv6 pool POOL
//	 ppp authentication chap|pap|ms-chap-v2 ...
//	 ppp timeout idle|absolute N
//	 ppp ipcp dns A [B]
//	pppoe server IF vpdn-group NAME             PPPoE sessions that go to the LNS

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

type VPDNConfig struct {
	Enable bool        `json:"enable,omitempty"`
	Groups []VPDNGroup `json:"groups,omitempty"`
}

type VPDNGroup struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Dialin is "accept" (LNS) or "request" (LAC).
	Dialin          string   `json:"dialin,omitempty"`
	Protocol        string   `json:"protocol,omitempty"` // l2tp
	VirtualTemplate int      `json:"virtual_template,omitempty"`
	InitiateTo      []string `json:"initiate_to,omitempty"`
	TerminateFrom   string   `json:"terminate_from,omitempty"`
	LocalName       string   `json:"local_name,omitempty"`
	SourceIP        string   `json:"source_ip,omitempty"`
	VRF             string   `json:"vrf,omitempty"`
	SessionLimit    int      `json:"session_limit,omitempty"`
	Password        string   `json:"password,omitempty"`
	NoAuth          bool     `json:"no_authentication,omitempty"`
	Hidden          bool     `json:"hidden,omitempty"`
	Hello           int      `json:"hello,omitempty"` // seconds; 0 is 60
	Window          int      `json:"receive_window,omitempty"`
	CryptoProfile   string   `json:"crypto_profile,omitempty"` // a "crypto ipsec profile"
}

const (
	vpdnAccept  = "accept"
	vpdnRequest = "request"

	vpdnDefaultWindow = 64
	vpdnMTU           = 1460 // 1500 less IP, UDP, L2TP and PPP
	vpdnCryptoMTU     = 1380 // and ESP in UDP
)

// PPPTemplate is what a Virtual-Template gives the PPP sessions made from it.
type PPPTemplate struct {
	Pool     string   `json:"pool,omitempty"`      // peer default ip address pool
	IPv6Pool string   `json:"ipv6_pool,omitempty"` // peer default ipv6 pool
	Auth     string   `json:"authentication,omitempty"`
	Idle     int      `json:"idle_timeout,omitempty"`            // seconds
	Absolute int      `json:"session_timeout_minutes,omitempty"` // minutes
	DNS      []string `json:"dns,omitempty"`
}

// pppTemplate says whether an interface is a Virtual-Template for PPP sessions. One with
// a tunnel mode is for IKEv2 clients (ipsec_access.go).
func (c *Config) pppTemplate(name string) bool {
	if !isVTemplate(name) {
		return false
	}
	ic := c.ifaceByName(name)
	return ic != nil && ic.GRE == nil
}

func (c *Config) vpdnGroup(name string) *VPDNGroup {
	if c.VPDN == nil {
		return nil
	}
	for i := range c.VPDN.Groups {
		if c.VPDN.Groups[i].Name == name {
			return &c.VPDN.Groups[i]
		}
	}
	return nil
}

// protects is the group as a tunnel that IPsec protects, one per LNS address; none
// without "l2tp security". The names are those of show and clear commands.
func (g *VPDNGroup) protects() []InterfaceConf {
	if g.CryptoProfile == "" {
		return nil
	}
	one := func(name, dst string) InterfaceConf {
		return InterfaceConf{Name: name, GRE: &GREConfig{Mode: modeL2TPUDP, Source: g.SourceIP, Destination: dst, VRF: g.VRF, Protection: g.CryptoProfile}}
	}
	if g.Dialin == vpdnAccept {
		return []InterfaceConf{one("vpdn:"+g.Name, "")}
	}
	var out []InterfaceConf
	for i, a := range g.InitiateTo {
		name := "vpdn:" + g.Name
		if i > 0 {
			name += ":" + strconv.Itoa(i+1)
		}
		out = append(out, one(name, a))
	}
	return out
}

// vpdnProtected are the protected groups that run, by the name of their tunnels; groups
// with the same address share one.
func (c *Config) vpdnProtected() (out []InterfaceConf) {
	if c.VPDN == nil || !c.VPDN.Enable {
		return nil
	}
	for i := range c.VPDN.Groups {
		g := &c.VPDN.Groups[i]
		if c.vpdnProblem(g) != "" {
			continue
		}
		for _, p := range g.protects() {
			if !slices.ContainsFunc(out, func(o InterfaceConf) bool { return reflect.DeepEqual(*o.GRE, *p.GRE) }) {
				out = append(out, p)
			}
		}
	}
	return out
}

// protectedIfaces are the interfaces, and the protected L2TP tunnels in the same form.
func (c *Config) protectedIfaces() []InterfaceConf {
	return append(slices.Clip(slices.Clone(c.Interfaces)), c.vpdnProtected()...)
}

func validVPDNAddr(s string) error {
	if a, err := netip.ParseAddr(s); err != nil || !a.Is4() || !a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() {
		return fmt.Errorf("%q is not a unicast IPv4 address", s)
	}
	return nil
}

// validateVPDN refuses what is wrong. What is only missing leaves a group idle
// (vpdnProblem): the lines of a group are typed one after the other.
func validateVPDN(c *Config) error {
	for _, ic := range c.Interfaces {
		if err := c.validatePPPTemplate(ic); err != nil {
			return fmt.Errorf("interface %s: %w", ic.Name, err)
		}
	}
	for _, p := range c.PPPoE {
		if p.VPDNGroup == "" {
			continue
		}
		if g := c.vpdnGroup(p.VPDNGroup); g != nil && g.Dialin == vpdnAccept {
			return fmt.Errorf("pppoe server %s: vpdn-group %s accepts calls: forwarding needs one with request-dialin", p.Interface, p.VPDNGroup)
		}
	}
	if c.VPDN == nil {
		return nil
	}
	names := map[string]bool{}
	for i := range c.VPDN.Groups {
		g := &c.VPDN.Groups[i]
		bad := func(format string, a ...any) error { return fmt.Errorf("vpdn-group "+g.Name+": "+format, a...) }
		if !pppPoolNameRE.MatchString(g.Name) || names[g.Name] {
			return fmt.Errorf("vpdn-group %q: invalid or duplicate name (1-32 letters, digits, '.', '_' or '-')", g.Name)
		}
		names[g.Name] = true
		switch {
		case g.Dialin != "" && g.Dialin != vpdnAccept && g.Dialin != vpdnRequest:
			return bad("dialin is accept or request")
		case g.Protocol != "" && g.Protocol != "l2tp":
			return bad("the protocol is l2tp")
		case g.Dialin == "" && (g.Protocol != "" || g.VirtualTemplate != 0) || g.Dialin == vpdnRequest && g.VirtualTemplate != 0:
			return bad("protocol and virtual-template belong to accept-dialin")
		case g.VirtualTemplate < 0 || g.VirtualTemplate > 200:
			return bad("virtual-template 1-200")
		case g.Password != "" && (!pppSecretRE.MatchString(g.Password) || g.Password == redacted):
			return bad("l2tp tunnel password: 1-128 printable characters without blanks, quotes or backslashes")
		case g.Hello != 0 && (g.Hello < 5 || g.Hello > 1000):
			return bad("l2tp tunnel hello: 5-1000 seconds")
		case g.Window != 0 && (g.Window < 1 || g.Window > 1024):
			return bad("l2tp tunnel receive-window: 1-1024")
		case g.SessionLimit < 0 || g.SessionLimit > pppPoolMax:
			return bad("session-limit: 1-%d", pppPoolMax)
		}
		for _, n := range []string{g.LocalName, g.TerminateFrom} {
			if n != "" && !pppoeUser.MatchString(n) {
				return bad("%q is not a host name", n)
			}
		}
		for _, a := range append(slices.Clone(g.InitiateTo), g.SourceIP) {
			if a != "" {
				if err := validVPDNAddr(a); err != nil {
					return bad("%w", err)
				}
			}
		}
		if g.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == g.VRF }) {
			return bad("no vrf %s", g.VRF)
		}
		if g.CryptoProfile == "" {
			continue
		}
		// what arrives at one address is protected or not: the kernel's policy decides
		// before anybody knows which group it is for, and it knows no VRF. A group
		// without an address receives at those of its own VRF.
		for j := range c.VPDN.Groups {
			o := &c.VPDN.Groups[j]
			if o == g || g.SourceIP == "" || // without an address the group is idle
				o.Dialin != vpdnAccept || g.Dialin != vpdnAccept || o.CryptoProfile == g.CryptoProfile && o.VRF == g.VRF ||
				o.SourceIP != "" && o.SourceIP != g.SourceIP || o.SourceIP == "" && o.VRF != g.VRF {
				continue
			}
			return bad("vpdn-group %s receives at the same address without the same \"l2tp security crypto-profile\" and vrf: give the two different source-ip addresses", o.Name)
		}
	}
	return nil
}

func (c *Config) validatePPPTemplate(ic InterfaceConf) error {
	p := ic.PPP
	if !c.pppTemplate(ic.Name) {
		if p != nil {
			return errors.New("\"peer default\", \"ppp authentication\", \"ppp timeout\" and \"ppp ipcp\" belong to a Virtual-Template for PPP sessions")
		}
		return nil
	}
	if c.dialDevicePPPoE(ic.Name) {
		return errors.New("a Virtual-Template cannot dial")
	}
	rest := ic
	rest.Name, rest.Description, rest.Addresses, rest.NoPrimary, rest.Unnumbered, rest.VRF, rest.MTU, rest.PPP = "", "", nil, false, "", "", 0, nil
	if !reflect.DeepEqual(rest, InterfaceConf{}) {
		return errors.New("a Virtual-Template for PPP sessions takes description, vrf forwarding, ip address or ip unnumbered, mtu, peer and ppp commands only")
	}
	if len(ic.Addresses) > 1 || len(ifaceV4(ic.Addresses)) != len(ic.Addresses) {
		return errors.New("a Virtual-Template for PPP sessions has one IPv4 address")
	}
	if ic.MTU != 0 && (ic.MTU < 576 || ic.MTU > 1500 || p != nil && p.IPv6Pool != "" && ic.MTU < 1280) {
		return errors.New("mtu of PPP sessions: 576-1500, with IPv6 from 1280 on")
	}
	if where := refersTo(c, ic.Name); where != "" {
		return fmt.Errorf("%s: this feature cannot follow the PPP sessions of a Virtual-Template; use the addresses of its pool or its VRF instead", where)
	}
	if p == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, a := range strings.Fields(p.Auth) {
		if a != "chap" && a != "pap" && a != "ms-chap-v2" || seen[a] {
			return errors.New("ppp authentication is chap, pap and ms-chap-v2, each once")
		}
		seen[a] = true
	}
	if p.Idle < 0 || p.Idle > 604800 || p.Absolute < 0 || p.Absolute > 525600 {
		return errors.New("ppp timeout out of range")
	}
	if len(p.DNS) > 2 {
		return errors.New("ppp ipcp dns takes two servers")
	}
	for _, a := range p.DNS {
		if err := validVPDNAddr(a); err != nil {
			return fmt.Errorf("ppp ipcp dns: %w", err)
		}
	}
	return nil
}

// refersTo finds a use of an interface outside the interface itself, by the JSON name of
// the section. Firewall, NAT, QoS and routing protocols bind to one device; the sessions
// of a template are many, which come and go.
func refersTo(c *Config, name string) string {
	var in func(v reflect.Value) bool
	in = func(v reflect.Value) bool {
		switch v.Kind() {
		case reflect.String:
			return v.String() == name
		case reflect.Pointer, reflect.Interface:
			return !v.IsNil() && in(v.Elem())
		case reflect.Struct:
			for i := range v.NumField() {
				if v.Type().Field(i).IsExported() && in(v.Field(i)) {
					return true
				}
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				if in(v.Index(i)) {
					return true
				}
			}
		case reflect.Map:
			for _, k := range v.MapKeys() {
				if in(k) || in(v.MapIndex(k)) {
					return true
				}
			}
		}
		return false
	}
	v := reflect.ValueOf(c).Elem()
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if f.IsExported() && f.Name != "Interfaces" && f.Name != "VPDN" && in(v.Field(i)) {
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			return orStr(tag, f.Name)
		}
	}
	return ""
}

// vpdnProblem says why a group does not run, "" when it does.
func (c *Config) vpdnProblem(g *VPDNGroup) string {
	switch {
	case !c.VPDN.Enable:
		return "\"vpdn enable\" is missing"
	case g.Dialin == "":
		return "neither accept-dialin nor request-dialin"
	case g.Protocol == "":
		return "\"protocol l2tp\" is missing"
	case !g.NoAuth && g.Password == "":
		return "no \"l2tp tunnel password\"; \"no l2tp tunnel authentication\" does without"
	case g.Hidden && g.Password == "":
		return "\"l2tp hidden\" needs an \"l2tp tunnel password\""
	case g.CryptoProfile != "" && g.SourceIP == "":
		return "\"l2tp security\" needs \"source-ip\""
	case g.Dialin == vpdnRequest && len(g.InitiateTo) == 0:
		return "no \"initiate-to ip\""
	}
	if g.CryptoProfile != "" {
		for _, p := range g.protects() {
			if _, err := ipsecConn(c, p, 0); err != nil {
				return "l2tp security: " + err.Error()
			}
		}
	}
	if g.Dialin == vpdnAccept {
		_, err := c.vpdnTemplate(g)
		if err != nil {
			return err.Error()
		}
	}
	return ""
}

// vpdnTemplate is the PPP side of an LNS group, in the terms of the PPPoE server, whose
// pppd options, session records and IPv6 it uses.
func (c *Config) vpdnTemplate(g *VPDNGroup) (PPPoEConfig, error) {
	var out PPPoEConfig
	if g.VirtualTemplate == 0 {
		return out, errors.New("no virtual-template")
	}
	name := "vtemplate" + strconv.Itoa(g.VirtualTemplate)
	bad := func(format string, a ...any) (PPPoEConfig, error) {
		return out, fmt.Errorf("Virtual-Template%d: "+format, append([]any{g.VirtualTemplate}, a...)...)
	}
	ic := c.ifaceByName(name)
	switch {
	case ic == nil:
		return bad("not configured")
	case ic.GRE != nil:
		return bad("it is for IKEv2 clients (tunnel mode ipsec)")
	case ic.PPP == nil || ic.PPP.Pool == "":
		return bad("no \"peer default ip address pool\"")
	}
	addrs := ifaceV4(append(slices.Clone(ic.Addresses), c.unnumberedAddrs(*ic)...))
	if len(addrs) == 0 {
		return bad("no address: \"ip unnumbered\" or \"ip address\"")
	}
	p := ic.PPP
	pool := c.ipPool(p.Pool)
	if pool == nil {
		return bad("no ip local pool %s", p.Pool)
	}
	subs, err := pool.addrs()
	if err != nil {
		return bad("%w", err)
	}
	if slices.Contains(subs, addrs[0].Addr()) {
		return bad("the router's own address %s is in the pool", addrs[0].Addr())
	}
	out = PPPoEConfig{Role: "server", Interface: name, Local: addrs[0].Addr().String(), Pool: p.Pool, poolAddrs: subs, Sessions: len(subs), VRF: ic.VRF,
		Auth: p.Auth, IdleTimeout: p.Idle, SessionTimeout: p.Absolute, DNS: p.DNS, MTU: ic.MTU}
	if out.MTU == 0 {
		out.MTU = vpdnMTU
		for _, o := range c.VPDN.Groups { // the groups of one template share its settings
			if o.VirtualTemplate == g.VirtualTemplate && o.CryptoProfile != "" {
				out.MTU = vpdnCryptoMTU
			}
		}
	}
	if p.IPv6Pool != "" {
		i := -1
		if c.DHCP6 != nil {
			i = slices.IndexFunc(c.DHCP6.LocalPools, func(l IPv6LocalPool) bool { return l.Name == p.IPv6Pool })
		}
		if i < 0 {
			return bad("no ipv6 local pool %s", p.IPv6Pool)
		}
		pfx, err := parseLocalPool(c.DHCP6.LocalPools[i])
		if err != nil || c.DHCP6.LocalPools[i].Assigned != 64 {
			return bad("ipv6 local pool %s must give out /64 prefixes", p.IPv6Pool)
		}
		if pfx.Bits() < 32 || uint64(len(subs)) > uint64(1)<<(64-pfx.Bits()) {
			return bad("ipv6 local pool %s: %s has no /64 for each of the %d sessions", p.IPv6Pool, pfx, len(subs))
		}
		if out.MTU < 1280 {
			return bad("IPv6 needs mtu 1280 or more")
		}
		out.IPv6Pool = pfx.String()
	}
	// two servers must not give one address to two clients
	for _, o := range c.PPPoE {
		if o.Role == "server" && o.VRF == ic.VRF && slices.ContainsFunc(o.subscriberAddrs(), func(a netip.Addr) bool { return slices.Contains(subs, a) }) {
			return bad("pppoe server %s gives out the same addresses", o.Interface)
		}
		if o.Role == "server" && o.VRF == ic.VRF && o.Pool == p.Pool {
			return bad("pppoe server %s uses the same pool", o.Interface)
		}
	}
	for _, o := range c.Interfaces {
		if o.Name == name || o.VRF != ic.VRF || o.PPP == nil || o.PPP.Pool == "" || !c.pppTemplate(o.Name) {
			continue
		}
		if q := c.ipPool(o.PPP.Pool); q != nil {
			if qa, err := q.addrs(); err == nil && slices.ContainsFunc(qa, func(a netip.Addr) bool { return slices.Contains(subs, a) }) {
				return bad("%s gives out the same addresses", o.Name)
			}
		}
	}
	return out, nil
}

// engineGroup is the group as the engine takes it.
func (g *VPDNGroup) engineGroup(host string) l2tp2Group {
	out := l2tp2Group{Name: g.Name, Accept: g.Dialin == vpdnAccept, VRF: g.VRF, From: g.TerminateFrom, Host: orStr(g.LocalName, orStr(host, "bgprouter")),
		Secret: g.Password, Auth: !g.NoAuth, Hidden: g.Hidden, Hello: l2tp2Hello, Window: or0(g.Window, vpdnDefaultWindow), Sessions: g.SessionLimit}
	out.Source, _ = netip.ParseAddr(g.SourceIP)
	if g.Hello != 0 {
		out.Hello = time.Duration(g.Hello) * time.Second
	}
	for _, a := range g.InitiateTo {
		if x, err := netip.ParseAddr(a); err == nil {
			out.To = append(out.To, x)
		}
	}
	return out
}

// ---------------------------------------------------------------- grammar

const (
	modeVPDN        = "config-vpdn"
	modeVPDNAccept  = "config-vpdn-acc-in"
	modeVPDNRequest = "config-vpdn-req-in"
)

func (b *iosB) vpdn() *VPDNConfig {
	if b.c.VPDN == nil {
		b.c.VPDN = &VPDNConfig{}
	}
	return b.c.VPDN
}

func addVPDNGrammar(g map[string]*cliNode) {
	for _, m := range []string{modeVPDN, modeVPDNAccept, modeVPDNRequest} {
		modePrompt[m] = m
	}
	grp := func(f func(g *VPDNGroup, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			gr := b.c.vpdnGroup(b.vpdnName)
			if gr == nil {
				return errors.New("not in a vpdn-group")
			}
			f(gr, t)
			return nil
		}
	}
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("vpdn", "Virtual private dialup network: L2TP version 2",
			kw("enable", "Run the vpdn-groups").set(func(b *iosB, _ []string) error { b.vpdn().Enable = true; return nil })),
		kw("vpdn-group", "L2TP peers and what to do with their calls",
			param("WORD", "Group name").enter(modeVPDN).set(func(b *iosB, t []string) error {
				b.vpdnName = t[1]
				if v := b.vpdn(); b.c.vpdnGroup(t[1]) == nil {
					v.Groups = append(v.Groups, VPDNGroup{Name: t[1]})
				}
				return nil
			})))
	proto := func() *cliNode {
		return kw("protocol", "Tunneling protocol", kw("l2tp", "Layer 2 Tunneling Protocol (version 2)").set(grp(func(g *VPDNGroup, _ []string) { g.Protocol = "l2tp" })))
	}
	dialin := func(word, help, kind, mode string) *cliNode {
		return kw(word, help).enter(mode).set(grp(func(g *VPDNGroup, _ []string) { g.Dialin = kind })).key(0)
	}
	pw := grp(func(g *VPDNGroup, t []string) { g.Password = t[len(t)-1] })
	g[modeVPDN] = kw("", "",
		kw("description", "Description", param("LINE", "Text").set(grp(func(g *VPDNGroup, t []string) { g.Description = strings.Join(t[1:], " ") }))),
		dialin("accept-dialin", "Accept calls: L2TP network server (LNS)", vpdnAccept, modeVPDNAccept),
		dialin("request-dialin", "Pass calls on: L2TP access concentrator (LAC)", vpdnRequest, modeVPDNRequest),
		kw("initiate-to", "LAC: where tunnels go", kw("ip", "Address of the network server; more lines are tried in turn",
			param("A.B.C.D", "Address").set(grp(func(g *VPDNGroup, t []string) { g.InitiateTo = appendUnique(g.InitiateTo, t[2]) })).many())),
		kw("terminate-from", "LNS: whose tunnels this group takes", kw("hostname", "Name the peer gives itself",
			param("WORD", "Host name").set(grp(func(g *VPDNGroup, t []string) { g.TerminateFrom = t[2] })))),
		kw("local", "This end of the tunnels", kw("name", "Name to give (default: the host name)",
			param("WORD", "Name").set(grp(func(g *VPDNGroup, t []string) { g.LocalName = t[2] })))),
		kw("source-ip", "Address of this router for the tunnels (default: any)",
			param("A.B.C.D", "Address").set(grp(func(g *VPDNGroup, t []string) { g.SourceIP = t[1] }))),
		kw("vpn", "Routing of the tunnel's own packets", kw("vrf", "Routing table",
			param("WORD", "VRF name").set(grp(func(g *VPDNGroup, t []string) { g.VRF = t[2] })))),
		kw("session-limit", "Sessions of the group", param("<1-4096>", "Maximum").set(grp(func(g *VPDNGroup, t []string) { g.SessionLimit = atoi(t[1]) }))),
		kw("l2tp", "Tunnel settings",
			kw("tunnel", "Control connection",
				kw("password", "Shared secret", kw("0", "The password follows unencrypted", param("WORD", "The password").set(pw).key(3)), param("WORD", "The password").set(pw).key(3)),
				kw("authentication", "The peer must know the password (the default)").negatable().set(grp(func(g *VPDNGroup, t []string) { g.NoAuth = t[0] == "no" })),
				kw("hello", "Ask a silent peer whether it is alive (default 60)", param("<5-1000>", "Seconds").set(grp(func(g *VPDNGroup, t []string) { g.Hello = atoi(t[3]) }))),
				kw("receive-window", "Control messages the peer may send ahead (default 64)", param("<1-1024>", "Messages").set(grp(func(g *VPDNGroup, t []string) { g.Window = atoi(t[3]) })))),
			kw("hidden", "Hide tunnel and session IDs in control messages").set(grp(func(g *VPDNGroup, _ []string) { g.Hidden = true })),
			kw("security", "Protect the tunnels with IPsec; nothing else is accepted then", kw("crypto-profile", "By IKEv2",
				param("WORD", "crypto ipsec profile").set(grp(func(g *VPDNGroup, t []string) { g.CryptoProfile = t[3] }))))),
	)
	g[modeVPDNAccept] = kw("", "", proto(),
		kw("virtual-template", "Settings of the PPP sessions", param("<1-200>", "Number of interface Virtual-Template").set(grp(func(g *VPDNGroup, t []string) { g.VirtualTemplate = atoi(t[1]) }))))
	g[modeVPDNRequest] = kw("", "", proto())

	// interface Virtual-TemplateN
	ppp := func(f func(p *PPPTemplate, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			ic := b.ifConf(b.iface)
			if ic.PPP == nil {
				ic.PPP = &PPPTemplate{}
			}
			f(ic.PPP, t)
			return nil
		}
	}
	auth := ppp(func(p *PPPTemplate, t []string) { p.Auth = strings.Join(t[2:], " ") })
	var authNodes func(used ...string) []*cliNode
	authNodes = func(used ...string) (out []*cliNode) {
		for _, a := range [][2]string{{"chap", "CHAP"}, {"ms-chap-v2", "MS-CHAP version 2"}, {"pap", "PAP: the password crosses the link readable"}} {
			if !slices.Contains(used, a[0]) {
				out = append(out, kw(a[0], a[1], authNodes(append(slices.Clone(used), a[0])...)...).set(auth).key(2))
			}
		}
		return out
	}
	node := childNamed(g[modeIf], "ppp")
	node.children = append(node.children,
		kw("authentication", "How clients prove who they are (Virtual-Template; default chap)", authNodes()...),
		kw("timeout", "Session timeouts (Virtual-Template)",
			kw("idle", "Hang up a session idle this long", param("<1-604800>", "Seconds").set(ppp(func(p *PPPTemplate, t []string) { p.Idle = atoi(t[3]) }))),
			kw("absolute", "Hang up a session after this long", param("<1-525600>", "Minutes").set(ppp(func(p *PPPTemplate, t []string) { p.Absolute = atoi(t[3]) })))),
		kw("ipcp", "IPv4 settings for the client (Virtual-Template)",
			kw("dns", "Name servers", param("A.B.C.D", "First", param("A.B.C.D", "Second").set(ppp(func(p *PPPTemplate, t []string) { p.DNS = t[3:] })).key(3)).
				set(ppp(func(p *PPPTemplate, t []string) { p.DNS = t[3:] })).key(3))))
	g[modeIf].children = append(g[modeIf].children, kw("peer", "The other end of a PPP session (Virtual-Template)",
		kw("default", "What it gets",
			kw("ip", "IPv4", kw("address", "Address", kw("pool", "From an ip local pool", param("WORD", "Pool name").set(ppp(func(p *PPPTemplate, t []string) { p.Pool = t[5] }))))),
			kw("ipv6", "IPv6", kw("pool", "A /64 from an ipv6 local pool", param("WORD", "Pool name").set(ppp(func(p *PPPTemplate, t []string) { p.IPv6Pool = t[4] })))))))

	// pppoe server IF vpdn-group NAME
	if pppoe := childNamed(g[modeGlobal], "pppoe"); pppoe != nil {
		ifp := childNamed(pppoe, "server").children[0]
		ifp.children = append(ifp.children, kw("vpdn-group", "Pass all sessions of this port on to an L2TP network server",
			param("WORD", "vpdn-group with request-dialin").set(func(b *iosB, t []string) error {
				b.pppServer(t[2]).VPDNGroup = t[4]
				return nil
			}).key(4)))
	}
}

func (p *PPPTemplate) lines() (out []string) {
	if p == nil {
		return nil
	}
	if p.Pool != "" {
		out = append(out, "peer default ip address pool "+p.Pool)
	}
	if p.IPv6Pool != "" {
		out = append(out, "peer default ipv6 pool "+p.IPv6Pool)
	}
	if p.Auth != "" {
		out = append(out, "ppp authentication "+p.Auth)
	}
	if p.Idle != 0 {
		out = append(out, "ppp timeout idle "+strconv.Itoa(p.Idle))
	}
	if p.Absolute != 0 {
		out = append(out, "ppp timeout absolute "+strconv.Itoa(p.Absolute))
	}
	if len(p.DNS) > 0 {
		out = append(out, "ppp ipcp dns "+strings.Join(p.DNS, " "))
	}
	return out
}

func renderVPDN(v *VPDNConfig, w func(int, string, ...any), sep func()) {
	if v == nil {
		return
	}
	if v.Enable {
		w(0, "vpdn enable")
		sep()
	}
	for _, g := range v.Groups {
		w(0, "vpdn-group %s", g.Name)
		str := func(format, s string) {
			if s != "" {
				w(1, format, s)
			}
		}
		str("description %s", g.Description)
		if g.Dialin != "" {
			w(1, "%s-dialin", g.Dialin)
			if g.Protocol != "" {
				w(2, "protocol %s", g.Protocol)
			}
			if g.VirtualTemplate != 0 {
				w(2, "virtual-template %d", g.VirtualTemplate)
			}
		}
		for _, a := range g.InitiateTo {
			w(1, "initiate-to ip %s", a)
		}
		str("terminate-from hostname %s", g.TerminateFrom)
		str("local name %s", g.LocalName)
		str("source-ip %s", g.SourceIP)
		str("vpn vrf %s", g.VRF)
		if g.SessionLimit != 0 {
			w(1, "session-limit %d", g.SessionLimit)
		}
		str("l2tp tunnel password 0 %s", g.Password)
		if g.NoAuth {
			w(1, "no l2tp tunnel authentication")
		}
		if g.Hello != 0 {
			w(1, "l2tp tunnel hello %d", g.Hello)
		}
		if g.Window != 0 {
			w(1, "l2tp tunnel receive-window %d", g.Window)
		}
		if g.Hidden {
			w(1, "l2tp hidden")
		}
		str("l2tp security crypto-profile %s", g.CryptoProfile)
		sep()
	}
}
