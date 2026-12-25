package main

// IKEv2 remote access in the configuration and at run time (docs/ipsec.md): "interface
// Virtual-TemplateN", the "crypto ikev2 authorization policy" with the pools, how they
// resolve into the engine's ikeAccess (ike_access.go), and the routes to the pools.
//
//	aaa new-model
//	aaa authentication login VPN local
//	username alice password SECRET
//	ip local pool CLIENTS 10.9.0.10 10.9.0.200
//	crypto ikev2 authorization policy CLIENTS
//	 pool CLIENTS
//	 dns 10.1.0.53
//	 route set remote ipv4 10.1.0.0 255.255.0.0
//	crypto ikev2 profile CLIENTS
//	 match identity remote any
//	 identity local fqdn vpn.example.com
//	 authentication local rsa-sig
//	 authentication remote eap query-identity
//	 pki trustpoint VPN
//	 aaa authentication eap VPN
//	 aaa authorization group eap list default CLIENTS
//	 virtual-template 1
//	interface Virtual-Template1
//	 ip unnumbered Loopback0
//	 tunnel source GigabitEthernet0/0/0
//	 tunnel mode ipsec ipv4
//	 tunnel protection ipsec profile CLIENTS

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// IKEAuthPolicy is "crypto ikev2 authorization policy NAME": what a client gets.
type IKEAuthPolicy struct {
	Name     string   `json:"name"`
	Pool     string   `json:"pool,omitempty"`      // ip local pool
	Pool6    string   `json:"ipv6_pool,omitempty"` // ipv6 local pool
	DNS      []string `json:"dns,omitempty"`
	DNS6     []string `json:"ipv6_dns,omitempty"`
	Domain   string   `json:"def_domain,omitempty"`
	SplitDNS []string `json:"split_dns,omitempty"`
	Routes   []string `json:"route_set,omitempty"` // prefixes that clients may reach; none: everything
}

const (
	modeIKEAuthor = "config-ikev2-author-policy"
	protoIKEv2    = "ikev2" // RIB: the routes to the pools of VPN clients
)

var (
	vtemplateRE = regexp.MustCompile(`^vtemplate([1-9][0-9]{0,3})$`)
	ciscoVTRE   = regexp.MustCompile(`(?i)\b(?:virtual-template|vtemplate)(\d+)\b`)
	linuxVTRE   = regexp.MustCompile(`\bvtemplate(\d+)\b`)
	// "interface Virtual-Template 1 type tunnel", as IOS writes it
	typedVTRE = regexp.MustCompile(`(?i)^(\s*(?:no +)?int[a-z]* +)(?:virtual-template|vtemplate) *(\d+)(?: +type(?: +tunnel)?)? *$`)
)

func isVTemplate(name string) bool { return vtemplateRE.MatchString(name) }

func vtemplateNumber(name string) int {
	if m := vtemplateRE.FindStringSubmatch(name); m != nil {
		return atoi(m[1])
	}
	return 0
}

// ---------------------------------------------------------------- validation

func (p IKEAuthPolicy) validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("crypto ikev2 authorization policy "+p.Name+": "+format, a...)
	}
	for i, list := range [][]string{p.DNS, p.DNS6} {
		if len(list) > 4 {
			return bad("more than 4 DNS servers")
		}
		for _, s := range list {
			if a, err := netip.ParseAddr(s); err != nil || a.Is6() != (i == 1) || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
				return bad("bad DNS server %q", s)
			}
		}
	}
	for _, d := range append(slices.Clone(p.SplitDNS), orStr(p.Domain, "x")) {
		if !validDNSName(d) {
			return bad("bad domain name %q", d)
		}
	}
	if len(p.SplitDNS) > 32 {
		return bad("more than 32 split-dns names")
	}
	if len(p.Routes) > ikeAccessMaxNets {
		return bad("more than %d networks", ikeAccessMaxNets)
	}
	for _, s := range p.Routes {
		if n, err := netip.ParsePrefix(s); err != nil || n.Masked() != n || n.Addr().Is4In6() {
			return bad("bad network %q", s)
		}
	}
	return nil
}

// checkAccess is what an IKEv2 profile's own lines must satisfy.
func (p IKEProfile) checkAccess() error {
	if p.VirtualTemplate < 0 || p.VirtualTemplate > 9999 {
		return errors.New("virtual-template must be 1-9999")
	}
	switch p.AuthorKind {
	case "", "eap", "cert", "psk":
	default:
		return fmt.Errorf("unknown authorization group %q", p.AuthorKind)
	}
	if (p.AuthorKind == "") != (p.AuthorPolicy == "") {
		return errors.New("aaa authorization group needs a kind and a policy")
	}
	if p.QueryIdentity && p.AuthRemote != ikeAuthEAP {
		return errors.New("query-identity is for authentication remote eap")
	}
	if p.EAPList != "" && p.AuthRemote != ikeAuthEAP {
		return errors.New("aaa authentication eap needs authentication remote eap")
	}
	return p.checkUserAccess()
}

// access resolves what the clients of a Virtual-Template get.
func (out *ikeConnConf) access(c *Config, ic InterfaceConf, k IKEProfile) error {
	if n := vtemplateNumber(ic.Name); k.VirtualTemplate != n {
		return fmt.Errorf("virtual-template %d is missing: the profile must name the interface whose clients it accepts", n)
	}
	kind := map[string]string{ikeAuthEAP: "eap", ikeAuthPSK: "psk", ikeAuthRSA: "cert", ikeAuthEC: "cert"}[k.AuthRemote]
	if k.AuthorPolicy == "" {
		return fmt.Errorf("aaa authorization group %s list default POLICY is missing: it says which addresses clients get", kind)
	}
	if k.AuthorKind != kind {
		return fmt.Errorf("aaa authorization group %s does not fit authentication remote %s", k.AuthorKind, k.AuthRemote)
	}
	p, ok := ipsecFind(c.IPsec.AuthPolicies, k.AuthorPolicy, func(p IKEAuthPolicy) string { return p.Name })
	if !ok {
		return fmt.Errorf("no crypto ikev2 authorization policy %s", k.AuthorPolicy)
	}
	a := &ikeAccess{}
	if k.AuthRemote == ikeAuthEAP {
		if !isCertAuth(k.AuthLocal) {
			return errors.New("authentication remote eap needs authentication local rsa-sig or ecdsa-sig: clients must know that they talk to this router before they send a password")
		}
		if err := c.checkEAPList(k.EAPList); err != nil {
			return err
		}
		a.EAP, a.Query = k.EAPList, k.QueryIdentity
	}
	var err error
	if a.Pool4, a.Pool6, err = p.pools(c); err != nil {
		return fmt.Errorf("crypto ikev2 authorization policy %s: %w", p.Name, err)
	}
	for _, s := range append(slices.Clone(p.DNS), p.DNS6...) {
		d, err := netip.ParseAddr(s)
		if err != nil {
			return err
		}
		a.DNS = append(a.DNS, d)
	}
	a.Domain, a.Split = p.Domain, p.SplitDNS
	if len(p.Routes) > 0 {
		var set ipSet
		for _, s := range p.Routes {
			n, err := netip.ParsePrefix(s)
			if err != nil {
				return err
			}
			set.addPrefix(n)
		}
		set.merge() // policies of networks that overlap would hide each other
		a.Nets = append(spanPrefixes(set.v4, false), spanPrefixes(set.v6, true)...)
		if len(a.Nets) > ikeAccessMaxNets {
			return fmt.Errorf("crypto ikev2 authorization policy %s: its networks are %d prefixes, at most %d are possible", p.Name, len(a.Nets), ikeAccessMaxNets)
		}
		for _, v6 := range []bool{false, true} {
			if have := !v6 && a.Pool4 != nil || v6 && a.Pool6.IsValid(); have && len(a.nets(v6)) == 0 {
				return fmt.Errorf("crypto ikev2 authorization policy %s: clients get an %s address and may reach no %s network: add one to route set, or remove the pool",
					p.Name, ipVersion(v6), ipVersion(v6))
			}
		}
	}
	for _, o := range c.Interfaces {
		for _, s := range o.Addresses {
			if pfx, err := netip.ParsePrefix(s); err == nil {
				a.Reserve = append(a.Reserve, pfx.Addr())
			}
		}
	}
	if err := a.userAccess(c, ic, k, kind); err != nil {
		return err
	}
	out.Access = a
	out.V4, out.V6 = a.Pool4 != nil, a.Pool6.IsValid()
	return nil
}

func ipVersion(v6 bool) string {
	if v6 {
		return "IPv6"
	}
	return "IPv4"
}

func (p IKEAuthPolicy) pools(c *Config) (v4 []netip.Addr, v6 netip.Prefix, err error) {
	if p.Pool == "" && p.Pool6 == "" {
		return nil, v6, errors.New("pool or ipv6 pool is missing")
	}
	if p.Pool != "" {
		pool := c.ipPool(p.Pool)
		if pool == nil {
			return nil, v6, fmt.Errorf("no ip local pool %s", p.Pool)
		}
		if v4, err = pool.addrs(); err != nil {
			return nil, v6, err
		}
	}
	if p.Pool6 != "" {
		var list []IPv6LocalPool
		if c.DHCP6 != nil {
			list = c.DHCP6.LocalPools
		}
		lp, ok := ipsecFind(list, p.Pool6, func(l IPv6LocalPool) string { return l.Name })
		if !ok {
			return nil, v6, fmt.Errorf("no ipv6 local pool %s", p.Pool6)
		}
		if lp.Assigned != 128 {
			return nil, v6, fmt.Errorf("ipv6 local pool %s is for prefix delegation: a pool for clients assigns length 128", p.Pool6)
		}
		if v6, err = parseLocalPool(lp); err != nil {
			return nil, v6, err
		}
	}
	return v4, v6, nil
}

// checkEAPList says whether a login list can authenticate EAP clients.
func (c *Config) checkEAPList(name string) error {
	if name == "" {
		return errors.New("aaa authentication eap LIST is missing")
	}
	if c.AAA == nil || !c.AAA.NewModel {
		return errors.New("aaa authentication eap needs aaa new-model")
	}
	l, ok := findAAAList(c.AAA.Authentication, name, 0)
	if !ok {
		return fmt.Errorf("no aaa authentication login %s", name)
	}
	for _, m := range l.Methods {
		if m == "local" {
			continue
		}
		n, isGroup := strings.CutPrefix(m, "group ")
		if g, ok := c.AAA.group(n); !isGroup || !ok || g.Type != "radius" {
			return fmt.Errorf("aaa authentication login %s: method %q cannot authenticate EAP clients: \"local\" and RADIUS groups can", name, m)
		}
	}
	return nil
}

// validateAccess checks the Virtual-Templates against each other and other users of pools.
func validateAccess(c *Config, conns []ikeConnConf) error {
	type owner struct {
		name, vrf string
		set       ipSet
	}
	var seen []owner
	iface := func(name string) InterfaceConf {
		return c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == name })]
	}
	for _, x := range conns {
		if x.Access == nil {
			continue
		}
		o := owner{name: x.Name, vrf: iface(x.Name).VRF}
		for _, a := range x.Access.Pool4 {
			o.set.addPrefix(netip.PrefixFrom(a, 32))
		}
		if x.Access.Pool6.IsValid() {
			o.set.addPrefix(x.Access.Pool6)
		}
		o.set.merge()
		for _, s := range seen {
			if s.vrf != o.vrf {
				continue
			}
			for _, v6 := range []bool{false, true} {
				for _, sp := range o.set.spans(v6) {
					if spansOverlap(s.set.spans(v6), sp) {
						return fmt.Errorf("interfaces %s and %s give out the same addresses: every virtual-template needs a pool of its own", s.name, o.name)
					}
				}
			}
		}
		seen = append(seen, o)
		for _, p := range c.PPPoE {
			for _, a := range p.subscriberAddrs() {
				if p.Role == "server" && slices.Contains(x.Access.Pool4, a) {
					return fmt.Errorf("interface %s and pppoe server %s give out the same address %s: use different pools", x.Name, p.Interface, a)
				}
			}
		}
	}
	return nil
}

// spanPrefixes covers address ranges with prefixes.
func spanPrefixes(ss []ipSpan, v6 bool) []netip.Prefix {
	var out []netip.Prefix
	bits := 32
	if v6 {
		bits = 128
	}
	for _, s := range ss {
		for lo := s.lo; ; {
			p := netip.PrefixFrom(lo.addr(v6), bits)
			for b := bits - 1; b >= 0; b-- { // the largest that begins here and ends in time
				w := netip.PrefixFrom(lo.addr(v6), b).Masked()
				if sp := prefixSpan(w); sp.lo != lo || s.hi.less(sp.hi) {
					break
				}
				p = w
			}
			out = append(out, p)
			end := prefixSpan(p).hi
			if !end.less(s.hi) {
				break
			}
			lo = end.next()
		}
	}
	return out
}

// ipsecAccessSpec is what the unit depends on beyond the tunnels and "crypto": the pools
// and the router's own addresses. nil without a Virtual-Template.
func ipsecAccessSpec(c *Config) any {
	var out []ikeAccess
	for _, ic := range c.Interfaces {
		if isVTemplate(ic.Name) && ic.GRE.protected() {
			if x, err := ipsecConn(c, ic, 0); err == nil && x.Access != nil {
				out = append(out, *x.Access)
			}
		}
	}
	if out == nil {
		return nil
	}
	return out
}

// ---------------------------------------------------------------- routes

// routes are the prefixes of the pools. All of a pool is routed to the interface, whether
// a client has an address or not: what goes to one that nobody has is dropped there, and
// does not follow the default route in clear.
func (a *ikeAccess) routes() []netip.Prefix {
	var set ipSet
	for _, h := range a.Pool4 {
		set.addPrefix(netip.PrefixFrom(h, 32))
	}
	set.merge()
	out := spanPrefixes(set.v4, false)
	if a.Pool6.IsValid() {
		out = append(out, a.Pool6)
	}
	return out
}

// ipsecPoolRoutes are the pool routes of one interface, for the guards (ipsec_run.go).
func ipsecPoolRoutes(c *Config, ic InterfaceConf) []netip.Prefix {
	if !isVTemplate(ic.Name) || !ic.GRE.protected() {
		return nil
	}
	x, err := ipsecConn(c, ic, 0)
	if err != nil || x.Access == nil {
		return nil
	}
	return x.Access.routes()
}

type accessRoute struct {
	iface, vrf string
	prefix     netip.Prefix
}

// accessRoutes keeps the routes to the pools in the RIB.
type accessRoutes struct {
	mu   sync.Mutex
	want []accessRoute
	have map[accessRoute]accessInstalled
	more []accessRoute // of clients whose address is outside of the pools
	rib  func(vrf string) *MainRIB
	// replaced in tests
	ifindex func(name string) int
}

type accessInstalled struct {
	rib   *MainRIB
	index int
}

func ifindexOf(name string) int {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return i.Index
}

// set takes over a configuration; nil: none.
func (a *accessRoutes) set(c *Config, conns []ikeConnConf) {
	var want []accessRoute
	for _, x := range conns {
		if x.Access == nil || x.Disabled {
			continue
		}
		i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == x.Name })
		for _, p := range x.Access.routes() {
			want = append(want, accessRoute{x.Name, c.Interfaces[i].VRF, p})
		}
	}
	a.mu.Lock()
	a.want = want
	if c == nil {
		a.more = nil
	}
	a.mu.Unlock()
	a.sync()
}

// setHosts takes over the clients whose address is outside of the pools.
func (a *accessRoutes) setHosts(list []accessRoute) {
	a.mu.Lock()
	a.more = list
	a.mu.Unlock()
	a.sync()
}

// sync follows interfaces and VRFs that are made again.
func (a *accessRoutes) sync() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rib == nil || len(a.want)+len(a.more)+len(a.have) == 0 {
		return
	}
	next := map[accessRoute]accessInstalled{}
	for _, w := range append(slices.Clone(a.want), a.more...) {
		if m, i := a.rib(w.vrf), a.ifindex(w.iface); m != nil && i != 0 {
			next[w] = accessInstalled{m, i}
		}
	}
	for w, h := range a.have {
		if n, ok := next[w]; !ok || n.rib != h.rib {
			h.rib.Delete(protoIKEv2, w.prefix)
		}
	}
	for w, n := range next {
		if a.have[w] != n {
			n.rib.Set(&Route{Prefix: w.prefix, Ifindex: n.index, Proto: protoIKEv2, Distance: 1})
		}
	}
	a.have = next
}

// ---------------------------------------------------------------- EAP

// eapBackend begins the conversations of the running router. The configuration is read
// when the client answers, not with the engine's lock held.
func (r *Router) eapBackend(wake func()) func(eapPeer) eapSession {
	return func(p eapPeer) eapSession {
		return newEAPConv(func() ([]eapMethod, error) { return eapMethods(r.config(), aaaRT.engine(), p) }, func(f func()) { go f() }, wake)
	}
}

func eapMethods(c *Config, e *aaaEngine, p eapPeer) ([]eapMethod, error) {
	if e == nil {
		return nil, errors.New("aaa new-model is not in force")
	}
	l, ok := findAAAList(e.cfg.Authentication, p.List, 0)
	if !ok {
		return nil, fmt.Errorf("no aaa authentication login %s", p.List)
	}
	var out []eapMethod
	for _, m := range l.Methods {
		if m == "local" {
			l := newEAPLocal(orStr(c.Hostname, "bgprouter"), func(user string) (string, bool) {
				u, ok := ipsecFind(c.PPPUsers, user, func(u PPPUser) string { return u.Name })
				return u.Password, ok && u.Password != "" // without one it only has attributes
			})
			l.admits = e.eapAdmits
			out = append(out, l)
		} else if g, ok := e.cfg.group(strings.TrimPrefix(m, "group ")); ok && g.Type == "radius" {
			out = append(out, &eapRadius{e: e, group: g, peer: p})
		}
	}
	if out == nil {
		return nil, fmt.Errorf("aaa authentication login %s has no method for EAP", p.List)
	}
	return out, nil
}

// ---------------------------------------------------------------- grammar

func (b *iosB) authPolicy() *IKEAuthPolicy { return &b.crypto().AuthPolicies[b.ipsec.author] }

func ikeAuthPolicyNode() *cliNode {
	return kw("authorization", "What clients get", kw("policy", "Addresses, DNS and networks", param("WORD", "Name").enter(modeIKEAuthor).set(func(b *iosB, t []string) error {
		b.ipsec.author = enterNamed(&b.crypto().AuthPolicies, t[4], func(p IKEAuthPolicy) string { return p.Name }, func(n string) IKEAuthPolicy { return IKEAuthPolicy{Name: n} })
		return nil
	})))
}

func ikeAuthPolicyGrammar() *cliNode {
	set := func(f func(p *IKEAuthPolicy, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.authPolicy(), t); return nil }
	}
	dns := func(word, help string, k int, f func(p *IKEAuthPolicy, t []string)) *cliNode {
		one := func(children ...*cliNode) *cliNode { return param(word, help, children...).set(set(f)).key(k) }
		return one(one())
	}
	route := func(b *iosB, t []string) error {
		s, err := ikeAddrArg(t[4:])
		if err != nil {
			return err
		}
		n, err := ikePeerPrefix(s)
		if err != nil {
			return err
		}
		p := b.authPolicy()
		p.Routes = appendUnique(p.Routes, n.String())
		return nil
	}
	return kw("", "",
		kw("pool", "IPv4 addresses for clients", param("WORD", "ip local pool name").set(set(func(p *IKEAuthPolicy, t []string) { p.Pool = t[1] }))),
		kw("dns", "IPv4 DNS servers for clients", dns("A.B.C.D", "Server", 1, func(p *IKEAuthPolicy, t []string) { p.DNS = slices.Clone(t[1:]) })),
		kw("ipv6", "IPv6",
			kw("pool", "IPv6 addresses for clients", param("WORD", "ipv6 local pool name (assigned length 128)").set(set(func(p *IKEAuthPolicy, t []string) { p.Pool6 = t[2] }))),
			kw("dns", "IPv6 DNS servers for clients", dns("X:X::X", "Server", 2, func(p *IKEAuthPolicy, t []string) {
				p.DNS6 = nil
				for _, s := range t[2:] {
					p.DNS6 = append(p.DNS6, netip.MustParseAddr(s).String())
				}
			}))),
		kw("def-domain", "Default domain of clients", param("WORD", "Domain").set(set(func(p *IKEAuthPolicy, t []string) { p.Domain = t[1] }))),
		kw("split-dns", "Domain that clients resolve with the DNS servers above; repeat for more", param("WORD", "Domain").set(set(func(p *IKEAuthPolicy, t []string) {
			p.SplitDNS = appendUnique(p.SplitDNS, t[1])
		})).many()),
		kw("route", "Networks behind the router", kw("set", "What clients may reach (default: everything); repeat for more", kw("remote", "Network",
			kw("ipv4", "IPv4", param("A.B.C.D", "Network", param("A.B.C.D", "Mask").set(route).many())),
			kw("ipv6", "IPv6", param("X:X::X/M", "Prefix").set(route).many())))))
}

// ikeAccessProfileNodes are the lines of an IKEv2 profile for remote access.
func ikeAccessProfileNodes(prof func(func(p *IKEProfile, t []string)) func(*iosB, []string) error) []*cliNode {
	group := func(kind, help string) *cliNode {
		return kw(kind, help, kw("list", "Method list", kw("default", "The router's configuration",
			param("WORD", "crypto ikev2 authorization policy name").set(prof(func(p *IKEProfile, t []string) { p.AuthorKind, p.AuthorPolicy = t[3], t[6] })).key(3))))
	}
	user := func(n *cliNode) *cliNode {
		return n.set(prof(func(p *IKEProfile, t []string) { p.AuthorUser = t[3] })).key(3)
	}
	acct := func() *cliNode {
		return param("WORD", "aaa accounting network list name").set(prof(func(p *IKEProfile, t []string) {
			p.AcctKind, p.AcctList = "", t[len(t)-1]
			if len(t) == 4 {
				p.AcctKind = t[2]
			}
		})).key(2)
	}
	return []*cliNode{
		kw("aaa", "Authentication, authorization and accounting",
			kw("authentication", "Who may connect", kw("eap", "Clients that authenticate with EAP",
				param("WORD", "aaa authentication login list name").set(prof(func(p *IKEProfile, t []string) { p.EAPList = t[3] })))),
			kw("authorization", "What clients get", kw("group", "The same for all clients",
				group("eap", "Clients that authenticate with EAP"), group("cert", "Clients that authenticate with a certificate"), group("psk", "Clients that authenticate with a pre-shared key")),
				kw("user", "What a single user gets instead",
					kw("eap", "Clients that authenticate with EAP", user(kw("cached", "Attributes of the RADIUS answer, or of the local user"))),
					kw("cert", "Clients that authenticate with a certificate", kw("list", "Method list", user(kw("default", "The local user with the name of the IKE identity")))),
					kw("psk", "Clients that authenticate with a pre-shared key", kw("list", "Method list", user(kw("default", "The local user with the name of the IKE identity")))))),
			kw("accounting", "Records of the sessions",
				kw("eap", "Clients that authenticate with EAP", acct()), kw("cert", "Clients that authenticate with a certificate", acct()),
				kw("psk", "Clients that authenticate with a pre-shared key", acct()), acct())),
		kw("virtual-template", "Accept clients on interface Virtual-TemplateN", param("<1-9999>", "Number").set(prof(func(p *IKEProfile, t []string) { p.VirtualTemplate = atoi(t[1]) }))),
	}
}

func (p IKEProfile) accessLines() []string {
	var out []string
	if p.EAPList != "" {
		out = append(out, "aaa authentication eap "+p.EAPList)
	}
	if p.AuthorPolicy != "" {
		out = append(out, "aaa authorization group "+p.AuthorKind+" list default "+p.AuthorPolicy)
	}
	switch p.AuthorUser {
	case "":
	case "eap":
		out = append(out, "aaa authorization user eap cached")
	default:
		out = append(out, "aaa authorization user "+p.AuthorUser+" list default")
	}
	if p.AcctList != "" {
		out = append(out, strings.Join(strings.Fields("aaa accounting "+p.AcctKind+" "+p.AcctList), " "))
	}
	if p.VirtualTemplate != 0 {
		out = append(out, "virtual-template "+strconv.Itoa(p.VirtualTemplate))
	}
	return out
}

func renderAuthPolicies(c *IPsecConfig, w func(int, string, ...any), sep func()) {
	for _, p := range c.AuthPolicies {
		w(0, "crypto ikev2 authorization policy %s", p.Name)
		for _, l := range [][2]string{{"pool", p.Pool}, {"ipv6 pool", p.Pool6}, {"dns", strings.Join(p.DNS, " ")}, {"ipv6 dns", strings.Join(p.DNS6, " ")}, {"def-domain", p.Domain}} {
			if l[1] != "" {
				w(1, "%s %s", l[0], l[1])
			}
		}
		for _, d := range p.SplitDNS {
			w(1, "split-dns %s", d)
		}
		for _, r := range p.Routes {
			if n, err := netip.ParsePrefix(r); err == nil && n.Addr().Is4() {
				w(1, "route set remote ipv4 %s %s", n.Addr(), maskString(n.Bits()))
			} else {
				w(1, "route set remote ipv6 %s", r)
			}
		}
		sep()
	}
}

func warnAccess(c *Config) {
	for _, ic := range c.Interfaces {
		if isVTemplate(ic.Name) && ic.GRE.protected() && len(ic.Addresses) == 0 && ic.Unnumbered == "" {
			slog.Warn("Virtual-Template without an address: \"ip unnumbered\" gives it one, which the router needs to answer clients itself", "if", ic.Name)
		}
	}
}
