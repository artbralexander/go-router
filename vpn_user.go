package main

// What a single VPN user gets instead of what all clients of the policy get
// (docs/ipsec.md, "One user's own address"): from the RADIUS server's Access-Accept, or
// from an attribute list of a local user.
//
//	aaa attribute list ALICE
//	 attribute type addr 10.9.0.50
//	username alice aaa attribute list ALICE
//	crypto ikev2 profile CLIENTS
//	 aaa authorization user eap cached
//
// Nothing of it applies without the last line, as on IOS. The grant is part of the
// session (ikeClient) and everything here runs with the engine's lock held.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	radFramedIP       = 8
	radInterimEvery   = 85
	radFramedPool     = 88
	radFramedIfID     = 96
	radFramedPrefix6  = 97
	radFramedPool6    = 100
	radFramedIP6      = 168 // RFC 6911
	radDNS6           = 169
	radStatefulPool6  = 172
	radMSPrimaryDNS   = 28
	radMSSecondaryDNS = 29

	vpnMaxDNS     = 4
	vpnInterimMin = time.Minute // RFC 2869: not below 60 s
)

// AAAAttrList is "aaa attribute list NAME". "username NAME aaa attribute list NAME" gives
// it to a user.
type AAAAttrList struct {
	Name    string   `json:"name"`
	Addr    string   `json:"addr,omitempty"`
	Addr6   string   `json:"addrv6,omitempty"`
	Pool    string   `json:"addr_pool,omitempty"`      // ip local pool
	Pool6   string   `json:"ipv6_addr_pool,omitempty"` // ipv6 local pool
	DNS     []string `json:"dns_servers,omitempty"`
	DNS6    []string `json:"ipv6_dns_servers,omitempty"`
	Timeout int      `json:"timeout,omitempty"`            // seconds a session may last
	Idle    int      `json:"idletime,omitempty"`           // seconds without traffic after which it ends
	QoSIn   string   `json:"sub_qos_policy_in,omitempty"`  // policy-map for what a PPP user sends (qos_session.go)
	QoSOut  string   `json:"sub_qos_policy_out,omitempty"` // and for what he gets
}

// vpnGrant is what one user gets. What is empty comes from the authorization policy.
type vpnGrant struct {
	Addr4, Addr6 netip.Addr
	Pool4, Pool6 string
	DNS4, DNS6   []netip.Addr
	Limit, Idle  time.Duration
	Speed        userSpeed // of PPP users only

	// from RADIUS only
	Interim time.Duration // between accounting records
	Class   [][]byte      // goes back in accounting records
	Bad     string        // why it cannot be followed: the client is refused
	Ignored []string      // what the server asked for and this router does not do
}

// vpnHostErr says why an address cannot be a client's.
func vpnHostErr(a netip.Addr) error {
	b := a.AsSlice()
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsMulticast(), a.IsLoopback(), a.IsLinkLocalUnicast(), a.Is4In6(), a.Zone() != "", a.Is4() && (b[0] == 0 || b[0] >= 240):
		return fmt.Errorf("%s cannot be a client's address", a)
	}
	return nil
}

// ---------------------------------------------------------------- RADIUS

// vpnReadGrant reads an Access-Accept. An attribute that is broken makes the grant Bad:
// the client would get something else than the server meant.
func vpnReadGrant(p *radiusPacket) (g vpnGrant) {
	bad := func(format string, a ...any) {
		if g.Bad == "" {
			g.Bad = fmt.Sprintf(format, a...)
		}
	}
	var dns4 [2]netip.Addr
	var pfx6 netip.Prefix
	var ifID []byte
	addr := func(what string, v []byte, n int) netip.Addr {
		a, ok := netip.AddrFromSlice(v)
		if !ok || len(v) != n {
			bad("%s with %d bytes", what, len(v))
			return netip.Addr{}
		}
		return a
	}
	secs := func(what string, v []byte) time.Duration {
		if len(v) != 4 {
			bad("%s with %d bytes", what, len(v))
			return 0
		}
		return time.Duration(binary.BigEndian.Uint32(v)) * time.Second
	}
	name := func(what string, v []byte) string {
		if s := string(v); aaaNameRE.MatchString(s) {
			return s
		}
		bad("%s %q is not the name of a pool", what, ikePrintable(string(v)))
		return ""
	}
	for _, a := range p.Attrs {
		switch a.Type {
		case radFramedIP:
			switch x := addr("Framed-IP-Address", a.Value, 4); {
			case x == netip.AddrFrom4([4]byte{255, 255, 255, 255}), x == netip.AddrFrom4([4]byte{255, 255, 255, 254}):
				// the router chooses
			default:
				g.Addr4 = x
			}
		case radFramedIP6:
			g.Addr6 = addr("Framed-IPv6-Address", a.Value, 16)
		case radFramedPrefix6:
			if v := a.Value; len(v) < 2 || len(v) > 18 || v[1] > 128 || int(v[1]) > (len(v)-2)*8 {
				bad("malformed Framed-IPv6-Prefix")
			} else {
				var b [16]byte
				copy(b[:], v[2:])
				pfx6 = netip.PrefixFrom(netip.AddrFrom16(b), int(v[1])).Masked()
			}
		case radFramedIfID:
			if len(a.Value) != 8 {
				bad("Framed-Interface-Id with %d bytes", len(a.Value))
			}
			ifID = a.Value
		case radFramedPool:
			g.Pool4 = name("Framed-Pool", a.Value)
		case radFramedPool6, radStatefulPool6:
			g.Pool6 = name("Framed-IPv6-Pool", a.Value)
		case radDNS6:
			g.DNS6 = append(g.DNS6, addr("DNS-Server-IPv6-Address", a.Value, 16))
		case radSessionTimeout:
			g.Limit = secs("Session-Timeout", a.Value)
		case radIdleTimeout:
			g.Idle = secs("Idle-Timeout", a.Value)
		case radInterimEvery:
			// a wrong one is no reason to refuse anybody
			if len(a.Value) == 4 {
				g.Interim = max(secs("", a.Value), vpnInterimMin)
			}
		case radClass:
			g.Class = append(g.Class, slices.Clone(a.Value))
		case radFilterID:
			g.Ignored = append(g.Ignored, "Filter-Id "+ikePrintable(string(a.Value)))
		case radVendorSpecific:
			if len(a.Value) < 4 || binary.BigEndian.Uint32(a.Value) != radVendorMS {
				continue
			}
			for v := a.Value[4:]; len(v) >= 2 && int(v[1]) >= 2 && int(v[1]) <= len(v); v = v[v[1]:] {
				if i := int(v[0]) - radMSPrimaryDNS; i == 0 || i == 1 {
					dns4[i] = addr("MS-DNS-Server", v[2:v[1]], 4)
				}
			}
		}
	}
	for _, d := range dns4 {
		if d.IsValid() && !d.IsUnspecified() {
			g.DNS4 = append(g.DNS4, d)
		}
	}
	// a prefix names one address: with the interface ID, or its first one that is a host's
	if pfx6.IsValid() && !g.Addr6.IsValid() {
		b := pfx6.Addr().As16()
		switch {
		case pfx6.Bits() == 128:
		case pfx6.Bits() <= 64 && len(ifID) == 8:
			copy(b[8:], ifID)
		default:
			b[15] |= 1
		}
		g.Addr6 = netip.AddrFrom16(b)
	}
	for _, av := range ciscoAVPairs(p) {
		if err := g.cisco(av); err != nil {
			bad("%v", err)
		}
	}
	for _, a := range []netip.Addr{g.Addr4, g.Addr6} {
		if a.IsValid() {
			if err := vpnHostErr(a); err != nil {
				bad("%v", err)
			}
		}
	}
	if len(g.DNS4) > vpnMaxDNS || len(g.DNS6) > vpnMaxDNS {
		bad("more than %d DNS servers", vpnMaxDNS)
	}
	return g
}

// cisco reads one of the attribute-value pairs that IOS takes for IKEv2.
func (g *vpnGrant) cisco(av string) error {
	k, v, _ := strings.Cut(av, "=")
	k, ok := strings.CutPrefix(strings.ToLower(k), "ipsec:")
	if !ok {
		return nil
	}
	addrs := func(v6 bool) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range strings.Fields(v) {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Is6() != v6 || a.Is4In6() || a.Zone() != "" {
				return nil, fmt.Errorf("bad address in ipsec:%s=%s", k, ikePrintable(v))
			}
			out = append(out, a)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no address in ipsec:%s", k)
		}
		return out, nil
	}
	pool := func(to *string) error {
		if !aaaNameRE.MatchString(v) {
			return fmt.Errorf("ipsec:%s=%s is not the name of a pool", k, ikePrintable(v))
		}
		*to = v
		return nil
	}
	var err error
	var one []netip.Addr
	switch k {
	case "addr":
		if one, err = addrs(false); err == nil {
			g.Addr4 = one[0]
		}
	case "addrv6":
		if one, err = addrs(true); err == nil {
			g.Addr6 = one[0]
		}
	case "addr-pool":
		return pool(&g.Pool4)
	case "ipv6-addr-pool":
		return pool(&g.Pool6)
	case "dns-servers":
		g.DNS4, err = addrs(false)
	case "ipv6-dns-servers-addr":
		g.DNS6, err = addrs(true)
	default:
		g.Ignored = append(g.Ignored, "ipsec:"+ikePrintable(k))
	}
	return err
}

// ---------------------------------------------------------------- the engine

// name is who the client is for authorization and accounting: the user, or without EAP
// the IKE identity, which a key or a certificate has proven.
func (c *ikeConn) clientName() string {
	if c.client.User != "" {
		return c.client.User
	}
	if t := c.peer.Type; t == ikeIDFQDN || t == ikeIDEmail || t == ikeIDKeyID {
		return ikePrintable(c.peer.Data)
	}
	return c.peer.String()
}

// entitle settles what the client gets beside the policy.
func (c *ikeConn) entitle(e *ikeEngine, now time.Time) error {
	x, a := c.client, c.conf.Access
	x.active = now
	if g, ok := a.Users[c.clientName()]; ok && !x.Radius {
		x.Grant = g
	}
	g := &x.Grant
	if !a.UserAttrs { // the server's records still want these
		x.Grant = vpnGrant{Class: g.Class, Interim: g.Interim}
		return nil
	}
	if g.Bad != "" {
		return fmt.Errorf("what the RADIUS server grants cannot be used: %s", g.Bad)
	}
	if len(g.Ignored) > 0 {
		e.log(c).Warn("ikev2 client: attributes of the RADIUS server are ignored", "user", c.clientName(), "attributes", strings.Join(g.Ignored, ", "))
	}
	for _, v6 := range []bool{false, true} {
		if h, pool := g.host(v6), g.pool(v6); (h.IsValid() || pool != "") && !a.gives(v6) {
			e.log(c).Warn("ikev2 client: its own address is ignored, the authorization policy has no pool of that IP version", "user", c.clientName(), "address", h.String(), "pool", pool)
			g.drop(v6)
		}
	}
	if g.Limit > 0 {
		x.Until = now.Add(g.Limit)
	}
	x.Idle = g.Idle
	return nil
}

func (g *vpnGrant) host(v6 bool) netip.Addr {
	if v6 {
		return g.Addr6
	}
	return g.Addr4
}

func (g *vpnGrant) pool(v6 bool) string {
	if v6 {
		return g.Pool6
	}
	return g.Pool4
}

func (g *vpnGrant) drop(v6 bool) {
	if v6 {
		g.Addr6, g.Pool6 = netip.Addr{}, ""
	} else {
		g.Addr4, g.Pool4 = netip.Addr{}, ""
	}
}

// gives tells whether clients get an address of this IP version.
func (a *ikeAccess) gives(v6 bool) bool { return !v6 && a.Pool4 != nil || v6 && a.Pool6.IsValid() }

// owns tells whether an address is in the pools of the policy.
func (a *ikeAccess) owns(h netip.Addr) bool {
	return h.Is4() && slices.Contains(a.Pool4, h) || h.Is6() && a.Pool6.IsValid() && a.Pool6.Contains(h)
}

// personal is the access with the DNS servers of the user.
func (c *ikeConn) personal() *ikeAccess {
	a, g := *c.conf.Access, &c.client.Grant
	for _, own := range [][]netip.Addr{g.DNS4, g.DNS6} {
		if len(own) > 0 {
			a.DNS = append(slices.DeleteFunc(slices.Clone(a.DNS), func(d netip.Addr) bool { return d.Is4() == own[0].Is4() }), own...)
		}
	}
	return &a
}

// ownHost gives the client the address, or one of the pool, that is its own. ok is false
// when it takes one of the policy's pool as everybody.
//
// The rules when somebody has the address already: the same user's older session ends, a
// client that got the address from a pool has to take another one, and between two users
// with the same address of their own the first stays.
func (sa *ikeSA) ownHost(v6 bool) (h netip.Addr, ok bool, err error) {
	e, c := sa.e, sa.conn
	a, g := c.tmpl.conf.Access, &c.client.Grant
	if h = g.host(v6); !h.IsValid() {
		name := g.pool(v6)
		if name == "" {
			return h, false, nil
		}
		p4, p6 := a.Pools4[name], a.Pools6[name]
		if v6 && !p6.IsValid() || !v6 && p4 == nil {
			return h, true, fmt.Errorf("no %s local pool %s for user %s", map[bool]string{false: "ip", true: "ipv6"}[v6], name, c.clientName())
		}
		if v6 {
			p4 = nil
		} else {
			p6 = netip.Prefix{}
		}
		if other := e.poolOf(c.tmpl, p4, p6); other != "" {
			return h, true, fmt.Errorf("the pool %s of user %s has addresses of %s", name, c.clientName(), other)
		}
		if h, ok = e.freeHostIn(c.tmpl, c.tmpl.pool.of(name, v6), p4, p6, c.poolKey(), v6); !ok {
			return h, true, fmt.Errorf("no free %s address in the pool %s", ipVersion(v6), name)
		}
		return h, true, nil
	}
	who := c.clientName()
	if slices.Contains(a.Reserve, h) {
		return h, true, fmt.Errorf("the address %s of user %s is the router's own", h, who)
	}
	if !a.owns(h) {
		p4, p6 := []netip.Addr{h}, netip.Prefix{}
		if v6 {
			p4, p6 = nil, netip.PrefixFrom(h, 128)
		}
		if other := e.poolOf(c.tmpl, p4, p6); other != "" {
			return h, true, fmt.Errorf("the address %s of user %s belongs to %s", h, who, other)
		}
	}
	for _, o := range e.conns {
		if o == c || o.client == nil || o.conf.Access.VRF != a.VRF || !slices.Contains(o.client.Hosts, h) {
			continue
		}
		switch {
		case o.clientName() == who:
			e.forget(o, vpnWhyAgain)
		case o.client.Grant.host(v6) == h:
			return h, true, fmt.Errorf("the address %s of user %s is in use by user %s, who has the same one", h, who, o.clientName())
		default:
			e.forget(o, vpnWhyTaken)
		}
	}
	// nobody else gets it while this router runs
	p := &c.tmpl.pool
	if p.owner == nil || len(p.owner) >= 2*pppPoolMax {
		p.owner = map[netip.Addr]string{}
	}
	for x, u := range p.owner {
		if u == who && x.Is6() == v6 {
			delete(p.owner, x)
		}
	}
	p.owner[h] = who
	return h, true, nil
}

// poolOf names who else gives out addresses of these, "" for nobody.
func (e *ikeEngine) poolOf(t *ikeConn, p4 []netip.Addr, p6 netip.Prefix) string {
	in := map[netip.Addr]bool{}
	for _, h := range p4 {
		in[h] = true
	}
	hit := func(l []netip.Addr) bool { return slices.ContainsFunc(l, func(h netip.Addr) bool { return in[h] }) }
	if hit(t.conf.Access.PPPoE) {
		return "the PPPoE server"
	}
	for _, o := range e.conns {
		if a := o.conf.Access; o != t && o.tmpl == nil && a != nil && a.VRF == t.conf.Access.VRF &&
			(hit(a.Pool4) || p6.IsValid() && a.Pool6.IsValid() && a.Pool6.Overlaps(p6)) {
			return "the pool of interface " + o.conf.Name
		}
	}
	return ""
}

// of is where to go on in one of the pools that single users have.
func (p *ikeAddrPool) of(name string, v6 bool) *ikeAddrPool {
	k := ipVersion(v6) + " " + name
	if p.named[k] == nil {
		if p.named == nil {
			p.named = map[string]*ikeAddrPool{}
		}
		p.named[k] = &ikeAddrPool{}
	}
	return p.named[k]
}

// taken are the addresses that a client may not get from a pool.
func (e *ikeEngine) taken(t *ikeConn, who string) map[netip.Addr]bool {
	a := t.conf.Access
	used := map[netip.Addr]bool{}
	for _, r := range a.Reserve {
		used[r] = true
	}
	for _, c := range e.conns {
		if c.client != nil && c.conf.Access.VRF == a.VRF {
			for _, h := range c.client.Hosts {
				used[h] = true
			}
		}
	}
	for u, g := range a.Users {
		if u != who {
			used[g.Addr4], used[g.Addr6] = true, true
		}
	}
	for h, u := range t.pool.owner {
		if u != who {
			used[h] = true
		}
	}
	return used
}

// moveClients: the clients of a template are where its interface is.
func (e *ikeEngine) moveClients(t *ikeConn) {
	for _, c := range e.conns {
		if c.tmpl == t && c.client != nil && t.conf.Access != nil && c.conf.Access.VRF != t.conf.Access.VRF {
			a := *c.conf.Access
			a.VRF = t.conf.Access.VRF
			c.conf.Access = &a
		}
	}
}

// syncHosts tells the router which clients have an address outside of the pools, which
// are routed as a whole: each of these needs a route while the session lasts.
func (e *ikeEngine) syncHosts() {
	if e.env.Hosts == nil {
		return
	}
	var out []accessRoute
	for _, c := range e.conns {
		if c.client == nil {
			continue
		}
		for _, h := range c.client.Hosts {
			if a := c.conf.Access; !a.owns(h) {
				out = append(out, accessRoute{c.conf.Name, a.VRF, netip.PrefixFrom(h, h.BitLen())})
			}
		}
	}
	slices.SortFunc(out, func(a, b accessRoute) int { return a.prefix.Addr().Compare(b.prefix.Addr()) })
	if !slices.Equal(out, e.hosts) {
		e.hosts = out
		e.env.Hosts(out)
	}
}

// ---------------------------------------------------------------- configuration

func (l AAAAttrList) validate(c *Config) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("aaa attribute list "+l.Name+": "+format, a...)
	}
	if !aaaNameRE.MatchString(l.Name) {
		return bad("not a valid name")
	}
	for i, s := range []string{l.Addr, l.Addr6} {
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Is6() != (i == 1) {
			return bad("bad address %q", s)
		}
		if err := vpnHostErr(a); err != nil {
			return bad("%v", err)
		}
	}
	if l.Addr != "" && l.Pool != "" || l.Addr6 != "" && l.Pool6 != "" {
		return bad("an address and a pool of the same IP version")
	}
	for i, list := range [][]string{l.DNS, l.DNS6} {
		if len(list) > vpnMaxDNS {
			return bad("more than %d DNS servers", vpnMaxDNS)
		}
		for _, s := range list {
			if a, err := netip.ParseAddr(s); err != nil || a.Is6() != (i == 1) || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
				return bad("bad DNS server %q", s)
			}
		}
	}
	if l.Timeout < 0 || l.Idle < 0 {
		return bad("negative time")
	}
	for _, n := range []string{l.QoSIn, l.QoSOut} {
		if n != "" && validObjName(n) != nil {
			return bad("%q is not the name of a policy-map", n)
		}
	}
	return nil
}

func (l AAAAttrList) grant() (g vpnGrant) {
	g.Addr4, _ = netip.ParseAddr(l.Addr) // validated
	g.Addr6, _ = netip.ParseAddr(l.Addr6)
	g.Pool4, g.Pool6 = l.Pool, l.Pool6
	for _, s := range l.DNS {
		g.DNS4 = append(g.DNS4, netip.MustParseAddr(s))
	}
	for _, s := range l.DNS6 {
		g.DNS6 = append(g.DNS6, netip.MustParseAddr(s))
	}
	g.Limit, g.Idle = time.Duration(l.Timeout)*time.Second, time.Duration(l.Idle)*time.Second
	g.Speed = userSpeed{In: speedHalf{Policy: l.QoSIn}, Out: speedHalf{Policy: l.QoSOut}}
	return g
}

func (a *AAAConfig) attrList(name string) (AAAAttrList, bool) {
	if a == nil {
		return AAAAttrList{}, false
	}
	return ipsecFind(a.AttrLists, name, func(l AAAAttrList) string { return l.Name })
}

// userAccess adds to a Virtual-Template's access what single users may get, and where
// their sessions are accounted.
func (a *ikeAccess) userAccess(c *Config, ic InterfaceConf, k IKEProfile, kind string) error {
	a.VRF = ic.VRF
	if k.AcctList != "" {
		if k.AcctKind != "" && k.AcctKind != kind {
			return fmt.Errorf("aaa accounting %s does not fit authentication remote %s", k.AcctKind, k.AuthRemote)
		}
		if c.AAA == nil {
			return fmt.Errorf("no aaa accounting network %s", k.AcctList)
		}
		if _, ok := findAAAList(c.AAA.AcctNetwork, k.AcctList, 0); !ok {
			return fmt.Errorf("no aaa accounting network %s", k.AcctList)
		}
		a.Acct, a.AcctEvery = k.AcctList, time.Duration(c.AAA.AcctUpdate)*time.Minute
	}
	if k.AuthorUser == "" {
		return nil
	}
	if k.AuthorUser != kind {
		return fmt.Errorf("aaa authorization user %s does not fit authentication remote %s", k.AuthorUser, k.AuthRemote)
	}
	a.UserAttrs = true
	for _, u := range c.PPPUsers {
		if l, ok := c.AAA.attrList(u.AttrList); ok {
			if a.Users == nil {
				a.Users = map[string]vpnGrant{}
			}
			a.Users[u.Name] = l.grant()
		}
	}
	for _, p := range c.IPLocalPools {
		l, err := p.addrs()
		if err != nil {
			return err
		}
		if a.Pools4 == nil {
			a.Pools4 = map[string][]netip.Addr{}
		}
		a.Pools4[p.Name] = l
	}
	if c.DHCP6 != nil {
		for _, p := range c.DHCP6.LocalPools {
			if p.Assigned != 128 {
				continue // for prefix delegation
			}
			v6, err := parseLocalPool(p)
			if err != nil {
				return err
			}
			if a.Pools6 == nil {
				a.Pools6 = map[string]netip.Prefix{}
			}
			a.Pools6[p.Name] = v6
		}
	}
	for _, p := range c.PPPoE {
		if p.Role == "server" {
			if q := p; c.resolvePool(&q) == nil {
				a.PPPoE = append(a.PPPoE, q.subscriberAddrs()...)
			}
		}
	}
	return nil
}

// checkUserAccess is what the new lines of a profile must satisfy.
func (p IKEProfile) checkUserAccess() error {
	for _, k := range []string{p.AuthorUser, p.AcctKind} {
		if k != "" && k != "eap" && k != "cert" && k != "psk" {
			return fmt.Errorf("unknown kind of authentication %q", k)
		}
	}
	if p.AcctKind != "" && p.AcctList == "" {
		return errors.New("aaa accounting needs a list")
	}
	return nil
}

// warnUserAccess names lines that do nothing or cannot work.
func warnUserAccess(c *Config) (out []string) {
	owner := map[string]string{}
	for _, u := range c.PPPUsers {
		if u.AttrList == "" {
			continue
		}
		l, ok := c.AAA.attrList(u.AttrList)
		if !ok {
			out = append(out, fmt.Sprintf("username %s: no aaa attribute list %s", u.Name, u.AttrList))
			continue
		}
		for _, a := range []string{l.Addr, l.Addr6} {
			if a == "" {
				continue
			}
			if o := owner[a]; o != "" {
				out = append(out, fmt.Sprintf("users %s and %s have the same address %s: only one of them can be connected", o, u.Name, a))
			}
			owner[a] = u.Name
		}
	}
	return out
}

// ---------------------------------------------------------------- grammar

const modeAttrList = "config-attr-list"

func init() { modePrompt[modeAttrList] = modeAttrList }

func (b *iosB) attrList() *AAAAttrList { return &b.aaaCfg().AttrLists[b.aaast.attr] }

func attrListNode() *cliNode {
	return kw("attribute", "Attributes for local users", kw("list", "A list of them", param("WORD", "Name").enter(modeAttrList).set(func(b *iosB, t []string) error {
		b.aaast.attr = enterNamed(&b.aaaCfg().AttrLists, t[3], func(l AAAAttrList) string { return l.Name }, func(n string) AAAAttrList { return AAAAttrList{Name: n} })
		return nil
	})))
}

func attrListGrammar() *cliNode {
	set := func(f func(l *AAAAttrList, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.attrList(), t); return nil }
	}
	word := func(s string) string { return strings.Trim(s, `"`) } // IOS writes quotes around names
	dns := func(k, help, arg string, f func(l *AAAAttrList, t []string)) *cliNode {
		one := func(children ...*cliNode) *cliNode { return param(arg, "Server", children...).set(set(f)).key(3) }
		return kw(k, help, one(one()))
	}
	canon := func(list []string) (out []string) {
		for _, s := range list {
			if a, err := netip.ParseAddr(s); err == nil {
				s = a.String()
			}
			out = append(out, s)
		}
		return out
	}
	return kw("", "", kw("attribute", "An attribute", kw("type", "Its type",
		kw("addr", "The user's IPv4 address", param("A.B.C.D", "Address").set(set(func(l *AAAAttrList, t []string) { l.Addr = t[3] }))),
		kw("addrv6", "The user's IPv6 address", param("X:X::X", "Address").set(set(func(l *AAAAttrList, t []string) { l.Addr6 = canon(t[3:])[0] }))),
		kw("addr-pool", "Pool for the user's IPv4 address", param("WORD", "ip local pool name").set(set(func(l *AAAAttrList, t []string) { l.Pool = word(t[3]) }))),
		kw("ipv6-addr-pool", "Pool for the user's IPv6 address", param("WORD", "ipv6 local pool name").set(set(func(l *AAAAttrList, t []string) { l.Pool6 = word(t[3]) }))),
		dns("dns-servers", "IPv4 DNS servers", "A.B.C.D", func(l *AAAAttrList, t []string) { l.DNS = slices.Clone(t[3:]) }),
		dns("ipv6-dns-servers-addr", "IPv6 DNS servers", "X:X::X", func(l *AAAAttrList, t []string) { l.DNS6 = canon(t[3:]) }),
		kw("timeout", "Time after which a session ends", param("<1-2147483647>", "Seconds").set(set(func(l *AAAAttrList, t []string) { l.Timeout = atoi(t[3]) }))),
		kw("idletime", "Time without traffic after which a session ends", param("<1-2147483647>", "Seconds").set(set(func(l *AAAAttrList, t []string) { l.Idle = atoi(t[3]) }))),
		kw("sub-qos-policy-in", "Policy for what a PPP user sends", param("WORD", "policy-map name").set(set(func(l *AAAAttrList, t []string) { l.QoSIn = word(t[3]) }))),
		kw("sub-qos-policy-out", "Policy for what a PPP user gets", param("WORD", "policy-map name").set(set(func(l *AAAAttrList, t []string) { l.QoSOut = word(t[3]) }))))))
}

func renderAttrLists(w func(int, string, ...any), a *AAAConfig) {
	num := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	for _, l := range a.AttrLists {
		w(0, "aaa attribute list %s", l.Name)
		for _, x := range [][2]string{{"addr", l.Addr}, {"addrv6", l.Addr6}, {"addr-pool", l.Pool}, {"ipv6-addr-pool", l.Pool6}, {"dns-servers", strings.Join(l.DNS, " ")},
			{"ipv6-dns-servers-addr", strings.Join(l.DNS6, " ")}, {"timeout", num(l.Timeout)}, {"idletime", num(l.Idle)},
			{"sub-qos-policy-in", l.QoSIn}, {"sub-qos-policy-out", l.QoSOut}} {
			if x[1] != "" {
				w(1, "attribute type %s %s", x[0], x[1])
			}
		}
	}
}

// userAttrNode is "username NAME aaa attribute list LIST".
func userAttrNode() *cliNode {
	return kw("aaa", "AAA", kw("attribute", "Attributes of this user", kw("list", "From an attribute list", param("WORD", "aaa attribute list name").set(func(b *iosB, t []string) error {
		i := enterNamed(&b.c.PPPUsers, t[1], func(u PPPUser) string { return u.Name }, func(n string) PPPUser { return PPPUser{Name: n} })
		b.c.PPPUsers[i].AttrList = t[5]
		return nil
	}).key(5))))
}
