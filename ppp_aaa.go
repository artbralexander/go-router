package main

// AAA for PPP users (docs/aaa.md, "PPP users"): the PPPoE server and the L2TP network
// server ask method lists instead of pppd's secrets files.
//
//	aaa authentication ppp {default|LIST} METHOD...        group NAME, local, none
//	aaa authorization network {default|LIST} METHOD...     what a user gets
//	aaa accounting network {default|LIST} start-stop group NAME
//	interface Virtual-TemplateN
//	 ppp authentication chap pap [default|LIST]
//	 ppp authorization {default|LIST}
//	 ppp accounting {default|LIST}
//	pppoe server IF ppp authentication|authorization|accounting ...
//
// pppd speaks PPP, and its plugin radius.so passes what a user has proven on to the
// daemon: to a RADIUS socket on 127.0.0.1 that only pppd knows the secret of
// (ppp_aaa_run.go). The daemon runs the lists, talks to the real servers and gives out
// the addresses. So the servers' keys are in no file, and local users as a fallback, VRFs,
// servers that are down, and the servers' requests work as everywhere else in the router.
//
// This file has the model, what follows from a configuration, and the reading of
// attributes. It does no I/O.

import (
	"crypto/subtle"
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
	radUserAuthCHAP    = 3 // CHAP-Password
	radFramedProtocol  = 7
	radFramedRoute     = 22
	radCHAPChallenge   = 60
	radFramedRoute6    = 99
	radDelegatedPrefix = 123 // RFC 4818
	radDelegatedPool   = 171 // RFC 6911
	radFramedPPP       = 1
	radPortPPPoE       = 32 // PPPoEoE

	radMSCHAPChallenge = 11
	radMSCHAP2Response = 25
	radMSCHAP2Success  = 26

	protoPPP     = "ppp" // RIB: routes of single PPP users (Framed-Route)
	pppMaxRoutes = 64
)

// PPPLists are the method lists of a PPPoE server or a Virtual-Template.
type PPPLists struct {
	AuthList   string `json:"authentication_list,omitempty"` // "": the default list if there is one
	AuthorList string `json:"authorization_list,omitempty"`
	AcctList   string `json:"accounting_list,omitempty"`
}

var pppAuthWords = [][2]string{{"chap", "CHAP"}, {"ms-chap-v2", "MS-CHAP version 2"}, {"pap", "PAP: the password crosses the link readable"}}

func isPPPAuth(w string) bool {
	return slices.ContainsFunc(pppAuthWords, func(a [2]string) bool { return a[0] == w })
}

func validPPPAuth(s string) error {
	seen := map[string]bool{}
	for _, a := range strings.Fields(s) {
		if !isPPPAuth(a) || seen[a] {
			return errors.New("ppp authentication is chap, pap and ms-chap-v2, each once")
		}
		seen[a] = true
	}
	return nil
}

// pppListAmbiguous: "ppp authentication chap NAME" reads an abbreviation as a protocol.
func pppListAmbiguous(name string) bool {
	l := strings.ToLower(name)
	return name != "default" && (strings.HasPrefix("default", l) || slices.ContainsFunc(pppAuthWords, func(a [2]string) bool { return strings.HasPrefix(a[0], l) }))
}

func (l PPPLists) validate() error {
	for _, x := range [][2]string{{"authentication", l.AuthList}, {"authorization", l.AuthorList}, {"accounting", l.AcctList}} {
		if x[1] != "" && (!aaaNameRE.MatchString(x[1]) || pppListAmbiguous(x[1])) {
			return fmt.Errorf("ppp %s: %q is not the name of a list", x[0], x[1])
		}
	}
	return nil
}

func (l PPPLists) lines(auth string) (out []string) {
	if auth != "" || l.AuthList != "" {
		s := "ppp authentication " + orStr(auth, "chap")
		if l.AuthList != "" {
			s += " " + l.AuthList
		}
		out = append(out, s)
	}
	if l.AuthorList != "" {
		out = append(out, "ppp authorization "+l.AuthorList)
	}
	if l.AcctList != "" {
		out = append(out, "ppp accounting "+l.AcctList)
	}
	return out
}

// pppListNodes are the "ppp authentication|authorization|accounting" lines; at is where
// that word stands.
func pppListNodes(at int, where func(b *iosB, t []string) (*string, *PPPLists)) []*cliNode {
	auth := func(b *iosB, t []string) error {
		a, l := where(b, t)
		w := t[at+1:]
		l.AuthList = ""
		if last := w[len(w)-1]; !isPPPAuth(last) {
			l.AuthList, w = last, w[:len(w)-1]
		}
		*a = strings.Join(w, " ")
		return nil
	}
	var protocols func(used ...string) []*cliNode
	protocols = func(used ...string) (out []*cliNode) {
		for _, a := range pppAuthWords {
			if slices.Contains(used, a[0]) {
				continue
			}
			next := append(protocols(append(slices.Clone(used), a[0])...),
				kw("default", "The list aaa authentication ppp default").set(auth).key(at+1),
				param("WORD", "A list of aaa authentication ppp").set(auth).key(at+1))
			out = append(out, kw(a[0], a[1], next...).set(auth).key(at+1))
		}
		return out
	}
	list := func(word, help, kind string, set func(l *PPPLists, n string)) *cliNode {
		f := func(b *iosB, t []string) error { _, l := where(b, t); set(l, t[at+1]); return nil }
		return kw(word, help,
			kw("default", "The list aaa "+kind+" network default").set(f).key(at+1),
			param("WORD", "A list of aaa "+kind+" network").set(f).key(at+1))
	}
	return []*cliNode{
		kw("authentication", "How users prove who they are, in order (default chap)", protocols()...),
		list("authorization", "What users get", "authorization", func(l *PPPLists, n string) { l.AuthorList = n }),
		list("accounting", "Where sessions are accounted", "accounting", func(l *PPPLists, n string) { l.AcctList = n }),
	}
}

// pppUsesAAA tells whether method lists admit the users: when a list is named, or when
// there is a default one for PPP. The other default lists switch nothing on: they are for
// port access control and VPN clients too, and pppd's secrets files stay in charge.
func (c *Config) pppUsesAAA(l PPPLists) bool {
	if l != (PPPLists{}) {
		return true
	}
	if c.AAA == nil || !c.AAA.NewModel {
		return false
	}
	_, ok := findAAAList(c.AAA.AuthPPP, "default", 0)
	return ok
}

// ---------------------------------------------------------------- the plan

// pppLine is a PPPoE server or a Virtual-Template whose users method lists admit.
type pppLine struct {
	Name  string // the port, or "vtemplateN"
	L2TP  bool
	VRF   string
	Local netip.Addr
	MTU   int
	DNS   []netip.Addr
	Idle  time.Duration
	Limit time.Duration

	Pool   []netip.Addr // who has nothing of his own gets one of these
	Pool6  netip.Prefix // a /64 of it for each session; invalid: no IPv6
	PD     netip.Prefix // a prefix of it is delegated to each
	PDBits int

	Auth    AAAList
	Author  *AAAList // nil: attributes of single users do not apply
	Acct    string   // list; "": none
	Problem string   // why nobody is admitted
}

func (l *pppLine) kind() string {
	if l.L2TP {
		return "L2TP"
	}
	return "PPPoE"
}

// title is the name for people.
func (l *pppLine) title() string { return ciscoName(l.Name) }

type pppPool6 struct {
	Prefix netip.Prefix
	Bits   int // of what one session gets
}

// pppPlan is what the runtime takes from a configuration.
type pppPlan struct {
	Lines  map[string]*pppLine
	Pools4 map[string][]netip.Addr
	Pools6 map[string]pppPool6
	Users  map[string]string     // passwords of the local users
	Grants map[string]vpnGrant   // of the local users that have an attribute list
	Own    map[string]bool       // "VRF ADDRESS": the router's own
	Other  map[string]string     // "VRF ADDRESS": who else gives it out
	Every  time.Duration         // aaa accounting update periodic
	QoS    map[string]sessPolicy // every policy-map, for sessions
	Queued []string              // ports whose received packets wait in queues
}

func pppKey(vrf string, a netip.Addr) string { return vrf + " " + a.String() }

// planPPP is nil when no line uses method lists.
func planPPP(c *Config) *pppPlan {
	servers, err := c.pppSessions()
	if err != nil {
		return nil
	}
	p := &pppPlan{Lines: map[string]*pppLine{}, Pools4: map[string][]netip.Addr{}, Pools6: map[string]pppPool6{}, Users: map[string]string{}, Grants: map[string]vpnGrant{},
		Own: map[string]bool{}, Other: map[string]string{}}
	give := func(o PPPoEConfig, who string) {
		for _, a := range o.subscriberAddrs() {
			p.Other[pppKey(o.VRF, a)] = who
		}
	}
	add := func(o PPPoEConfig, l2tp bool) {
		l := &pppLine{Name: o.Interface, L2TP: l2tp, VRF: o.VRF, MTU: o.sessionMTU(), Pool: o.subscriberAddrs(), PDBits: o.PDLength,
			Idle: time.Duration(o.IdleTimeout) * time.Second, Limit: time.Duration(o.SessionTimeout) * time.Minute}
		l.Local, _ = netip.ParseAddr(o.Local)
		p.Own[pppKey(o.VRF, l.Local)] = true
		l.Pool6, _ = netip.ParsePrefix(o.IPv6Pool)
		l.PD, _ = netip.ParsePrefix(o.PDPool)
		for _, s := range o.DNS {
			if a, err := netip.ParseAddr(s); err == nil {
				l.DNS = append(l.DNS, a)
			}
		}
		c.pppLists(l, o.PPPLists)
		p.Lines[l.Name] = l
	}
	for _, o := range servers {
		switch {
		case o.Role != "server" || o.VPDNGroup != "":
		case o.aaa:
			add(o, false)
		default:
			give(o, "the PPPoE server on "+ciscoName(o.Interface))
		}
	}
	if c.VPDN != nil {
		for i := range c.VPDN.Groups {
			g := &c.VPDN.Groups[i]
			if g.Dialin != vpdnAccept {
				continue
			}
			o, err := c.vpdnTemplate(g)
			switch {
			case err != nil || p.Lines[o.Interface] != nil:
			case o.aaa:
				add(o, true)
			default:
				give(o, ciscoName(o.Interface))
			}
		}
	}
	if len(p.Lines) == 0 {
		return nil
	}
	for i, ic := range c.Interfaces {
		for _, s := range ic.Addresses {
			if a, err := netip.ParsePrefix(s); err == nil {
				p.Own[pppKey(ic.VRF, a.Addr())] = true
			}
		}
		if isVTemplate(ic.Name) && ic.GRE != nil && ic.GRE.protected() {
			if x, err := ipsecConn(c, c.Interfaces[i], 0); err == nil && x.Access != nil {
				for _, a := range x.Access.Pool4 {
					p.Other[pppKey(ic.VRF, a)] = "the VPN clients of " + ciscoName(ic.Name)
				}
			}
		}
	}
	for _, x := range c.IPLocalPools {
		p.Pools4[x.Name], _ = x.addrs()
	}
	if c.DHCP6 != nil {
		for _, x := range c.DHCP6.LocalPools {
			if pfx, err := parseLocalPool(x); err == nil && x.Assigned <= 64 {
				p.Pools6[x.Name] = pppPool6{pfx, x.Assigned}
			}
		}
	}
	for _, u := range c.PPPUsers {
		if u.Password != "" {
			p.Users[u.Name] = u.Password
		}
		if l, ok := c.AAA.attrList(u.AttrList); ok {
			p.Grants[u.Name] = l.grant()
		}
	}
	for _, l := range p.Lines {
		if l.Author != nil && p.QoS == nil {
			p.QoS, p.Queued = sessPolicies(c), qosQueuedPorts(c)
		}
	}
	if c.AAA != nil {
		p.Every = time.Duration(c.AAA.AcctUpdate) * time.Minute
	}
	return p
}

// pppLists finds the lists of a line. What is missing lets nobody in: a line whose lists
// are typed first must not be open until they are there.
func (c *Config) pppLists(l *pppLine, n PPPLists) {
	if c.AAA == nil || !c.AAA.NewModel {
		l.Problem = "\"aaa new-model\" is missing"
		return
	}
	var ok bool
	switch l.Auth, ok = findAAAList(c.AAA.AuthPPP, orStr(n.AuthList, "default"), 0); {
	case ok:
	case n.AuthList != "":
		l.Problem = "no \"aaa authentication ppp " + n.AuthList + "\""
		return
	default: // authorization or accounting of the local users
		l.Auth = AAAList{Name: "default", Methods: []string{"local"}}
	}
	if a, ok := findAAAList(c.AAA.AuthorNetwork, orStr(n.AuthorList, "default"), 0); ok {
		l.Author = &a
	} else if n.AuthorList != "" {
		l.Problem = "no \"aaa authorization network " + n.AuthorList + "\""
		return
	}
	if _, ok := findAAAList(c.AAA.AcctNetwork, orStr(n.AcctList, "default"), 0); ok {
		l.Acct = orStr(n.AcctList, "default")
	} else if n.AcctList != "" {
		l.Problem = "no \"aaa accounting network " + n.AcctList + "\""
	}
}

// warnings name what cannot work.
func (p *pppPlan) warnings() (out []string) {
	for _, n := range sortedKeys(p.Lines) {
		l := p.Lines[n]
		if l.Problem != "" {
			out = append(out, fmt.Sprintf("%s: nobody is admitted: %s", l.title(), l.Problem))
			continue
		}
		if l.Author == nil {
			continue
		}
		local := slices.Contains(l.Auth.Methods, "local")
		if local && !slices.ContainsFunc(l.Author.Methods, func(m string) bool { return !strings.HasPrefix(m, "group ") }) {
			out = append(out, fmt.Sprintf("%s: local users are refused: \"aaa authorization network %s\" has only RADIUS, which knows nothing of them; add local or if-authenticated", l.title(), l.Author.Name))
		}
	}
	for _, u := range sortedKeys(p.Grants) {
		if _, err := sessBuild(p.QoS, p.Grants[u].Speed, "", 0); err != nil && p.QoS != nil {
			out = append(out, fmt.Sprintf("user %s is refused: his attribute list: %v", u, err))
		}
	}
	return out
}

// ---------------------------------------------------------------- what a user gets

type pppUserRoute struct {
	Prefix netip.Prefix
	Metric uint32
}

// pppGrant is what the server, or the user's attribute list, gives one user.
type pppGrant struct {
	vpnGrant // Addr4, Pool4, DNS4, DNS6, Limit, Idle, Interim, Class, Bad, Ignored
	Net6     netip.Prefix
	PD       netip.Prefix
	Pool6    string // for Net6
	PDPool   string
	Routes   []pppUserRoute // of both IP versions
	MTU      int
	Local    bool // of a user of the configuration, not of the server's
}

// pppReadGrant reads an Access-Accept for a PPP session. Attributes that mean something
// else for VPN clients are taken out before vpnReadGrant sees them.
func pppReadGrant(p *radiusPacket) (g pppGrant) {
	rest := radiusPacket{Code: p.Code}
	var speed speedAttrs
	var bad error
	note := func(err error) {
		if bad == nil {
			bad = err
		}
	}
	prefix := func(what string, v []byte) netip.Prefix {
		if len(v) < 2 || len(v) > 18 || v[1] > 128 || int(v[1]) > (len(v)-2)*8 {
			note(errors.New("malformed " + what))
			return netip.Prefix{}
		}
		var b [16]byte
		copy(b[:], v[2:])
		return netip.PrefixFrom(netip.AddrFrom16(b), int(v[1])).Masked()
	}
	pool := func(what string, v []byte) string {
		if !aaaNameRE.Match(v) {
			note(fmt.Errorf("%s %q is not the name of a pool", what, ikePrintable(string(v))))
		}
		return string(v)
	}
	for _, a := range p.Attrs {
		switch a.Type {
		case radServiceType:
			if len(a.Value) != 4 || binary.BigEndian.Uint32(a.Value) != radServiceFramed {
				note(errors.New("Service-Type is not Framed: this is no PPP user"))
			}
		case radFramedProtocol:
			if len(a.Value) != 4 || binary.BigEndian.Uint32(a.Value) != radFramedPPP {
				note(errors.New("Framed-Protocol is not PPP"))
			}
		case radFramedPrefix6:
			if g.Net6 = prefix("Framed-IPv6-Prefix", a.Value); g.Net6.IsValid() && g.Net6.Bits() != 64 {
				note(fmt.Errorf("Framed-IPv6-Prefix %s: a session needs a /64", g.Net6))
			}
		case radDelegatedPrefix:
			if g.PD = prefix("Delegated-IPv6-Prefix", a.Value); g.PD.IsValid() && (g.PD.Bits() < 16 || g.PD.Bits() > 64) {
				note(fmt.Errorf("Delegated-IPv6-Prefix %s: /16 to /64", g.PD))
			}
		case radFramedPool6:
			g.Pool6 = pool("Framed-IPv6-Pool", a.Value)
		case radDelegatedPool:
			g.PDPool = pool("Delegated-IPv6-Prefix-Pool", a.Value)
		case radFramedRoute, radFramedRoute6:
			r, err := parseFramedRoute(string(a.Value), a.Type == radFramedRoute6)
			if err != nil {
				note(err)
			}
			g.Routes = append(g.Routes, r)
		case radFramedMTU:
			n := radiusAttrUint(&radiusPacket{Attrs: []radiusAttr{a}}, radFramedMTU)
			if n < 576 || n > 65535 {
				note(fmt.Errorf("Framed-MTU %d", n))
			}
			g.MTU = int(n)
		case radFramedIfID: // the plugin cannot give it to pppd
			g.Ignored = append(g.Ignored, "Framed-Interface-Id")
		case radFramedIP6, radStatefulPool6: // addresses over DHCPv6
			g.Ignored = append(g.Ignored, "Framed-IPv6-Address")
		case radVendorSpecific:
			other, mine, err := speed.add(a)
			if err != nil {
				note(err)
			}
			if g.Ignored = append(g.Ignored, other...); !mine {
				rest.Attrs = append(rest.Attrs, a)
			}
		default:
			rest.Attrs = append(rest.Attrs, a)
		}
	}
	ignored := append(g.Ignored, speed.settle()...)
	g.vpnGrant = vpnReadGrant(&rest)
	g.Speed = speed.userSpeed
	g.Ignored = append(ignored, g.Ignored...)
	if len(g.Routes) > pppMaxRoutes {
		note(fmt.Errorf("more than %d routes", pppMaxRoutes))
	}
	if g.Bad == "" {
		g.settle(note)
		if bad != nil {
			g.Bad = bad.Error()
		}
	}
	return g
}

func (g *pppGrant) settle(note func(error)) {
	for _, n := range []netip.Prefix{g.Net6, g.PD} {
		if n.IsValid() && (!n.Addr().IsGlobalUnicast() || n.Addr().Is4In6()) {
			note(fmt.Errorf("%s cannot be a user's prefix", n))
		}
	}
	if g.Net6.IsValid() && g.PD.IsValid() && g.Net6.Overlaps(g.PD) {
		note(fmt.Errorf("Framed-IPv6-Prefix %s and Delegated-IPv6-Prefix %s overlap", g.Net6, g.PD))
	}
}

// parseFramedRoute reads "PREFIX[/LEN] [GATEWAY [METRIC]]" (RFC 2865 5.22, RFC 3162 2.5).
// The gateway is the user whatever it says: there is nobody else on the link.
func parseFramedRoute(s string, v6 bool) (r pppUserRoute, err error) {
	name := "Framed-Route"
	if v6 {
		name = "Framed-IPv6-Route"
	}
	bad := func(why string) (pppUserRoute, error) {
		return pppUserRoute{}, fmt.Errorf("%s %q: %s", name, ikePrintable(s), why)
	}
	f := strings.Fields(strings.TrimRight(s, "\x00"))
	if len(f) == 0 {
		return bad("empty")
	}
	if r.Prefix, err = netip.ParsePrefix(f[0]); err != nil {
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			return bad("no prefix")
		}
		bits := a.BitLen()
		if a.Is4() { // without a length: that of the class, as the RFC has it
			switch b := a.As4()[0]; {
			case a.As4() == [4]byte{}:
				bits = 0
			case b < 128:
				bits = 8
			case b < 192:
				bits = 16
			default:
				bits = 24
			}
		}
		r.Prefix = netip.PrefixFrom(a, bits)
	}
	r.Prefix = r.Prefix.Masked()
	a := r.Prefix.Addr()
	switch {
	case a.Is6() != v6 || a.Is4In6() || a.Zone() != "":
		return bad("the wrong IP version")
	case r.Prefix.Bits() == 0:
		return bad("a user cannot have the default route")
	case a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.Is4() && (a.As4()[0] == 0 || a.As4()[0] >= 224):
		return bad("not a unicast prefix")
	}
	if len(f) > 1 {
		if g, err := netip.ParseAddr(f[1]); err != nil || g.Is6() != v6 {
			return bad("the gateway is not an address")
		}
	}
	if len(f) > 2 {
		n, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			return bad("the metric is not a number")
		}
		r.Metric = uint32(n)
	}
	return r, nil
}

// ---------------------------------------------------------------- what pppd asks

// pppAsk is a login that pppd's plugin passes on.
type pppAsk struct {
	Kind      string // pap, chap or ms-chap-v2
	User      string
	Pass      secretBytes
	ID        byte
	Challenge []byte
	Response  []byte // of CHAP: 16 bytes; of MS-CHAPv2: as in the RADIUS attribute, from the flags on
	Port      int    // N of pppN
	PortID    string // the device's name, if it is not pppN
	Calling   string // MAC address or address of the L2TP peer
}

func (q *pppAsk) device() string { return orStr(q.PortID, "ppp"+strconv.Itoa(q.Port)) }

// parsePPPAsk reads an Access-Request. Only whoever can read the files of the line knows
// the token: this kind of request has no authenticator that could be checked.
func parsePPPAsk(p *radiusPacket, secret, token string) (q pppAsk, err error) {
	defer recoverInput("ppp login", &err)
	if t, ok := p.get(radNASIdentifier); !ok || token == "" || subtle.ConstantTimeCompare(t, []byte(token)) != 1 {
		return q, errors.New("without the token of the line")
	}
	if p.Code != radAccessRequest {
		return q, fmt.Errorf("code %d", p.Code)
	}
	user, _ := p.get(radUserName)
	if q.User = string(user); q.User == "" || len(q.User) > 253 || ikePrintable(q.User) != q.User {
		return q, errors.New("no user name, or one with control characters")
	}
	if v, ok := p.get(radNASPort); ok && len(v) == 4 {
		q.Port = int(binary.BigEndian.Uint32(v))
	}
	id, _ := p.get(radNASPortID)
	calling, _ := p.get(radCallingStation)
	q.PortID, q.Calling = string(id), string(calling)
	if q.PortID != "" && validIfname(q.PortID) != nil {
		return q, errors.New("bad device name")
	}
	challenge, _ := p.get(radCHAPChallenge)
	if v, ok := p.get(radUserPassword); ok {
		q.Kind, q.Pass = "pap", radiusRevealPassword(v, []byte(secret), p.Auth)
		return q, nil
	}
	if v, ok := p.get(radUserAuthCHAP); ok {
		if len(v) != 17 || len(challenge) == 0 {
			return q, errors.New("malformed CHAP response")
		}
		q.Kind, q.ID, q.Response, q.Challenge = "chap", v[0], v[1:], challenge
		return q, nil
	}
	ms, resp := radiusMSAttr(p, radMSCHAPChallenge), radiusMSAttr(p, radMSCHAP2Response)
	if len(ms) != 16 || len(resp) != 50 {
		return q, errors.New("no password and no response")
	}
	q.Kind, q.ID, q.Response, q.Challenge = "ms-chap-v2", resp[0], resp[1:], ms
	return q, nil
}

// radiusMSAttr is a vendor attribute of Microsoft (RFC 2548), nil without one.
func radiusMSAttr(p *radiusPacket, t byte) []byte {
	for _, a := range p.Attrs {
		if a.Type != radVendorSpecific || len(a.Value) < 6 || binary.BigEndian.Uint32(a.Value) != radVendorMS {
			continue
		}
		for v := a.Value[4:]; len(v) >= 2 && int(v[1]) >= 2 && int(v[1]) <= len(v); v = v[v[1]:] {
			if v[0] == t {
				return v[2:v[1]]
			}
		}
	}
	return nil
}

func radiusMSValue(t byte, v []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, radVendorMS)
	return append(append(b, t, byte(len(v)+2)), v...)
}

// addProof passes on what the user has proven, hidden with the server's own key.
func (q *pppAsk) addProof(p *radiusPacket, secret []byte) {
	switch q.Kind {
	case "pap":
		p.add(radUserPassword, radiusHidePassword(q.Pass, secret, p.Auth))
	case "chap":
		p.add(radCHAPChallenge, q.Challenge)
		p.add(radUserAuthCHAP, append([]byte{q.ID}, q.Response...))
	default:
		p.add(radVendorSpecific, radiusMSValue(radMSCHAPChallenge, q.Challenge))
		p.add(radVendorSpecific, radiusMSValue(radMSCHAP2Response, append([]byte{q.ID}, q.Response...)))
	}
}
