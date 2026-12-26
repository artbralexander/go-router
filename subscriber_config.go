package main

// Subscriber sessions on Ethernet without PPP, IPoE (docs/subscribers.md): each host, or
// each address behind a router, gets in only when a RADIUS server or a local list says so,
// and has its own speed, access list, limits and accounting. The commands are those of
// IOS XE's ISG:
//
//	policy-map type control SUBSCRIBERS
//	 class type control always event session-start
//	  10 authorize aaa list AUTHOR password cisco identifier mac-address
//	interface Ethernet1
//	 service-policy type control SUBSCRIBERS
//	 ip subscriber l2-connected
//	  initiator dhcp
//	  initiator unclassified mac-address
//
// Of the control policy language this is the part that says how a new session is
// authorized. Everything else of it can be typed and is kept, does nothing, and "show
// subscriber interface" says so.
//
// This file has the model, its grammar and what follows from a configuration.

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	subL2     = "l2-connected"
	subRouted = "routed"
	subPWMark = "{}" // where the password stands in SubAction.Text

	modeSub      = "config-subscriber"
	modeSubPMap  = "config-control-policymap"
	modeSubClass = "config-control-policymap-class-control"

	subIDMAC     = "mac-address"
	subIDRemote  = "remote-id"
	subIDCircuit = "circuit-id"
	subIDSource  = "source-ip-address"
)

func init() {
	modePrompt[modeSub] = "config-subscriber"
	modePrompt[modeSubPMap] = "config-control-policymap"
	modePrompt[modeSubClass] = "config-control-policymap-class-control"
}

// SubscriberConfig is everything about IPoE subscribers.
type SubscriberConfig struct {
	Interfaces []SubscriberIface `json:"interfaces,omitempty"`
	Policies   []ControlPolicy   `json:"control_policies,omitempty"`
}

// SubscriberIface is an interface with "ip subscriber" or a control policy.
type SubscriberIface struct {
	Interface string `json:"interface"`
	Mode      string `json:"mode,omitempty"` // l2-connected or routed; "": only a policy
	DHCP      bool   `json:"initiator_dhcp,omitempty"`
	DHCPClass bool   `json:"initiator_dhcp_class_aware,omitempty"` // does nothing more than DHCP
	MAC       bool   `json:"initiator_mac,omitempty"`
	IP        bool   `json:"initiator_ip,omitempty"`
	// Other are initiators of IOS that do nothing here.
	Other  []string `json:"other_initiators,omitempty"`
	Policy string   `json:"control_policy,omitempty"`
}

// ControlPolicy is "policy-map type control NAME".
type ControlPolicy struct {
	Name    string         `json:"name"`
	Classes []ControlClass `json:"classes,omitempty"`
}

type ControlClass struct {
	Match   string          `json:"match"` // "always", or a class-map this router does not have
	Event   string          `json:"event"`
	Actions []ControlAction `json:"actions,omitempty"`
}

// ControlAction is a numbered line, as typed.
type ControlAction struct {
	Seq      int    `json:"seq"`
	Text     string `json:"text"` // with {} for the password
	Password string `json:"password,omitempty"`
}

func (c *SubscriberConfig) iface(name string) *SubscriberIface {
	if c != nil {
		for i := range c.Interfaces {
			if c.Interfaces[i].Interface == name {
				return &c.Interfaces[i]
			}
		}
	}
	return nil
}

func (c *SubscriberConfig) policy(name string) *ControlPolicy {
	if c != nil {
		for i := range c.Policies {
			if c.Policies[i].Name == name {
				return &c.Policies[i]
			}
		}
	}
	return nil
}

// validateSubscribers refuses only what no configuration line can say.
func validateSubscribers(c *Config) error {
	s := c.Subscribers
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, i := range s.Interfaces {
		if err := validIfname(i.Interface); err != nil {
			return fmt.Errorf("ip subscriber: %w", err)
		}
		if seen[i.Interface] {
			return fmt.Errorf("ip subscriber: interface %s appears twice", i.Interface)
		}
		seen[i.Interface] = true
		if i.Mode != "" && i.Mode != subL2 && i.Mode != subRouted {
			return fmt.Errorf("interface %s: ip subscriber is %s or %s", i.Interface, subL2, subRouted)
		}
		if i.Mode == "" && (i.DHCP || i.DHCPClass || i.MAC || i.IP || len(i.Other) > 0) {
			return fmt.Errorf("interface %s: an initiator needs ip subscriber", i.Interface)
		}
	}
	clear(seen)
	line := func(s string) bool { return s != "" && s == strings.Join(strings.Fields(s), " ") }
	for _, p := range s.Policies {
		if err := validObjName(p.Name); err != nil || seen[p.Name] {
			return cmp.Or(err, fmt.Errorf("policy-map type control %s appears twice", p.Name))
		}
		seen[p.Name] = true
		for i, cl := range p.Classes {
			if validObjName(cl.Match) != nil || !line(cl.Event) || strings.Contains(cl.Event, " ") {
				return fmt.Errorf("policy-map type control %s: class type control %q event %q", p.Name, cl.Match, cl.Event)
			}
			if slices.ContainsFunc(p.Classes[:i], func(o ControlClass) bool { return o.Match == cl.Match && o.Event == cl.Event }) {
				return fmt.Errorf("policy-map type control %s: class %s event %s appears twice", p.Name, cl.Match, cl.Event)
			}
			for j, a := range cl.Actions {
				if a.Seq < 1 || a.Seq > 65535 || !line(a.Text) || strings.ContainsAny(a.Password, " \t\n") || strings.Contains(a.Text, subPWMark) != (a.Password != "") {
					return fmt.Errorf("policy-map type control %s: action %d", p.Name, a.Seq)
				}
				if j > 0 && a.Seq <= cl.Actions[j-1].Seq {
					return fmt.Errorf("policy-map type control %s: actions are not in the order of their numbers", p.Name)
				}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- grammar

func (b *iosB) subscribers() *SubscriberConfig {
	if b.c.Subscribers == nil {
		b.c.Subscribers = &SubscriberConfig{}
	}
	return b.c.Subscribers
}

func (b *iosB) subIface() *SubscriberIface {
	s := b.subscribers()
	if i := s.iface(b.iface); i != nil {
		return i
	}
	s.Interfaces = append(s.Interfaces, SubscriberIface{Interface: b.iface})
	return &s.Interfaces[len(s.Interfaces)-1]
}

type iosSub struct{ policy, class int }

func addSubscriberGrammar(g map[string]*cliNode) {
	mode := func(b *iosB, t []string) error { b.subIface().Mode = t[2]; return nil }
	ifc := g[modeIf]
	ip := childNamed(ifc, "ip")
	ip.children = append(ip.children, kw("subscriber", "Subscriber sessions: closed to every host that is not authorized",
		kw(subL2, "Hosts on this link; a session is a MAC address").enter(modeSub).set(mode).key(2),
		kw(subRouted, "Hosts behind routers; a session is an IP address").enter(modeSub).set(mode).key(2)))
	sp := childNamed(ifc, "service-policy")
	sp.children = append(sp.children, kw("type", "Policy type", kw("control", "How subscriber sessions are authorized",
		param("WORD", "policy-map type control").set(func(b *iosB, t []string) error {
			if err := validObjName(t[3]); err != nil {
				return err
			}
			b.subIface().Policy = t[3]
			return nil
		}))))

	other := func(b *iosB, t []string) error {
		i := b.subIface()
		i.Other = append(i.Other, strings.Join(strings.Fields(strings.Join(t[1:], " ")), " "))
		return nil
	}
	dhcp := func(b *iosB, t []string) error {
		i := b.subIface()
		i.DHCP, i.DHCPClass = true, len(t) > 2
		return nil
	}
	g[modeSub] = kw("", "", kw("initiator", "What begins a session",
		kw("dhcp", "A DHCP request that this router serves or relays",
			kw("class-aware", "Choose the DHCP class (does nothing here)").set(dhcp).key(2),
		).set(dhcp).key(2),
		kw("unclassified", "The first packet of an unknown host",
			kw("mac-address", "Known by its MAC address (l2-connected)").set(func(b *iosB, _ []string) error { b.subIface().MAC = true; return nil }).many(),
			kw("ip-address", "Known by its IP address (routed)").set(func(b *iosB, _ []string) error { b.subIface().IP = true; return nil }).many(),
			param("LINE", "Another kind of IOS (does nothing here)").set(other).many()),
		param("LINE", "Another initiator of IOS (does nothing here)").set(other).many()))

	pm := childNamed(g[modeGlobal], "policy-map")
	typ := childNamed(pm, "type")
	typ.children = append(typ.children, kw("control", "Control policy: how subscriber sessions are authorized",
		param("WORD", "Policy-map name").enter(modeSubPMap).set(func(b *iosB, t []string) error {
			if err := validObjName(t[3]); err != nil {
				return err
			}
			b.subst.policy = enterNamed(&b.subscribers().Policies, t[3], func(p ControlPolicy) string { return p.Name }, func(n string) ControlPolicy { return ControlPolicy{Name: n} })
			return nil
		})))

	class := func(b *iosB, t []string) error {
		p := &b.subscribers().Policies[b.subst.policy]
		n := ControlClass{Match: t[3], Event: t[5]}
		if err := validObjName(n.Match); err != nil {
			return err
		}
		b.subst.class = slices.IndexFunc(p.Classes, func(o ControlClass) bool { return o.Match == n.Match && o.Event == n.Event })
		if b.subst.class < 0 {
			p.Classes = append(p.Classes, n)
			b.subst.class = len(p.Classes) - 1
		}
		return nil
	}
	event := func() *cliNode {
		return kw("event", "Event",
			kw("session-start", "A new session").enter(modeSubClass).set(class).many(),
			param("WORD", "Another event of IOS (does nothing here)").enter(modeSubClass).set(class).many())
	}
	g[modeSubPMap] = kw("", "", kw("class", "Control class", kw("type", "Class type", kw("control", "Control class",
		kw("always", "Every session", event()),
		param("WORD", "class-map type control (not supported: the class does nothing)", event())))))

	action := func(b *iosB, t []string) error {
		cl := &b.subscribers().Policies[b.subst.policy].Classes[b.subst.class]
		a := ControlAction{Seq: atoi(t[0])}
		w := strings.Fields(strings.Join(t[1:], " "))
		if i := slices.Index(w, "password"); i >= 0 && i+1 < len(w) && strings.HasPrefix(w[0], "auth") {
			a.Password, w[i+1] = w[i+1], subPWMark
		}
		if a.Text = strings.Join(w, " "); a.Password == "" && strings.Contains(a.Text, subPWMark) {
			return errors.New("{} is not possible here")
		}
		if i, ok := slices.BinarySearchFunc(cl.Actions, a.Seq, func(o ControlAction, n int) int { return o.Seq - n }); ok {
			cl.Actions[i] = a
		} else {
			cl.Actions = slices.Insert(cl.Actions, i, a)
		}
		return nil
	}
	leaf := func(n *cliNode) *cliNode { return n.set(action).key(1) }
	ident := func() *cliNode {
		return kw("identifier", "What the servers know the session by",
			leaf(kw(subIDMAC, "The host's MAC address")),
			leaf(kw(subIDRemote, "Remote ID that a DHCP relay agent added (option 82)")),
			leaf(kw(subIDCircuit, "Circuit ID that a DHCP relay agent added (option 82)")),
			leaf(kw(subIDSource, "The host's IP address")),
			leaf(param("LINE", "Another identifier of IOS (does nothing here)")))
	}
	password := func() *cliNode {
		return kw("password", "Password of the request (default cisco)", param("WORD", "Password", ident()))
	}
	g[modeSubClass] = kw("", "", param("<1-65535>", "Number: the order of the actions",
		kw("authorize", "Ask the servers of a method list about the session",
			kw("aaa", "AAA", kw("list", "List of aaa authorization network", param("WORD", "Name", password(), ident())), password()),
			ident(), leaf(param("LINE", "Another form of IOS (does nothing here)"))),
		leaf(param("LINE", "Another action of IOS (does nothing here)"))))
}

func renderControlPolicies(w func(int, string, ...any), sep func(), s *SubscriberConfig) {
	if s == nil {
		return
	}
	for _, p := range s.Policies {
		w(0, "policy-map type control %s", p.Name)
		for _, cl := range p.Classes {
			w(1, "class type control %s event %s", cl.Match, cl.Event)
			for _, a := range cl.Actions {
				w(2, "%d %s", a.Seq, strings.Replace(a.Text, subPWMark, a.Password, 1))
			}
		}
		sep()
	}
}

func subscriberInterfaceLines(s *SubscriberConfig, add func(ref, line string)) {
	if s == nil {
		return
	}
	for _, i := range s.Interfaces {
		if i.Policy != "" {
			add(i.Interface, "service-policy type control "+i.Policy)
		}
		if i.Mode == "" {
			continue
		}
		add(i.Interface, "ip subscriber "+i.Mode)
		for _, x := range []struct {
			on   bool
			line string
		}{{i.DHCP && !i.DHCPClass, "dhcp"}, {i.DHCPClass, "dhcp class-aware"}, {i.MAC, "unclassified mac-address"}, {i.IP, "unclassified ip-address"}} {
			if x.on {
				add(i.Interface, " initiator "+x.line)
			}
		}
		for _, o := range i.Other {
			add(i.Interface, " initiator "+o)
		}
	}
}

// ---------------------------------------------------------------- the plan

// subAuthorize is an "authorize" action that works.
type subAuthorize struct {
	List     AAAList
	ID       string
	Password string
}

// subLine is an interface with subscribers.
type subLine struct {
	Name   string
	VRF    string
	Routed bool
	DHCP   bool
	Learn  bool
	Nets   []netip.Prefix // of the interface: an IPv4 host has an address of these
	Own    []netip.Addr   // the router's in this table, with the virtual ones
	Auth   []subAuthorize
	Acct   string

	Problem string   // why nobody is admitted
	Notes   []string // what does nothing
	Queue   bool     // the interface has a policy of its own for what it sends
}

func (l *subLine) title() string { return ciscoName(l.Name) }

func (l *subLine) flags() (f uint32) {
	if l.Routed {
		f |= sfRouted
	}
	if l.DHCP {
		f |= sfDHCP
	}
	if l.Learn {
		f |= sfLearn
	}
	return f
}

type subPlan struct {
	Lines  map[string]*subLine
	Idle   map[string]string // interfaces whose "ip subscriber" does nothing, and why
	Users  map[string]bool   // local users
	Grants map[string]vpnGrant
	Pools  map[string][]netip.Addr
	QoS    map[string]sessPolicy
	Rates  map[string]subPolicyRate
	Every  time.Duration
	// FW are the access lists that Filter-Id may name.
	FW     *FirewallConfig
	Groups []ObjectGroup
}

// subPorts are the interfaces that are closed to unknown hosts.
func subPorts(c *Config) (out []string) {
	if c.Subscribers == nil {
		return nil
	}
	for _, i := range c.Subscribers.Interfaces {
		if i.Mode != "" && c.subIdle(i.Interface) == "" {
			out = append(out, i.Interface)
		}
	}
	slices.Sort(out)
	return out
}

// subNoShortcut are the ones whose packets the flowtable would take on another device,
// where the programs do not see them.
func subNoShortcut(c *Config) (out []string) {
	for _, n := range subPorts(c) {
		if subShares(n) {
			out = append(out, n)
		}
	}
	return out
}

func subShares(name string) bool {
	_, _, sub := subInterface(name)
	return sub || sviRE.MatchString(name)
}

// subIdle tells why an interface cannot have subscribers.
func (c *Config) subIdle(name string) string {
	switch {
	case slices.Contains(dot1xEnforced(c), name):
		return "the port has port access control (802.1X, MAB), which decides who gets in"
	case name == "lo" || strings.HasPrefix(name, "Loopback") || strings.HasPrefix(name, "loopback"):
		return "a loopback has no hosts"
	}
	if c.L2 != nil {
		if p := c.L2.port(name); p != nil && (p.Mode != "" || p.Switchport || p.BridgeGroup != 0 || p.ChannelGroup != 0) {
			return "the port belongs to the switch or to a port-channel; use the VLAN's interface"
		}
	}
	for _, ic := range c.Interfaces {
		if ic.Name == name && (ic.GRE != nil || ic.WireGuard != nil || isVTemplate(name)) {
			return "a tunnel has no Ethernet hosts"
		}
	}
	return ""
}

// planSubscribers is nil without "ip subscriber".
func planSubscribers(c *Config) *subPlan {
	if c.Subscribers == nil {
		return nil
	}
	p := &subPlan{Lines: map[string]*subLine{}, Idle: map[string]string{}, Users: map[string]bool{}, Grants: map[string]vpnGrant{}, Pools: map[string][]netip.Addr{}}
	for i := range c.Subscribers.Interfaces {
		s := &c.Subscribers.Interfaces[i]
		if s.Mode == "" {
			continue
		}
		if why := c.subIdle(s.Interface); why != "" {
			p.Idle[s.Interface] = why
			continue
		}
		p.Lines[s.Interface] = c.subLine(s)
	}
	if len(p.Lines)+len(p.Idle) == 0 {
		return nil
	}
	for _, u := range c.PPPUsers {
		p.Users[u.Name] = true
		if l, ok := c.AAA.attrList(u.AttrList); ok {
			p.Grants[u.Name] = l.grant()
		}
	}
	for _, x := range c.IPLocalPools {
		p.Pools[x.Name], _ = x.addrs()
	}
	p.QoS, p.Rates = sessPolicies(c), subPolicyRates(c)
	if c.AAA != nil {
		p.Every = time.Duration(c.AAA.AcctUpdate) * time.Minute
	}
	if f := c.Firewall; f != nil {
		p.FW = &FirewallConfig{AccessLists: f.AccessLists, ExtAccessLists: f.ExtAccessLists, IPv6AccessLists: f.IPv6AccessLists, TimeRanges: f.TimeRanges, LogLevel: f.LogLevel}
		p.Groups = c.ObjectGroups
	}
	return p
}

func (c *Config) subLine(s *SubscriberIface) *subLine {
	l := &subLine{Name: s.Interface, Routed: s.Mode == subRouted}
	note := func(f string, a ...any) { l.Notes = append(l.Notes, fmt.Sprintf(f, a...)) }
	for _, ic := range c.Interfaces {
		if ic.Name == s.Interface {
			l.VRF = ic.VRF
			for _, a := range ic.Addresses {
				if p, err := netip.ParsePrefix(a); err == nil {
					l.Nets = append(l.Nets, p.Masked())
				}
			}
		}
	}
	own := func(a string) {
		if p, err := netip.ParsePrefix(a); err == nil {
			l.Own = append(l.Own, p.Addr())
		} else if x, err := netip.ParseAddr(a); err == nil {
			l.Own = append(l.Own, x)
		}
	}
	here := map[string]bool{}
	for _, ic := range c.Interfaces {
		if here[ic.Name] = ic.VRF == l.VRF; here[ic.Name] {
			for _, a := range ic.Addresses {
				own(a)
			}
		}
	}
	redundant := false
	for _, g := range c.VRRP {
		if here[g.Interface] {
			for _, a := range g.Addresses {
				own(a)
			}
		}
		redundant = redundant || g.Interface == s.Interface
	}
	for _, g := range c.HSRP {
		if here[g.Interface] {
			own(g.Address)
			for _, a := range g.Secondary {
				own(a)
			}
		}
		redundant = redundant || g.Interface == s.Interface
	}
	slices.SortFunc(l.Own, netip.Addr.Compare)
	l.Own = slices.Compact(l.Own)

	switch {
	case !l.Routed:
		l.DHCP, l.Learn = s.DHCP, s.MAC
		if s.IP {
			note("initiator unclassified ip-address: only with ip subscriber routed")
		}
	default:
		l.Learn = s.IP
		if s.DHCP {
			note("initiator dhcp: only with ip subscriber l2-connected; hosts behind a router begin with their first packet (initiator unclassified ip-address)")
		}
		if s.MAC {
			note("initiator unclassified mac-address: only with ip subscriber l2-connected")
		}
	}
	if s.DHCPClass {
		note("initiator dhcp class-aware: the pool is chosen as without it")
	}
	for _, o := range s.Other {
		note("initiator %s is not supported", o)
	}
	if redundant && l.DHCP && !l.Learn {
		note("this router does not know the sessions of the other one of a VRRP or HSRP pair: after a change of the active router hosts have no access until they ask DHCP again; add initiator unclassified mac-address")
	}
	if c.QoS != nil {
		if q := c.QoS.iface(s.Interface); q != nil && q.Output != "" {
			l.Queue = true
		}
	}
	c.subPolicy(l, s.Policy, note)
	switch {
	case l.Problem != "":
	case !l.DHCP && !l.Learn:
		l.Problem = "no initiator that works here"
	}
	if c.AAA != nil && c.AAA.NewModel {
		if _, ok := findAAAList(c.AAA.AcctNetwork, "default", 0); ok {
			l.Acct = "default"
		}
	}
	return l
}

// subPolicy reads the control policy of an interface.
func (c *Config) subPolicy(l *subLine, name string, note func(string, ...any)) {
	switch pm := c.Subscribers.policy(name); {
	case name == "":
		l.Problem = "no \"service-policy type control\": nothing says how a session is authorized"
	case pm == nil:
		l.Problem = "no \"policy-map type control " + name + "\""
	default:
		missing := ""
		for _, cl := range pm.Classes {
			at := fmt.Sprintf("policy-map type control %s, class %s event %s", name, cl.Match, cl.Event)
			if cl.Match != "always" || cl.Event != "session-start" {
				note("%s: only class always event session-start does something", at)
				continue
			}
			for _, a := range cl.Actions {
				x, err := a.parse()
				if err != nil {
					note("%s: %d %s: %v", at, a.Seq, strings.Replace(a.Text, subPWMark, "*", 1), err)
					continue
				}
				if x.ID == subIDSource && !l.Routed && !l.Learn {
					note("%s: %d: with initiator dhcp alone no host has an address yet", at, a.Seq)
					continue
				}
				if l.Routed && x.ID != subIDSource {
					note("%s: %d: with ip subscriber routed only identifier source-ip-address is known", at, a.Seq)
					continue
				}
				list := x.List.Name
				var ok bool
				if c.AAA != nil && c.AAA.NewModel {
					x.List, ok = findAAAList(c.AAA.AuthorNetwork, list, 0)
				}
				if !ok {
					missing = "no \"aaa authorization network " + list + "\""
					if c.AAA == nil || !c.AAA.NewModel {
						missing = "\"aaa new-model\" is missing"
					}
					continue
				}
				l.Auth = append(l.Auth, x)
			}
		}
		if missing != "" { // half a policy admits nobody
			l.Problem = missing
		} else if len(l.Auth) == 0 {
			l.Problem = "policy-map type control " + name + " has no authorize action that works here"
		}
	}
}

// parse reads "authorize [aaa [list L] [password P]] identifier X".
func (a ControlAction) parse() (x subAuthorize, err error) {
	w := strings.Fields(a.Text)
	next := func(s string) bool {
		if len(w) > 0 && w[0] == s {
			w = w[1:]
			return true
		}
		return false
	}
	x = subAuthorize{List: AAAList{Name: "default"}, Password: orStr(a.Password, "cisco")}
	if !next("authorize") {
		return x, errors.New("this action is not supported")
	}
	if next("aaa") {
		if next("list") && len(w) > 0 {
			x.List.Name, w = w[0], w[1:]
		}
		if next("password") && len(w) > 0 {
			w = w[1:]
		}
	}
	if !next("identifier") || len(w) != 1 || !slices.Contains([]string{subIDMAC, subIDRemote, subIDCircuit, subIDSource}, w[0]) {
		return x, errors.New("this form is not supported")
	}
	x.ID = w[0]
	return x, nil
}

// subPolicyRate is a policy-map as the one rate that a session can have. Err: it cannot be
// used at all; Note: the rate is not all that the policy says.
type subPolicyRate struct {
	In, Out         uint64
	BurstIn         uint64
	NoteIn, NoteOut string
}

// subPolicyRates turns the policy-maps into rates. A session here has one queue and one
// policer: a policy with only class-default is just that. Of another one the session gets
// the closest single rate, the most that the policy lets through in total, and the log
// says so.
func subPolicyRates(c *Config) map[string]subPolicyRate {
	if c.QoS == nil {
		return nil
	}
	out := map[string]subPolicyRate{}
	for i := range c.QoS.PolicyMaps {
		pm := &c.QoS.PolicyMaps[i]
		var r subPolicyRate
		var plain bool
		r.In, r.BurstIn, plain = subRateOf(c.QoS, pm, false)
		if !plain {
			r.NoteIn = subRateNote(pm.Name, r.In)
			r.BurstIn = 0
		}
		if r.Out, _, plain = subRateOf(c.QoS, pm, true); !plain {
			r.NoteOut = subRateNote(pm.Name, r.Out)
		}
		out[pm.Name] = r
	}
	return out
}

func subRateNote(name string, bps uint64) string {
	if bps == 0 {
		return "policy-map " + name + " has no total rate: no speed limit"
	}
	return fmt.Sprintf("policy-map %s is more than one rate: the session has its total, %d bit/s", name, bps)
}

// subRateOf is the most that a policy lets through in total, 0 without a limit. plain is
// false when the policy says more than that.
func subRateOf(q *QoSConfig, pm *QoSPolicyMap, out bool) (bps, burst uint64, plain bool) {
	rate := func(cl *QoSClass) (uint64, uint64) {
		switch {
		case out && cl.ShapeBps != 0:
			return cl.ShapeBps, 0
		case cl.Police != nil && !cl.Police.PPS && cl.Police.CIR != 0 && cl.Police.Exceed != "transmit":
			return max(cl.Police.CIR, cl.Police.PIR), cl.Police.Bc
		}
		return 0, 0
	}
	if pm.Default == nil {
		return 0, 0, len(pm.Classes) == 0
	}
	d := *pm.Default
	bps, burst = rate(&d)
	if len(pm.Classes) == 0 {
		x := d
		x.Police, x.ShapeBps, x.FairQueue = nil, 0, ""
		plain = len(qosClassLines(x)) == 0 && d.FairQueue != "cake" && (out || d.ShapeBps == 0) && (d.ShapeBps == 0 || d.Police == nil)
		if p := d.Police; p != nil {
			plain = plain && p.PIR == 0 && p.Be == 0 && !p.PPS && p.Conform != "set-dscp-transmit" && (p.Exceed == "" || p.Exceed == "drop") && (p.Violate == "" || p.Violate == "drop")
		}
		return bps, burst, plain
	}
	if bps == 0 {
		return 0, 0, false
	}
	for i := range pm.Classes {
		n, _ := rate(&pm.Classes[i])
		if n == 0 {
			return 0, 0, false
		}
		bps += n
	}
	return bps, 0, false
}

func (p *subPlan) warnings() (out []string) {
	for _, n := range sortedKeys(p.Idle) {
		out = append(out, fmt.Sprintf("%s: ip subscriber does nothing: %s", ciscoName(n), p.Idle[n]))
	}
	for _, n := range sortedKeys(p.Lines) {
		l := p.Lines[n]
		if l.Problem != "" {
			out = append(out, fmt.Sprintf("%s is closed and nobody is admitted: %s", l.title(), l.Problem))
		}
		for _, x := range l.Notes {
			out = append(out, l.title()+": "+x)
		}
	}
	return out
}
