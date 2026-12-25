package main

// MAP-E and MAP-T interfaces at run time, a part of the runner in v6access.go: which rule
// and which prefix make up this customer (planMAP), the shared IPv4 address and the NAT to
// its ports, and the routes. The packets are mapxlat.go's, or a Linux ip6tnl device's when
// all traffic goes to one border relay.

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// mapPlan is what an interface has; Problem says why it has nothing.
type mapPlan struct {
	Dom      mapDomain // without its fragment cache
	Kernel   bool      // an ip6tnl device
	MTU6     int       // the longest IPv6 packet
	EndUser  netip.Prefix
	OnUplink bool // the address is in the uplink's own /64
	Uplink   string
	Routes   []accessBack
	Problem  string
}

func (p *mapPlan) mtu4() int {
	if p.Dom.encap {
		return p.MTU6 - 40
	}
	return p.MTU6 - 20
}

// key tells plans apart.
func (p *mapPlan) key() string { return fmt.Sprintf("%+v", *p) }

// planMAP works out what the interface does. dhcp are the containers of the last DHCPv6
// reply, nil when there were none.
func planMAP(c *Config, ic InterfaceConf, up accessUplink, dhcp []byte) (p mapPlan, from string) {
	g := ic.GRE
	m := g.mapTunnel()
	from = "configuration"
	fail := func(f string, a ...any) (mapPlan, string) { return mapPlan{Problem: fmt.Sprintf(f, a...)}, from }
	if !up.Up {
		return fail("the uplink %s is down", g.Source)
	}
	p.MTU6 = up.MTU
	if g.MTU != 0 {
		p.MTU6 = min(p.MTU6, g.MTU+up.MTU-(&mapPlan{Dom: mapDomain{encap: g.Mode == modeMAPE}, MTU6: up.MTU}).mtu4())
	}
	if p.MTU6 < 1280 {
		return fail("the MTU of %s is below 1280, the least IPv6 needs", g.Source)
	}
	var doms []mapParams
	switch {
	case m.DHCP:
		if from = "DHCPv6"; dhcp == nil {
			return fail("the DHCPv6 server on %s has not sent the mapping rules (option %d)", up.Name, mapContainer(g.Mode))
		}
		var err error
		if doms, err = parseS46Domains(mapContainer(g.Mode), dhcp); len(doms) == 0 {
			if err == nil {
				err = errors.New("no container")
			}
			return fail("the mapping rules from DHCPv6 are not usable: %v", err)
		}
	case m.Domain == 0:
		return fail("no \"tunnel map domain\" is configured")
	default:
		d := c.mapDomain(g.Mode, m.Domain)
		if d == nil {
			return fail("\"nat64 %s domain %d\" is not configured", g.Mode, m.Domain)
		}
		x, err := d.params()
		if err != nil {
			return fail("%s: %v", d.name(), err)
		}
		doms = []mapParams{x}
	}
	p.Uplink, p.Kernel = up.Name, g.mapKernelDevice(c)
	if m.Relay {
		return planMAPRelay(p, ic, up, doms[0]), from
	}
	// the customer's prefix and the most specific rule for it
	var ends []netip.Prefix
	if e, err := netip.ParsePrefix(m.EndPrefix); err == nil {
		ends = []netip.Prefix{e}
	} else {
		if up.Delegated.IsValid() {
			ends = append(ends, up.Delegated)
		}
		for _, a := range up.Addrs {
			if a.Bits() <= 64 {
				ends = append(ends, a.Masked())
			}
		}
	}
	if len(ends) == 0 {
		return fail("no prefix is delegated to %s and it has no address in a /64 yet", up.Name)
	}
	var dom *mapParams
	for _, e := range ends {
		var best *mapRule
		for i := range doms {
			for j := range doms[i].Basic {
				if r := &doms[i].Basic[j]; r.matches(e) && (best == nil || r.V6.Bits() > best.V6.Bits()) {
					best, dom = r, &doms[i]
				}
			}
		}
		if best != nil {
			p.Dom.rule, p.EndUser = *best, e
			break
		}
	}
	if dom == nil {
		return fail("no basic mapping rule fits the prefix %s", ends[0])
	}
	d := &p.Dom
	d.encap, d.dmr, d.brs = dom.Encap, dom.DMR, dom.BRs
	d.v4, d.psid, _ = d.rule.customer(p.EndUser)
	d.self = d.rule.addr(d.v4.Addr(), d.psid)
	if !m.Hub {
		d.fwd = dom.Forward
	}
	switch {
	case !p.EndUser.Contains(d.self):
		return fail("the prefix %s is longer than the mapping rule's customer prefixes, and the MAP address %s is outside it", p.EndUser, d.self)
	case !hostUnicast4(d.v4.Addr()):
		return fail("the mapping rule gives the IPv4 address %s, which no host can have", d.v4.Addr())
	case len(d.rule.ports(d.psid)) == 0:
		return fail("the mapping rule leaves no ports for port set %d", d.psid)
	case d.dmr.IsValid() && d.dmr.Contains(d.self):
		return fail("the default mapping rule %s holds the router's own address %s", d.dmr, d.self)
	case slices.Contains(d.brs, d.self):
		return fail("the border relay has the router's own address %s", d.self)
	}
	p.OnUplink = slices.ContainsFunc(up.Addrs, func(a netip.Prefix) bool { return a.Bits() < 128 && a.Contains(d.self) })
	if !p.Kernel {
		self := netip.PrefixFrom(d.self, 128)
		if d.v4.Bits() < 32 && !d.encap { // each of its addresses has its own IPv6 address
			self = netip.PrefixFrom(d.self, 64).Masked()
		}
		p.Routes = []accessBack{{VRF: ic.VRF, Prefix: self}}
	}
	return p, from
}

func planMAPRelay(p mapPlan, ic InterfaceConf, up accessUplink, dom mapParams) mapPlan {
	d := &p.Dom
	d.br, d.encap, d.dmr = true, dom.Encap, dom.DMR
	d.fwd = append(slices.Clone(dom.Basic), dom.Forward...)
	slices.SortStableFunc(d.fwd, func(a, b mapRule) int { return b.V4.Bits() - a.V4.Bits() })
	add := func(x netip.Prefix) {
		if b := (accessBack{VRF: ic.VRF, Prefix: x}); !slices.Contains(p.Routes, b) {
			p.Routes = append(p.Routes, b)
		}
	}
	for _, r := range d.fwd {
		add(r.V4)
	}
	if !d.encap {
		add(d.dmr)
		return p
	}
	d.self = dom.BRs[0]
	for _, a := range up.Addrs {
		if a.Addr() == d.self {
			return mapPlan{Problem: fmt.Sprintf("the border relay address %s is also an address of %s: it needs one of its own", d.self, up.Name)}
		}
		p.OnUplink = p.OnUplink || a.Contains(d.self)
	}
	add(netip.PrefixFrom(d.self, 128))
	return p
}

func mapContainer(mode string) uint16 {
	if mode == modeMAPE {
		return o6S46ContMAPE
	}
	return o6S46ContMAPT
}

func mapNATTable(name string) string { return "bgprouter_map_" + name }

// natScript has the connections that leave through the interface use the shared address
// and the port set. A customer with a whole IPv4 prefix needs none.
func (p *mapPlan) natScript(name string) string {
	d := &p.Dom
	if d.br || d.v4.Bits() < 32 {
		return ""
	}
	t, a := mapNATTable(name), d.v4.Addr()
	rule := fmt.Sprintf("oifname %s snat to %s", nftQuote(name), a)
	if d.rule.PSIDLen > 0 {
		var m []string
		rs := d.rule.ports(d.psid)
		for i, r := range rs {
			m = append(m, fmt.Sprintf("%d : %s . %s", i, a, r))
		}
		rule = fmt.Sprintf("oifname %s meta l4proto { tcp, udp, icmp } snat ip to numgen random mod %d map { %s }", nftQuote(name), len(rs), strings.Join(m, ", "))
	}
	// before the router's own NAT statements: the port set is not theirs to choose
	return fmt.Sprintf("%stable ip %s {\n chain postrouting {\n  type nat hook postrouting priority srcnat - 5; policy accept;\n  %s\n }\n}\n", dropTable(t), t, rule)
}

// stepMAP brings the interface to what planMAP says.
func (t *accessTunnel) stepMAP(ic InterfaceConf, up accessUplink, index int) string {
	g := ic.GRE
	var opt []byte
	if g.mapTunnel().DHCP {
		opt = t.env.option(up.Name, mapContainer(g.Mode))
	}
	p, from := planMAP(t.env.config(), ic, up, opt)
	t.st.LearnedFrom = from
	if p.Problem != "" {
		t.undoMAP()
		return p.Problem
	}
	if t.x == nil != p.Kernel { // the unit makes the other device in a moment
		t.undoMAP()
		return "the interface is about to be made again"
	}
	d := &p.Dom
	if t.curMAP == nil || t.curMAP.key() != p.key() || index != t.index {
		if err := t.applyMAP(&p, index); err != nil {
			t.undoMAP()
			return err.Error()
		}
		t.log.Info("MAP", "from", from, "prefix", p.EndUser, "address", d.self, "ipv4", d.v4, "psid", d.psid, "mtu", p.mtu4())
	}
	t.want = nil
	for _, r := range p.Routes {
		r.Index = index
		t.want = append(t.want, r)
	}
	var proxy netip.Addr
	if p.OnUplink && !p.Kernel {
		proxy = d.self
	}
	t.syncProxy(proxy, up.Name)
	s := &t.st
	s.Remote, s.MTU, s.Local, s.IPv4, s.Ports, s.Delegated = d.dmr.String(), p.mtu4(), d.self.String(), "", "", ""
	if d.encap && len(d.brs) > 0 {
		s.Remote = d.brs[0].String()
	}
	if d.br {
		if s.Remote = "the customers of " + fmt.Sprint(len(d.fwd)) + " mapping rules"; !d.encap {
			s.Local = d.dmr.String()
		}
	} else {
		s.IPv4, s.Delegated = d.v4.Addr().String(), p.EndUser.String()
		if d.v4.Bits() < 32 {
			s.IPv4 = d.v4.String()
		}
		if d.rule.PSIDLen > 0 {
			s.Ports = fmt.Sprintf("port set %d, %s", d.psid, portsText(d.rule.ports(d.psid)))
		}
	}
	switch {
	case t.x == nil:
		s.FastPath = ""
	case t.fast != nil:
		s.FastPath = "ebpf"
	default:
		s.FastPath = "none: " + t.noFast
	}
	return ""
}

func (t *accessTunnel) applyMAP(p *mapPlan, index int) error {
	d := &p.Dom
	old := t.curMAP
	if old != nil && (old.Dom.v4 != d.v4 || old.Dom.self != d.self || old.Uplink != p.Uplink || index != t.index) {
		t.undoMAP()
		old = nil
	}
	t.curMAP = p // from here on undoMAP takes back what is there
	if p.Kernel {
		if err := t.ops.ip("-6", "addr", "replace", d.self.String()+"/128", "dev", p.Uplink, "nodad", "preferred_lft", "0"); err != nil {
			return err
		}
		if err := t.ops.ip("link", "set", "dev", t.name, "mtu", fmt.Sprint(p.mtu4()), "type", "ip6tnl", "local", d.self.String(), "remote", d.brs[0].String()); err != nil {
			return err
		}
	} else {
		if err := t.ops.ip("link", "set", "dev", t.name, "mtu", fmt.Sprint(p.MTU6)); err != nil {
			return err
		}
	}
	if d.br {
		// the interface has no address, and then the kernel's reverse path filter drops what
		// has no route back through it: 192.0.0.8, the routers on the way. Customers' own
		// packets are checked against the rule before they get here
		if _, err := t.ops.sysctl("net/ipv4/conf/"+t.name+"/rp_filter", "0"); err != nil {
			t.log.Warn("the reverse path filter stays on: traceroute does not show routers inside the IPv6 network", "err", err)
		}
	}
	if !d.br && d.v4.Bits() == 32 {
		if err := t.ops.ip("addr", "replace", d.v4.Addr().String()+"/32", "dev", t.name); err != nil {
			return err
		}
	}
	var was string
	if old != nil {
		was = old.natScript(t.name)
	}
	if s := p.natScript(t.name); s != "" && s != was {
		if err := t.ops.nft(s); err != nil {
			return fmt.Errorf("NAT to the port set: %w", err)
		}
		if old != nil { // connections on ports that are not ours any more
			t.ops.flushNAT(d.v4.Addr())
		}
	}
	if t.x != nil {
		dom := *d
		dom.frags = newMapFrags()
		s := clatSnap{mtu6: p.MTU6, mapd: &dom}
		s.plat, s.own, s.own4 = d.dmr, netip.PrefixFrom(d.self, 128), d.v4.Addr()
		t.x.snap.Store(&s)
		switch {
		case d.encap:
			t.dropFast("MAP-E with several far ends encapsulates in user space")
		case d.br:
			t.dropFast("a border relay translates in user space")
		case d.v4.Bits() < 32:
			t.dropFast("a customer with an IPv4 prefix is translated in user space")
		default:
			t.loadFast(index, s)
		}
	}
	t.index = index
	return nil
}

func (t *accessTunnel) dropFast(why string) {
	if t.fast != nil {
		t.fast.close()
		t.fast = nil
	}
	t.noFast = why
}

func (t *accessTunnel) undoMAP() {
	s := &t.st
	s.Local, s.Remote, s.MTU, s.IPv4, s.Ports, s.Delegated, s.FastPath = "", "", 0, "", "", "", ""
	t.want = nil
	t.syncProxy(netip.Addr{}, "")
	p := t.curMAP
	if t.x != nil {
		t.x.snap.Store(nil)
	}
	if p == nil {
		return
	}
	t.curMAP = nil
	t.dropFast("")
	d := &p.Dom
	if p.natScript(t.name) != "" {
		if err := t.ops.nft(dropTable(mapNATTable(t.name))); err != nil {
			t.log.Warn("MAP: cleanup", "err", err)
		}
		t.ops.flushNAT(d.v4.Addr())
		_ = t.ops.ip("addr", "del", d.v4.Addr().String()+"/32", "dev", t.name)
	}
	if p.Kernel {
		_ = t.ops.ip("-6", "addr", "del", d.self.String()+"/128", "dev", p.Uplink)
	}
}

// mapReport is GET /api/nat64/map.
type mapReport struct {
	Domains    []MAPDomain    `json:"domains"`
	Inactive   []mapInactive  `json:"inactive"` // rules that lack something
	Interfaces []mapInterface `json:"interfaces"`
}

type mapInterface struct {
	Name   string       `json:"interface"`
	Mode   string       `json:"mode"`
	Domain int          `json:"domain,omitempty"` // 0: from DHCPv6
	Status accessStatus `json:"status"`
}

func mapStatus(c *Config) mapReport {
	rep := mapReport{Domains: append([]MAPDomain{}, c.MAPDomains...), Inactive: []mapInactive{}, Interfaces: []mapInterface{}}
	for i := range rep.Domains {
		rep.Inactive = append(rep.Inactive, rep.Domains[i].inactive()...)
	}
	for _, ic := range c.Interfaces {
		if ic.GRE == nil || !ic.GRE.isMAP() {
			continue
		}
		x := mapInterface{Name: ic.Name, Mode: ic.GRE.Mode, Domain: ic.GRE.mapTunnel().Domain}
		if s := accessStatusOf(ic.Name); s != nil {
			x.Status = *s
		} else {
			x.Status.Problem = "not running"
		}
		rep.Interfaces = append(rep.Interfaces, x)
	}
	return rep
}

func (r *Router) registerMAP(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/nat64/map", func(w http.ResponseWriter, _ *http.Request) { js(w, mapStatus(r.config())) })
}

// cleanAccessTables removes the nftables tables of an earlier run that crashed.
func cleanAccessTables(run l2Runner) {
	out, err := run("nft", "list", "tables", "ip")
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 3 && f[1] == "ip" && (strings.HasPrefix(f[2], mapNATTable("")) || strings.HasPrefix(f[2], guard6RDTable(""))) {
			_, _ = run("nft", "delete", "table", "ip", f[2])
		}
	}
}
