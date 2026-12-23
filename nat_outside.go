package main

// ============================================================================
// Outside NAT, as on IOS: translating the addresses of outside hosts.
//
//	ip nat outside source static 10.0.0.5 192.168.50.5 add-route
//	ip nat outside source static network 10.0.0.0 192.168.50.0 /24
//	ip nat outside source static tcp 10.0.0.6 8080 192.168.50.6 80
//	ip nat outside source list PARTNERS pool SEEN-INSIDE
//
// The first address is the outside global one (the host's own), the second the
// outside local one, by which the inside knows the host. Together with "ip nat
// inside source" both ends can use the same addresses ("twice NAT").
//
// Order. IOS translates a packet from the outside before it routes it, and one
// to the outside after. netfilter cannot do that for both addresses: source NAT
// happens after routing for both directions. So the outside address is translated by
// an eBPF tc program on the "ip nat outside" interfaces (nat_outside_bpf.go), as
// NPTv6 is (npt.go): on ingress before everything else, on egress after everything
// else. Firewall, connection tracking, inside NAT, policy routing and the routing
// table all see the outside local address, and an inside host's packet to
// it is routed by it. The translation is stateless and applies to every packet.
//
// Dynamic translations give an outside host an address of the pool when its first
// packet arrives (nat_outside_run.go): nftables notes hosts that the access list
// permits and that have no address yet, and drops the packet.
//
// VRFs. Without "vrf", and with "vrf X" alone, the outside interface is in the
// global table; "vrf X" says that the inside hosts are in X, which decides where
// add-route puts the route. With "match-in-vrf" the outside interface is in X too.
// Statements that share outside interfaces share one set of addresses.
// ============================================================================

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// OutsideNAT is one "ip nat outside source" statement.
type OutsideNAT struct {
	// static: addresses, or prefixes of one length for "static network"
	Global string `json:"global,omitempty"`
	Local  string `json:"local,omitempty"`
	Proto  string `json:"proto,omitempty"` // tcp | udp: with the ports, only this service
	GPort  int    `json:"global_port,omitempty"`
	LPort  int    `json:"local_port,omitempty"`
	// dynamic
	List string `json:"list,omitempty"`
	Pool string `json:"pool,omitempty"`

	VRF        string `json:"vrf,omitempty"`
	MatchInVRF bool   `json:"match_in_vrf,omitempty"`
	AddRoute   bool   `json:"add_route,omitempty"`
}

// natOutRule is a static statement ready for use.
type natOutRule struct {
	ID           int // position among the statements, from 1
	OG, OL       netip.Prefix
	Proto        int // 0, 6 or 17
	GPort, LPort uint16
	VRF          string
	AddRoute     bool
}

// natOutList is a dynamic statement whose list and pool exist.
type natOutList struct {
	ID         int
	List, Pool string
	Addrs      []netip.Addr
	VRF        string
	AddRoute   bool
}

// natOutCtx is a set of outside interfaces in one table with their statements.
type natOutCtx struct {
	Table string // "" or the VRF of the interfaces
	Devs  []string
	Rules []natOutRule
	Lists []natOutList
}

// table is the table a statement's outside interfaces are in.
func (o OutsideNAT) table() string {
	if o.MatchInVRF {
		return o.VRF
	}
	return ""
}

func (o OutsideNAT) network() bool { return strings.Contains(o.Global, "/") }

// rule checks a static statement.
func (o OutsideNAT) rule(id int) (natOutRule, error) {
	r := natOutRule{ID: id, GPort: uint16(o.GPort), LPort: uint16(o.LPort), VRF: o.VRF, AddRoute: o.AddRoute}
	fail := func(why string) (natOutRule, error) {
		return r, fmt.Errorf("ip nat outside source static %s %s: %s", o.Global, o.Local, why)
	}
	parse := func(s string) (netip.Prefix, bool) {
		if a, ok := ipv4Addr(s); ok {
			return netip.PrefixFrom(a, 32), true
		}
		p, err := netip.ParsePrefix(s)
		return p, err == nil && p.Addr().Is4() && p.Bits() > 0 && p == p.Masked()
	}
	var ok1, ok2 bool
	r.OG, ok1 = parse(o.Global)
	r.OL, ok2 = parse(o.Local)
	switch {
	case !ok1 || !ok2 || r.OG.Bits() != r.OL.Bits() || o.network() != strings.Contains(o.Local, "/"):
		return fail("give two IPv4 addresses, or two networks of one length")
	case r.OG.Addr().IsUnspecified() || r.OL.Addr().IsUnspecified() || r.OG.Addr().IsMulticast() || r.OL.Addr().IsMulticast():
		return fail("not a host address")
	case o.network() && o.AddRoute:
		return fail("add-route needs a single address: write the route to the local network with \"ip route\"")
	}
	switch o.Proto {
	case "":
		if o.GPort != 0 || o.LPort != 0 {
			return fail("ports need tcp or udp")
		}
		if r.OG == r.OL {
			return fail("both addresses are the same")
		}
	case "tcp", "udp":
		if o.network() || o.GPort < 1 || o.GPort > 65535 || o.LPort < 1 || o.LPort > 65535 {
			return fail("a port translation needs two addresses and two ports")
		}
		r.Proto = map[string]int{"tcp": 6, "udp": 17}[o.Proto]
	default:
		return fail("protocol must be tcp or udp")
	}
	return r, nil
}

// natOutCtxs checks the outside statements and groups them by the interfaces they
// work on. As with the inside ones, a statement does nothing while there is no
// outside interface, or while its access list or pool does not exist.
func (f *FirewallConfig) natOutCtxs() ([]natOutCtx, error) {
	if f == nil || len(f.OutsideNAT) == 0 {
		return nil, nil
	}
	inVRF := map[string]bool{}
	for _, v := range f.natVRFs {
		for _, d := range v.outside {
			inVRF[d] = true
		}
	}
	byTable := map[string]*natOutCtx{}
	pools := map[string]bool{}
	for i, o := range f.OutsideNAT {
		if o.VRF == "" && o.MatchInVRF {
			return nil, errors.New("ip nat outside source: match-in-vrf needs vrf")
		}
		t := o.table()
		if o.VRF != "" {
			if _, err := f.natVRFOf(o.VRF); err != nil {
				return nil, fmt.Errorf("ip nat outside source: %w", err)
			}
		}
		ctx := byTable[t]
		if ctx == nil {
			ctx = &natOutCtx{Table: t}
			if t != "" {
				ctx.Devs = slices.Clone(f.natVRFs[t].outside)
			} else {
				ctx.Devs = slices.DeleteFunc(slices.Clone(f.WAN), func(d string) bool { return inVRF[d] })
			}
			slices.Sort(ctx.Devs)
			byTable[t] = ctx
		}
		if o.List == "" && o.Pool == "" {
			r, err := o.rule(i + 1)
			if err != nil {
				return nil, err
			}
			for _, q := range ctx.Rules {
				if q.Proto == r.Proto && q.OG.Bits() == r.OG.Bits() || q.OG.Bits() < 32 && r.OG.Bits() < 32 {
					if q.OG.Overlaps(r.OG) && q.GPort == r.GPort {
						return nil, fmt.Errorf("ip nat outside source static %s %s: %s is already translated", o.Global, o.Local, o.Global)
					}
					if q.OL.Overlaps(r.OL) && q.LPort == r.LPort {
						return nil, fmt.Errorf("ip nat outside source static %s %s: %s already stands for another host", o.Global, o.Local, o.Local)
					}
				}
			}
			ctx.Rules = append(ctx.Rules, r)
			continue
		}
		where := fmt.Sprintf("ip nat outside source list %s pool %s", o.List, o.Pool)
		if o.List == "" || o.Pool == "" || o.Global+o.Local+o.Proto != "" {
			return nil, errors.New(where + ": give an access list and a pool")
		}
		if pools[o.Pool] || slices.ContainsFunc(f.SourceNAT, func(s SourceNAT) bool { return s.Pool == o.Pool }) {
			return nil, errors.New(where + ": the pool is used by another statement")
		}
		pools[o.Pool] = true
		prog, err := lookupACL(f, o.List, false)
		if err == nil {
			err = checkFirewallOnly(prog, "NAT")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		k := slices.IndexFunc(f.NATPools, func(p NATPool) bool { return p.Name == o.Pool })
		if prog == nil || k < 0 {
			continue
		}
		addrs, err := poolAddrs(f.NATPools[k])
		if err != nil {
			return nil, err
		}
		for _, l := range ctx.Lists {
			if slices.ContainsFunc(l.Addrs, func(a netip.Addr) bool { return slices.Contains(addrs, a) }) {
				return nil, fmt.Errorf("%s: the pool overlaps pool %s", where, l.Pool)
			}
		}
		ctx.Lists = append(ctx.Lists, natOutList{ID: i + 1, List: o.List, Pool: o.Pool, Addrs: addrs, VRF: o.VRF, AddRoute: o.AddRoute})
	}
	var out []natOutCtx
	for _, t := range sortedKeys(byTable) {
		if ctx := byTable[t]; len(ctx.Devs) > 0 && len(ctx.Rules)+len(ctx.Lists) > 0 {
			out = append(out, *ctx)
		}
	}
	return out, nil
}

// locals are the outside local addresses, as nftables matches: one element for each
// statement, those of vrf only unless all.
func (x natOutCtx) locals(vrf string, all bool) []string {
	var out []string
	for _, r := range x.Rules {
		if all || r.VRF == vrf {
			out = append(out, nftAddrs(r.OL))
		}
	}
	for _, l := range x.Lists {
		if all || l.VRF == vrf {
			out = append(out, fmt.Sprintf("%s-%s", l.Addrs[0], l.Addrs[len(l.Addrs)-1]))
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(out)))
}

func nftAddrs(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func natOutWantSet(id int) string { return fmt.Sprintf("no%d_want", id) }

// natOutRules adds the nftables side: counters, which count connections as those of the
// inside statements do, and the chains that ask for a dynamic translation.
func (f *FirewallConfig) natOutRules(out *natRules, groups *[]string) error {
	ctxs, err := f.natOutCtxs()
	if err != nil {
		return err
	}
	var in, back, jumps []string
	for _, x := range ctxs {
		devs, err := nftIfset(x.Devs)
		if err != nil {
			return err
		}
		count := func(id int, addrs, port string) {
			in = append(in, fmt.Sprintf("iifname %s ip saddr %s%s counter comment \"outside %d in\"", devs, addrs, strings.ReplaceAll(port, "PORT", "sport"), id))
			back = append(back, fmt.Sprintf("oifname %s ip daddr %s%s counter comment \"outside %d out\"", devs, addrs, strings.ReplaceAll(port, "PORT", "dport"), id))
		}
		for _, r := range x.Rules {
			port := ""
			if r.Proto != 0 {
				port = fmt.Sprintf(" %s PORT %d", map[int]string{6: "tcp", 17: "udp"}[r.Proto], r.LPort)
			}
			count(r.ID, nftAddrs(r.OL), port)
		}
		for _, l := range x.Lists {
			count(l.ID, fmt.Sprintf("%s-%s", l.Addrs[0], l.Addrs[len(l.Addrs)-1]), "")
			prog, err := lookupACL(f, l.List, false)
			if err != nil {
				return err
			}
			name, set := fmt.Sprintf("no%d", l.ID), natOutWantSet(l.ID)
			chain := []string{fmt.Sprintf("set %s { type ipv4_addr; flags dynamic,timeout; timeout 30s; size 4096; }", set), "chain " + name + " {", "  ip saddr 0.0.0.0 return"}
			for _, a := range x.locals("", true) { // translated already
				chain = append(chain, "  ip saddr "+a+" return")
			}
			for _, e := range prog.Rules {
				for _, m := range natACLMatches(e, groups) {
					if e.Permit {
						// two rules: a full set must not let the packet through as it is
						chain = append(chain, "  "+strings.TrimSpace(m+" update @"+set+" { ip saddr }"),
							"  "+strings.TrimSpace(m+fmt.Sprintf(" counter drop comment \"outside %d want\"", l.ID)))
					} else {
						chain = append(chain, "  "+strings.TrimSpace(m+" return"))
					}
				}
			}
			out.lists = append(out.lists, strings.Join(append(chain, "}"), "\n    "))
			jumps = append(jumps, fmt.Sprintf("iifname %s jump %s", devs, name))
		}
	}
	if len(jumps) > 0 {
		out.lists = append(out.lists, "chain outside_want {\n      type filter hook prerouting priority raw; policy accept;\n      "+strings.Join(jumps, "\n      ")+"\n    }")
	}
	// before the translations, whose verdicts end the chain
	out.dnat4, out.snat4 = append(in, out.dnat4...), append(back, out.snat4...)
	return nil
}

// natOutZoneLocals are the outside local addresses that inside hosts of a VRF reach
// through an outside interface in the global table.
func (f *FirewallConfig) natOutZoneLocals(vrf string) []string {
	ctxs, _ := f.natOutCtxs() // reported by natOutRules
	for _, x := range ctxs {
		if x.Table == "" {
			return x.locals(vrf, false)
		}
	}
	return nil
}

// natOutProxy adds to the proxy ARP entries: an outside local address inside the subnet of
// an inside interface is answered for there, as on IOS. The kernel does so when the
// route to the address leaves by another interface, which it must anyway.
func natOutProxy(c *Config, add func(a netip.Addr, iface, vrf string)) {
	f := c.Firewall
	ctxs, _ := f.natOutCtxs()
	for _, x := range ctxs {
		type loc struct {
			a   netip.Addr
			vrf string
		}
		var addrs []loc
		for _, r := range x.Rules {
			if r.OL.Bits() < 24 {
				continue
			}
			for a := r.OL.Addr(); r.OL.Contains(a); a = a.Next() {
				addrs = append(addrs, loc{a, r.VRF})
			}
		}
		for _, l := range x.Lists {
			for _, a := range l.Addrs {
				addrs = append(addrs, loc{a, l.VRF})
			}
		}
		for _, ic := range c.Interfaces {
			if !slices.Contains(f.LAN, ic.Name) {
				continue
			}
			for _, s := range ic.Addresses {
				p, err := netip.ParsePrefix(s)
				if err != nil || !p.Addr().Is4() {
					continue
				}
				net := p.Masked()
				for _, l := range addrs {
					if l.vrf == c.vrfOf(ic.Name) && net.Contains(l.a) && l.a != p.Addr() && (net.Bits() > 30 || l.a != net.Addr() && l.a != lastAddr(net)) {
						add(l.a, ic.Name, l.vrf)
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------- grammar

// natOutsideGrammar is "ip nat outside" in global configuration. The options after a
// statement come in any order.
func natOutsideGrammar() *cliNode {
	options := func(o *OutsideNAT, t []string) {
		for i := 0; i < len(t); i++ {
			switch t[i] {
			case "vrf":
				i++
				o.VRF = t[i]
			case "match-in-vrf":
				o.MatchInVRF = true
			case "add-route":
				o.AddRoute = true
			}
		}
	}
	addStatic := func(b *iosB, o OutsideNAT) error {
		if _, err := o.rule(0); err != nil {
			return err
		}
		if o.MatchInVRF && o.VRF == "" {
			return errors.New("match-in-vrf needs vrf")
		}
		b.fw().OutsideNAT = append(b.fw().OutsideNAT, o)
		return nil
	}
	host := func(b *iosB, t []string) error {
		o := OutsideNAT{Global: t[5], Local: t[6]}
		options(&o, t[7:])
		return addStatic(b, o)
	}
	port := func(b *iosB, t []string) error {
		o := OutsideNAT{Proto: t[5], Global: t[6], GPort: atoi(t[7]), Local: t[8], LPort: atoi(t[9])}
		options(&o, t[10:])
		return addStatic(b, o)
	}
	network := func(b *iosB, t []string) error {
		bits := atoi(strings.TrimPrefix(t[8], "/"))
		if m, err := netip.ParseAddr(t[8]); err == nil {
			if bits = maskBits(m); ^uint32(0)<<(32-bits) != addrToU32(m) || bits == 0 {
				return fmt.Errorf("bad network mask %s", t[8])
			}
		} else if !strings.HasPrefix(t[8], "/") || bits < 1 || bits > 32 || t[8] != "/"+strconv.Itoa(bits) {
			return fmt.Errorf("bad prefix length %s: write /1 to /32, or a mask", t[8])
		}
		o := OutsideNAT{Global: fmt.Sprintf("%s/%d", t[6], bits), Local: fmt.Sprintf("%s/%d", t[7], bits)}
		options(&o, t[9:])
		return addStatic(b, o)
	}
	list := func(b *iosB, t []string) error {
		o := OutsideNAT{List: t[5], Pool: t[7]}
		options(&o, t[8:])
		if o.MatchInVRF && o.VRF == "" {
			return errors.New("match-in-vrf needs vrf")
		}
		f := b.fw()
		f.OutsideNAT = append(slices.DeleteFunc(f.OutsideNAT, func(x OutsideNAT) bool { return x.List == o.List && o.List != "" }), o)
		return nil
	}
	// withOptions makes end a complete statement that any options may follow
	withOptions := func(end *cliNode, set func(*iosB, []string) error, route bool) *cliNode {
		name := param("WORD", "VRF of the inside hosts")
		opts := []*cliNode{
			kw("vrf", "Translate for the hosts of a VRF", name),
			kw("match-in-vrf", "The outside interface is in the VRF too"),
			kw("extendable", "Accepted for IOS compatibility"),
			kw("no-alias", "Accepted for IOS compatibility"),
		}
		if route {
			opts = append(opts, kw("add-route", "Add a host route to the outside local address, by way of the outside global one"))
		}
		for _, n := range append([]*cliNode{end, name}, opts[1:]...) {
			n.children = append(n.children, opts...)
			n.set(set).many()
		}
		return end
	}
	proto := func(p string) *cliNode {
		return kw(p, strings.ToUpper(p)+" port translation",
			param("A.B.C.D", "Outside global address", param("<1-65535>", "Outside global port",
				param("A.B.C.D", "Outside local address",
					withOptions(param("<1-65535>", "Outside local port"), port, true)))))
	}
	pool := withOptions(param("WORD", "Pool name"), list, true)
	pool.key(6)
	return kw("outside", "Outside address translation",
		kw("source", "Source address translation",
			kw("list", "Translate outside hosts an access list permits",
				param("WORD", "Access list number or name", kw("pool", "Use an address pool", pool))),
			kw("static", "Fixed translation",
				proto("tcp"), proto("udp"),
				kw("network", "Translate a whole network, keeping the host part",
					param("A.B.C.D", "Outside global network", param("A.B.C.D", "Outside local network",
						withOptions(param("WORD", "Mask, or prefix length as /n"), network, false)))),
				param("A.B.C.D", "Outside global address",
					withOptions(param("A.B.C.D", "Outside local address"), host, true)))))
}

func natOutsideLine(o OutsideNAT) string {
	var s string
	switch {
	case o.List != "":
		s = fmt.Sprintf("list %s pool %s", o.List, o.Pool)
	case o.Proto != "":
		s = fmt.Sprintf("static %s %s %d %s %d", o.Proto, o.Global, o.GPort, o.Local, o.LPort)
	case o.network():
		g, bits, _ := strings.Cut(o.Global, "/")
		l, _, _ := strings.Cut(o.Local, "/")
		s = fmt.Sprintf("static network %s %s /%s", g, l, bits)
	default:
		s = fmt.Sprintf("static %s %s", o.Global, o.Local)
	}
	s += natVRFText(o.VRF)
	if o.MatchInVRF {
		s += " match-in-vrf"
	}
	if o.AddRoute {
		s += " add-route"
	}
	return "ip nat outside source " + s
}

// ---------------------------------------------------------------- show and clear

// natOutEntry is one translation in effect.
type natOutEntry struct {
	natOutRule
	Table  string
	Static bool
}

// natOutView names the outside addresses of connections. nil has no translations.
type natOutView struct{ ents []natOutEntry }

// natOutViewOf is the statements and the dynamic translations of now.
func natOutViewOf(f *FirewallConfig) *natOutView {
	ctxs, _ := f.natOutCtxs()
	if len(ctxs) == 0 {
		return nil
	}
	v := &natOutView{}
	for _, x := range ctxs {
		for _, r := range x.Rules {
			v.ents = append(v.ents, natOutEntry{r, x.Table, true})
		}
		for _, l := range x.Lists {
			for _, b := range natOut.bindings(l.Pool) {
				v.ents = append(v.ents, natOutEntry{natOutRule{ID: l.ID, OG: netip.PrefixFrom(b.og, 32), OL: netip.PrefixFrom(b.ol, 32), VRF: l.VRF}, x.Table, false})
			}
		}
	}
	// a service before its host, a host before its network, as the program looks
	slices.SortStableFunc(v.ents, func(a, b natOutEntry) int {
		rank := func(e natOutEntry) int { return e.OL.Bits()*2 + int(b2i(e.Proto != 0)) }
		return rank(b) - rank(a)
	})
	return v
}

// global is the outside global address behind an outside local one.
func (v *natOutView) global(ol netip.AddrPort, proto int) (netip.AddrPort, bool) {
	if v == nil {
		return ol, false
	}
	for _, e := range v.ents {
		if e.OL.Contains(ol.Addr()) && (e.Proto == 0 || e.Proto == proto && e.LPort == ol.Port()) {
			port := ol.Port()
			if e.Proto != 0 {
				port = e.GPort
			}
			return netip.AddrPortFrom(natOutMap(ol.Addr(), e.OL, e.OG), port), true
		}
	}
	return ol, false
}

// natOutMap moves an address from one network to another, keeping its host part.
func natOutMap(a netip.Addr, from, to netip.Prefix) netip.Addr {
	host := ^uint32(0)
	if from.Bits() > 0 {
		host = uint32(uint64(1)<<(32-from.Bits()) - 1)
	}
	return u32ToAddr(addrToU32(to.Addr())&^host | addrToU32(a)&host)
}

// natAddrsOut is natAddrs for connections that may have only their outside address
// translated, of which connection tracking knows nothing.
func (e *CTEntry) natAddrsOut(v *natOutView) (inLocal, inGlobal, outLocal, outGlobal netip.AddrPort, ok bool) {
	inLocal, inGlobal, outLocal, ok = e.natAddrs()
	if ok {
		outGlobal, _ = v.global(outLocal, e.ProtoNum)
		return
	}
	if v == nil || !e.Original.Src.Is4() {
		return
	}
	ap := func(a netip.Addr, port uint16) netip.AddrPort {
		if e.Original.ICMPType != nil {
			port = e.Original.ICMPID
		}
		return netip.AddrPortFrom(a, port)
	}
	src, dst := ap(e.Original.Src, e.Original.SPort), ap(e.Original.Dst, e.Original.DPort)
	if g, hit := v.global(dst, e.ProtoNum); hit {
		return src, src, dst, g, true
	}
	if g, hit := v.global(src, e.ProtoNum); hit {
		return dst, dst, src, g, true
	}
	return
}

// translations are the lines IOS shows for the statements and the dynamic translations.
func (v *natOutView) translations(vrf string) []NATTranslation {
	var out []NATTranslation
	if v == nil {
		return out
	}
	ents := slices.Clone(v.ents)
	slices.SortStableFunc(ents, func(a, b natOutEntry) int { return a.ID - b.ID })
	for _, e := range ents {
		if vrf != "" && e.VRF != vrf && !(vrf == "default" && e.VRF == "") {
			continue
		}
		t := NATTranslation{Proto: "---", InsideGlobal: "---", InsideLocal: "---", OutsideLocal: nftAddrs(e.OL), OutsideGlobal: nftAddrs(e.OG),
			Static: e.Static, VRF: e.VRF}
		if e.Proto != 0 {
			t.Proto = map[int]string{6: "tcp", 17: "udp"}[e.Proto]
			t.OutsideLocal += fmt.Sprintf(":%d", e.LPort)
			t.OutsideGlobal += fmt.Sprintf(":%d", e.GPort)
		}
		if !e.Static {
			t.Flags = []string{"outside"}
		}
		out = append(out, t)
	}
	return out
}

// natOutNames: the translation has the address on its outside.
func natOutNames(t NATTranslation, a netip.Addr) bool {
	for _, s := range []string{t.OutsideLocal, t.OutsideGlobal} {
		host, _, _ := strings.Cut(s, ":")
		if p, err := netip.ParsePrefix(host); err == nil && p.Contains(a) || host == a.String() {
			return true
		}
	}
	return false
}

// natOutProblems finds statements whose local addresses are not routed to the outside:
// the inside hosts' packets, and the answers to the outside host, take that route.
func natOutProblems(f *FirewallConfig, ribOf func(string) *MainRIB, index func(string) int) []string {
	ctxs, _ := f.natOutCtxs()
	var out []string
	for _, x := range ctxs {
		var devs []int
		for _, d := range x.Devs {
			if i := index(d); i != 0 {
				devs = append(devs, i)
			}
		}
		check := func(id int, a netip.Addr, vrf string) {
			m := ribOf(vrf)
			if m == nil || len(devs) == 0 {
				return
			}
			r, ok := m.Lookup(a)
			// add-route's next hop is often behind a gateway itself: follow it to the end
			gws, _ := m.Gateways(a, ribKey{})
			if len(gws) > 0 && !slices.ContainsFunc(gws, func(g PathNH) bool { return !slices.Contains(devs, g.Ifindex) }) {
				return
			}
			how := "has no route to it"
			if ok {
				how = "routes it by " + r.Prefix.String() + ", not to an outside interface"
			}
			out = append(out, fmt.Sprintf("%q: %s %s: inside hosts cannot reach %s, and answers to it are lost; add a static route by way of the outside gateway, or \"add-route\"",
				natOutsideLine(f.OutsideNAT[id-1]), vrfText(vrf), how, a))
		}
		for _, r := range x.Rules {
			a := r.OL.Addr()
			if r.OL.Bits() < 31 {
				a = a.Next()
			}
			check(r.ID, a, r.VRF)
		}
		for _, l := range x.Lists {
			if b := natOut.bindings(l.Pool); len(b) > 0 {
				check(l.ID, b[0].ol, l.VRF)
			}
		}
	}
	return out
}
