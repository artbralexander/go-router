package main

// IOS XE grammar and rendering of "router ospfv3" and the "ospfv3" interface commands
// (model and precedence: ospfv3_config.go). The commands of the router modes that "ipv6
// router ospf" has too are copies of its nodes: while one of the new blocks is read,
// b.ospf6() is a scratch OSPF6Config of that block, which finishOSPFv3 turns into the
// block's settings. IOS decides which commands belong to the process and which to an
// address family (addOSPFv3Grammar).

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	modeOSPFv3   = "config-router-ospfv3"
	modeOSPFv3AF = "config-router-ospfv3-af"
)

func init() {
	modePrompt[modeOSPFv3], modePrompt[modeOSPFv3AF] = "config-router", "config-router-af"
}

type ospfv3Block struct {
	process  int
	fam, vrf string // "" for the process itself
	cfg      OSPF6Config
	bfd      bool
}

// iosV3 is the parser's state: settings is the scratch configuration of the block being
// read, nil outside of them.
type iosV3 struct {
	blocks   []*ospfv3Block
	cur      *ospfv3Block
	settings *OSPF6Config
	redist   []ospfv3Redist // "redistribute ospfv3 N" lines, to check at the end (ospfv3_redist.go)
}

func (b *iosB) enterOSPFv3(process int, fam, vrf string) {
	i := slices.IndexFunc(b.v3.blocks, func(x *ospfv3Block) bool { return x.process == process && x.fam == fam && x.vrf == vrf })
	if i < 0 {
		i = len(b.v3.blocks)
		b.v3.blocks = append(b.v3.blocks, &ospfv3Block{process: process, fam: fam, vrf: vrf})
	}
	b.v3.cur = b.v3.blocks[i]
	b.v3.settings = &b.v3.cur.cfg
}

func (b *iosB) leaveOSPFv3(mode string) {
	switch mode {
	case modeOSPFv3:
		b.v3.cur, b.v3.settings = nil, nil
	case modeOSPFv3AF:
		b.enterOSPFv3(b.v3.cur.process, "", "")
	}
}

func (b *iosB) finishOSPFv3() {
	for _, x := range b.v3.blocks {
		o, c := b.ospfv3(), &x.cfg
		s := OSPFv3Settings{RouterID: c.RouterID, Redistribute: c.Redistribute, Areas: c.Areas, BFD: x.bfd,
			GRHelperDisable: c.GRHelperDisable, GR: c.GR, MaxMetric: c.MaxMetric, IGPOptions: c.IGPOptions, OSPF6Options: c.OSPF6Options}
		for _, i := range c.Interfaces {
			if i.Passive {
				s.Passive = append(s.Passive, i.Name)
			}
		}
		if p := o.process(x.process); x.fam == "" {
			p.OSPFv3Settings = s
		} else {
			p.family(x.fam, x.vrf).OSPFv3Settings = s
		}
	}
}

func (b *iosB) ospfv3() *OSPFv3Config {
	if b.c.OSPFv3 == nil {
		b.c.OSPFv3 = &OSPFv3Config{}
	}
	return b.c.OSPFv3
}

func dottedArea(id string) string {
	if v, err := strconv.ParseUint(id, 10, 32); err == nil {
		return u32ToAddr(uint32(v)).String()
	}
	return id
}

// cloneNodes copies grammar nodes, whose option lists can lead back to themselves.
func cloneNodes(ns []*cliNode, seen map[*cliNode]*cliNode) []*cliNode {
	var out []*cliNode
	for _, n := range ns {
		c := seen[n]
		if c == nil {
			c = new(cliNode)
			*c = *n
			seen[n] = c
			c.children = cloneNodes(n.children, seen)
		}
		out = append(out, c)
	}
	return out
}

// ospf6InstanceNode is "instance N" after "ipv6 ospf N area A".
func ospf6InstanceNode() *cliNode {
	return kw("instance", "Set the OSPF instance",
		param("<0-255>", "Instance ID; other than 0-31 is not for IPv6 according to RFC 5838").set(func(b *iosB, t []string) error {
			b.ifaceArea6(dottedArea(t[4]))
			b.ospf6If(b.iface).InstanceID = atoi(t[6])
			return nil
		}).key(4))
}

func addOSPFv3Grammar(g map[string]*cliNode) {
	router := childNamed(g[modeGlobal], "router")
	router.children = append(router.children, kw("ospfv3", "OSPFv3 with address families",
		param("<1-65535>", "Process ID").enter(modeOSPFv3).set(func(b *iosB, t []string) error {
			b.enterOSPFv3(atoi(t[2]), "", "")
			return nil
		})))

	area := func(ranges bool) *cliNode {
		n := cloneNodes([]*cliNode{childNamed(g[modeOSPF6], "area")}, map[*cliNode]*cliNode{})[0]
		for _, id := range n.children {
			id.children = slices.DeleteFunc(id.children, func(c *cliNode) bool {
				return c.word == "range" || (c.word == "sham-link" || c.word == "virtual-link") && !ranges // of one address family
			})
			if ranges {
				id.children = append(id.children, ospfv3RangeNode())
			} else { // of one address family (ios_ospf6opts.go)
				id.children = slices.DeleteFunc(id.children, func(c *cliNode) bool { return c.word == "filter-list" })
				nssa := childNamed(id, "nssa")
				nssa.children = slices.DeleteFunc(nssa.children, func(c *cliNode) bool { return c.word == "range" })
			}
			id.children = append(id.children, kw("authentication", "Authentication trailer of the interfaces of the area",
				kw("key-chain", "Use a key-chain for cryptographic authentication keys",
					param("WORD", "Name of key-chain").set(func(b *iosB, t []string) error { ospf6AreaOf(b, t[1]).AuthKeyChain = t[4]; return nil }))))
		}
		return n
	}
	copies := func(words ...string) []*cliNode {
		var out []*cliNode
		for _, w := range words {
			out = append(out, childNamed(g[modeOSPF6], w))
		}
		return cloneNodes(out, map[*cliNode]*cliNode{})
	}
	bfd := func() *cliNode {
		return kw("bfd", "BFD configuration commands",
			kw("all-interfaces", "Enable BFD on all interfaces").set(func(b *iosB, _ []string) error { b.v3.cur.bfd = true; return nil }))
	}
	common := []string{"router-id", "auto-cost", "passive-interface", "timers", "max-metric", "graceful-restart", "log-adjacency-changes", "prefix-suppression", "extended-lsa", "segment-routing", "affinity-map", "flex-algo"}
	family := func(fam string) *cliNode {
		enter := func(b *iosB, t []string) error {
			vrf := ""
			if t[len(t)-2] == "vrf" {
				vrf = t[len(t)-1]
			}
			b.enterOSPFv3(b.v3.cur.process, fam, vrf)
			return nil
		}
		vrf := func() *cliNode {
			v := param("WORD", "VRF name").enter(modeOSPFv3AF).set(enter)
			v.vrfArg = true
			return kw("vrf", "Specify parameters for a VPN Routing/Forwarding instance", v)
		}
		name := map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[fam]
		return kw(fam, name+" address family", kw("unicast", "Address family modifier", vrf()).enter(modeOSPFv3AF).set(enter), vrf()).
			enter(modeOSPFv3AF).set(enter)
	}
	g[modeOSPFv3] = kw("", "", append(copies(common...), area(false), bfd(),
		kw("address-family", "Enter address family configuration mode", family("ipv4"), family("ipv6")))...)
	g[modeOSPFv3AF] = kw("", "", append(copies(append(common, "redistribute", "default-information", "distance", "maximum-paths",
		"default-metric", "distribute-list", "fast-reroute", "microloop", "prefix-priority", "summary-prefix", "discard-route", "domain-id", "capability", "distribute")...), area(true), bfd())...)

	g[modeIf].children = append(g[modeIf].children, ospfv3IfNode())
}

// ospfv3RangeNode is "area A range": an address and mask for IPv4, a prefix for IPv6.
func ospfv3RangeNode() *cliNode {
	set := func(b *iosB, t []string) error {
		var p netip.Prefix
		var err error
		v4 := !strings.Contains(t[3], "/")
		rest := t[4:]
		if v4 {
			bits, e := maskToBits(t[4])
			if e != nil {
				return e
			}
			a, e := netip.ParseAddr(t[3])
			if e != nil {
				return e
			}
			p, rest = netip.PrefixFrom(a, bits), t[5:]
		} else if p, err = netip.ParsePrefix(t[3]); err != nil {
			return err
		}
		if v4 != (b.v3.cur.fam == "ipv4") {
			return fmt.Errorf("an %s address family takes a range as %s", b.v3.cur.fam,
				map[string]string{"ipv4": "address and mask", "ipv6": "prefix/length"}[b.v3.cur.fam])
		}
		r := OSPFRange{Prefix: p.Masked().String()}
		switch {
		case len(rest) == 1:
			r.NotAdvertise = true
		case len(rest) == 2:
			r.Cost = atoi(rest[1])
		}
		id, o := dottedArea(t[1]), b.v3.settings
		i := slices.IndexFunc(o.Areas, func(a OSPF6AreaConf) bool { return a.ID == id })
		if i < 0 {
			o.Areas = append(o.Areas, OSPF6AreaConf{ID: id})
			i = len(o.Areas) - 1
		}
		rs := slices.DeleteFunc(o.Areas[i].Ranges, func(x OSPFRange) bool { return x.Prefix == r.Prefix })
		o.Areas[i].Ranges = append(rs, r)
		return nil
	}
	opts := func(k int) []*cliNode {
		return []*cliNode{
			kw("not-advertise", "DoNotAdvertise this range").set(set).many().key(k),
			kw("cost", "User specified metric for this range",
				param("<0-16777215>", "Advertised metric for this range").set(set).many().key(k)),
		}
	}
	return kw("range", "Summarize routes matching address/mask (border routers only)",
		param("A.B.C.D", "IP address to match", param("A.B.C.D", "IP mask for address", opts(5)...).set(set).many().key(5)),
		param("X:X::X/M", "IPv6 prefix to match", opts(4)...).set(set).many().key(4))
}

// ospfv3IfNode is the interface command "ospfv3 [N [ipv4|ipv6]] ...".
func ospfv3IfNode() *cliNode {
	// The scope is read from the line itself: how many words it has is at.
	scope := func(t []string) (process int, fam string, at int) {
		at = 1
		if n, err := strconv.Atoi(t[1]); err == nil {
			process, at = n, 2
			if t[2] == "ipv4" || t[2] == "ipv6" {
				fam, at = t[2], 3
			}
		}
		return
	}
	conf := func(f func(i *OSPFv3Iface, v []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			process, fam, at := scope(t)
			f(b.ospfv3().iface(b.iface, process, fam), t[at+1:])
			return nil
		}
	}
	yes := func(v bool) *bool { return &v }
	settings := func(at int) []*cliNode {
		num := func(word, help, rng, what string, f func(i *OSPFv3Iface, n int)) *cliNode {
			return kw(word, help, param(rng, what).set(conf(func(i *OSPFv3Iface, v []string) { f(i, atoi(v[0])) })))
		}
		onOff := func(word, help, off string, f func(i *OSPFv3Iface, v *bool)) *cliNode {
			return kw(word, help,
				kw("disable", off).set(conf(func(i *OSPFv3Iface, _ []string) { f(i, yes(false)) })).key(at+1)).
				set(conf(func(i *OSPFv3Iface, _ []string) { f(i, yes(true)) })).key(at + 1)
		}
		network := func(word, help string) *cliNode {
			return kw(word, help).set(conf(func(i *OSPFv3Iface, _ []string) { i.Network = word })).key(at + 1)
		}
		return append(ospf6IfOptNodes(at, func(b *iosB, t []string) *OSPF6IfaceOpts { // ospf6_ifopts.go
			process, fam, _ := scope(t)
			return &b.ospfv3().iface(b.iface, process, fam).OSPF6IfaceOpts
		}),
			num("cost", "Interface cost", "<1-65535>", "Cost", func(i *OSPFv3Iface, n int) { i.Cost = n }),
			num("priority", "Router priority", "<0-255>", "Priority", func(i *OSPFv3Iface, n int) { i.Priority = &n }),
			num("hello-interval", "Time between HELLO packets", "<1-65535>", "Seconds", func(i *OSPFv3Iface, n int) { i.HelloInterval = n }),
			num("dead-interval", "Interval after which a neighbor is declared dead", "<1-65535>", "Seconds", func(i *OSPFv3Iface, n int) { i.DeadInterval = n }),
			kw("network", "Network type", network("broadcast", "Specify OSPFv3 broadcast multi-access network"),
				network("point-to-point", "Specify OSPFv3 point-to-point network")).with(ospf6NetworkNodes(at+1, func(v string) func(b *iosB, t []string) error {
				return conf(func(i *OSPFv3Iface, _ []string) { i.Network = v })
			})...),
			onOff("bfd", "Fast failure detection with BFD", "No BFD here, whatever \"bfd all-interfaces\" says", func(i *OSPFv3Iface, v *bool) { i.BFD = v }),
			onOff("mtu-ignore", "Ignore the MTU in DBD packets", "Check the MTU here, whatever a wider scope says", func(i *OSPFv3Iface, v *bool) { i.MTUIgnore = v }),
			kw("authentication", "Authentication trailer (RFC 7166)",
				kw("key-chain", "Use a key-chain for cryptographic authentication keys",
					param("WORD", "Name of key-chain").set(conf(func(i *OSPFv3Iface, v []string) {
						i.Auth, i.AuthNull = &OSPF6Auth{KeyChain: v[1]}, false
					})).key(at+1)),
				kw("null", "Use no authentication").set(conf(func(i *OSPFv3Iface, _ []string) { i.Auth, i.AuthNull = nil, true })).key(at+1),
				kw("key-id", "Security association id", param("<1-65535>", "Key id",
					kw("hash-algo", "Cryptographic algorithm", param("hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512", "Algorithm",
						kw("key", "Authentication key", param("WORD", "Key string").set(conf(func(i *OSPFv3Iface, v []string) {
							i.Auth, i.AuthNull = &OSPF6Auth{KeyID: atoi(v[1]), Algorithm: v[3], Key: v[5]}, false
						})).key(at+1))))))))
	}
	// "ospfv3 1 ipv4 area 0 [instance N]", and "ospfv3 1 area 0 ipv4 [instance N]"
	enable := func(b *iosB, t []string) error {
		t = orSame(ospfv3Spelling(modeIf, t), t)
		i := b.ospfv3().iface(b.iface, atoi(t[1]), t[2])
		i.Area, i.InstanceID = dottedArea(t[4]), nil
		if len(t) > 6 {
			n := atoi(t[6])
			i.InstanceID = &n
		}
		return nil
	}
	instance := func(rng string) *cliNode {
		return kw("instance", "Set the OSPFv3 instance", param(rng, "Instance ID").set(enable).key(4))
	}
	ranges := map[string]string{"ipv4": "<64-95>", "ipv6": "<0-31>"}
	area := func(next func() []*cliNode, done bool) *cliNode {
		a, n := param("A.B.C.D", "OSPF area ID in IP address format", next()...), param("<0-4294967295>", "OSPF area ID as a decimal value", next()...)
		if done {
			a.set(enable).key(4)
			n.set(enable).key(4)
		}
		return kw("area", "Set the OSPFv3 area ID", a, n)
	}
	fam := func(f, help string) *cliNode {
		return kw(f, help, append(settings(3), area(func() []*cliNode { return []*cliNode{instance(ranges[f])} }, true))...)
	}
	return kw("ospfv3", "OSPFv3 interface commands", append(settings(1),
		param("<1-65535>", "Process ID", append(settings(2), fam("ipv4", "IPv4 address family"), fam("ipv6", "IPv6 address family"),
			area(func() []*cliNode {
				return []*cliNode{kw("ipv4", "IPv4 address family", instance(ranges["ipv4"])).set(enable), kw("ipv6", "IPv6 address family", instance(ranges["ipv6"])).set(enable)}
			}, false))...))...)
}

func orSame(t, or []string) []string {
	if t == nil {
		return or
	}
	return t
}

// ospfv3Spelling gives the form of a line the router shows for another one IOS takes too:
// "ospfv3 1 area 0 ipv4" is "ospfv3 1 ipv4 area 0", and "address-family ipv4" has its
// "unicast" written out; "redistribute ospfv3 1" is "redistribute ospf6". Nil when there is nothing to change.
func ospfv3Spelling(mode string, t []string) []string {
	switch {
	case len(t) >= 2 && t[0] == "redistribute" && t[1] == "ospfv3": // ospfv3_redist.go
		return asRedistOSPF6(t)
	case mode == modeIf && len(t) >= 5 && t[0] == "ospfv3" && t[2] == "area":
		return append([]string{t[0], t[1], t[4], "area", t[3]}, t[5:]...)
	case mode == modeOSPFv3 && len(t) >= 2 && t[0] == "address-family" && !slices.Contains(t, "unicast"):
		return append([]string{t[0], t[1], "unicast"}, t[2:]...)
	}
	return nil
}

// negateOSPFv3Family takes the interfaces out of an address family that "no
// address-family" removed: "ospfv3 1 ipv4 area 0" would create it again.
func (s *cfgSession) negateOSPFv3Family(canon []string) {
	if len(canon) < 2 || len(s.stack) == 0 {
		return
	}
	process := strings.Fields(s.stack[len(s.stack)-1].text)[2]
	vrf := ""
	if len(canon) > 3 && canon[len(canon)-2] == "vrf" {
		vrf = canon[len(canon)-1]
	}
	for _, l := range s.tree {
		if !strings.HasPrefix(l.text, "interface ") {
			continue
		}
		in := ""
		for _, c := range l.children {
			if v, ok := strings.CutPrefix(c.text, "vrf forwarding "); ok {
				in = v
			}
		}
		if in == vrf {
			l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool { return tokensHavePrefix(c.text, []string{"ospfv3", process, canon[1]}) })
		}
	}
}

// ---- rendering

func (c *Config) ospfv3Ifaces() []OSPFv3Iface {
	if c.OSPFv3 == nil {
		return nil
	}
	return c.OSPFv3.Interfaces
}

func (i OSPFv3Iface) lines() (out []string) {
	add := func(f string, a ...any) { out = append(out, i.scope()+" "+fmt.Sprintf(f, a...)) }
	if i.Area != "" {
		if i.InstanceID != nil {
			add("area %s instance %d", i.Area, *i.InstanceID)
		} else {
			add("area %s", i.Area)
		}
	}
	onOff := func(word string, v *bool) {
		switch {
		case v == nil:
		case *v:
			add("%s", word)
		default:
			add("%s disable", word)
		}
	}
	if i.Network != "" {
		add("network %s", i.Network)
	}
	if i.Cost != 0 {
		add("cost %d", i.Cost)
	}
	if i.Priority != nil {
		add("priority %d", *i.Priority)
	}
	if i.HelloInterval != 0 {
		add("hello-interval %d", i.HelloInterval)
	}
	if i.DeadInterval != 0 {
		add("dead-interval %d", i.DeadInterval)
	}
	onOff("bfd", i.BFD)
	onOff("mtu-ignore", i.MTUIgnore)
	for _, l := range i.OSPF6IfaceOpts.lines() { // ospf6_ifopts.go
		add("%s", l)
	}
	out = append(out, i.FlexAlgoIface.lines(i.scope())...) // flexalgo_config.go
	switch a := i.Auth; {
	case i.AuthNull:
		add("authentication null")
	case a != nil && a.KeyChain != "":
		add("authentication key-chain %s", a.KeyChain)
	case a != nil:
		add("authentication key-id %d hash-algo %s key %s", a.KeyID, a.Algorithm, a.Key)
	}
	return out
}

func renderOSPFv3(w func(depth int, f string, a ...any), sep func(), o *OSPFv3Config) {
	if o == nil {
		return
	}
	for _, p := range o.Processes {
		w(0, "router ospfv3 %d", p.Process)
		renderOSPFv3Settings(w, &p.OSPFv3Settings)
		for _, a := range p.AddressFamilies {
			l := "address-family " + a.Family + " unicast"
			if a.VRF != "" {
				l += " vrf " + a.VRF
			}
			w(1, "%s", l)
			renderOSPFv3Settings(func(d int, f string, x ...any) { w(d+1, f, x...) }, &a.OSPFv3Settings)
			w(1, "exit-address-family")
		}
		sep()
	}
}

func renderOSPFv3Settings(w func(depth int, f string, a ...any), s *OSPFv3Settings) {
	if s.RouterID != "" {
		w(1, "router-id %s", s.RouterID)
	}
	if s.GRHelperDisable {
		w(1, "graceful-restart helper disable")
	}
	renderIGPGR(w, "graceful-restart", s.GR)
	if s.BFD {
		w(1, "bfd all-interfaces")
	}
	for _, i := range s.Passive {
		w(1, "passive-interface %s", i)
	}
	renderIGPOptions(w, &s.IGPOptions)
	renderOSPFRedistOpts(w, "ospf6", &s.IGPOptions)
	renderOSPF6Options(w, &s.OSPF6Options)
	renderMaxMetric(w, s.MaxMetric)
	for _, r := range s.Redistribute {
		w(1, "%s", igpRedistLine(r, s.RedistOptions[r]))
	}
	renderAreas6(w, s.Areas)
}

func renderAreas6(w func(depth int, f string, a ...any), areas []OSPF6AreaConf) {
	for _, a := range areas {
		var lines []string
		switch a.Type {
		case "stub":
			lines = []string{"stub"}
			if a.NoSummary {
				lines[0] += " no-summary"
			}
		case "nssa":
			lines = nssaLines(a.NoSummary, a.DefaultOriginate, a.NSSA, true) // ospf_areaopts.go
		}
		for _, l := range append(lines, ospf6AreaOptLines(a)...) {
			w(1, "area %s %s", a.ID, l)
		}
		if a.DefaultCost > 0 {
			w(1, "area %s default-cost %d", a.ID, a.DefaultCost)
		}
		for _, l := range append(vlink6Texts(a), shamLineTexts(a.ID, a.ShamLinks)...) { // ospf6_vlink.go, ospf_sham.go
			w(1, "%s", l)
		}
		for _, r := range a.Ranges {
			l := "area " + a.ID + " range " + r.Prefix
			if p, err := netip.ParsePrefix(r.Prefix); err == nil && p.Addr().Is4() {
				l = "area " + a.ID + " range " + p.Addr().String() + " " + maskString(p.Bits())
			}
			if r.NotAdvertise {
				l += " not-advertise"
			} else if r.Cost > 0 {
				l += fmt.Sprintf(" cost %d", r.Cost)
			}
			w(1, "%s", l)
		}
	}
}
