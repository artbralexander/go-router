package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MPLS traffic engineering: IOS XE grammar and rendering.
//
//	mpls traffic-eng tunnels
//	mpls traffic-eng reoptimize timers frequency 3600
//	ip rsvp signalling refresh reduction
//	ip explicit-path name VIA-B
//	 index 10 next-address 10.0.12.2
//	interface GigabitEthernet0/0/0
//	 mpls traffic-eng tunnels
//	 mpls traffic-eng administrative-weight 20
//	 mpls traffic-eng attribute-flags 0x1
//	 mpls traffic-eng backup-path Tunnel99
//	 ip rsvp bandwidth 100000 50000
//	interface Tunnel1
//	 tunnel mode mpls traffic-eng
//	 tunnel destination 192.0.2.4
//	 tunnel mpls traffic-eng bandwidth 5000
//	 tunnel mpls traffic-eng path-option 10 dynamic
//	router ospf 1
//	 mpls traffic-eng router-id Loopback0
//	 mpls traffic-eng area 0

const modeTEPath = "cfg-ip-expl-path"

func (b *iosB) te() *TEConfig {
	if b.c.TE == nil {
		b.c.TE = &TEConfig{}
	}
	return b.c.TE
}

func (b *iosB) teIf() *TEIface {
	name, _ := ifRef(b.iface)
	t := b.te()
	if i := t.iface(name); i != nil {
		return i
	}
	t.Interfaces = append(t.Interfaces, TEIface{Name: name})
	return &t.Interfaces[len(t.Interfaces)-1]
}

func (b *iosB) teTunnel() *TETunnel {
	ic := b.ifConf(b.iface)
	if ic.GRE == nil {
		ic.GRE = &GREConfig{}
	}
	if ic.GRE.TE == nil {
		ic.GRE.TE = &TETunnel{}
	}
	return ic.GRE.TE
}

// teHex reads attribute flags and affinities, which IOS writes in hex.
func teHex(s string) (uint32, error) {
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("%q is not a value 0x0-0xFFFFFFFF", s)
	}
	return uint32(v), nil
}

func addTEGrammar(g map[string]*cliNode) {
	flag := func(word, help string, set func(b *iosB)) *cliNode {
		return kw(word, help).set(func(b *iosB, _ []string) error { set(b); return nil })
	}
	num := func(word, help string, set func(b *iosB, v int)) *cliNode {
		return param(word, help).set(func(b *iosB, t []string) error { set(b, atoi(t[len(t)-1])); return nil })
	}
	kbps := fmt.Sprintf("<1-%d>", teMaxKbps)
	child := func(n *cliNode, word string, add *cliNode) {
		if n = childNamed(n, word); n != nil {
			n.children = append(n.children, add)
		}
	}

	// ---- global
	child(g[modeGlobal], "mpls", kw("traffic-eng", "Traffic engineering",
		flag("tunnels", "Enable traffic engineering tunnels", func(b *iosB) { b.te().Tunnels = true }),
		kw("reoptimize", "Look for better paths",
			kw("timers", "When", kw("frequency", "Seconds between runs; 0 never",
				num("<0-604800>", "Seconds", func(b *iosB, v int) { b.te().Reopt = &v }))))))
	child(g[modeGlobal], "ip", kw("explicit-path", "A path given hop by hop",
		kw("name", "By name", param("WORD", "Name").enter(modeTEPath).set(func(b *iosB, t []string) error {
			b.tePath = t[3]
			if b.te().path(b.tePath) == nil {
				b.te().Paths = append(b.te().Paths, TEPath{Name: b.tePath})
			}
			return nil
		}))))
	child(g[modeGlobal], "ip", kw("rsvp", "Resource reservation protocol",
		kw("signalling", "How reservations are signalled",
			flag("hello", "Detect lost neighbors with RSVP hellos", func(b *iosB) { b.te().Hello = true }),
			kw("refresh", "Refresh of the soft state",
				flag("reduction", "Acknowledged messages and summary refresh (RFC 2961)", func(b *iosB) { b.te().Reduction = true }),
				kw("interval", "Time between refreshes", num("<1000-600000>", "Milliseconds", func(b *iosB, v int) { b.te().RefreshMS = v })),
				kw("misses", "Refreshes that may be lost before the state ends", num("<2-10>", "Number", func(b *iosB, v int) { b.te().Misses = v }))))))

	// ---- ip explicit-path
	hop := func(first int, pre ...string) []*cliNode {
		set := func(loose, exclude bool) func(b *iosB, t []string) error {
			return func(b *iosB, t []string) error {
				p := b.te().path(b.tePath)
				h := TEHop{Addr: t[len(t)-1], Loose: loose, Exclude: exclude}
				if first > 0 {
					h.Index = atoi(t[1])
				} else {
					for _, o := range p.Hops {
						h.Index = max(h.Index, o.Index)
					}
					h.Index++
				}
				p.Hops = append(slices.DeleteFunc(p.Hops, func(o TEHop) bool { return o.Index == h.Index }), h)
				return nil
			}
		}
		addr := func(loose, exclude bool) *cliNode {
			n := param("A.B.C.D", "Address of a router or of its interface").set(set(loose, exclude)).many()
			if first > 0 {
				n.key(2)
			}
			return n
		}
		return []*cliNode{
			kw("next-address", "The next router of the path",
				kw("loose", "Any path may lead to it", addr(true, false)),
				kw("strict", "It is a neighbor of the previous one (the default)", addr(false, false)),
				addr(false, false)),
			kw("exclude-address", "Avoid this router or link", addr(false, true)),
		}
	}
	g[modeTEPath] = kw("", "", append(hop(0), kw("index", "Place in the path", param("<1-65535>", "Number", hop(1)...)))...)
	modePrompt[modeTEPath] = modeTEPath

	// ---- interface
	child(g[modeIf], "mpls", kw("traffic-eng", "Traffic engineering",
		flag("tunnels", "Let tunnels use this link", func(b *iosB) { b.teIf().Tunnels = true }),
		kw("administrative-weight", "The link's metric for tunnels (default: the IGP's)", param("<0-4294967295>", "Metric").set(func(b *iosB, t []string) error {
			v := asnArg(t[3])
			b.teIf().Weight = &v
			return nil
		})),
		kw("attribute-flags", "The link's colours, which affinities match", param("0x0-0xFFFFFFFF", "Flags").set(func(b *iosB, t []string) (err error) {
			b.teIf().Flags, err = teHex(t[3])
			return err
		})),
		kw("backup-path", "Protect tunnels over this link", interfaceNameParam("The backup tunnel").set(func(b *iosB, t []string) error {
			i := b.teIf()
			if !slices.Contains(i.Backup, t[3]) {
				i.Backup = append(i.Backup, t[3])
			}
			return nil
		}).many())))
	bw := func(b *iosB, t []string) error {
		i := b.teIf()
		i.RSVP, i.Kbps, i.FlowMax = true, 0, 0
		if len(t) > 3 {
			i.Kbps = atoi(t[3])
		}
		if len(t) > 4 {
			i.FlowMax = atoi(t[4])
		}
		return nil
	}
	child(g[modeIf], "ip", kw("rsvp", "Resource reservation protocol",
		kw("bandwidth", "Bandwidth tunnels may reserve (default: 75% of the link)",
			param(kbps, "kb/s in total", param(kbps, "kb/s for one reservation").set(bw).key(3)).set(bw).key(3)).set(bw).key(3)))

	// ---- interface Tunnel
	option := func(b *iosB, t []string) error {
		o := TEPathOption{Pref: atoi(t[4])}
		if t[5] == "explicit" {
			o.Explicit = t[7]
		}
		o.Lockdown = len(t) == 7 || len(t) == 9 // the word after "dynamic", or after the path's name
		tt := b.teTunnel()
		tt.Options = append(slices.DeleteFunc(tt.Options, func(x TEPathOption) bool { return x.Pref == o.Pref }), o)
		return nil
	}
	lock := func() *cliNode {
		return kw("lockdown", "Do not move the tunnel to a better path").set(option).many().key(5)
	}
	metric := func(rel bool) func(b *iosB, v int) {
		return func(b *iosB, v int) { b.teTunnel().ARMetric = &TEAutoMetric{rel, v} }
	}
	relNode := param("RELATIVE", "What to add to the IGP metric, -10 to 10").set(func(b *iosB, t []string) error {
		last := t[len(t)-1]
		v, err := strconv.Atoi(last)
		if err != nil {
			return fmt.Errorf("%q is not a number", last)
		}
		metric(true)(b, v)
		return nil
	}).key(5)
	prio := func(b *iosB, t []string) error {
		tt := b.teTunnel()
		s := atoi(t[4])
		tt.Setup, tt.Hold = &s, nil
		if len(t) > 5 {
			if h := atoi(t[5]); h != s {
				tt.Hold = &h
			}
		}
		return nil
	}
	aff := func(b *iosB, t []string) (err error) {
		a := TEAffinity{Mask: 0xffff}
		if a.Value, err = teHex(t[4]); err == nil && len(t) > 6 {
			a.Mask, err = teHex(t[6])
		}
		b.teTunnel().Affinity = &a
		return err
	}
	tun := childNamed(g[modeIf], "tunnel")
	child(tun, "mode", kw("mpls", "MPLS", kw("traffic-eng", "A label switched path signalled with RSVP").set(func(b *iosB, _ []string) error {
		ic := b.ifConf(b.iface)
		if ic.GRE == nil {
			ic.GRE = &GREConfig{}
		}
		ic.GRE.Mode = modeMPLSTE
		return nil
	}).key(2)))
	tun.children = append(tun.children, kw("mpls", "MPLS tunnels", kw("traffic-eng", "Traffic engineering",
		kw("path-option", "A way to find the path; the lowest number that works is used", param("<1-1000>", "Preference",
			kw("dynamic", "Calculate the path", lock()).set(option).many().key(5),
			kw("explicit", "A configured path", kw("name", "Its name", param("WORD", "Name", lock()).set(option).many().key(5))))),
		kw("bandwidth", "Bandwidth to reserve", num(kbps, "kb/s", func(b *iosB, v int) { b.teTunnel().Kbps = v })),
		kw("priority", "Who gives way when bandwidth is short", param("<0-7>", "Setup priority, 0 is best",
			param("<0-7>", "Hold priority").set(prio).key(4)).set(prio).key(4)),
		kw("affinity", "Attribute flags the links must have", param("0x0-0xFFFFFFFF", "Flags",
			kw("mask", "The flags that count", param("0x0-0xFFFFFFFF", "Mask (default 0xFFFF)").set(aff).key(4))).set(aff).key(4)),
		kw("autoroute", "Use the tunnel for IGP routes",
			flag("announce", "For the tail and what lies behind it", func(b *iosB) { b.teTunnel().Autoroute = true }),
			kw("metric", "The tunnel's metric (default: the IGP metric of its tail)",
				kw("absolute", "This value", num("<1-16777215>", "Metric", metric(false)).key(5)),
				kw("relative", "The IGP metric plus this", relNode))),
		kw("path-selection", "How dynamic paths are chosen", kw("metric", "The metric that counts",
			kw("igp", "The IGP's").set(func(b *iosB, _ []string) error { b.teTunnel().Metric = "igp"; return nil }).key(5),
			kw("te", "The administrative weight (the default)").set(func(b *iosB, _ []string) error { b.teTunnel().Metric = ""; return nil }).key(5))),
		flag("record-route", "Record the path that is taken", func(b *iosB) { b.teTunnel().Record = true }),
		flag("fast-reroute", "Ask for protection against link failures", func(b *iosB) { b.teTunnel().FRR = true }))))

	// ---- router ospf, router isis
	igp := func(mode string, p func(b *iosB) **TEIGPConfig, more ...*cliNode) {
		n := kw("traffic-eng", "Traffic engineering", append(more, kw("router-id", "The address that names this router to tunnels",
			interfaceNameParam("Interface with the address (default: the router ID)").set(func(b *iosB, t []string) error {
				teIGP(p(b)).RouterID = t[3]
				return nil
			})))...)
		if m := childNamed(g[mode], "mpls"); m != nil {
			m.children = append(m.children, n)
		} else {
			g[mode].children = append(g[mode].children, kw("mpls", "MPLS", n))
		}
	}
	area := func(b *iosB, t []string) error {
		id := t[3]
		if !strings.Contains(id, ".") {
			id = u32ToAddr(asnArg(id)).String()
		}
		c := teIGP(&b.ospf().TE)
		c.Areas = append(c.Areas, id)
		return nil
	}
	igp(modeOSPF, func(b *iosB) **TEIGPConfig { return &b.ospf().TE },
		kw("area", "Advertise the links of an area",
			param("A.B.C.D", "Area").set(area).many(), param("<0-4294967295>", "Area").set(area).many()))
	level := func(n int) *cliNode {
		w := fmt.Sprintf("level-%d", n)
		return flag(w, "Advertise the links in "+w, func(b *iosB) {
			c := teIGP(&b.isis().TE)
			c.Levels = append(c.Levels, n)
		})
	}
	igp(modeISIS, func(b *iosB) **TEIGPConfig { return &b.isis().TE }, level(1), level(2))
}

func teIGP(p **TEIGPConfig) *TEIGPConfig {
	if *p == nil {
		*p = &TEIGPConfig{}
	}
	return *p
}

// renderTE writes the global lines; interfaces get theirs from teIfLines.
func renderTE(w func(int, string, ...any), sep func(), t *TEConfig) {
	if t == nil {
		return
	}
	n := 0
	line := func(f string, a ...any) { n++; w(0, f, a...) }
	if t.Tunnels {
		line("mpls traffic-eng tunnels")
	}
	if t.Reopt != nil {
		line("mpls traffic-eng reoptimize timers frequency %d", *t.Reopt)
	}
	if t.Hello {
		line("ip rsvp signalling hello")
	}
	if t.Reduction {
		line("ip rsvp signalling refresh reduction")
	}
	if t.RefreshMS != 0 {
		line("ip rsvp signalling refresh interval %d", t.RefreshMS)
	}
	if t.Misses != 0 {
		line("ip rsvp signalling refresh misses %d", t.Misses)
	}
	if n > 0 {
		sep()
	}
	for _, p := range t.Paths {
		w(0, "ip explicit-path name %s", p.Name)
		for _, h := range p.Hops {
			what := "next-address"
			switch {
			case h.Exclude:
				what = "exclude-address"
			case h.Loose:
				what = "next-address loose"
			}
			w(1, "index %d %s %s", h.Index, what, h.Addr)
		}
		sep()
	}
}

func (i TEIface) lines() []string {
	var l []string
	if i.Tunnels {
		l = append(l, "mpls traffic-eng tunnels")
	}
	if i.Weight != nil {
		l = append(l, fmt.Sprintf("mpls traffic-eng administrative-weight %d", *i.Weight))
	}
	if i.Flags != 0 {
		l = append(l, fmt.Sprintf("mpls traffic-eng attribute-flags 0x%X", i.Flags))
	}
	for _, b := range i.Backup {
		l = append(l, "mpls traffic-eng backup-path "+b)
	}
	if i.RSVP {
		s := "ip rsvp bandwidth"
		if i.Kbps != 0 {
			s += " " + strconv.Itoa(i.Kbps)
			if i.FlowMax != 0 {
				s += " " + strconv.Itoa(i.FlowMax)
			}
		}
		l = append(l, s)
	}
	return l
}

func (t *TETunnel) lines() []string {
	if t == nil {
		return nil
	}
	var l []string
	add := func(f string, a ...any) { l = append(l, "tunnel mpls traffic-eng "+fmt.Sprintf(f, a...)) }
	if t.Autoroute {
		add("autoroute announce")
	}
	if m := t.ARMetric; m != nil {
		if m.Relative {
			add("autoroute metric relative %d", m.Value)
		} else {
			add("autoroute metric absolute %d", m.Value)
		}
	}
	if t.Setup != nil {
		s, h := t.prio()
		add("priority %d %d", s, h)
	}
	if t.Kbps != 0 {
		add("bandwidth %d", t.Kbps)
	}
	if a := t.Affinity; a != nil {
		add("affinity 0x%X mask 0x%X", a.Value, a.Mask)
	}
	for _, o := range t.Options {
		s := "dynamic"
		if o.Explicit != "" {
			s = "explicit name " + o.Explicit
		}
		if o.Lockdown {
			s += " lockdown"
		}
		add("path-option %d %s", o.Pref, s)
	}
	if t.Metric != "" {
		add("path-selection metric %s", t.Metric)
	}
	if t.Record {
		add("record-route")
	}
	if t.FRR {
		add("fast-reroute")
	}
	return l
}

// teIGPLines are the lines of router ospf and router isis.
func teIGPLines(c *TEIGPConfig) []string {
	if c == nil {
		return nil
	}
	var l []string
	for _, a := range c.Areas {
		l = append(l, "mpls traffic-eng area "+a)
	}
	for _, n := range c.Levels {
		l = append(l, fmt.Sprintf("mpls traffic-eng level-%d", n))
	}
	if c.RouterID != "" {
		l = append(l, "mpls traffic-eng router-id "+c.RouterID)
	}
	return l
}
