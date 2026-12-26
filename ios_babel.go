package main

import (
	"fmt"
	"slices"
	"strconv"
)

// Grammar and rendering of Babel (babel_config.go). Cisco has no Babel: the router mode
// follows "router eigrp" and the interface commands those of the other protocols.

const modeBabel = "config-router-babel"

func (b *iosB) babel() *BabelConfig {
	at := &b.c.Babel
	if b.babelVRF != "" {
		at = &b.curVRFNamed(b.babelVRF).Babel
	}
	if *at == nil {
		*at = &BabelConfig{}
	}
	return *at
}

func (b *iosB) babelIf() *BabelIface {
	l := &b.c.BabelIfaces
	i := slices.IndexFunc(*l, func(x BabelIface) bool { return x.Name == b.iface })
	if i < 0 {
		*l = append(*l, BabelIface{Name: b.iface})
		i = len(*l) - 1
	}
	return &(*l)[i]
}

func addBabelGrammar(g map[string]*cliNode) {
	modePrompt[modeBabel] = "config-router"
	enter := func(b *iosB, t []string) error { b.babelVRF = tokenVRF(t); b.babel(); return nil }
	childNamed(g[modeGlobal], "router").with(kw("babel", "Babel routing protocol (RFC 8966)",
		kw("vrf", "Settings of the instance in a VRF", param("WORD", "VRF name").enter(modeBabel).set(enter))).enter(modeBabel).set(enter))

	conf := (*iosB).babel
	metric := "<0-65534>"
	red := kw("redistribute", "Redistribute information from another routing protocol")
	for _, proto := range redistProtos {
		if proto == "babel" {
			continue
		}
		f := func(b *iosB, t []string) error {
			m, _, rm, _, err := parseIGPOptions(t[2:])
			if err != nil {
				return err
			}
			c := conf(b)
			c.Redistribute = appendUnique(c.Redistribute, proto)
			delete(c.RedistOptions, proto)
			if m != nil || rm != "" {
				if c.RedistOptions == nil {
					c.RedistOptions = map[string]IGPRedist{}
				}
				c.RedistOptions[proto] = IGPRedist{Metric: m, RouteMap: rm}
			}
			return nil
		}
		val := param(metric, "Metric").set(f).key(2)
		name := param("WORD", "Pointer to route-map entries").set(f).key(2)
		opts := []*cliNode{kw("metric", "Metric for redistributed routes", val), kw("route-map", "Route map reference", name)}
		val.with(opts...)
		name.with(opts...)
		red.with(kw(proto, "Redistribute "+proto+" routes", opts...).set(f).key(2))
	}
	defInfo := func(b *iosB, t []string) error {
		m, _, rm, always, err := parseIGPOptions(t[2:])
		if err != nil {
			return err
		}
		conf(b).DefaultInfo = &IGPDefaultInfo{Always: always, Metric: m, RouteMap: rm}
		return nil
	}
	val := param(metric, "Metric").set(defInfo).key(2)
	name := param("WORD", "Pointer to route-map entries").set(defInfo).key(2)
	always := kw("always", "Always advertise a default route").set(defInfo).key(2)
	opts := []*cliNode{always, kw("metric", "Default route metric", val), kw("route-map", "Route map reference", name)}
	val.with(opts...)
	name.with(opts...)
	always.with(opts[1:]...)

	var dirs []*cliNode
	filter := func(b *iosB, t []string) error {
		f := BabelFilter{Prefix: t[2], Out: t[3] == "out"}
		if len(t) > 4 {
			f.Interface = t[4]
		}
		if c := conf(b); !slices.Contains(c.Filters, f) {
			c.Filters = append(c.Filters, f)
		}
		return nil
	}
	for _, d := range [][2]string{{"in", "incoming"}, {"out", "outgoing"}} {
		dirs = append(dirs, kw(d[0], "Filter "+d[1]+" routing updates", interfaceParam("Interface name").set(filter).many()).set(filter).many())
	}

	g[modeBabel] = kw("", "",
		kw("router-id", "Router ID of the Babel instance (the default is a new one at every start)",
			param("WORD", "Eight octets, as 02:00:00:00:00:00:00:01").set(func(b *iosB, t []string) error {
				id, err := parseBabelID(t[1])
				conf(b).RouterID = id.String()
				return err
			})),
		red,
		kw("default-metric", "Set metric of redistributed routes",
			param("<1-65534>", "Default metric").set(func(b *iosB, t []string) error { conf(b).DefaultMetric = atoi(t[1]); return nil })),
		kw("default-information", "Control distribution of default information",
			kw("originate", "Distribute a default route", opts...).set(defInfo).key(2)),
		kw("distance", "Define an administrative distance",
			param("<1-255>", "Administrative distance").set(func(b *iosB, t []string) error { conf(b).Distance = atoi(t[1]); return nil })),
		kw("passive-interface", "Advertise an interface's networks, but do not run the protocol on it",
			interfaceParam("Interface name").negatable().many().set(func(b *iosB, t []string) error {
				c := conf(b)
				if t[0] == "no" {
					c.NonPassive = appendUnique(c.NonPassive, t[2])
					return nil
				}
				c.NonPassive = slices.DeleteFunc(c.NonPassive, func(s string) bool { return s == t[1] })
				c.Passive = appendUnique(c.Passive, t[1])
				return nil
			}),
			kw("default", "All interfaces").set(func(b *iosB, _ []string) error { conf(b).PassiveDefault = true; return nil })),
		kw("distribute-list", "Filter networks in routing updates",
			kw("prefix", "Filter by a prefix list", param("WORD", "Name of an IPv4 or IPv6 prefix list", dirs...))),
		kw("bfd", "BFD configuration commands",
			kw("all-interfaces", "Enable BFD on all interfaces").set(func(b *iosB, _ []string) error { conf(b).BFD = true; return nil })))

	// ---- interface
	set := func(f func(i *BabelIface, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.babelIf(), t); return nil }
	}
	link := kw("link-type", "Kind of link: how its cost is computed")
	for _, l := range [][2]string{{babelWired, "Wired: usable or not (the default)"}, {babelWireless, "Wireless: the cost follows the loss (ETX)"},
		{babelTunnel, "Tunnel: the cost follows the round-trip time"}} {
		link.with(kw(l[0], l[1]).set(set(func(i *BabelIface, t []string) { i.LinkType = t[2] })).key(2))
	}
	rtt := set(func(i *BabelIface, t []string) {
		r := &BabelRTTCost{Penalty: atoi(t[2])}
		for k := 3; k+1 < len(t); k += 2 {
			if t[k] == "min" {
				r.Min = atoi(t[k+1])
			} else {
				r.Max = atoi(t[k+1])
			}
		}
		i.RTT = r
	})
	auth := kw("authentication", "Authentication (RFC 8967)",
		kw("mode", "Algorithm",
			kw(babelHMACSHA256, "HMAC-SHA-256 (the default)").set(set(func(i *BabelIface, t []string) { i.AuthMode = t[3] })).key(3),
			kw(babelBLAKE2s, "Keyed BLAKE2s, 128 bits").set(set(func(i *BabelIface, t []string) { i.AuthMode = t[3] })).key(3)),
		kw("key-chain", "Keys", param("WORD", "Name of a key chain").set(set(func(i *BabelIface, t []string) { i.KeyChain = t[3] }))),
		kw("accept-unauthenticated", "Accept packets without authentication too, while the neighbors change over").
			set(set(func(i *BabelIface, _ []string) { i.AuthOptional = true })))
	g[modeIf].with(kw("babel", "Babel commands",
		kw("enable", "Run Babel on this interface").set(set(func(i *BabelIface, _ []string) { i.Enable = true })),
		link,
		kw("cost", "Cost of receiving from this link", param("<1-65534>", "Cost (96; 256 for wireless)").set(set(func(i *BabelIface, t []string) { i.Cost = atoi(t[2]) }))),
		kw("hello-interval", "Time between Hellos",
			param("<1-200>", "Seconds (4)").set(set(func(i *BabelIface, t []string) { i.HelloInterval = atoi(t[2]) * 1000 })).key(2),
			kw("msec", "In milliseconds", param("<50-200000>", "Milliseconds").set(set(func(i *BabelIface, t []string) { i.HelloInterval = atoi(t[3]) })).key(2))),
		kw("update-interval", "Time between full updates", param("<1-600>", "Seconds (4 times the Hello interval)").
			set(set(func(i *BabelIface, t []string) { i.UpdateInterval = atoi(t[2]) }))),
		kw("split-horizon", "Do not advertise routes where they were learned (the default, except on wireless links)").negatable().
			set(set(func(i *BabelIface, t []string) { on := t[0] != "no"; i.SplitHorizon = &on })),
		kw("rtt-cost", "Cost of a slow link, added by round-trip time (RFC 9616)",
			param("<0-65534>", "Cost at the maximum time; 0: none",
				kw("min", "Up to this round-trip time nothing is added", param("<1-60000>", "Milliseconds (10)",
					kw("max", "From this round-trip time the whole penalty", param("<1-60000>", "Milliseconds (120)").set(rtt).key(2))).set(rtt).key(2)),
				kw("max", "From this round-trip time the whole penalty", param("<1-60000>", "Milliseconds (120)").set(rtt).key(2))).set(rtt).key(2)),
		auth,
		kw("bfd", "Bidirectional Forwarding Detection",
			kw("disable", "Not on this interface, in spite of \"bfd all-interfaces\"").set(set(func(i *BabelIface, _ []string) { i.BFD = "disable" })).key(2),
		).set(set(func(i *BabelIface, _ []string) { i.BFD = "enable" })).key(2)))
}

// ---- rendering

func babelLines(r *BabelConfig) []string {
	var out []string
	w := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if r.RouterID != "" {
		w("router-id %s", r.RouterID)
	}
	if r.PassiveDefault {
		w("passive-interface default")
	}
	for _, n := range r.Passive {
		w("passive-interface %s", n)
	}
	for _, n := range r.NonPassive {
		w("no passive-interface %s", n)
	}
	for _, p := range r.Redistribute {
		w("%s", igpRedistLine(p, r.RedistOptions[p]))
	}
	if d := r.DefaultInfo; d != nil {
		l := "default-information originate"
		if d.Always {
			l += " always"
		}
		w("%s%s", l, renderIGPOptionWords(d.Metric, 0, d.RouteMap))
	}
	if r.DefaultMetric != 0 {
		w("default-metric %d", r.DefaultMetric)
	}
	if r.Distance != 0 {
		w("distance %d", r.Distance)
	}
	for _, f := range r.Filters {
		l := "distribute-list prefix " + f.Prefix + " in"
		if f.Out {
			l = "distribute-list prefix " + f.Prefix + " out"
		}
		if f.Interface != "" {
			l += " " + f.Interface
		}
		w("%s", l)
	}
	if r.BFD {
		w("bfd all-interfaces")
	}
	return out
}

func renderBabel(c *Config, w func(depth int, f string, a ...any), sep func()) {
	one := func(r *BabelConfig, vrf string) {
		if r == nil {
			return
		}
		if vrf != "" {
			vrf = " vrf " + vrf
		}
		w(0, "router babel%s", vrf)
		for _, l := range babelLines(r) {
			w(1, "%s", l)
		}
		sep()
	}
	one(c.Babel, "")
	for _, v := range c.VRFs {
		one(v.Babel, v.Name)
	}
}

func babelIfaceLines(i *BabelIface) []string {
	var out []string
	w := func(s string) { out = append(out, "babel "+s) }
	if i.Enable {
		w("enable")
	}
	if i.LinkType != "" {
		w("link-type " + i.LinkType)
	}
	if i.Cost != 0 {
		w("cost " + strconv.Itoa(i.Cost))
	}
	if h := i.HelloInterval; h%1000 != 0 {
		w("hello-interval msec " + strconv.Itoa(h))
	} else if h != 0 {
		w("hello-interval " + strconv.Itoa(h/1000))
	}
	if i.UpdateInterval != 0 {
		w("update-interval " + strconv.Itoa(i.UpdateInterval))
	}
	if s := i.SplitHorizon; s != nil && *s {
		w("split-horizon")
	} else if s != nil {
		out = append(out, "no babel split-horizon")
	}
	if r := i.RTT; r != nil {
		l := "rtt-cost " + strconv.Itoa(r.Penalty)
		if r.Min != 0 {
			l += " min " + strconv.Itoa(r.Min)
		}
		if r.Max != 0 {
			l += " max " + strconv.Itoa(r.Max)
		}
		w(l)
	}
	if i.AuthMode != "" {
		w("authentication mode " + i.AuthMode)
	}
	if i.KeyChain != "" {
		w("authentication key-chain " + i.KeyChain)
	}
	if i.AuthOptional {
		w("authentication accept-unauthenticated")
	}
	switch i.BFD {
	case "enable":
		w("bfd")
	case "disable":
		w("bfd disable")
	}
	return out
}
