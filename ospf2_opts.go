package main

// The remaining OSPFv2 options of IOS (and FRR's ABR types), all changed in place:
//
//	router ospf 1
//	 prefix-suppression
//	 compatible rfc1583
//	 ospf abr-type cisco|ibm|standard                (FRR; default cisco)
//	 max-lsa N [THRESHOLD] [warning-only | ignore-time M] [ignore-count N] [reset-time M]
//	 redistribute maximum-prefix N [THRESHOLD] [warning-only]
//	 ttl-security all-interfaces [hops N]
//	 max-metric router-lsa [external-lsa [M]] [include-stub] [on-startup S] [summary-lsa [M]]
//	 shutdown
//	interface eth0
//	 ip ospf prefix-suppression [disable]
//	 ip ospf database-filter all out
//	 ip ospf ttl-security [disable | hops N]
//	 ip ospf shutdown
//
// Prefix suppression (RFC 6860): the networks between routers stay out of the LSAs. On a
// point-to-point link the stub link is left out; the network LSA of a broadcast network,
// which the topology needs, carries the mask 255.255.255.255, which tells the others that
// it is no prefix. So every router that may become DR needs the setting. The router-wide
// form leaves loopbacks and passive interfaces alone, and secondary addresses always stay.
//
// ABR types (RFC 3509): a cisco or ibm border router uses the summaries of other areas
// while it has no full neighbor in the backbone; an ibm one is a border router even while
// its backbone interfaces are down. Such routes are never passed on to other areas.
//
// Path preference: between routes to a border router or a forwarding address, intra-area
// ones win and then the cost decides ("compatible rfc1583", the default as on IOS). With
// "no compatible rfc1583" the rules of RFC 2328 16.4.1 hold: intra-area routes through other
// areas than the backbone win whatever they cost, and all others are equal but for the cost.

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// OSPF2Options are the router settings of this file.
type OSPF2Options struct {
	PrefixSuppression bool           `json:"prefix_suppression,omitempty"`
	NoRFC1583         bool           `json:"no_compatible_rfc1583,omitempty"`
	ABRType           string         `json:"abr_type,omitempty"` // "" (cisco), ibm or standard
	MaxLSA            *OSPFMaxLSA    `json:"max_lsa,omitempty"`
	RedistMax         *OSPFRedistMax `json:"redistribute_maximum_prefix,omitempty"`
	TTLHops           int            `json:"ttl_security_hops,omitempty"` // of every interface; 0: off
	Shutdown          bool           `json:"shutdown,omitempty"`
}

// OSPF2IfaceOpts are the interface settings of this file.
type OSPF2IfaceOpts struct {
	PrefixSuppression *bool           `json:"prefix_suppression,omitempty"` // nil: as the router says
	DatabaseFilter    bool            `json:"database_filter_all_out,omitempty"`
	TTLHops           *int            `json:"ttl_security_hops,omitempty"` // nil: as the router says; 0: disabled
	Shutdown          bool            `json:"shutdown,omitempty"`
	MultiAreas        []OSPFMultiArea `json:"multi_areas,omitempty"` // ospf_multiarea.go
}

// OSPFMaxLSA protects the router from a database that grows without bound. 0 is the
// default of each option.
type OSPFMaxLSA struct {
	Max         int  `json:"max"`
	Threshold   int  `json:"threshold,omitempty"` // percent, default 75
	WarningOnly bool `json:"warning_only,omitempty"`
	IgnoreTime  int  `json:"ignore_time,omitempty"`  // minutes, default 5
	IgnoreCount int  `json:"ignore_count,omitempty"` // default 5
	ResetTime   int  `json:"reset_time,omitempty"`   // minutes, default 10
}

// OSPFRedistMax limits the prefixes redistributed into OSPF.
type OSPFRedistMax struct {
	Max         int  `json:"max"`
	Threshold   int  `json:"threshold,omitempty"` // percent, default 75
	WarningOnly bool `json:"warning_only,omitempty"`
}

const (
	ospfABRIBM        = "ibm"
	ospfABRStandard   = "standard"
	ospfMaxMetricLSA  = 16711680 // the default metric of external-lsa and summary-lsa
	ospfLimitsMaximum = 4294967294
)

// ospfMaxLSAGrace is how long the database may exceed max-lsa before OSPF gives up.
var ospfMaxLSAGrace, ospfMaxLSAMinute = time.Minute, time.Minute

func (o *OSPF2Options) validate() error {
	switch o.ABRType {
	case "", ospfABRIBM, ospfABRStandard:
	default:
		return fmt.Errorf("ospf: abr-type must be cisco, ibm or standard")
	}
	if o.TTLHops < 0 || o.TTLHops > 254 {
		return fmt.Errorf("ospf: ttl-security hops must be 1-254")
	}
	check := func(what string, limit, pct int) error {
		if limit < 1 || limit > ospfLimitsMaximum || pct < 0 || pct > 100 {
			return fmt.Errorf("ospf: %s: the limit is 1-%d and the threshold 1-100 percent", what, uint32(ospfLimitsMaximum))
		}
		return nil
	}
	if m := o.MaxLSA; m != nil {
		if err := check("max-lsa", m.Max, m.Threshold); err != nil {
			return err
		}
		for _, v := range []int{m.IgnoreTime, m.IgnoreCount, m.ResetTime} {
			if v < 0 || v > 4294967295 {
				return fmt.Errorf("ospf: max-lsa: bad ignore-time, ignore-count or reset-time")
			}
		}
	}
	if m := o.RedistMax; m != nil {
		return check("redistribute maximum-prefix", m.Max, m.Threshold)
	}
	return nil
}

func (o *OSPF2IfaceOpts) validate(where string) error {
	if h := o.TTLHops; h != nil && (*h < 0 || *h > 254) {
		return fmt.Errorf("%s: ttl-security hops must be 1-254", where)
	}
	return o.validateMulti(where)
}

func (m *OSPFMaxMetric) validate() error {
	for _, v := range []*uint32{m.External, m.Summary} {
		if v != nil && (*v < 1 || *v > 16777215) {
			return fmt.Errorf("max-metric: external-lsa and summary-lsa metrics are 1-16777215")
		}
	}
	return nil
}

// expandNetworks is the configuration a running instance works with: network statements
// expanded, and without what does not run.
func expandNetworks(cfg *OSPFConfig, addrs []ifAddr) *OSPFConfig {
	out := expandNetworkStatements(cfg, addrs) // ospf_network.go
	off := func(ic OSPFIfaceConf) bool { return cfg.Shutdown || ic.Shutdown }
	if slices.ContainsFunc(out.Interfaces, off) {
		c := *out
		c.Interfaces = slices.DeleteFunc(slices.Clone(out.Interfaces), off)
		return &c
	}
	return out
}

// goodbye tells the neighbors of an interface that is shut down that we do not hear them
// any more, so that they need not wait for the dead interval. Caller holds o.mu.
func (o *OSPF) goodbye(i *ospfIface) {
	off := o.cfg.Shutdown || o.lim.ignoring
	for _, ic := range o.qol.user.Interfaces {
		off = off || ic.Shutdown && ic.Name == i.cfg.Name && (ic.Address == "" || ic.Address == i.cfg.Address)
	}
	if off {
		for _, x := range i.multis {
			o.sayGoodbye(x)
		}
		o.sayGoodbye(i) // igp_goodbye.go
	}
}

// ---- prefix suppression

func (o *OSPF) suppressed(i *ospfIface) bool {
	if v := i.cfg.PrefixSuppression; v != nil {
		return *v
	}
	return o.cfg.PrefixSuppression && !i.passive && !i.ifc.Loop
}

// ---- border router types and path preference

// backboneOnly reports whether a border router looks at the backbone's summaries only.
func (o *OSPF) backboneOnly() bool {
	if !o.isABR() || o.cfg.ABRType == ospfABRStandard || o.pe.on {
		return o.isABR()
	}
	if a := o.areas[0]; a != nil {
		for _, i := range a.ifaces {
			if i.hasFull() {
				return true
			}
		}
	}
	return false
}

// abrByType applies the ABR type to n areas with interfaces.
func (o *OSPF) abrByType(n int, backbone bool) bool {
	switch o.cfg.ABRType {
	case ospfABRStandard:
		return n > 1
	case ospfABRIBM: // the backbone is configured, up or not
		for _, ic := range o.cfg.Interfaces {
			area := orStr(ic.Area, o.cfg.Area)
			backbone = backbone || area == "0.0.0.0" || area == "0"
		}
	}
	return n > 1 && backbone
}

// pathClass is the preference of an intra-AS path (RFC 2328 16.4.1); lower wins.
func (o *OSPF) pathClass(kind int, area uint32) int {
	if o.cfg.NoRFC1583 && kind == routeIntra && area != 0 {
		return 0
	}
	return 1
}

// betterASBR compares two routes to an AS boundary router: positive if c is better.
func (o *OSPF) betterASBR(c, cur *areaRoute) int {
	if !o.cfg.NoRFC1583 || c.area == cur.area { // within an area intra-area routes always win (16.2)
		return c.better(cur)
	}
	return cmp.Or(o.pathClass(cur.kind, cur.area)-o.pathClass(c.kind, c.area), cmp.Compare(cur.cost, c.cost))
}

// ---- TTL security

// ttlConn is a socket that can set the TTL of what it sends and tells the TTL of the
// packet it received last. The receive loop is the only caller of LastTTL.
type ttlConn interface {
	SetTTL(ttl int) error // 0: the usual TTL
	LastTTL() int
}

// ttlHops is the number of hops allowed on an interface, 0 without TTL security.
func (o *OSPF) ttlHops(i *ospfIface) int {
	if h := i.cfg.OSPF2IfaceOpts.TTLHops; h != nil {
		return *h
	}
	return o.cfg.TTLHops
}

func (o *OSPF) applyTTL(i *ospfIface) {
	if c, ok := i.conn.(ttlConn); ok {
		ttl := 0
		if o.ttlHops(i) > 0 {
			ttl = 255
		}
		if err := c.SetTTL(ttl); err != nil {
			o.log.Warn("ttl-security", "if", i.ifc.Name, "err", err)
		}
	}
}

// ttlRefused reports whether a packet came from too far away. Virtual and sham links are
// checked, if at all, by their own setting.
func (o *OSPF) ttlRefused(i *ospfIface, ttl int) bool {
	if i.virt != nil || i.sham != nil || ttl == 0 {
		return false
	}
	h := o.ttlHops(i)
	return h > 0 && ttl < 255-h
}

// ---- limits

// ospfLimits is the state of max-lsa and redistribute maximum-prefix, guarded by OSPF.mu.
type ospfLimits struct {
	warned     bool
	over       time.Time // since when the database exceeds max-lsa
	ignoring   bool
	until      time.Time // the end of the ignore state; zero: until "clear ip ospf process"
	count      int       // times in the ignore state
	last       time.Time // when the last one ended
	redistFull bool
	redistWarn bool
}

// foreignLSAs counts the LSAs other routers originated.
func (o *OSPF) foreignLSAs() int {
	n := 0
	for k, l := range o.lsdb {
		if k.Adv != o.rid && l.Age() < maxAge {
			n++
		}
	}
	return n
}

// lsaLimitTick enforces max-lsa: a warning at the threshold, and a minute after the limit
// the router leaves OSPF for ignore-time, for good after ignore-count times. Caller holds
// o.mu.
func (o *OSPF) lsaLimitTick(now time.Time) {
	m, s := o.cfg.MaxLSA, &o.lim
	if m == nil || m.WarningOnly {
		if s.ignoring {
			o.endIgnore(now)
		}
		if m == nil {
			s.warned, s.over, s.count = false, time.Time{}, 0
			return
		}
	}
	if s.ignoring {
		if !s.until.IsZero() && now.After(s.until) {
			o.endIgnore(now)
		}
		return
	}
	if s.count > 0 && now.Sub(s.last) > time.Duration(cmp.Or(m.ResetTime, 10))*ospfMaxLSAMinute {
		s.count = 0
	}
	n := o.foreignLSAs()
	if warn := n > m.Max*cmp.Or(m.Threshold, 75)/100; warn != s.warned {
		if s.warned = warn; warn {
			o.log.Warn("max-lsa: the database reached its threshold", "lsas", n, "max", m.Max)
		}
	}
	if n <= m.Max {
		s.over = time.Time{}
		return
	}
	if s.over.IsZero() {
		s.over = now
		o.log.Error("max-lsa: more LSAs than allowed", "lsas", n, "max", m.Max, "warning_only", m.WarningOnly)
	}
	if m.WarningOnly || now.Sub(s.over) < ospfMaxLSAGrace {
		return
	}
	s.ignoring, s.over, s.warned = true, time.Time{}, false
	s.count++
	s.until = now.Add(time.Duration(cmp.Or(m.IgnoreTime, 5)) * ospfMaxLSAMinute)
	if s.count > cmp.Or(m.IgnoreCount, 5) {
		s.until = time.Time{}
	}
	o.log.Error("max-lsa: OSPF stops until the ignore time is over", "times", s.count, "for_good", s.until.IsZero())
	o.stopInterfaces()
}

func (o *OSPF) endIgnore(now time.Time) {
	o.lim.ignoring, o.lim.last = false, now
	o.log.Warn("max-lsa: OSPF starts again")
	o.pending, o.lastWatch = slices.Clone(o.cfg.Interfaces), time.Time{}
	o.dirty, o.spfDirty = true, true
}

// stopInterfaces withdraws our LSAs, leaves every interface and forgets the database.
// Caller holds o.mu.
func (o *OSPF) stopInterfaces() {
	now := time.Now()
	for k, l := range o.lsdb {
		if k.Adv == o.rid && l.Age() < maxAge {
			o.flushLSA(k, l)
			o.seqs.flushed(k, l.Seq, now)
		}
	}
	for _, i := range slices.Clone(o.ifaces) {
		if !i.virtual() {
			o.goodbye(i)
		}
		o.detach(i)
	}
	o.vlinks, o.lsdb, o.own, o.lastOrig = nil, map[lsaKey]*ospfLSA{}, map[lsaKey]*ospfLSA{}, map[lsaKey]time.Time{}
	o.xlat, o.xlatPfx = map[lsaKey]bool{}, nil
	o.dirty, o.spfDirty = true, true
}

// limitRedist applies redistribute maximum-prefix. Prefixes that are already announced
// keep their place, so a growing table never replaces what neighbors use. A default route
// does not count. Caller holds o.mu.
func (o *OSPF) limitRedist(ext map[netip.Prefix]igpExternal) map[netip.Prefix]igpExternal {
	m := o.cfg.RedistMax
	if m == nil {
		o.lim.redistFull, o.lim.redistWarn = false, false
		return ext
	}
	ps := slices.DeleteFunc(slices.Collect(maps.Keys(ext)), func(p netip.Prefix) bool { return p.Bits() == 0 })
	n := len(ps)
	full, warn := n > m.Max, n > m.Max*cmp.Or(m.Threshold, 75)/100
	if warn && !o.lim.redistWarn {
		o.log.Warn("redistribute maximum-prefix: threshold reached", "prefixes", n, "max", m.Max)
	}
	if full && !o.lim.redistFull {
		o.log.Error("redistribute maximum-prefix: limit exceeded", "prefixes", n, "max", m.Max, "warning_only", m.WarningOnly)
	}
	o.lim.redistFull, o.lim.redistWarn = full, warn
	if !full || m.WarningOnly {
		return ext
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		_, x := o.redist[a]
		_, y := o.redist[b]
		return cmp.Or(cmpBool(y, x), a.Addr().Compare(b.Addr()), a.Bits()-b.Bits())
	})
	for _, p := range ps[m.Max:] {
		delete(ext, p)
	}
	return ext
}

// ---- max-metric options

// maxed is the metric of an external or summary LSA while max-metric is in effect.
func (o *OSPF) maxed(metric uint32, v func(m *OSPFMaxMetric) *uint32) uint32 {
	if o.qol.maxMetric && o.cfg.MaxMetric != nil {
		if x := v(o.cfg.MaxMetric); x != nil {
			return *x
		}
	}
	return metric
}

func maxExternal(m *OSPFMaxMetric) *uint32 { return m.External }
func maxSummary(m *OSPFMaxMetric) *uint32  { return m.Summary }

func (m *OSPFMaxMetric) line() string {
	l := "max-metric router-lsa"
	opt := func(word string, v *uint32) {
		if v != nil {
			l += " " + word
			if *v != ospfMaxMetricLSA {
				l += fmt.Sprintf(" %d", *v)
			}
		}
	}
	opt("external-lsa", m.External)
	if m.IncludeStub {
		l += " include-stub"
	}
	if m.OnStartup > 0 {
		l += fmt.Sprintf(" on-startup %d", m.OnStartup)
	}
	opt("summary-lsa", m.Summary)
	return l
}

func maxMetricGrammar() *cliNode {
	apply := func(b *iosB, t []string) error {
		m := &OSPFMaxMetric{}
		for i := 2; i < len(t); i++ {
			metric := func() *uint32 {
				v := uint32(ospfMaxMetricLSA)
				if i+1 < len(t) && t[i+1][0] >= '0' && t[i+1][0] <= '9' {
					i++
					v = uint32(atoi(t[i]))
				}
				return &v
			}
			switch t[i] {
			case "external-lsa":
				m.External = metric()
			case "summary-lsa":
				m.Summary = metric()
			case "include-stub":
				m.IncludeStub = true
			case "on-startup":
				i++
				m.OnStartup = atoi(t[i])
			}
		}
		m.Administrative = m.OnStartup == 0
		b.ospf().MaxMetric = m
		return nil
	}
	type opt struct{ word, help, rng, val string }
	var nodes func(rest []opt) []*cliNode
	nodes = func(rest []opt) (out []*cliNode) {
		for i, o := range rest {
			next := nodes(slices.Delete(slices.Clone(rest), i, i+1))
			n := kw(o.word, o.help)
			if o.rng != "" {
				n.children = append(n.children, param(o.rng, o.val, next...).set(apply).key(2))
			}
			if o.word != "on-startup" {
				n.children = append(n.children, next...)
				n.set(apply).key(2)
			}
			out = append(out, n)
		}
		return out
	}
	return kw("max-metric", "Set maximum metric",
		kw("router-lsa", "Maximum metric in self-originated router-LSAs", nodes([]opt{
			{"external-lsa", "Override external-lsa metric with max-metric value", "<1-16777215>", "Overriding metric in external-LSAs (default 16711680)"},
			{"include-stub", "Set maximum metric for stub links in router-LSAs", "", ""},
			{"on-startup", "Set maximum metric temporarily after reboot", "<5-86400>", "Time, in seconds, router-LSAs are originated with max-metric"},
			{"summary-lsa", "Override summary-lsa metric with max-metric value", "<1-16777215>", "Overriding metric in summary-LSAs (default 16711680)"},
		})...).set(apply).key(2))
}

// ---- grammar and rendering

func (o *OSPF2IfaceOpts) lines() (out []string) {
	out = o.multiLines()
	if v := o.PrefixSuppression; v != nil && *v {
		out = append(out, "prefix-suppression")
	} else if v != nil {
		out = append(out, "prefix-suppression disable")
	}
	if o.DatabaseFilter {
		out = append(out, "database-filter all out")
	}
	switch h := o.TTLHops; {
	case h == nil:
	case *h == 0:
		out = append(out, "ttl-security disable")
	default:
		out = append(out, "ttl-security"+hopsText(*h))
	}
	if o.Shutdown {
		out = append(out, "shutdown")
	}
	return out
}

func hopsText(h int) string {
	if h == 1 {
		return ""
	}
	return fmt.Sprintf(" hops %d", h)
}

func (o *OSPF2Options) lines() (out []string) {
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	limit := func(l string, limit, pct int, warn bool) string {
		l += fmt.Sprintf(" %d", limit)
		if pct > 0 {
			l += fmt.Sprintf(" %d", pct)
		}
		if warn {
			l += " warning-only"
		}
		return l
	}
	if o.ABRType != "" {
		add("ospf abr-type %s", o.ABRType)
	}
	if o.NoRFC1583 {
		add("no compatible rfc1583")
	}
	if o.PrefixSuppression {
		add("prefix-suppression")
	}
	if o.TTLHops > 0 {
		add("ttl-security all-interfaces%s", hopsText(o.TTLHops))
	}
	if m := o.MaxLSA; m != nil {
		l := limit("max-lsa", m.Max, m.Threshold, m.WarningOnly)
		for _, x := range []struct {
			word string
			v    int
		}{{"ignore-time", m.IgnoreTime}, {"ignore-count", m.IgnoreCount}, {"reset-time", m.ResetTime}} {
			if x.v > 0 {
				l += fmt.Sprintf(" %s %d", x.word, x.v)
			}
		}
		add("%s", l)
	}
	if m := o.RedistMax; m != nil {
		add("%s", limit("redistribute maximum-prefix", m.Max, m.Threshold, m.WarningOnly))
	}
	if o.Shutdown {
		add("shutdown")
	}
	return out
}

func addOSPF2OptsGrammar(g map[string]*cliNode) {
	yes, no := true, false
	opt := func(f func(o *OSPF2Options, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(&b.ospf().OSPF2Options, t); return nil }
	}
	word := func(k int, w, help string, f func(o *OSPF2Options)) *cliNode {
		return kw(w, help).set(opt(func(o *OSPF2Options, _ []string) { f(o) })).key(k)
	}
	limit := "<1-4294967294>"

	redist := opt(func(o *OSPF2Options, t []string) {
		m := &OSPFRedistMax{Max: atoi(t[2])}
		for _, x := range t[3:] {
			if x == "warning-only" {
				m.WarningOnly = true
			} else {
				m.Threshold = atoi(x)
			}
		}
		o.RedistMax = m
	})
	warn := func(f func(b *iosB, t []string) error, k int) *cliNode {
		return kw("warning-only", "Only give a warning message when the limit is exceeded").set(f).key(k)
	}
	red := childNamed(g[modeOSPF], "redistribute")
	red.children = append(red.children, kw("maximum-prefix", "Maximum number of prefixes redistributed to protocol",
		param(limit, "Maximum number of IP prefixes redistributed to protocol",
			param("<1-100>", "Threshold value (%) at which to generate a warning msg", warn(redist, 2)).set(redist).key(2),
			warn(redist, 2)).set(redist).key(2)))

	maxLSA := opt(func(o *OSPF2Options, t []string) {
		m := &OSPFMaxLSA{Max: atoi(t[1])}
		for i := 2; i < len(t); i++ {
			switch t[i] {
			case "warning-only":
				m.WarningOnly = true
			case "ignore-time":
				i++
				m.IgnoreTime = atoi(t[i])
			case "ignore-count":
				i++
				m.IgnoreCount = atoi(t[i])
			case "reset-time":
				i++
				m.ResetTime = atoi(t[i])
			default:
				m.Threshold = atoi(t[i])
			}
		}
		o.MaxLSA = m
	})
	val := func(w, help, what string, next ...*cliNode) *cliNode {
		return kw(w, help, param(limit, what, next...).set(maxLSA).key(1))
	}
	ignore := func() []*cliNode {
		reset := func() *cliNode {
			return val("reset-time", "Time after which the ignore-count is reset", "Minutes (default 10)")
		}
		count := func() *cliNode {
			return val("ignore-count", "How often the ignore state may be entered", "Times (default 5)", reset())
		}
		return []*cliNode{warn(maxLSA, 1), val("ignore-time", "Time OSPF stays out when the limit was exceeded", "Minutes (default 5)", count(), reset()), count(), reset()}
	}

	hops := opt(func(o *OSPF2Options, t []string) {
		if o.TTLHops = 1; len(t) > 3 {
			o.TTLHops = atoi(t[3])
		}
	})
	r := g[modeOSPF]
	r.children = append(r.children, maxMetricGrammar(),
		word(1, "prefix-suppression", "Leave the prefixes between routers out of the LSAs", func(o *OSPF2Options) { o.PrefixSuppression = true }),
		word(1, "shutdown", "Stop OSPF and keep its configuration", func(o *OSPF2Options) { o.Shutdown = true }),
		kw("compatible", "OSPF router compatibility list",
			kw("rfc1583", "Compatible with RFC 1583 in the preference of paths (default)").negatable().set(func(b *iosB, t []string) error {
				b.ospf().NoRFC1583 = t[0] == "no"
				return nil
			}).key(1)),
		kw("ospf", "OSPF specific commands", kw("abr-type", "OSPF ABR type",
			word(2, "cisco", "Cisco's: uses other areas without a neighbor in the backbone (default)", func(o *OSPF2Options) { o.ABRType = "" }),
			word(2, "ibm", "IBM's: a border router even while the backbone is down", func(o *OSPF2Options) { o.ABRType = ospfABRIBM }),
			word(2, "standard", "RFC 2328", func(o *OSPF2Options) { o.ABRType = ospfABRStandard }))),
		kw("ttl-security", "TTL security check", kw("all-interfaces", "Enable TTL security on all interfaces",
			kw("hops", "Maximum number of IP hops allowed", param("<1-254>", "Maximum number of hops allowed (default 1)").set(hops).key(1))).set(hops).key(1)),
		kw("max-lsa", "Maximum number of non self-generated LSAs to accept",
			param(limit, "Maximum number of non self-generated LSAs this OSPF process can receive",
				append(ignore(), param("<1-100>", "Threshold value (%) at which to generate a warning msg", ignore()...).set(maxLSA).key(1))...).set(maxLSA).key(1)))

	ifo := func(f func(o *OSPF2IfaceOpts, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(&b.ospfIf(b.iface).OSPF2IfaceOpts, t); return nil }
	}
	ttl := ifo(func(o *OSPF2IfaceOpts, t []string) {
		h := 1
		switch {
		case len(t) > 4:
			h = atoi(t[4])
		case len(t) > 3:
			h = 0 // disable
		}
		o.TTLHops = &h
	})
	i := childNamed(childNamed(g[modeIf], "ip"), "ospf")
	i.children = append(i.children, multiAreaNode(),
		kw("prefix-suppression", "Leave the prefixes of this interface out of the LSAs",
			kw("disable", "Announce them, whatever the router configuration says").set(ifo(func(o *OSPF2IfaceOpts, _ []string) { o.PrefixSuppression = &no })).key(3)).
			set(ifo(func(o *OSPF2IfaceOpts, _ []string) { o.PrefixSuppression = &yes })).key(3),
		kw("database-filter", "Filter OSPF LSA during synchronization and flooding",
			kw("all", "Filter all LSA", kw("out", "Outgoing LSA").set(ifo(func(o *OSPF2IfaceOpts, _ []string) { o.DatabaseFilter = true })))),
		kw("ttl-security", "TTL security check",
			kw("disable", "Disable TTL security on this interface").set(ttl).key(3),
			kw("hops", "Maximum number of IP hops allowed", param("<1-254>", "Maximum number of hops allowed (default 1)").set(ttl).key(3))).set(ttl).key(3),
		kw("shutdown", "Take the interface out of OSPF and keep its configuration").set(ifo(func(o *OSPF2IfaceOpts, _ []string) { o.Shutdown = true })))
}

// ---- status

// OSPF2OptStatus is what "show ip ospf" tells about this file's settings.
type OSPF2OptStatus struct {
	Suppressed bool   `json:"prefix_suppression,omitempty"`
	RFC1583    bool   `json:"compatible_rfc1583"`
	ABRType    string `json:"abr_type,omitempty"`
	Shutdown   bool   `json:"shutdown,omitempty"`
	LSAs       int    `json:"foreign_lsas,omitempty"`
	MaxLSA     int    `json:"max_lsa,omitempty"`
	Ignoring   bool   `json:"ignoring,omitempty"` // max-lsa exceeded: OSPF is stopped
	IgnoreLeft string `json:"ignore_ends_in,omitempty"`
	Ignored    int    `json:"ignore_count,omitempty"`
	RedistMax  int    `json:"redistribute_max,omitempty"`
	RedistFull bool   `json:"redistribute_limit_reached,omitempty"`
}

func (o *OSPF) optStatus() *OSPF2OptStatus {
	c := &o.cfg.OSPF2Options
	s := &OSPF2OptStatus{Suppressed: c.PrefixSuppression, RFC1583: !c.NoRFC1583, ABRType: c.ABRType, Shutdown: c.Shutdown,
		Ignoring: o.lim.ignoring, Ignored: o.lim.count, RedistFull: o.lim.redistFull}
	if c.MaxLSA != nil {
		s.MaxLSA, s.LSAs = c.MaxLSA.Max, o.foreignLSAs()
	}
	if c.RedistMax != nil {
		s.RedistMax = c.RedistMax.Max
	}
	if o.lim.ignoring && !o.lim.until.IsZero() {
		s.IgnoreLeft = time.Until(o.lim.until).Round(time.Second).String()
	}
	return s
}

func ospf2OptLines(c *cliCtx, s *OSPF2OptStatus) {
	if s == nil {
		return
	}
	p := func(f string, a ...any) { fmt.Fprintf(c.out, " "+f+"\n", a...) }
	if s.Shutdown {
		p("The process is shut down")
	}
	if s.ABRType != "" {
		p("ABR type %s", s.ABRType)
	}
	if s.RFC1583 {
		p("RFC1583 compatibility enabled")
	} else {
		p("RFC1583 compatibility disabled")
	}
	if s.Suppressed {
		p("Prefix-suppression is enabled")
	}
	if s.MaxLSA > 0 {
		p("Maximum number of non self-generated LSA allowed %d, current %d, ignore-count %d", s.MaxLSA, s.LSAs, s.Ignored)
	}
	switch {
	case s.Ignoring && s.IgnoreLeft != "":
		p("Max-lsa exceeded: OSPF is stopped, it starts again in %s", s.IgnoreLeft)
	case s.Ignoring:
		p("Max-lsa exceeded too often: OSPF is stopped until \"clear ip ospf process\"")
	}
	if s.RedistMax > 0 {
		l := ""
		if s.RedistFull {
			l = ", exceeded"
		}
		p("Maximum limit of redistributed prefixes %d%s", s.RedistMax, l)
	}
}

// ifOptText describes an interface's settings for "show ip ospf interface".
func (o *OSPF) ifOptText(i *ospfIface) string {
	var s []string
	if o.suppressed(i) {
		s = append(s, "prefix-suppression")
	}
	if i.cfg.DatabaseFilter {
		s = append(s, "database-filter all out")
	}
	if h := o.ttlHops(i); h > 0 && !i.passive {
		s = append(s, fmt.Sprintf("ttl-security hops %d", h))
	}
	return strings.Join(s, ", ")
}
