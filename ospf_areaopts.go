package main

// OSPFv2 area settings that change on a running instance, and their grammar:
//
//	router ospf 1
//	 area 1 range 10.1.0.0 255.255.0.0 [advertise | not-advertise | cost N | substitute P]
//	 area 1 authentication [message-digest]
//	 area 1 nssa [no-summary] [no-redistribution] [no-default-information]
//	             [default-information-originate [metric N] [metric-type 1|2]]
//	 area 1 nssa translate type7 always | never | suppress-fa
//	 area 1 nssa range 203.0.113.0/24 [not-advertise | cost N]
//	 area 1 virtual-link 192.0.2.1 [hello-interval S] [dead-interval S] [retransmit-interval S]
//	             [transmit-delay S] [authentication [message-digest | null]]
//	             [authentication-key KEY] [message-digest-key ID md5 KEY]
//
// Only the area type (normal, stub, NSSA) is part of what neighbors must agree on in
// every hello; everything else here is applied in place (applyAreas).

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

// OSPFNSSAConf holds the options of an NSSA.
type OSPFNSSAConf struct {
	// Translate is "" (the reachable border router with the highest router ID
	// translates), "always" or "never".
	Translate string `json:"translate,omitempty"`
	// SuppressFA translates with the forwarding address 0.0.0.0.
	SuppressFA bool `json:"suppress_fa,omitempty"`
	// NoRedistribution keeps this border router's own externals out of the NSSA.
	NoRedistribution bool `json:"no_redistribution,omitempty"`
	// NoDefault: do not inject the type 7 default a border router sends into a plain NSSA.
	NoDefault bool `json:"no_default,omitempty"`
	// DefaultMetric and DefaultMetricType belong to the type 7 default route
	// (0: the area's default-cost, and type 1).
	DefaultMetric     int `json:"default_metric,omitempty"`
	DefaultMetricType int `json:"default_metric_type,omitempty"`
	// Ranges summarize the type 7 LSAs this router translates.
	Ranges []OSPFRange `json:"ranges,omitempty"`
}

// OSPFVLinkConf holds the options of one virtual link; 0 inherits.
type OSPFVLinkConf struct {
	HelloInterval      int       `json:"hello_interval,omitempty"`
	DeadInterval       int       `json:"dead_interval,omitempty"`
	RetransmitInterval int       `json:"retransmit_interval,omitempty"`
	TransmitDelay      int       `json:"transmit_delay,omitempty"`
	Auth               *OSPFAuth `json:"auth,omitempty"`
}

func (a *OSPFAreaConf) validateOptions() error {
	where := "ospf area " + a.ID
	switch a.Authentication {
	case "", "simple", "md5":
	default:
		return fmt.Errorf("%s: authentication must be simple or md5", where)
	}
	if n := a.NSSA; n != nil {
		if a.Type != "nssa" {
			return fmt.Errorf("%s: nssa options need \"area %s nssa\"", where, a.ID)
		}
		if n.Translate != "" && n.Translate != "always" && n.Translate != "never" {
			return fmt.Errorf("%s: nssa translate type7 must be always or never", where)
		}
		if n.DefaultMetric < 0 || n.DefaultMetric > 16777214 {
			return fmt.Errorf("%s: default-information-originate metric must be 0-16777214", where)
		}
		if err := checkMetricType(n.DefaultMetricType); err != nil {
			return fmt.Errorf("%s: default-information-originate: %w", where, err)
		}
		for _, r := range n.Ranges {
			if p, err := netip.ParsePrefix(r.Prefix); err != nil || !p.Addr().Is4() || p.Bits() == 0 || r.Substitute != "" {
				return fmt.Errorf("%s: bad nssa range %q", where, r.Prefix)
			}
		}
	}
	for _, r := range a.Ranges {
		if r.Substitute == "" {
			continue
		}
		if p, err := netip.ParsePrefix(r.Substitute); err != nil || !p.Addr().Is4() || p.Masked() != p {
			return fmt.Errorf("%s: range %s: bad substitute prefix %q", where, r.Prefix, r.Substitute)
		}
	}
	for peer, v := range a.VirtualLinkOptions {
		w := where + " virtual-link " + peer
		if !slices.Contains(a.VirtualLinks, peer) {
			return fmt.Errorf("%s: options for a virtual link that is not configured", w)
		}
		if err := v.validate(w); err != nil {
			return err
		}
	}
	return nil
}

// validate checks the options of a virtual link or sham link.
func (v *OSPFVLinkConf) validate(w string) error {
	if err := v.Auth.validate(w); err != nil {
		return err
	}
	for _, x := range []int{v.HelloInterval, v.DeadInterval, v.RetransmitInterval, v.TransmitDelay} {
		if x < 0 || x > 65535 {
			return fmt.Errorf("%s: timers are 1-65535 seconds", w)
		}
	}
	if v.DeadInterval > 0 && v.HelloInterval > 0 && v.DeadInterval <= v.HelloInterval {
		return fmt.Errorf("%s: dead interval must exceed the hello interval", w)
	}
	return nil
}

// ospfAreasFixed is the part of the area configuration a running instance cannot change:
// the area types.
func ospfAreasFixed(as []OSPFAreaConf) map[string]string {
	out := map[string]string{}
	for _, a := range as {
		if a.Type != "" {
			out[a.ID] = a.Type
		}
	}
	return out
}

func toAreaRanges(rs []OSPFRange) (out []areaRange) {
	for _, r := range rs {
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil {
			continue
		}
		ar := areaRange{pfx: p.Masked(), noAdv: r.NotAdvertise, cost: uint32(r.Cost)}
		ar.sub, _ = netip.ParsePrefix(r.Substitute)
		out = append(out, ar)
	}
	return out
}

// applyAreas copies the area settings of cfg to the running areas. Caller holds o.mu.
func (o *OSPF) applyAreas(cfg *OSPFConfig) {
	for _, a := range o.areas {
		*a = ospfArea{id: a.id, defCost: 1, ifaces: a.ifaces, tree: a.tree}
	}
	o.vlConf, o.vlOpts = nil, map[vlKey]OSPFVLinkConf{}
	for _, ac := range cfg.Areas {
		id, err := netip.ParseAddr(ac.ID)
		if err != nil {
			continue
		}
		a := o.areaFor(addrToU32(id))
		a.kind, a.noSummary, a.defOrig = ac.Type, ac.NoSummary, ac.DefaultOriginate
		if ac.DefaultCost > 0 {
			a.defCost = uint32(ac.DefaultCost)
		}
		a.ranges = toAreaRanges(ac.Ranges)
		if ac.Authentication != "" {
			a.auth = &OSPFAuth{Type: ac.Authentication}
		}
		a.t7Cost, a.t7Type = a.defCost, 1
		if n := ac.NSSA; n != nil {
			a.translate, a.suppressFA, a.noRedist, a.noDefault = n.Translate, n.SuppressFA, n.NoRedistribution, n.NoDefault
			a.nssaRanges = toAreaRanges(n.Ranges)
			if n.DefaultMetric > 0 {
				a.t7Cost = uint32(n.DefaultMetric)
			}
			if n.DefaultMetricType > 0 {
				a.t7Type = n.DefaultMetricType
			}
		}
		for _, v := range ac.VirtualLinks {
			p, err := netip.ParseAddr(v)
			if err != nil {
				continue
			}
			k := vlKey{transit: addrToU32(id), peer: addrToU32(p)}
			o.vlConf = append(o.vlConf, k)
			o.vlOpts[k] = ac.VirtualLinkOptions[v]
		}
	}
	o.ospfApplyFilters(cfg) // ospf_filter.go
	o.sumAddrs = nil
	for _, s := range cfg.Summaries {
		if p, err := netip.ParsePrefix(s.Prefix); err == nil {
			o.sumAddrs = append(o.sumAddrs, areaRange{pfx: p.Masked(), noAdv: s.NotAdvertise, tag: s.Tag})
		}
	}
	for k, vi := range o.vlinks {
		vi.cfg = o.vlinkConf(k)
	}
}

// vlinkConf is the interface configuration of a virtual link.
func (o *OSPF) vlinkConf(k vlKey) OSPFIfaceConf {
	v := o.vlOpts[k]
	return OSPFIfaceConf{Name: "VL-" + u32ToAddr(k.peer).String(), HelloInterval: v.HelloInterval, DeadInterval: v.DeadInterval,
		RetransmitInterval: v.RetransmitInterval, TransmitDelay: v.TransmitDelay, Auth: v.Auth}
}

// auth is the authentication of an interface: its own, else its area's. A virtual link
// belongs to the backbone.
func (i *ospfIface) auth() *OSPFAuth {
	if i.cfg.Auth != nil {
		return i.cfg.Auth
	}
	if i.ar != nil {
		return i.ar.auth
	}
	return nil
}

// ---- grammar

// ospfAreaOf finds or creates the entry of the area named in text ("1" or "0.0.0.1").
func ospfAreaOf(b *iosB, id string) *OSPFAreaConf {
	if v, err := strconv.ParseUint(id, 10, 32); err == nil {
		id = u32ToAddr(uint32(v)).String()
	}
	o := b.ospf()
	for i := range o.Areas {
		if o.Areas[i].ID == id {
			return &o.Areas[i]
		}
	}
	o.Areas = append(o.Areas, OSPFAreaConf{ID: id})
	return &o.Areas[len(o.Areas)-1]
}

// parseAreaRange reads what follows "range": a prefix and its options.
func parseAreaRange(t []string) (OSPFRange, error) {
	p, rest, err := prefixArgs(t)
	if err != nil {
		return OSPFRange{}, err
	}
	r := OSPFRange{Prefix: p.String()}
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "not-advertise":
			r.NotAdvertise = true
		case "cost":
			i++
			r.Cost = atoi(rest[i])
		case "substitute":
			i++
			q, err := netip.ParsePrefix(rest[i])
			if err != nil {
				return r, err
			}
			r.Substitute = q.Masked().String()
		}
	}
	return r, nil
}

func setAreaRange(rs *[]OSPFRange, r OSPFRange) {
	if i := slices.IndexFunc(*rs, func(x OSPFRange) bool { return x.Prefix == r.Prefix }); i >= 0 {
		(*rs)[i] = r
		return
	}
	*rs = append(*rs, r)
}

func areaRangeLine(r OSPFRange) string {
	l := "range " + r.Prefix
	switch {
	case r.NotAdvertise:
		l += " not-advertise"
	case r.Cost > 0:
		l += " cost " + strconv.Itoa(r.Cost)
	}
	if r.Substitute != "" && !r.NotAdvertise {
		l += " substitute " + r.Substitute
	}
	return l
}

// areaRangeNodes is a prefix (or address and mask) with range options; k tokens come
// before the prefix.
func areaRangeNodes(k int, set func(b *iosB, t []string) error, substitute bool) []*cliNode {
	opts := func(k int) []*cliNode {
		costVal := param("<0-16777215>", "Advertised metric for this range (0: the highest component metric)").set(set).many().key(k)
		out := []*cliNode{
			kw("advertise", "Advertise this range (default)").set(set).many().key(k),
			kw("not-advertise", "DoNotAdvertise this range").set(set).many().key(k),
			kw("cost", "User specified metric for this range", costVal)}
		if substitute {
			sub := func() *cliNode {
				return kw("substitute", "Announce another prefix in place of the range",
					param("A.B.C.D/M", "Prefix to announce").set(set).many().key(k))
			}
			costVal.children = append(costVal.children, sub())
			out = append(out, sub())
		}
		return out
	}
	return []*cliNode{
		param("A.B.C.D/M", "Area range prefix", opts(k+1)...).set(set).many().key(k + 1),
		param("A.B.C.D", "IP address to match", param("A.B.C.D", "IP mask for address", opts(k+2)...).set(set).many().key(k+2)),
	}
}

// nssaArea is where the "area ID nssa" lines of an area are kept, OSPFv2's or OSPFv3's.
type nssaArea struct {
	typ                *string
	noSummary, defOrig *bool
	opts               **OSPFNSSAConf
}

// conf is the options of the area, which having them makes an NSSA, as on IOS.
func (a nssaArea) conf() *OSPFNSSAConf {
	*a.typ = "nssa"
	if *a.opts == nil {
		*a.opts = &OSPFNSSAConf{}
	}
	return *a.opts
}

func ospfNSSAArea(b *iosB, id string) nssaArea {
	a := ospfAreaOf(b, id)
	return nssaArea{&a.Type, &a.NoSummary, &a.DefaultOriginate, &a.NSSA}
}

// nssaLine applies "area ID nssa OPTIONS". Options only add up, as several nssa lines
// for one area always have.
func nssaLine(a nssaArea, t []string) {
	*a.typ = "nssa"
	for i := 3; i < len(t); i++ {
		switch t[i] {
		case "no-summary":
			*a.noSummary = true
		case "default-information-originate":
			*a.defOrig = true
		case "metric":
			i++
			a.conf().DefaultMetric = atoi(t[i])
		case "metric-type":
			i++
			a.conf().DefaultMetricType = atoi(t[i])
		case "no-redistribution":
			a.conf().NoRedistribution = true
		case "no-default-information":
			a.conf().NoDefault = true
		}
	}
}

// nssaGrammar is "nssa" after "area ID"; rng are the nodes after "nssa range".
func nssaGrammar(area func(b *iosB, id string) nssaArea, rng func(set func(b *iosB, t []string) error) []*cliNode) *cliNode {
	line := func(b *iosB, t []string) error { nssaLine(area(b, t[1]), t); return nil }
	end := func(n *cliNode) *cliNode { return n.set(line).key(3) }
	noSum := end(kw("no-summary", "Do not send summary LSA into NSSA"))
	noRed := end(kw("no-redistribution", "No redistribution into this NSSA area"))
	noDef := end(kw("no-default-information", "Do not inject a default route into this NSSA (a border router does by default)"))
	def := end(kw("default-information-originate", "Originate Type 7 default into NSSA area"))
	metricVal := end(param("<0-16777214>", "OSPF metric"))
	metric := kw("metric", "OSPF default metric", metricVal)
	one, two := end(kw("1", "OSPF External Type 1 metrics")), end(kw("2", "OSPF External Type 2 metrics"))
	mtype := kw("metric-type", "OSPF metric type for default routes", one, two)
	general := []*cliNode{noSum, noRed, noDef, def}
	for _, n := range []*cliNode{noSum, noRed, noDef} {
		n.children = append(n.children, general...)
	}
	for _, n := range []*cliNode{def, metricVal, one, two} {
		n.children = append(append(n.children, metric, mtype), noSum, noRed, noDef)
	}
	tr := func(f func(n *OSPFNSSAConf)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(area(b, t[1]).conf()); return nil }
	}
	who := func(word, help string) *cliNode {
		f := tr(func(n *OSPFNSSAConf) { n.Translate = word })
		return kw(word, help).set(f)
	}
	return end(kw("nssa", "Specify a NSSA area", append(general,
		kw("translate", "Translate LSA",
			kw("type7", "Translate from Type 7 to Type 5",
				who("always", "Always translate LSAs"),
				who("never", "Never translate LSAs"),
				kw("suppress-fa", "Suppress forwarding address in translated LSAs").set(tr(func(n *OSPFNSSAConf) { n.SuppressFA = true })))),
		kw("range", "Summarize the type 7 LSAs this border router translates", rng(func(b *iosB, t []string) error {
			r, err := parseAreaRange(t[4:])
			if err == nil {
				setAreaRange(&area(b, t[1]).conf().Ranges, r)
			}
			return err
		})...))...))
}

// vlinkLine applies "area ID virtual-link ROUTER-ID OPTIONS"; lines add up.
func vlinkLine(b *iosB, t []string) error {
	a := ospfAreaOf(b, t[1])
	a.VirtualLinks = appendUnique(a.VirtualLinks, t[3])
	if len(t) == 4 {
		return nil
	}
	if a.VirtualLinkOptions == nil {
		a.VirtualLinkOptions = map[string]OSPFVLinkConf{}
	}
	v := a.VirtualLinkOptions[t[3]]
	for i := 4; i < len(t); {
		i += max(v.option(t[i:]), 1)
	}
	a.VirtualLinkOptions[t[3]] = v
	return nil
}

// option applies the first option of t and returns its length, 0 if it is not one.
func (v *OSPFVLinkConf) option(t []string) int {
	auth := func() *OSPFAuth {
		if v.Auth == nil {
			v.Auth = &OSPFAuth{}
		}
		return v.Auth
	}
	switch t[0] {
	case "hello-interval":
		v.HelloInterval = atoi(t[1])
	case "dead-interval":
		v.DeadInterval = atoi(t[1])
	case "retransmit-interval":
		v.RetransmitInterval = atoi(t[1])
	case "transmit-delay":
		v.TransmitDelay = atoi(t[1])
	case "authentication":
		if len(t) > 1 && (t[1] == "message-digest" || t[1] == "null") {
			auth().setType(map[string]string{"message-digest": "md5", "null": "null"}[t[1]])
			return 2
		}
		if len(t) > 2 && t[1] == "key-chain" {
			v.Auth = &OSPFAuth{Type: "key-chain", KeyChain: t[2]}
			return 3
		}
		auth().setType("simple")
		return 1
	case "authentication-key":
		auth().setSimpleKey(t[1])
	case "message-digest-key":
		auth().addDigestKey(atoi(t[1]), t[3])
		return 4
	default:
		return 0
	}
	return 2
}

// lines renders the options, one a line.
func (o OSPFVLinkConf) lines() []string {
	var out []string
	for _, x := range []struct {
		word string
		v    int
	}{{"hello-interval", o.HelloInterval}, {"dead-interval", o.DeadInterval}, {"retransmit-interval", o.RetransmitInterval}, {"transmit-delay", o.TransmitDelay}} {
		if x.v > 0 {
			out = append(out, fmt.Sprintf("%s %d", x.word, x.v))
		}
	}
	return append(out, o.Auth.lines()...)
}

func vlinkGrammar() *cliNode {
	opts, ends := linkOptions(vlinkLine, 4)
	for _, e := range ends {
		e.children = append(e.children, opts...)
	}
	return kw("virtual-link", "Define a virtual link through this transit area",
		param("A.B.C.D", "Router ID of the virtual link neighbor", opts...).set(vlinkLine).many().key(0))
}

// linkOptions are the options of virtual and sham links, after a line that names the link
// with k tokens. The caller adds the options that may follow to every node of ends.
func linkOptions(set func(b *iosB, t []string) error, k int) (opts, ends []*cliNode) {
	end := func(n *cliNode, k int) *cliNode { return n.set(set).many().key(k) }
	for _, o := range []struct{ word, help, val string }{
		{"hello-interval", "Time between HELLO packets", "Seconds"},
		{"dead-interval", "Interval after which a neighbor is declared dead", "Seconds"},
		{"retransmit-interval", "Time between retransmitting lost link state advertisements", "Seconds"},
		{"transmit-delay", "Link state transmit delay", "Seconds"},
	} {
		v := end(param("<1-65535>", o.val), k+1)
		opts, ends = append(opts, kw(o.word, o.help, v)), append(ends, v)
	}
	md, null := end(kw("message-digest", "Use message-digest authentication"), k+1), end(kw("null", "Use null authentication"), k+1)
	auth := end(kw("authentication", "Enable authentication"), k+1)
	key := end(param("WORD", "Authentication key (8 chars)"), k+1)
	dkey := end(param("WORD", "The OSPF password (key)"), k+2)
	opts = append(opts, auth, kw("authentication-key", "Set authentication key", key),
		kw("message-digest-key", "Set message digest key", param("<0-255>", "Key ID", kw("md5", "Use MD5 algorithm", dkey))))
	chain := end(param("WORD", "Name of key-chain"), k+1)
	auth.children = append(auth.children, md, null, kw("key-chain", "Use a key-chain for cryptographic authentication keys", chain))
	return opts, append(ends, md, null, auth, chain) // a key ends the line, so a line holds one secret
}

// addOSPFAreaGrammar replaces the nssa, range and virtual-link commands of "area ID".
func addOSPFAreaGrammar(g map[string]*cliNode) {
	authLine := func(b *iosB, t []string) error {
		typ := "simple"
		if len(t) > 3 {
			typ = "md5"
		}
		ospfAreaOf(b, t[1]).Authentication = typ
		return nil
	}
	rng := func(b *iosB, t []string) error {
		r, err := parseAreaRange(t[3:])
		if err == nil {
			setAreaRange(&ospfAreaOf(b, t[1]).Ranges, r)
		}
		return err
	}
	for _, p := range childNamed(g[modeOSPF], "area").children {
		p.children = slices.DeleteFunc(p.children, func(n *cliNode) bool {
			return n.word == "nssa" || n.word == "range" || n.word == "virtual-link"
		})
		p.children = append(p.children,
			nssaGrammar(ospfNSSAArea, func(set func(b *iosB, t []string) error) []*cliNode { return areaRangeNodes(4, set, false) }), vlinkGrammar(),
			kw("range", "Summarize routes matching address/mask (border routers only)", areaRangeNodes(3, rng, true)...),
			kw("authentication", "Enable authentication on the interfaces of the area",
				kw("message-digest", "Use message-digest authentication").set(authLine).key(3)).set(authLine).key(3))
	}
}

// ospfAreaLines renders the lines of one area.
func ospfAreaLines(a OSPFAreaConf) []string {
	var out []string
	add := func(l string) { out = append(out, "area "+a.ID+" "+l) }
	switch a.Type {
	case "stub":
		l := "stub"
		if a.NoSummary {
			l += " no-summary"
		}
		add(l)
	case "nssa":
		for _, l := range nssaLines(a.NoSummary, a.DefaultOriginate, a.NSSA, false) {
			add(l)
		}
	}
	switch a.Authentication {
	case "simple":
		add("authentication")
	case "md5":
		add("authentication message-digest")
	}
	if a.DefaultCost > 0 {
		add(fmt.Sprintf("default-cost %d", a.DefaultCost))
	}
	for _, v := range a.VirtualLinks {
		vl := "virtual-link " + v
		add(vl)
		for _, l := range a.VirtualLinkOptions[v].lines() {
			add(vl + " " + l)
		}
	}
	out = append(out, shamLineTexts(a.ID, a.ShamLinks)...) // ospf_sham.go
	for _, r := range a.Ranges {
		add(areaRangeLine(r))
	}
	return append(out, ospfFilterLines(a)...) // ospf_filter.go
}

// nssaLines renders the "nssa" lines of an area, of OSPFv3 if v6 is set.
func nssaLines(noSummary, defOrig bool, n *OSPFNSSAConf, v6 bool) []string {
	if n == nil {
		n = &OSPFNSSAConf{}
	}
	l := "nssa"
	for _, x := range []struct {
		on   bool
		word string
	}{{noSummary, "no-summary"}, {n.NoRedistribution, "no-redistribution"}, {n.NoDefault, "no-default-information"},
		{defOrig, "default-information-originate"}, {n.DefaultMetric > 0, "metric " + strconv.Itoa(n.DefaultMetric)},
		{n.DefaultMetricType > 0, "metric-type " + strconv.Itoa(n.DefaultMetricType)}} {
		if x.on {
			l += " " + x.word
		}
	}
	out := []string{l}
	if n.Translate != "" {
		out = append(out, "nssa translate type7 "+n.Translate)
	}
	if n.SuppressFA {
		out = append(out, "nssa translate type7 suppress-fa")
	}
	for _, r := range n.Ranges {
		if v6 {
			r.Prefix = iosPrefixArg(r.Prefix) // an IPv4 address family of OSPFv3
		}
		out = append(out, "nssa "+areaRangeLine(r))
	}
	return out
}
