package main

// IOS grammar and rendering of QoS (qos_config.go): "class-map", "policy-map" and
// "service-policy input|output" on interfaces. The "class-map" and "policy-map"
// keywords are shared with the zone firewall's "type inspect" forms (ios_zone.go).

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	modeCMapQoS  = "config-cmap-qos"
	modePMapQoS  = "config-pmap-qos"
	modePMapCQoS = "config-pmap-c-qos"
)

func init() {
	modePrompt[modeCMapQoS] = "config-cmap"
	modePrompt[modePMapQoS] = "config-pmap"
	modePrompt[modePMapCQoS] = "config-pmap-c"
}

// iosQoS is the parser's position in the QoS blocks.
type iosQoS struct {
	cmap, pmap, class string
}

// precedenceNames are IOS's names of IP precedence values.
var precedenceNames = map[string]int{"routine": 0, "priority": 1, "immediate": 2, "flash": 3,
	"flash-override": 4, "critical": 5, "internet": 6, "network": 7}

func (b *iosB) qos() *QoSConfig {
	if b.c.QoS == nil {
		b.c.QoS = &QoSConfig{}
	}
	return b.c.QoS
}

// qosClass is the class being configured in the current policy-map.
func (b *iosB) qosClass() *QoSClass {
	pm := b.qos().policyMap(b.qosst.pmap)
	if b.qosst.class == qosClassDefault {
		if pm.Default == nil {
			pm.Default = &QoSClass{}
		}
		return pm.Default
	}
	for i := range pm.Classes {
		if pm.Classes[i].Class == b.qosst.class {
			return &pm.Classes[i]
		}
	}
	pm.Classes = append(pm.Classes, QoSClass{Class: b.qosst.class})
	return &pm.Classes[len(pm.Classes)-1]
}

func qosDSCPValue(s string) (int, error) {
	if v, ok := dscpNames[s]; ok {
		return v, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > 63 {
		return 0, fmt.Errorf("bad DSCP value %q", s)
	}
	return v, nil
}

func qosPrecValue(s string) (int, error) {
	if v, ok := precedenceNames[s]; ok {
		return v, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > 7 {
		return 0, fmt.Errorf("bad precedence value %q", s)
	}
	return v, nil
}

// qosValueNodes are a list of DSCP or precedence values; each value may be
// followed by more (up to the caller's limit), and each ends the line.
func qosValueNodes(dscp bool, set func(b *iosB, t []string) error) []*cliNode {
	var nodes []*cliNode
	if dscp {
		nodes = append(nodes, param("<0-63>", "Differentiated services codepoint value"))
		for _, n := range sortedKeys(dscpNames) {
			nodes = append(nodes, kw(n, fmt.Sprintf("DSCP %d", dscpNames[n])))
		}
	} else {
		nodes = append(nodes, param("<0-7>", "IP precedence"))
		for _, n := range sortedKeys(precedenceNames) {
			nodes = append(nodes, kw(n, fmt.Sprintf("Precedence %d", precedenceNames[n])))
		}
	}
	for _, n := range nodes {
		n.children = nodes
		n.set(set)
	}
	return nodes
}

// parseQoSMatch reads "match [not] ..." (the canonical tokens).
func parseQoSMatch(t []string) (QoSMatch, error) {
	var m QoSMatch
	i := 1
	if i < len(t) && t[i] == "not" {
		m.Not = true
		i++
	}
	if i >= len(t) {
		return m, fmt.Errorf("incomplete match")
	}
	args := t[i+1:]
	switch t[i] {
	case "any":
		m.Any = true
	case "dscp", "precedence":
		if len(args) > 8 {
			return m, fmt.Errorf("at most 8 values")
		}
		for _, a := range args {
			if t[i] == "dscp" {
				v, err := qosDSCPValue(a)
				if err != nil {
					return m, err
				}
				m.DSCP = append(m.DSCP, v)
			} else {
				v, err := qosPrecValue(a)
				if err != nil {
					return m, err
				}
				m.Precedence = append(m.Precedence, v)
			}
		}
	case "access-group":
		m.AccessGroup = args[len(args)-1]
	case "protocol":
		m.Protocol = args[0]
	case "packet":
		for j := 1; j+1 < len(args); j += 2 {
			switch args[j] {
			case "min":
				m.LengthMin = atoi(args[j+1])
			case "max":
				m.LengthMax = atoi(args[j+1])
			}
		}
	}
	return m, nil
}

// parsePolice reads "police [cir] BPS [bc BYTES] [conform-action A] [exceed-action A]".
func parsePolice(t []string) (*QoSPolice, error) {
	p := &QoSPolice{}
	i := 1
	if t[i] == "cir" {
		i++
	}
	v, err := strconv.ParseUint(t[i], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad rate %q", t[i])
	}
	p.CIR = v
	seen := map[string]bool{}
	for i++; i < len(t); i++ {
		opt := t[i]
		if seen[opt] {
			return nil, fmt.Errorf("%s given twice", opt)
		}
		seen[opt] = true
		if i+1 >= len(t) {
			return nil, fmt.Errorf("incomplete %s", opt)
		}
		switch opt {
		case "bc":
			p.Bc, _ = strconv.ParseUint(t[i+1], 10, 64)
			i++
		case "conform-action", "exceed-action":
			act, dscp := t[i+1], 0
			i++
			if act == "set-dscp-transmit" {
				if i+1 >= len(t) {
					return nil, fmt.Errorf("set-dscp-transmit needs a DSCP value")
				}
				if dscp, err = qosDSCPValue(t[i+1]); err != nil {
					return nil, err
				}
				i++
			}
			if opt == "conform-action" {
				p.Conform, p.ConformDSCP = act, dscp
			} else {
				p.Exceed, p.ExceedDSCP = act, dscp
			}
		default:
			return nil, fmt.Errorf("unknown police option %q", opt)
		}
	}
	return p, nil
}

func addQoSGrammar(g map[string]*cliNode) {
	var classMap, policyMap *cliNode
	for _, n := range g[modeGlobal].children {
		switch n.word {
		case "class-map":
			classMap = n
		case "policy-map":
			policyMap = n
		}
	}
	if classMap == nil {
		classMap = zbfClassMapNode()
		g[modeGlobal].children = append(g[modeGlobal].children, classMap)
	}
	if policyMap == nil {
		policyMap = zbfPolicyMapNode()
		g[modeGlobal].children = append(g[modeGlobal].children, policyMap)
	}

	// class-map [match-any|match-all] NAME
	cmap := func(any bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			n := t[len(t)-1]
			if err := validObjName(n); err != nil {
				return err
			}
			q := b.qos()
			b.qosst.cmap = n
			if cm := q.classMap(n); cm != nil {
				cm.MatchAny = any
				return nil
			}
			q.ClassMaps = append(q.ClassMaps, QoSClassMap{Name: n, MatchAny: any})
			return nil
		}
	}
	classMap.children = append(classMap.children,
		kw("match-any", "Match any of the lines", param("WORD", "Class-map name").enter(modeCMapQoS).set(cmap(true))),
		kw("match-all", "Match all of the lines (default)", param("WORD", "Class-map name").enter(modeCMapQoS).set(cmap(false))),
		param("WORD", "Class-map name (QoS)").enter(modeCMapQoS).set(cmap(false)))

	addMatch := func(b *iosB, t []string) error {
		m, err := parseQoSMatch(t)
		if err != nil {
			return err
		}
		cm := b.qos().classMap(b.qosst.cmap)
		cm.Matches = append(cm.Matches, m)
		return nil
	}
	criteria := func() []*cliNode {
		lenMax := kw("max", "Largest length", param("<1-65535>", "Bytes").set(addMatch).many())
		return []*cliNode{
			kw("any", "Every packet").set(addMatch).many(),
			kw("dscp", "Match DSCP values (up to 8)", qosValueNodes(true, addMatch)...),
			kw("precedence", "Match IP precedence values (up to 8)", qosValueNodes(false, addMatch)...),
			kw("access-group", "Match an access list",
				kw("name", "Named access list", param("WORD", "Access list name").set(addMatch).many()),
				param("<1-2699>", "Access list number").set(addMatch).many()),
			kw("protocol", "Match a network protocol",
				kw("ip", "IPv4").set(addMatch).many(),
				kw("ipv6", "IPv6").set(addMatch).many()),
			kw("packet", "Packet attributes", kw("length", "IP packet length",
				kw("min", "Smallest length", param("<1-65535>", "Bytes", lenMax).set(addMatch).many()),
				lenMax)),
		}
	}
	// every match line may repeat
	matchNode := kw("match", "Classification criteria", append(criteria(), kw("not", "Negate the match", criteria()...))...)
	markMany(matchNode)
	g[modeCMapQoS] = kw("", "", matchNode)

	// policy-map NAME
	policyMap.children = append(policyMap.children,
		param("WORD", "Policy-map name (QoS)").enter(modePMapQoS).set(func(b *iosB, t []string) error {
			if err := validObjName(t[1]); err != nil {
				return err
			}
			q := b.qos()
			b.qosst.pmap = t[1]
			if q.policyMap(t[1]) == nil {
				q.PolicyMaps = append(q.PolicyMaps, QoSPolicyMap{Name: t[1]})
			}
			return nil
		}))
	g[modePMapQoS] = kw("", "",
		kw("class", "Policy criteria",
			kw(qosClassDefault, "The class of what no other class matches").enter(modePMapCQoS).set(func(b *iosB, _ []string) error {
				b.qosst.class = qosClassDefault
				b.qosClass()
				return nil
			}),
			param("WORD", "Class-map name").enter(modePMapCQoS).set(func(b *iosB, t []string) error {
				b.qosst.class = t[1]
				b.qosClass()
				return nil
			})))

	setClass := func(f func(cl *QoSClass, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.qosClass(), t) }
	}
	u64 := func(s string) uint64 { v, _ := strconv.ParseUint(s, 10, 64); return v }
	bandwidth := setClass(func(cl *QoSClass, t []string) error {
		cl.BandwidthKbps, cl.BandwidthPercent, cl.BandwidthRemaining = 0, 0, 0
		switch t[1] {
		case "percent":
			cl.BandwidthPercent = atoi(t[2])
		case "remaining":
			cl.BandwidthRemaining = atoi(t[3])
		default:
			cl.BandwidthKbps = u64(t[1])
		}
		return nil
	})
	priority := setClass(func(cl *QoSClass, t []string) error {
		cl.PriorityKbps, cl.PriorityPercent, cl.PriorityBurst = 0, 0, 0
		i := 2
		if t[1] == "percent" {
			cl.PriorityPercent = atoi(t[2])
			i = 3
		} else {
			cl.PriorityKbps = u64(t[1])
		}
		if i < len(t) {
			cl.PriorityBurst = u64(t[i])
		}
		return nil
	})
	burst := func() *cliNode { return param("<32-2000000>", "Burst in bytes").set(priority) }
	shape := setClass(func(cl *QoSClass, t []string) error {
		cl.ShapeBps, cl.ShapePercent = 0, 0
		if t[2] == "percent" {
			cl.ShapePercent = atoi(t[3])
		} else {
			cl.ShapeBps = u64(t[2])
		}
		return nil
	})
	police := setClass(func(cl *QoSClass, t []string) error {
		p, err := parsePolice(t)
		if err != nil {
			return err
		}
		cl.Police = p
		return nil
	})
	// the police options, in any order
	var opts []*cliNode
	bc := param("<1000-512000000>", "Committed burst in bytes")
	action := func() []*cliNode {
		return append([]*cliNode{
			kw("transmit", "Send the packet"),
			kw("drop", "Drop the packet"),
		}, kw("set-dscp-transmit", "Set the DSCP and send the packet", qosValueNodes(true, police)...))
	}
	conform, exceed := action(), action()
	opts = []*cliNode{
		kw("bc", "Committed burst", bc),
		kw("conform-action", "What to do with packets within the rate", conform...),
		kw("exceed-action", "What to do with packets above the rate", exceed...),
	}
	ends := []*cliNode{bc, conform[0], conform[1], exceed[0], exceed[1]}
	for _, n := range append(conform[2].children, exceed[2].children...) {
		ends = append(ends, n)
	}
	for _, n := range ends {
		n.set(police)
		n.children = append(n.children, opts...)
	}
	rate := func() *cliNode {
		return param("<8000-100000000000>", "Committed information rate in bit/s", opts...).set(police)
	}
	setDSCP := setClass(func(cl *QoSClass, t []string) error {
		v, err := qosDSCPValue(t[2])
		if err != nil {
			return err
		}
		cl.SetDSCP, cl.SetPrecedence = &v, nil
		return nil
	})
	setPrec := setClass(func(cl *QoSClass, t []string) error {
		v, err := qosPrecValue(t[2])
		if err != nil {
			return err
		}
		cl.SetPrecedence, cl.SetDSCP = &v, nil
		return nil
	})
	var dscpVals []*cliNode
	dscpVals = append(dscpVals, param("<0-63>", "Differentiated services codepoint value").set(setDSCP))
	for _, n := range sortedKeys(dscpNames) {
		dscpVals = append(dscpVals, kw(n, fmt.Sprintf("DSCP %d", dscpNames[n])).set(setDSCP))
	}
	precVals := []*cliNode{param("<0-7>", "IP precedence").set(setPrec)}
	for _, n := range sortedKeys(precedenceNames) {
		precVals = append(precVals, kw(n, fmt.Sprintf("Precedence %d", precedenceNames[n])).set(setPrec))
	}
	g[modePMapCQoS] = kw("", "",
		kw("bandwidth", "Guaranteed bandwidth",
			param("<8-100000000>", "Kilobits per second").set(bandwidth),
			kw("percent", "Percent of the available bandwidth", param("<1-100>", "Percent").set(bandwidth)),
			kw("remaining", "Share of what priority classes leave",
				kw("percent", "Percent of the remaining bandwidth", param("<1-100>", "Percent").set(bandwidth)))).key(1),
		kw("priority", "Low-latency queue, policed to its rate under congestion",
			param("<8-100000000>", "Kilobits per second", burst()).set(priority),
			kw("percent", "Percent of the available bandwidth", param("<1-100>", "Percent", burst()).set(priority))).key(1),
		kw("shape", "Traffic shaping",
			kw("average", "Average rate",
				param("<8000-100000000000>", "Bits per second").set(shape),
				kw("percent", "Percent of the available bandwidth", param("<1-100>", "Percent").set(shape)))).key(1),
		kw("police", "Police the class's rate",
			kw("cir", "Committed information rate", rate()),
			rate()).key(1),
		kw("set", "Mark the packets",
			kw("dscp", "Set the DSCP", dscpVals...),
			kw("precedence", "Set the IP precedence (DSCP class selector)", precVals...)).key(1),
		kw("fair-queue", "Flow queuing with fq_codel",
			kw("cake", "Use cake instead of fq_codel (extension)").set(setClass(func(cl *QoSClass, _ []string) error {
				cl.FairQueue = "cake"
				return nil
			})),
		).set(setClass(func(cl *QoSClass, _ []string) error {
			cl.FairQueue = "fq-codel"
			return nil
		})).key(1),
		kw("queue-limit", "Queue length",
			param("<1-65535>", "Packets",
				kw("packets", "The limit is in packets").set(setClass(func(cl *QoSClass, t []string) error {
					cl.QueueLimit = atoi(t[1])
					return nil
				}))).set(setClass(func(cl *QoSClass, t []string) error {
				cl.QueueLimit = atoi(t[1])
				return nil
			}))).key(1),
		kw("random-detect", "Random early detection (RED)").set(setClass(func(cl *QoSClass, _ []string) error {
			cl.RandomDetect = true
			return nil
		})).key(1),
		kw("service-policy", "Child policy of the class",
			param("WORD", "Policy-map name").set(setClass(func(cl *QoSClass, t []string) error {
				cl.ServicePolicy = t[1]
				return nil
			}))).key(1),
	)

	// interface: service-policy input|output NAME
	attach := func(b *iosB, t []string) error {
		if err := validObjName(t[2]); err != nil {
			return err
		}
		q := b.qos()
		qi := q.iface(b.iface)
		if qi == nil {
			q.Interfaces = append(q.Interfaces, QoSInterface{Name: b.iface})
			qi = &q.Interfaces[len(q.Interfaces)-1]
		}
		if t[1] == "input" {
			qi.Input = t[2]
		} else {
			qi.Output = t[2]
		}
		return nil
	}
	g[modeIf].children = append(g[modeIf].children,
		kw("service-policy", "Attach a QoS policy-map",
			kw("input", "Police and mark received packets", param("WORD", "Policy-map name").set(attach)),
			kw("output", "Queue, shape, police and mark sent packets", param("WORD", "Policy-map name").set(attach))).key(2))
}

// markMany lets every line ending under n coexist with others.
func markMany(n *cliNode) {
	seen := map[*cliNode]bool{}
	var walk func(*cliNode)
	walk = func(n *cliNode) {
		if seen[n] {
			return
		}
		seen[n] = true
		n.multi = true
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(n)
}

func qosMatchLine(m QoSMatch) string {
	var b strings.Builder
	b.WriteString("match ")
	if m.Not {
		b.WriteString("not ")
	}
	switch {
	case m.Any:
		b.WriteString("any")
	case len(m.DSCP) > 0:
		b.WriteString("dscp")
		for _, v := range m.DSCP {
			b.WriteString(" " + dscpName(v))
		}
	case len(m.Precedence) > 0:
		b.WriteString("precedence")
		for _, v := range m.Precedence {
			fmt.Fprintf(&b, " %d", v)
		}
	case m.AccessGroup != "" && numberedExtACL(m.AccessGroup):
		b.WriteString("access-group " + m.AccessGroup)
	case m.AccessGroup != "":
		if _, err := strconv.Atoi(m.AccessGroup); err == nil {
			b.WriteString("access-group " + m.AccessGroup)
		} else {
			b.WriteString("access-group name " + m.AccessGroup)
		}
	case m.Protocol != "":
		b.WriteString("protocol " + m.Protocol)
	default:
		b.WriteString("packet length")
		if m.LengthMin != 0 {
			fmt.Fprintf(&b, " min %d", m.LengthMin)
		}
		if m.LengthMax != 0 {
			fmt.Fprintf(&b, " max %d", m.LengthMax)
		}
	}
	return b.String()
}

func policeActionText(a string, dscp int) string {
	if a == "set-dscp-transmit" {
		return a + " " + dscpName(dscp)
	}
	if a == "" {
		return "transmit"
	}
	return a
}

// qosClassLines are a class's action lines, in IOS's order.
func qosClassLines(cl QoSClass) []string {
	var out []string
	switch {
	case cl.PriorityKbps != 0 || cl.PriorityPercent != 0:
		l := fmt.Sprintf("priority %d", cl.PriorityKbps)
		if cl.PriorityPercent != 0 {
			l = fmt.Sprintf("priority percent %d", cl.PriorityPercent)
		}
		if cl.PriorityBurst != 0 {
			l += fmt.Sprintf(" %d", cl.PriorityBurst)
		}
		out = append(out, l)
	case cl.BandwidthKbps != 0:
		out = append(out, fmt.Sprintf("bandwidth %d", cl.BandwidthKbps))
	case cl.BandwidthPercent != 0:
		out = append(out, fmt.Sprintf("bandwidth percent %d", cl.BandwidthPercent))
	case cl.BandwidthRemaining != 0:
		out = append(out, fmt.Sprintf("bandwidth remaining percent %d", cl.BandwidthRemaining))
	}
	if cl.ShapeBps != 0 {
		out = append(out, fmt.Sprintf("shape average %d", cl.ShapeBps))
	}
	if cl.ShapePercent != 0 {
		out = append(out, fmt.Sprintf("shape average percent %d", cl.ShapePercent))
	}
	if p := cl.Police; p != nil {
		l := fmt.Sprintf("police cir %d", p.CIR)
		if p.Bc != 0 {
			l += fmt.Sprintf(" bc %d", p.Bc)
		}
		exceed := p.Exceed
		if exceed == "" {
			exceed = "drop"
		}
		l += " conform-action " + policeActionText(p.Conform, p.ConformDSCP) + " exceed-action " + policeActionText(exceed, p.ExceedDSCP)
		out = append(out, l)
	}
	if cl.SetDSCP != nil {
		out = append(out, "set dscp "+dscpName(*cl.SetDSCP))
	}
	if cl.SetPrecedence != nil {
		out = append(out, fmt.Sprintf("set precedence %d", *cl.SetPrecedence))
	}
	switch cl.FairQueue {
	case "fq-codel":
		out = append(out, "fair-queue")
	case "cake":
		out = append(out, "fair-queue cake")
	}
	if cl.RandomDetect {
		out = append(out, "random-detect")
	}
	if cl.QueueLimit != 0 {
		out = append(out, fmt.Sprintf("queue-limit %d packets", cl.QueueLimit))
	}
	if cl.ServicePolicy != "" {
		out = append(out, "service-policy "+cl.ServicePolicy)
	}
	return out
}

// renderQoS writes the class-maps and policy-maps.
func renderQoS(q *QoSConfig, w func(int, string, ...any), sep func()) {
	if q == nil || len(q.ClassMaps)+len(q.PolicyMaps) == 0 {
		return
	}
	for _, cm := range q.ClassMaps {
		kind := "match-all"
		if cm.MatchAny {
			kind = "match-any"
		}
		w(0, "class-map %s %s", kind, cm.Name)
		for _, m := range cm.Matches {
			w(1, "%s", qosMatchLine(m))
		}
	}
	for _, pm := range q.PolicyMaps {
		w(0, "policy-map %s", pm.Name)
		for _, cl := range pm.Classes {
			w(1, "class %s", cl.Class)
			for _, l := range qosClassLines(cl) {
				w(2, "%s", l)
			}
		}
		if pm.Default != nil {
			w(1, "class %s", qosClassDefault)
			for _, l := range qosClassLines(*pm.Default) {
				w(2, "%s", l)
			}
		}
	}
	sep()
}

// renderQoSInterfaces adds "service-policy" to the interfaces.
func renderQoSInterfaces(q *QoSConfig, add func(iface, line string)) {
	if q == nil {
		return
	}
	for _, qi := range q.Interfaces {
		if qi.Input != "" {
			add(qi.Name, "service-policy input "+qi.Input)
		}
		if qi.Output != "" {
			add(qi.Name, "service-policy output "+qi.Output)
		}
	}
}
