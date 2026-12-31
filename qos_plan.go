package main

// QoS planners (pure): the nftables table that classifies, polices and marks, and
// the tc commands that build an interface's queues. See docs/qos.md for the design.
//
// Classification is done once, in nftables, for both directions. On output, each
// leaf class has an HTB class (classid qosMajor:minor), and the nftables rule that
// classifies a packet sets skb->priority to that classid; HTB puts a packet whose
// priority names one of its leaf classes straight into it, without tc filters.
// Policing (limit rate over) and marking (ip/ip6 dscp set) run in the same rules.
// On input there is no queue: the chain polices and marks only.

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	qosTable = "bgprouter_qos"
	// qosMajor is the handle of every root qdisc the router installs: a root qdisc
	// with another handle is not ours and is never removed.
	qosMajor = 0x4242
	// qosMajorIFB is the same for the queues of received packets. A packet keeps the
	// priority that chose its queue there on its way through the router: it must not name
	// a class of the port it leaves through.
	qosMajorIFB = 0x4246
)

// qosIDs numbers the classes of a tree: major:minor, the minor shifted.
type qosIDs struct {
	major uint32
	shift uint
}

var (
	qosOutIDs = qosIDs{major: qosMajor}
	// the last digit is 0: a default qdisc takes its band from it (qos_vlan.go)
	qosIFBIDs = qosIDs{major: qosMajorIFB, shift: 4}
)

func (x qosIDs) minor(nd *qosNode) uint32 { return nd.Minor << x.shift }
func (x qosIDs) of(nd *qosNode) string    { return fmt.Sprintf("%x:%x", x.major, x.minor(nd)) }
func (x qosIDs) handle() string           { return fmt.Sprintf("%x:", x.major) }

// qosMinor is the n-th class's minor number. Its hex digits are decimal digits
// (0x10, 0x11, ... 0x19, 0x20): nftables reads "4242:10" without ambiguity.
func qosMinor(n int) uint32 {
	v, _ := strconv.ParseUint(strconv.Itoa(n+10), 16, 32)
	return uint32(v)
}

// qosNode is a class of an attached policy tree.
type qosNode struct {
	Path     string // "class-default", "VOICE", "class-default/VOICE"
	Class    QoSClass
	Map      *QoSClassMap // nil for class-default
	Minor    uint32
	Children []*qosNode // of the child policy
	Child    string     // the child policy's name

	// filled by qosRates
	Rate, Ceil uint64 // bit/s
}

func (n *qosNode) leaf() bool { return len(n.Children) == 0 }

// qosTree builds the class tree of a policy; minors are numbered in tree order.
func qosTree(q *QoSConfig, pm *QoSPolicyMap) []*qosNode {
	n := 0
	var build func(pm *QoSPolicyMap, prefix string) []*qosNode
	build = func(pm *QoSPolicyMap, prefix string) []*qosNode {
		var out []*qosNode
		for _, cl := range pm.all() {
			nd := &qosNode{Path: prefix + cl.Class, Class: cl, Minor: qosMinor(n), Map: q.classMap(cl.Class)}
			n++
			if ch := q.policyMap(cl.ServicePolicy); ch != nil {
				nd.Child = ch.Name
				nd.Children = build(ch, nd.Path+"/")
			}
			out = append(out, nd)
		}
		return out
	}
	return build(pm, "")
}

// ---------------------------------------------------------------- nftables

// qosCond is one way a match can be true for a family ("" both, "4", "6").
type qosCond struct{ fam, expr string }

func qosDSCPSet(vals []int) string {
	if len(vals) == 1 {
		return strconv.Itoa(vals[0])
	}
	s := make([]string, len(vals))
	for i, v := range vals {
		s[i] = strconv.Itoa(v)
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// qosMatchConds turns a match line (not access-group) into alternatives. None
// means that no packet the policy sees can match.
func (w *qosNftWriter) qosMatchConds(m QoSMatch, at *qosWhere) []qosCond {
	neg := ""
	if m.Not {
		neg = "!= "
	}
	switch {
	case m.Any:
		return []qosCond{{"", ""}}
	case len(m.DSCP) > 0:
		v := qosDSCPSet(m.DSCP)
		return []qosCond{{"4", "ip dscp " + neg + v}, {"6", "ip6 dscp " + neg + v}}
	case len(m.Precedence) > 0:
		var parts []string
		for _, p := range m.Precedence {
			parts = append(parts, fmt.Sprintf("%d-%d", p*8, p*8+7))
		}
		v := parts[0]
		if len(parts) > 1 {
			v = "{ " + strings.Join(parts, ", ") + " }"
		}
		return []qosCond{{"4", "ip dscp " + neg + v}, {"6", "ip6 dscp " + neg + v}}
	case m.app() != "":
		return w.nbarConds(m, at) // nbar_config.go
	case m.Protocol != "":
		fam := map[string]string{"ip": "4", "ipv6": "6"}[m.Protocol]
		if m.Not {
			fam = map[string]string{"4": "6", "6": "4"}[fam]
		}
		return []qosCond{{fam, ""}}
	case m.LengthMin != 0 || m.LengthMax != 0:
		hi := m.LengthMax
		if hi == 0 {
			hi = 65535
		}
		lo := max(m.LengthMin, 1)
		if at.dir == qosDirIFB { // the frame's length includes its link header here
			return qosLengthL3(neg, lo, hi)
		}
		return []qosCond{{"", fmt.Sprintf("meta length %s%d-%d", neg, lo, hi)}}
	}
	return w.linkConds(m, at) // qos_vlan.go
}

// qosAnd combines alternatives: both must hold, in the same family.
func qosAnd(a, b []qosCond) []qosCond {
	var out []qosCond
	for _, x := range a {
		for _, y := range b {
			fam := x.fam
			switch {
			case x.fam == "":
				fam = y.fam
			case y.fam != "" && y.fam != x.fam:
				continue
			}
			out = append(out, qosCond{fam, strings.TrimSpace(x.expr + " " + y.expr)})
		}
	}
	return out
}

func (c qosCond) rule(verdict string, netdev bool) string {
	var parts []string
	if netdev && c.fam != "" {
		return strings.TrimSpace(map[string]string{"4": "meta protocol ip ", "6": "meta protocol ip6 "}[c.fam] + qosCond{"", c.expr}.rule(verdict, false))
	}
	switch c.fam {
	case "4":
		parts = append(parts, "meta nfproto ipv4")
	case "6":
		parts = append(parts, "meta nfproto ipv6")
	}
	if c.expr != "" {
		parts = append(parts, c.expr)
	}
	return strings.Join(append(parts, verdict), " ")
}

// qosACLRule is an access-list entry as nftables matches; the verdict is added.
type qosACLRule struct {
	match  string
	permit bool
}

var qosACLVerdictRE = regexp.MustCompile(` ?counter (accept|drop) comment "[^"]*"$`)

// qosACLRules compiles the IPv4 and IPv6 lists of a name, in order (IPv4 first,
// each rule restricted to its family). An empty list permits everything.
func qosACLRules(c *Config, name string) ([]qosACLRule, error) {
	var out []qosACLRule
	for _, v6 := range []bool{false, true} {
		p, err := lookupACL(c.Firewall, name, v6)
		if err == nil {
			err = checkFirewallOnly(p, "QoS")
		}
		if err != nil {
			return nil, err
		}
		fam := map[bool]string{false: "meta nfproto ipv4", true: "meta nfproto ipv6"}[v6]
		if p == nil {
			if aclFamilyExists(c.Firewall, name, v6) {
				out = append(out, qosACLRule{fam, true}) // an empty list
			}
			continue
		}
		for i := range p.Rules {
			r := &p.Rules[i]
			if r.Implicit {
				continue
			}
			if r.SrcName != "" || r.DstName != "" || r.MACGroup != "" || r.MAC != nil || r.Time != nil {
				return nil, fmt.Errorf("access list %s: %s: object groups of addresses, MAC addresses and time ranges cannot classify QoS", name, r.Text)
			}
			r.Log = false
			for _, l := range nftACLRule(p, i) {
				m := strings.TrimSpace(qosACLVerdictRE.ReplaceAllString(l, ""))
				out = append(out, qosACLRule{strings.TrimSpace(fam + " " + m), r.Permit})
			}
		}
	}
	return out, nil
}

func aclFamilyExists(f *FirewallConfig, name string, v6 bool) bool {
	if v6 {
		return slices.ContainsFunc(f.IPv6AccessLists, func(l IPv6AccessList) bool { return l.Name == name })
	}
	return slices.ContainsFunc(f.ExtAccessLists, func(l ExtAccessList) bool { return l.Name == name }) ||
		slices.ContainsFunc(f.AccessLists, func(l AccessList) bool { return l.Name == name })
}

// qosKey names a counter: "qos|out|eth0|class-default/VOICE|classified".
func qosKey(dir, iface, path, what string) string {
	return "qos|" + dir + "|" + iface + "|" + path + "|" + what
}

type qosNftChain struct {
	name  string
	rules []string
}

// qosNftWriter collects chains; a chain is added once complete, after the chains
// it jumps to, so that every jump target is declared first.
type qosNftWriter struct {
	c      *Config
	chains []qosNftChain
	stash  []string // input interfaces the forward chain notes (qos_vlan.go)
	err    error
	st     *qosState // qos_inplace.go
}

func (w *qosNftWriter) add(name string, rules []string) {
	w.chains = append(w.chains, qosNftChain{name, rules})
}

func qosSetDSCP(v int) []string {
	return []string{fmt.Sprintf("meta nfproto ipv4 ip dscp set %d", v), fmt.Sprintf("meta nfproto ipv6 ip6 dscp set %d", v)}
}

// classChain writes the chains of one class and returns the name to goto.
func (w *qosNftWriter) classChain(base string, at *qosWhere, nd *qosNode, queued bool) string {
	name := base
	key := func(what string) string { return "comment " + nftQuote(qosKey(at.dir, at.iface, nd.Path, what)) }
	var rest []string
	if at.dir == qosDirIFB { // it only selects the queue: the input chain does the rest
		if len(nd.Children) > 0 {
			rest = append(rest, "goto "+w.policyChain(base+"_p", at, nd.Children, queued))
		} else {
			rest = append(rest, "meta priority set "+qosIFBIDs.of(nd)+" fwd to "+nftQuote(qosIFBName(at.iface)))
		}
		w.add(name, rest)
		return name
	}
	if s := nd.Class.SetCoS; s != nil && !queued { // a queue's priority carries it (qos_vlan.go)
		rest = append(rest, "meta priority set "+qosCoSPrio(qosMajorCoS, *s))
	}
	if s := nd.Class.SetDSCP; s != nil {
		rest = append(rest, qosSetDSCP(*s)...)
	}
	if s := nd.Class.SetPrecedence; s != nil {
		rest = append(rest, qosSetDSCP(*s*8)...)
	}
	switch {
	case len(nd.Children) > 0:
		rest = append(rest, "goto "+w.policyChain(base+"_p", at, nd.Children, queued))
	case queued:
		rest = append(rest, fmt.Sprintf("meta priority set %x:%x accept", qosMajor, nd.Minor))
	default:
		rest = append(rest, "accept")
	}
	p := nd.Class.Police
	if p == nil {
		w.add(name, append([]string{"counter " + key("classified")}, rest...))
		return name
	}
	w.policeChains(name, p, key, rest) // qos_police.go
	return name
}

// policyChain writes the chain that classifies into the classes of one policy.
func (w *qosNftWriter) policyChain(name string, at *qosWhere, nodes []*qosNode, queued bool) string {
	var rules []string
	for i, nd := range nodes {
		target := w.classChain(fmt.Sprintf("%s_%d", name, i), at, nd, queued)
		if nd.Map == nil { // class-default
			rules = append(rules, "goto "+target)
			continue
		}
		rules = append(rules, w.classMatch(nd.Map, at, target)...)
	}
	w.add(name, rules)
	return name
}

// aclChain writes an access list as a chain whose permits go to target; a deny or
// the end returns to the caller.
func (w *qosNftWriter) aclChain(name, acl string, at *qosWhere, target string) string {
	rs, err := qosACLRules(w.c, acl)
	if err != nil && w.err == nil {
		w.err = err
	}
	var rules []string
	for _, r := range rs {
		if at.dir == qosDirIFB {
			r.match = strings.NewReplacer("meta nfproto ipv4", "meta protocol ip", "meta nfproto ipv6", "meta protocol ip6").Replace(r.match)
		}
		if r.permit {
			rules = append(rules, r.match+" goto "+target)
		} else {
			rules = append(rules, r.match+" return")
		}
	}
	w.add(name, rules)
	return name
}

// classMatch is the rules that send a class-map's packets to target.
func (w *qosNftWriter) classMatch(cm *QoSClassMap, at *qosWhere, target string) []string {
	var rules []string
	netdev := at.dir == qosDirIFB
	if cm.MatchAny {
		for i, m := range cm.Matches {
			if m.AccessGroup != "" {
				rules = append(rules, "jump "+w.aclChain(fmt.Sprintf("%s_a%d", target, i), m.AccessGroup, at, target))
				continue
			}
			for _, c := range w.qosMatchConds(m, at) {
				rules = append(rules, c.rule("goto "+target, netdev))
			}
		}
		return rules
	}
	conds := []qosCond{{"", ""}}
	acl := ""
	for _, m := range cm.Matches {
		if m.AccessGroup != "" {
			acl = m.AccessGroup
			continue
		}
		conds = qosAnd(conds, w.qosMatchConds(m, at))
	}
	verdict := "goto " + target
	if acl != "" {
		verdict = "jump " + w.aclChain(target+"_a", acl, at, target)
	}
	for _, c := range conds {
		rules = append(rules, c.rule(verdict, netdev))
	}
	return rules
}

// qosQueued says whether an output policy builds an HTB tree whose leaves the
// classification selects with skb->priority (not for a cake root).
func qosQueued(q *QoSConfig, pm *QoSPolicyMap) bool {
	return q.queuing(pm) && !qosCakeRoot(pm)
}

// qosCakeRoot: a policy that is only class-default, shaped, with "fair-queue cake",
// is one cake qdisc with the shaper's bandwidth (cake shapes better than HTB).
func qosCakeRoot(pm *QoSPolicyMap) bool {
	d := pm.Default
	return len(pm.Classes) == 0 && d != nil && d.FairQueue == "cake" && (d.ShapeBps != 0 || d.ShapePercent != 0) &&
		d.ServicePolicy == "" && d.BandwidthKbps == 0 && d.BandwidthPercent == 0 && d.BandwidthRemaining == 0 &&
		d.PriorityKbps == 0 && d.PriorityPercent == 0
}

// qosNftScript replaces table inet bgprouter_qos; "" when no interface has a policy.
func qosNftScript(c *Config) (string, error) { return qosNftScriptAt(c, nil) }

// qosNftScriptAt is the script for a router whose classes have numbers and counters already.
func qosNftScriptAt(c *Config, st *qosState) (string, error) {
	q := c.QoS
	if q == nil || len(qosPolicies(c)) == 0 && q.ControlPlane == "" {
		return "", nil
	}
	if st == nil {
		st = &qosState{pre: planQoSPre(c)}
	}
	w := &qosNftWriter{c: c, st: st}
	var in, out []string
	var pre [][2]string // the tunnels' packets: a port, the chain of its policy
	for i, qi := range q.Interfaces {
		if pm := q.policyMap(qi.Input); pm != nil {
			at := qosAt(c, pm, qosDirIn, qi.Name)
			ch := w.policyChain(fmt.Sprintf("i%d", i), at, st.tree(q, pm, qosDirIn, qi.Name), false)
			in = append(in, "iifname "+at.set()+" jump "+ch)
		}
		if pm := q.policyMap(qi.Output); pm != nil {
			at := qosAt(c, pm, qosDirOut, qi.Name)
			nodes, from := st.tree(q, pm, qosDirOut, qi.Name), len(w.chains)
			ch := w.policyChain(fmt.Sprintf("o%d", i), at, nodes, qosQueued(q, pm))
			if f := st.pre.field(qi.Name); f != nil {
				w.preRules(from, f, nodes) // qos_preclass.go
				out = append(out, st.pre.tagRule(at.set(), qi.Name))
				pre = append(pre, [2]string{fmt.Sprintf("pre_%d", i), ch})
			}
			out = append(out, "oifname "+at.set()+" jump "+ch)
		}
	}
	cp := w.controlPlane() // copp.go
	if w.err != nil {
		return "", w.err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", qosTable, qosTable, qosTable)
	if len(cp) > 0 {
		b.WriteString(coppSets)
	}
	for _, ch := range w.chains {
		fmt.Fprintf(&b, "  chain %s {\n", ch.name)
		for _, r := range ch.rules {
			fmt.Fprintf(&b, "    %s\n", r)
		}
		b.WriteString("  }\n")
	}
	// input policies police and mark in prerouting; output ones run in postrouting,
	// before source NAT, at the mangle priority. The control plane's policy runs where
	// packets enter the router itself, before the firewall (priority filter).
	for _, base := range []struct {
		name, hook string
		rules      []string
	}{{"input", "prerouting", in}, {"output", "postrouting", out},
		{"input_interface", "forward", w.stashRules()}, {"control_plane", "input", cp}} {
		if len(base.rules) == 0 {
			continue
		}
		fmt.Fprintf(&b, "  chain %s {\n    type filter hook %s priority mangle; policy accept;\n", base.name, base.hook)
		for _, r := range base.rules {
			fmt.Fprintf(&b, "    %s\n", r)
		}
		b.WriteString("  }\n")
	}
	// each policy in a chain of its own, so that its "accept" does not end the others. Before
	// "output": a policy of the tunnel's own may set a DSCP, and its choice of a queue stays
	for _, p := range pre {
		fmt.Fprintf(&b, "  chain %s {\n    type filter hook postrouting priority mangle - 1; policy accept;\n    oifname %s jump %s\n  }\n", p[0], st.pre.devs(), p[1])
	}
	b.WriteString("}\n")
	return st.startCounters(b.String()), nil
}

const qosNftClear = "table inet " + qosTable + "\ndelete table inet " + qosTable + "\n"

// ---------------------------------------------------------------- tc

// qosRates gives each class its guaranteed rate and its ceiling, within parent
// (bit/s): priority and bandwidth first, "bandwidth remaining" shares what
// priority classes leave, classes without either share what is left over
// equally. A class's shaper caps both; a priority class is capped at its rate.
// parent is what the guarantees share: the parent's shaper, or its bandwidth when it
// has none (ceil is then what a class may borrow up to).
func qosRates(nodes []*qosNode, parent, ceil uint64) {
	pct := func(p int) uint64 { return parent / 100 * uint64(p) }
	var prio, assigned uint64
	for _, nd := range nodes {
		cl := nd.Class
		switch {
		case cl.PriorityKbps != 0:
			nd.Rate = cl.PriorityKbps * 1000
			prio += nd.Rate
		case cl.PriorityPercent != 0:
			nd.Rate = pct(cl.PriorityPercent)
			prio += nd.Rate
		case cl.BandwidthKbps != 0:
			nd.Rate = cl.BandwidthKbps * 1000
		case cl.BandwidthPercent != 0:
			nd.Rate = pct(cl.BandwidthPercent)
		default:
			nd.Rate = 0
		}
		assigned += nd.Rate
	}
	left := uint64(0)
	if parent > prio {
		left = parent - prio
	}
	for _, nd := range nodes {
		if r := nd.Class.BandwidthRemaining; r != 0 {
			nd.Rate = left / 100 * uint64(r)
			assigned += nd.Rate
		}
	}
	// with an order of borrowing, what no class was promised is promised to nobody: a class
	// without a rate would hold it against those that come first
	excess := slices.ContainsFunc(nodes, func(nd *qosNode) bool { return nd.Class.ExcessPriority != 0 })
	var none []*qosNode
	for _, nd := range nodes {
		if nd.Rate == 0 {
			none = append(none, nd)
		}
	}
	if len(none) > 0 {
		spare := uint64(0)
		if parent > assigned {
			spare = parent - assigned
		}
		for _, nd := range none {
			nd.Rate = spare / uint64(len(none))
			if excess {
				nd.Rate = min(nd.Rate, parent/100)
			}
		}
	}
	for _, nd := range nodes {
		cl := nd.Class
		nd.Ceil = ceil
		switch {
		case cl.ShapeBps != 0:
			nd.Ceil = min(ceil, cl.ShapeBps)
		case cl.ShapePercent != 0:
			nd.Ceil = pct(cl.ShapePercent)
		}
		if cl.PriorityKbps != 0 || cl.PriorityPercent != 0 {
			nd.Ceil = min(nd.Ceil, nd.Rate) // policed to its rate, as IOS does under congestion
		}
		nd.Rate = max(min(nd.Rate, nd.Ceil), 8000)
		nd.Ceil = max(nd.Ceil, nd.Rate)
		if len(nd.Children) > 0 {
			base := nd.Ceil
			if cl.ShapeBps == 0 && cl.ShapePercent == 0 {
				base = nd.Rate
			}
			qosRates(nd.Children, base, nd.Ceil)
		}
	}
}

// qosQuantum is HTB's deficit round robin quantum: a tenth of a second at the
// rate in bytes, between one packet and 200 kB (HTB's limits).
func qosQuantum(rate uint64) uint64 { return min(max(rate/8/10, 1514), 200000) }

// qosLeaf is the qdisc under a leaf class ("" keeps HTB's default FIFO).
func qosLeaf(cl QoSClass, rate uint64) string {
	switch {
	case cl.FairQueue == "fq-codel" && cl.QueueLimit != 0:
		return fmt.Sprintf("fq_codel limit %d", cl.QueueLimit)
	case cl.FairQueue == "fq-codel":
		return "fq_codel"
	case cl.FairQueue == "cake":
		return "cake unlimited" + cl.cakeOptions()
	case cl.RandomDetect:
		limit := 64
		if cl.QueueLimit != 0 {
			limit = cl.QueueLimit
		}
		return fmt.Sprintf("red limit %d avpkt 1000 adaptive harddrop bandwidth %dbit", limit*1514, rate)
	case cl.QueueLimit != 0:
		return fmt.Sprintf("pfifo limit %d", cl.QueueLimit)
	}
	return ""
}

func qosDefaultLeaf(nodes []*qosNode) *qosNode {
	d := nodes[len(nodes)-1]
	if len(d.Children) > 0 {
		return qosDefaultLeaf(d.Children)
	}
	return d
}

// qosTCPlan is the tc batch that builds an output policy's queues on a device
// whose root is free (ours removed), and the tree with its rates for "show".
type qosTCPlan struct {
	Batch []string
	Nodes []*qosNode
	Rate  uint64 // the root's rate
}

// planQoSTC builds the queues of an output policy. linkRate is the device's speed
// in bit/s (0: unknown); it is the root rate unless class-default shapes the
// whole policy, and what percentages at the top level are of.
func planQoSTC(q *QoSConfig, pm *QoSPolicyMap, dev string, linkRate uint64) (*qosTCPlan, error) {
	return planQueues(pm, qosTree(q, pm), dev, linkRate, 0, qosOutIDs)
}

// planQueues: header is the length of the link header in the size of the device's packets.
func planQueues(pm *QoSPolicyMap, nodes []*qosNode, dev string, linkRate uint64, header int, ids qosIDs) (*qosTCPlan, error) {
	root := linkRate
	if root == 0 {
		for _, cl := range pm.all() {
			if cl.BandwidthPercent != 0 || cl.PriorityPercent != 0 || cl.ShapePercent != 0 {
				return nil, fmt.Errorf("the speed of %s is unknown: percentages at the top of policy-map %s need it (use absolute rates or shape average in bit/s)", dev, pm.Name)
			}
		}
		root = 10_000_000_000 // a virtual device: no limit of its own
	}
	plan := &qosTCPlan{Nodes: nodes}
	if qosCakeRoot(pm) {
		d := nodes[0]
		rate := d.Class.ShapeBps
		if d.Class.ShapePercent != 0 {
			rate = root / 100 * uint64(d.Class.ShapePercent)
		}
		d.Rate, d.Ceil, plan.Rate = rate, rate, rate
		plan.Batch = []string{fmt.Sprintf("qdisc replace dev %s root handle %x: cake bandwidth %dbit%s", dev, ids.major, rate, d.Class.cakeOptions()+d.Class.cakeOverhead(header))}
		return plan, nil
	}
	// a shaper in a lone class-default shapes the whole interface
	var top qosCost
	if len(pm.Classes) == 0 {
		if pm.Default != nil {
			top = pm.Default.cost(top, header)
		}
		switch d := pm.Default; {
		case d != nil && d.ShapeBps != 0:
			root = min(root, d.ShapeBps)
		case d != nil && d.ShapePercent != 0:
			root = root / 100 * uint64(d.ShapePercent)
		}
	}
	qosRates(nodes, root, root)
	plan.Rate = root
	b := []string{
		fmt.Sprintf("qdisc replace dev %s root handle %x: htb default %x", dev, ids.major, ids.minor(qosDefaultLeaf(nodes))),
		fmt.Sprintf("class replace dev %s parent %x: classid %x:1 htb rate %dbit ceil %dbit quantum %d", dev, ids.major, ids.major, root, root, qosQuantum(root)) + top.htb(),
	}
	level := 1
	if qosHasExcess(nodes) {
		level = qosExcessDefault
	}
	var walk func(nodes []*qosNode, parent uint32, cost qosCost, level int)
	walk = func(nodes []*qosNode, parent uint32, cost qosCost, level int) {
		for _, nd := range nodes {
			cost, prio := nd.Class.cost(cost, header), level
			if nd.Class.ExcessPriority != 0 {
				prio = nd.Class.ExcessPriority
			}
			below := prio
			if nd.Class.PriorityKbps != 0 || nd.Class.PriorityPercent != 0 {
				prio = 0
			}
			line := fmt.Sprintf("class replace dev %s parent %x:%x classid %x:%x htb rate %dbit ceil %dbit prio %d quantum %d",
				dev, ids.major, parent, ids.major, ids.minor(nd), nd.Rate, nd.Ceil, prio, qosQuantum(nd.Rate))
			if nd.Class.PriorityBurst != 0 {
				line += fmt.Sprintf(" burst %d", nd.Class.PriorityBurst)
			}
			b = append(b, line+cost.htb())
			if len(nd.Children) > 0 {
				walk(nd.Children, ids.minor(nd), cost, below)
			} else if l := qosLeaf(nd.Class, nd.Rate); l != "" {
				b = append(b, fmt.Sprintf("qdisc replace dev %s parent %x:%x handle %x: %s", dev, ids.major, ids.minor(nd), ids.minor(nd), l))
			}
		}
	}
	walk(nodes, 1, top, level)
	plan.Batch = b
	return plan, nil
}
