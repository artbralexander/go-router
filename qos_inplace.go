package main

// Changing a policy that is in use (docs/qos.md, "Changes"): a class keeps its number, its
// queue and its counters as long as the policy has it, and tc changes only what differs.

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// qosState is what the classes of the policies in use have already: their numbers and the
// counters of the rules. nil is a router that starts.
type qosState struct {
	minors   map[string]map[string]uint32 // "out|eth0" -> path of a class -> its number
	counters map[string]qosCounter        // the start values, by the key without "qos|"
	pre      *qosPre                      // qos_preclass.go
}

func qosAttach(dir, iface string) string { return dir + "|" + iface }

// tree is qosTree with the numbers the classes have.
func (s *qosState) tree(q *QoSConfig, pm *QoSPolicyMap, dir, iface string) []*qosNode {
	nodes := qosTree(q, pm)
	if s == nil || s.minors[qosAttach(dir, iface)] == nil {
		return nodes
	}
	have := s.minors[qosAttach(dir, iface)]
	var walk func(nodes []*qosNode)
	walk = func(nodes []*qosNode) {
		for _, nd := range nodes {
			if m, ok := have[nd.Path]; ok {
				nd.Minor = m
			}
			walk(nd.Children)
		}
	}
	walk(nodes)
	return nodes
}

// qosAssign numbers the classes of a tree: those in old keep theirs, new ones get the lowest
// free numbers. Without old that is the order of the tree, as after a start.
func qosAssign(nodes []*qosNode, old map[string]uint32) map[string]uint32 {
	out, used := map[string]uint32{}, map[uint32]bool{}
	var walk func(nodes []*qosNode, f func(nd *qosNode))
	walk = func(nodes []*qosNode, f func(nd *qosNode)) {
		for _, nd := range nodes {
			f(nd)
			walk(nd.Children, f)
		}
	}
	walk(nodes, func(nd *qosNode) {
		if m, ok := old[nd.Path]; ok {
			out[nd.Path], used[m] = m, true
		}
	})
	n := 0
	walk(nodes, func(nd *qosNode) {
		if _, ok := out[nd.Path]; ok {
			return
		}
		for used[qosMinor(n)] {
			n++
		}
		out[nd.Path], used[qosMinor(n)] = qosMinor(n), true
	})
	return out
}

// qosPolicies are the attached policies by attachment.
func qosPolicies(c *Config) map[string]string {
	out := map[string]string{}
	if c.QoS == nil {
		return out
	}
	for _, qi := range c.QoS.Interfaces {
		if qi.Input != "" {
			out[qosAttach(qosDirIn, qi.Name)] = qi.Input
		}
		if qi.Output != "" {
			out[qosAttach(qosDirOut, qi.Name)] = qi.Output
		}
	}
	if c.QoS.ControlPlane != "" {
		out[qosAttach(qosDirCP, coppIface)] = c.QoS.ControlPlane
	}
	return out
}

// next is the state for a new configuration: an interface that keeps its policy-map keeps
// numbers and counters. Another policy-map starts anew.
func (rt *qosRuntime) next(c *Config) *qosState {
	st := &qosState{minors: map[string]map[string]uint32{}, counters: map[string]qosCounter{}}
	now := qosPolicies(c)
	kept := map[string]bool{}
	for at, name := range now {
		var old map[string]uint32
		if rt.policies[at] == name {
			kept[at] = true
			if rt.state != nil {
				old = rt.state.minors[at]
			}
		}
		st.minors[at] = qosAssign(qosTree(c.QoS, c.QoS.policyMap(name)), old)
	}
	if len(kept) > 0 {
		if have, err := qosCountersNow(); err == nil {
			for k, v := range have {
				if p := strings.SplitN(k, "|", 3); len(p) == 3 && kept[qosAttach(p[0], p[1])] {
					st.counters[k] = v
				}
			}
		}
	}
	return st
}

var qosCounterSetRE = regexp.MustCompile(`(?m)\bcounter\b([^"\n]*comment "qos\|([^"\n]+)")`)

// startCounters writes the counters' start values into a script. Rules that share a key
// (one per address family) add up, so the first one gets the value.
func (s *qosState) startCounters(script string) string {
	if s == nil || len(s.counters) == 0 {
		return script
	}
	left := maps.Clone(s.counters)
	return qosCounterSetRE.ReplaceAllStringFunc(script, func(m string) string {
		x := qosCounterSetRE.FindStringSubmatch(m)
		v, ok := left[x[2]]
		if !ok || v == (qosCounter{}) {
			return m
		}
		delete(left, x[2])
		return fmt.Sprintf("counter packets %d bytes %d%s", v.pkts, v.bytes, x[1])
	})
}

// ---------------------------------------------------------------- tc

// qosTCLine is a line of a plan: what it makes.
type qosTCLine struct {
	id     string // "root", "class 4242:10", "qdisc 4242:10"
	parent string
	conf   string // what follows
	line   string
}

func qosTCLineOf(line string) qosTCLine {
	f := strings.Fields(line)
	l := qosTCLine{line: line}
	after := func(word string) string {
		if i := slices.Index(f, word); i >= 0 && i+1 < len(f) {
			return f[i+1]
		}
		return ""
	}
	switch {
	case f[0] == "class":
		l.id, l.parent = "class "+after("classid"), after("parent")
		l.conf = line[strings.Index(line, " htb ")+1:]
	case slices.Contains(f[:min(len(f), 5)], "root"):
		l.id = "root"
		_, l.conf, _ = strings.Cut(line, ": ")
	default:
		l.id = "qdisc " + after("parent")
		_, l.conf, _ = strings.Cut(line[strings.Index(line, " handle "):], ": ")
	}
	return l
}

var qosNumberRE = regexp.MustCompile(`\d+`)

// qosSameShape: the same discipline with the same options, so that only numbers differ. A
// discipline keeps an option that a change does not name.
func qosSameShape(a, b string) bool {
	return qosNumberRE.ReplaceAllString(a, "N") == qosNumberRE.ReplaceAllString(b, "N")
}

// qosTCChange turns a device's tree into another. It is false when the tree must be built
// anew.
func qosTCChange(dev string, old, now []string) ([]string, bool) {
	have, want := map[string]qosTCLine{}, map[string]qosTCLine{}
	for _, l := range old {
		x := qosTCLineOf(l)
		have[x.id] = x
	}
	for _, l := range now {
		x := qosTCLineOf(l)
		want[x.id] = x
	}
	var out []string
	if a, b := have["root"], want["root"]; a.line != b.line {
		// HTB cannot change its default class; cake changes everything but a missing option
		if !strings.HasPrefix(a.conf, "cake ") || !qosSameShape(a.conf, b.conf) {
			return nil, false
		}
	}
	// leaf disciplines that go or become others, then classes, the innermost first
	for _, l := range old {
		x := qosTCLineOf(l)
		if !strings.HasPrefix(x.id, "qdisc ") {
			continue
		}
		if y, ok := want[x.id]; !ok || !qosSameShape(x.conf, y.conf) {
			parent := strings.TrimPrefix(x.id, "qdisc ")
			out = append(out, fmt.Sprintf("qdisc del dev %s parent %s", dev, parent))
			delete(have, x.id)
		}
	}
	for _, l := range slices.Backward(old) {
		x := qosTCLineOf(l)
		if !strings.HasPrefix(x.id, "class ") {
			continue
		}
		y, ok := want[x.id]
		if ok && y.parent != x.parent {
			return nil, false
		}
		if !ok {
			out = append(out, fmt.Sprintf("class del dev %s classid %s", dev, strings.TrimPrefix(x.id, "class ")))
		}
	}
	for _, l := range now {
		if x := qosTCLineOf(l); have[x.id].line != l {
			out = append(out, l)
		}
	}
	return out, true
}
