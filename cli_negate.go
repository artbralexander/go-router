package main

import (
	"slices"
	"strings"
)

// negateCascade removes the lines that a "no" leaves behind and that would otherwise
// bring back what was just removed. On IOS such lines are inert ("lldp timer" without
// "lldp run"); in bgprouter's model they imply their parent, so leaving them would make
// the "no" a silent no-op. Removing a routing process also takes its interface
// statements with it, as IOS does.
func (s *cfgSession) negateCascade(canon []string) {
	if s.mode() != modeGlobal || len(canon) < 2 {
		return
	}
	inInterfaces := func(drop func(text string) bool) {
		for _, l := range s.tree {
			if strings.HasPrefix(l.text, "interface ") {
				l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool { return drop(c.text) })
			}
		}
	}
	global := func(prefix string) {
		s.tree = slices.DeleteFunc(s.tree, func(l *cfgLine) bool { return strings.HasPrefix(l.text, prefix) })
	}
	switch {
	case canon[0] == "router" && canon[1] == "ospf": // one instance per VRF (igp_vrf.go)
		s.negateIGPInterfaces("router ospf", canon, func(t string) bool { return strings.HasPrefix(t, "ip ospf ") })
	case len(canon) >= 3 && canon[0] == "ipv6" && canon[1] == "router" && canon[2] == "ospf":
		s.negateIGPInterfaces("ipv6 router ospf", canon, func(t string) bool { return strings.HasPrefix(t, "ipv6 ospf ") })
	case canon[0] == "router" && canon[1] == "isis":
		s.negateIGPInterfaces("router isis", canon, func(t string) bool { return strings.HasPrefix(t, "ip router isis") || strings.HasPrefix(t, "isis ") })
	case len(canon) == 3 && canon[0] == "zone" && canon[1] == "security":
		inInterfaces(func(t string) bool { return t == "zone-member security "+canon[2] })
	case canon[0] == "lldp" && canon[1] == "run":
		global("lldp ")
	case canon[0] == "spanning-tree" && canon[1] == "mode":
		global("spanning-tree ")
	}
}

// negatePeerGroup completes "no neighbor NAME peer-group": any other line of the group, and
// any line that uses it, would define the group again.
func (s *cfgSession) negatePeerGroup(canon []string) {
	if len(canon) != 3 || canon[0] != "neighbor" || canon[2] != "peer-group" || s.mode() != modeBGP || len(s.stack) == 0 {
		return
	}
	var drop func(l *cfgLine)
	drop = func(l *cfgLine) {
		l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool {
			f := strings.Fields(c.text)
			if strings.HasPrefix(c.text, "no neighbor "+canon[1]+" ") {
				return true
			}
			return strings.HasPrefix(c.text, "neighbor "+canon[1]+" ") ||
				len(f) >= 4 && f[len(f)-2] == "peer-group" && f[len(f)-1] == canon[1] && (f[0] == "neighbor" || f[0] == "bgp")
		})
		for _, c := range l.children {
			drop(c)
		}
	}
	drop(s.stack[len(s.stack)-1])
}
