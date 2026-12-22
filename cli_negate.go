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
	if n := len(s.stack); n > 0 && len(canon) >= 3 && strings.HasPrefix(s.stack[n-1].text, "interface ") &&
		canon[0] == "ip" && canon[1] == "router" && canon[2] == "isis" {
		// "isis metric 20" on its own runs IS-IS on the interface
		s.stack[n-1].children = slices.DeleteFunc(s.stack[n-1].children, func(c *cfgLine) bool { return strings.HasPrefix(c.text, "isis ") })
		return
	}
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
