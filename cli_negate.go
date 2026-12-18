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
	remains := func(prefix string) bool {
		return slices.ContainsFunc(s.tree, func(l *cfgLine) bool { return strings.HasPrefix(l.text, prefix) })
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
	case canon[0] == "router" && canon[1] == "ospf" && !remains("router ospf "):
		inInterfaces(func(t string) bool { return strings.HasPrefix(t, "ip ospf ") })
	case len(canon) >= 3 && canon[0] == "ipv6" && canon[1] == "router" && canon[2] == "ospf" && !remains("ipv6 router ospf "):
		inInterfaces(func(t string) bool { return strings.HasPrefix(t, "ipv6 ospf ") })
	case canon[0] == "router" && canon[1] == "isis":
		inInterfaces(func(t string) bool {
			return strings.HasPrefix(t, "isis ") || t == "ip router isis" || strings.HasPrefix(t, "ip router isis ") ||
				t == "ipv6 router isis" || strings.HasPrefix(t, "ipv6 router isis ")
		})
	case len(canon) == 3 && canon[0] == "zone" && canon[1] == "security":
		inInterfaces(func(t string) bool { return t == "zone-member security "+canon[2] })
	case canon[0] == "lldp" && canon[1] == "run":
		global("lldp ")
	case canon[0] == "spanning-tree" && canon[1] == "mode":
		global("spanning-tree ")
	}
}
