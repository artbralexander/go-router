package main

import (
	"net/netip"
	"slices"
	"strings"
)

// setDefault is "default COMMAND", as on IOS: the router behaves as if the command had never
// been typed. For most that is "no COMMAND". Where "no" is a setting of its own ("no cdp
// enable" keeps CDP off a port, "cdp enable" insists on it), both forms go.
func (s *cfgSession) setDefault(line string) {
	n, canon, err := s.resolve(line, true)
	if line == "" || err != nil || !n.neg || n.apply == nil {
		s.negate(line)
		return
	}
	text, list := strings.Join(canon, " "), s.container()
	*list = slices.DeleteFunc(*list, func(l *cfgLine) bool { return l.text == text || l.text == "no "+text })
}

// negateBGPShared removes the other lines that say the same as a removed BGP line. A VRF's
// neighbor has one session for both address families, so its settings (and "redistribute")
// are written in both blocks: left in the other one, the setting would come back. A peer
// group goes with everything said about it.
func (s *cfgSession) negateBGPShared(canon []string, list *[]*cfgLine) {
	switch {
	case s.mode() == modeBGPVRF && len(s.stack) >= 2:
		switch {
		case canon[0] == "redistribute":
		case canon[0] != "neighbor" || len(canon) < 3 || vrfFamilySetting(canon) || canon[2] == "interface" ||
			canon[2] == "remote-as" && !s.vrfGroupAS(canon[1]):
			return // of this address family only
		}
		for _, l := range s.vrfBGPBlocks() { // bgp_vrfgroup.go
			if &l.children != list {
				l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool { return tokensHavePrefix(c.text, canon) })
				s.negateInterfaceNeighbor(canon, &l.children)
			}
		}
	}
}

// negateBGPElsewhere removes a BGP line that can be typed in one block and is shown in another:
// "redistribute connected" typed after "router bgp" is shown under "address-family ipv4
// unicast", and "neighbor X next-hop-self" typed there is shown above. "no" must work where the
// line was typed. The line is the same setting only if the configuration reads the same with
// the line here as there: a neighbor's route-map in another family is not.
func (s *cfgSession) negateBGPElsewhere(canon []string, list *[]*cfgLine) (removed int) {
	if s.mode() != modeBGP && s.mode() != modeBGPAF || len(s.stack) == 0 || len(canon) < 2 {
		return 0
	}
	top := s.stack[0]
	blocks := []*cfgLine{top}
	for _, l := range top.children {
		if strings.HasPrefix(l.text, "address-family ") && !strings.Contains(l.text, " vrf ") {
			blocks = append(blocks, l)
		}
	}
	text := strings.Join(canon, " ")
	want, ok := "", false
	reads := func() string {
		got, valid := s.reads()
		if !valid {
			return ""
		}
		return cfgLineSet(got)
	}
	tries := 0
	for _, b := range blocks {
		if &b.children == list {
			continue
		}
		for _, l := range slices.Clone(b.children) {
			here := l.text
			if !tokensHavePrefix(l.text, canon) {
				// the same in another notation: "network 192.0.2.0/24" is shown with a mask, and
				// "next-hop-self force" as "next-hop-self all"
				k := 1
				if canon[0] == "neighbor" {
					k = 3
				}
				if len(canon) < k || !tokensHavePrefix(l.text, canon[:k]) || tries >= 64 {
					continue
				}
				here = text
			}
			tries++
			if !ok {
				if want, ok = reads(), true; want == "" {
					return removed
				}
			}
			was, there := *list, b.children
			b.children = slices.DeleteFunc(slices.Clone(there), func(c *cfgLine) bool { return c == l })
			*list = append(slices.Clone(*list), &cfgLine{text: here})
			same := reads() == want
			*list, b.children = was, there
			if same {
				b.children = slices.DeleteFunc(b.children, func(c *cfgLine) bool { return c == l })
				want, ok = "", false
				removed++
			}
		}
	}
	return removed
}

// cfgLineSet is a configuration as a set of lines, each with the blocks it is in, so that two
// that differ in the order of lines only are equal.
func cfgLineSet(text string) string {
	var out, path []string
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimLeft(l, " ")
		if t == "" || t == "!" {
			continue
		}
		depth := min(len(l)-len(t), len(path))
		path = append(path[:depth], t)
		out = append(out, strings.Join(path, "\x00"))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// negateCascade removes the lines that a "no" leaves behind and that would otherwise
// bring back what was just removed. On IOS such lines are inert ("lldp timer" without
// "lldp run"); in bgprouter's model they imply their parent, so leaving them would make
// the "no" a silent no-op. Removing a routing process also takes its interface
// statements with it, as IOS does.
func (s *cfgSession) negateCascade(canon []string) {
	// "isis metric" and the like put the interface into IS-IS by themselves
	if len(canon) >= 3 && len(s.stack) > 0 && strings.HasPrefix(s.stack[0].text, "interface ") && strings.HasPrefix(strings.Join(canon, " "), "ip router isis") {
		block := s.stack[len(s.stack)-1]
		block.children = slices.DeleteFunc(block.children, func(c *cfgLine) bool { return strings.HasPrefix(c.text, "isis ") })
	}
	if s.mode() == modeOSPFv3 && canon[0] == "address-family" {
		s.negateOSPFv3Family(canon) // ios_ospfv3.go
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
	case len(canon) >= 4 && canon[0] == "ipv6" && canon[1] == "router" && canon[2] == "rip":
		s.negateIGPInterfaces("ipv6 router rip", canon, func(t string) bool { return strings.HasPrefix(t, "ipv6 rip "+canon[3]+" ") })
	case len(canon) >= 3 && canon[0] == "router" && canon[1] == "eigrp":
		inInterfaces(func(t string) bool {
			return strings.HasPrefix(strings.TrimPrefix(t, "no "), "ip ") && strings.Contains(t+" ", " eigrp "+canon[2]+" ")
		})
	case len(canon) >= 4 && canon[0] == "ipv6" && canon[1] == "router" && canon[2] == "eigrp":
		inInterfaces(func(t string) bool {
			return strings.HasPrefix(strings.TrimPrefix(t, "no "), "ipv6 ") && strings.Contains(t+" ", " eigrp "+canon[3]+" ")
		})
	case len(canon) >= 3 && canon[0] == "router" && canon[1] == "ospfv3":
		inInterfaces(func(t string) bool { return tokensHavePrefix(t, []string{"ospfv3", canon[2]}) }) // ios_ospfv3.go
	case canon[0] == "router" && canon[1] == "babel":
		s.negateIGPInterfaces("router babel", canon, func(t string) bool {
			return strings.HasPrefix(t, "babel ") || strings.HasPrefix(t, "no babel ")
		})
	case canon[0] == "router" && canon[1] == "isis":
		s.negateIGPInterfaces("router isis", canon, func(t string) bool {
			return strings.HasPrefix(t, "ip router isis") || strings.HasPrefix(t, "ipv6 router isis") || strings.HasPrefix(t, "isis ")
		})
	case len(canon) == 3 && canon[0] == "ip" && canon[1] == "sla" && atoi(canon[2]) > 0: // its schedule and reactions go with it
		s.tree = slices.DeleteFunc(s.tree, func(l *cfgLine) bool {
			f := strings.Fields(l.text)
			if len(f) < 4 || f[0] != "ip" || f[1] != "sla" {
				return false
			}
			return (f[2] == "schedule" || f[2] == "reaction-configuration" || f[2] == "reaction-trigger") && f[3] == canon[2] ||
				f[2] == "reaction-trigger" && len(f) > 4 && f[4] == canon[2]
		})
	case len(canon) == 3 && canon[0] == "zone" && canon[1] == "security":
		inInterfaces(func(t string) bool { return t == "zone-member security "+canon[2] })
	case len(canon) == 4 && canon[0] == "crypto" && canon[1] == "pki" && canon[2] == "trustpoint":
		// the certificates belong to the trustpoint: a chain without one is refused
		s.tree = slices.DeleteFunc(s.tree, func(l *cfgLine) bool { return l.text == "crypto pki certificate chain "+canon[3] })
	case canon[0] == "ip" && canon[1] == "msdp": // every line about the peer goes with it, as on IOS
		if i := slices.Index(canon, "peer"); i > 0 && canon[i-1] != "password" && len(canon) > i+1 {
			s.tree = slices.DeleteFunc(s.tree, func(l *cfgLine) bool {
				return tokensHavePrefix(l.text, canon[:i]) && slices.Contains(strings.Fields(l.text), canon[i+1])
			})
		}
	case canon[0] == "lldp" && canon[1] == "run":
		global("lldp ")
	case canon[0] == "spanning-tree" && canon[1] == "mode":
		global("spanning-tree ")
		global("no spanning-tree ")
	case strings.Join(canon, " ") == "spanning-tree extend system-id": // rapid-pvst means a tree per VLAN only with it (ios_stp.go)
		for _, l := range s.tree {
			if l.text == "spanning-tree mode rapid-pvst" {
				l.text = "spanning-tree mode rstp"
			}
		}
	}
}

// negateBundle removes the lines that the router shows for one typed line which stands for
// several: "no route-target both X" takes the import and the export away.
func (s *cfgSession) negateBundle(canon []string, list *[]*cfgLine) int {
	var lines []string
	switch text := strings.Join(canon, " "); {
	case s.mode() == modeEVI && len(canon) == 3 && strings.HasPrefix(text, "route-target both "):
		lines = []string{"route-target import " + canon[2], "route-target export " + canon[2]}
	case s.mode() == modeVNI && len(canon) == 4 && strings.HasPrefix(text, "route-target both ") && canon[3] == "stitching":
		lines = []string{"route-target import " + canon[2] + " stitching", "route-target export " + canon[2] + " stitching"}
	case s.mode() == modeGlobal && text == "errdisable recovery cause all":
		for _, c := range errDisCauses {
			lines = append(lines, "errdisable recovery cause "+c.name)
		}
	}
	before := len(*list)
	*list = slices.DeleteFunc(*list, func(l *cfgLine) bool { return slices.Contains(lines, l.text) })
	return before - len(*list)
}

// negatePeerGroup completes "no neighbor NAME peer-group": any other line of the group, and
// any line that uses it, would define the group again.
func (s *cfgSession) negatePeerGroup(canon []string) {
	if len(canon) != 3 || canon[0] != "neighbor" || canon[2] != "peer-group" || s.mode() != modeBGP && s.mode() != modeBGPVRF || len(s.stack) == 0 {
		return
	}
	var drop func(l *cfgLine)
	drop = func(l *cfgLine) {
		for _, c := range l.children {
			// an interface neighbor stays one, without the group
			if head, ok := strings.CutSuffix(c.text, " peer-group "+canon[1]); ok && strings.HasPrefix(c.text, "neighbor ") && strings.Contains(c.text, " interface ") {
				c.text = head
			}
		}
		l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool {
			f := strings.Fields(c.text)
			if strings.HasPrefix(c.text, "no neighbor "+canon[1]+" ") {
				return true
			}
			return strings.HasPrefix(c.text, "neighbor "+canon[1]+" ") ||
				len(f) >= 4 && f[len(f)-2] == "peer-group" && f[len(f)-1] == canon[1] && (f[0] == "neighbor" || f[0] == "bgp")
		})
		for _, c := range l.children {
			if !strings.Contains(c.text, " vrf ") { // a VRF's group of that name is another one
				drop(c)
			}
		}
	}
	if s.mode() == modeBGPVRF {
		if _, err := netip.ParseAddr(canon[1]); err != nil && !s.vrfInterfaceNeighbor(canon[1]) {
			for _, l := range s.vrfBGPBlocks() { // one group for both address families
				drop(l)
			}
		}
		return
	}
	drop(s.stack[len(s.stack)-1])
}
