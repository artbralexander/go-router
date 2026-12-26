package main

import (
	"net/netip"
	"slices"
	"strings"
)

// dropAddresses is what IOS does when an interface moves between VRFs: its addresses
// belong to the old routing table, so they are removed and must be entered again.
func (s *cfgSession) dropAddresses(lines []*cfgLine, action, vrf string) []*cfgLine {
	var v4, v6 bool
	lines = slices.DeleteFunc(lines, func(l *cfgLine) bool {
		is4, is6 := strings.HasPrefix(l.text, "ip address "), strings.HasPrefix(l.text, "ipv6 address ")
		v4, v6 = v4 || is4, v6 || is6
		return is4 || is6
	})
	family := "IPv4"
	switch {
	case v4 && v6:
		family = "IPv4 and IPv6"
	case v6:
		family = "IPv6"
	case !v4:
		return lines
	}
	name := strings.TrimPrefix(s.stack[len(s.stack)-1].text, "interface ")
	s.c.out.Write([]byte("% Interface " + displayName(name, s.c.cisco) + " " + family +
		" disabled and address(es) removed due to " + action + " VRF " + vrf + "\n"))
	return lines
}

// dropMulticast removes the "ip pim" and "ip igmp" lines of an interface that leaves the
// VRF from. They turn multicast routing on where the interface is, so in a table without
// an instance of its own they would start it in the default table, which nobody asked for.
// A file with such lines means what it always did.
func (s *cfgSession) dropMulticast(lines []*cfgLine, from, to string) []*cfgLine {
	if from == "" || from == to || !multicastOn(s.tree, from) || multicastOn(s.tree, "") || to != "" && multicastOn(s.tree, to) {
		return lines
	}
	n := len(lines)
	if lines = slices.DeleteFunc(lines, isMulticastLine); len(lines) < n {
		name := strings.TrimPrefix(s.stack[len(s.stack)-1].text, "interface ")
		s.c.out.Write([]byte("% Interface " + displayName(name, s.c.cisco) + " ip pim and ip igmp lines removed due to disabling VRF " +
			from + ": multicast routing is off in the default table\n"))
	}
	return lines
}

func isMulticastLine(l *cfgLine) bool {
	return strings.HasPrefix(l.text, "ip pim ") || strings.HasPrefix(l.text, "ip igmp ")
}

// multicastTable is the VRF whose multicast instance the lines of an interface belong to:
// its own if that has one, else the default table ("").
func multicastTable(tree []*cfgLine, ifc *cfgLine) string {
	for _, l := range ifc.children {
		if vrf, ok := strings.CutPrefix(l.text, "vrf forwarding "); ok && multicastOn(tree, vrf) {
			return vrf
		}
	}
	return ""
}

// multicastOn reports whether the global lines turn IPv4 multicast routing on in a VRF, or
// in the default table for "".
func multicastOn(tree []*cfgLine, vrf string) bool {
	return slices.ContainsFunc(tree, func(l *cfgLine) bool {
		f := strings.Fields(l.text)
		if len(f) < 2 || f[0] != "ip" || f[1] != "multicast-routing" && f[1] != "pim" {
			return false
		}
		if len(f) > 3 && f[2] == "vrf" {
			return f[3] == vrf
		}
		return vrf == ""
	})
}

// vrfDefined reports whether the candidate configuration has the VRF.
func (s *cfgSession) vrfDefined(name string) bool {
	return slices.ContainsFunc(s.tree, func(l *cfgLine) bool { return l.text == "vrf definition "+name })
}

// promotes reports whether the "ip address" line canon makes the secondary address of
// line the interface's primary one: the secondary is then no longer configured.
func promotes(canon []string, line string) bool {
	if len(canon) < 3 || canon[0] != "ip" || canon[1] != "address" || canon[len(canon)-1] == "secondary" {
		return false
	}
	f := strings.Fields(line)
	if len(f) < 4 || f[0] != "ip" || f[1] != "address" || f[len(f)-1] != "secondary" {
		return false
	}
	host := func(s string) string { a, _, _ := strings.Cut(s, "/"); return a }
	return host(f[2]) == host(canon[2])
}

// primaryAddr is the first IPv4 address of a list, the interface's primary one.
func primaryAddr(addrs []string) string {
	i := slices.IndexFunc(addrs, func(a string) bool {
		p, err := netip.ParsePrefix(a)
		return err == nil && p.Addr().Is4()
	})
	if i < 0 {
		return ""
	}
	return addrs[i]
}
