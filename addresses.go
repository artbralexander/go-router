package main

import (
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

// vrfDefined reports whether the candidate configuration has the VRF.
func (s *cfgSession) vrfDefined(name string) bool {
	return slices.ContainsFunc(s.tree, func(l *cfgLine) bool { return l.text == "vrf definition "+name })
}
