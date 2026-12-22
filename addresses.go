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
