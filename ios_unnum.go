package main

import (
	"net/netip"
	"slices"
	"strings"
)

// Grammar and rendering of BGP unnumbered (bgp_unnum.go), as in FRR:
//
//	neighbor IFNAME interface [v6only] [remote-as <ASN|external|internal> | peer-group NAME]
//
// The other neighbor commands take the interface name in place of the address. A name
// without an "interface" line is a peer group, as before.

const groupOrIface = "Peer-group name, or the interface of an unnumbered neighbor"

// neighborNameParam is the neighbor given by name.
func neighborNameParam(help string, children ...*cliNode) *cliNode {
	n := param("PEER-GROUP", help, children...)
	n.interfaceArg = true
	return n
}

func interfaceNeighborNode() *cliNode {
	set := func(b *iosB, t []string) error {
		n := b.interfaceNeighbor(t[1])
		n.V6Only = false
		for i := 3; i < len(t); i++ {
			switch t[i] {
			case "v6only":
				n.V6Only = true
			case "external", "internal":
				n.RemoteAS, n.RemoteASType = 0, t[i]
			case "remote-as":
				if v := asnArg(t[i+1]); v != 0 {
					n.RemoteAS, n.RemoteASType = v, ""
				}
			case "peer-group":
				n.PeerGroup = t[i+1]
				return nil
			}
		}
		return nil
	}
	end := func(n *cliNode) *cliNode { return n.set(set).key(3) }
	rest := func() []*cliNode {
		return []*cliNode{
			kw("remote-as", "Specify a BGP neighbor",
				end(param("<1-4294967295>", "AS of remote neighbor")),
				end(kw("external", "Any AS other than ours, learned from the OPEN")),
				end(kw("internal", "Our own AS"))),
			kw("peer-group", "Member of the peer-group", end(param("WORD", "Peer-group name"))),
		}
	}
	return end(kw("interface", "The neighbor is the router on this interface (BGP unnumbered)")).with(rest()...).with(
		end(kw("v6only", "Use IPv6 link-local addresses only (always the case here; for FRR compatibility)")).with(rest()...))
}

// interfaceNeighbor returns the neighbor on an interface, creating it. Lines about it that
// came first were taken for a peer group.
func (b *iosB) interfaceNeighbor(name string) *NeighborConfig {
	bg := b.c.BGP
	if b.bgpVRF == "" && !slices.ContainsFunc(bg.Neighbors, func(n NeighborConfig) bool { return n.Address == name }) {
		n := NeighborConfig{}
		if g := b.groups[name]; g != nil {
			n = *g
			delete(b.groups, name)
		}
		n.Address, n.Interface = name, true
		bg.Neighbors = append(bg.Neighbors, n)
	}
	n := b.neighbor(name)
	n.Interface = true
	return n
}

// interfaceNeighborLines prints the lines that create the neighbor. In a VRF there are no
// peer groups.
func interfaceNeighborLines(n NeighborConfig) []string {
	l := "neighbor " + n.Address + " interface"
	if n.V6Only {
		l += " v6only"
	}
	switch {
	case n.hasRemoteAS():
		l += " remote-as " + remoteASText(n)
		if n.PeerGroup != "" {
			return []string{l, "neighbor " + n.Address + " peer-group " + n.PeerGroup}
		}
	case n.PeerGroup != "":
		l += " peer-group " + n.PeerGroup
	}
	return []string{l}
}

// negateInterfaceNeighbor completes a "no" for an interface neighbor. "no neighbor eth1
// interface" removes the neighbor: what else was said about it would make a peer group of
// that name. "no neighbor eth1 remote-as" also takes the AS out of the interface line.
func (s *cfgSession) negateInterfaceNeighbor(canon []string, list *[]*cfgLine) (removed int) {
	if m := s.mode(); m != modeBGP && m != modeBGPVRF || len(canon) < 3 || canon[0] != "neighbor" {
		return 0
	}
	if _, err := netip.ParseAddr(canon[1]); err == nil {
		return 0
	}
	switch canon[2] {
	case "interface":
		if slices.ContainsFunc(*list, func(l *cfgLine) bool { return tokensHavePrefix(l.text, []string{"neighbor", canon[1], "interface"}) }) {
			return 0 // another interface line than the one named: it stays
		}
		*list = slices.DeleteFunc(*list, func(l *cfgLine) bool {
			if tokensHavePrefix(strings.TrimPrefix(l.text, "no "), canon[:2]) {
				removed++
				return true
			}
			return false
		})
	case "remote-as", "peer-group":
		for _, l := range *list {
			if !tokensHavePrefix(l.text, []string{"neighbor", canon[1], "interface"}) {
				continue
			}
			f := strings.Fields(l.text)
			if i := slices.Index(f[3:], canon[2]); i >= 0 && (len(canon) == 3 || slices.Equal(f[3+i:], canon[2:])) {
				l.text = strings.Join(f[:3+i], " ")
				removed++
			}
		}
	}
	return removed
}
