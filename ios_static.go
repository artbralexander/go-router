package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// IOS grammar and rendering of static routes:
//
//	ip route [vrf NAME] PREFIX MASK|PREFIX/LEN VIA [OPTIONS...]
//	ipv6 route [vrf NAME] PREFIX/LEN VIA [OPTIONS...]
//
// VIA is NEXTHOP, IFNAME, IFNAME NEXTHOP, NEXTHOP IFNAME, Null0, unreachable or
// prohibit. OPTIONS, in any order: DISTANCE, tag N, name WORD, track N,
// permanent, weight N, nexthop-vrf NAME, bfd [multi-hop] [source A] [profile P].
// A line is identified by its prefix and VIA: a new line with the same ones
// replaces it.

// ipRoute interprets one static route line.
func ipRoute(b *iosB, t []string) error {
	args := t[2:]
	vrf := ""
	if args[0] == "vrf" {
		vrf, args = args[1], args[2:]
	}
	var p netip.Prefix
	var err error
	if strings.Contains(args[0], "/") {
		p, err = netip.ParsePrefix(args[0])
		args = args[1:]
	} else {
		var bits int
		if bits, err = maskToBits(args[1]); err == nil {
			p = netip.PrefixFrom(netip.MustParseAddr(args[0]), bits)
		}
		args = args[2:]
	}
	if err != nil {
		return err
	}
	sr := StaticRoute{Prefix: p.Masked().String()}
	for i := 0; i < len(args); i++ {
		value := func() string {
			if i+1 >= len(args) {
				return ""
			}
			i++
			return args[i]
		}
		switch a := args[i]; a {
		case "bfd":
			sr.BFD = true
		case "multi-hop":
			sr.BFDMultihop = true
		case "source":
			sr.BFDSource = value()
		case "profile":
			sr.BFDProfile = value()
		case "nexthop-vrf":
			sr.NextHopVRF = value()
		case "tag":
			v, err := strconv.ParseUint(value(), 10, 32)
			if err != nil || v == 0 {
				return fmt.Errorf("tag must be 1-4294967295")
			}
			sr.Tag = uint32(v)
		case "name":
			sr.Name = value()
		case "track":
			sr.Track = atoi(value())
		case "weight":
			sr.Weight = atoi(value())
		case "permanent":
			sr.Permanent = true
		case "unreachable", "prohibit":
			sr.Type = a
		default:
			if strings.EqualFold(a, "null0") {
				sr.Type = "blackhole"
			} else if _, err := netip.ParseAddr(a); err == nil {
				sr.NextHop = a
			} else if d, err := strconv.Atoi(a); err == nil {
				sr.Distance = d
			} else {
				sr.Interface = a
			}
		}
	}
	if sr.Type == "" && sr.NextHop == "" && sr.Interface == "" {
		return fmt.Errorf("no next hop")
	}
	if !sr.BFD && (sr.BFDMultihop || sr.BFDSource != "" || sr.BFDProfile != "") {
		return fmt.Errorf("multi-hop, source and profile need bfd")
	}
	if vrf != "" {
		v := b.curVRFNamed(vrf)
		v.StaticRoutes = append(v.StaticRoutes, sr)
		return nil
	}
	b.c.StaticRoutes = append(b.c.StaticRoutes, sr)
	return nil
}

// staticOpts returns the options that may follow a route's VIA, in any order;
// every node of the cycle identifies the line by its first k tokens.
func staticOpts(k int) []*cliNode {
	var opts []*cliNode
	end := func(n *cliNode) *cliNode { return n.set(ipRoute).many().key(k) }
	withOpts := func(n *cliNode) *cliNode { n.children = opts; return end(n) }
	dist := withOpts(param("<1-255>", "Distance metric for this route (floating static route)"))
	tag := kw("tag", "Set tag for this route", withOpts(param("<1-4294967295>", "Tag value")))
	name := kw("name", "Specify name of the next hop", withOpts(param("WORD", "Name of the next hop")))
	track := kw("track", "Install the route only while a track object is up", withOpts(param("<1-1000>", "Track object number")))
	perm := withOpts(kw("permanent", "Keep the route when its interface is down or its next hop unresolved"))
	weight := kw("weight", "Share of the traffic among the next hops of the same distance (ECMP)", withOpts(param("<1-255>", "Weight")))
	nhvrf := kw("nexthop-vrf", "VRF the next hop or interface is in (default: the global table)", withOpts(param("WORD", "VRF name")))
	bfd := withOpts(kw("bfd", "Install the route only while BFD to the next hop is up"))
	mh := withOpts(kw("multi-hop", "Multihop BFD session"))
	src := kw("source", "BFD source address", withOpts(param("WORD", "BFD source address")))
	prof := kw("profile", "BFD profile", withOpts(param("WORD", "BFD profile name")))
	opts = append(opts, dist, tag, name, track, perm, weight, nhvrf, bfd, mh, src, prof)
	// the slices were captured empty: give every option node the full list
	for _, n := range []*cliNode{dist, perm, bfd, mh} {
		n.children = opts
	}
	for _, n := range []*cliNode{tag, name, track, weight, nhvrf, src, prof} {
		n.children[0].children = opts
	}
	return opts
}

// staticRouteGrammar returns the route nodes for "ip route" (v4routes) and
// "ipv6 route" (v6route); o is 2 after "vrf NAME".
func staticRouteGrammar() (v4routes func(o int) []*cliNode, v6route func(o int) *cliNode) {
	// tail is what follows the prefix, whose last token is number k-1.
	tail := func(addr, help string, k int) []*cliNode {
		via := func(n *cliNode, k int) *cliNode {
			n.children = append(n.children, staticOpts(k)...)
			return n.set(ipRoute).many().key(k)
		}
		ifAfter := via(interfaceNameParam("Outgoing interface"), k+1)
		nhAfter := via(param(addr, help), k+1)
		return []*cliNode{
			via(param(addr, help, ifAfter), k),
			via(interfaceNameParam("Outgoing interface", nhAfter), k),
			via(kw("Null0", "Discard the traffic silently"), k),
			via(kw("unreachable", "Discard the traffic and answer ICMP unreachable"), k),
			via(kw("prohibit", "Discard the traffic and answer ICMP administratively prohibited"), k),
		}
	}
	v4routes = func(o int) []*cliNode {
		return []*cliNode{
			param("A.B.C.D", "Destination prefix",
				param("A.B.C.D", "Destination prefix mask", tail("A.B.C.D", "Forwarding router's address", 5+o)...)),
			param("A.B.C.D/M", "Destination prefix", tail("A.B.C.D", "Forwarding router's address", 4+o)...),
		}
	}
	v6route = func(o int) *cliNode {
		return param("X:X::X/M", "IPv6 prefix", tail("X:X::X", "IPv6 address of next-hop", 4+o)...)
	}
	return
}

func staticRouteLine(sr StaticRoute, vrf string) string {
	p := netip.MustParsePrefix(sr.Prefix)
	v := ""
	if vrf != "" {
		v = "vrf " + vrf + " "
	}
	via := strings.TrimSpace(sr.Interface + " " + sr.NextHop)
	if sr.Type != "" {
		via = staticDiscard[sr.Type]
	}
	line := ""
	if p.Addr().Is4() {
		line = fmt.Sprintf("ip route %s%s %s %s", v, p.Addr(), maskString(p.Bits()), via)
	} else {
		line = fmt.Sprintf("ipv6 route %s%s %s", v, p, via)
	}
	if sr.Distance != 0 {
		line += fmt.Sprintf(" %d", sr.Distance)
	}
	if sr.NextHopVRF != "" {
		line += " nexthop-vrf " + sr.NextHopVRF
	}
	if sr.Weight != 0 {
		line += fmt.Sprintf(" weight %d", sr.Weight)
	}
	if sr.Tag != 0 {
		line += fmt.Sprintf(" tag %d", sr.Tag)
	}
	if sr.Name != "" {
		line += " name " + sr.Name
	}
	if sr.Track != 0 {
		line += fmt.Sprintf(" track %d", sr.Track)
	}
	if sr.Permanent {
		line += " permanent"
	}
	if sr.BFD {
		line += " bfd"
		if sr.BFDMultihop {
			line += " multi-hop"
		}
		if sr.BFDSource != "" {
			line += " source " + sr.BFDSource
		}
		if sr.BFDProfile != "" {
			line += " profile " + sr.BFDProfile
		}
	}
	return line
}
