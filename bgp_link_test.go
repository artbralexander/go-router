package main

import (
	"net"
	"net/netip"
	"testing"
)

func linkIface(name string, index int, master string, addrs ...string) bgpIface {
	x := bgpIface{name: name, index: index, master: master, loop: isLoopback(name) || name == "red"}
	for _, a := range addrs {
		x.addrs = append(x.addrs, netip.MustParsePrefix(a))
	}
	return x
}

// RFC 2545: the link-local address is part of the next hop only when the neighbor is on the
// link, whatever kind of session it is.
func TestSessionLink(t *testing.T) {
	lo0 := linkIface("Loopback0", 9, "", "192.0.2.1/32", "2001:db8::1/128", "fe80::9/64")
	eth := linkIface("eth1", 2, "", "198.51.100.1/24", "2001:db8:1::1/64", "fe80::2/64")
	llOnly := linkIface("eth2", 3, "", "198.51.100.1/24", "fe80::3/64")
	tun := linkIface("Tunnel1", 4, "", "192.0.2.65/32", "2001:db8:2::1/128", "fe80::4/64")
	borrowed := linkIface("eth3", 5, "", "192.0.2.1/32", "fe80::5/64")
	gw := func(a string, idx int) []PathNH { return []PathNH{{Addr: ip(a), Ifindex: idx}} }
	dev := func(idx int) []PathNH { return []PathNH{{Ifindex: idx}} }
	for _, c := range []struct {
		name       string
		ifs        []bgpIface
		own, peer  string
		vrf        string
		via        []PathNH
		oneHop     bool
		v4, v6, ll string
		idx        int
	}{
		{"iBGP between loopbacks", []bgpIface{lo0}, "2001:db8::1", "2001:db8::2", "", gw("fe80::2", 2), false, "192.0.2.1", "2001:db8::1", "", 9},
		{"the same over IPv4", []bgpIface{lo0}, "192.0.2.1", "192.0.2.2", "", gw("198.51.100.2", 2), false, "192.0.2.1", "2001:db8::1", "", 9},
		{"loopbacks in one prefix", []bgpIface{linkIface("Loopback0", 9, "", "2001:db8::1/64", "fe80::9/64")}, "2001:db8::1", "2001:db8::2", "", nil, false, "", "2001:db8::1", "", 9},
		{"eBGP between loopbacks, one hop", []bgpIface{lo0}, "2001:db8::1", "2001:db8::2", "", nil, true, "192.0.2.1", "2001:db8::1", "", 9},
		{"iBGP on the link", []bgpIface{eth}, "2001:db8:1::1", "2001:db8:1::2", "", nil, false, "198.51.100.1", "2001:db8:1::1", "fe80::2", 2},
		{"IPv4 session on the link", []bgpIface{eth}, "198.51.100.1", "198.51.100.2", "", nil, false, "198.51.100.1", "2001:db8:1::1", "fe80::2", 2},
		{"the link has only a link-local address", []bgpIface{llOnly}, "198.51.100.1", "198.51.100.2", "", nil, false, "198.51.100.1", "", "fe80::3", 3},
		{"interface address, neighbor behind a gateway", []bgpIface{eth}, "2001:db8:1::1", "2001:db8:9::2", "", gw("2001:db8:1::2", 2), false, "198.51.100.1", "2001:db8:1::1", "", 2},
		{"the same, external without ebgp-multihop", []bgpIface{eth}, "2001:db8:1::1", "2001:db8:9::2", "", gw("2001:db8:1::2", 2), true, "198.51.100.1", "2001:db8:1::1", "", 2},
		{"external one hop away, no route known", []bgpIface{tun}, "2001:db8:2::1", "2001:db8:2::2", "", nil, true, "192.0.2.65", "2001:db8:2::1", "fe80::4", 4},
		{"iBGP over a tunnel with host addresses", []bgpIface{tun}, "2001:db8:2::1", "2001:db8:2::2", "", dev(4), false, "192.0.2.65", "2001:db8:2::1", "fe80::4", 4},
		{"the same, no route known", []bgpIface{tun}, "2001:db8:2::1", "2001:db8:2::2", "", nil, false, "192.0.2.65", "2001:db8:2::1", "", 4},
		{"the neighbor is on another link", []bgpIface{eth}, "2001:db8:1::1", "2001:db8:9::2", "", dev(7), true, "198.51.100.1", "2001:db8:1::1", "", 2},
		{"unnumbered: the link that borrows the address", []bgpIface{lo0, borrowed}, "192.0.2.1", "192.0.2.2", "", gw("192.0.2.2", 5), false, "192.0.2.1", "", "fe80::5", 5},
		{"one address in two VRFs", []bgpIface{linkIface("eth5", 11, "blue", "198.51.100.1/24", "2001:db8:b::1/64", "fe80::b/64"), linkIface("eth6", 12, "red", "198.51.100.1/24", "2001:db8:a::1/64", "fe80::a/64")},
			"198.51.100.1", "198.51.100.2", "red", nil, false, "198.51.100.1", "2001:db8:a::1", "fe80::a", 12},
		{"the default table among them", []bgpIface{linkIface("eth5", 11, "blue", "198.51.100.1/24", "fe80::b/64"), eth}, "198.51.100.1", "198.51.100.2", "", nil, false, "198.51.100.1", "2001:db8:1::1", "fe80::2", 2},
		{"the VRF's own device", []bgpIface{linkIface("red", 20, "", "2001:db8:a::1/64", "fe80::a/64")}, "2001:db8:a::1", "2001:db8:a::2", "red", nil, false, "", "2001:db8:a::1", "", 20},
		{"127.0.0.1 is no next hop", []bgpIface{linkIface("lo", 1, "", "127.0.0.1/8", "::1/128")}, "::1", "::1", "", nil, false, "", "::1", "", 1},
		{"no interface has the address", []bgpIface{eth}, "2001:db8:7::1", "2001:db8:1::2", "", nil, true, "", "", "", 0},
	} {
		a := sessionLink(c.ifs, ip(c.own), ip(c.peer), c.vrf, c.via, c.oneHop)
		str := func(a netip.Addr) string {
			if !a.IsValid() {
				return ""
			}
			return a.String()
		}
		if str(a.v4) != c.v4 || str(a.v6) != c.v6 || str(a.ll) != c.ll || a.ifindex != c.idx {
			t.Errorf("%s: %+v, want %q %q %q %d", c.name, a, c.v4, c.v6, c.ll, c.idx)
		}
	}
}

// What a session between loopbacks sends: the global address alone, in every place that
// builds a next hop of ours.
func TestNextHopBetweenLoopbacks(t *testing.T) {
	pc := &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{
		"SELF": {{Seq: 10, Action: "permit", Set: RouteMapSet{NextHop: "peer-address"}}},
		"SAME": {{Seq: 10, Action: "permit", Set: RouteMapSet{NextHop: "unchanged"}}},
	}}
	b, se, si := policyBGP(t, pc, NeighborConfig{})
	lo0 := []bgpIface{linkIface("Loopback0", 9, "", "192.0.2.1/32", "2001:db8::1/128", "fe80::9/64")}
	si.peer.addr = ip("2001:db8::2")
	a := sessionLink(lo0, ip("2001:db8::1"), si.peer.addr, "", nil, false)
	si.local4, si.local6, si.local6LL, si.ifindex = a.v4, a.v6, a.ll, a.ifindex
	se.ifindex, se.local6, se.local6LL = 2, ip("2001:db8:1::1"), ip("fe80::2")
	n := prefixNLRI(pfx("2001:db8:200::/48"))
	own := &bgpPath{NLRI: n, Attrs: &pathAttrs{Origin: originIGP}}
	learned := &bgpPath{NLRI: n, src: se, Attrs: &pathAttrs{Origin: originIGP, NextHop: ip("2001:db8:1::2"), LinkLocal: ip("fe80::22"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}}
	linkOnly := &bgpPath{NLRI: n, src: se, Attrs: &pathAttrs{Origin: originIGP, LinkLocal: ip("fe80::22"), ASPath: learned.Attrs.ASPath}}
	check := func(what string, s *session, p *bgpPath, nh string) {
		t.Helper()
		a := b.exportAttrs(s, p)
		if a == nil || a.NextHop != ip(nh) || a.LinkLocal.IsValid() {
			t.Errorf("%s: %+v, want %s alone", what, a, nh)
			return
		}
		u, err := decodeUpdate(encodeMPUpdate(n.Fam, a, []nlri{n}, nil, true, nil)[bgpHeaderLen:], true)
		if err != nil || u.MPReach == nil || u.MPReach.NextHop != ip(nh) || u.MPReach.LinkLocal.IsValid() {
			t.Errorf("%s on the wire: %v %+v", what, err, u)
		}
	}
	check("network", si, own, "2001:db8::1")
	check("learned, unchanged", si, learned, "2001:db8:1::2")
	check("learned with a link-local next hop alone", si, linkOnly, "2001:db8::1")
	si.peer.cfg.RouteMapOut = "SELF"
	check("route-map peer-address", si, learned, "2001:db8::1")
	si.peer.cfg.RouteMapOut = "SAME"
	check("route-map unchanged", si, learned, "2001:db8:1::2")
	check("route-map unchanged, link-local alone", si, linkOnly, "2001:db8::1")
	si.peer.cfg.RouteMapOut = ""
	si.peer.cfg.NextHopSelf = true
	check("next-hop-self", si, learned, "2001:db8::1")

	// IPv4 routes with an IPv6 next hop (RFC 8950)
	si.extNH = true
	if a := b.exportAttrs(si, &bgpPath{NLRI: prefixNLRI(pfx("203.0.113.0/24")), Attrs: &pathAttrs{Origin: originIGP}}); a == nil || a.NextHop != ip("2001:db8::1") || a.LinkLocal.IsValid() {
		t.Errorf("RFC 8950: %+v", a)
	}

	// default-originate
	si.peer.cfg.DefaultOriginate, si.qsig = true, make(chan struct{}, 1)
	b.defaultOriginate(si)
	found := false
	for _, m := range si.queue {
		if u, err := decodeUpdate(m[bgpHeaderLen:], true); err == nil && u.MPReach != nil {
			found = true
			if u.MPReach.LinkLocal.IsValid() {
				t.Errorf("default-originate: %+v", u.MPReach)
			}
		}
	}
	if !found {
		t.Error("no IPv6 default route was sent")
	}

	// the neighbor on the link gets both, as before
	if a := b.exportAttrs(se, own); a == nil || a.NextHop != se.local6 || a.LinkLocal != se.local6LL {
		t.Errorf("neighbor on the link: %+v", a)
	}
	// an IPv4 session between loopbacks without a global IPv6 address: nothing to offer
	si.local6, si.peer.addr = netip.Addr{}, ip("192.0.2.2")
	if a := b.exportAttrs(si, own); a != nil {
		t.Errorf("no usable next hop, and the route was sent: %+v", a)
	}
}

// The interfaces of this host, as setAddrs reads them.
func TestBGPIfaces(t *testing.T) {
	ifs := bgpIfaces(ip("127.0.0.1"))
	if len(ifs) == 0 {
		t.Skip("no 127.0.0.1")
	}
	if !ifs[0].loop || ifs[0].index == 0 {
		t.Errorf("%+v", ifs[0])
	}
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			if l := bgpIfaces(p.Addr()); len(l) == 0 || !l[0].has(p.Addr()) {
				t.Errorf("%s not found: %+v", p, l)
			}
		}
	}
}
