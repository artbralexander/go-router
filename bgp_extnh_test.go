package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func TestExtendedNextHopCapability(t *testing.T) {
	msg := encodeOpen(&bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}, ExtNextHop: true})
	o, err := decodeOpen(msg[19:])
	if err != nil || !offersExtNextHop(o.Caps[capExtNextHop]) {
		t.Fatalf("not offered: %v %x", err, o.Caps[capExtNextHop])
	}
	if offersExtNextHop([]byte{0, 1, 0, 2, 0, 2}) || offersExtNextHop([]byte{0, 1, 0, 1}) {
		t.Error("accepted a capability without IPv4 unicast over IPv6")
	}
}

func TestExtendedNextHopExport(t *testing.T) {
	b, se, si := policyBGP(t, nil, NeighborConfig{})
	se.peer.addr, se.local6 = ip("2001:db8::2"), ip("2001:db8::1")
	n := prefixNLRI(pfx("10.1.0.0/16"))
	local := &bgpPath{NLRI: n, Attrs: &pathAttrs{Origin: originIGP}}

	if a := b.exportAttrs(se, local); a == nil || a.NextHop != ip("10.0.0.1") {
		t.Fatalf("without the capability: %+v", a)
	}
	se.extNH = true
	if a := b.exportAttrs(se, local); a == nil || a.NextHop != ip("2001:db8::1") {
		t.Fatalf("with the capability: %+v", a)
	}

	// a route learned with an IPv6 next hop, passed on to iBGP
	from := &session{peer: &Peer{addr: ip("2001:db8::9"), cfg: NeighborConfig{RemoteAS: 65001}}}
	learned := &bgpPath{NLRI: n, src: from, Attrs: &pathAttrs{Origin: originIGP, NextHop: ip("2001:db8::9"), ASPath: []asSegment{{asSequence, []uint32{65001}}}}}
	if a := b.exportAttrs(si, learned); a == nil || a.NextHop != ip("10.0.1.1") {
		t.Fatalf("a peer without the capability must get our IPv4 next hop: %+v", a)
	}
	si.extNH = true
	if a := b.exportAttrs(si, learned); a == nil || a.NextHop != ip("2001:db8::9") {
		t.Fatalf("a capable peer keeps the next hop: %+v", a)
	}
	linkOnly := &bgpPath{NLRI: n, src: from, Attrs: &pathAttrs{Origin: originIGP, LinkLocal: ip("fe80::9"), ASPath: learned.Attrs.ASPath}}
	si.peer.addr, si.local6 = ip("2001:db8::3"), ip("2001:db8::1")
	if a := b.exportAttrs(si, linkOnly); a == nil || a.NextHop != ip("2001:db8::1") {
		t.Fatalf("a link-local next hop cannot be passed on: %+v", a)
	}
}

func TestExtendedNextHopUpdateAndRoute(t *testing.T) {
	b, se, _ := policyBGP(t, nil, NeighborConfig{})
	se.peer.addr, se.local6, se.extNH, se.ifindex = ip("2001:db8::2"), ip("2001:db8::1"), true, 5
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.dests[n] = &bgpDest{best: &bgpPath{NLRI: n, Attrs: &pathAttrs{Origin: originIGP}}}
	var sent [][]byte
	se.qsig = make(chan struct{}, 1)
	b.exportTo(se, n, b.dests[n].best)
	sent = se.queue
	if len(sent) != 1 {
		t.Fatalf("%d messages", len(sent))
	}
	u, err := decodeUpdate(sent[0][19:], false)
	if err != nil || u.MPReach == nil || u.MPReach.Fam != famIPv4 || u.MPReach.NextHop != ip("2001:db8::1") || len(u.NLRI) != 0 {
		t.Fatalf("want MP_REACH IPv4 with an IPv6 next hop: %v %+v", err, u)
	}

	src := &session{peer: &Peer{addr: ip("fe80::9")}, ifindex: 5}
	r := b.pathRoute(n.Prefix, &bgpPath{NLRI: n, src: src, Attrs: &pathAttrs{LinkLocal: ip("fe80::9")}})
	if r == nil || r.NextHop != ip("fe80::9") || r.Ifindex != 5 {
		t.Fatalf("link-local next hop for an IPv4 prefix: %+v", r)
	}
}

func TestRouteMsgVia(t *testing.T) {
	gw := netip.MustParseAddr("2001:db8::2")
	via := append(binary.NativeEndian.AppendUint16(nil, afINET6), gw.AsSlice()...)
	one := &Route{Prefix: pfx("10.0.0.0/8"), NextHop: gw, Proto: "bgp"}
	two := &Route{Prefix: pfx("10.0.0.0/8"), NextHop: gw, Proto: "bgp", Alt: []PathNH{{Addr: ip("2001:db8::3")}}}
	for _, r := range []*Route{one, two} {
		if m := routeMsg(rtmNewRoute, r, rtTableMain); !bytes.Contains(m, rtattr(nil, rtaVia, via)) {
			t.Errorf("no RTA_VIA in %x", m)
		}
	}
	v6 := &Route{Prefix: pfx("2001:db8:9::/48"), NextHop: gw, Proto: "bgp"}
	if m := routeMsg(rtmNewRoute, v6, rtTableMain); bytes.Contains(m, rtattr(nil, rtaVia, via)) {
		t.Error("an IPv6 prefix takes RTA_GATEWAY")
	}
}

func TestExtendedNextHopConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n neighbor 2001:db8::2 remote-as 65001\n neighbor 2001:db8::2 capability extended-nexthop\n")
	if err != nil || !c.BGP.Neighbors[0].ExtendedNextHop {
		t.Fatalf("%v", err)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " neighbor 2001:db8::2 capability extended-nexthop\n") {
		t.Fatal(text)
	}
}

func TestLocalAddrsSkipLoopbackNextHop(t *testing.T) {
	// only meaningful where the host's loopback also carries ::1
	v4, _, _, idx := localAddrsFor(ip("::1"))
	if idx != 0 && v4.IsLoopback() {
		t.Fatalf("127.0.0.0/8 offered as the IPv4 next hop: %s", v4)
	}
}

func TestReflectedNextHopDropsLinkLocal(t *testing.T) {
	b, se, si := policyBGP(t, nil, NeighborConfig{})
	from := &session{peer: &Peer{addr: ip("2001:db8::9"), cfg: NeighborConfig{RemoteAS: 65001}}}
	p := &bgpPath{NLRI: prefixNLRI(pfx("2001:db8:200::/48")), src: from, Attrs: &pathAttrs{Origin: originIGP,
		NextHop: ip("2001:db8::9"), LinkLocal: ip("fe80::9"), ASPath: []asSegment{{asSequence, []uint32{65001}}}}}
	if a := b.exportAttrs(si, p); a == nil || a.NextHop != ip("2001:db8::9") || a.LinkLocal.IsValid() {
		t.Fatalf("to iBGP: %+v", a)
	}
	se.local6, se.local6LL = ip("2001:db8::1"), ip("fe80::1")
	if a := b.exportAttrs(se, p); a == nil || a.NextHop != se.local6 || a.LinkLocal != se.local6LL {
		t.Fatalf("to eBGP we are the next hop on that link: %+v", a)
	}
}

func TestBGPMappedIPv6Gateway(t *testing.T) {
	f := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(f)
	p := pfx("2001:db8:241::/64")
	link := pfx("10.40.0.0/24")
	a := &pathAttrs{NextHop: ip("::ffff:10.40.0.2")}
	r := new(BGP).pathRoute(p, &bgpPath{src: &session{peer: &Peer{}}, Attrs: a})
	if r.NextHop != ip("10.40.0.2") || !a.NextHop.Is4In6() {
		t.Fatal("wrong MP_REACH or RIB gateway")
	}
	m.Set(r)
	if m.Installed(p) {
		t.Fatal("unreachable gateway installed")
	}
	m.Set(&Route{Prefix: link, Proto: "connected", Ifindex: 7})
	got := f.routes[p]
	if got.Ifindex != 7 || !got.Onlink || got.NextHop != r.NextHop {
		t.Fatalf("bad forwarding route: %+v", got)
	}
	m.Delete("connected", link)
	if m.Installed(p) {
		t.Fatal("gateway survived withdrawal")
	}
}
