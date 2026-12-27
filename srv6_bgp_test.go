package main

import (
	"encoding/hex"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The Prefix-SID attribute of a VPN route by RFC 9252 figures 1 to 4: SRv6 L3 Service TLV
// (5), SID Information sub-TLV (1), SID Structure sub-sub-TLV (1); behavior End.DT46
// (0x14), 16 bits of function transposed from offset 48.
const srv6AttrHex = "05" + "0022" + "00" + // TLV, reserved
	"01" + "001e" + "00" + "fc000000000200000000000000000000" + "00" + "0014" + "00" + // SID info
	"01" + "0006" + "20" + "10" + "10" + "00" + "10" + "30" // structure

func TestSRv6PrefixSIDBytes(t *testing.T) {
	s := srv6Service{SID: ip("fc00:0:2:40::"), Behavior: sidEndDT46, Block: 32, Node: 16, Func: 16}
	w, label := s.transpose()
	if g := hex.EncodeToString(encodeSRv6L3(w)); g != srv6AttrHex {
		t.Errorf("\n got %s\nwant %s", g, srv6AttrHex)
	}
	// the function in the high bits of the 20-bit label (RFC 9252 section 4)
	if label != 0x40<<4 {
		t.Errorf("label %#x", label)
	}
	b, _ := hex.DecodeString(srv6AttrHex)
	got, has := (&pathAttrs{PrefixSID: b}).srv6L3()
	if !has || got != w || got.restore(label) != s.SID {
		t.Errorf("%+v", got)
	}
	for _, fn := range []int{8, 12, 16, 20} {
		s := srv6Service{SID: ip("2001:db8:a:abcd:ef01::"), Behavior: sidEndDT4, Block: 24, Node: 24, Func: fn}
		s.SID = sidPutBits(ip("2001:db8:a::"), 48, fn, 0xabcde>>(20-fn))
		w, l := s.transpose()
		if w.restore(l) != s.SID || l > 0xfffff {
			t.Errorf("%d bits: %s, label %#x", fn, w.restore(l), l)
		}
	}
}

func TestSRv6PrefixSIDErrors(t *testing.T) {
	enc := func(f func(b []byte) []byte) []byte {
		b, _ := hex.DecodeString(srv6AttrHex)
		return f(b)
	}
	for name, x := range map[string]struct {
		b       []byte
		service bool // the error is in a service TLV
		bad     bool
		usable  bool
	}{
		"good":                {enc(func(b []byte) []byte { return b }), false, false, true},
		"unknown TLV":         {[]byte{99, 0, 1, 7}, false, false, false},
		"truncated":           {enc(func(b []byte) []byte { return b[:20] }), false, true, false},
		"header":              {[]byte{5, 0}, false, true, false},
		"empty service":       {[]byte{5, 0, 0}, true, true, false},
		"service without SID": {[]byte{5, 0, 1, 0}, false, false, false},
		"short SID info":      {[]byte{5, 0, 8, 0, 1, 0, 4, 1, 2, 3, 4}, true, true, false},
		"sub-TLV too long":    {enc(func(b []byte) []byte { b[6] = 0xff; return b }), true, true, false},
		"structure of 5":      {enc(func(b []byte) []byte { b[30] = 5; return b }), true, true, false},
		"structure over 128":  {enc(func(b []byte) []byte { b[31] = 120; return b }), false, false, false},
		"offset over 128":     {enc(func(b []byte) []byte { b[36] = 120; return b }), false, false, false},
		"offset, no length":   {enc(func(b []byte) []byte { b[35] = 0; return b }), false, false, false},
	} {
		service, err := checkPrefixSID(x.b)
		if service != x.service || (err != nil) != x.bad {
			t.Errorf("%s: service %v err %v", name, service, err)
		}
		if s, _ := (&pathAttrs{PrefixSID: x.b}).srv6L3(); err == nil && s.valid() != x.usable {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

// The errors in an UPDATE: a VPN route with a broken service is withdrawn, a route that
// does not need it loses the attribute, and the session stays.
func TestSRv6UpdateErrors(t *testing.T) {
	bad := []byte{5, 0, 0}
	rd, _ := parseRD("65000:2")
	vpn := nlri{Fam: famVPNv6, RD: rd, Prefix: pfx("2001:db8:9::/48")}
	a := &pathAttrs{Origin: originIGP, NextHop: ip("2001:db8::2"), HasLocalPref: true, LocalPref: 100, PrefixSID: bad}
	u, err := decodeUpdate(encodeMPUpdate(famVPNv6, a, []nlri{vpn}, nil, true, func(nlri) []byte { return mplsLabelField(5, true) })[bgpHeaderLen:], true)
	if err != nil || !strings.Contains(u.Malformed, "PREFIX_SID") {
		t.Errorf("VPN route: %v %+v", err, u)
	}
	u, err = decodeUpdate(encodeMPUpdate(famIPv6, a, []nlri{prefixNLRI(pfx("2001:db8:9::/48"))}, nil, true, nil)[bgpHeaderLen:], true)
	if err != nil || !slices.Contains(u.Discarded, uint8(attrPrefixSID)) || len(u.Attrs.PrefixSID) != 0 {
		t.Errorf("unicast route: %v %+v", err, u)
	}
	a.PrefixSID, _ = hex.DecodeString(srv6AttrHex)
	u, err = decodeUpdate(encodeMPUpdate(famVPNv6, a, []nlri{vpn}, nil, true, func(nlri) []byte { return mplsLabelField(5, true) })[bgpHeaderLen:], true)
	if err != nil || string(u.Attrs.PrefixSID) != string(a.PrefixSID) {
		t.Errorf("good route: %v %+v", err, u)
	}
}

func TestSRv6Capability(t *testing.T) {
	for _, x := range []struct{ uni, vpn bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		o, err := decodeOpen(encodeOpen(&bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famVPNv4}, ExtNextHop: x.uni, ExtNextHopVPN: x.vpn})[bgpHeaderLen:])
		if err != nil {
			t.Fatal(err)
		}
		if c := o.Caps[capExtNextHop]; offersExtNextHop(c) != x.uni || offersExtNextHopVPN(c) != x.vpn {
			t.Errorf("%+v: %x", x, c)
		}
	}
	base := NeighborConfig{Address: "10.0.0.2"}
	with := base
	with.setAFOptions("vpnv4", func(o *NeighborAFOptions) { o.SRv6 = true })
	if jsonEqual(neighborPolicy(base), neighborPolicy(with)) {
		t.Error("encapsulation-type srv6 changes the OPEN: the session must start again")
	}
}

// ---------------------------------------------------------------- the VRFs

type srv6Rig struct {
	*vrfRig
	node *srv6Node
	fake *fakeSRv6
}

func newSRv6Rig(t *testing.T) *srv6Rig {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}}, &PolicyConfig{})
	n, f := testSRv6(t, srv6TestWant())
	r.m.srv6 = func() *srv6Node { return n }
	for _, fam := range []string{"vpnv4", "vpnv6"} {
		r.pe.peer.cfg.setAFOptions(fam, func(o *NeighborAFOptions) { o.SRv6 = true })
	}
	r.pe.local6, r.pe.extNHVPN = ip("2001:db8:ffff::1"), true
	return &srv6Rig{r, n, f}
}

func (r *srv6Rig) vpnRoute(p string) nlri {
	fam := famVPNv4
	if pfx(p).Addr().Is6() {
		fam = famVPNv6
	}
	return nlri{Fam: fam, RD: r.v.p.rd, Prefix: pfx(p)}
}

func srv6PE(sid netip.Addr, behavior uint16) (*pathAttrs, []byte) {
	a := peAttrs("65000:100")
	a.NextHop = ip("2001:db8:ffff::2")
	s, l := srv6Service{SID: sid, Behavior: behavior, Block: 32, Node: 16, Func: 16}.transpose()
	a.PrefixSID = encodeSRv6L3(s)
	return a, mplsLabelField(l, true)
}

func (r *srv6Rig) selected(p string) *Route {
	for _, x := range r.v.mrib.Selected() {
		if x.Prefix == pfx(p) {
			return &x
		}
	}
	return nil
}

func TestSRv6Export(t *testing.T) {
	r := newSRv6Rig(t)
	r.v.bgp.addPath(r.ce, prefixNLRI(pfx("192.168.1.0/24")), ceAttrs(), nil)
	r.m.drain()
	n := r.vpnRoute("192.168.1.0/24")
	best := r.global.dests[n].best
	if s, ok := best.Attrs.srv6L3(); !ok || s.SID != ip("fc00:0:1:40::") || s.Behavior != sidEndDT46 {
		t.Fatalf("service %+v", s)
	}
	a := r.global.exportAttrs(r.pe, best)
	if a == nil || a.NextHop != ip("2001:db8:ffff::1") {
		t.Fatalf("exported %+v", a)
	}
	s, _ := a.srv6L3()
	l := labelsFromField(r.global.vpnOutLabel(r.pe, n, a, best))
	if s.SID != ip("fc00:0:1::") || s.TransOff != 48 || s.TransLen != 16 || len(l) != 1 || s.restore(l[0]) != ip("fc00:0:1:40::") {
		t.Errorf("sent %+v label %v", s, l)
	}

	// no IPv4 address on the session: SRv6 needs none
	r.pe.local4 = netip.Addr{}
	if a := r.global.exportAttrs(r.pe, best); a == nil || a.NextHop != ip("2001:db8:ffff::1") {
		t.Errorf("IPv6-only session: %+v", a)
	}
	r.pe.local4 = ip("10.0.1.1")

	// a neighbor that takes no IPv6 next hop for VPNv4 gets nothing, rather than a route
	// it would misread
	r.pe.extNHVPN = false
	if a := r.global.exportAttrs(r.pe, best); a != nil {
		t.Errorf("without RFC 8950: %+v", a)
	}

	// a neighbor without the option gets the MPLS route, and never the SID
	r.pe.peer.cfg.AFOptions = nil
	a = r.global.exportAttrs(r.pe, best)
	if a == nil || len(a.PrefixSID) != 0 || a.NextHop != ip("10.0.1.1") || !reflect.DeepEqual(labelsFromField(r.global.vpnOutLabel(r.pe, n, a, best)), []uint32{r.v.p.label}) {
		t.Errorf("MPLS neighbor: %+v", a)
	}
}

func TestSRv6ExportFollowsTheSID(t *testing.T) {
	r := newSRv6Rig(t)
	r.node.subscribe(r.m.srv6Follow)
	r.v.bgp.addPath(r.ce, prefixNLRI(pfx("192.168.1.0/24")), ceAttrs(), nil)
	r.m.drain()
	n := r.vpnRoute("192.168.1.0/24")
	has := func() bool {
		r.m.drain()
		_, ok := r.global.dests[n].best.Attrs.srv6L3()
		return ok
	}
	if !has() {
		t.Fatal("no SID")
	}
	red := r.fake.links["red"]
	delete(r.fake.links, "red")
	r.node.sync()
	if has() {
		t.Error("the SID is still announced though the kernel does not have it")
	}
	r.fake.links["red"] = red
	r.node.sync()
	if !has() {
		t.Error("not announced again")
	}
}

func TestSRv6Import(t *testing.T) {
	r := newSRv6Rig(t)
	rd, _ := parseRD("65000:2")
	n4 := nlri{Fam: famVPNv4, RD: rd, Prefix: pfx("10.9.0.0/24")}
	n6 := nlri{Fam: famVPNv6, RD: rd, Prefix: pfx("2001:db8:9::/48")}
	sid := ip("fc00:0:2:40::")
	a, l := srv6PE(sid, sidEndDT46)
	r.global.addPath(r.pe, n4, a, l)
	r.global.addPath(r.pe, n6, a, l)
	r.m.drain()
	for _, p := range []string{"10.9.0.0/24", "2001:db8:9::/48"} {
		if x := r.selected(p); x == nil || x.Encap != "srv6" || x.SID != sid || len(x.Labels) != 0 {
			t.Fatalf("%s: %+v", p, x)
		}
	}
	if len(r.m.sidNets) != 1 || r.m.sidNets[pfx("fc00:0:2::/48")] != 2 {
		t.Errorf("border %v", r.m.sidNets)
	}
	r.node.sync()
	if !strings.Contains(r.fake.guard, "fc00:0:2::/48") {
		t.Error("the other router's locator is not in the border")
	}

	// a SID that cannot carry the family, or is none: not imported, and not as MPLS either
	for name, x := range map[string]struct {
		sid netip.Addr
		b   uint16
	}{"End.DT6 for IPv4": {sid, sidEndDT6}, "End.X": {sid, sidEndX}, "link-local": {ip("fe80:0:2:40::"), sidEndDT4}, "multicast": {ip("ff02:0:2:40::"), sidEndDT4}} {
		a, l := srv6PE(x.sid, x.b)
		r.global.addPath(r.pe, n4, a, l)
		r.m.drain()
		if y := r.selected("10.9.0.0/24"); y != nil {
			t.Errorf("%s: imported as %+v", name, y)
		}
	}

	// a neighbor that is not configured for SRv6 brings none
	a, l = srv6PE(sid, sidEndDT46)
	r.pe.peer.cfg.AFOptions = nil
	r.global.addPath(r.pe, n4, a, l)
	r.m.drain()
	if y := r.selected("10.9.0.0/24"); y != nil {
		t.Errorf("without encapsulation-type srv6: %+v", y)
	}
	r.global.withdrawPath(r.pe, n6)
	r.m.drain()
	if len(r.m.sidNets) != 0 {
		t.Errorf("border after the withdrawal %v", r.m.sidNets)
	}
}

func TestSRv6OtherASRefused(t *testing.T) {
	r := newSRv6Rig(t)
	rd, _ := parseRD("65000:2")
	n := nlri{Fam: famVPNv4, RD: rd, Prefix: pfx("10.9.0.0/24")}
	a, l := srv6PE(ip("fc00:0:2:40::"), sidEndDT46)
	other := &session{peer: &Peer{addr: ip("10.0.9.2"), cfg: NeighborConfig{RemoteAS: 65009}}, families: r.pe.families, adjOut: map[nlri]struct{}{}}
	if srv6Accept(other, n, a) {
		t.Error("a SID from another AS, unasked")
	}
	other.peer.cfg.setAFOptions("vpnv4", func(o *NeighborAFOptions) { o.SRv6 = true })
	if !srv6Accept(other, n, a) {
		t.Error("refused though configured")
	}
	// and no SID goes there unasked
	r.global.addPath(r.pe, n, a, l)
	best := r.global.dests[n].best
	other.peer.cfg.AFOptions = nil
	if x := r.global.exportAttrs(other, best); x != nil {
		t.Errorf("sent to another AS: %+v", x)
	}
}

func TestSRv6Reflected(t *testing.T) {
	r := newSRv6Rig(t)
	r.pe.peer.cfg.RRClient, r.pe.remoteID, r.global.routerID = true, ip("2.2.2.2"), ip("1.1.1.1")
	rd, _ := parseRD("65000:2")
	n := nlri{Fam: famVPNv4, RD: rd, Prefix: pfx("10.9.0.0/24")}
	a, l := srv6PE(ip("fc00:0:2:40::"), sidEndDT46)
	r.global.addPath(r.pe, n, a, l)
	best := r.global.dests[n].best
	other := &session{peer: &Peer{addr: ip("10.0.1.9"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000, RRClient: true}}, local4: ip("10.0.1.1"), local6: ip("2001:db8:ffff::1"), families: r.pe.families, adjOut: map[nlri]struct{}{}}
	x := r.global.exportAttrs(other, best)
	if x == nil || x.NextHop != a.NextHop || string(x.PrefixSID) != string(a.PrefixSID) || string(r.global.vpnOutLabel(other, n, x, best)) != string(l) {
		t.Errorf("reflected %+v", x)
	}
	// with another next hop, attribute and label would point at a SID that is not here
	other.peer.cfg.NextHopSelfAll = true
	if x := r.global.exportAttrs(other, best); x != nil {
		t.Errorf("next-hop-self: %+v", x)
	}
}

// ---------------------------------------------------------------- the VRF's FIB

func TestSRv6FIB(t *testing.T) {
	r := newSRv6Rig(t)
	g := newMainRIB(nil)
	inner := &fakeFIB{routes: map[netip.Prefix]Route{}}
	f := &vrfFIB{inner: inner, global: g, name: "red", srv6: func() *srv6Node { return r.node }}
	a, b := ip("fc00:0:2:40::"), ip("fc00:0:3:40::")
	via := func(p, gw string, idx int) *Route {
		return &Route{Prefix: pfx(p), NextHop: ip(gw), Ifindex: idx, Proto: "isis", Distance: 115}
	}
	route := func(p string) *Route {
		return &Route{Prefix: pfx(p), Proto: "bgp", Encap: "srv6", SID: a, Alt: []PathNH{{SID: b}}}
	}
	try := func(want ...netip.Addr) {
		t.Helper()
		for _, p := range []string{"10.9.0.0/24", "2001:db8:9::/48"} {
			delete(inner.routes, pfx(p))
			err := f.Replace(route(p))
			got := inner.routes[pfx(p)]
			var sids []netip.Addr
			if got.SID.IsValid() {
				for _, h := range got.paths() {
					sids = append(sids, h.SID)
					if h.Ifindex != 20 {
						t.Errorf("%s: path %+v not through the tunnel device", p, h)
					}
				}
			}
			if !slices.Equal(sids, want) || (err == nil) != (len(want) > 0) {
				t.Errorf("%s: %v %v, want %v", p, sids, err, want)
			}
			if len(want) > 0 && got.SIDSrc != ip("2001:db8:ffff::1") {
				t.Errorf("source %s", got.SIDSrc)
			}
		}
	}
	try() // no route to the SIDs
	g.Set(via("::/0", "fe80::9", 2))
	try() // a default route leads anywhere
	g.Set(via("fc00:0:2::/48", "fe80::2", 2))
	g.Set(via("fc00:0:3::/48", "fe80::3", 3)) // eth1 is not in the domain
	try(a)
	g.Set(via("fc00:0:3::/48", "fe80::3", 2))
	try(a, b)
	g.Set(&Route{Prefix: pfx("fc00:0:2:40::/64"), Proto: "static", Distance: 1, Type: "blackhole"})
	try(b)
	g.Delete("static", pfx("fc00:0:2:40::/64"))
	own := route("10.9.0.0/24")
	own.SID, own.Alt = ip("fc00:0:1:40::"), nil
	if f.Replace(own) == nil {
		t.Error("a SID of this router as the destination")
	}
	r.node.stop(false)
	try() // SRv6 is gone
}

func TestSRv6VPPKernelFallback(t *testing.T) {
	c := srv6Conf(t, srv6TestConf)
	got := map[string]string{}
	srv6VPPModes(c, func(n, why string) { got[n] = why })
	if !strings.Contains(got["eth0"], "SRv6") || !strings.Contains(got["eth1"], "SRv6") {
		t.Errorf("%v", got)
	}
	c.SRv6 = nil
	srv6VPPModes(c, func(n, _ string) { t.Errorf("%s without SRv6", n) })
}

// VPNv4 with an IPv6 next hop on the wire (RFC 8950 section 3: 24 bytes, RD zero).
func TestSRv6VPNv4OverIPv6NextHop(t *testing.T) {
	rd, _ := parseRD("65000:2")
	n := nlri{Fam: famVPNv4, RD: rd, Prefix: pfx("10.9.0.0/24")}
	a, l := srv6PE(ip("fc00:0:2:40::"), sidEndDT46)
	raw := encodeMPUpdate(famVPNv4, a, []nlri{n}, nil, true, func(nlri) []byte { return l })
	want := "0001" + "80" + "18" + "0000000000000000" + "20010db8ffff00000000000000000002"
	if !strings.Contains(hex.EncodeToString(raw), want) {
		t.Errorf("%x", raw)
	}
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || u.MPReach.NextHop != a.NextHop || !reflect.DeepEqual(u.MPReach.NLRI, []nlri{n}) {
		t.Errorf("%v %+v", err, u.MPReach)
	}
}

// The way to a SID may be a tunnel of traffic engineering or a repair path. Neither may
// carry packets to a SID out of the SR domain, and the tunnel's own interface says nothing:
// what counts is the link its packets leave on.
func TestSRv6ReachOverTunnelAndRepair(t *testing.T) {
	m, _, tun := teRIB()
	st := &srv6State{Ready: true, Domain: map[int]string{1: "eth0"}}
	sid := ip("fc00:0:2:41::")
	want := func(when, why string) {
		t.Helper()
		got := srv6Reach(m, st, sid)
		if (why == "") != (got == "") || !strings.Contains(got, why) {
			t.Errorf("%s: %q, want %q", when, got, why)
		}
	}
	path := func(ifindex int, nh string) {
		f := teForward{Name: "Tunnel1", Tail: ip("192.0.2.4")}
		if nh != "" {
			f.Path = lfibPath{NextHop: ip(nh), Ifindex: ifindex, Out: []uint32{100}}
		}
		*tun = map[int]teForward{9: f}
		m.TunnelsChanged()
	}
	path(1, "10.0.1.2")
	m.Set(&Route{Prefix: pfx("fc00:0:2::/48"), Ifindex: 9, Proto: "static", Distance: 1})
	want("tunnel over a link of the domain", "")
	path(2, "10.0.2.2")
	want("tunnel moved to another link", "leaves the SR domain")
	path(0, "")
	want("tunnel down", "no route")
	m.Delete("static", pfx("fc00:0:2::/48"))

	loc := &Route{Prefix: pfx("fc00:0:2::/48"), NextHop: ip("fe80::2"), Ifindex: 1, Proto: "isis", Distance: 115, repair: true}
	loc.Backup = &Route{Prefix: loc.Prefix, NextHop: ip("fe80::3"), Ifindex: 2, Proto: "isis", Distance: 115}
	m.Set(loc)
	want("route with a repair path", "")
	m.FailLink(1, true)
	want("repair path outside of the domain", "leaves the SR domain")
	st.Domain[2] = "eth1"
	want("repair path inside the domain", "")
}

// A route of a VRF cannot stand on a route to a SID: its packets would leave without one.
func TestSRv6RouteResolvesNothing(t *testing.T) {
	f := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(f)
	m.Set(&Route{Prefix: pfx("10.5.0.0/24"), NextHop: ip("2001:db8::2"), SID: ip("fc00:0:2:41::"), Encap: "srv6", Proto: "bgp", Distance: 200})
	m.Set(&Route{Prefix: pfx("10.6.0.0/24"), NextHop: ip("10.5.0.1"), Proto: "static", Distance: 1})
	if r, ok := f.routes[pfx("10.6.0.0/24")]; ok {
		t.Errorf("a static route went to the kernel through a SID: %+v", r)
	}
	if gw, _ := m.Gateways(ip("10.5.0.1"), ribKey{}); len(gw) != 0 {
		t.Errorf("gateways %v, want none", gw)
	}
}
