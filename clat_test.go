package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var (
	clatHost  = netip.MustParseAddr("192.168.1.10")
	clatPLAT  = netip.MustParsePrefix("2001:db8:64::/96")
	clatOwn   = netip.MustParsePrefix("2001:db8:1:f:64:464::/96")
	clatLong  = netip.MustParseAddr("198.51.100.7") // a server on the IPv4 Internet
	clatHost6 = nat64Embed(clatOwn, clatHost)
	clatSrv6  = nat64Embed(clatPLAT, clatLong)
)

func testCLAT(own netip.Prefix, own4 string, mtu int) *clatXlat {
	x := newCLATXlat()
	s := &clatSnap{plat: clatPLAT, own: own, mtu6: mtu}
	if own4 != "" {
		s.own4 = netip.MustParseAddr(own4)
	}
	x.snap.Store(s)
	return x
}

func (x *clatXlat) run(p []byte) (out [][]byte) {
	x.handle(p, make([]byte, 70000), func(b []byte) { out = append(out, bytes.Clone(b)) })
	return out
}

func one(t *testing.T, name string, out [][]byte) []byte {
	t.Helper()
	if len(out) != 1 {
		t.Fatalf("%s: %d packets, want 1", name, len(out))
	}
	if _, err := checkPkt(out[0]); err != nil {
		t.Fatalf("%s: %v\n% x", name, err, out[0])
	}
	return out[0]
}

func TestCLATTranslatesBothWays(t *testing.T) {
	x := testCLAT(clatOwn, "", 1500)
	for _, c := range []struct {
		name      string
		out, in   []byte // IPv4 to the server, the answer in IPv6
		out6, in4 []byte
	}{
		{"udp", udp4(clatHost, clatLong, 100), udp6(clatSrv6, clatHost6, 90), udp6(clatHost6, clatSrv6, 100), udp4(clatLong, clatHost, 90)},
		{"tcp", tcp4(clatHost, clatLong, 0x10, 50), tcp6(clatSrv6, clatHost6, 0x10, nil, 50), tcp6(clatHost6, clatSrv6, 0x10, nil, 50), tcp4(clatLong, clatHost, 0x10, 50)},
		{"ping", ping4(clatHost, clatLong, 8, 56), ping6(clatSrv6, clatHost6, 129, 56), ping6(clatHost6, clatSrv6, 128, 56), ping4(clatLong, clatHost, 0, 56)},
	} {
		for _, d := range []struct {
			in, want []byte
			hdr      int
		}{{c.out, c.out6, 40}, {c.in, c.in4, 20}} {
			got := one(t, c.name, x.run(d.in))
			if !bytes.Equal(got[d.hdr+4:], d.want[d.hdr+4:]) { // the makers number the ports the other way around
				t.Errorf("%s: payload\n got % x\nwant % x", c.name, got[d.hdr:], d.want[d.hdr:])
			}
			if d.hdr == 40 && !bytes.Equal(got[8:40], d.want[8:40]) || d.hdr == 20 && !bytes.Equal(got[12:20], d.want[12:20]) {
				t.Errorf("%s: addresses % x", c.name, got[:d.hdr])
			}
		}
	}
	if x.stats.out6.Load() != 3 || x.stats.out4.Load() != 3 || x.stats.dropped.Load() != 0 {
		t.Errorf("counters: %d %d %d", x.stats.out6.Load(), x.stats.out4.Load(), x.stats.dropped.Load())
	}
}

func TestCLATRefusesOtherAddresses(t *testing.T) {
	x := testCLAT(clatOwn, "", 1500)
	stranger := netip.MustParseAddr("2001:db8:bad::1")
	for name, p := range map[string][]byte{
		"from outside the NAT64 prefix": udp6(stranger, clatHost6, 10),
		"to an address not ours":        udp6(clatSrv6, stranger, 10),
		"to a loopback address":         udp6(clatSrv6, nat64Embed(clatOwn, netip.MustParseAddr("127.0.0.1")), 10),
		"from a multicast address":      udp6(nat64Embed(clatPLAT, netip.MustParseAddr("239.1.1.1")), clatHost6, 10),
		"loopback source":               udp4(netip.MustParseAddr("127.0.0.1"), clatLong, 10),
	} {
		if out := x.run(p); len(out) != 0 {
			t.Errorf("%s: translated", name)
		}
	}
	x.snap.Store(nil)
	if out := x.run(udp4(clatHost, clatLong, 10)); len(out) != 0 {
		t.Error("translated without a NAT64 prefix")
	}
}

func TestCLATOneAddress(t *testing.T) {
	own := netip.MustParsePrefix("2001:db8:1::4646/128")
	x := testCLAT(own, "192.0.0.1", 1500)
	me := netip.MustParseAddr("192.0.0.1")
	p := one(t, "out", x.run(udp4(me, clatLong, 10)))
	if !bytes.Equal(p[8:24], own.Addr().AsSlice()) {
		t.Errorf("source % x", p[8:24])
	}
	if p = one(t, "in", x.run(udp6(clatSrv6, own.Addr(), 10))); !bytes.Equal(p[16:20], me.AsSlice()) {
		t.Errorf("destination % x", p[16:20])
	}
	if out := x.run(udp4(clatHost, clatLong, 10)); len(out) != 0 {
		t.Error("a LAN address left without NAT")
	}
}

func TestCLATSizes(t *testing.T) {
	x := testCLAT(clatOwn, "", 1500) // IPv4 MTU 1480
	df := func(n int) []byte {
		return mk4(clatHost, clatLong, pUDP, 64, 0, 7, 0x4000, l4(pUDP, clatHost, clatLong, udpDgram(1, 2, payload(n))))
	}
	if p := one(t, "fits", x.run(df(1480-28))); len(p) != 1500 {
		t.Errorf("length %d", len(p))
	}
	e := one(t, "too big", x.run(df(1480-27)))
	if e[0]>>4 != 4 || e[9] != 1 || e[20] != 3 || e[21] != 4 || binary.BigEndian.Uint16(e[26:]) != 1480 || !bytes.Equal(e[12:16], df(100)[16:20]) || !bytes.Equal(e[16:20], clatHost.AsSlice()) {
		t.Errorf("not a fragmentation-needed for 1480: % x", e)
	}
	// without DF: fragments that fit, and that put together again are the packet
	big := mk4(clatHost, clatLong, pUDP, 64, 0, 7, 0, l4(pUDP, clatHost, clatLong, udpDgram(1, 2, payload(4000))))
	var data []byte
	for _, f := range x.run(big) {
		if len(f) > 1500 || f[6] != 44 {
			t.Fatalf("fragment of %d bytes, next header %d", len(f), f[6])
		}
		off := int(binary.BigEndian.Uint16(f[42:]) &^ 7)
		if off != len(data) {
			t.Fatalf("offset %d, want %d", off, len(data))
		}
		data = append(data, f[48:]...)
	}
	if want := udp6(clatHost6, clatSrv6, 4000)[40:]; !bytes.Equal(data[8:], want[8:]) || len(data) != len(want) {
		t.Errorf("%d bytes put together, want %d", len(data), len(want))
	}
	// the MSS of a SYN fits the path, in both directions
	mss := []byte{2, 4, 0x05, 0xb4}
	syn := mk4(clatHost, clatLong, pTCP, 64, 0, 7, 0x4000, l4(pTCP, clatHost, clatLong, tcpSeg(1, 2, 2, mss, nil)))
	if p := one(t, "syn", x.run(syn)); binary.BigEndian.Uint16(p[62:]) != 1440 {
		t.Errorf("MSS out %d", binary.BigEndian.Uint16(p[62:]))
	}
	if p := one(t, "syn-ack", x.run(tcp6(clatSrv6, clatHost6, 0x12, mss, 0))); binary.BigEndian.Uint16(p[42:]) != 1440 {
		t.Errorf("MSS in %d", binary.BigEndian.Uint16(p[42:]))
	}
}

func TestCLATErrors(t *testing.T) {
	x := testCLAT(clatOwn, "", 1500)
	router := netip.MustParseAddr("2001:db8:ffff::1")
	sent := udp6(clatHost6, clatSrv6, 60)
	// a router on the path has no IPv4 address: 192.0.0.8 stands for it
	p := one(t, "time exceeded", x.run(mk6(router, clatHost6, 58, 64, 0, l4(58, router, clatHost6, icmpMsg(3, 0, 0, sent)))))
	if p[20] != 11 || !bytes.Equal(p[12:16], xlatDummy.AsSlice()) || !bytes.Equal(p[28+12:28+16], clatHost.AsSlice()) || !bytes.Equal(p[28+16:28+20], clatLong.AsSlice()) {
		t.Errorf("% x", p)
	}
	p = one(t, "packet too big", x.run(mk6(router, clatHost6, 58, 64, 0, l4(58, router, clatHost6, icmpMsg(2, 0, 1400, sent)))))
	if p[20] != 3 || p[21] != 4 || binary.BigEndian.Uint16(p[26:]) != 1380 {
		t.Errorf("% x", p[:28])
	}
	// what is not an error may not come from there
	if out := x.run(ping6(router, clatHost6, 129, 8)); len(out) != 0 {
		t.Error("an echo reply from outside the NAT64 prefix")
	}
	// a host's port unreachable about what came from the server
	q := udp4(clatLong, clatHost, 40)
	p = one(t, "unreachable", x.run(mk4(clatHost, clatLong, pICMP, 64, 0, 1, 0, l4(pICMP, clatHost, clatLong, icmpMsg(3, 3, 0, q)))))
	if p[40] != 1 || p[41] != 4 || !bytes.Equal(p[48+8:48+24], clatSrv6.AsSlice()) || !bytes.Equal(p[48+24:48+40], clatHost6.AsSlice()) {
		t.Errorf("% x", p)
	}
}

func TestCLATSurvivesAnything(t *testing.T) {
	x := testCLAT(clatOwn, "", 1500)
	rng := rand.New(rand.NewSource(3))
	seeds := [][]byte{udp4(clatHost, clatLong, 1470), tcp6(clatSrv6, clatHost6, 0x12, []byte{2, 4, 5, 0xb4}, 9),
		mk6(clatSrv6, clatHost6, 58, 64, 0, l4(58, clatSrv6, clatHost6, icmpMsg(1, 4, 0, udp6(clatHost6, clatSrv6, 20))))}
	for i := range 60000 {
		p := bytes.Clone(seeds[i%len(seeds)])
		for range 1 + rng.Intn(4) {
			p[rng.Intn(min(len(p), 110))] = byte(rng.Intn(256))
		}
		x.run(p[:rng.Intn(len(p)+1)])
	}
	for i := range 3000 { // fragments never exceed the size and never overlap
		p := udp4(clatHost, clatLong, rng.Intn(5000))
		mtu := 100 + rng.Intn(1500)
		n := 20
		for _, f := range fragment4(p, mtu) {
			if len(f) > mtu {
				t.Fatalf("%d: fragment of %d for %d", i, len(f), mtu)
			}
			n += len(f) - 20
		}
		if n != len(p) {
			t.Fatalf("%d of %d bytes in fragments", n, len(p))
		}
	}
}

func TestPREF64Options(t *testing.T) {
	ra := make([]byte, 16)
	ra[0] = 134
	opt := func(p string, life int) []byte {
		return appendPREF64(nil, netip.MustParsePrefix(p), time.Duration(life)*time.Second)
	}
	msg := append(append(append([]byte{}, ra...), 1, 1, 2, 0, 0, 0, 0, 1), opt("64:ff9b::/96", 1800)...)
	msg = append(msg, opt("2001:db8:64::/48", 0)...)
	got, err := parsePREF64Options(msg)
	if err != nil || len(got) != 2 || got[0] != (pref64Adv{netip.MustParsePrefix("64:ff9b::/96"), 1800 * time.Second}) || got[1] != (pref64Adv{netip.MustParsePrefix("2001:db8:64::/48"), 0}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"fe80::/96", "ff0e::/96"} {
		if got, _ := parsePREF64Options(append(bytes.Clone(ra), opt(bad, 600)...)); len(got) != 0 {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := parsePREF64Options(append(bytes.Clone(ra), 38, 0)); err == nil {
		t.Error("an option of length 0")
	}

	var tab pref64Table
	t0 := time.Unix(1000, 0)
	a, b := netip.MustParsePrefix("2001:db8:a::/96"), netip.MustParsePrefix("2001:db8:b::/96")
	tab.heard([]pref64Adv{{b, time.Minute}}, t0)
	if tab.best(netip.Prefix{}, t0) != b {
		t.Error("the only prefix is not used")
	}
	tab.heard([]pref64Adv{{a, time.Hour}}, t0)
	if tab.best(b, t0) != b || tab.best(b, t0.Add(2*time.Minute)) != a {
		t.Error("keeps the prefix in use while it is valid, no longer")
	}
	tab.heard([]pref64Adv{{a, 0}}, t0)
	if tab.best(a, t0.Add(2*time.Minute)).IsValid() {
		t.Error("a withdrawn prefix is used")
	}
	for i := range 100 {
		tab.heard([]pref64Adv{{netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, byte(i)}), 96), time.Hour}}, t0)
	}
	if len(tab.until) > maxPref64 {
		t.Errorf("%d prefixes kept", len(tab.until))
	}
}

func TestPrefixFromIPv4Only(t *testing.T) {
	for _, s := range []string{"64:ff9b::/96", "2001:db8:122:344::/96", "2001:db8:122:344::/64", "2001:db8:122:300::/56", "2001:db8:122::/48", "2001:db8:100::/40", "2001:db8::/32"} {
		p := netip.MustParsePrefix(s)
		for _, wka := range []string{"192.0.0.170", "192.0.0.171"} {
			if got, ok := prefixFromIPv4Only([]netip.Addr{nat64Embed(p, netip.MustParseAddr(wka))}); !ok || got != p {
				t.Errorf("%s: %v %v", s, got, ok)
			}
		}
	}
	for _, s := range []string{"2001:db8::1", "64:ff9b::192.0.2.1", "::ffff:192.0.0.170", "fe80::192.0.0.170"} {
		if got, ok := prefixFromIPv4Only([]netip.Addr{netip.MustParseAddr(s)}); ok {
			t.Errorf("%s gave %s", s, got)
		}
	}
	// the well-known address at two places: bits after an embedded address must be zero
	a := nat64Embed(netip.MustParsePrefix("2001:db8::/32"), netip.MustParseAddr("192.0.0.170")).As16()
	copy(a[12:], []byte{192, 0, 0, 170})
	if got, ok := prefixFromIPv4Only([]netip.Addr{netip.AddrFrom16(a)}); !ok || got.Bits() != 96 {
		t.Errorf("gave %s", got)
	}
}

func TestPlanCLAT(t *testing.T) {
	up := accessUplink{Name: "eth0", Up: true, MTU: 1500, MAC: []byte{2, 0, 0, 0, 0, 1}, Delegated: netip.MustParsePrefix("2001:db8:100::/56"),
		Addrs: []netip.Prefix{netip.MustParsePrefix("2001:db8:7:7::5/64")}}
	g := &GREConfig{Mode: modeCLAT, Source: "eth0", CLATSource: clatFromPD, CLATSubnet: 15}
	p := planCLAT("Tunnel1", g, netip.Addr{}, up, clatPLAT)
	if p.Problem != "" || p.Snap.own != netip.MustParsePrefix("2001:db8:100:f:64:464::/96") || p.Snap.plat != clatPLAT || p.Snap.mtu4() != 1480 || p.ProxyND.IsValid() {
		t.Errorf("%+v", p)
	}
	own4 := netip.MustParseAddr("192.0.0.1")
	auto := &GREConfig{Mode: modeCLAT, Source: "eth0", CLATSource: clatFromAutoconf, MTU: 1400}
	p = planCLAT("Tunnel1", auto, own4, up, clatPLAT)
	if p.Problem != "" || p.Snap.own.Bits() != 128 || !up.Addrs[0].Contains(p.Snap.own.Addr()) || p.ProxyND != p.Snap.own.Addr() || p.Snap.mtu4() != 1400 {
		t.Errorf("%+v", p)
	}
	if q := planCLAT("Tunnel1", auto, own4, up, clatPLAT); q != p {
		t.Error("the address changes")
	}
	if q := planCLAT("Tunnel2", auto, own4, up, clatPLAT); q.Snap.own == p.Snap.own {
		t.Error("two interfaces, one address")
	}
	with := func(f func(*accessUplink)) accessUplink { u := up; f(&u); return u }
	for _, c := range []struct {
		want string
		g    *GREConfig
		up   accessUplink
		plat netip.Prefix
	}{
		{"is down", g, with(func(u *accessUplink) { u.Up = false }), clatPLAT},
		{"no NAT64 prefix", g, up, netip.Prefix{}},
		{"no prefix is delegated", g, with(func(u *accessUplink) { u.Delegated = netip.Prefix{} }), clatPLAT},
		{"does not fit", &GREConfig{CLATSource: clatFromPD, CLATSubnet: 256}, up, clatPLAT},
		{"in a /64", auto, with(func(u *accessUplink) { u.Addrs = nil }), clatPLAT},
		{"below 1280", g, with(func(u *accessUplink) { u.MTU = 1000 }), clatPLAT},
		{"needs an \"ip address\"", auto, up, clatPLAT},
		{"no tunnel clat source", &GREConfig{}, up, clatPLAT},
		{"overlaps", g, up, netip.MustParsePrefix("2001:db8:100::/40")},
	} {
		if p := planCLAT("Tunnel1", c.g, netip.Addr{}, c.up, c.plat); !strings.Contains(p.Problem, c.want) {
			t.Errorf("want %q, got %q", c.want, p.Problem)
		}
	}
}
