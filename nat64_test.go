package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	host6  = netip.MustParseAddr("2001:db8:1::10")
	host6b = netip.MustParseAddr("2001:db8:1::11")
	srv4   = netip.MustParseAddr("192.0.2.80")
	srv6   = nat64Embed(nat64WKP, srv4)
	anyACL = []nat64ACE{{true, netip.MustParsePrefix("::/0"), netip.MustParsePrefix("::/0")}}
)

func testXlat(mod ...func(*nat64Snap)) *nat64Xlat {
	s := &nat64Snap{prefix: nat64WKP, dynamic: true, acl: anyACL,
		static6: map[netip.Addr]netip.Addr{}, static4: map[netip.Addr]netip.Addr{}}
	for _, m := range mod {
		m(s)
	}
	return newNAT64Xlat(s)
}

func withPrefix(p string) func(*nat64Snap) {
	return func(s *nat64Snap) { s.prefix = netip.MustParsePrefix(p) }
}

func withStatic(v6, v4 string) func(*nat64Snap) {
	return func(s *nat64Snap) {
		a, b := netip.MustParseAddr(v6), netip.MustParseAddr(v4)
		s.static6[a], s.static4[b] = b, a
	}
}

func out6to4(t *testing.T, x *nat64Xlat, p []byte) parsed {
	t.Helper()
	r := x.from6(p, make([]byte, 70000))
	if r == nil {
		t.Fatalf("packet dropped\n% x", p)
	}
	return checkPacket(t, r)
}

func out4to6(t *testing.T, x *nat64Xlat, p []byte) parsed {
	t.Helper()
	r := x.from4(p, make([]byte, 70000))
	if r == nil {
		t.Fatalf("packet dropped\n% x", p)
	}
	return checkPacket(t, r)
}

func dropped(x *nat64Xlat, p []byte, v6 bool) bool {
	if v6 {
		return x.from6(p, make([]byte, 70000)) == nil
	}
	return x.from4(p, make([]byte, 70000)) == nil
}

// RFC 6052 section 2.4: 192.0.2.33 under each prefix length.
func TestNAT64EmbedRFC6052(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.33")
	for _, c := range []struct{ prefix, want string }{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::c000:221"},
		{"64:ff9b::/96", "64:ff9b::c000:221"},
	} {
		p := netip.MustParsePrefix(c.prefix)
		got := nat64Embed(p, v4)
		if got != netip.MustParseAddr(c.want) {
			t.Errorf("%s: embed = %s, want %s", c.prefix, got, c.want)
		}
		back, ok := nat64Extract(p, got)
		if !ok || back != v4 {
			t.Errorf("%s: extract = %s %v", c.prefix, back, ok)
		}
	}
	if _, ok := nat64Extract(nat64WKP, netip.MustParseAddr("2001:db8::1")); ok {
		t.Error("an address outside the prefix was extracted")
	}
}

func TestNAT64EmbedRoundTripRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, bits := range []int{32, 40, 48, 56, 64, 96} {
		var b [16]byte
		rng.Read(b[:])
		p, _ := netip.AddrFrom16(b).Prefix(bits)
		for range 200 {
			var a [4]byte
			rng.Read(a[:])
			v4 := netip.AddrFrom4(a)
			e := nat64Embed(p, v4)
			if !p.Contains(e) {
				t.Fatalf("/%d: %s outside %s", bits, e, p)
			}
			if bits < 96 && e.As16()[8] != 0 {
				t.Fatalf("/%d: u octet set in %s", bits, e)
			}
			if got, ok := nat64Extract(p, e); !ok || got != v4 {
				t.Fatalf("/%d: %s -> %s -> %s", bits, v4, e, got)
			}
		}
	}
}

func TestNAT64PrefixLengths(t *testing.T) {
	for b := 0; b <= 128; b++ {
		want := b == 32 || b == 40 || b == 48 || b == 56 || b == 64 || b == 96
		if nat64PrefixLen(b) != want {
			t.Errorf("/%d: %v", b, !want)
		}
	}
}

func TestNAT64TCPOut(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, tcp6(host6, srv6, 0x10, nil, 100))
	if r.v6 || r.proto != pTCP || r.dst != srv4 || !nat64Range.Contains(r.src) {
		t.Fatalf("got %+v", r)
	}
	if r.ttl != 64 {
		t.Errorf("TTL %d, want the hop limit 64", r.ttl)
	}
	if r.df {
		t.Error("DF set on a small packet")
	}
	// the reply goes back to the host
	back := out4to6(t, x, tcp4(srv4, r.src, 0x10, 50))
	if !back.v6 || back.src != srv6 || back.dst != host6 || back.proto != pTCP {
		t.Fatalf("reply %+v", back)
	}
}

func TestNAT64TrafficClassAndHopLimit(t *testing.T) {
	x := testXlat()
	p := mk6(host6, srv6, pUDP, 9, 0xb8, l4(pUDP, host6, srv6, udpDgram(1, 2, payload(4))))
	r := out6to4(t, x, p)
	if r.tos != 0xb8 || r.ttl != 9 {
		t.Errorf("tos %#x ttl %d", r.tos, r.ttl)
	}
	q := mk4(srv4, r.src, pUDP, 17, 0x2e, 1, 0, l4(pUDP, srv4, r.src, udpDgram(2, 1, payload(4))))
	b := out4to6(t, x, q)
	if b.tos != 0x2e || b.ttl != 17 {
		t.Errorf("tc %#x hop %d", b.tos, b.ttl)
	}
}

func TestNAT64DontFragment(t *testing.T) {
	x := testXlat()
	for _, c := range []struct {
		n  int
		df bool
	}{{1260 - 40, false}, {1260 - 20 - 20, false}, {1260 - 20 - 20 + 1, true}, {1400, true}} {
		r := out6to4(t, x, tcp6(host6, srv6, 0x10, nil, c.n))
		if r.df != c.df {
			t.Errorf("payload %d: DF %v, want %v", c.n, r.df, c.df)
		}
	}
}

func TestNAT64IPv4IDsDiffer(t *testing.T) {
	x := testXlat()
	a := x.from6(udp6(host6, srv6, 10), make([]byte, 2000))
	ida := binary.BigEndian.Uint16(a[4:])
	b := x.from6(udp6(host6, srv6, 10), make([]byte, 2000))
	if ida == binary.BigEndian.Uint16(b[4:]) {
		t.Error("two packets got the same IPv4 identification")
	}
}

func mssOf(t *testing.T, tcp []byte) int {
	o := tcp[20 : int(tcp[12]>>4)*4]
	for len(o) > 0 {
		switch {
		case o[0] == 0:
			return -1
		case o[0] == 1:
			o = o[1:]
		case len(o) < 2 || o[1] < 2:
			return -1
		case o[0] == 2:
			return int(binary.BigEndian.Uint16(o[2:]))
		default:
			o = o[min(int(o[1]), len(o)):]
		}
	}
	return -1
}

func TestNAT64MSSClamp(t *testing.T) {
	x := testXlat()
	opts := func(mss uint16) []byte {
		// NOP, NOP, MSS, window scale, SACK permitted, EOL padding
		o := []byte{1, 1, 2, 4, 0, 0, 3, 3, 7, 4, 2, 0}
		binary.BigEndian.PutUint16(o[4:], mss)
		return o
	}
	for _, c := range []struct{ in, want int }{{1440, nat64MSS}, {9000, nat64MSS}, {1200, 1200}, {nat64MSS, nat64MSS}} {
		r := out6to4(t, x, tcp6(host6, srv6, 0x02, opts(uint16(c.in)), 0))
		if got := mssOf(t, r.l4); got != c.want {
			t.Errorf("MSS %d -> %d, want %d", c.in, got, c.want)
		}
	}
	// not a SYN: options untouched
	r := out6to4(t, x, tcp6(host6, srv6, 0x10, opts(1440), 0))
	if mssOf(t, r.l4) != 1440 {
		t.Error("MSS changed on a segment that is not a SYN")
	}
	// garbage options do not crash and keep the checksum right
	out6to4(t, x, tcp6(host6, srv6, 0x02, []byte{2, 0, 9, 9}, 0))
	out6to4(t, x, tcp6(host6, srv6, 0x02, []byte{5, 40, 0, 0}, 0))
}

func TestNAT64UDP(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 33))
	if r.proto != pUDP || binary.BigEndian.Uint16(r.l4[6:]) == 0 {
		t.Fatalf("%+v", r)
	}
	// IPv4 may leave the UDP checksum out; IPv6 may not
	q := udp4(srv4, r.src, 21)
	q[20+6], q[20+7] = 0, 0
	b := out4to6(t, x, q)
	if binary.BigEndian.Uint16(b.l4[6:]) == 0 {
		t.Error("UDP checksum still zero")
	}
}

func TestNAT64UDPChecksumThatFoldsToZero(t *testing.T) {
	// search for a datagram whose translated checksum is 0: it must be sent as 0xffff
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 1))
	inside := r.src
	for i := range 1 << 16 {
		d := udpDgram(uint16(i), 53, []byte{1, 2, 3})
		p := mk4(srv4, inside, pUDP, 64, 0, 1, 0, l4(pUDP, srv4, inside, d))
		out := x.from4(p, make([]byte, 2000))
		if out == nil {
			t.Fatal("dropped")
		}
		ck := binary.BigEndian.Uint16(out[40+6:])
		if ck == 0 {
			t.Fatalf("sport %d: IPv6 UDP checksum 0", i)
		}
		if ck == 0xffff {
			checkPacket(t, out)
			return
		}
	}
	t.Skip("no datagram with a checksum of 0xffff found")
}

func TestNAT64Echo(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, ping6(host6, srv6, 128, 56))
	if r.proto != pICMP || r.l4[0] != 8 || r.l4[1] != 0 {
		t.Fatalf("%+v", r)
	}
	if binary.BigEndian.Uint32(r.l4[4:]) != 0x12340001 || !bytes.Equal(r.l4[8:], payload(56)) {
		t.Error("identifier, sequence or data changed")
	}
	b := out4to6(t, x, ping4(srv4, r.src, 0, 56))
	if b.proto != pICMP6 || b.l4[0] != 129 {
		t.Fatalf("%+v", b)
	}
	// and the other way: an IPv4 host pings a static one
	y := testXlat(withStatic("2001:db8:1::80", "203.0.113.80"))
	q := out4to6(t, y, ping4(srv4, netip.MustParseAddr("203.0.113.80"), 8, 8))
	if q.l4[0] != 128 || q.dst != netip.MustParseAddr("2001:db8:1::80") {
		t.Fatalf("%+v", q)
	}
	a := out6to4(t, y, ping6(netip.MustParseAddr("2001:db8:1::80"), srv6, 129, 8))
	if a.l4[0] != 0 || a.src != netip.MustParseAddr("203.0.113.80") {
		t.Fatalf("%+v", a)
	}
}

func TestNAT64ICMPInformationalDropped(t *testing.T) {
	x := testXlat()
	for _, typ := range []byte{130, 131, 133, 134, 135, 136, 137, 143, 200} {
		if !dropped(x, ping6(host6, srv6, typ, 8), true) {
			t.Errorf("ICMPv6 type %d translated", typ)
		}
	}
	out6to4(t, x, udp6(host6, srv6, 1))
	inside := x.by6[host6].v4
	for _, typ := range []byte{5, 9, 10, 13, 14, 17, 18, 42} {
		if !dropped(x, ping4(srv4, inside, typ, 8), false) {
			t.Errorf("ICMP type %d translated", typ)
		}
	}
}

// icmp6Err builds an ICMPv6 error from a router about a packet host6 sent.
func icmp6Err(router netip.Addr, typ, code byte, rest uint32, quoted []byte) []byte {
	m := icmpMsg(typ, code, rest, quoted)
	return mk6(router, srv6, pICMP6, 64, 0, l4(pICMP6, router, srv6, m))
}

func TestNAT64ICMPv6ErrorsToIPv4(t *testing.T) {
	// an IPv4 host reaches a static IPv6 server; routers on the IPv6 side report
	// errors about the packets it sends
	st6, st4 := netip.MustParseAddr("2001:db8:1::80"), netip.MustParseAddr("203.0.113.80")
	x := testXlat(withStatic(st6.String(), st4.String()))
	quoted := udp6(srv6, st6, 30) // as the IPv4 host's packet looks inside
	// the router's own address needs a binding, as any IPv6 source does
	router := netip.MustParseAddr("2001:db8:1::1")
	for _, c := range []struct {
		typ, code   byte
		rest        uint32
		wtyp, wcode byte
		wrest       uint32
	}{
		{1, 0, 0, 3, 1, 0},
		{1, 1, 0, 3, 10, 0},
		{1, 2, 0, 3, 1, 0},
		{1, 3, 0, 3, 1, 0},
		{1, 4, 0, 3, 3, 0},
		{2, 0, 1400, 3, 4, 1380},
		{3, 0, 0, 11, 0, 0},
		{3, 1, 0, 11, 1, 0},
		{4, 1, 6, 3, 2, 0},
	} {
		r := out6to4(t, x, icmp6Err(router, c.typ, c.code, c.rest, quoted))
		if r.proto != pICMP || r.l4[0] != c.wtyp || r.l4[1] != c.wcode || binary.BigEndian.Uint32(r.l4[4:]) != c.wrest {
			t.Errorf("ICMPv6 %d/%d -> %d/%d rest %d, want %d/%d %d", c.typ, c.code, r.l4[0], r.l4[1],
				binary.BigEndian.Uint32(r.l4[4:]), c.wtyp, c.wcode, c.wrest)
			continue
		}
		in, err := checkPkt(r.l4[8:])
		if err != nil {
			t.Errorf("%d/%d: quoted packet: %v", c.typ, c.code, err)
			continue
		}
		if in.src != srv4 || in.dst != st4 || in.proto != pUDP {
			t.Errorf("%d/%d: quoted %s -> %s proto %d", c.typ, c.code, in.src, in.dst, in.proto)
		}
	}
	for _, c := range [][2]byte{{1, 5}, {1, 6}, {4, 0}, {4, 2}} {
		if !dropped(x, icmp6Err(router, c[0], c[1], 0, quoted), true) {
			t.Errorf("ICMPv6 %d/%d translated", c[0], c[1])
		}
	}
}

func TestNAT64ICMPv4ErrorsToIPv6(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 30))
	inside := r.src
	quoted := udp4(inside, srv4, 30) // the translated packet, as a router quotes it
	router := netip.MustParseAddr("198.51.100.1")
	for _, c := range []struct {
		typ, code   byte
		rest        uint32
		wtyp, wcode byte
		wrest       uint32
	}{
		{3, 0, 0, 1, 0, 0}, {3, 1, 0, 1, 0, 0}, {3, 2, 0, 4, 1, 6}, {3, 3, 0, 1, 4, 0},
		{3, 4, 1480, 2, 0, 1500}, {3, 4, 1300, 2, 0, 1320}, {3, 4, 576, 2, 0, 1280}, {3, 4, 0, 2, 0, 1280},
		{3, 5, 0, 1, 0, 0}, {3, 6, 0, 1, 0, 0}, {3, 7, 0, 1, 0, 0}, {3, 8, 0, 1, 0, 0},
		{3, 9, 0, 1, 1, 0}, {3, 10, 0, 1, 1, 0}, {3, 11, 0, 1, 0, 0}, {3, 12, 0, 1, 0, 0},
		{3, 13, 0, 1, 1, 0}, {3, 15, 0, 1, 1, 0},
		{11, 0, 0, 3, 0, 0}, {11, 1, 0, 3, 1, 0},
	} {
		p := mk4(router, srv4, pICMP, 60, 0, 1, 0, nil)
		_ = p
		m := l4(pICMP, router, inside, icmpMsg(c.typ, c.code, c.rest, quoted))
		pkt := mk4(router, inside, pICMP, 60, 0, 1, 0, m)
		b := out4to6(t, x, pkt)
		if b.proto != pICMP6 || b.l4[0] != c.wtyp || b.l4[1] != c.wcode || binary.BigEndian.Uint32(b.l4[4:]) != c.wrest {
			t.Errorf("ICMP %d/%d -> %d/%d rest %d, want %d/%d %d", c.typ, c.code, b.l4[0], b.l4[1],
				binary.BigEndian.Uint32(b.l4[4:]), c.wtyp, c.wcode, c.wrest)
			continue
		}
		if b.src != nat64Embed(nat64WKP, router) || b.dst != host6 {
			t.Errorf("error from %s to %s", b.src, b.dst)
		}
		in, err := checkPkt(b.l4[8:])
		if err != nil {
			t.Errorf("%d/%d: quoted packet: %v", c.typ, c.code, err)
			continue
		}
		if in.src != host6 || in.dst != srv6 || in.proto != pUDP {
			t.Errorf("%d/%d: quoted %s -> %s", c.typ, c.code, in.src, in.dst)
		}
	}
	for _, c := range [][2]byte{{3, 14}, {12, 0}, {3, 16}} {
		m := l4(pICMP, router, inside, icmpMsg(c[0], c[1], 0, quoted))
		if !dropped(x, mk4(router, inside, pICMP, 60, 0, 1, 0, m), false) {
			t.Errorf("ICMP %d/%d translated", c[0], c[1])
		}
	}
}

func TestNAT64ICMPErrorQuotingEcho(t *testing.T) {
	// traceroute -I: the time exceeded quotes our echo request, which must read as ICMPv6
	x := testXlat()
	r := out6to4(t, x, ping6(host6, srv6, 128, 20))
	quoted := ping4(r.src, srv4, 8, 20)
	router := netip.MustParseAddr("198.51.100.1")
	m := l4(pICMP, router, r.src, icmpMsg(11, 0, 0, quoted))
	b := out4to6(t, x, mk4(router, r.src, pICMP, 60, 0, 1, 0, m))
	in, err := checkPkt(b.l4[8:])
	if err != nil || in.proto != pICMP6 || in.l4[0] != 128 {
		t.Fatalf("quoted %+v %v", in, err)
	}
	if binary.BigEndian.Uint32(in.l4[4:]) != 0x12340001 {
		t.Error("quoted identifier changed")
	}
}

func TestNAT64ICMPErrorTruncatedQuote(t *testing.T) {
	// routers often quote only the header and 8 bytes
	x := testXlat()
	r := out6to4(t, x, tcp6(host6, srv6, 0x10, nil, 500))
	full := tcp4(r.src, srv4, 0x10, 500)
	router := netip.MustParseAddr("198.51.100.1")
	for _, n := range []int{20, 28, 40, 100} {
		m := l4(pICMP, router, r.src, icmpMsg(11, 0, 0, full[:n]))
		b := x.from4(mk4(router, r.src, pICMP, 60, 0, 1, 0, m), make([]byte, 2000))
		if b == nil {
			t.Errorf("quote of %d bytes: dropped", n)
			continue
		}
		p := checkPacket(t, b)
		q := p.l4[8:]
		if q[0]>>4 != 6 || netip.AddrFrom16([16]byte(q[8:24])) != host6 {
			t.Errorf("quote of %d bytes: bad inner header", n)
		}
		if int(binary.BigEndian.Uint16(q[4:])) != 520 {
			t.Errorf("quote of %d bytes: inner payload length %d, want the original 520", n, binary.BigEndian.Uint16(q[4:]))
		}
	}
	// too short to hold a header
	m := l4(pICMP, router, r.src, icmpMsg(11, 0, 0, full[:12]))
	if !dropped(x, mk4(router, r.src, pICMP, 60, 0, 1, 0, m), false) {
		t.Error("a quote shorter than a header was translated")
	}
}

func TestNAT64ICMPv6ErrorFitsMinimumMTU(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 1400))
	quoted := udp4(r.src, srv4, 1400)
	router := netip.MustParseAddr("198.51.100.1")
	m := l4(pICMP, router, r.src, icmpMsg(3, 3, 0, quoted))
	b := x.from4(mk4(router, r.src, pICMP, 60, 0, 1, 0, m), make([]byte, 3000))
	if b == nil || len(b) > 1280 {
		t.Fatalf("ICMPv6 error of %d bytes", len(b))
	}
	checkPacket(t, b)
}

func TestNAT64ErrorAboutAnErrorDropped(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 1))
	router := netip.MustParseAddr("198.51.100.1")
	innerErr := mk4(r.src, srv4, pICMP, 64, 0, 1, 0, l4(pICMP, r.src, srv4, icmpMsg(3, 3, 0, udp4(srv4, r.src, 1))))
	m := l4(pICMP, router, r.src, icmpMsg(11, 0, 0, innerErr))
	if !dropped(x, mk4(router, r.src, pICMP, 60, 0, 1, 0, m), false) {
		t.Error("an ICMP error quoting an ICMP error was translated")
	}
}

func TestNAT64FragmentsIPv4ToIPv6(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 1))
	whole := l4(pUDP, srv4, r.src, udpDgram(53, 5353, payload(3000)))
	var frags [][]byte
	for off := 0; off < len(whole); off += 1480 {
		end := min(off+1480, len(whole))
		fl := uint16(off / 8)
		if end < len(whole) {
			fl |= 0x2000
		}
		frags = append(frags, mk4(srv4, r.src, pUDP, 50, 0, 0xbeef, fl, whole[off:end]))
	}
	var data []byte
	for i, f := range frags {
		b := out4to6(t, x, f)
		if !b.frag || b.fragID != 0xbeef || b.fragOff != i*1480 || b.mf != (i < len(frags)-1) || b.proto != pUDP {
			t.Fatalf("fragment %d: %+v", i, b)
		}
		data = append(data, b.l4...)
	}
	// reassembled, the checksum is right for the IPv6 addresses
	if csum(data, pseudo6(srv6, host6, len(data), pUDP)) != 0 {
		t.Error("bad checksum after reassembly")
	}
}

func TestNAT64FragmentsIPv6ToIPv4(t *testing.T) {
	x := testXlat()
	whole := l4(pTCP, host6, srv6, tcpSeg(1, 2, 0x18, nil, payload(2000)))
	var data []byte
	for off := 0; off < len(whole); off += 1232 {
		end := min(off+1232, len(whole))
		v := uint16(off)
		if end < len(whole) {
			v |= 1
		}
		fh := make([]byte, 8)
		fh[0] = pTCP
		binary.BigEndian.PutUint16(fh[2:], v)
		binary.BigEndian.PutUint32(fh[4:], 0x11223344)
		b := out6to4(t, x, mk6(host6, srv6, 44, 64, 0, append(fh, whole[off:end]...)))
		if !b.frag || b.df || b.fragID != 0x3344 || b.fragOff != off || b.mf != (end < len(whole)) {
			t.Fatalf("fragment at %d: %+v", off, b)
		}
		data = append(data, b.l4...)
	}
	src4 := x.by6[host6].v4
	if csum(data, pseudo4(src4, srv4, len(data), pTCP)) != 0 {
		t.Error("bad checksum after reassembly")
	}
}

func TestNAT64FragmentedICMPDropped(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 1))
	if !dropped(x, mk4(srv4, r.src, pICMP, 64, 0, 1, 0x2000, icmpMsg(0, 0, 0, payload(100))), false) {
		t.Error("an ICMP fragment was translated")
	}
	fh := []byte{pICMP6, 0, 0, 1, 0, 0, 0, 1}
	if !dropped(x, mk6(host6, srv6, 44, 64, 0, append(fh, icmpMsg(128, 0, 0, payload(100))...)), true) {
		t.Error("an ICMPv6 fragment was translated")
	}
	// a UDP fragment without a checksum cannot get one
	q := mk4(srv4, r.src, pUDP, 64, 0, 1, 0x2000, udpDgram(1, 2, payload(100)))
	if !dropped(x, q, false) {
		t.Error("a checksumless UDP fragment was translated")
	}
}

func TestNAT64ExtensionHeaders(t *testing.T) {
	x := testXlat()
	inner := l4(pUDP, host6, srv6, udpDgram(1, 2, payload(10)))
	hbh := []byte{60, 0, 1, 4, 0, 0, 0, 0}   // hop-by-hop, then destination options
	dst := []byte{pUDP, 0, 1, 4, 0, 0, 0, 0} // destination options, then UDP
	b := out6to4(t, x, mk6(host6, srv6, 0, 64, 0, append(append(append([]byte{}, hbh...), dst...), inner...)))
	if b.proto != pUDP || len(b.l4) != len(inner) {
		t.Fatalf("%+v", b)
	}
	rt0 := []byte{pUDP, 0, 0, 0, 0, 0, 0, 0} // routing, segments left 0: skipped
	out6to4(t, x, mk6(host6, srv6, 43, 64, 0, append(append([]byte{}, rt0...), inner...)))
	rt := []byte{pUDP, 0, 0, 1, 0, 0, 0, 0} // segments left 1: not for us to translate
	if !dropped(x, mk6(host6, srv6, 43, 64, 0, append(rt, inner...)), true) {
		t.Error("routing header with segments left translated")
	}
	ah := []byte{pUDP, 1, 0, 0, 0, 0, 0, 0}
	if !dropped(x, mk6(host6, srv6, 51, 64, 0, append(ah, inner...)), true) {
		t.Error("AH translated")
	}
	if !dropped(x, mk6(host6, srv6, 0, 64, 0, []byte{pUDP, 9}), true) {
		t.Error("truncated extension header translated")
	}
}

func TestNAT64IPv4Options(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 1))
	body := l4(pUDP, srv4, r.src, udpDgram(53, 5353, payload(10)))
	h := make([]byte, 24)
	h[0], h[8], h[9] = 0x46, 64, pUDP
	binary.BigEndian.PutUint16(h[2:], uint16(24+len(body)))
	copy(h[12:], srv4.AsSlice())
	copy(h[16:], r.src.AsSlice())
	h[20] = 1 // NOP options
	h[21], h[22], h[23] = 1, 1, 0
	binary.BigEndian.PutUint16(h[10:], csum(h, 0))
	b := out4to6(t, x, append(h, body...))
	if len(b.l4) != len(body) {
		t.Error("options not removed")
	}
}

func TestNAT64TrailingBytesTrimmed(t *testing.T) {
	x := testXlat()
	p := append(udp6(host6, srv6, 10), 0xde, 0xad)
	b := out6to4(t, x, p)
	if len(b.l4) != 18 {
		t.Errorf("UDP %d bytes", len(b.l4))
	}
	q := append(udp4(srv4, b.src, 10), 0xbe, 0xef, 0)
	c := out4to6(t, x, q)
	if len(c.l4) != 18 {
		t.Errorf("UDP %d bytes", len(c.l4))
	}
}

func TestNAT64LengthLies(t *testing.T) {
	x := testXlat()
	p := udp6(host6, srv6, 10)
	binary.BigEndian.PutUint16(p[4:], 500)
	if !dropped(x, p, true) {
		t.Error("IPv6 payload length past the end translated")
	}
	out6to4(t, x, udp6(host6, srv6, 10))
	q := udp4(srv4, x.by6[host6].v4, 10)
	binary.BigEndian.PutUint16(q[2:], 900)
	if !dropped(x, q, false) {
		t.Error("IPv4 total length past the end translated")
	}
	q = udp4(srv4, x.by6[host6].v4, 10)
	q[0] = 0x44
	if !dropped(x, q, false) {
		t.Error("IPv4 header length 16 translated")
	}
}

func TestNAT64MalformedNeverPanics(t *testing.T) {
	x := testXlat(withStatic("2001:db8:1::80", "203.0.113.80"))
	out6to4(t, x, udp6(host6, srv6, 1))
	inside := x.by6[host6].v4
	seeds := [][]byte{
		tcp6(host6, srv6, 0x02, []byte{2, 4, 5, 0xb4}, 10), udp6(host6, srv6, 30), ping6(host6, srv6, 128, 20),
		icmp6Err(host6, 1, 4, 0, udp6(srv6, host6, 20)),
		tcp4(srv4, inside, 0x10, 10), udp4(srv4, inside, 30), ping4(srv4, inside, 0, 20),
		mk4(srv4, inside, pICMP, 9, 0, 1, 0, l4(pICMP, srv4, inside, icmpMsg(3, 4, 1400, udp4(inside, srv4, 30)))),
	}
	rng := rand.New(rand.NewSource(7))
	out := make([]byte, 70000)
	for _, s := range seeds {
		for n := 0; n <= len(s); n++ {
			x.from6(s[:n], out)
			x.from4(s[:n], out)
		}
		for range 3000 {
			p := append([]byte(nil), s...)
			for range 1 + rng.Intn(4) {
				p[rng.Intn(len(p))] = byte(rng.Intn(256))
			}
			if r := x.from6(p, out); r != nil {
				if _, err := checkPkt(r); err != nil && !strings.Contains(err.Error(), "checksum") && !strings.Contains(err.Error(), "short upper") {
					t.Fatalf("mutated packet translated into an invalid one: %v\n% x", err, p)
				}
			}
			if r := x.from4(p, out); r != nil {
				if _, err := checkPkt(r); err != nil && !strings.Contains(err.Error(), "checksum") && !strings.Contains(err.Error(), "short upper") {
					t.Fatalf("mutated packet translated into an invalid one: %v\n% x", err, p)
				}
			}
		}
	}
	for range 20000 {
		p := make([]byte, rng.Intn(120))
		rng.Read(p)
		x.from6(p, out)
		x.from4(p, out)
	}
}

func TestNAT64ACL(t *testing.T) {
	deny := netip.MustParsePrefix("2001:db8:1::66/128")
	x := testXlat(func(s *nat64Snap) {
		s.acl = []nat64ACE{
			{false, deny, netip.MustParsePrefix("::/0")},
			{true, netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("64:ff9b::c000:200/120")},
		}
	})
	out6to4(t, x, udp6(host6, srv6, 1))
	if !dropped(x, udp6(deny.Addr(), srv6, 1), true) {
		t.Error("denied source translated")
	}
	if !dropped(x, udp6(netip.MustParseAddr("2001:db8:2::1"), srv6, 1), true) {
		t.Error("source no entry permits translated (implicit deny)")
	}
	if !dropped(x, udp6(host6b, nat64Embed(nat64WKP, netip.MustParseAddr("198.51.100.1")), 1), true) {
		t.Error("destination the list does not permit translated")
	}
	if x.stats.denied.Load() != 3 {
		t.Errorf("denied = %d", x.stats.denied.Load())
	}
	// once bound, a host keeps its binding: the list decides who gets one
	out6to4(t, x, udp6(host6, nat64Embed(nat64WKP, netip.MustParseAddr("198.51.100.1")), 1))
}

func TestNAT64NoDynamicWithoutStatement(t *testing.T) {
	x := testXlat(func(s *nat64Snap) { s.dynamic = false }, withStatic("2001:db8:1::80", "203.0.113.80"))
	if !dropped(x, udp6(host6, srv6, 1), true) {
		t.Error("translated without an overload statement")
	}
	out6to4(t, x, udp6(netip.MustParseAddr("2001:db8:1::80"), srv6, 1))
}

func TestNAT64Bindings(t *testing.T) {
	x := testXlat()
	a := out6to4(t, x, udp6(host6, srv6, 1)).src
	b := out6to4(t, x, udp6(host6b, srv6, 1)).src
	a2 := out6to4(t, x, tcp6(host6, srv6, 0x10, nil, 1)).src
	if a != a2 || a == b {
		t.Errorf("bindings %s %s %s", a, a2, b)
	}
	for _, v := range []netip.Addr{a, b} {
		if !nat64Range.Contains(v) || v == nat64Range.Addr() || v.As4()[3] == 1 && v.As4()[2] == 0 {
			t.Errorf("binding %s", v)
		}
	}
	// an IPv4 packet to an unused internal address is dropped and counted
	if !dropped(x, udp4(srv4, netip.MustParseAddr("198.18.200.200"), 1), false) {
		t.Error("translated to an address no host holds")
	}
	if x.stats.noBinding.Load() != 1 {
		t.Errorf("no_binding = %d", x.stats.noBinding.Load())
	}
}

func TestNAT64BindingExpiry(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	x := testXlat()
	x.now = func() time.Time { return now }
	a := out6to4(t, x, udp6(host6, srv6, 1)).src
	now = now.Add(nat64Idle - time.Minute)
	out4to6(t, x, udp4(srv4, a, 1)) // a reply keeps it alive
	now = now.Add(nat64Idle - time.Minute)
	x.expire()
	if x.by6[host6] == nil {
		t.Fatal("binding in use expired")
	}
	now = now.Add(2 * time.Minute)
	x.expire()
	if x.by6[host6] != nil || x.by4[a] != nil {
		t.Fatal("idle binding kept")
	}
	if !dropped(x, udp4(srv4, a, 1), false) {
		t.Error("reply to an expired binding translated")
	}
}

func TestNAT64RangeExhaustionAndReuse(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	x := testXlat()
	x.now = func() time.Time { return now }
	x.size = 8 // offsets 2..6 usable
	var got []netip.Addr
	for i := range 5 {
		h := netip.MustParseAddr("2001:db8:9::1")
		for range i {
			h = h.Next()
		}
		got = append(got, out6to4(t, x, udp6(h, srv6, 1)).src)
	}
	if !dropped(x, udp6(netip.MustParseAddr("2001:db8:9::ff"), srv6, 1), true) {
		t.Fatal("a sixth host got a binding from five addresses")
	}
	if x.stats.exhausted.Load() != 1 {
		t.Errorf("exhausted = %d", x.stats.exhausted.Load())
	}
	now = now.Add(nat64Idle)
	r := out6to4(t, x, udp6(netip.MustParseAddr("2001:db8:9::ff"), srv6, 1))
	i := slices.Index(got, r.src)
	if i < 0 {
		t.Fatalf("reused %s, not one of the idle %v", r.src, got)
	}
	old := netip.MustParseAddr("2001:db8:9::1")
	for range i {
		old = old.Next()
	}
	if x.by6[old] != nil {
		t.Errorf("%s still holds the reused address", old)
	}
	if x.by4[r.src].v6 != netip.MustParseAddr("2001:db8:9::ff") {
		t.Error("reused address not bound to the new host")
	}
}

func TestNAT64Static(t *testing.T) {
	st6, st4 := netip.MustParseAddr("2001:db8:1::80"), netip.MustParseAddr("203.0.113.80")
	x := testXlat(withStatic(st6.String(), st4.String()), func(s *nat64Snap) { s.acl = nil })
	// out, without the list permitting it
	r := out6to4(t, x, tcp6(st6, srv6, 0x10, nil, 5))
	if r.src != st4 {
		t.Errorf("static host left as %s", r.src)
	}
	// in, from any IPv4 host
	b := out4to6(t, x, tcp4(netip.MustParseAddr("198.51.100.7"), st4, 0x02, 0))
	if b.dst != st6 || b.src != nat64Embed(nat64WKP, netip.MustParseAddr("198.51.100.7")) {
		t.Errorf("%+v", b)
	}
	// hairpin: an IPv6 host to the static address through the prefix is dropped
	if !dropped(x, udp6(host6, nat64Embed(nat64WKP, st4), 1), true) {
		t.Error("hairpin to a static address translated")
	}
	// a static address cannot appear as a remote source either
	if !dropped(x, udp4(st4, st4, 1), false) {
		t.Error("static address as an IPv4 source translated")
	}
}

func TestNAT64StaticBeatsDynamic(t *testing.T) {
	x := testXlat()
	dyn := out6to4(t, x, udp6(host6, srv6, 1)).src
	x.setSnap(testXlat(withStatic(host6.String(), "203.0.113.5")).snap.Load())
	if out6to4(t, x, udp6(host6, srv6, 1)).src != netip.MustParseAddr("203.0.113.5") {
		t.Error("static mapping not used")
	}
	// replies to the old binding still arrive while it lasts
	out4to6(t, x, udp4(srv4, dyn, 1))
}

func TestNAT64WellKnownPrefixRules(t *testing.T) {
	x := testXlat()
	for _, a := range []string{"10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "127.0.0.1",
		"0.1.2.3", "224.0.0.5", "239.1.1.1", "255.255.255.255", "198.18.0.5", "198.19.1.1", "192.0.0.9"} {
		if !dropped(x, udp6(host6, nat64Embed(nat64WKP, netip.MustParseAddr(a)), 1), true) {
			t.Errorf("64:ff9b::/96 translated to %s", a)
		}
	}
	// a network-specific prefix may reach private addresses (RFC 6052 3.1)
	y := testXlat(withPrefix("64:ff9b:1::/96"))
	for _, a := range []string{"10.1.2.3", "192.168.1.1", "100.64.0.1"} {
		out6to4(t, y, udp6(host6, nat64Embed(netip.MustParsePrefix("64:ff9b:1::/96"), netip.MustParseAddr(a)), 1))
	}
	for _, a := range []string{"127.0.0.1", "224.0.0.5", "198.18.0.5", "0.0.0.0"} {
		if !dropped(y, udp6(host6, nat64Embed(netip.MustParsePrefix("64:ff9b:1::/96"), netip.MustParseAddr(a)), 1), true) {
			t.Errorf("translated to %s", a)
		}
	}
	// and IPv4 sources follow the same rules
	in := out6to4(t, x, udp6(host6, srv6, 1)).src
	if !dropped(x, udp4(netip.MustParseAddr("10.0.0.1"), in, 1), false) {
		t.Error("private IPv4 source translated under the well-known prefix")
	}
	priv := netip.MustParseAddr("10.0.0.1")
	if !dropped(x, ping4(priv, in, 0, 8), false) {
		t.Error("echo reply from a private source translated under the well-known prefix")
	}
}

// A router with a private address (often the NAT64 router itself, on a narrow
// uplink) reports "fragmentation needed". The error must reach the IPv6 host even
// under the well-known prefix, or path MTU discovery breaks.
func TestNAT64ICMPErrorFromPrivateRouter(t *testing.T) {
	x := testXlat()
	inside := out6to4(t, x, tcp6(host6, srv6, 0x10, nil, 1400)).src
	quoted := tcp4(inside, srv4, 0x10, 1400)[:548]
	for _, r := range []string{"10.2.0.1", "192.168.1.1", "100.64.0.1"} {
		router := netip.MustParseAddr(r)
		m := l4(pICMP, router, inside, icmpMsg(3, 4, 1400, quoted))
		b := out4to6(t, x, mk4(router, inside, pICMP, 64, 0, 1, 0, m))
		if b.src != nat64Embed(nat64WKP, router) || b.l4[0] != 2 || binary.BigEndian.Uint32(b.l4[4:]) != 1420 {
			t.Errorf("%s: type %d mtu %d from %s", r, b.l4[0], binary.BigEndian.Uint32(b.l4[4:]), b.src)
		}
		m = l4(pICMP, router, inside, icmpMsg(11, 0, 0, quoted))
		if b := out4to6(t, x, mk4(router, inside, pICMP, 64, 0, 1, 0, m)); b.l4[0] != 3 {
			t.Errorf("%s: time exceeded became type %d", r, b.l4[0])
		}
	}
	// but not from loopback, multicast or the internal range
	for _, r := range []string{"127.0.0.1", "224.0.0.1", "198.18.0.9"} {
		router := netip.MustParseAddr(r)
		m := l4(pICMP, router, inside, icmpMsg(3, 4, 1400, quoted))
		if !dropped(x, mk4(router, inside, pICMP, 64, 0, 1, 0, m), false) {
			t.Errorf("error from %s translated", r)
		}
	}
}

func TestNAT64OtherPrefixLengths(t *testing.T) {
	for _, p := range []string{"2001:db8:64::/32", "2001:db8:64::/40", "2001:db8:64::/48", "2001:db8:64::/56", "2001:db8:64::/64"} {
		pfx := netip.MustParsePrefix(p)
		x := testXlat(withPrefix(p))
		r := out6to4(t, x, tcp6(host6, nat64Embed(pfx, srv4), 0x10, nil, 20))
		if r.dst != srv4 {
			t.Errorf("%s: to %s", p, r.dst)
		}
		b := out4to6(t, x, tcp4(srv4, r.src, 0x10, 20))
		if b.src != nat64Embed(pfx, srv4) || b.dst != host6 {
			t.Errorf("%s: reply %s -> %s", p, b.src, b.dst)
		}
	}
}

func TestNAT64DestinationOutsidePrefixDropped(t *testing.T) {
	x := testXlat()
	if !dropped(x, udp6(host6, netip.MustParseAddr("2001:db8:ffff::1"), 1), true) {
		t.Error("translated a destination outside the prefix")
	}
}

func TestNAT64OddProtocolsPassThrough(t *testing.T) {
	x := testXlat()
	body := []byte{0, 0, 0x88, 0xbe, 1, 2, 3, 4} // GRE
	r := out6to4(t, x, mk6(host6, srv6, 47, 64, 0, body))
	if r.proto != 47 || !bytes.Equal(r.l4, body) {
		t.Errorf("%+v", r)
	}
	b := out4to6(t, x, mk4(srv4, r.src, 47, 64, 0, 1, 0, body))
	if b.proto != 47 || !bytes.Equal(b.l4, body) {
		t.Errorf("%+v", b)
	}
}

func TestNAT64RoundTripRandom(t *testing.T) {
	// many random flows: whatever goes out comes back to the host that sent it,
	// with every checksum right in both directions
	rng := rand.New(rand.NewSource(42))
	x := testXlat()
	for i := range 2000 {
		var h [16]byte
		copy(h[:], host6.AsSlice())
		h[15] = byte(rng.Intn(200))
		h[14] = byte(rng.Intn(4))
		src := netip.AddrFrom16(h)
		var d [4]byte
		rng.Read(d[:])
		d[0] = byte(1 + rng.Intn(9)) // global, unicast
		dst4 := netip.AddrFrom4(d)
		dst6 := nat64Embed(nat64WKP, dst4)
		n := rng.Intn(1400)
		var p []byte
		switch i % 3 {
		case 0:
			p = tcp6(src, dst6, 0x18, nil, n)
		case 1:
			p = udp6(src, dst6, n)
		default:
			p = ping6(src, dst6, 128, n)
		}
		r := out6to4(t, x, p)
		if r.dst != dst4 {
			t.Fatalf("to %s, want %s", r.dst, dst4)
		}
		var q []byte
		switch i % 3 {
		case 0:
			q = tcp4(dst4, r.src, 0x18, n)
		case 1:
			q = udp4(dst4, r.src, n)
		default:
			q = ping4(dst4, r.src, 0, n)
		}
		b := out4to6(t, x, q)
		if b.dst != src || b.src != dst6 {
			t.Fatalf("reply %s -> %s, want %s -> %s", b.src, b.dst, dst6, src)
		}
	}
	if x.stats.dropped.Load() != 0 {
		t.Errorf("dropped %d", x.stats.dropped.Load())
	}
}

func TestNAT64ChecksumAdjustMatchesRecompute(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for range 5000 {
		data := make([]byte, 2+rng.Intn(60)*2)
		rng.Read(data)
		old := make([]byte, 8)
		nw := make([]byte, 8)
		rng.Read(old)
		rng.Read(nw)
		ck := ^fold(sum16(old) + sum16(data))
		adj := csumAdjust(ck, sum16(old), sum16(nw))
		want := ^fold(sum16(nw) + sum16(data))
		// 0x0000 and 0xffff are the same value in ones' complement
		if adj != want && !(adj == 0xffff && want == 0) && !(adj == 0 && want == 0xffff) {
			t.Fatalf("adjusted %#x, recomputed %#x", adj, want)
		}
	}
}

func TestNAT64Counters(t *testing.T) {
	x := testXlat()
	r := out6to4(t, x, udp6(host6, srv6, 1))
	out4to6(t, x, udp4(srv4, r.src, 1))
	dropped(x, []byte{0x60}, true)
	c := &x.stats
	if c.in6.Load() != 2 || c.out4.Load() != 1 || c.in4.Load() != 1 || c.out6.Load() != 1 || c.dropped.Load() != 1 {
		t.Errorf("in6 %d out4 %d in4 %d out6 %d dropped %d", c.in6.Load(), c.out4.Load(), c.in4.Load(), c.out6.Load(), c.dropped.Load())
	}
}

func TestNAT64IgnoresDeviceHousekeeping(t *testing.T) {
	x := testXlat()
	ll := netip.MustParseAddr("fe80::1")
	for _, p := range [][]byte{
		mk6(ll, netip.MustParseAddr("ff02::16"), pICMP6, 1, 0, icmpMsg(143, 0, 0, nil)),
		mk6(ll, netip.MustParseAddr("ff02::2"), pICMP6, 255, 0, icmpMsg(133, 0, 0, nil)),
		mk6(ll, srv6, pUDP, 64, 0, udpDgram(1, 2, nil)),
	} {
		if !dropped(x, p, true) {
			t.Error("translated")
		}
	}
	if x.stats.in6.Load() != 0 || x.stats.dropped.Load() != 0 {
		t.Errorf("counted: in %d dropped %d", x.stats.in6.Load(), x.stats.dropped.Load())
	}
}
