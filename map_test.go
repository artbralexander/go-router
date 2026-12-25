package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func mustMapRule(t *testing.T, r mapRule) mapRule {
	t.Helper()
	out, err := newMapRule(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func pfxOf(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// The examples of RFC 7597 appendix A.
func TestMAPRuleRFC7597Examples(t *testing.T) {
	end := pfxOf("2001:db8:0012:3400::/56")
	r := mustMapRule(t, mapRule{V6: pfxOf("2001:db8::/40"), V4: pfxOf("192.0.2.0/24"), EA: 16, Offset: 6})
	v4, psid, ok := r.customer(end)
	if !ok || v4 != pfxOf("192.0.2.18/32") || psid != 0x34 || r.PSIDLen != 8 {
		t.Fatalf("example 1: %v %#x %v, PSID length %d", v4, psid, ok, r.PSIDLen)
	}
	ps := r.ports(psid)
	if len(ps) != 63 || ps[0] != (mapPortRange{1232, 1235}) || ps[1] != (mapPortRange{2256, 2259}) || ps[62] != (mapPortRange{64720, 64723}) {
		t.Errorf("example 1: ports %v", ps)
	}
	if a := r.addr(v4.Addr(), psid); a != netip.MustParseAddr("2001:db8:12:3400:0:c000:212:34") {
		t.Errorf("example 1: address %s", a)
	}
	// example 2: the border relay finds the customer of 192.0.2.18 port 1232
	d := mapDomain{br: true, encap: true, self: netip.MustParseAddr("2001:db8:ffff::1"), fwd: []mapRule{r}}
	if a, ok := d.far6(netip.MustParseAddr("192.0.2.18"), 1232, true); !ok || a != netip.MustParseAddr("2001:db8:12:3400:0:c000:212:34") {
		t.Errorf("example 2: %s %v", a, ok)
	}
	// example 4: a rule without embedded bits, one customer per rule
	r = mustMapRule(t, mapRule{V6: end, V4: pfxOf("192.0.2.18/32")})
	if v4, psid, ok = r.customer(end); !ok || r.addr(v4.Addr(), psid) != netip.MustParseAddr("2001:db8:12:3400:0:c000:212:0") {
		t.Errorf("example 4: %v %d %v", v4, psid, ok)
	}
	// example 5: the same with a port set that the rule names
	r = mustMapRule(t, mapRule{V6: end, V4: pfxOf("192.0.2.18/32"), PSIDLen: 8, PSID: 0x34, Offset: 6})
	if v4, psid, ok = r.customer(end); !ok || r.addr(v4.Addr(), psid) != netip.MustParseAddr("2001:db8:12:3400:0:c000:212:34") || len(r.ports(psid)) != 63 {
		t.Errorf("example 5: %v %d %v", v4, psid, ok)
	}
}

// Every port of every rule belongs to exactly the customer whose ranges hold it, and an
// address says who it belongs to.
func TestMAPRuleRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for range 300 {
		l4, l6 := 8+rng.Intn(25), 16+rng.Intn(33)
		r, err := newMapRule(mapRule{V6: netip.PrefixFrom(netip.MustParseAddr("2001:db8:1234:5678::"), l6), V4: netip.PrefixFrom(netip.MustParseAddr("100.64.77.99"), l4), EA: rng.Intn(33), Offset: rng.Intn(8)})
		if err != nil {
			continue
		}
		var end [16]byte
		copy(end[:], r.V6.Addr().AsSlice())
		bits := rng.Uint64() >> r.V6.Bits() &^ (1<<(64-r.V6.Bits()-r.EA) - 1)
		binary.BigEndian.PutUint64(end[:], hi6(r.V6.Addr())|bits)
		p := netip.PrefixFrom(netip.AddrFrom16(end), r.V6.Bits()+r.EA)
		v4, psid, ok := r.customer(p)
		if !ok || !r.V4.Contains(v4.Addr()) {
			t.Fatalf("%+v: customer %s: %v %v", r, p, v4, ok)
		}
		a := r.addr(v4.Addr(), psid)
		if b, q, ok := r.split(a); !ok || b != v4.Addr() || q != psid || !p.Contains(a) {
			t.Fatalf("%+v: %s in %s reads as %v %d %v", r, a, p, b, q, ok)
		}
		in := func(port int) bool {
			return slices.ContainsFunc(r.ports(psid), func(x mapPortRange) bool { return int(x.Lo) <= port && port <= int(x.Hi) })
		}
		for port := 1; port < 65536; port += 1 + rng.Intn(50) {
			q, ok := r.psidOf(uint16(port))
			if in(port) != (ok && q == psid) {
				t.Fatalf("%+v: port %d: in the ranges %v, port set %d %v of %d", r, port, in(port), q, ok, psid)
			}
		}
	}
}

func TestMAPRuleRefused(t *testing.T) {
	v6, v4 := pfxOf("2001:db8::/40"), pfxOf("192.0.2.0/24")
	for name, r := range map[string]mapRule{
		"no prefixes": {}, "long": {V6: pfxOf("2001:db8::/56"), V4: v4, EA: 16}, "multicast": {V6: pfxOf("ff00::/40"), V4: v4, EA: 8},
		"IPv4 in IPv6": {V6: pfxOf("::ffff:0:0/40"), V4: v4}, "offset": {V6: v6, V4: v4, EA: 16, Offset: 16}, "ports": {V6: v6, V4: v4, EA: 20, Offset: 6},
		"identifier": {V6: v6, V4: pfxOf("192.0.2.1/32"), PSIDLen: 2, PSID: 4}, "negative": {V6: v6, V4: v4, EA: -1},
	} {
		if out, err := newMapRule(r); err == nil {
			t.Errorf("%s: accepted as %+v", name, out)
		}
	}
}

// s46Rule encodes option 89 (RFC 7598).
func s46Rule(r mapRule, ports bool) []byte {
	b := []byte{0, byte(r.EA), byte(r.V4.Bits())}
	if r.Forward {
		b[0] = 1
	}
	b = append(append(b, r.V4.Addr().AsSlice()...), byte(r.V6.Bits()))
	b = append(b, r.V6.Addr().AsSlice()[:(r.V6.Bits()+7)/8]...)
	if ports {
		v := []byte{byte(r.Offset), byte(r.PSIDLen), 0, 0}
		binary.BigEndian.PutUint16(v[2:], uint16(uint32(r.PSID)<<(16-r.PSIDLen)))
		b = appendDH6Opts(b, []dh6Opt{{o6S46PortParams, v}})
	}
	return b
}

func s46MAPE(br string, rules ...[]byte) []byte {
	var o []dh6Opt
	for _, r := range rules {
		o = append(o, dh6Opt{o6S46Rule, r})
	}
	return appendDH6Opts(nil, append(o, dh6Opt{o6S46BR, netip.MustParseAddr(br).AsSlice()}))
}

func s46MAPT(dmr string, rules ...[]byte) []byte {
	p := pfxOf(dmr)
	o := []dh6Opt{{o6S46DMR, append([]byte{byte(p.Bits())}, p.Addr().AsSlice()[:(p.Bits()+7)/8]...)}}
	for _, r := range rules {
		o = append(o, dh6Opt{o6S46Rule, r})
	}
	return appendDH6Opts(nil, o)
}

func TestMAPOptions(t *testing.T) {
	basic := mapRule{V6: pfxOf("2001:db8::/40"), V4: pfxOf("192.0.2.0/24"), EA: 16, Offset: 4, Forward: true}
	fixed := mapRule{V6: pfxOf("2001:db8:12:3400::/56"), V4: pfxOf("192.0.2.18/32"), PSIDLen: 8, PSID: 0x34, Offset: 6}
	p, err := parseS46(o6S46ContMAPE, s46MAPE("2001:db8:ffff::1", s46Rule(basic, true), s46Rule(fixed, true)))
	if err != nil || len(p.Basic) != 2 || len(p.Forward) != 1 || p.Basic[0].PSIDLen != 8 || p.Basic[0].Offset != 4 || p.Basic[1].PSID != 0x34 || p.BRs[0] != netip.MustParseAddr("2001:db8:ffff::1") {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = parseS46(o6S46ContMAPT, s46MAPT("2001:db8:ff::/64", s46Rule(basic, false)))
	if err != nil || p.DMR != pfxOf("2001:db8:ff::/64") || p.Basic[0].Offset != 6 {
		t.Fatalf("%+v %v", p, err)
	}
	for name, x := range map[string]struct {
		code uint16
		b    []byte
	}{
		"empty": {o6S46ContMAPE, nil}, "no relay": {o6S46ContMAPE, appendDH6Opts(nil, []dh6Opt{{o6S46Rule, s46Rule(basic, false)}})},
		"MAP-T with a relay": {o6S46ContMAPT, s46MAPE("2001:db8::1", s46Rule(basic, false))}, "link-local relay": {o6S46ContMAPE, s46MAPE("fe80::1", s46Rule(basic, false))},
		"DMR of a wrong length": {o6S46ContMAPT, s46MAPT("2001:db8::/50", s46Rule(basic, false))}, "short rule": {o6S46ContMAPE, s46MAPE("2001:db8::1", []byte{0, 1, 2})},
		"bad rule": {o6S46ContMAPE, s46MAPE("2001:db8::1", s46Rule(mapRule{V6: pfxOf("2001:db8::/56"), V4: basic.V4, EA: 40}, false))},
	} {
		if p, err := parseS46(x.code, x.b); err == nil {
			t.Errorf("%s: accepted as %+v", name, p)
		}
	}
	// two domains, one of them broken
	ds, err := parseS46Domains(o6S46ContMAPE, appendDH6Opts(nil, []dh6Opt{{o6S46ContMAPE, []byte{1}}, {o6S46ContMAPE, s46MAPE("2001:db8:ffff::1", s46Rule(basic, false))}}))
	if err != nil || len(ds) != 1 {
		t.Errorf("%d domains, %v", len(ds), err)
	}
}

// Containers of several domains all reach the tunnel.
func TestAccessDHCPContainers(t *testing.T) {
	var a accessDHCP
	wake := make(chan struct{}, 1)
	a.require("Tunnel1", "eth0", []uint16{o6S46ContMAPE, o6AFTR}, wake)
	m := &dh6Msg{Opts: []dh6Opt{{o6S46ContMAPE, []byte{1, 2}}, {o6AFTR, []byte{9}}, {o6S46ContMAPE, []byte{3}}, {o6AFTR, []byte{9}}}}
	a.learned("eth0", m)
	os, err := parseDH6Opts(a.option("eth0", o6S46ContMAPE))
	if err != nil || len(os) != 2 || !bytes.Equal(os[1].Data, []byte{3}) || a.option("eth0", o6AFTR) != nil {
		t.Errorf("%v %v", os, err)
	}
	// DHCPv4 has a place of its own
	a.require("Tunnel2", dhcp4Key("eth0"), []uint16{opt6RD}, wake)
	a.learned4("eth0", map[byte][]byte{opt6RD: {1}, 1: {2}})
	if !bytes.Equal(a.option(dhcp4Key("eth0"), opt6RD), []byte{1}) || a.option(dhcp4Key("eth0"), 1) != nil || a.option("eth0", o6S46ContMAPE) == nil {
		t.Error("DHCPv4 options")
	}
	a.learned4("eth0", nil)
	if a.option(dhcp4Key("eth0"), opt6RD) != nil {
		t.Error("kept after the lease")
	}
}

// ---------------------------------------------------------------------------
// packets

// setPort sets a 16-bit field of a packet's TCP, UDP or ICMP header and its checksum.
func setPort(p []byte, at int, v uint16) []byte {
	p = bytes.Clone(p)
	h, proto := 20, p[9]
	if p[0]>>4 == 6 {
		h, proto = 40, p[6]
	}
	old := binary.BigEndian.Uint16(p[h+at:])
	binary.BigEndian.PutUint16(p[h+at:], v)
	if proto == 1 || proto == 58 {
		binary.BigEndian.PutUint16(p[h+2:], csumAdjust(binary.BigEndian.Uint16(p[h+2:]), uint32(old), uint32(v)))
	} else {
		fixL4(proto, p[h:], uint32(old), uint32(v))
	}
	return p
}

func withPorts(p []byte, src, dst uint16) []byte { return setPort(setPort(p, 0, src), 2, dst) }

type mapNet struct {
	ce1, ce2, br *clatXlat
	a1, a2       netip.Addr // the shared addresses
	p1, p2       uint16     // a port of each
}

// newMapNet has two customers with the same IPv4 address, 192.0.2.18, and port sets 0x34
// and 0x35, and a border relay.
func newMapNet(t *testing.T, encap, mesh bool) *mapNet {
	r := mustMapRule(t, mapRule{V6: pfxOf("2001:db8::/40"), V4: pfxOf("192.0.2.0/24"), EA: 16, Offset: 6})
	dmr, relay := pfxOf("2001:db8:ff00::/64"), netip.MustParseAddr("2001:db8:ffff::1")
	mk := func(d mapDomain) *clatXlat {
		d.encap, d.frags = encap, newMapFrags()
		if !encap {
			d.dmr = dmr
		} else if !d.br {
			d.brs = []netip.Addr{relay}
		} else {
			d.self = relay
		}
		x := newCLATXlat()
		x.snap.Store(&clatSnap{plat: dmr, mtu6: 1500, mapd: &d})
		return x
	}
	ce := func(end string) *clatXlat {
		d := mapDomain{rule: r}
		var ok bool
		if d.v4, d.psid, ok = r.customer(pfxOf(end)); !ok {
			t.Fatal(end)
		}
		if mesh {
			d.fwd = []mapRule{r}
		}
		return mk(d)
	}
	n := &mapNet{ce1: ce("2001:db8:12:3400::/56"), ce2: ce("2001:db8:13:3500::/56"), br: mk(mapDomain{br: true, fwd: []mapRule{r}}),
		a1: netip.MustParseAddr("192.0.2.18"), a2: netip.MustParseAddr("192.0.2.19")}
	n.p1, n.p2 = r.ports(0x34)[0].Lo, r.ports(0x35)[0].Lo
	return n
}

func TestMAPPackets(t *testing.T) {
	for _, encap := range []bool{false, true} {
		n := newMapNet(t, encap, true)
		what := map[bool]string{false: "MAP-T", true: "MAP-E"}[encap]
		pass := func(name string, x, y *clatXlat, p []byte) {
			t.Helper()
			mid := one(t, what+" "+name, x.run(p))
			if mid[0]>>4 != 6 {
				t.Fatalf("%s %s: no IPv6 packet", what, name)
			}
			got := one(t, what+" "+name, y.run(mid))
			if !bytes.Equal(got[12:], p[12:]) {
				t.Errorf("%s %s: changed\n in % x\nout % x", what, name, p, got)
			}
		}
		pass("to the Internet", n.ce1, n.br, withPorts(udp4(n.a1, clatLong, 100), n.p1, 53))
		pass("TCP", n.ce1, n.br, withPorts(tcp4(n.a1, clatLong, 0x10, 100), n.p1, 443))
		pass("back", n.br, n.ce1, withPorts(udp4(clatLong, n.a1, 100), 53, n.p1))
		pass("ping", n.ce1, n.br, setPort(ping4(n.a1, clatLong, 8, 56), 4, n.p1))
		pass("ping back", n.br, n.ce1, setPort(ping4(clatLong, n.a1, 0, 56), 4, n.p1))
		pass("customer to customer", n.ce1, n.ce2, withPorts(udp4(n.a1, n.a2, 100), n.p1, n.p2))
		// without rules for each other they talk through the relay
		h := newMapNet(t, encap, false)
		mid := one(t, "hub", h.ce1.run(withPorts(udp4(h.a1, h.a2, 100), h.p1, h.p2)))
		mid = one(t, "hub", h.br.run(mid)) // the kernel routes it back into the relay's interface
		pass("hub, second leg", h.br, h.ce2, mid)

		none := func(name string, x *clatXlat, p []byte) {
			t.Helper()
			if out := x.run(p); len(out) != 0 {
				t.Errorf("%s %s: % x", what, name, out)
			}
		}
		none("a port of somebody else", n.ce1, withPorts(udp4(n.a1, clatLong, 100), n.p2, 53))
		none("another address", n.ce1, withPorts(udp4(n.a2, clatLong, 100), n.p1, 53))
		none("a well-known port", n.br, withPorts(udp4(clatLong, n.a1, 100), 53, 80))
		good := one(t, "", n.ce1.run(withPorts(udp4(n.a1, clatLong, 100), n.p1, 53)))
		spoof := bytes.Clone(good)
		spoof[15] ^= 1 // another customer's prefix
		none("a stolen address at the relay", n.br, spoof)
		if encap {
			spoof = bytes.Clone(good)
			copy(spoof[40:], withPorts(udp4(n.a1, clatLong, 100), n.p2, 53))
			none("a stolen port at the relay", n.br, spoof)
		}
		back := one(t, "", n.br.run(withPorts(udp4(clatLong, n.a1, 100), 53, n.p1)))
		copy(back[8:24], netip.MustParseAddr("2001:db8:bad::1").AsSlice())
		none("not from the relay", n.ce1, back)
	}
}

func TestMAPFragments(t *testing.T) {
	for _, encap := range []bool{false, true} {
		n := newMapNet(t, encap, false)
		p := withPorts(udp4(clatLong, n.a1, 2800), 53, n.p1)
		p[6] = 0
		binary.BigEndian.PutUint16(p[4:], 0x4711)
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:], ^fold(sum16(p[:20])))
		got := map[int][]byte{}
		for _, f := range fragment4(p, 1500) { // as they arrive from the Internet, too long for the tunnel
			for _, m := range n.br.run(f) {
				if len(m) > 1500 {
					t.Fatalf("%d bytes for an MTU of 1500", len(m))
				}
				for _, o := range n.ce1.run(m) {
					got[int(binary.BigEndian.Uint16(o[6:])&0x1fff)*8] = o[20:]
				}
			}
		}
		var all []byte
		for len(got[len(all)]) > 0 {
			all = append(all, got[len(all)]...)
		}
		if !bytes.Equal(all, p[20:]) {
			t.Errorf("encap %v: %d of %d bytes arrive", encap, len(all), len(p)-20)
		}
		// later fragments whose first was never seen go nowhere
		if out := n.br.run(fragment4(withPorts(udp4(clatLong, n.a2, 2800), 53, n.p2), 1500)[1]); len(out) != 0 {
			t.Errorf("encap %v: a later fragment alone passes", encap)
		}
	}
	// IPv6 fragments of the tunnel, out of order
	n := newMapNet(t, true, false)
	want := withPorts(udp4(clatLong, n.a1, 1000), 53, n.p1)
	whole := one(t, "", n.br.run(want))
	frag := func(off, end int, more uint16) []byte {
		f := append(bytes.Clone(whole[:40]), 4, 0, 0, 0, 0, 0, 0, 7)
		binary.BigEndian.PutUint16(f[42:], uint16(off)|more)
		f[6] = 44
		f = append(f, whole[40+off:40+end]...)
		binary.BigEndian.PutUint16(f[4:], uint16(len(f)-40))
		return f
	}
	if out := n.ce1.run(frag(512, len(want), 0)); len(out) != 0 {
		t.Fatal("half a packet")
	}
	if got := one(t, "reassembly", n.ce1.run(frag(0, 512, 1))); !bytes.Equal(got, want) {
		t.Error("reassembled wrong")
	}
	n.ce1.run(frag(0, 512, 1))
	n.ce1.run(frag(256, 768, 1)) // overlaps
	if out := n.ce1.run(frag(512, len(want), 0)); len(out) != 0 {
		t.Error("overlapping fragments pass")
	}
}

func TestMAPErrors(t *testing.T) {
	n := newMapNet(t, true, false)
	p := withPorts(udp4(n.a1, clatLong, 1300), n.p1, 53)
	sent := one(t, "", n.ce1.run(p))
	router, self := netip.MustParseAddr("2001:db8:9::1"), netip.AddrFrom16([16]byte(sent[8:24]))
	for _, c := range []struct {
		typ, code byte
		rest      uint32
		t4, c4    byte
		mtu       uint16
	}{{2, 0, 1320, 3, 4, 1280}, {1, 0, 0, 3, 1, 0}, {3, 0, 0, 11, 0, 0}} {
		e := one(t, "icmp error", n.ce1.run(mk6(router, self, pICMP6, 64, 0, l4(pICMP6, router, self, icmpMsg(c.typ, c.code, c.rest, sent)))))
		if e[20] != c.t4 || e[21] != c.c4 || binary.BigEndian.Uint16(e[26:]) != c.mtu || netip.AddrFrom4([4]byte(e[16:20])) != n.a1 || !bytes.Equal(e[28:48], p[:20]) {
			t.Errorf("type %d: % x", c.typ, e)
		}
	}
	// too long with DF: an answer, no packet
	big := withPorts(udp4(n.a1, clatLong, 1460), n.p1, 53)
	big[6] |= 0x40
	binary.BigEndian.PutUint16(big[10:], 0)
	binary.BigEndian.PutUint16(big[10:], ^fold(sum16(big[:20])))
	if e := one(t, "too big", n.ce1.run(big)); e[20] != 3 || e[21] != 4 || binary.BigEndian.Uint16(e[26:]) != 1460 {
		t.Errorf("% x", e[:28])
	}
	// MAP-T: an error quotes the customer's port, which says whose it is
	n = newMapNet(t, false, false)
	p = withPorts(udp4(n.a1, clatLong, 100), n.p1, 53)
	e4 := icmp4TooBig(p, 1300)
	copy(e4[12:16], clatLong.AsSlice())
	binary.BigEndian.PutUint16(e4[10:], 0)
	binary.BigEndian.PutUint16(e4[10:], ^fold(sum16(e4[:20])))
	got := one(t, "error through both", n.ce1.run(one(t, "error", n.br.run(e4))))
	if got[20] != 3 || got[21] != 4 || !bytes.Equal(got[28+12:28+24], p[12:24]) {
		t.Errorf("% x", got)
	}
}

func TestMAPSurvivesAnything(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for _, encap := range []bool{false, true} {
		n := newMapNet(t, encap, true)
		seeds := [][]byte{withPorts(udp4(n.a1, clatLong, 100), n.p1, 53), withPorts(tcp4(clatLong, n.a1, 2, 0), 53, n.p1), setPort(ping4(n.a1, clatLong, 8, 56), 4, n.p1)}
		for _, s := range seeds[:3] {
			seeds = append(seeds, n.ce1.run(s)...)
			seeds = append(seeds, n.br.run(s)...)
		}
		for range 30000 {
			p := bytes.Clone(seeds[rng.Intn(len(seeds))])
			for range 1 + rng.Intn(4) {
				p[rng.Intn(len(p))] = byte(rng.Intn(256))
			}
			p = p[:rng.Intn(len(p)+1)]
			for _, x := range []*clatXlat{n.ce1, n.br} {
				x.run(p)
			}
		}
	}
}

func TestMAPFragCacheBounded(t *testing.T) {
	f, now := newMapFrags(), time.Unix(1000, 0)
	f.now = func() time.Time { return now }
	for i := range 3000 {
		f.port(clatLong, clatHost, xlatMsg{frag: true, fragID: uint32(i), l4: []byte{1}}, 5, true)
		f.join(clatSrv6, clatHost6, uint32(i), 0, true, make([]byte, 8))
	}
	if len(f.m) > mapFragMax || len(f.reasm) > reasmMax {
		t.Errorf("%d ports, %d packets", len(f.m), len(f.reasm))
	}
	if p, ok := f.port(clatLong, clatHost, xlatMsg{frag: true, fragID: 2999}, 0, false); !ok || p != 5 {
		t.Error("the last one is gone")
	}
	now = now.Add(mapFragLife)
	if _, ok := f.port(clatLong, clatHost, xlatMsg{frag: true, fragID: 2999}, 0, false); ok {
		t.Error("too old, but used")
	}
}

// ---------------------------------------------------------------------------
// configuration and runner

const mapIOS = `router-id 192.0.2.1
nat64 map-t domain 1
 default-mapping-rule 2001:db8:ff00::/64
 basic-mapping-rule
  ipv6-prefix 2001:db8::/40
  ipv4-prefix 192.0.2.0/24
  port-parameters share-ratio 256 start-port 1024
!
nat64 map-e domain 1
 border-relay 2001:db8:ffff::1
 basic-mapping-rule
  ipv6-prefix 2001:db8::/40
  ipv4-prefix 192.0.2.0/24
  port-parameters share-ratio 256 start-port 4096
  ea-bits 16
 forwarding-mapping-rule 2
  ipv6-prefix 2001:db8:4000::/56
  ipv4-prefix 198.51.100.7/32
  port-parameters share-ratio 4 start-port 0
  ea-bits 0
  psid 3
!
interface eth0
 ipv6 address 2001:db8:7::2/64
!
interface Tunnel1
 tunnel mode nat64 map-t
 tunnel source eth0
 tunnel map domain 1
!
interface Tunnel2
 tunnel mode map-e
 tunnel source eth0
 tunnel map domain 1
 tunnel map hub-and-spoke
 tunnel map end-user-prefix 2001:db8:12:3400::/56
 tunnel mtu 1400
!
interface Tunnel3
 tunnel mode map-e
 tunnel source eth0
 tunnel map domain dhcp
!
interface Tunnel4
 tunnel mode nat64 map-t
 tunnel source eth0
 tunnel map domain 1
 tunnel map border-relay
!
`

func TestMAPConfigRoundTrip(t *testing.T) {
	c := mustIOS(t, mapIOS)
	text := renderIOS(c)
	for _, l := range strings.Split(mapIOS, "\n") {
		if l != "!" && !strings.Contains(text, l+"\n") {
			t.Errorf("line lost: %q in\n%s", l, text)
		}
	}
	if again := renderIOS(mustIOS(t, text)); again != text {
		t.Error("not stable")
	}
	if c.Firewall != nil {
		t.Error("a MAP domain turned the firewall on")
	}
	d := c.mapDomain(modeMAPE, 1)
	p, err := d.params()
	if err != nil || p.Basic[0].Offset != 4 || p.Forward[0].PSID != 3 || p.Forward[0].PSIDLen != 2 || p.Forward[0].Offset != 0 {
		t.Errorf("%+v %v", p, err)
	}
	// the examples of Cisco's guide: a /24 shared by 16 needs 12 bits
	r, err := (&MAPRuleConf{IPv6: "2001:DA8:B001::/48", IPv4: "202.1.0.128/28", ShareRatio: 16}).rule()
	if err != nil || r.EA != 8 || r.PSIDLen != 4 || r.Offset != 6 {
		t.Errorf("%+v %v", r, err)
	}
}

func TestMAPValidation(t *testing.T) {
	dom := "router-id 192.0.2.1\nnat64 map-t domain 1\n"
	tun := "router-id 192.0.2.1\ninterface eth0\n!\ninterface Tunnel1\n tunnel source eth0\n"
	for text, want := range map[string]string{
		dom + " default-mapping-rule 2001:db8::/50\n": "length 32, 40",
		dom + " basic-mapping-rule\n  ipv6-prefix 2001:db8::/40\n  ipv4-prefix 192.0.2.0/24\n  port-parameters share-ratio 3\n":              "power of two",
		dom + " basic-mapping-rule\n  ipv6-prefix 2001:db8::/56\n  ipv4-prefix 192.0.2.0/24\n  port-parameters share-ratio 256\n":            "longer than a /64",
		dom + " basic-mapping-rule\n  ipv6-prefix 2001:db8::/40\n  ipv4-prefix 192.0.2.0/24\n  port-parameters share-ratio 4\n  ea-bits 8\n": "share-ratio 4 needs",
		tun + " tunnel mode map-e\n ip address 192.0.2.1 255.255.255.0\n":                                                                    "remove \"ip address\"",
		tun + " tunnel mode map-e\n tunnel destination 2001:db8::1\n":                                                                        "no tunnel destination",
		tun + " tunnel mode map-e\n tunnel map domain dhcp\n tunnel map border-relay\n":                                                      "configured domain",
		tun + " tunnel mode nat64 map-t\n tunnel map end-user-prefix 2001:db8::/80\n":                                                        "at most 64",
	} {
		if _, err := parseIOS(text + "!\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
	mustIOS(t, tun+" tunnel mode map-e\n!\n") // incomplete, which the interface says
	mustIOS(t, dom+" basic-mapping-rule\n  ipv6-prefix 2001:db8::/40\n!\n")
}

// TestMAPRuleTypedInAnyOrder: a rule's lines come one by one, in any order. What is not
// complete yet is inactive and says why, and takes nothing else down.
func TestMAPRuleTypedInAnyOrder(t *testing.T) {
	head := "router-id 192.0.2.1\nnat64 map-e domain 1\n border-relay 2001:db8:ffff::1\n basic-mapping-rule\n  ipv6-prefix 2001:db8::/40\n  ipv4-prefix 192.0.2.0/24\n  port-parameters share-ratio 256\n forwarding-mapping-rule 2\n"
	for _, lines := range [][]string{
		{"ipv6-prefix 2001:db8:4000::/56", "ipv4-prefix 198.51.100.7/32", "port-parameters share-ratio 4 start-port 0", "ea-bits 0", "psid 3"},
		{"ipv6-prefix 2001:db8:4000::/40", "ipv4-prefix 198.51.100.0/24", "port-parameters share-ratio 256", "ea-bits 16"},
	} {
		full := mustIOS(t, head+"  "+strings.Join(lines, "\n  ")+"\n!\n")
		var walk func(done, left []string)
		walk = func(done, left []string) {
			c, err := parseIOS(head + "  " + strings.Join(done, "\n  ") + "\n!\n")
			if err != nil {
				t.Errorf("%q: %v", done, err)
				return
			}
			d := c.mapDomain(modeMAPE, 1)
			p, err := d.params()
			idle := mapStatus(c).Inactive
			if err != nil || len(p.Basic) != 1 || len(p.Forward)+len(idle) != 1 {
				t.Errorf("%q: %+v %v, inactive %+v", done, p, err, idle)
			}
			if renderIOS(mustIOS(t, renderIOS(c))) != renderIOS(c) {
				t.Errorf("%q: not stable", done)
			}
			if len(left) == 0 && (len(idle) != 0 || renderIOS(c) != renderIOS(full)) {
				t.Errorf("%q: not the complete rule: %+v", done, idle)
			}
			for i := range left {
				walk(append(slices.Clone(done), left[i]), slices.Delete(slices.Clone(left), i, i+1))
			}
		}
		walk(nil, lines)
	}
	c := mustIOS(t, head+"  ipv6-prefix 2001:db8:4000::/56\n  ipv4-prefix 198.51.100.7/32\n  port-parameters share-ratio 4\n  ea-bits 0\n!\n")
	want := mapInactive{modeMAPE, 1, 2, "ea-bits 0 and share-ratio 4 need a psid"}
	if got := mapStatus(c).Inactive; len(got) != 1 || got[0] != want {
		t.Errorf("%+v", got)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(mapStatus(c)) }))
	defer srv.Close()
	var out strings.Builder
	wantLines(t, cliRun(t, &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out}, &out, "show nat64 map-e"), "Forwarding-mapping-rule 2", "Inactive: ea-bits 0 and share-ratio 4 need a psid")
	// a basic rule that is not complete keeps the interface down, with the reason
	c = mustIOS(t, "router-id 192.0.2.1\nnat64 map-e domain 1\n border-relay 2001:db8:ffff::1\n basic-mapping-rule\n  ipv6-prefix 2001:db8::/56\n  ipv4-prefix 192.0.2.7/32\n  port-parameters share-ratio 4\n  ea-bits 0\n!\n")
	if _, err := c.mapDomain(modeMAPE, 1).params(); err == nil || !strings.Contains(err.Error(), "need a psid") {
		t.Errorf("%v", err)
	}
}

func newMAPRig(t *testing.T, conf string, g GREConfig) (*v6accRig, *Config) {
	c := mustIOS(t, conf)
	r := newV6AccRig(t, g)
	r.env.config = func() *Config { return c }
	if g.accessTUN(c) {
		r.x = newCLATXlat()
	}
	return r, c
}

func (f *fakeAccess) ran(t *testing.T, want string) {
	t.Helper()
	if !slices.ContainsFunc(append(slices.Clone(f.cmds), f.nfts...), func(s string) bool { return strings.Contains(s, want) }) {
		t.Errorf("no %q in\n%s\n%s", want, strings.Join(f.cmds, "\n"), strings.Join(f.nfts, "\n"))
	}
	f.cmds, f.nfts = nil, nil
}

func TestMAPTFollowsThePrefix(t *testing.T) {
	r, _ := newMAPRig(t, mapIOS, GREConfig{Mode: modeMAPT, Source: "eth0", MAP: &MAPTunnel{Domain: 1}})
	r.k.ups["eth0"] = accessUplink{Name: "eth0", Index: 2, Up: true, MTU: 1500}
	r.check(t, "no prefix", "no prefix is delegated")
	r.pd = pfxOf("2001:db8:12:3400::/56")
	r.check(t, "delegated", "")
	r.back(t, "2001:db8:12:3400:0:c000:212:34/128")
	if r.st.IPv4 != "192.0.2.18" || !strings.Contains(r.st.Ports, "252 ports in 63 ranges: 1232-1235") || r.st.MTU != 1480 || r.st.FastPath != "ebpf" {
		t.Errorf("%+v", r.st)
	}
	r.k.ran(t, "snat ip to numgen random mod 63 map { 0 : 192.0.2.18 . 1232-1235, ")
	if n := len(r.k.loaded); n != 1 || r.k.loaded[0].mapd == nil {
		t.Errorf("%d programs", n)
	}
	r.check(t, "nothing new", "")
	if len(r.k.nfts)+len(r.k.cmds) != 0 {
		t.Errorf("commands without a change: %v %v", r.k.cmds, r.k.nfts)
	}
	r.pd = pfxOf("2001:db8:13:3500::/56")
	r.check(t, "renumbered", "")
	r.back(t, "2001:db8:13:3500:0:c000:213:35/128")
	if len(r.k.flushed) != 1 || r.k.flushed[0] != netip.MustParseAddr("192.0.2.18") {
		t.Errorf("flushed %v", r.k.flushed)
	}
	r.k.ran(t, "addr del 192.0.2.18/32 dev Tunnel1")
	r.pd = pfxOf("2001:db8:aaaa::/36")
	r.check(t, "too short a prefix", "no basic mapping rule fits")
	r.back(t, "")
	r.k.ran(t, "delete table ip bgprouter_map_Tunnel1")
	if r.x.snap.Load() != nil {
		t.Error("still translating")
	}
}

func TestMAPEOverDHCP(t *testing.T) {
	basic := mapRule{V6: pfxOf("2001:db8::/40"), V4: pfxOf("192.0.2.0/24"), EA: 16, Forward: true}
	r, _ := newMAPRig(t, mapIOS, GREConfig{Mode: modeMAPE, Source: "eth0", MAP: &MAPTunnel{DHCP: true}})
	r.check(t, "no answer", "option 94")
	r.opt = appendDH6Opts(nil, []dh6Opt{{o6S46ContMAPE, []byte{1}}})
	r.check(t, "nonsense", "not usable")
	r.opt = appendDH6Opts(nil, []dh6Opt{{o6S46ContMAPE, s46MAPE("2001:db8:ffff::1", s46Rule(basic, false))}})
	// the uplink's own /64 is the customer's prefix
	r.k.ups["eth0"] = accessUplink{Name: "eth0", Index: 2, Up: true, MTU: 1500, Addrs: []netip.Prefix{pfxOf("2001:db8:12:3400::5/64")}}
	r.check(t, "learned", "")
	r.back(t, "2001:db8:12:3400:0:c000:212:34/128")
	r.k.ran(t, "neigh replace proxy 2001:db8:12:3400:0:c000:212:34 dev eth0")
	if s := r.x.snap.Load(); s == nil || !s.mapd.encap || len(s.mapd.fwd) != 1 || r.st.MTU != 1460 {
		t.Errorf("%+v", r.st)
	}
	r.opt = nil
	r.check(t, "withdrawn", "option 94")
	r.k.ran(t, "neigh del proxy")
	r.back(t, "")
}

func TestMAPEKernelDevice(t *testing.T) {
	r, c := newMAPRig(t, mapIOS, GREConfig{Mode: modeMAPE, Source: "eth0", MAP: &MAPTunnel{Domain: 1, Hub: true, EndPrefix: "2001:db8:12:3400::/56"}})
	if r.x != nil {
		t.Fatal("not a kernel device")
	}
	r.check(t, "configured", "")
	r.back(t, "")
	for _, want := range []string{"-6 addr replace 2001:db8:12:3400:0:c000:212:34/128 dev eth0 nodad preferred_lft 0",
		"link set dev Tunnel1 mtu 1460 type ip6tnl local 2001:db8:12:3400:0:c000:212:34 remote 2001:db8:ffff::1", "addr replace 192.0.2.18/32 dev Tunnel1"} {
		if !slices.Contains(r.k.cmds, want) {
			t.Errorf("no %q in %q", want, r.k.cmds)
		}
	}
	r.undoMAP()
	r.k.ran(t, "-6 addr del 2001:db8:12:3400:0:c000:212:34/128 dev eth0")
	for name, tunnel := range map[string]bool{"Tunnel1": true, "Tunnel2": false, "Tunnel3": true, "Tunnel4": true} {
		if g := c.ifaceByName(linuxName(name)).GRE; g.accessTUN(c) != tunnel {
			t.Errorf("%s: TUN is %v", name, !tunnel)
		}
	}
}

func TestMAPBorderRelay(t *testing.T) {
	r, _ := newMAPRig(t, mapIOS, GREConfig{Mode: modeMAPT, Source: "eth0", MAP: &MAPTunnel{Domain: 1, Relay: true}})
	r.check(t, "MAP-T", "")
	if len(r.fib.routes) != 2 || r.fib.routes[pfxOf("192.0.2.0/24")].Ifindex != 9 || r.fib.routes[pfxOf("2001:db8:ff00::/64")].Ifindex != 9 {
		t.Errorf("routes %v", r.fib.routes)
	}
	if len(r.k.nfts) != 0 {
		t.Error("a relay does no NAT")
	}
	if v, ok := r.k.sys["net/ipv4/conf/Tunnel1/rp_filter"]; !ok || v != "0" {
		t.Errorf("reverse path filter: %v", r.k.sys)
	}
	r, _ = newMAPRig(t, mapIOS, GREConfig{Mode: modeMAPE, Source: "eth0", MAP: &MAPTunnel{Domain: 1, Relay: true}})
	r.check(t, "MAP-E", "")
	if len(r.fib.routes) != 3 || r.fib.routes[pfxOf("2001:db8:ffff::1/128")].Ifindex != 9 {
		t.Errorf("routes %v", r.fib.routes)
	}
	u := r.k.ups["eth0"]
	u.Addrs = []netip.Prefix{pfxOf("2001:db8:ffff::1/64")}
	r.k.ups["eth0"] = u
	r.check(t, "its own address", "needs one of its own")
}

func TestMAPFirewall(t *testing.T) {
	c := mustIOS(t, mapIOS+"firewall\n input-policy drop\n forward-policy drop\n!\n")
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`oifname "` + linuxName("Tunnel1") + `" meta nfproto ipv6 counter accept comment "map-t"`, `comment "map-e"`,
		`iifname { "eth0" } meta nfproto ipv6 meta l4proto 4`, `udp dport 546`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
}
