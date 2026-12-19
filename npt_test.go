package main

import (
	"encoding/binary"
	"math/rand"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func sumAddr(a netip.Addr) uint16 {
	b := a.As16()
	var s uint16
	for i := 0; i < 16; i += 2 {
		s = add1c(s, binary.BigEndian.Uint16(b[i:]))
	}
	if s == 0xffff {
		s = 0
	}
	return s
}

// The example of RFC 6296 section 3.5 (corrected by erratum 3123).
func TestNPTv6RFCExample(t *testing.T) {
	in, out := netip.MustParsePrefix("fd01:203:405::/48"), netip.MustParsePrefix("2001:db8:1::/48")
	got, ok := nptMap(netip.MustParseAddr("fd01:203:405:1::1234"), in, out)
	if !ok || got != netip.MustParseAddr("2001:db8:1:d550::1234") {
		t.Fatalf("got %s %v, want 2001:db8:1:d550::1234", got, ok)
	}
	back, ok := nptMap(got, out, in)
	if !ok || back != netip.MustParseAddr("fd01:203:405:1::1234") {
		t.Fatalf("back: %s %v", back, ok)
	}
}

func randIn(r *rand.Rand, p netip.Prefix) netip.Addr {
	b := p.Addr().As16()
	var x [16]byte
	r.Read(x[:])
	for i := p.Bits(); i < 128; i++ {
		m := byte(0x80 >> (i % 8))
		b[i/8] = b[i/8]&^m | x[i/8]&m
	}
	return netip.AddrFrom16(b)
}

var nptCases = []struct{ in, out string }{
	{"fd01:203:405::/48", "2001:db8:1::/48"},
	{"fd00:10::/64", "2001:db8:66::/64"},
	{"fd00:aa00::/56", "2001:db8:77:ab00::/56"},
	{"fd12:3456::/32", "2001:db8::/32"},
	{"fd00::/20", "2001:d00::/20"},
	{"fd00:1:2:3::/61", "2001:db8:5:8::/61"},
}

// The mapping keeps the address's one's-complement sum and inverts itself.
func TestNPTv6Neutral(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, c := range nptCases {
		in, out := netip.MustParsePrefix(c.in), netip.MustParsePrefix(c.out)
		for range 2000 {
			a := randIn(r, in)
			m, ok := nptMap(a, in, out)
			if !ok {
				continue
			}
			if !out.Contains(m) || sumAddr(m) != sumAddr(a) {
				t.Fatalf("%s: %s -> %s, sums %04x %04x", c.in, a, m, sumAddr(a), sumAddr(m))
			}
			back, ok := nptMap(m, out, in)
			b16, a16 := back.As16(), a.As16()
			idx := 6
			if in.Bits() > 48 {
				for i := 8; i < 16; i += 2 {
					if binary.BigEndian.Uint16(a16[i:]) != 0xffff {
						idx = i
						break
					}
				}
			}
			w := binary.BigEndian.Uint16(a16[idx:])
			if w == 0 || w == 0xffff {
				continue // one's complement has two zeros: these may come back as the other
			}
			if !ok || b16 != a16 {
				t.Fatalf("%s: %s -> %s -> %s", c.in, a, m, back)
			}
		}
	}
	// a /64 address whose interface identifier is all ones cannot be mapped
	in, out := netip.MustParsePrefix("fd00:10::/64"), netip.MustParsePrefix("2001:db8:66::/64")
	if _, ok := nptMap(netip.MustParseAddr("fd00:10::ffff:ffff:ffff:ffff"), in, out); ok {
		t.Error("mapped an all-ones interface identifier")
	}
	// the first word that is not 0xffff is adjusted
	m, _ := nptMap(netip.MustParseAddr("fd00:10::ffff:1:2:3"), in, out)
	if mb := m.As16(); binary.BigEndian.Uint16(mb[8:]) != 0xffff || binary.BigEndian.Uint16(mb[10:]) == 1 {
		t.Errorf("adjusted the wrong word: %s", m)
	}
	if _, ok := nptMap(netip.MustParseAddr("2001:db8:99::1"), in, out); ok {
		t.Error("mapped an address outside the prefix")
	}
}

// nptFrame is an IPv6 UDP packet, with an Ethernet header when eth is set.
func nptFrame(eth bool, src, dst netip.Addr, payload []byte) []byte {
	var f []byte
	if eth {
		f = append(f, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x86, 0xdd)
	}
	ip := make([]byte, 40+8+len(payload))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(8+len(payload)))
	ip[6], ip[7] = 17, 64
	s, d := src.As16(), dst.As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	binary.BigEndian.PutUint16(ip[40:], 5000)
	binary.BigEndian.PutUint16(ip[42:], 53)
	binary.BigEndian.PutUint16(ip[44:], uint16(8+len(payload)))
	copy(ip[48:], payload)
	binary.BigEndian.PutUint16(ip[46:], ^udp6Sum(ip))
	return append(f, ip...)
}

// udp6Sum is the one's-complement sum of an IPv6 UDP packet's pseudo-header and
// datagram (checksum field included): 0xffff when the checksum is right.
func udp6Sum(ip []byte) uint16 {
	var s uint16
	for i := 8; i < 40; i += 2 {
		s = add1c(s, binary.BigEndian.Uint16(ip[i:]))
	}
	n := len(ip) - 40
	s = add1c(s, uint16(n))
	s = add1c(s, 17)
	for i := 40; i < len(ip); i += 2 {
		w := uint16(ip[i]) << 8
		if i+1 < len(ip) {
			w |= uint16(ip[i+1])
		}
		s = add1c(s, w)
	}
	return s
}

// The program does what nptMap does, on Ethernet and layer-3 devices, both ways,
// and leaves everything else alone; the UDP checksum stays valid untouched.
func TestNPTv6Program(t *testing.T) {
	var rules []nptRule
	for i, c := range nptCases[:5] { // pairwise distinct prefixes
		rules = append(rules, nptRule{ID: i + 1, In: netip.MustParsePrefix(c.in), Out: netip.MustParsePrefix(c.out)})
	}
	remote := netip.MustParseAddr("2001:db8:ffff::9")
	r := rand.New(rand.NewSource(2))
	for _, eth := range []bool{true, false} {
		l3 := int16(0)
		if eth {
			l3 = 14
		}
		for _, egress := range []bool{true, false} {
			stats := newVMArray(2*len(rules), 8)
			code, err := nptProgram(rules, egress, l3, 7).assemble()
			if err != nil {
				t.Fatal(err)
			}
			vm := &bpfVM{maps: map[int]*vmMap{7: stats}}
			want := make([]uint64, 2*len(rules))
			for n := range 3000 {
				k := r.Intn(len(rules) + 1)
				var a netip.Addr
				if k == len(rules) {
					a = randIn(r, netip.MustParsePrefix("3fff:ff00::/40")) // no rule's
				} else if egress {
					a = randIn(r, rules[k].In)
				} else {
					a = randIn(r, rules[k].Out)
				}
				if n%50 == 0 && k < len(rules) && rules[k].In.Bits() > 48 {
					b := a.As16() // force the 0xffff cases
					for i := 8; i < 16-2*(n/50%4); i++ {
						b[i] = 0xff
					}
					a = netip.AddrFrom16(b)
				}
				src, dst := a, remote
				if !egress {
					src, dst = remote, a
				}
				frame := nptFrame(eth, src, dst, []byte("hello"))
				res, err := vm.runProg(code, vmRun{tc: true, frame: frame})
				if err != nil {
					t.Fatal(err)
				}
				var m netip.Addr
				ok := false
				if k < len(rules) {
					if egress {
						m, ok = nptMap(a, rules[k].In, rules[k].Out)
					} else {
						m, ok = nptMap(a, rules[k].Out, rules[k].In)
					}
				}
				switch {
				case k < len(rules) && !ok:
					if res.verdict != tcActShot {
						t.Fatalf("unmappable %s: verdict %d, want drop", a, int64(res.verdict))
					}
					continue
				case int64(res.verdict) != tcActUnspec:
					t.Fatalf("%s: verdict %d", a, int64(res.verdict))
				}
				ip := res.frame[l3:]
				gotA := netip.AddrFrom16([16]byte(ip[8:24]))
				if !egress {
					gotA = netip.AddrFrom16([16]byte(ip[24:40]))
				}
				if !ok {
					m = a
				} else {
					want[2*k+map[bool]int{true: 0, false: 1}[egress]]++
				}
				if gotA != m {
					t.Fatalf("eth %v egress %v rule %d: %s became %s, want %s", eth, egress, k, a, gotA, m)
				}
				if udp6Sum(ip) != 0xffff {
					t.Fatalf("%s -> %s: UDP checksum no longer valid", a, gotA)
				}
			}
			for i, w := range want {
				if got := binary.NativeEndian.Uint64(stats.arr[i]); got != w {
					t.Errorf("eth %v egress %v counter %d: %d, want %d", eth, egress, i, got, w)
				}
			}
		}
	}
	// short and non-IPv6 frames pass untouched
	code, _ := nptProgram(rules, true, 14, -1).assemble()
	vm := new(bpfVM)
	for _, f := range [][]byte{
		make([]byte, 30),
		append([]byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00}, make([]byte, 60)...),
	} {
		res, err := vm.runProg(code, vmRun{tc: true, frame: f})
		if err != nil || int64(res.verdict) != tcActUnspec || !reflect.DeepEqual(res.frame, f) {
			t.Errorf("frame of %d bytes: %d %v", len(f), int64(res.verdict), err)
		}
	}
}

const nptCfg = `router-id 192.0.2.1
interface eth0
 ipv6 address 2001:db8:2::1/64
 nat66 outside
!
interface lan0
 ipv6 address fd00:10::1/64
 nat66 inside
!
nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64 checksum-neutral
nat66 prefix inside fd00:20::/64 outside 2001:db8:67::/64
`

func TestNPTv6Config(t *testing.T) {
	c, s := natRuleset(t, nptCfg)
	// the neutral statement is not in nftables; the stateful one still is
	mustNotContain(t, s, "2001:db8:66::/64")
	mustContain(t, s, "snat ip6 prefix to 2001:db8:67::/64")
	text := renderIOS(c)
	wantLines(t, text, "nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64 checksum-neutral",
		"nat66 prefix inside fd00:20::/64 outside 2001:db8:67::/64")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	sp, ok := nptUnitSpec(c).(nptSpec)
	if !ok || len(sp.Rules) != 1 || sp.Rules[0].ID != 1 || !reflect.DeepEqual(sp.Devs, []string{"eth0"}) {
		t.Errorf("unit spec %+v", nptUnitSpec(c))
	}
	if nptUnitSpec(&Config{}) != nil {
		t.Error("a unit without NPTv6")
	}
	if !nptOutside(c.Firewall, "eth0") || nptOutside(c.Firewall, "lan0") {
		t.Error("nptOutside")
	}
	for _, bad := range []string{
		strings.ReplaceAll(nptCfg, " nat66 outside\n", ""),
		strings.ReplaceAll(nptCfg, "fd00:20::/64", "fd00:10::/64"),
		strings.ReplaceAll(nptCfg, "2001:db8:67::/64", "2001:db8:66::/64"),
		"router-id 192.0.2.1\ninterface eth0\n nat66 outside\n!\nnat66 prefix inside fd00:10::/80 outside 2001:db8:66::/80 checksum-neutral\n",
		"router-id 192.0.2.1\ninterface eth0\n nat66 outside\n!\nnat66 prefix inside 2001:db8::/48 outside 2001:db8::/48 checksum-neutral\n",
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("accepted\n%s", bad)
		}
	}
}

// XDP filters before tc translates: an inbound list on an NPTv6 interface would
// see the outside prefix, so the interface is not accelerated.
func TestNPTv6KeepsXDPOff(t *testing.T) {
	cfg := nptCfg + "ipv6 access-list IN6\n deny ipv6 any host fd00:10::5\n permit ipv6 any any\n!\nfirewall\n acceleration xdp\n!\ninterface eth0\n ipv6 traffic-filter IN6 in\n firewall acceleration xdp\n"
	c, err := parseIOS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := buildFWPolicy(c.Firewall, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Accel.XDPIfaces) != 0 {
		t.Fatalf("XDP on an NPTv6 interface: %+v", pol.Accel.XDPIfaces)
	}
	found := false
	for _, e := range pol.Accel.Excluded {
		if e.Interface == "eth0" && strings.Contains(e.Reason, "NPTv6") {
			found = true
		}
	}
	if !found {
		t.Errorf("no exclusion reason: %+v", pol.Accel.Excluded)
	}
}

// On VPP each of these needs the kernel's conntrack or nftables, so the ports
// stay in kernel mode and show dataplane names why.
func TestVPPFallbackFirewall3(t *testing.T) {
	for _, tc := range []struct{ cfg, why string }{
		{nptCfg, "NAT66"},
		{dynGroupCfg, "an interface access-group"},
		{natInterfaces + "access-list 2 permit 10.0.0.0 0.0.0.255\nip nat pool P 203.0.113.10 203.0.113.12 prefix-length 24 persistent\nip nat inside source list 2 pool P overload\n", "NAT"},
	} {
		c, err := parseIOS(tc.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := vppFirewallConflict(c.Firewall); got != tc.why {
			t.Errorf("got %q, want %q", got, tc.why)
		}
	}
}
