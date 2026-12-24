package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const natOutConf = `
vrf definition RED
vrf definition BLUE
interface eth0
 ip address 192.0.2.1 255.255.255.0
 ip nat outside
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
interface eth2
 vrf forwarding RED
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
interface eth3
 vrf forwarding BLUE
 ip address 10.3.0.1 255.255.255.0
 ip nat inside
interface eth4
 vrf forwarding BLUE
 ip address 198.51.100.1 255.255.255.0
 ip nat outside
access-list 7 deny 10.9.0.1
access-list 7 permit 10.9.0.0 0.0.255.255
ip nat pool SEEN 172.16.9.1 172.16.9.3 prefix-length 24
ip nat pool BSEEN 172.17.9.1 172.17.9.2 prefix-length 24
ip nat outside source static 10.0.0.5 172.16.0.5 add-route
ip nat outside source static tcp 10.0.0.6 8080 172.16.0.6 80
ip nat outside source static network 10.8.0.0 172.16.8.0 /24
ip nat outside source list 7 pool SEEN add-route
ip nat outside source static 10.0.0.5 172.18.0.5 vrf BLUE match-in-vrf add-route
ip nat outside source static 10.0.0.9 172.16.0.9 vrf RED add-route
`

func natOutTestConfig(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS("router-id 192.0.2.1\n" + text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNATOutsideIOS(t *testing.T) {
	c := natOutTestConfig(t, natOutConf)
	if n := len(c.Firewall.OutsideNAT); n != 6 {
		t.Fatalf("%d statements", n)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(natOutConf), "\n") {
		if strings.HasPrefix(l, "ip nat outside") && !strings.Contains(text, "\n"+l+"\n") {
			t.Errorf("%q is not rendered in\n%s", l, text)
		}
	}
	c2 := natOutTestConfig(t, text)
	if renderIOS(c2) != text {
		t.Error("the round trip changes the configuration")
	}
	// other spellings
	c = natOutTestConfig(t, `
vrf definition RED
ip nat outside source static 10.0.0.1 10.1.0.1 extendable add-route match-in-vrf vrf RED no-alias
ip nat outside source static network 10.2.0.0 10.3.0.0 255.255.0.0
ip nat outside source list 1 pool A
ip nat outside source list 1 pool B vrf RED
`)
	want := []OutsideNAT{{Global: "10.0.0.1", Local: "10.1.0.1", VRF: "RED", MatchInVRF: true, AddRoute: true},
		{Global: "10.2.0.0/16", Local: "10.3.0.0/16"}, {List: "1", Pool: "B", VRF: "RED"}}
	if !slices.Equal(c.Firewall.OutsideNAT, want) {
		t.Errorf("got %+v", c.Firewall.OutsideNAT)
	}
	for _, bad := range []string{
		"ip nat outside source static 10.0.0.1 10.0.0.1",
		"ip nat outside source static 10.0.0.1 10.1.0.1 vrf NONE",
		"ip nat outside source static 10.0.0.1 10.1.0.1 match-in-vrf",
		"ip nat outside source static network 10.0.0.0 10.1.0.0 255.0.255.0",
		"ip nat outside source static network 10.0.0.1 10.1.0.0 /24",
		"ip nat outside source static network 10.0.0.0 10.1.0.0 24",
		"ip nat outside source static network 10.0.0.0 10.1.0.0 /24 add-route",
		"ip nat outside source static tcp 10.0.0.1 0 10.1.0.1 80",
		"ip nat outside source static 10.0.0.1 10.1.0.1\nip nat outside source static 10.0.0.1 10.1.0.2",
		"ip nat outside source static 10.0.0.1 10.1.0.1\nip nat outside source static 10.0.0.2 10.1.0.1",
		"ip nat outside source static network 10.0.0.0 10.1.0.0 /16\nip nat outside source static network 10.0.3.0 10.2.0.0 /24",
		"ip nat pool A 10.1.0.1 10.1.0.2 prefix-length 24\nip nat outside source list 1 pool A\nip nat outside source list 2 pool A",
		"ip nat pool A 10.1.0.1 10.1.0.2 prefix-length 24\nip nat outside source list 1 pool A\nip nat inside source list 2 pool A overload",
	} {
		_, err := parseIOS("router-id 192.0.2.1\ninterface eth0\n ip nat outside\ninterface eth1\n ip nat inside\n" + bad + "\n")
		if err == nil {
			t.Errorf("accepted: %s", bad)
			continue
		}
		t.Logf("%s: %v", bad, err)
	}
}

func TestNATOutsideContexts(t *testing.T) {
	c := natOutTestConfig(t, natOutConf)
	ctxs, err := c.Firewall.natOutCtxs()
	if err != nil || len(ctxs) != 2 {
		t.Fatal(ctxs, err)
	}
	if x := ctxs[0]; x.Table != "" || !slices.Equal(x.Devs, []string{"eth0"}) || len(x.Rules) != 4 || len(x.Lists) != 1 {
		t.Errorf("global: %+v", x)
	}
	if x := ctxs[1]; x.Table != "BLUE" || !slices.Equal(x.Devs, []string{"eth4"}) || len(x.Rules) != 1 {
		t.Errorf("BLUE: %+v", x)
	}
	// a statement whose list or pool is missing, or without an outside interface, does nothing
	for _, text := range []string{
		"interface eth0\n ip nat outside\nip nat outside source list 3 pool P\n",
		"ip nat outside source static 10.0.0.1 10.1.0.1\n",
	} {
		if spec := natOutUnitSpec(natOutTestConfig(t, text)); spec != nil {
			t.Errorf("%q: %+v", text, spec)
		}
	}
}

func TestNATOutsideRuleset(t *testing.T) {
	// a static inside translation in a VRF needs every outside interface in the global table
	conf := strings.Replace(natOutConf, " ip address 198.51.100.1 255.255.255.0\n ip nat outside\n", " ip address 198.51.100.1 255.255.255.0\n", 1)
	c := natOutTestConfig(t, conf+"ip nat inside source static 10.0.0.7 192.0.2.7 vrf RED\n")
	text, err := compileRuleset(c.Firewall, nil, nil, c.vrfOf, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{
		`iifname { "eth0" } ip saddr 172.16.0.5 counter comment "outside 1 in"`,
		`oifname { "eth0" } ip daddr 172.16.0.6 tcp dport 80 counter comment "outside 2 out"`,
		`iifname { "eth0" } ip saddr 172.16.8.0/24 counter comment "outside 3 in"`,
		`iifname { "eth0" } jump no4`,
		`ip saddr 172.16.9.1-172.16.9.3 return`,
		`ip saddr 10.9.0.1 return`,
		`ip saddr 10.9.0.0/16 update @no4_want { ip saddr }`,
		`ip saddr 10.9.0.0/16 counter drop comment "outside 4 want"`,
		`iifname { "eth2" } ip saddr 10.0.0.7 ip daddr { 172.16.0.9 } ct zone set `,
	} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %s in\n%s", l, text[strings.Index(text, "table ip bgprouter_nat"):])
		}
	}
	// the counters come before the verdicts of the translations
	if strings.Index(text, `"outside 1 out"`) > strings.Index(text, "snat to 192.0.2.7") {
		t.Error("the outside counters come after a verdict")
	}
}

// ---------------------------------------------------------------- the program

func natOutSum(b []byte, seed uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		seed += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		seed += uint32(b[len(b)-1]) << 8
	}
	for seed>>16 != 0 {
		seed = seed&0xffff + seed>>16
	}
	return ^uint16(seed)
}

// natOutFix computes every checksum of a packet again.
func natOutFix(p []byte, quoted bool) {
	hl := int(p[0]&15) * 4
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], natOutSum(p[:hl], 0))
	l4 := p[hl:]
	if quoted || binary.BigEndian.Uint16(p[6:])&0x1fff != 0 {
		return
	}
	pseudo := uint32(p[9]) + uint32(len(l4))
	for i := 12; i < 20; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	switch p[9] {
	case 6:
		l4[16], l4[17] = 0, 0
		binary.BigEndian.PutUint16(l4[16:], natOutSum(l4, pseudo))
	case 17:
		if l4[6]|l4[7] != 0 {
			l4[6], l4[7] = 0, 0
			s := natOutSum(l4, pseudo)
			if s == 0 {
				s = 0xffff
			}
			binary.BigEndian.PutUint16(l4[6:], s)
		}
	case 1:
		l4[2], l4[3] = 0, 0
		binary.BigEndian.PutUint16(l4[2:], natOutSum(l4, 0))
	}
}

// natOutXlate is the reference translator: it maps the addresses with natOutMapper and
// computes the checksums from nothing.
func natOutXlate(m *natOutMapper, pkt []byte, egress bool) []byte {
	p := bytes.Clone(pkt)
	one := func(h []byte, src bool) {
		hl := int(h[0]&15) * 4
		at, pat := 16, hl+2
		if src {
			at, pat = 12, hl
		}
		proto := int(h[9])
		if binary.BigEndian.Uint16(h[6:])&0x1fff != 0 {
			proto = 0
		}
		var port uint16
		if proto == 6 || proto == 17 {
			port = binary.BigEndian.Uint16(h[pat:])
		}
		a, np, ok := m.lookup(netip.AddrFrom4([4]byte(h[at:at+4])), port, proto, egress)
		if !ok {
			return
		}
		b := a.As4()
		copy(h[at:], b[:])
		if port != 0 {
			binary.BigEndian.PutUint16(h[pat:], np)
		}
	}
	one(p, !egress)
	hl := int(p[0]&15) * 4
	if p[9] == 1 && binary.BigEndian.Uint16(p[6:])&0x1fff == 0 && slices.Contains([]byte{3, 4, 5, 11, 12}, p[hl]) {
		one(p[hl+8:], egress)
		natOutFix(p[hl+8:], true)
	}
	natOutFix(p, false)
	return p
}

func natOutVM(t *testing.T, m *natOutMapper, egress bool, l3 int16) func([]byte) []byte {
	t.Helper()
	code, err := natOutProgram(m.nets, egress, l3, 5).assemble()
	if err != nil {
		t.Fatal(err)
	}
	h := newVMHash(natOutKeyLen, natOutValLen)
	for k, v := range m.hash {
		h.hash[k] = v
	}
	vm := &bpfVM{maps: map[int]*vmMap{5: h}}
	return func(p []byte) []byte {
		t.Helper()
		frame := append(make([]byte, l3), p...)
		res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: 1})
		if err != nil {
			t.Fatal(err)
		}
		if int32(res.verdict) != tcActUnspec {
			t.Fatalf("verdict %d", int32(res.verdict))
		}
		return res.frame[l3:]
	}
}

func natOutRandomPacket(r *rand.Rand, addrs []netip.Addr, ports []uint16, quoted, reverse bool) []byte {
	addr := func() []byte { a := addrs[r.Intn(len(addrs))].As4(); return a[:] }
	hl := 20
	if r.Intn(4) == 0 {
		hl = 24
	}
	var l4 []byte
	proto := []byte{1, 6, 17, 47}[r.Intn(4)]
	if quoted && proto == 1 {
		proto = 6
	}
	payload := make([]byte, r.Intn(30))
	r.Read(payload)
	two := func(b []byte) {
		binary.BigEndian.PutUint16(b, ports[r.Intn(len(ports))])
		binary.BigEndian.PutUint16(b[2:], ports[r.Intn(len(ports))])
	}
	switch proto {
	case 1:
		l4 = make([]byte, 8)
		l4[0] = []byte{0, 8, 3, 5, 11, 12}[r.Intn(6)]
		if l4[0] != 0 && l4[0] != 8 {
			payload = natOutRandomPacket(r, addrs, ports, true, !reverse)
		}
	case 6:
		l4 = make([]byte, 20)
		r.Read(l4)
		two(l4)
	case 17:
		l4 = make([]byte, 8)
		two(l4)
		l4[7] = byte(r.Intn(2)) // 0: without a checksum
	default:
		l4 = make([]byte, 8)
	}
	p := make([]byte, hl)
	p[0], p[8], p[9] = 0x40|byte(hl/4), 64, proto
	if hl > 20 {
		p[20], p[21], p[22], p[23] = 1, 1, 1, 0
	}
	copy(p[12:], addr())
	copy(p[16:], addr())
	switch r.Intn(6) {
	case 0:
		if proto != 1 { // a later fragment
			binary.BigEndian.PutUint16(p[6:], 0x2010)
		}
	case 1:
		p[6] = 0x40
	}
	p = append(append(p, l4...), payload...)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	natOutFix(p, false)
	return p
}

func TestNATOutsideProgram(t *testing.T) {
	c := natOutTestConfig(t, natOutConf)
	ctxs, err := c.Firewall.natOutCtxs()
	if err != nil {
		t.Fatal(err)
	}
	m := newNATOutMapper(ctxs[0])
	m.set(netip.MustParseAddr("10.9.0.4"), netip.MustParseAddr("172.16.9.1"), 0, 0, 0)
	var addrs []netip.Addr
	for _, s := range []string{"10.0.0.5", "172.16.0.5", "10.0.0.6", "172.16.0.6", "10.8.0.77", "172.16.8.77", "10.9.0.4", "172.16.9.1", "203.0.113.9", "10.0.0.9", "172.16.0.9"} {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	ports := []uint16{80, 8080, 4000, 53}
	r := rand.New(rand.NewSource(1))
	changed, quotes := 0, 0
	for _, egress := range []bool{false, true} {
		for _, l3 := range []int16{14, 0} {
			run := natOutVM(t, m, egress, l3)
			for i := 0; i < 5000; i++ {
				p := natOutRandomPacket(r, addrs, ports, false, false)
				got, want := run(p), natOutXlate(m, p, egress)
				if !bytes.Equal(got, want) {
					t.Fatalf("egress %v l3 %d\npacket %x\ngot    %x\nwant   %x", egress, l3, p, got, want)
				}
				if !bytes.Equal(p, got) {
					changed++
					if p[9] == 1 {
						quotes++
					}
				}
			}
			// damaged and short packets must not stop the program
			for i := 0; i < 3000; i++ {
				p := natOutRandomPacket(r, addrs, ports, false, false)
				p = p[:r.Intn(len(p)+1)]
				if len(p) > 0 {
					p[r.Intn(len(p))] ^= byte(1 << r.Intn(8))
				}
				run(p)
			}
		}
	}
	if changed < 3000 || quotes < 300 {
		t.Errorf("only %d packets translated, %d of them ICMP", changed, quotes)
	}
	// there and back again gives the same packet
	in, out := natOutVM(t, m, false, 14), natOutVM(t, m, true, 14)
	for i := 0; i < 500; i++ {
		p := natOutRandomPacket(r, []netip.Addr{netip.MustParseAddr("10.8.0.3"), netip.MustParseAddr("203.0.113.1")}, ports, false, false)
		q := in(p)
		copy(q[12:20], append(bytes.Clone(q[16:20]), q[12:16]...)) // the answer: swapping keeps the checksums
		q = out(q)
		copy(q[12:20], append(bytes.Clone(q[16:20]), q[12:16]...))
		if p[9] != 1 && !bytes.Equal(p, q) {
			t.Fatalf("packet %x\ncame back as %x", p, q)
		}
	}
}

// ---------------------------------------------------------------- the runtime

type fakeNATOut struct {
	ctxs []natOutCtx
	maps []*natOutMapper
	sets []string
}

func (f *fakeNATOut) load(ctxs []natOutCtx, maps []*natOutMapper) error {
	f.ctxs, f.maps = ctxs, maps
	return nil
}
func (f *fakeNATOut) set(table string, og, ol netip.Addr, on bool) error {
	f.sets = append(f.sets, fmt.Sprintf("%s %s %s %v", table, og, ol, on))
	return nil
}
func (f *fakeNATOut) attach() {}

// natOutRig replaces the runtime and the kernel around it.
func natOutRig(t *testing.T) (*natOutside, *fakeNATOut, *[]netip.Addr, *[]CTEntry, *time.Time) {
	t.Helper()
	fake := &fakeNATOut{}
	n := &natOutside{pools: map[string]*natOutPool{}, poke: map[string]func(){}, backend: fake}
	old, oldWant, oldNft, oldDump, oldNow := natOut, natOutWant, natOutNft, ctDumpFn, natPoolNow
	want, conns, now := &[]netip.Addr{}, &[]CTEntry{}, &time.Time{}
	*now = time.Unix(1000, 0)
	natOut = n
	natOutWant = func(int) ([]netip.Addr, error) { return *want, nil }
	natOutNft = func(string) error { return nil }
	ctDumpFn = func(string) ([]CTEntry, error) { return *conns, nil }
	natPoolNow = func() time.Time { return *now }
	t.Cleanup(func() {
		natOut, natOutWant, natOutNft, ctDumpFn, natPoolNow = old, oldWant, oldNft, oldDump, oldNow
	})
	return n, fake, want, conns, now
}

// natOutLoad is sync without the poller, which would race with the test.
func natOutLoad(t *testing.T, n *natOutside, c *Config) {
	t.Helper()
	spec, _ := natOutUnitSpec(c).(natOutSpec)
	if err := n.sync(spec); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	if n.stop != nil {
		close(n.stop)
		n.stop = nil
	}
	n.mu.Unlock()
}

func ctPlain(src, dst string, sport, dport uint16) CTEntry {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	return CTEntry{Family: "ipv4", Proto: "tcp", ProtoNum: 6,
		Original: CTTuple{Src: s, Dst: d, SPort: sport, DPort: dport}, Reply: CTTuple{Src: d, Dst: s, SPort: dport, DPort: sport}}
}

func TestNATOutsideDynamic(t *testing.T) {
	n, fake, want, conns, now := natOutRig(t)
	c := natOutTestConfig(t, natOutConf)
	poked := 0
	n.watch("", func() { poked++ })
	natOutLoad(t, n, c)
	addr := netip.MustParseAddr
	*want = []netip.Addr{addr("10.9.0.4"), addr("10.9.0.5"), addr("10.9.0.6"), addr("10.9.0.7")}
	before := poked
	n.serve()
	if len(fake.sets) != 3 || fake.sets[0] != " 10.9.0.4 172.16.9.1 true" {
		t.Fatalf("%q", fake.sets)
	}
	if poked == before {
		t.Error("the static routes were not looked at again")
	}
	*want = nil
	st := natStatistics(c, map[string]uint64{"outside 1 in": 2, "outside 4 out": 5, "outside 4 want": 9}, nil)
	if st.Static != 5 || st.Dynamic != 3 {
		t.Errorf("static %d dynamic %d", st.Static, st.Dynamic)
	}
	for _, p := range st.Pools {
		if p.Name == "SEEN" && (p.Type != "outside" || p.Allocated != 3 || p.Misses != 1 || p.Bindings[1].Outside != "10.9.0.5" || p.Bindings[1].Local != "172.16.9.2") {
			t.Errorf("%+v", p)
		}
	}
	for _, s := range st.Statements {
		if s.ID == "outside 4" && (s.Out != 5 || s.In != 0 || s.Statement != "ip nat outside source list 7 pool SEEN add-route") {
			t.Errorf("%+v", s)
		}
	}
	// routes: static and dynamic, per table
	var got []string
	for _, vrf := range []string{"", "RED", "BLUE"} {
		for _, sr := range n.routes(vrf) {
			got = append(got, fmt.Sprintf("%s:%s via %s %s", vrf, sr.Prefix, sr.NextHop, sr.NextHopVRF))
		}
	}
	if w := []string{":172.16.0.5/32 via 10.0.0.5 ", ":172.16.9.1/32 via 10.9.0.4 ", ":172.16.9.2/32 via 10.9.0.5 ", ":172.16.9.3/32 via 10.9.0.6 ",
		"RED:172.16.0.9/32 via 10.0.0.9 default", "BLUE:172.18.0.5/32 via 10.0.0.5 "}; !slices.Equal(got, w) {
		t.Errorf("routes %q", got)
	}
	// a reconfiguration keeps the translations and loads them again
	c2 := natOutTestConfig(t, natOutConf+"ip nat outside source static 10.0.0.77 172.16.0.77\n")
	natOutLoad(t, n, c2)
	if len(n.bindings("SEEN")) != 3 || fake.maps[0].hash[string(natOutKey(addr("10.9.0.5"), 0, 0, false))] == nil {
		t.Error("the translations were lost")
	}
	// one in use stays, the others go after the timeout
	*conns = []CTEntry{ctPlain("172.16.9.2", "10.0.0.20", 999, 80)}
	*now = now.Add(23 * time.Hour)
	if k := n.expire(false, nil); k != 0 {
		t.Errorf("%d released early", k)
	}
	*now = now.Add(2 * time.Hour)
	if k := n.expire(false, nil); k != 2 || len(n.bindings("SEEN")) != 1 {
		t.Errorf("released %d, left %v", k, n.bindings("SEEN"))
	}
	if k := n.expire(true, nil); k != 0 {
		t.Error("a translation in use was released")
	}
	*conns = nil
	if k := n.expire(true, func(_ string, b *natOutBinding) bool { return b.og == addr("10.9.0.99") }); k != 0 {
		t.Error("released the wrong one")
	}
	if k := n.expire(true, nil); k != 1 {
		t.Error("not released")
	}
	// a changed pool starts again
	*want = []netip.Addr{addr("10.9.0.4")}
	n.serve()
	*want = nil
	natOutLoad(t, n, natOutTestConfig(t, strings.Replace(natOutConf, "172.16.9.3", "172.16.9.2", 1)))
	if len(n.bindings("SEEN")) != 0 {
		t.Error("a changed pool kept its translations")
	}
	natOutLoad(t, n, &Config{})
	if len(fake.ctxs) != 0 || len(n.routes("")) != 0 {
		t.Error("something is left")
	}
}

func TestNATOutsideTranslations(t *testing.T) {
	n, _, want, _, _ := natOutRig(t)
	c := natOutTestConfig(t, natOutConf)
	natOutLoad(t, n, c)
	*want = []netip.Addr{netip.MustParseAddr("10.9.0.4")}
	n.serve()
	plain := ctPlain("10.0.0.20", "203.0.113.5", 1000, 80)
	svc := ctPlain("10.0.0.20", "172.16.0.6", 1001, 80)
	in := ctPlain("172.16.8.30", "10.0.0.20", 1002, 22)
	twice := ctPlain("10.0.0.20", "172.16.0.5", 1003, 443)
	twice.Reply.Dst = netip.MustParseAddr("192.0.2.1")
	twice.Status = ipsSrcNAT
	es := []CTEntry{plain, svc, in, twice}
	line := func(tr NATTranslation) string {
		return strings.Join([]string{tr.Proto, tr.InsideGlobal, tr.InsideLocal, tr.OutsideLocal, tr.OutsideGlobal}, " ")
	}
	show := func(f CTFilter) (out []string) {
		f.Family = "ipv4"
		for _, tr := range natTranslations(c.Firewall, es, f, ifaceIPv4) {
			out = append(out, line(tr))
		}
		return
	}
	all := show(anyFilter())
	for _, l := range []string{
		"--- --- --- 172.16.0.5 10.0.0.5",
		"tcp --- --- 172.16.0.6:80 10.0.0.6:8080",
		"--- --- --- 172.16.8.0/24 10.8.0.0/24",
		"--- --- --- 172.16.9.1 10.9.0.4",
		"tcp 10.0.0.20:1001 10.0.0.20:1001 172.16.0.6:80 10.0.0.6:8080",
		"tcp 10.0.0.20:22 10.0.0.20:22 172.16.8.30:1002 10.8.0.30:1002",
		"tcp 192.0.2.1:1003 10.0.0.20:1003 172.16.0.5:443 10.0.0.5:443",
	} {
		if !slices.Contains(all, l) {
			t.Errorf("missing %q in\n%s", l, strings.Join(all, "\n"))
		}
	}
	if len(all) != 9 { // 5 static entries, 1 dynamic one, 3 connections
		t.Errorf("%d lines:\n%s", len(all), strings.Join(all, "\n"))
	}
	for _, a := range []string{"172.16.8.30", "10.8.0.30"} {
		f := anyFilter()
		f.Outside = netip.MustParseAddr(a)
		if got := show(f); len(got) != 2 {
			t.Errorf("outside %s: %q", a, got)
		}
	}
	// what clear selects
	f := anyFilter()
	f.NAT, f.outside = "nat", natOutViewOf(c.Firewall)
	f.Outside, f.OutsideGlobal = netip.MustParseAddr("172.16.0.6"), netip.MustParseAddr("10.0.0.6")
	if got := ctFilterEntries(es, f); len(got) != 1 || got[0].Original.SPort != 1001 {
		t.Errorf("%+v", got)
	}
	f.OutsideGlobal = netip.MustParseAddr("10.0.0.7")
	if got := ctFilterEntries(es, f); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestNATOutsideProxyARP(t *testing.T) {
	c := natOutTestConfig(t, `
interface eth0
 ip address 192.0.2.1 255.255.255.0
 ip nat outside
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
ip nat outside source static 10.0.0.5 10.0.0.200
ip nat outside source static 10.0.0.6 172.16.0.6
`)
	if g := natGlobals(c); len(g) != 1 || g["10.0.0.200 eth1"] != "" {
		t.Errorf("%v", g)
	}
	if _, ok := natGlobals(c)["10.0.0.200 eth1"]; !ok {
		t.Error("no proxy ARP entry")
	}
}

func TestNATOutsideProblems(t *testing.T) {
	natOutRig(t)
	c := natOutTestConfig(t, `
interface eth0
 ip nat outside
interface eth1
 ip nat inside
ip nat outside source static 10.0.0.5 172.16.0.5
`)
	m := newMainRIB(nil)
	defer m.Close()
	index := func(n string) int { return map[string]int{"eth0": 1, "eth1": 2}[n] }
	problems := func() []string { return natProblems(c, func(string) *MainRIB { return m }, index) }
	if p := problems(); len(p) != 1 || !strings.Contains(p[0], "has no route to it") {
		t.Errorf("%q", p)
	}
	m.Set(&Route{Prefix: netip.MustParsePrefix("172.16.0.0/16"), Proto: "connected", Ifindex: 2})
	if p := problems(); len(p) != 1 || !strings.Contains(p[0], "routes it by 172.16.0.0/16") {
		t.Errorf("%q", p)
	}
	// a static route whose next hop is behind the outside gateway, as add-route makes
	m.Set(&Route{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Proto: "connected", Ifindex: 1})
	m.Set(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Proto: "static", Distance: 1, NextHop: netip.MustParseAddr("203.0.113.1")})
	m.Set(&Route{Prefix: netip.MustParsePrefix("172.16.0.5/32"), Proto: "static", Distance: 1, NextHop: netip.MustParseAddr("10.0.0.5")})
	if p := problems(); len(p) != 0 {
		t.Errorf("%q", p)
	}
}

func TestNATOutsideStaticRoute(t *testing.T) {
	n, _, _, _, _ := natOutRig(t)
	m := newMainRIB(nil)
	defer m.Close()
	m.Set(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Proto: "connected", Ifindex: 3})
	s := newStaticLinks(m, func(string) (int, bool, string) { return 0, false, "" })
	s.extra = func() []StaticRoute { return n.routes("") }
	n.watch("", s.poke)
	natOutLoad(t, n, natOutTestConfig(t, "interface eth0\n ip nat outside\nip nat outside source static 10.0.0.5 172.16.0.5 add-route\n"))
	s.sync()
	p := netip.MustParsePrefix("172.16.0.5/32")
	if r, ok := m.selectedExact(p); !ok || r.NextHop.String() != "10.0.0.5" {
		t.Errorf("%v %+v", ok, r)
	}
	if st := s.status(); len(st) != 1 || st[0].Line.Name != "nat-outside" {
		t.Errorf("%+v", st)
	}
	natOutLoad(t, n, &Config{})
	s.sync()
	if _, ok := m.selectedExact(p); ok {
		t.Error("the route is still there")
	}
}
