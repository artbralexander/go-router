package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const cgnBase = natInterfaces + `access-list 5 permit 10.0.0.0 0.0.255.255
ip nat pool SUBS 198.51.100.1 198.51.100.4 prefix-length 24
ip nat inside source list 5 pool SUBS overload
`

const cgnOn = cgnBase + "ip nat settings mode cgn\nip nat settings pap limit 30 bpa set-size 64 max-sets 2\n"

// ---------------------------------------------------------------- configuration

func TestCGNConfigRoundTrip(t *testing.T) {
	lines := []string{
		"ip nat inside source deterministic 100.64.0.0/20 pool DET vrf red set-size 512",
		"ip nat inside source deterministic 100.64.16.0/24 pool DET2",
		"ip nat settings mode cgn",
		"ip nat settings pap limit 60 bpa set-size 1024 max-sets 1",
		"no ip nat settings support mapping outside",
		"ip nat translation max-entries 500000",
		"ip nat translation max-entries all-host 1000",
		"ip nat translation max-entries host 10.0.0.9 50",
		"ip nat translation max-entries all-vrf 100000",
		"ip nat translation max-entries vrf red 5000",
		"ip nat log translations syslog",
		"ip nat log translations flow-export v9 udp destination 192.0.2.50 2055 vrf red source lan0",
		"ip nat log translations flow-export ipfix udp destination 192.0.2.51 4739",
	}
	c, err := parseIOS("vrf definition red\n!\n" + cgnBase + "ip nat pool DET 203.0.113.64 203.0.113.127 prefix-length 24\nip nat pool DET2 203.0.113.130 203.0.113.133 prefix-length 24\n" + strings.Join(lines, "\n") + "\n")
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, lines...)
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) || !reflect.DeepEqual(c.Conntrack, d.Conntrack) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	if again := renderIOS(d); again != text {
		t.Fatalf("rendering changes:\n%s\n%s", text, again)
	}
	for in, want := range map[string]string{
		"ip nat settings pap": "ip nat settings pap",
		"ip nat settings pap bpa set-size 512 step-size 1 max-sets 4": "ip nat settings pap bpa",
		"ip nat settings pap limit 120 bpa single-set":                "ip nat settings pap bpa max-sets 1",
	} {
		c, err := parseIOS(cgnBase + in + "\n")
		if err != nil {
			t.Fatal(in, err)
		}
		if got := c.Firewall.CGN.PAP.line(); got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
	}
	// the default form of the negated line leaves nothing behind
	c, err = parseIOS(cgnBase + "ip nat settings support mapping outside\n")
	if err != nil || c.Firewall.CGN != nil {
		t.Errorf("default line: %v %+v", err, c.Firewall.CGN)
	}
}

func TestCGNConfigErrors(t *testing.T) {
	for in, want := range map[string]string{
		"ip nat settings pap bpa step-size 2\n":                                                                               "",
		"ip nat settings pap bpa set-size 100\n":                                                                              "",
		"ip nat inside source deterministic 10.0.0.0/8 pool P\n":                                                              "at most a /16",
		"ip nat inside source deterministic 10.0.0.0/16 pool P\n":                                                             "ports for each",
		"ip nat inside source deterministic 10.0.0.0/24 pool SUBS\n":                                                          "another statement uses the pool",
		"ip nat inside source deterministic 10.0.0.0/24 pool P set-size 9999\n":                                               "set-size 9999",
		"ip nat inside source static 10.0.0.7 203.0.113.100\nip nat inside source deterministic 10.0.0.0/24 pool P\n":         "static translation",
		"ip nat pool Q 203.0.113.101 203.0.113.105 prefix-length 24\nip nat inside source deterministic 10.0.0.0/24 pool P\n": "pool Q has",
	} {
		_, err := parseIOS(cgnBase + "ip nat pool P 203.0.113.100 203.0.113.101 prefix-length 24\n" + in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	// a static translation of a port below 1024 is no conflict
	if _, err := parseIOS(cgnBase + "ip nat pool P 203.0.113.100 203.0.113.101 prefix-length 24\nip nat inside source static tcp 10.0.0.7 443 203.0.113.100 443\nip nat inside source deterministic 10.0.0.0/24 pool P\n"); err != nil {
		t.Error(err)
	}
}

// Without the new lines the rulesets are what they were, and there is no plan.
func TestCGNOffByDefault(t *testing.T) {
	c, s := natRuleset(t, cgnBase)
	if !strings.Contains(s, "snat to 198.51.100.1-198.51.100.4") {
		t.Errorf("the pool statement changed:\n%s", s)
	}
	if p, err := planCGN(c); err != nil || !p.empty() {
		t.Errorf("a plan without configuration: %v %+v", err, p)
	}
	// "pap" alone waits for "mode cgn", and the other way round
	for _, l := range []string{"ip nat settings mode cgn\n", "ip nat settings pap bpa\n"} {
		c, s2 := natRuleset(t, cgnBase+l)
		if s2 != s {
			t.Errorf("%q changes the ruleset", l)
		}
		if p, err := planCGN(c); err != nil || !p.empty() {
			t.Errorf("%q: %v %+v", l, err, p)
		}
	}
}

func mustPlan(t *testing.T, text string) *cgnPlan {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	p, err := planCGN(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCGNRules(t *testing.T) {
	c, s := natRuleset(t, cgnOn)
	if strings.Contains(s, "198.51.100") {
		t.Errorf("the statement is still in the NAT table:\n%s", s)
	}
	p, err := planCGN(c)
	if err != nil {
		t.Fatal(err)
	}
	id := p.Views[0].ID
	for _, want := range []string{"chain post {", "nat hook postrouting priority srcnat + 1", `oifname { "eth0" }`, "s_" + id,
		"meta l4proto { tcp, udp } snat ip to ip saddr map @m_" + id, "meta l4proto icmp snat ip to ip saddr map @m_" + id,
		"update @w_" + id + " { ip saddr }", "10.0.0.0/16"} {
		if !strings.Contains(p.Rules, want) {
			t.Errorf("missing %q\n%s", want, p.Rules)
		}
	}
	if strings.Contains(p.Rules, "eim") || strings.Contains(p.Rules, "chain pre ") {
		t.Errorf("endpoint-independent rules without being asked\n%s", p.Rules)
	}
	p = mustPlan(t, cgnOn+"no ip nat settings support mapping outside\nip nat hairpin\nip nat translation max-entries all-host 100\nip nat translation max-entries host 10.0.0.9 5\n")
	for _, want := range []string{"@eim_0", "dnat ip to ip daddr . meta l4proto . th dport map @eif_0", "chain hairpin", "srcnat - 1", "chain learn_0", "chain refresh_0",
		"ct original ip saddr 10.0.0.9 add @lim_0_5 { ct original ip saddr ct count over 5 }", "add @lim_0_100 { ct original ip saddr ct count over 100 }", "chain limits_in"} {
		if !strings.Contains(p.Rules, want) {
			t.Errorf("missing %q\n%s", want, p.Rules)
		}
	}
	if o, c := strings.Count(p.Rules, "{"), strings.Count(p.Rules, "}"); o != c {
		t.Errorf("%d { and %d }", o, c)
	}
	// limits alone need no allocator
	p = mustPlan(t, cgnBase+"ip nat translation max-entries all-host 100\n")
	if len(p.Views) != 0 || !strings.Contains(p.Rules, "chain limits_0") {
		t.Errorf("limits: %+v", p)
	}
}

func TestCGNVRFs(t *testing.T) {
	p := mustPlan(t, strings.Replace(natVRFConfig, "access-list 1 ", "ip nat pool P 198.51.100.1 198.51.100.2 prefix-length 24\nip nat inside source list 3 pool P vrf red overload\nip nat inside source list 3 pool P vrf blue overload\naccess-list 3 permit any\naccess-list 1 ", 1)+
		"ip nat settings mode cgn\nip nat settings pap bpa\nip nat translation max-entries vrf red 1000\n")
	if len(p.Views) != 2 || p.Views[0].Zone == p.Views[1].Zone || p.Views[0].Zone == 0 || len(p.Pools) != 1 {
		t.Fatalf("%+v %+v", p.Views, p.Pools)
	}
	// a global statement takes every inside interface, so the VRFs' come first
	p = mustPlan(t, strings.Replace(natVRFConfig, "access-list 1 ", "ip nat pool P 198.51.100.1 198.51.100.2 prefix-length 24\nip nat inside source list 3 pool P overload\nip nat inside source list 3 pool P vrf red overload\naccess-list 3 permit any\naccess-list 1 ", 1)+
		"ip nat settings mode cgn\nip nat settings pap bpa\nip nat translation max-entries vrf red 1000\n")
	_, post, _ := strings.Cut(p.Rules, "chain post {")
	if v, g := strings.Index(post, "ct original zone 1001"), strings.Index(post, "iifname"); v < 0 || g < 0 || g < v || strings.Count(p.Rules, "ct original zone != 0 return") != 1 {
		t.Errorf("order of the statements:\n%s", p.Rules)
	}
	if len(p.ZoneLimits) != 1 || p.ZoneLimits[0].VRF != "red" {
		t.Errorf("limits: %+v", p.ZoneLimits)
	}
}

func TestCGNOnVPP(t *testing.T) {
	c, err := parseIOS("dataplane vpp\n" + cgnOn)
	if err != nil {
		t.Skip(err)
	}
	m := vppPortModes(c)
	if m["eth0"] != "carrier-grade NAT (port blocks)" || m["lan0"] != m["eth0"] {
		t.Errorf("%v", m)
	}
}

// ---------------------------------------------------------------- deterministic

// Every host has its own ports, and the way back finds it.
func TestDetMapBothWays(t *testing.T) {
	r := rand.New(rand.NewSource(int64(envInt("LAB_SEED", 1))))
	for range 200 {
		bits := 16 + r.Intn(17)
		var outs []netip.Addr
		for i := range 1 + r.Intn(300) {
			outs = append(outs, u32Addr(0xc6336400+uint32(i)*uint32(1+r.Intn(1))))
		}
		in := netip.PrefixFrom(netip.MustParseAddr("100.64.0.0"), bits)
		m, err := newDetMap(DetNAT{Prefix: in.String(), Pool: "P"}, outs)
		if err != nil {
			if (1<<(32-bits)+len(outs)-1)/len(outs) <= cgnPorts/cgnMinSet {
				t.Fatal(err)
			}
			continue
		}
		type block struct {
			a  netip.Addr
			lo int
		}
		seen := map[block]bool{}
		for i := range m.Hosts() {
			h := u32Addr(0x64400000 + uint32(i))
			a, lo, hi, ok := m.Outside(h)
			if !ok || lo < 1024 || hi > 65535 || hi-lo+1 != m.Size || seen[block{a, lo}] {
				t.Fatalf("%s on %d addresses: %s -> %s %d-%d %v", in, len(outs), h, a, lo, hi, ok)
			}
			seen[block{a, lo}] = true
			for _, port := range []int{lo, hi, lo + r.Intn(m.Size)} {
				if back, ok := m.Inside(a, port); !ok || back != h {
					t.Fatalf("%s:%d belongs to %s, not %s", a, port, h, back)
				}
			}
		}
		for _, port := range []int{0, 1023} {
			if _, ok := m.Inside(outs[0], port); ok {
				t.Fatal("a port below 1024 has an owner")
			}
		}
	}
	// the example in the documentation
	m, err := newDetMap(DetNAT{Prefix: "100.64.0.0/20"}, slices.Collect(func(y func(netip.Addr) bool) {
		for i := range 64 {
			if !y(u32Addr(0xcb007140 + uint32(i))) {
				return
			}
		}
	}))
	if err != nil || m.Ratio != 64 || m.Size != 1008 {
		t.Fatalf("%v %+v", err, m)
	}
	if a, lo, hi, _ := m.Outside(ip("100.64.1.7")); a != ip("203.0.113.68") || lo != 8080 || hi != 9087 {
		t.Errorf("%s %d-%d", a, lo, hi)
	}
}

// ---------------------------------------------------------------- the engine

// fakeCGN is the kernel: the table's sets, and connections made with them as the rules do.
type fakeCGN struct {
	sets   map[string]map[uint32]string
	kinds  map[string]string
	want   map[string]map[uint32]bool
	conns  map[uint32]CTEntry
	nextID uint32
	loads  []string
	refuse bool
}

func newFakeCGN() *fakeCGN {
	return &fakeCGN{sets: map[string]map[uint32]string{}, kinds: map[string]string{}, want: map[string]map[uint32]bool{}, conns: map[uint32]CTEntry{}}
}

func (f *fakeCGN) objects() ([]nftObject, error) {
	if f.loads == nil {
		return nil, nil
	}
	out := []nftObject{}
	for n, k := range f.kinds {
		out = append(out, nftObject{Kind: k, Family: "ip", Table: cgnTable, Name: n})
	}
	return out, nil
}

var fakeCGNDecl = regexp.MustCompile(`(?m)^  (map|set) (\w+) \{`)

func (f *fakeCGN) load(s string) error {
	f.loads = append(f.loads, s)
	for _, m := range fakeCGNDecl.FindAllStringSubmatch(s, -1) {
		f.kinds[m[2]] = m[1]
		f.sets[m[2]] = map[uint32]string{}
	}
	if strings.Contains(s, "delete table") {
		*f = *newFakeCGN()
	}
	return nil
}

func (f *fakeCGN) elements(ops []nftSetOp) error {
	if f.refuse {
		return fmt.Errorf("refused")
	}
	for _, op := range ops {
		m := f.sets[op.Set]
		if m == nil {
			return fmt.Errorf("no set %s", op.Set)
		}
		if op.Flush {
			clear(m)
		}
		for _, k := range op.DelKeys {
			ip := binary.BigEndian.Uint32(k.Key)
			if _, ok := m[ip]; !ok {
				return fmt.Errorf("%s: %s is not there", op.Set, u32Addr(ip))
			}
			delete(m, ip)
		}
		for _, k := range op.AddKeys {
			ip := binary.BigEndian.Uint32(k.Key)
			if _, ok := m[ip]; ok {
				return fmt.Errorf("%s: %s is there", op.Set, u32Addr(ip))
			}
			m[ip] = string(k.Data)
		}
		if len(op.Add) > 0 {
			m[0] = "all"
		}
		if len(op.Del) > 0 {
			delete(m, 0)
		}
	}
	return nil
}

func (f *fakeCGN) asking(set string) ([]uint32, error) {
	var out []uint32
	for ip := range f.want[set] {
		out = append(out, ip)
	}
	slices.Sort(out)
	delete(f.want, set)
	return out, nil
}

func (f *fakeCGN) dump() ([]CTEntry, error) {
	var out []CTEntry
	for _, e := range f.conns {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b CTEntry) int { return int(a.ID) - int(b.ID) })
	return out, nil
}

// connect is a new connection of an inside host; nil when its packet is dropped.
func (f *fakeCGN) connect(r *rand.Rand, v *cgnView, blocks bool, in netip.Addr, proto int) *CTEntry {
	d, ok := f.sets[v.mapName(blocks)][addrToU32(in)]
	if !ok {
		if w := "w_" + v.ID; v.Det == nil {
			if f.want[w] == nil {
				f.want[w] = map[uint32]bool{}
			}
			f.want[w][addrToU32(in)] = true
		}
		return nil
	}
	g := netip.AddrFrom4([4]byte([]byte(d[:4])))
	lo, hi := 1024, 65535
	if blocks {
		lo, hi = int(binary.BigEndian.Uint16([]byte(d[4:]))), int(binary.BigEndian.Uint16([]byte(d[12:])))
	}
	for range 50 {
		port := uint16(lo + r.Intn(hi-lo+1))
		if !slices.ContainsFunc(f.all(), func(e CTEntry) bool { return e.ProtoNum == proto && e.Reply.Dst == g && e.Reply.DPort == port }) {
			f.nextID++
			e := CTEntry{ID: f.nextID, Family: "ipv4", ProtoNum: proto, Proto: ctProtoName(proto), Zone: v.Zone, Status: ipsSrcNAT,
				Original: CTTuple{Src: in, Dst: ip("192.0.2.80"), SPort: uint16(1024 + r.Intn(60000)), DPort: 443},
				Reply:    CTTuple{Src: ip("192.0.2.80"), Dst: g, SPort: 443, DPort: port}}
			f.conns[e.ID] = e
			return &e
		}
	}
	return nil // no port left
}

func (f *fakeCGN) all() []CTEntry { es, _ := f.dump(); return es }

type cgnRig struct {
	t    *testing.T
	g    *cgnEngine
	k    *fakeCGN
	now  time.Time
	plan *cgnPlan
}

func newCGNRig(t *testing.T, text string) *cgnRig {
	t.Helper()
	old := cgnStateFile
	cgnStateFile = filepath.Join(t.TempDir(), "cgnat.json")
	t.Cleanup(func() { cgnStateFile = old })
	x := &cgnRig{t: t, k: newFakeCGN(), now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	x.restart()
	x.configure(text)
	return x
}

// restart is a new process on the same kernel.
func (x *cgnRig) restart() {
	x.g = newCGNEngine(x.k)
	x.g.now = func() time.Time { return x.now }
}

func (x *cgnRig) configure(text string) {
	x.t.Helper()
	x.plan = mustPlan(x.t, text)
	if err := x.g.configure(x.plan); err != nil {
		x.t.Fatal(err)
	}
}

// log is what was logged since the last call.
func (x *cgnRig) log() []cgnEvent {
	var out []cgnEvent
	for {
		select {
		case it := <-x.g.logger.queue:
			out = append(out, it.e)
		default:
			return out
		}
	}
}

func (x *cgnRig) open(r *rand.Rand, in string, proto int) *CTEntry {
	v := &x.plan.Views[0]
	p := x.g.pools[v.Pool]
	e := x.k.connect(r, v, p == nil || p.per > 0, ip(in), proto)
	if e == nil {
		x.g.serve()
		if e = x.k.connect(r, v, p == nil || p.per > 0, ip(in), proto); e == nil {
			return nil
		}
	}
	x.g.mu.Lock()
	x.g.event(e, false, x.now)
	x.g.flush(x.now)
	x.g.mu.Unlock()
	return e
}

func (x *cgnRig) end(e *CTEntry) {
	delete(x.k.conns, e.ID)
	x.g.mu.Lock()
	x.g.event(e, true, x.now)
	x.g.flush(x.now)
	x.g.mu.Unlock()
}

// check compares the allocator's books with each other and with the kernel's maps.
func (x *cgnRig) check() {
	x.t.Helper()
	g := x.g
	for name, p := range g.pools {
		subs := make([]int, len(p.nsubs))
		for k, s := range p.subs {
			subs[s.addr]++
			if s.key != k || s.conns < 0 || p.per > 0 && s.cur != nil && (s.cur.sub != s || !slices.Contains(s.blocks, s.cur)) {
				x.t.Fatalf("subscriber %v: %+v", k, s)
			}
			if len(s.blocks) > p.plan.MaxSets && p.per > 0 {
				x.t.Fatalf("subscriber %v has %d blocks", k, len(s.blocks))
			}
		}
		for a := range p.blocks {
			free := 0
			for i := range p.blocks[a] {
				b := &p.blocks[a][i]
				if b.available() {
					free++
				}
				var n [3]int32
				for port := range b.ports {
					n[port>>16]++
				}
				if n != b.distinct || b.conns < 0 {
					x.t.Fatalf("block %d of %s: %v ports, counted %v; %d connections", i, p.plan.Addrs[a], n, b.distinct, b.conns)
				}
			}
			if free != p.free[a] && p.per > 0 || subs[a] != p.nsubs[a] {
				x.t.Fatalf("pool %s address %d: %d free, counted %d; %d subscribers, counted %d", name, a, free, p.free[a], subs[a], p.nsubs[a])
			}
		}
		for i := range x.plan.Views {
			v := &x.plan.Views[i]
			if v.Pool != name || v.Det != nil {
				continue
			}
			m := x.k.sets[v.mapName(p.per > 0)]
			n := 0
			for k, s := range p.subs {
				if k.zone != v.Zone {
					continue
				}
				if d := p.value(s); d != nil {
					if n++; m[k.ip] != string(d) {
						x.t.Fatalf("the kernel has %x for %s, want %x", m[k.ip], k.addr(), d)
					}
				}
			}
			if n != len(m) {
				x.t.Fatalf("the kernel has %d subscribers, want %d", len(m), n)
			}
		}
	}
}

func TestCGNPairingAndBlocks(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn)
	addr := map[string]netip.Addr{}
	for i := range 120 { // 4 addresses for 30 subscribers each
		in := fmt.Sprintf("10.0.%d.%d", i/50, 1+i%50)
		for range 3 {
			e := x.open(r, in, 6)
			if e == nil {
				t.Fatalf("subscriber %d gets no connection", i)
			}
			if a, had := addr[in]; had && a != e.Reply.Dst {
				t.Fatalf("%s leaves from %s and %s", in, a, e.Reply.Dst)
			}
			addr[in] = e.Reply.Dst
		}
	}
	x.check()
	for a, n := range x.g.pools["SUBS"].nsubs {
		if n != 30 {
			t.Errorf("address %d has %d subscribers", a, n)
		}
	}
	if n := len(x.log()); n != 120 {
		t.Errorf("%d log records for 120 subscribers and 360 connections", n)
	}
	if e := x.open(r, "10.0.9.9", 6); e != nil {
		t.Error("a subscriber above the limit of the addresses")
	}
	if l := x.log(); len(l) != 1 || l[0].Kind != "addresses-exhausted" {
		t.Errorf("%+v", l)
	}
}

// A subscriber that opens many connections gets a second block, then no more.
func TestCGNGrowthAndQuota(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn)
	var es []*CTEntry
	refused := 0
	for range 200 {
		if e := x.open(r, "10.0.0.7", 17); e != nil {
			es = append(es, e)
		} else {
			refused++
		}
	}
	x.check()
	if len(es) < 100 || len(es) > 128 || refused == 0 {
		t.Errorf("%d connections with two blocks of 64", len(es))
	}
	// TCP has the same ports of its own
	if x.open(r, "10.0.0.7", 6) == nil {
		t.Error("no TCP connection although only UDP ports are used")
	}
	kinds := map[string]int{}
	for _, e := range x.log() {
		kinds[e.Kind]++
	}
	if kinds["block"] != 2 || kinds["quota"] != 1 {
		t.Errorf("%v", kinds)
	}
	for _, e := range es {
		x.end(e)
	}
	x.check()
	x.now = x.now.Add(cgnHold + time.Second)
	x.g.tick()
	x.check()
	if s := x.g.pools["SUBS"].subs; len(s) != 1 || len(s[cgnKey{0, addrToU32(ip("10.0.0.7"))}].blocks) != 1 {
		t.Errorf("only the block of the TCP connection stays: %+v", s)
	}
}

// The purpose of the log: whoever had an address and port at a time is found from it.
func TestCGNLogFindsEverySubscriber(t *testing.T) {
	r := rand.New(rand.NewSource(int64(envInt("LAB_SEED", 1))))
	x := newCGNRig(t, cgnOn)
	type use struct {
		e    *CTEntry
		at   time.Time
		done bool
	}
	var uses []*use
	owner := map[string]netip.Addr{} // "addr first-last" -> subscriber, as the log says
	var known []cgnEvent
	restarts := 0
	for n := range 6000 {
		x.now = x.now.Add(time.Duration(r.Intn(4000)) * time.Millisecond)
		switch k := r.Intn(100); {
		case k < 55:
			if e := x.open(r, fmt.Sprintf("10.0.0.%d", 1+r.Intn(150)), []int{6, 17}[r.Intn(2)]); e != nil {
				uses = append(uses, &use{e: e, at: x.now})
			}
		case k < 98:
			if len(uses) > 0 {
				if u := uses[r.Intn(len(uses))]; !u.done {
					u.done = true
					x.end(u.e)
				}
			}
		case k == 98:
			x.g.tick()
		case n%7 == 0:
			known = append(known, x.log()...)
			x.g.save()
			x.restart()
			x.configure(cgnOn)
			restarts++
		}
		if n%50 == 0 {
			x.check()
		}
		known = append(known, x.log()...)
		for ; len(known) > 0; known = known[1:] {
			e := known[0]
			key := fmt.Sprintf("%s %d-%d", e.Global, e.Lo, e.Hi)
			switch e.Kind {
			case "block":
				if o, had := owner[key]; had {
					t.Fatalf("%s is given to %s while %s has it", key, e.Inside, o)
				}
				owner[key] = e.Inside
			case "block-free":
				if owner[key] != e.Inside {
					t.Fatalf("%s released by %s, it was %s's", key, e.Inside, owner[key])
				}
				delete(owner, key)
			}
		}
		for _, e := range x.k.conns {
			lo := cgnFirstPort + (int(e.Reply.DPort)-cgnFirstPort)/64*64
			if o := owner[fmt.Sprintf("%s %d-%d", e.Reply.Dst, lo, lo+63)]; o != e.Original.Src {
				t.Fatalf("step %d: %s:%d is used by %s, the log says %s", n, e.Reply.Dst, e.Reply.DPort, e.Original.Src, o)
			}
		}
	}
	if restarts == 0 {
		t.Error("no restart was tried")
	}
	t.Logf("%d connections, %d restarts, %d log records", len(uses), restarts, x.g.logger.written)
}

// Events that were lost are found by comparing with the connection table.
func TestCGNResync(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn)
	a := x.open(r, "10.0.0.1", 6)
	delete(x.k.conns, a.ID) // ended without an event
	b := x.k.connect(r, &x.plan.Views[0], true, ip("10.0.0.1"), 6)
	x.g.resync()
	x.check()
	if len(x.g.conns) != 1 || x.g.lost != 1 {
		t.Errorf("%d connections, %d lost", len(x.g.conns), x.g.lost)
	}
	x.end(b)
	if len(x.g.conns) != 0 {
		t.Error("the connection of the listing is not forgotten")
	}
}

// After a crash without a saved state, the running connections give their owners the blocks.
func TestCGNAdoptsRunningConnections(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn)
	e := x.open(r, "10.0.0.1", 6)
	x.log()
	x.restart()
	x.configure(cgnOn)
	x.check()
	s := x.g.pools["SUBS"].subs[cgnKey{0, addrToU32(ip("10.0.0.1"))}]
	if s == nil || s.cur == nil || x.g.pools["SUBS"].plan.Addrs[s.addr] != e.Reply.Dst {
		t.Fatalf("%+v", s)
	}
	if l := x.log(); len(l) != 1 || l[0].Kind != "block" || l[0].Inside != ip("10.0.0.1") {
		t.Errorf("%+v", l)
	}
}

// Another block size: the running connections keep their ports from everybody else.
func TestCGNChangeOfBlockSize(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn)
	var es []*CTEntry
	for i := range 60 {
		es = append(es, x.open(r, fmt.Sprintf("10.0.0.%d", 1+i), 6))
	}
	x.configure(strings.Replace(cgnOn, "set-size 64", "set-size 256", 1))
	x.check()
	user := map[string]netip.Addr{}
	for _, e := range es {
		user[fmt.Sprint(e.Reply.Dst, e.Reply.DPort)] = e.Original.Src
	}
	p := x.g.pools["SUBS"]
	for a := range p.blocks {
		for i := range p.blocks[a] {
			b := &p.blocks[a][i]
			if b.sub == nil {
				continue
			}
			lo, hi := p.ports(b)
			for port := lo; port <= hi; port++ {
				if u, used := user[fmt.Sprint(p.plan.Addrs[a], port)]; used && u != b.sub.key.addr() {
					t.Fatalf("%s got %s port %d, which %s uses", b.sub.key.addr(), p.plan.Addrs[a], port, u)
				}
			}
		}
	}
	for _, e := range es {
		x.end(e)
	}
	x.now = x.now.Add(cgnHold + time.Second)
	x.g.tick()
	x.check()
	for a, n := range p.free {
		if n != p.per {
			t.Errorf("address %d: %d of %d blocks free after all ended", a, n, p.per)
		}
	}
	// and back to no configuration: the table goes
	x.configure(cgnBase)
	if objs, _ := x.k.objects(); objs != nil {
		t.Errorf("left in the kernel: %+v", objs)
	}
}

// A block does not change hands before the kernel has forgotten its mappings.
func TestCGNHoldsIdleBlocks(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn)
	x.end(x.open(r, "10.0.0.1", 17))
	x.now = x.now.Add(cgnMapTimeout)
	x.g.tick()
	if len(x.g.pools["SUBS"].subs) != 1 {
		t.Fatal("released before the endpoint-independent mapping ended")
	}
	first := x.k.sets["m_"+x.plan.Views[0].ID][addrToU32(ip("10.0.0.1"))]
	x.now = x.now.Add(time.Minute)
	x.g.tick()
	x.check()
	if len(x.g.pools["SUBS"].subs) != 0 || len(x.k.sets["m_"+x.plan.Views[0].ID]) != 0 {
		t.Fatal("not released")
	}
	// it comes back to the same address
	x.open(r, "10.0.0.2", 17)
	if e := x.open(r, "10.0.0.1", 17); e == nil || e.Reply.Dst != netip.AddrFrom4([4]byte([]byte(first[:4]))) {
		t.Errorf("another address after a pause: %+v", e)
	}
}

func TestCGNPairingWithoutBlocks(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnBase+"ip nat settings mode cgn\nip nat settings pap limit 30\nip nat log translations syslog\n")
	for i := range 20 {
		if x.open(r, fmt.Sprintf("10.0.0.%d", 1+i%10), 6) == nil {
			t.Fatal("no connection")
		}
	}
	x.check()
	kinds := map[string]int{}
	for _, e := range x.log() {
		kinds[e.Kind]++
	}
	if kinds["pair"] != 10 || kinds["session"] != 20 {
		t.Errorf("%v", kinds) // without blocks each connection has to be logged
	}
}

func TestCGNVRFLimit(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, strings.Replace(natVRFConfig, "access-list 1 ", "ip nat pool P 198.51.100.1 198.51.100.2 prefix-length 24\nip nat inside source list 3 pool P vrf red overload\naccess-list 3 permit any\naccess-list 1 ", 1)+
		"ip nat settings mode cgn\nip nat settings pap bpa\nip nat translation max-entries vrf red 3\n")
	set := fmt.Sprintf("full_%d", x.plan.ZoneLimits[0].Zone)
	var last *CTEntry
	for i := range 3 {
		if len(x.k.sets[set]) != 0 {
			t.Fatalf("full with %d connections", i)
		}
		last = x.open(r, "10.1.0.9", 6)
	}
	if len(x.k.sets[set]) != 1 {
		t.Fatal("not full with 3 connections")
	}
	for vrf, n := range map[string]int{"red": 1, "blue": 0, "default": 0, "": 1} {
		if bs := x.g.portBlocks(netip.Addr{}, netip.Addr{}, 0, vrf); len(bs) != n || n == 1 && bs[0].VRF != "red" {
			t.Errorf("port blocks of VRF %q: %+v", vrf, bs)
		}
	}
	x.end(last)
	if len(x.k.sets[set]) != 0 {
		t.Error("still full")
	}
}

func TestCGNDeterministicEngine(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, natInterfaces+"ip nat pool D 198.51.100.1 198.51.100.4 prefix-length 24\nip nat inside source deterministic 10.0.0.0/24 pool D\nip nat log translations syslog\n")
	v := &x.plan.Views[0]
	if n := len(x.k.sets["m_"+v.ID]); n != 256 {
		t.Fatalf("%d hosts in the map", n)
	}
	e := x.open(r, "10.0.0.77", 6)
	if h, ok := v.Det.Inside(e.Reply.Dst, int(e.Reply.DPort)); !ok || h != ip("10.0.0.77") {
		t.Errorf("%+v is %s's", e.Reply, h)
	}
	if l := x.log(); len(l) != 0 {
		t.Errorf("deterministic NAT logs %+v", l)
	}
	// an unrelated change does not write the map again
	n := len(x.k.loads)
	delete(x.k.sets["m_"+v.ID], addrToU32(ip("10.0.0.1")))
	x.configure(natInterfaces + "ip nat pool D 198.51.100.1 198.51.100.4 prefix-length 24\nip nat inside source deterministic 10.0.0.0/24 pool D\n")
	if len(x.k.sets["m_"+v.ID]) != 255 || len(x.k.loads) == n {
		t.Error("the map was filled again")
	}
	in, port := x.g.portBlocks(ip("10.0.0.77"), netip.Addr{}, 0, ""), x.g.portBlocks(netip.Addr{}, e.Reply.Dst, int(e.Reply.DPort), "")
	if len(in) != 1 || !reflect.DeepEqual(in, port) {
		t.Errorf("both ways: %+v, %+v", in, port)
	}
	if all := x.g.portBlocks(netip.Addr{}, e.Reply.Dst, 0, ""); len(all) != 64 {
		t.Errorf("%d hosts on the address", len(all))
	}
}

// The interface for a port mapping protocol: a port reserved in the subscriber's block.
func TestCGNReservePort(t *testing.T) {
	x := newCGNRig(t, cgnOn)
	p, k := x.g.pools["SUBS"], cgnKey{0, addrToU32(ip("10.0.0.1"))}
	g, ok := p.reservePort(k, 6, 0, x.now)
	if !ok || p.plan.Addrs[p.subs[k].addr] != g.Addr() {
		t.Fatalf("%v %v", g, ok)
	}
	if h, ok := p.reservePort(k, 6, g.Port(), x.now); !ok || h == g {
		t.Errorf("the port is given twice: %v %v", h, ok)
	}
	p.expire(x.now.Add(time.Hour), cgnHold)
	if len(p.subs) != 1 {
		t.Error("a block with a reserved port was released")
	}
	x.g.flush(x.now)
	x.check()
	p.releasePort(g, 6, x.now)
	if h, ok := p.reservePort(k, 6, g.Port(), x.now); !ok || h != g {
		t.Errorf("the wanted port is free, got %v", h)
	}
	for _, b := range p.subs[k].blocks {
		for b.pins > 0 {
			for port := range b.ports {
				p.releasePort(netip.AddrPortFrom(g.Addr(), uint16(port)), 6, x.now)
			}
		}
	}
	p.expire(x.now.Add(time.Hour), cgnHold)
	if len(p.subs) != 0 {
		t.Error("the block stays")
	}
}

func TestCGNKeepsStaticPortsFree(t *testing.T) {
	x := newCGNRig(t, cgnOn+"ip nat inside source static tcp 10.0.0.9 80 198.51.100.1 1100\nip nat inside source static 10.0.0.8 198.51.100.2\n")
	p := x.g.pools["SUBS"]
	if b := p.blockAt(0, 1100); !b.reserved || p.blockAt(0, 1200).reserved || p.free[1] != 0 {
		t.Errorf("reserved ports are free: %+v", b)
	}
	r := rand.New(rand.NewSource(1))
	for i := range 60 {
		if e := x.open(r, fmt.Sprintf("10.0.1.%d", i+1), 6); e == nil || e.Reply.Dst == ip("198.51.100.2") {
			t.Fatalf("%+v uses the address of a static translation", e)
		}
	}
	x.check()
}

// When the kernel refuses a change the maps are written from nothing.
func TestCGNRefusedChange(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn)
	x.k.refuse = true
	if x.open(r, "10.0.0.1", 6) != nil {
		t.Fatal("translated without a map")
	}
	if x.g.kernelErr == "" {
		t.Error("the failure is not shown")
	}
	x.k.refuse = false
	x.g.tick()
	x.check()
	if x.g.kernelErr != "" || x.open(r, "10.0.0.1", 6) == nil {
		t.Error("not repaired")
	}
}

// ---------------------------------------------------------------- log and state

type cgnPipe struct {
	net.Conn
	got *[][]byte
}

func (p cgnPipe) Write(b []byte) (int, error) {
	*p.got = append(*p.got, slices.Clone(b))
	return len(b), nil
}
func (p cgnPipe) Close() error { return nil }

func TestCGNExport(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, proto := range []string{"netflow-v9", "ipfix"} {
		var got [][]byte
		l := newCGNLogger()
		l.dial = func(e FlowExporter) (net.Conn, error) { return cgnPipe{got: &got}, nil }
		cfg := &cgnLogConfig{exports: []CGNExport{{Protocol: proto, Destination: "192.0.2.9", Port: 2055}}}
		l.cfg = cfg
		block := cgnEvent{Kind: "block", Time: now, Zone: 7, Inside: ip("10.0.0.1"), Global: ip("198.51.100.1"), Lo: 1024, Hi: 1535}
		sess := cgnEvent{Kind: "session-end", Time: now, Proto: 6, Inside: ip("10.0.0.2"), InPort: 4000, Global: ip("198.51.100.2"), GPort: 5000, Outside: netip.MustParseAddrPort("192.0.2.80:443")}
		for range 100 {
			l.write(cgnLogItem{block, cfg})
			l.write(cgnLogItem{sess, cfg})
		}
		l.send(now)
		var c flowCollector
		n := map[byte]int{}
		for _, b := range got {
			if len(b) > flowMTU {
				t.Errorf("%s: a packet of %d bytes", proto, len(b))
			}
			d, err := c.decode(b)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range d.Records {
				ev := r[230][0]
				if n[ev]++; n[ev] > 1 {
					continue
				}
				be := binary.BigEndian
				if be.Uint64(r[323]) != uint64(now.UnixMilli()) {
					t.Error("time")
				}
				switch ev {
				case 16:
					if be.Uint32(r[234]) != 7 || netip.AddrFrom4([4]byte(r[8])) != block.Inside || netip.AddrFrom4([4]byte(r[225])) != block.Global ||
						be.Uint16(r[361]) != 1024 || be.Uint16(r[362]) != 1535 || be.Uint16(r[363]) != 1 || be.Uint16(r[364]) != 512 {
						t.Errorf("%v", r)
					}
				case 5:
					if r[4][0] != 6 || be.Uint16(r[7]) != 4000 || be.Uint16(r[227]) != 5000 || netip.AddrFrom4([4]byte(r[12])) != ip("192.0.2.80") || be.Uint16(r[11]) != 443 {
						t.Errorf("%v", r)
					}
				}
			}
		}
		if n[16] != 100 || n[5] != 100 {
			t.Errorf("%s: %v", proto, n)
		}
	}
}

func TestCGNLogText(t *testing.T) {
	e := cgnEvent{Kind: "block", Inside: ip("10.0.0.1"), Global: ip("198.51.100.1"), Lo: 1024, Hi: 1535, Pool: "P"}
	msg, args := e.text("red")
	if got := fmt.Sprint(msg, args); got != "cgnat: port block allocated[inside 10.0.0.1 vrf red global 198.51.100.1 ports 1024-1535 pool P]" {
		t.Error(got)
	}
	e = cgnEvent{Kind: "session", Proto: 17, Inside: ip("10.0.0.1"), InPort: 5, Global: ip("198.51.100.1"), GPort: 6, Outside: netip.MustParseAddrPort("192.0.2.1:53")}
	msg, args = e.text("")
	if got := fmt.Sprint(msg, args); got != "nat: translation created[protocol udp inside 10.0.0.1:5 global 198.51.100.1:6 outside 192.0.2.1:53]" {
		t.Error(got)
	}
}

func TestCGNStateFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "s.json")
	good := cgnState{Subscribers: []cgnSavedOwner{{Pool: "P", Inside: ip("10.0.0.1"), Address: ip("198.51.100.1"),
		Blocks: []cgnSavedBlock{{ip("198.51.100.1"), 1024, 64, time.Now(), true}}}}}
	data, _ := json.Marshal(good)
	r := rand.New(rand.NewSource(1))
	for range 3000 {
		if err := os.WriteFile(file, mutate(r, data), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := loadCGNState(file)
		if err != nil {
			continue
		}
		p := newCGNPool(cgnPoolPlan{Name: "P", Addrs: []netip.Addr{ip("198.51.100.1")}, Size: 64, Limit: 30, MaxSets: 4}, func(cgnEvent) {})
		for _, s := range st.Subscribers {
			p.restore(cgnKey{0, addrToU32(s.Inside)}, s.Address, s.Blocks, time.Now())
		}
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := loadCGNState(file); err != nil || len(st.Subscribers) != 1 {
		t.Errorf("%v %+v", err, st)
	}
}

// ---------------------------------------------------------------- commands

func TestCGNShow(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	x := newCGNRig(t, cgnOn+"ip nat pool D 203.0.113.65 203.0.113.68 prefix-length 24\nip nat inside source deterministic 10.9.0.0/24 pool D\nip nat log translations syslog\nip nat log translations flow-export v9 udp destination 192.0.2.9 2055\n")
	slices.SortFunc(x.plan.Views, func(a, b cgnView) int { return strings.Compare(b.Pool, a.Pool) }) // SUBS first
	e := x.open(r, "10.0.0.1", 6)
	old := cgn
	cgn = x.g
	defer func() { cgn = old }()
	rt := &Router{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/nat/port-blocks", rt.apiCGNBlocks)
	mux.HandleFunc("/api/nat/cgn", func(w http.ResponseWriter, _ *http.Request) {
		st := x.g.status(map[string]uint64{"cgn x miss": 3, "cgn host-limit": 4})
		st.Limits = (&CGNConfig{AllHostMax: 9}).hostLimits()
		apiJSON(w, st)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, c, out := newFakeRouter(t)
	c.api = strings.TrimPrefix(srv.URL, "http://")
	show := func(line string) string { return cliRun(t, c, out, line) }
	wantLines(t, show("show ip nat cgn"), "Pool SUBS: 4 addresses, up to 30 subscribers on each", "  Subscribers: 1 (at most 1 on one address), 1 connections",
		"  Port blocks: 64 ports each, up to 2 per subscriber; 1 of 4032 in use", "Deterministic: ip nat inside source deterministic 10.9.0.0/24 pool D",
		"  256 hosts on 4 addresses: 64 hosts on each, 1008 ports for each host", "  all-host: 9",
		"Packets of new connections dropped: 3 without a port block, 0 of protocols without ports, 4 over a host limit, 0 over a VRF limit")
	want := regexp.MustCompile(`10\.0\.0\.1 +- +198\.51\.100\.\d +\d+-\d+ \* +SUBS +1 +1 +2026-`)
	for _, line := range []string{"show ip nat port-blocks", "show ip nat port-blocks inside 10.0.0.1", "show ip nat port-blocks vrf default",
		fmt.Sprintf("show ip nat port-blocks global %s port %d", e.Reply.Dst, e.Reply.DPort)} {
		if s := show(line); !want.MatchString(s) {
			t.Errorf("%s:\n%s", line, s)
		}
	}
	if s := show("show ip nat port-blocks global 203.0.113.66 port 2100"); !regexp.MustCompile(`10\.9\.0\.65 +- +203\.0\.113\.66 +2032-3039 +D .*deterministic`).MatchString(s) {
		t.Error(s)
	}
	if s := show("show ip nat port-blocks inside 10.0.0.2"); !strings.Contains(s, "No port blocks") {
		t.Error(s)
	}
	var p promWriter
	st := x.g.status(nil)
	st.metrics(&p)
	if !strings.Contains(p.b.String(), `bgprouter_cgnat_port_blocks_used{pool="SUBS"} 1`) {
		t.Error(p.b.String())
	}
}

func TestCGNUnitFollowsTheConfiguration(t *testing.T) {
	a, _ := parseIOS(cgnBase)
	b, _ := parseIOS(cgnOn)
	c, _ := parseIOS(cgnOn + "interface eth0\n description x\n")
	if reflect.DeepEqual(cgnUnitSpec(a), cgnUnitSpec(b)) || !reflect.DeepEqual(cgnUnitSpec(b), cgnUnitSpec(c)) {
		t.Error("the unit's spec does not follow its lines only")
	}
}

// nftKeysSeed is the listing of a set with two addresses.
func nftKeysSeed() []byte {
	var elems []byte
	for _, a := range []uint32{0x0a000001, 0x0a000002} {
		elems = nftElem(elems, ip4Key(a), nil, false)
	}
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(elems)))
	b = binary.NativeEndian.AppendUint16(b, nftaElemListElements|nlaNested)
	return append(b, elems...)
}

func TestParseNftKeys(t *testing.T) {
	got := parseNftKeys(nftKeysSeed())
	if len(got) != 2 || !slices.Equal(got[0], []byte{10, 0, 0, 1}) || !slices.Equal(got[1], []byte{10, 0, 0, 2}) {
		t.Errorf("%v", got)
	}
}

type brokenCGN struct{ *fakeCGN }

func (brokenCGN) objects() ([]nftObject, error) { return nil, errors.New("no answer") }

// Looking for what an earlier run left must not keep a router without carrier-grade NAT from
// starting; one that needs it is told.
func TestCGNUnusedNeverStopsTheStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	old := cgnStateFile
	cgnStateFile = filepath.Join(dir, "state")
	defer func() { cgnStateFile = old }()
	g := newCGNEngine(brokenCGN{newFakeCGN()})
	if err := g.apply(&cgnPlan{}, nil); err != nil {
		t.Errorf("without a configuration: %v", err)
	}
	if err := g.apply(&cgnPlan{Rules: "x"}, nil); err == nil {
		t.Error("a table that cannot be read is no error although it is needed")
	}
}
