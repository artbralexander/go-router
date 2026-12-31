package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const srv6TestConf = `hostname r1
!
vrf definition red
 rd 65000:1
 route-target export 65000:1
 route-target import 65000:1
!
interface Loopback0
 ipv6 address 2001:db8:ffff::1/128
!
interface eth0
 ipv6 address 2001:db8:12::1/64
 segment-routing srv6
!
interface eth1
 vrf forwarding red
 ip address 10.1.0.1/24
!
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::1
 locators
  locator MAIN
   prefix fc00:0:1::/48
  locator MICRO
   format usid-f3216
   prefix fcbb:bb00:1::/48
!
router bgp 65000
 bgp router-id 1.1.1.1
 neighbor 2001:db8:ffff::2 remote-as 65000
 address-family vpnv4
  neighbor 2001:db8:ffff::2 activate
  neighbor 2001:db8:ffff::2 encapsulation-type srv6
 address-family ipv4 vrf red
  segment-routing srv6 locator MAIN
  segment-routing srv6 alloc mode per-vrf
 address-family ipv6 vrf red
  segment-routing srv6 locator MAIN
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing srv6 locator MAIN
`

func srv6Conf(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSRv6ConfigRoundTrip(t *testing.T) {
	c := srv6Conf(t, srv6TestConf)
	if c.SRv6 == nil || c.SRv6.Source != "2001:db8:ffff::1" || len(c.srv6Locators()) != 2 {
		t.Fatalf("%+v", c.SRv6)
	}
	m := c.srv6Locators()[1]
	if !m.USID || m.Block != 32 || m.Node != 16 || m.Func != 16 {
		t.Errorf("micro-SID locator %+v", m)
	}
	if d := c.srv6Domain(); !slices.Equal(d, []string{"eth0"}) {
		t.Errorf("domain %v", d)
	}
	if !c.BGP.Neighbors[0].srv6VPN(famVPNv4) || c.BGP.Neighbors[0].srv6VPN(famVPNv6) {
		t.Error("encapsulation-type is per address family")
	}
	if v := c.VRFs[0].BGP.SRv6; v["ipv4"].Locator != "MAIN" || !v["ipv4"].PerVRF || v["ipv6"].Locator != "MAIN" {
		t.Errorf("vrf %+v", v)
	}
	if !slices.Equal(c.ISIS.SRv6Locators, []string{"MAIN"}) {
		t.Errorf("isis %v", c.ISIS.SRv6Locators)
	}
	out := renderIOS(c)
	again := srv6Conf(t, out)
	if a, b := marshal(c), marshal(again); a != b {
		t.Errorf("round trip:\n%s\n%s\n%s", a, b, out)
	}
	if renderIOS(again) != out {
		t.Error("rendering is not stable")
	}
	for _, l := range []string{"segment-routing srv6", " encapsulation source-address 2001:db8:ffff::1", "   prefix fc00:0:1::/48", "   format usid-f3216",
		"  neighbor 2001:db8:ffff::2 encapsulation-type srv6", " segment-routing srv6 locator MAIN"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("not rendered: %q in\n%s", l, out)
		}
	}
}

func TestSRv6OffByDefault(t *testing.T) {
	c := srv6Conf(t, "router-id 1.1.1.1\nhostname r1\ninterface eth0\n ip address 10.0.0.1/24\n")
	if c.SRv6 != nil || srv6Spec(c) != nil || strings.Contains(renderIOS(c), "segment-routing") {
		t.Error("SRv6 without being configured")
	}
	r := &Router{}
	if u := r.srv6Unit(nil); u.spec(c) != nil {
		t.Error("the unit runs")
	}
}

func TestSRv6ConfigErrors(t *testing.T) {
	loc := func(l ...string) string {
		return "segment-routing srv6\n locators\n  locator A\n   " + strings.Join(l, "\n   ") + "\n"
	}
	for text, want := range map[string]string{
		loc("prefix 2001:db8:1::1/48"):                                     "beyond its length",
		loc("prefix ff00::/48"):                                            "cannot be used",
		loc("prefix fc00:0:1::/120"):                                       "16-112",
		loc("prefix fc00:0:1::/64", "format usid-f3216"):                   "needs a /48",
		loc("prefix fc00:0:1:2:3:4::/96 func-bits 20"):                     "",
		loc("prefix fc00:0:1:2:3:4:5:0/112 func-bits 16"):                  "leave 8 bits",
		loc("prefix fc00::/32") + "  locator B\n   prefix fc00:0:1::/48\n": "overlap",
		loc("prefix fc00:0:1::/48 block-len 40 node-len 16"):               "add up",
		"segment-routing srv6\n encapsulation source-address ::1\n":        "not a global",
		"segment-routing srv6\n encapsulation source-address fcbb:bb00:1::1\n locators\n  locator M\n   format usid-f3216\n   prefix fcbb:bb00:1::/48\n": "inside the micro-SID",
	} {
		_, err := parseIOS("router-id 1.1.1.1\n" + text)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s\n: %v, want %q", text, err, want)
		}
	}
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","segment_routing_srv6":{"encapsulation_source":"2001:DB8::1","locators":[{"name":"A","prefix":"FC00:0:1:0::/48"}]}}`))
	if err != nil || c.SRv6.Source != "2001:db8::1" || c.SRv6.Locators[0].Prefix != "fc00:0:1::/48" {
		t.Errorf("JSON: %v %+v", err, c.SRv6)
	}
	// what refers to a locator that is not there yet is no error
	srv6Conf(t, "router-id 1.1.1.1\nsegment-routing srv6\nrouter isis\n net 49.0001.0000.0000.0001.00\n segment-routing srv6 locator LATER\n")
}

// ---------------------------------------------------------------- SIDs

func testLoc(name, prefix string, usid bool) srv6Loc {
	l := SRv6Locator{Name: name, Prefix: prefix}
	if usid {
		l.Format = srv6F3216
	}
	out, ok, err := l.settle()
	if !ok || err != nil {
		panic(fmt.Sprint(ok, err))
	}
	return out
}

func TestSRv6SIDBits(t *testing.T) {
	l := testLoc("A", "fc00:0:1::/48", false)
	if a := l.sid(0x40); a != ip("fc00:0:1:40::") || l.funcOf(a) != 0x40 {
		t.Errorf("%s", a)
	}
	if a, b := l.end(); a != ip("fc00:0:1:1::") || b != sidEnd {
		t.Errorf("End %s %d", a, b)
	}
	u := testLoc("U", "fcbb:bb00:1::/48", true)
	if a, b := u.end(); a != ip("fcbb:bb00:1::") || b != sidUN {
		t.Errorf("uN %s %d", a, b)
	}
	// function bits that do not end at a byte
	x, _, err := SRv6Locator{Name: "X", Prefix: "2001:db8:a::/52", FuncBits: 12}.settle()
	if err != nil {
		t.Fatal(err)
	}
	if a := x.sid(0xabc); a != ip("2001:db8:a:abc::") || x.funcOf(a) != 0xabc {
		t.Errorf("12 bits: %s", a)
	}
	for off := 0; off < 128; off += 7 {
		for _, n := range []int{1, 5, 16, 20, 32} {
			if off+n > 128 {
				continue
			}
			v := uint32(0xdeadbeef) & uint32(1<<n-1)
			a := sidPutBits(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), off, n, v)
			if g := sidGetBits(a, off, n); g != v {
				t.Errorf("%d+%d: %x, want %x", off, n, g, v)
			}
			if sidPutBits(a, off, n, uint32(1<<n-1)) != ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") {
				t.Errorf("%d+%d touched other bits", off, n)
			}
		}
	}
}

func TestSRv6AllocatorKeepsSIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "srv6-sids.json")
	l := testLoc("A", "fc00:0:1::/48", false)
	a := newSRv6Alloc(path)
	red, _ := a.get(l, "vrf:red")
	blue, _ := a.get(l, "vrf:blue")
	if red == blue || l.funcOf(red) < sidFuncDynamic {
		t.Fatalf("red %s blue %s", red, blue)
	}
	a.release("A", "vrf:red")
	// a function that was free goes to nobody else while there are others: packets of a
	// router that has not heard of the change must not end in another VRF
	if g, _ := a.get(l, "vrf:green"); g == red || g == blue {
		t.Errorf("green got the SID of another: %s", g)
	}
	b := newSRv6Alloc(path)
	if x, _ := b.get(l, "vrf:red"); x != red {
		t.Errorf("after a restart red is %s, was %s", x, red)
	}
	if x, _ := b.get(l, "vrf:blue"); x != blue {
		t.Errorf("after a restart blue is %s, was %s", x, blue)
	}
	// another prefix, the same functions
	if x, _ := b.get(testLoc("A", "fc00:0:9::/48", false), "vrf:red"); l.funcOf(x) != l.funcOf(red) {
		t.Errorf("moved locator: %s", x)
	}
	for _, junk := range []string{"{", `{"sids":[{"locator":"A","owner":"x","function":0},{"locator":"A","owner":"","function":70}]}`, "[]"} {
		if err := os.WriteFile(path, []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		if n := newSRv6Alloc(path).count(); n != 0 {
			t.Errorf("%s: %d entries", junk, n)
		}
	}
}

func TestSRv6AllocatorFull(t *testing.T) {
	x, _, err := SRv6Locator{Name: "S", Prefix: "fc00:0:1::/48", FuncBits: 8}.settle()
	if err != nil {
		t.Fatal(err)
	}
	a := newSRv6Alloc("")
	lo, hi := x.dynamic()
	n := int(hi - lo + 1)
	seen := map[netip.Addr]bool{}
	for i := 0; i < n; i++ {
		s, err := a.get(x, fmt.Sprint("o", i))
		if err != nil || seen[s] {
			t.Fatal(i, s, err)
		}
		seen[s] = true
	}
	if _, err := a.get(x, "more"); err == nil {
		t.Error("a function from nowhere")
	}
	first, _ := a.get(x, "o5")
	a.release("S", "o5")
	a.release("S", "o6")
	if s, err := a.get(x, "more"); err != nil || s != first {
		t.Errorf("%s %v, want the one that is free the longest, %s", s, err, first)
	}
}

// ---------------------------------------------------------------- netlink

// Vectors: "ip -6 route add ... encap seg6local ..." of iproute2, by the layout of
// include/uapi/linux/seg6_local.h.
func TestSRv6NetlinkBytes(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the vectors are little-endian")
	}
	cnt := "2800" + "0a80" + "0c000200" + "0000000000000000" + "0c000300" + "0000000000000000" + "0c000400" + "0000000000000000"
	for name, x := range map[string]struct {
		got  []byte
		want string
	}{
		"End.DT46 table 1000": {seg6LocalEncap(srv6Action{Action: seg6ActEndDT46, VRFTable: 1000}),
			"0800" + "0100" + "10000000" + "0800" + "0900" + "e8030000" + cnt},
		"End.X nh6 fe80::1": {seg6LocalEncap(srv6Action{Action: seg6ActEndX, NextHop: ip("fe80::1")}),
			"0800" + "0100" + "02000000" + "1400" + "0500" + "fe800000000000000000000000000001" + cnt},
		"End flavors next-csid lblen 32 nflen 16": {seg6LocalEncap(srv6Action{Action: seg6ActEnd, Block: 32, NodeFn: 16}),
			"0800" + "0100" + "01000000" + "1c00" + "0b80" + "0800" + "0100" + "10000000" + "0500" + "0200" + "20000000" + "0500" + "0300" + "10000000" + cnt},
		"encap ip6": {srv6EncapIP6(ip("2001:db8::1"), ip("fc00:0:2:40::"), 0),
			"0c00" + "0100" + "0000000000000000" + "1400" + "0200" + "fc000000000200400000000000000000" + "1400" + "0300" + "20010db8000000000000000000000001" + "0500" + "0400" + "40000000"},
		"encap seg6 encap.red, 2 segments": {seg6Encap(seg6ModeEncapRed, []netip.Addr{ip("fc00::1"), ip("fc00::2")}),
			"3000" + "0100" + "03000000" + "0004" + "04" + "01" + "01" + "000000" + "fc000000000000000000000000000002" + "fc000000000000000000000000000001"},
	} {
		if g := hex.EncodeToString(x.got); g != x.want {
			t.Errorf("%s\n got %s\nwant %s", name, g, x.want)
		}
	}
	m := seg6LocalMsg(rtmNewRoute, pfx("fc00:0:1:40::/128"), srv6Table, 7, srv6Action{Action: seg6ActEndDT4, VRFTable: 5})
	p, c, ok := parseSRv6Route(m)
	if !ok || p != pfx("fc00:0:1:40::/128") || c != [3]uint64{} {
		t.Errorf("parse of our own route: %v %v %v", p, c, ok)
	}
	if _, _, ok := parseSRv6Route(seg6LocalMsg(rtmNewRoute, pfx("fc00::/128"), 254, 7, srv6Action{Action: 1})); ok {
		t.Error("a route of another table")
	}
}

func TestSRv6RouteHasEncap(t *testing.T) {
	src, a, b := ip("2001:db8::1"), ip("fc00:0:2:40::"), ip("fc00:0:3:40::")
	one := routeMsg(rtmNewRoute, &Route{Prefix: pfx("10.0.0.0/24"), Ifindex: 9, SID: a, SIDSrc: src, Encap: "srv6"}, 1000)
	at := parseAttrs(one[12:])
	if string(at[rtaEncap]) != string(srv6EncapIP6(src, a, 0)) || binary.NativeEndian.Uint16(at[rtaEncapType]) != lwtunnelEncapIP6 {
		t.Errorf("%x", one)
	}
	two := routeMsg(rtmNewRoute, &Route{Prefix: pfx("10.0.0.0/24"), Ifindex: 9, SID: a, SIDSrc: src, Encap: "srv6", Alt: []PathNH{{Ifindex: 9, SID: b}}}, 1000)
	if s := string(two); !strings.Contains(s, string(srv6EncapIP6(src, a, 0))) || !strings.Contains(s, string(srv6EncapIP6(src, b, 0))) {
		t.Errorf("%x", two)
	}
}

func TestSRv6ParseRules(t *testing.T) {
	got, err := parseSRv6Rules([]byte(`[{"priority":960,"src":"all","iif":"eth0","table":"1000320"},{"priority":960,"src":"all","iif":"x","table":"main"}]`))
	if err != nil || !slices.Equal(got, []string{"eth0"}) {
		t.Errorf("%v %v", got, err)
	}
	if _, err := parseSRv6Rules([]byte("[")); err == nil {
		t.Error("no error")
	}
}

func FuzzSRv6Route(f *testing.F) {
	f.Add(seg6LocalMsg(rtmNewRoute, pfx("fc00:0:1:40::/128"), srv6Table, 7, srv6Action{Action: seg6ActEndDT4, VRFTable: 5}))
	f.Fuzz(func(_ *testing.T, b []byte) { parseSRv6Route(b) })
}

// ---------------------------------------------------------------- the border

func TestSRv6GuardScript(t *testing.T) {
	s := srv6Border{Domain: []string{"eth0"}, VRFPorts: []string{"red", "eth1"},
		SIDs: []netip.Prefix{pfx("fc00:0:1::/48"), pfx("fc00:0:1:40::/128"), pfx("fc00:0:2::/48"), pfx("fc00:0:2::/48")}}.script()
	for _, w := range []string{
		"table inet bgprouter_srv6\ndelete table inet bgprouter_srv6\ntable inet bgprouter_srv6 {",
		"elements = { fc00:0:1::/48, fc00:0:2::/48 }",
		`elements = { "eth0", "lo" }`,
		`elements = { "eth0", "eth1", "lo", "red" }`,
		`iifname != @other ip6 daddr @sids counter drop`,
		`iifname != @domain oifname @domain ip6 daddr @sids counter drop`,
		`oifname != @other ip6 daddr @sids counter drop`,
		`iifname "srv6" counter drop`,
	} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in\n%s", w, s)
		}
	}
	if s := (srv6Border{}).script(); strings.Contains(s, "elements = {  }") {
		t.Error("an empty element list is a syntax error")
	}
	// coverPrefixes against the obvious definition
	all := []netip.Prefix{pfx("fc00::/16"), pfx("fc00:1::/32"), pfx("fd00::/32"), pfx("fd00:0:1::/48"), pfx("2001:db8::/64"), pfx("2001:db8::/64")}
	out := coverPrefixes(all)
	if !slices.Equal(out, []netip.Prefix{pfx("2001:db8::/64"), pfx("fc00::/16"), pfx("fd00::/32")}) {
		t.Errorf("%v", out)
	}
}

// ---------------------------------------------------------------- the runtime

type fakeSRv6 struct {
	bigPol  int // MTU of the policies device, as TooBig got it
	guard   string
	dev     int
	strict  bool
	links   map[string]srv6Link
	routes  map[netip.Prefix]srv6Route
	rules   map[string]bool
	calls   []string
	failing map[string]error
	closed  bool
	pmtu    int
	mtu     int
	big     string
}

func newFakeSRv6() *fakeSRv6 {
	return &fakeSRv6{links: map[string]srv6Link{"eth0": {Index: 2, MTU: 1500, Up: true}, "eth1": {Index: 3, MTU: 1500, Up: true}, "red": {Index: 10, MTU: 65535, Up: true}},
		routes: map[netip.Prefix]srv6Route{}, rules: map[string]bool{}, failing: map[string]error{}}
}

func (f *fakeSRv6) note(s string) error {
	f.calls = append(f.calls, s)
	return f.failing[strings.Fields(s)[0]]
}

func (f *fakeSRv6) Guard(s string) error {
	if err := f.note("guard"); err != nil {
		return err
	}
	if f.guard = s; s == srv6GuardClear {
		f.guard = ""
	}
	return nil
}
func (f *fakeSRv6) Device(mtu int) (int, error) {
	f.dev, f.mtu = 20, mtu
	return 20, f.note("device")
}
func (f *fakeSRv6) PathMTU([]netip.Prefix) int { return f.pmtu }
func (f *fakeSRv6) TooBig(ports []string, devs map[int]int) error {
	f.big = fmt.Sprint(ports, 0, 0)
	for _, d := range slices.Sorted(maps.Keys(devs)) {
		if d == f.dev || len(devs) == 1 {
			f.big = fmt.Sprint(ports, d, devs[d])
		} else {
			f.bigPol = devs[d]
		}
	}
	return f.failing["toobig"]
}
func (f *fakeSRv6) RemoveDevice() error        { f.dev = 0; return f.note("nodevice") }
func (f *fakeSRv6) StrictMode(on bool) error   { f.strict = on; return f.note(fmt.Sprint("strict ", on)) }
func (f *fakeSRv6) Links() map[string]srv6Link { return maps.Clone(f.links) }
func (f *fakeSRv6) Close() error               { f.closed = true; return nil }
func (f *fakeSRv6) DelRoute(p netip.Prefix) error {
	delete(f.routes, p)
	return f.note("del " + p.String())
}
func (f *fakeSRv6) Routes() (map[netip.Prefix][3]uint64, error) {
	out := map[netip.Prefix][3]uint64{}
	for p := range f.routes {
		out[p] = [3]uint64{1, 2, 3}
	}
	return out, nil
}
func (f *fakeSRv6) SetRoute(r srv6Route) error {
	if err := f.note("set " + r.Dst.String()); err != nil {
		return err
	}
	f.routes[r.Dst] = r
	return nil
}
func (f *fakeSRv6) Rules() ([]string, error) { return sortedKeys(f.rules), nil }
func (f *fakeSRv6) SetRule(n string, on bool) error {
	if on && f.guard == "" {
		return errors.New("a rule without the guard")
	}
	if delete(f.rules, n); on {
		f.rules[n] = true
	}
	return f.note(fmt.Sprint("rule ", n, " ", on))
}

func srv6TestWant() srv6Want {
	return srv6Want{Locators: []srv6Loc{testLoc("A", "fc00:0:1::/48", false), testLoc("U", "fcbb:bb00:1::/48", true)},
		Source: ip("2001:db8:ffff::1"), Domain: []string{"eth0"}, VRFPorts: []string{"eth1", "red"},
		VRFs: []srv6VRFWant{{Name: "red", Table: 1000001, IP4: "A", IP6: "A"}}}
}

func testSRv6(t *testing.T, w srv6Want) (*srv6Node, *fakeSRv6) {
	f := newFakeSRv6()
	s := newSRv6(f, newSRv6Alloc(""))
	s.log = discardLogger()
	s.configure(w)
	s.sync()
	return s, f
}

func TestSRv6Runtime(t *testing.T) {
	s, f := testSRv6(t, srv6TestWant())
	st := s.state()
	if !st.Ready || len(st.Problems) != 0 {
		t.Fatalf("%+v", st)
	}
	if f.calls[0] != "guard" {
		t.Errorf("the border comes first: %v", f.calls)
	}
	if last := f.calls[len(f.calls)-1]; last != "rule eth0 true" {
		t.Errorf("the way in is opened last: %v", f.calls)
	}
	svc, ok := st.service("red", false)
	if v6, _ := st.service("red", true); !ok || svc != v6 || svc.Behavior != sidEndDT46 || svc.SID != ip("fc00:0:1:40::") {
		t.Fatalf("service %+v %v", svc, ok)
	}
	if r := f.routes[netip.PrefixFrom(svc.SID, 128)]; r.Oif != 10 || r.Act != (srv6Action{Action: seg6ActEndDT46, VRFTable: 1000001}) {
		t.Errorf("DT46 route %+v", r)
	}
	if r := f.routes[pfx("fc00:0:1:1::/128")]; r.Act.Action != seg6ActEnd || r.Oif != 20 {
		t.Errorf("End route %+v", r)
	}
	if r := f.routes[pfx("fcbb:bb00:1::/48")]; r.Act != (srv6Action{Action: seg6ActEnd, Block: 32, NodeFn: 16}) {
		t.Errorf("uN route %+v", r)
	}
	if !f.strict || !f.rules["eth0"] || len(f.rules) != 1 {
		t.Errorf("strict %v rules %v", f.strict, f.rules)
	}
	if !slices.Contains(st.Border, pfx("fcbb:bb00::/32")) || !slices.Contains(st.Border, pfx("fc00:0:1::/48")) {
		t.Errorf("border %v", st.Border)
	}

	// nothing changes: nothing is written
	f.calls = nil
	s.sync()
	if len(f.calls) != 1 || f.calls[0] != "device" {
		t.Errorf("a second pass did %v", f.calls)
	}

	// the kernel lost the SID with its device; the VRF is made again with another index
	delete(f.routes, netip.PrefixFrom(svc.SID, 128))
	delete(f.links, "red")
	s.sync()
	if _, ok := s.state().service("red", false); ok {
		t.Error("the SID of a VRF without its device is still announced")
	}
	f.links["red"] = srv6Link{Index: 11, Up: true}
	s.sync()
	if r := f.routes[netip.PrefixFrom(svc.SID, 128)]; r.Oif != 11 {
		t.Errorf("after the VRF came back: %+v", r)
	}

	// a foreign route in the table goes
	f.routes[pfx("fc00:0:1:77::/128")] = srv6Route{}
	s.sync()
	if _, there := f.routes[pfx("fc00:0:1:77::/128")]; there {
		t.Error("a SID nobody owns stays")
	}

	f.calls = nil
	s.stop(false)
	if len(f.routes)+len(f.rules) != 0 || f.guard != "" || f.strict || f.dev != 0 || !f.closed || s.state() != nil {
		t.Errorf("left: %+v", f)
	}
	if f.calls[0] != "rule eth0 false" || f.calls[len(f.calls)-1] != "guard" {
		t.Errorf("order of the stop: %v", f.calls)
	}
	s.sync()
	if f.guard != "" {
		t.Error("a stopped runtime wrote again")
	}
}

func TestSRv6GuardFailureClosesTheWayIn(t *testing.T) {
	f := newFakeSRv6()
	f.failing["guard"] = errors.New("no nft")
	s := newSRv6(f, newSRv6Alloc(""))
	s.log = discardLogger()
	s.configure(srv6TestWant())
	s.sync()
	if len(f.routes) != 0 || len(f.rules) != 0 || s.state().Ready {
		t.Fatalf("SIDs without a border: %+v", f)
	}
	if _, ok := s.state().service("red", false); ok {
		t.Error("announced")
	}
	delete(f.failing, "guard")
	s.sync()
	if !s.state().Ready || len(f.rules) != 1 {
		t.Fatalf("not set up afterwards: %+v", s.state())
	}
	// A change that nftables refuses: an interface that left the domain loses its rule,
	// a new one gets none
	f.failing["guard"] = errors.New("busy")
	w := srv6TestWant()
	w.Domain = []string{"eth2"}
	f.links["eth2"] = srv6Link{Index: 4, MTU: 1500, Up: true}
	s.configure(w)
	s.sync()
	if len(f.rules) != 0 {
		t.Errorf("rules %v", f.rules)
	}
}

func TestSRv6Adjacencies(t *testing.T) {
	s, f := testSRv6(t, srv6TestWant())
	told := 0
	cancel := s.subscribe(func() { told++ })
	s.setAdjacencies("isis", []string{"A", "U"}, []srv6Adj{{"eth0", ip("fe80::2"), "000000000002"}, {"eth1", ip("fe80::9"), "000000000009"}})
	s.sync()
	if told != 1 {
		t.Errorf("told %d times", told)
	}
	var x, ua srv6SID
	for _, e := range s.state().SIDs {
		switch e.Behavior {
		case sidEndX:
			x = e
		case sidUA:
			ua = e
		}
		if e.Iface == "eth1" {
			t.Error("an End.X SID out of the domain")
		}
	}
	if !x.Installed || !ua.Installed {
		t.Fatalf("%+v", s.state().SIDs)
	}
	via := x.endXVia()
	if r := f.routes[netip.PrefixFrom(via, 128)]; r.Gateway != ip("fe80::2") || r.Oif != 2 {
		t.Errorf("next hop route %+v", r)
	}
	if r := f.routes[x.Match]; r.Act.NextHop != via || r.Act.Action != seg6ActEndX {
		t.Errorf("End.X route %+v", r)
	}
	if r := f.routes[ua.Match]; ua.Match.Bits() != 64 || r.Act.Block != 32 || r.Act.NodeFn != 32 {
		t.Errorf("uA route %+v for %s", r, ua.Match)
	}
	old := x.SID
	f.links["eth0"] = srv6Link{Index: 2, MTU: 1500}
	s.sync()
	for _, e := range s.state().SIDs {
		if e.Owner == x.Owner && e.Installed {
			t.Error("End.X over an interface that is down")
		}
	}
	f.links["eth0"] = srv6Link{Index: 2, MTU: 1500, Up: true}
	s.setAdjacencies("isis", nil, nil)
	s.sync()
	if n := len(f.routes); n != 3 {
		t.Errorf("%d routes stay", n)
	}
	cancel()
	n := told
	s.setAdjacencies("isis", []string{"A"}, []srv6Adj{{"eth0", ip("fe80::2"), "000000000002"}})
	s.sync()
	if told != n {
		t.Error("told after cancel")
	}
	if e := s.state().SIDs; e[len(e)-1].SID != old {
		t.Errorf("the adjacency came back with %s, had %s", e[len(e)-1].SID, old)
	}
}

func TestSRv6RemoteBorder(t *testing.T) {
	s, f := testSRv6(t, srv6TestWant())
	s.setRemote("isis", []netip.Prefix{pfx("fc00:0:2::/48"), pfx("::/0"), pfx("fe80::/64")})
	s.sync()
	if !strings.Contains(f.guard, "fc00:0:2::/48") || strings.Contains(f.guard, "::/0") || strings.Contains(f.guard, "fe80") {
		t.Error(f.guard)
	}
	s.setRemote("isis", nil)
	s.sync()
	if strings.Contains(f.guard, "fc00:0:2::") {
		t.Error("a locator that is gone stays")
	}
	var none *srv6Node // SRv6 not configured
	none.setRemote("isis", []netip.Prefix{pfx("fc00:0:2::/48")})
	none.setAdjacencies("isis", nil, nil)
	none.subscribe(func() {})()
	if none.state() != nil || none.status().Enabled {
		t.Error("state")
	}
}

func TestSRv6WantOf(t *testing.T) {
	c := srv6Conf(t, srv6TestConf)
	w := srv6WantOf(c)
	if !slices.Equal(w.Domain, []string{"eth0"}) || !slices.Equal(w.VRFPorts, []string{"eth1", "red"}) || len(w.VRFs) != 1 || w.VRFs[0] != (srv6VRFWant{"red", vrfTableBase, "MAIN", "MAIN"}) {
		t.Errorf("%+v", w)
	}
	// without a configured source, the loopback's address
	c = srv6Conf(t, strings.Replace(srv6TestConf, "source-address 2001:db8:ffff::1\n", "source-address 2001:db8:ffff::77\n", 1))
	if s := c.srv6Source(); s != ip("2001:db8:ffff::77") {
		t.Errorf("source %s", s)
	}
	c.SRv6.Source = ""
	if s := c.srv6Source(); s != ip("2001:db8:ffff::1") {
		t.Errorf("source %s", s)
	}
	// an interface in a VRF never belongs to the domain
	c = srv6Conf(t, strings.Replace(srv6TestConf, " vrf forwarding red\n", " vrf forwarding red\n segment-routing srv6\n", 1))
	if w := srv6WantOf(c); slices.Contains(w.Domain, "eth1") || len(w.Notes) != 1 {
		t.Errorf("%+v", w)
	}
}

func TestSRv6Run(t *testing.T) {
	f := newFakeSRv6()
	s := newSRv6(f, newSRv6Alloc(""))
	s.log = discardLogger()
	ch := make(chan struct{}, 8)
	s.subscribe(func() { ch <- struct{}{} })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.configure(srv6TestWant())
	go func() { _ = s.Run(ctx); close(done) }()
	<-ch
	cancel()
	<-done
	if !s.state().Ready {
		t.Error("not ready")
	}
}
