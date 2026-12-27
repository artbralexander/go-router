package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- codecs

func srHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSRISISWire compares with bytes laid out by hand from the figures of RFC 8667.
func TestSRISISWire(t *testing.T) {
	eq := func(what string, got []byte, want string) {
		t.Helper()
		if !bytes.Equal(got, srHex(t, want)) {
			t.Errorf("%s:\n got  %x\n want %s", what, got, want)
		}
	}
	// TLV 242: router ID, flags; sub-TLV 2 (flags I+V, range 8000, SID/label sub-TLV 1 with 16000);
	// 19: algorithm 0; 22: flags 0, 1000 labels from 15000
	eq("router capability", isisRouterCap(ip("192.0.2.1"), 0, isisSRCap([]SRBlock{{16000, 23999}}), appendTLV(nil, isisSubSRAlgo, []byte{0}), isisSRLB(SRBlock{15000, 15999})),
		"f2 1e c0000201 00  02 09 c0 001f40 01 03 003e80  13 01 00  16 09 00 0003e8 01 03 003a98")
	// 3: flags, algorithm, index
	eq("prefix SID", isisPrefixSID(srPrefixSID{Index: 5, Node: true}), "03 06 40 00 00000005")
	eq("prefix SID, explicit null, passed on", isisPrefixSID(srPrefixSID{Index: 258, Readv: true, NoPHP: true, ExplNull: true}), "03 06 b0 00 00000102")
	// 31: flags V+L, weight, label; 32 has the neighbor's system ID before it
	eq("adjacency SID", isisAdjSID(srAdjSID{Label: 24001}), "1f 05 30 00 005dc1")
	eq("IPv6 adjacency SID", isisAdjSID(srAdjSID{Label: 24001, V6: true}), "1f 05 b0 00 005dc1")
	eq("LAN adjacency SID", isisAdjSID(srAdjSID{Label: 24002, LAN: true, Nbr: sysID{0, 0, 0, 0, 0, 7}}), "20 0b 30 00 000000000007 005dc2")
	// 149: flags, reserved, range, prefix, then a prefix SID
	eq("binding", isisBinding(srMapping{Prefix: pfx("198.51.100.0/24"), Index: 100, Range: 32}), "95 10 00 00 0020 18 c63364 03 06 00 00 00000064")

	i, err := decodeISISRouterCap(srHex(t, "c0000201 00  02 0e c0 000064 01 03 0003e8 0000c8 01 03 004e20  13 02 00 01"))
	if err == nil && len(i.SRGB) > 0 {
		t.Errorf("a block with a wrong length was accepted: %+v", i)
	}
	i, err = decodeISISRouterCap(srHex(t, "c0000201 00  02 11 c0 000064 01 03 0003e8 0000c8 01 03 004e20  13 02 00 01"))
	if err != nil || !slices.Equal(i.SRGB, []SRBlock{{1000, 1099}, {20000, 20199}}) || !slices.Equal(i.Algos, []uint8{0, 1}) || i.RouterID != ip("192.0.2.1") {
		t.Errorf("two ranges: %+v %v", i, err)
	}
	for idx, want := range map[uint32]uint32{0: 1000, 99: 1099, 100: 20000, 299: 20199} {
		if l, ok := srLabelOf(i.SRGB, idx); !ok || l != want {
			t.Errorf("index %d: %d %v, want %d", idx, l, ok, want)
		}
	}
	if _, ok := srLabelOf(i.SRGB, 300); ok {
		t.Error("index 300 of 300 has a label")
	}
	for _, s := range []srPrefixSID{{Index: 7}, {Index: 7, Node: true, Readv: true}, {Index: 9, NoPHP: true, ExplNull: true, Algo: 1}, {Index: 17001, Absolute: true}} {
		b := isisPrefixSID(s)
		if got, ok := decodeISISPrefixSID(b[2:]); !ok || got != s {
			t.Errorf("%+v came back as %+v %v", s, got, ok)
		}
	}
	// overlapping ranges make the block unusable (RFC 8660 2.3)
	if i, _ := decodeISISRouterCap(srHex(t, "c0000201 00 02 11 c0 000064 01 03 0003e8 000064 01 03 000400")); len(i.SRGB) != 0 {
		t.Errorf("overlapping ranges used: %v", i.SRGB)
	}
}

// srISISSeed is every TLV of segment routing in IS-IS, for the random input tests.
func srISISSeed() []byte {
	b := isisRouterCap(ip("192.0.2.1"), 0, isisSRCap([]SRBlock{{16000, 23999}}), appendTLV(nil, isisSubSRAlgo, []byte{0}), isisSRLB(SRBlock{15000, 15999}))
	subs := append(isisPrefixSID(srPrefixSID{Index: 5}), isisSubPfxAttr, 1, 0)
	b = appendTLV(b, tlvExtIPReach, withPrefixSubs(appendIPReach(nil, pfx("192.0.2.1/32"), 10, false), false, subs))
	b = appendTLV(b, tlvIPv6Reach, withPrefixSubs(appendIPv6Reach(nil, pfx("2001:db8::1/128"), 10, false), true, subs))
	for _, e := range appendISReach(nil, nodeOf(sysID{1, 2, 3, 4, 5, 6}, 1), 10, [][]byte{isisAdjSID(srAdjSID{Label: 24001}), isisAdjSID(srAdjSID{Label: 24002, LAN: true})}) {
		b = appendTLV(b, tlvExtISReach, e)
	}
	return append(b, isisBinding(srMapping{Prefix: pfx("198.51.100.0/24"), Index: 100, Range: 32})...)
}

// TestSROSPFWire: the same for RFC 8665, 7684 and 7770.
func TestSROSPFWire(t *testing.T) {
	eq := func(what string, got []byte, want string) {
		t.Helper()
		if !bytes.Equal(got, srHex(t, want)) {
			t.Errorf("%s:\n got  %x\n want %s", what, got, want)
		}
	}
	pref := uint8(128)
	eq("router information", encodeOSPFRI(ospfSRInfo{Algos: []uint8{0}, SRGB: []SRBlock{{16000, 23999}}, SRLB: []SRBlock{{15000, 15999}}, Pref: &pref}),
		"0008 0001 00000000  0009 000c 001f4000 0001 0003 003e8000  000e 000c 0003e800 0001 0003 003a9800  000f 0004 80000000")
	eq("extended prefix", encodeOSPFExtPrefix(ospfExtPrefix{RouteType: 1, Prefix: pfx("192.0.2.1/32"), Node: true, SIDs: []srPrefixSID{{Index: 5}}}),
		"0001 0014 01 20 00 40 c0000201  0002 0008 00 00 00 00 00000005")
	eq("inter-area", encodeOSPFExtPrefix(ospfExtPrefix{RouteType: 3, Prefix: pfx("192.0.2.1/32"), Attached: true, SIDs: []srPrefixSID{{Index: 5, NoPHP: true}}}),
		"0001 0014 03 20 00 80 c0000201  0002 0008 40 00 00 00 00000005")
	eq("prefix range", encodeOSPFExtPrefix(ospfExtPrefix{Prefix: pfx("198.51.100.0/24"), Range: 32, SIDs: []srPrefixSID{{Index: 100, Mapped: true}}}),
		"0002 0018 18 00 0020 00 000000 c6336400  0002 0008 20 00 00 00 00000064")
	eq("extended link", encodeOSPFExtLink(ospfExtLink{Type: 1, ID: 0xc0000202, Data: 0x0a000001, SIDs: []srAdjSID{{Label: 24001}}}),
		"0001 0018 01 000000 c0000202 0a000001  0002 0007 60 00 00 00 005dc1 00")
	eq("LAN", encodeOSPFExtLink(ospfExtLink{Type: 2, ID: 0x0a000003, Data: 0x0a000001, SIDs: []srAdjSID{{Label: 24002, LAN: true, NbrRID: 0xc0000204}}}),
		"0001 001c 02 000000 0a000003 0a000001  0003 000b 60 00 00 00 c0000204 005dc2 00")

	x := ospfExtPrefix{RouteType: 5, Prefix: pfx("203.0.113.0/24"), SIDs: []srPrefixSID{{Index: 9, NoPHP: true, ExplNull: true}}}
	if got, err := decodeOSPFExtPrefix(encodeOSPFExtPrefix(x)); err != nil || len(got) != 1 || got[0].Prefix != x.Prefix || !slices.Equal(got[0].SIDs, x.SIDs) {
		t.Errorf("extended prefix came back as %+v %v", got, err)
	}
	// a sub-TLV that runs past the end makes the whole LSA malformed
	if _, err := decodeOSPFExtPrefix(srHex(t, "0001 0014 01 20 00 40 c0000201  0002 0018 00 00 00 00 00000005")); err == nil {
		t.Error("a malformed extended prefix LSA was accepted")
	}
}

// ---------------------------------------------------------------- label blocks

func TestSRLabelBlocks(t *testing.T) {
	a := newLabelSpace()
	a.SetRange(100, 119)
	held, _ := a.Alloc("ldp") // 100
	if why := a.TakeBlock(labelOwnerSRGlobal, SRBlock{100, 109}); len(why) == 0 {
		t.Fatal("the block was taken although LDP holds a label in it")
	}
	// while it waits, nobody gets another label in it
	for range 10 {
		if l, ok := a.Alloc("ldp"); ok && l <= 109 {
			t.Fatalf("label %d of the wanted block given out", l)
		}
	}
	a.Free("ldp", held)
	if why := a.TakeBlock(labelOwnerSRGlobal, SRBlock{100, 109}); len(why) != 0 {
		t.Fatalf("still waiting: %v", why)
	}
	if a.Reserve("vrf:red", 105) {
		t.Error("a label of the block was reserved")
	}
	if o, ok := a.Owner(105); !ok || o != labelOwnerSRGlobal {
		t.Errorf("owner of 105: %q %v", o, ok)
	}
	a.FreeBlock(labelOwnerSRGlobal)
	if !a.Reserve("vrf:red", 105) {
		t.Error("label 105 is not free after the block")
	}
}

// ---------------------------------------------------------------- srCompute

// srTestView has this router (r1) with neighbors r2 and r3, both with segment routing.
func srTestView() *srView {
	node := func(n string, sr bool) *srNode {
		x := &srNode{ID: n, SR: sr}
		if sr {
			x.SRGB = []SRBlock{{16000, 23999}}
		}
		return x
	}
	return &srView{Proto: "isis", Distance: 115, Self: "r1",
		Nodes:    map[string]*srNode{"r1": node("r1", true), "r2": node("r2", true), "r3": node("r3", true), "r4": node("r4", false)},
		NbrNode:  map[netip.Addr]string{ip("10.0.0.2"): "r2", ip("10.0.0.3"): "r3", ip("10.0.0.4"): "r4"},
		Prefixes: map[netip.Prefix]*srPrefix{}}
}

func via(as ...string) (ps []PathNH) {
	for i, a := range as {
		ps = append(ps, PathNH{Addr: ip(a), Ifindex: i + 1})
	}
	return ps
}

func srAd(node string, idx, cost uint32) srAdvert {
	return srAdvert{srPrefixSID: srPrefixSID{Index: idx, Node: true}, Node: node, Cost: cost}
}

func testSRParams() *srParams { return compileSR(&SRMPLSConfig{}) }

func outText(e lfibEntry) string {
	var l []string
	for _, p := range e.Paths {
		s := "pop"
		if p.Untagged {
			s = "none"
		}
		if len(p.Out) > 0 {
			s = labelsText(p.Out)
		}
		l = append(l, s)
	}
	return strings.Join(l, " ")
}

func TestSRCompute(t *testing.T) {
	v := srTestView()
	p2, p5, own := pfx("192.0.2.2/32"), pfx("192.0.2.5/32"), pfx("192.0.2.1/32")
	v.Prefixes[own] = &srPrefix{Local: true, Adverts: []srAdvert{srAd("r1", 1, 0)}}
	v.Prefixes[p2] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}}
	v.Prefixes[p5] = &srPrefix{Paths: via("10.0.0.2", "10.0.0.3"), Adverts: []srAdvert{srAd("r5", 5, 20)}}
	v.Nodes["r3"].SRGB = []SRBlock{{30000, 30999}} // another global block
	r := srCompute(testSRParams(), []*srView{v}, nil, 7)
	for l, want := range map[uint32]string{16001: "pop", 16002: "pop", 16005: "16005 30005"} {
		if got := outText(r.lfib[l]); got != want {
			t.Errorf("label %d: %q, want %q", l, got, want)
		}
	}
	if e := r.lfib[16001]; e.Paths[0].Ifindex != 7 || e.Paths[0].NextHop.IsValid() {
		t.Errorf("our own SID: %+v", e)
	}
	if l := r.labels[p5][ip("10.0.0.3")]; l != 30005 {
		t.Errorf("label to push toward r3: %d", l)
	}
	if l, ok := r.labels[p2][ip("10.0.0.2")]; !ok || l != ldpImplicitNull {
		t.Errorf("toward the owner: %d %v", l, ok)
	}
	// explicit null
	v.Prefixes[p2].Adverts[0].NoPHP, v.Prefixes[p2].Adverts[0].ExplNull = true, true
	if got := outText(srCompute(testSRParams(), []*srView{v}, nil, 7).lfib[16002]); got != "0" && got != "exp-null" {
		t.Errorf("explicit null: %q", got)
	}
	// a neighbor without segment routing: LDP's label, or none
	v.Prefixes[p5].Paths = via("10.0.0.4")
	if got := outText(srCompute(testSRParams(), []*srView{v}, nil, 7).lfib[16005]); got != "none" {
		t.Errorf("without LDP: %q", got)
	}
	ldp := func(p netip.Prefix, nh netip.Addr) (uint32, bool) { return 777, p == p5 && nh == ip("10.0.0.4") }
	if got := outText(srCompute(testSRParams(), []*srView{v}, ldp, 7).lfib[16005]); got != "777" {
		t.Errorf("SR to LDP: %q", got)
	}
}

func TestSRConflicts(t *testing.T) {
	isis, ospf := srTestView(), srTestView()
	ospf.Proto, ospf.Distance = "ospf", 110
	a, b, c := pfx("192.0.2.2/32"), pfx("192.0.2.3/32"), pfx("192.0.2.0/24")
	// one index, three prefixes: OSPF's has the lower distance
	isis.Prefixes[c] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 9, 10)}}
	isis.Prefixes[a] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 9, 10)}}
	ospf.Prefixes[b] = &srPrefix{Paths: via("10.0.0.3"), Adverts: []srAdvert{srAd("r3", 9, 10)}}
	r := srCompute(testSRParams(), []*srView{isis, ospf}, nil, 1)
	if r.lfib[16009].FEC != b || len(r.conflicts) != 2 || r.labels[a] != nil {
		t.Errorf("winner %s, conflicts %q", r.lfib[16009].FEC, r.conflicts)
	}
	// within one protocol the shorter prefix
	r = srCompute(testSRParams(), []*srView{isis}, nil, 1)
	if r.lfib[16009].FEC != c {
		t.Errorf("winner %s, want %s", r.lfib[16009].FEC, c)
	}
	// two SIDs for one prefix: both labels work, the nearer one is used for sending
	v := srTestView()
	v.Prefixes[a] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r5", 20, 30), srAd("r6", 21, 20)}}
	r = srCompute(testSRParams(), []*srView{v}, nil, 1)
	if r.labels[a][ip("10.0.0.2")] != 16021 || outText(r.lfib[16020]) != "16020" || outText(r.lfib[16021]) != "16021" || len(r.conflicts) != 1 {
		t.Errorf("two SIDs: push %v, lfib %v, conflicts %q", r.labels[a], r.lfib, r.conflicts)
	}
	// outside the block
	v.Prefixes[a].Adverts = []srAdvert{srAd("r5", 9000, 1)}
	if r = srCompute(testSRParams(), []*srView{v}, nil, 1); len(r.lfib) != 0 || len(r.conflicts) != 1 {
		t.Errorf("index 9000: %v %q", r.lfib, r.conflicts)
	}
}

func TestSRMappingServer(t *testing.T) {
	v := srTestView()
	p := pfx("198.51.100.7/32")
	v.Prefixes[p] = &srPrefix{Paths: via("10.0.0.2"), Owners: []string{"r9"}}
	v.Mapping = []srMapping{{Prefix: pfx("198.51.100.0/32"), Index: 100, Range: 32, Pref: 128, Node: "r5"},
		{Prefix: pfx("198.51.100.0/32"), Index: 200, Range: 32, Pref: 200, Node: "r6"}}
	r := srCompute(testSRParams(), []*srView{v}, nil, 1)
	if got := outText(r.lfib[16207]); got != "16207" {
		t.Errorf("the entry with the higher preference: %q in %v", got, r.lfib)
	}
	v.Prefixes[p].Owners = []string{"r2"} // known to be the neighbor's own: penultimate hop popping
	if got := outText(srCompute(testSRParams(), []*srView{v}, nil, 1).lfib[16207]); got != "pop" {
		t.Errorf("toward the owner: %q", got)
	}
	v.Prefixes[p].Adverts = []srAdvert{srAd("r2", 3, 1)} // its own SID wins
	if r := srCompute(testSRParams(), []*srView{v}, nil, 1); r.lfib[16003].FEC != p || len(r.lfib) != 1 {
		t.Errorf("an advertised SID and a mapping: %v", r.lfib)
	}
}

// TestSRLabelers: LDP's label first, segment routing's where LDP has none, and the
// other way round with sr-label-preferred.
func TestSRLabelers(t *testing.T) {
	a, b, nh := pfx("192.0.2.2/32"), pfx("192.0.2.3/32"), ip("10.0.0.2")
	ldp := func(p netip.Prefix, _ netip.Addr) (uint32, bool) { return 100, p == a }
	sr := func(p netip.Prefix, _ netip.Addr) (uint32, bool) { return 16002, true }
	l := srLabelers{ldp: ldp, sr: sr}
	for _, x := range []struct {
		prefer bool
		p      netip.Prefix
		want   uint32
	}{{false, a, 100}, {false, b, 16002}, {true, a, 16002}} {
		l.prefer[0] = x.prefer
		if got, _ := l.compose()(x.p, nh); got != x.want {
			t.Errorf("%s preferred=%v: %d, want %d", x.p, x.prefer, got, x.want)
		}
	}
	if (srLabelers{}).compose() != nil {
		t.Error("a labeler without LDP and segment routing")
	}
}

// TestSRRepairPaths: a label another router put on takes the repair path when
// the link or the neighbor fails, before the IGP computes again, and back.
func TestSRRepairPaths(t *testing.T) {
	t.Parallel()
	m := newMainRIB(newFakeFIB())
	s, f, _ := testSR(m)
	s.configure(testSRParams(), nil, nil)
	p := pfx("192.0.2.5/32")
	v := srTestView()
	v.Nodes["r3"].SRGB = []SRBlock{{30000, 30999}}
	v.Prefixes[p] = &srPrefix{Paths: []PathNH{{Addr: ip("10.0.0.2"), Ifindex: 2}}, Adverts: []srAdvert{srAd("r5", 5, 20)},
		Guard: true, Repair: &PathNH{Addr: ip("10.0.0.3"), Ifindex: 3}}
	s.publish("isis", v, nil)
	route := func(nh string, i int) *Route {
		return &Route{Prefix: p, Proto: "isis", Distance: 115, NextHop: ip(nh), Ifindex: i}
	}
	r := route("10.0.0.2", 2)
	r.repair, r.Backup = true, route("10.0.0.3", 3)
	m.Set(r)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Run(ctx) }()
	defer func() { cancel(); <-done }()
	is := func(what string, ifindex int, label uint32) {
		t.Helper()
		eventually(t, 4*time.Second, what, func() bool { // less than the manager's tick
			x, _ := f.get(16005)
			return len(x) == 1 && x[0].Ifindex == ifindex && slices.Equal(x[0].Out, []uint32{label})
		})
	}
	is("the shortest path", 2, 16005)
	m.FailLink(2, true)
	is("link down: the repair path with its neighbor's label", 3, 30005)
	m.FailLink(2, false)
	is("link up again", 2, 16005)
	m.FailNeighbor(2, ip("10.0.0.2"), true)
	is("neighbor gone", 3, 30005)
	// the IGP converges: first its view, then its route
	v2 := *v
	v2.Prefixes = map[netip.Prefix]*srPrefix{p: {Paths: []PathNH{{Addr: ip("10.0.0.4"), Ifindex: 4}}, Adverts: v.Prefixes[p].Adverts}}
	v2.NbrNode = map[netip.Addr]string{ip("10.0.0.4"): "r3"}
	s.publish("isis", &v2, nil)
	m.Set(route("10.0.0.4", 4))
	is("converged", 4, 30005)
}

// ---------------------------------------------------------------- the manager

type srLFIB struct {
	kernel stall // late_test.go
	mu     sync.Mutex
	m      map[uint32][]lfibPath
}

func (f *srLFIB) Replace(l uint32, p []lfibPath) error {
	f.kernel.wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[l] = p
	return nil
}

func (f *srLFIB) Delete(l uint32) error {
	f.kernel.wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, l)
	return nil
}

func (f *srLFIB) get(l uint32) ([]lfibPath, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.m[l]
	return p, ok
}

func testSR(mrib *MainRIB) (*SR, *srLFIB, *labelSpace) {
	a, f := newLabelSpace(), &srLFIB{m: map[uint32][]lfibPath{}}
	s := newSR(a, mrib, f)
	s.log, s.stray, s.lo = discardLogger(), nil, func() int { return 1 }
	return s, f, a
}

func TestSRManagerWaitsForLabels(t *testing.T) {
	s, f, a := testSR(newMainRIB(nil))
	a.SetRange(16000, 17000)
	l, _ := a.Alloc("ldp")
	s.configure(testSRParams(), nil, nil)
	if s.current() != nil || s.Status().State != "waiting" || len(s.Status().Problems) == 0 {
		t.Fatalf("status %+v", s.Status())
	}
	a.Free("ldp", l)
	s.mu.Lock()
	changed := s.takeBlocks()
	s.mu.Unlock()
	if !changed || s.current() == nil || s.Status().State != "enabled" {
		t.Fatalf("not enabled after the label was given back: %+v", s.Status())
	}
	v := srTestView()
	v.Prefixes[pfx("192.0.2.2/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}}
	s.publish("isis", v, nil)
	s.syncLFIB(s.res.Load().lfib)
	s.dpw.flush()
	if _, ok := f.get(16002); !ok {
		t.Error("label 16002 not installed")
	}
	s.configure(nil, nil, nil)
	s.syncLFIB(s.res.Load().lfib)
	s.dpw.flush()
	if _, ok := f.get(16002); ok || len(a.Blocks()) != 0 {
		t.Errorf("left behind after the configuration went: %v %v", f.m, a.Blocks())
	}
}

func TestSRAdjacencyLabelSurvivesFlap(t *testing.T) {
	s, _, a := testSR(newMainRIB(nil))
	s.configure(testSRParams(), nil, nil)
	k := srAdjKey{"isis", 3, "r2", false}
	l, ok := s.adjLabel(k)
	if !ok {
		t.Fatal("no label")
	}
	s.publish("isis", srTestView(), map[srAdjKey]bool{k: true})
	s.publish("isis", srTestView(), nil) // down
	s.mu.Lock()
	s.expireAdjs(time.Now().Add(time.Minute))
	s.mu.Unlock()
	if again, _ := s.adjLabel(k); again != l {
		t.Errorf("label %d became %d after a flap", l, again)
	}
	s.publish("isis", srTestView(), nil)
	s.mu.Lock()
	s.expireAdjs(time.Now().Add(time.Hour))
	s.mu.Unlock()
	if o, held := a.Owner(l); held {
		t.Errorf("label %d still held by %s", l, o)
	}
}

// TestSRStopTellsIGPs: "no segment-routing mpls" ends Run before the configuration goes.
func TestSRStopTellsIGPs(t *testing.T) {
	s, _, _ := testSR(newMainRIB(nil))
	var last atomic.Pointer[bool] // whether segment routing was on when the IGP was last told
	s.attach("isis", func() { on := s.current() != nil; last.Store(&on) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	s.configure(testSRParams(), nil, nil)
	eventually(t, 10*time.Second, "the IGP is told that it is on", func() bool { p := last.Load(); return p != nil && *p })
	cancel()
	<-done
	s.shut()
	if *last.Load() {
		t.Error("the IGP does not know that segment routing is off and goes on advertising SIDs")
	}
}

func TestSRSweep(t *testing.T) {
	s, f, _ := testSR(newMainRIB(nil))
	f.m[16500], f.m[16002] = nil, nil // of an earlier process
	s.stray = func(b SRBlock) (out []uint32, _ error) { return []uint32{16002, 16500}, nil }
	s.started = time.Now().Add(-time.Minute)
	s.configure(testSRParams(), nil, nil)
	s.attach("ospf", func() {})
	s.sweep()
	if len(f.m) != 2 {
		t.Fatal("swept before OSPF had its routes")
	}
	v := srTestView()
	v.Prefixes[pfx("192.0.2.2/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}}
	s.publish("ospf", v, nil)
	s.syncLFIB(s.res.Load().lfib)
	s.dpw.flush()
	eventually(t, 10*time.Second, "the sweep", func() bool { s.sweep(); return s.swept })
	s.dpw.flush()
	if _, ok := f.m[16500]; ok {
		t.Error("label 16500 of the earlier process is still there")
	}
	if _, ok := f.m[16002]; !ok {
		t.Error("label 16002 is in use and was deleted")
	}
}

// ---------------------------------------------------------------- networks

// srNode is a router of a test network: who it is, its labels and its routes.
type srTestNode struct {
	name   string
	sr     *SR
	lfib   *srLFIB
	addrs  []netip.Prefix // of its interfaces, loopback included
	routes func(p netip.Prefix) (Route, bool)
}

type srTestNet []*srTestNode

func (n srTestNet) owner(a netip.Addr) *srTestNode {
	for _, x := range n {
		if slices.ContainsFunc(x.addrs, func(p netip.Prefix) bool { return p.Addr() == a }) {
			return x
		}
	}
	return nil
}

// forward follows a packet for p from one router along every equal-cost path, the way
// the kernels would: push, swap, pop. It fails unless each path keeps its label up to
// the owner of the prefix, or its penultimate router.
func (n srTestNet) forward(from *srTestNode, p netip.Prefix) error {
	r, ok := from.routes(p)
	if !ok {
		return fmt.Errorf("%s has no route to %s", from.name, p)
	}
	var labelled func(at *srTestNode, l uint32, ttl int) error
	sent := func(nh netip.Addr, out []uint32, ttl int) error {
		next := n.owner(nh)
		if next == nil {
			return fmt.Errorf("next hop %s is nobody", nh)
		}
		if len(out) == 0 || out[0] == ldpImplicitNull || out[0] == ldpExplicitNull {
			if slices.ContainsFunc(next.addrs, func(a netip.Prefix) bool { return a.Masked() == p }) {
				return nil
			}
			return fmt.Errorf("the label is gone at %s, which does not own %s", next.name, p)
		}
		return labelled(next, out[0], ttl-1)
	}
	labelled = func(at *srTestNode, l uint32, ttl int) error {
		if ttl == 0 {
			return fmt.Errorf("a loop at %s", at.name)
		}
		ps, ok := at.lfib.get(l)
		if !ok {
			return fmt.Errorf("%s has no entry for label %d", at.name, l)
		}
		for _, x := range ps {
			switch {
			case !x.NextHop.IsValid():
				if !slices.ContainsFunc(at.addrs, func(a netip.Prefix) bool { return a.Masked() == p }) {
					return fmt.Errorf("label %d ends at %s, which does not own %s", l, at.name, p)
				}
			case x.Untagged:
				return fmt.Errorf("%s has no outgoing label for %d", at.name, l)
			default:
				if err := sent(x.NextHop, x.Out, ttl); err != nil {
					return fmt.Errorf("%s label %d: %w", at.name, l, err)
				}
			}
		}
		return nil
	}
	for _, h := range r.paths() {
		l, ok := from.sr.label(p, srNH(h))
		if !ok {
			return fmt.Errorf("%s has no label for %s via %s", from.name, p, h.Addr)
		}
		if err := sent(h.Addr, []uint32{l}, 20); err != nil {
			return fmt.Errorf("from %s: %w", from.name, err)
		}
	}
	return nil
}

// mustForward waits until every router reaches each prefix over segment routing.
func (n srTestNet) mustForward(t *testing.T, ps ...string) {
	t.Helper()
	var last error
	defer func() {
		if last != nil {
			t.Log(last)
		}
	}()
	eventually(t, 30*time.Second, "labelled paths to "+strings.Join(ps, " "), func() bool {
		last = nil
		for _, s := range ps {
			p := pfx(s)
			for _, x := range n {
				if slices.ContainsFunc(x.addrs, func(a netip.Prefix) bool { return a.Masked() == p }) {
					continue
				}
				if last = n.forward(x, p); last != nil {
					return false
				}
			}
		}
		return true
	})
}

func srLoopMap(m map[string]uint32) *SRMPLSConfig {
	c := &SRMPLSConfig{}
	for p, i := range m {
		af := &c.IPv4
		if isV6Text(p) {
			af = &c.IPv6
		}
		if *af == nil {
			*af = &SRAF{}
		}
		putSRMap(&(*af).Connected, SRMap{Prefix: p, Index: i})
	}
	return c
}

func (n *isisNet) srRouter(cfg ISISConfig, c *SRMPLSConfig, ifs ...isisIf) *srTestNode {
	cfg.SR = &SRIGPConfig{MPLS: true, AdvertiseMap: len(c.Mapping) > 0}
	r := n.router(cfg, ifs...)
	s, f, _ := testSR(r.rib)
	s.configure(compileSR(c), nil, nil)
	r.s.sr = s
	r.s.srAttach()
	go s.Run(n.ctx)
	x := &srTestNode{name: cfg.Hostname, sr: s, lfib: f, routes: func(p netip.Prefix) (Route, bool) { return r.route(p.String()) }}
	for _, i := range ifs {
		x.addrs = append(x.addrs, netip.MustParsePrefix(i.addr))
	}
	return x
}

func loopIf(name string) ISISIfaceConf { return ISISIfaceConf{Name: name, Passive: true} }

// TestSRISISNetwork: a - b - {c, d} - e with equal-cost paths, a LAN between b, c and d,
// different global blocks, and explicit null at e.
func TestSRISISNetwork(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	lan := func(name string) ISISIfaceConf { c := fastIf(name); c.Network = "broadcast"; return c }
	rc := func(l string, idx uint32) *SRMPLSConfig { return srLoopMap(map[string]uint32{l: idx}) }
	ce := rc("192.0.2.5/32", 5)
	ce.IPv4.ExplicitNull = true
	cd := rc("192.0.2.4/32", 4)
	cd.GlobalBlock = &SRBlock{30000, 30999}
	net := srTestNet{
		n.srRouter(isisCfg("a", "0001", "", loopIf("lo"), fastIf("e1")), rc("192.0.2.1/32", 1), isisIf{"lo", "", "192.0.2.1/32"}, isisIf{"e1", "ab", "10.0.1.1/24"}),
		n.srRouter(isisCfg("b", "0002", "", loopIf("lo"), fastIf("e1"), lan("e2")), rc("192.0.2.2/32", 2), isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "ab", "10.0.1.2/24"}, isisIf{"e2", "lan", "10.0.2.2/24"}),
		n.srRouter(isisCfg("c", "0003", "", loopIf("lo"), lan("e1"), fastIf("e2")), rc("192.0.2.3/32", 3), isisIf{"lo", "", "192.0.2.3/32"}, isisIf{"e1", "lan", "10.0.2.3/24"}, isisIf{"e2", "ce", "10.0.3.3/24"}),
		n.srRouter(isisCfg("d", "0004", "", loopIf("lo"), lan("e1"), fastIf("e2")), cd, isisIf{"lo", "", "192.0.2.4/32"}, isisIf{"e1", "lan", "10.0.2.4/24"}, isisIf{"e2", "de", "10.0.4.4/24"}),
		n.srRouter(isisCfg("e", "0005", "", loopIf("lo"), fastIf("e1"), fastIf("e2")), ce, isisIf{"lo", "", "192.0.2.5/32"}, isisIf{"e1", "ce", "10.0.3.5/24"}, isisIf{"e2", "de", "10.0.4.5/24"}),
	}
	n.start()
	net.mustForward(t, "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "192.0.2.4/32", "192.0.2.5/32")
	eventually(t, 20*time.Second, "equal-cost paths at b with d's own block", func() bool {
		ps, _ := net[1].lfib.get(16005)
		var out []uint32
		for _, p := range ps {
			out = append(out, p.Out...)
		}
		slices.Sort(out)
		return slices.Equal(out, []uint32{16005, 30005})
	})
	if ps, _ := net[2].lfib.get(16005); len(ps) != 1 || !slices.Equal(ps[0].Out, []uint32{ldpExplicitNull}) {
		t.Errorf("c sends to e with explicit null, has %+v", ps)
	}
	// adjacency SIDs: b has one for a, c and d; each forwards to that neighbor, popped
	eventually(t, 10*time.Second, "adjacency SIDs", func() bool { return len(net[1].sr.view("isis").Adjs) == 3 })
	for _, a := range net[1].sr.view("isis").Adjs {
		if ps, ok := net[1].lfib.get(a.Label); !ok || len(ps) != 1 || ps[0].NextHop != a.NextHop || len(ps[0].Out) != 0 {
			t.Errorf("adjacency SID %d to %s: %+v", a.Label, a.Node, ps)
		}
	}
	// the topology for later users: a sees b's three links with their SIDs, and the LAN
	// (a's copy follows b's, and the LAN's designated router may still be changing)
	var v *srView
	eventually(t, 20*time.Second, "a's view of b's adjacency SIDs and of the LAN", func() bool {
		v = net[0].sr.view("isis")
		labels, lans := 0, 0
		for _, x := range v.Nodes {
			if x.Name == "b" {
				for _, l := range x.Links {
					labels += len(l.Labels)
				}
			}
			if x.Pseudo && len(x.Links) == 3 {
				lans++
			}
		}
		return labels == 3 && lans == 1
	})
	if s := v.nodeSIDs("0000.0000.0005"); len(s) != 1 || s[0].Index != 5 {
		t.Errorf("node SID of e: %+v", s)
	}
}

// srOn runs segment routing at a router that is already made.
func (n *isisNet) srOn(r *isisRouter, c *SRMPLSConfig, addrs ...string) *srTestNode {
	r.s.cfg.SR = &SRIGPConfig{MPLS: true}
	s, f, _ := testSR(r.rib)
	s.configure(compileSR(c), nil, nil)
	r.s.sr = s
	r.s.srAttach()
	go s.Run(n.ctx)
	x := &srTestNode{name: r.s.cfg.Hostname, sr: s, lfib: f, routes: func(p netip.Prefix) (Route, bool) { return r.route(p.String()) }}
	for _, a := range addrs {
		x.addrs = append(x.addrs, netip.MustParsePrefix(a))
	}
	return x
}

// With multi-topology the SIDs of IPv6 prefixes follow the IPv6 topology, here around a
// link without IPv6, and are advertised in it.
func TestSRISISMultiTopology(t *testing.T) {
	for _, mode := range []string{"on", mtTransition} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			n, r := mtTriangle(t, "", mode, mode, mode)
			if mode == mtTransition { // one tree: the link needs IPv6
				r[1].v6("eth0", "fe80::2")
			}
			addrs := [][]string{{"10.0.12.1/24", "10.0.13.1/24"}, {"10.0.12.2/24", "10.0.23.2/24"}, {"10.0.13.3/24", "10.0.23.3/24"}}
			var net srTestNet
			var all []string
			for i, x := range r {
				d := strconv.Itoa(i + 1)
				v4, v6 := d+"."+d+"."+d+"."+d+"/32", "2001:db8::"+d+"/128"
				all = append(all, v4, v6)
				net = append(net, n.srOn(x, srLoopMap(map[string]uint32{v4: uint32(i + 1), v6: uint32(i + 101)}), append(addrs[i], v4, v6, "fe80::"+d+"/128")...))
			}
			n.start()
			net.mustForward(t, all...)
			if mode == mtTransition {
				return
			}
			eventually(t, 10*time.Second, "2001:db8::2 over r3 with its label", func() bool {
				ps, ok := net[0].lfib.get(16102)
				return ok && len(ps) == 1 && ps[0].NextHop == ip("fe80::3") && slices.Equal(ps[0].Out, []uint32{16102})
			})
			// over r3 while the link's adjacency is newer than the other two
			eventually(t, 10*time.Second, "2.2.2.2 straight to r2", func() bool {
				ps, _ := net[0].lfib.get(16002)
				return len(ps) == 1 && ps[0].NextHop == ip("10.0.12.2") && len(ps[0].Out) == 0
			})
			// r1's links: two in the standard topology, one in the IPv6 one, a SID each
			eventually(t, 10*time.Second, "r3's view of r1's links in both topologies", func() bool {
				v := net[2].sr.view("isis")
				count := map[uint16]int{}
				for _, x := range v.Nodes {
					if x.Name == "r1" {
						for _, l := range x.Links {
							if len(l.Labels) == 1 {
								count[l.Topology]++
							}
						}
					}
				}
				return count[0] == 2 && count[mtIPv6] == 1
			})
		})
	}
}

// TestSRISISGracefulRestart: the neighbors go on pushing the SIDs through a router that
// restarts, and its kernel keeps those labels until it has computed them again.
func TestSRISISGracefulRestart(t *testing.T) {
	t.Parallel()
	g := &struct {
		sync.Mutex
		n map[*isisRouter]*srTestNode
	}{n: map[*isisRouter]*srTestNode{}}
	node := func(r *isisRouter) *srTestNode { g.Lock(); defer g.Unlock(); return g.n[r] }
	var rig *grRig
	r2s := 0
	prep := func(r *isisRouter) {
		d := r.s.cfg.Hostname[1:]
		l := d + "." + d + "." + d + "." + d + "/32"
		r.s.cfg.SR = &SRIGPConfig{MPLS: true}
		s, f, _ := testSR(r.rib)
		if d == "2" {
			if r2s++; r2s == 2 { // the kernel's table from before the restart
				for _, x := range []uint32{16001, 16003, 16500} {
					f.m[x] = nil
				}
				s.stray = func(SRBlock) ([]uint32, error) { return []uint32{16001, 16003, 16500}, nil }
			}
		}
		idx, _ := strconv.Atoi(d)
		s.configure(compileSR(srLoopMap(map[string]uint32{l: uint32(idx)})), nil, nil)
		r.s.sr = s
		r.s.srAttach()
		go s.Run(t.Context())
		g.Lock()
		g.n[r] = &srTestNode{sr: s, lfib: f}
		g.Unlock()
	}
	rig = newGRRig(t, "", true, prep)
	r1 := node(rig.r1)
	eventually(t, 20*time.Second, "r1's label for r3", func() bool {
		l, ok := r1.sr.label(pfx("3.3.3.3/32"), ip("10.0.12.2"))
		_, k := node(rig.r2).lfib.get(16003)
		return ok && l == 16003 && k
	})
	// while r2 is away and afterwards r1 pushes the same label
	stop, lost := make(chan struct{}), make(chan bool, 1)
	go func() {
		for {
			select {
			case <-stop:
				lost <- false
				return
			case <-time.After(5 * time.Millisecond):
				if l, ok := r1.sr.label(pfx("3.3.3.3/32"), ip("10.0.12.2")); !ok || l != 16003 {
					lost <- true
					return
				}
			}
		}
	}()
	r2, _ := rig.restart(true)
	x := node(r2)
	var why string
	eventually(t, 30*time.Second, "the end of the restart, and the sweep", func() bool {
		for _, l := range []uint32{16001, 16003} {
			if _, ok := x.lfib.get(l); !ok {
				why = fmt.Sprintf("label %d was missing during the restart", l)
			}
		}
		_, old := x.lfib.get(16500)
		return !old
	})
	close(stop)
	if why != "" {
		t.Error(why)
	}
	if <-lost {
		t.Error("r1 lost its label through the restarting router")
	}
	if ps, _ := x.lfib.get(16003); len(ps) != 1 || ps[0].NextHop != ip("10.0.23.3") || len(ps[0].Out) != 0 {
		t.Errorf("16003 after the restart: %+v", ps)
	}
	if r2.s.Status().GR.Restarting {
		t.Error("swept while still restarting")
	}
}

// TestSRISISLevels: SIDs cross from level 1 to level 2 and, leaked, back; the router
// before the border does not pop.
func TestSRISISLevels(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	rc := func(l string, idx uint32) *SRMPLSConfig { return srLoopMap(map[string]uint32{l: idx}) }
	l12 := isisCfg("b", "0002", "level-1-2", loopIf("lo"), fastIf("e1"), fastIf("e2"))
	l12.Interfaces[1].CircuitType, l12.Interfaces[2].CircuitType = "level-1", "level-2-only"
	l12.LeakL2L1 = true
	net := srTestNet{
		n.srRouter(isisCfg("a", "0001", "level-1", loopIf("lo"), fastIf("e1")), rc("192.0.2.1/32", 1), isisIf{"lo", "", "192.0.2.1/32"}, isisIf{"e1", "ab", "10.0.1.1/24"}),
		n.srRouter(l12, rc("192.0.2.2/32", 2), isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "ab", "10.0.1.2/24"}, isisIf{"e2", "bc", "10.0.2.2/24"}),
		n.srRouter(isisCfg("c", "0003", "", loopIf("lo"), fastIf("e1")), rc("192.0.2.3/32", 3), isisIf{"lo", "", "192.0.2.3/32"}, isisIf{"e1", "bc", "10.0.2.3/24"}),
	}
	n.start()
	net.mustForward(t, "192.0.2.1/32", "192.0.2.3/32")
	if l, ok := net[2].sr.label(pfx("192.0.2.1/32"), ip("10.0.2.2")); !ok || l != 16001 {
		t.Errorf("c sends to a through b with label %d %v, want 16001", l, ok)
	}
}

func (l *ospfLab) srRouter(name, rid string, cfg OSPFConfig, c *SRMPLSConfig, ifs ...labIf) (*srTestNode, *OSPF) {
	cfg.SR = &SRIGPConfig{MPLS: true, AdvertiseMap: len(c.Mapping) > 0}
	x := &srTestNode{name: name}
	l.prep = func(o *OSPF) {
		x.sr, x.lfib, _ = testSR(o.mrib)
		x.sr.configure(compileSR(c), nil, nil)
		o.sr = x.sr
		o.srAttach()
	}
	o := l.router(name, rid, cfg, ifs...)
	l.prep = nil
	l.wg.Add(1)
	go func() { defer l.wg.Done(); _ = x.sr.Run(l.ctx) }()
	x.routes = func(p netip.Prefix) (Route, bool) {
		r, ok := o.route(p.String())
		if !ok {
			return Route{}, false
		}
		return *r, true
	}
	for _, i := range ifs {
		x.addrs = append(x.addrs, netip.MustParsePrefix(i.addr))
	}
	return x, o
}

// TestSROSPFNetwork: areas 1, 0 and 2, a LAN in the backbone with a DR, and SIDs that
// cross both border routers.
func TestSROSPFNetwork(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	one := func(p string, i uint32) *SRMPLSConfig { return srLoopMap(map[string]uint32{p: i}) }
	lo := func(a, area string) labIf { return labIf{addr: a, area: area, loop: true} }
	a, _ := l.srRouter("a", "192.0.2.1", OSPFConfig{}, one("192.0.2.1/32", 1), lo("192.0.2.1/32", "0.0.0.1"), labIf{seg: "ab", addr: "10.0.1.1/24", area: "0.0.0.1"})
	b, _ := l.srRouter("b", "192.0.2.2", OSPFConfig{}, one("192.0.2.2/32", 2), lo("192.0.2.2/32", ""), labIf{seg: "ab", addr: "10.0.1.2/24", area: "0.0.0.1"}, labIf{seg: "lan", addr: "10.0.2.2/24", bcast: true})
	c, _ := l.srRouter("c", "192.0.2.3", OSPFConfig{}, one("192.0.2.3/32", 3), lo("192.0.2.3/32", ""), labIf{seg: "lan", addr: "10.0.2.3/24", bcast: true})
	d, _ := l.srRouter("d", "192.0.2.4", OSPFConfig{}, one("192.0.2.4/32", 4), lo("192.0.2.4/32", "0.0.0.2"), labIf{seg: "lan", addr: "10.0.2.4/24", bcast: true}, labIf{seg: "de", addr: "10.0.3.4/24", area: "0.0.0.2"})
	e, oe := l.srRouter("e", "192.0.2.5", OSPFConfig{}, one("192.0.2.5/32", 5), lo("192.0.2.5/32", "0.0.0.2"), labIf{seg: "de", addr: "10.0.3.5/24", area: "0.0.0.2"})
	f, _ := l.srRouter("f", "192.0.2.6", OSPFConfig{}, one("192.0.2.6/32", 6), lo("192.0.2.6/32", ""), labIf{seg: "lan", addr: "10.0.2.6/24", bcast: true})
	net := srTestNet{a, b, c, d, e, f}
	net.mustForward(t, "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "192.0.2.4/32", "192.0.2.5/32", "192.0.2.6/32")
	eventually(t, 20*time.Second, "adjacency SIDs on the LAN, also between routers that stay in 2-Way", func() bool {
		for _, x := range []*srTestNode{c, f} {
			if len(x.sr.view("ospf").Adjs) != 3 {
				return false
			}
		}
		return true
	})
	// taken out of the configuration, e's SID goes everywhere and its LSAs with it
	oe.mu.Lock()
	cfg := *oe.cfg
	oe.mu.Unlock()
	cfg.SR = nil
	oe.reconfigure(&cfg)
	eventually(t, 20*time.Second, "e's SID gone at a", func() bool {
		_, ok := a.lfib.get(16005)
		_, still := a.sr.label(pfx("192.0.2.5/32"), ip("10.0.1.2"))
		return !ok && !still
	})
	eventually(t, 10*time.Second, "e's opaque LSAs flushed", func() bool {
		oe.mu.Lock()
		defer oe.mu.Unlock()
		for k, l := range oe.lsdb {
			if isSROpaque(k) && k.Adv == oe.rid && l.Age() < maxAge {
				return false
			}
		}
		return true
	})
}

// TestSROSPFExternal: the SID of a redistributed connected prefix, through an NSSA whose
// border router translates it.
func TestSROSPFExternal(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	nssa := OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", Type: "nssa"}}}
	asbr := nssa
	asbr.Redistribute = []string{"connected"}
	ext := "203.0.113.1/32"
	a, oa := l.srRouter("a", "192.0.2.1", asbr, srLoopMap(map[string]uint32{ext: 9}), labIf{addr: "192.0.2.1/32", area: "0.0.0.1", loop: true}, labIf{seg: "ab", addr: "10.0.1.1/24", area: "0.0.0.1"})
	testConnected(oa.mrib, ext)
	a.addrs = append(a.addrs, pfx(ext))
	b, _ := l.srRouter("b", "192.0.2.2", nssa, &SRMPLSConfig{}, labIf{seg: "ab", addr: "10.0.1.2/24", area: "0.0.0.1"}, labIf{seg: "bc", addr: "10.0.2.2/24"})
	c, _ := l.srRouter("c", "192.0.2.3", OSPFConfig{}, &SRMPLSConfig{}, labIf{seg: "bc", addr: "10.0.2.3/24"}, labIf{seg: "cd", addr: "10.0.3.3/24"})
	d, _ := l.srRouter("d", "192.0.2.4", OSPFConfig{}, &SRMPLSConfig{}, labIf{seg: "cd", addr: "10.0.3.4/24"})
	srTestNet{a, b, c, d}.mustForward(t, ext)
}

// TestSROSPFMapping: a mapping server gives a router without a SID of its own one.
func TestSROSPFMapping(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	server := &SRMPLSConfig{Mapping: []SRMap{{Prefix: "192.0.2.0/32", Index: 100, Range: 16}}}
	a, _ := l.srRouter("a", "192.0.2.1", OSPFConfig{}, server, labIf{addr: "192.0.2.1/32", loop: true}, labIf{seg: "ab", addr: "10.0.1.1/24"})
	b, _ := l.srRouter("b", "192.0.2.2", OSPFConfig{}, &SRMPLSConfig{}, labIf{seg: "ab", addr: "10.0.1.2/24"}, labIf{seg: "bc", addr: "10.0.2.2/24"})
	c, _ := l.srRouter("c", "192.0.2.3", OSPFConfig{}, &SRMPLSConfig{}, labIf{addr: "192.0.2.3/32", loop: true}, labIf{seg: "bc", addr: "10.0.2.3/24"})
	srTestNet{a, b, c}.mustForward(t, "192.0.2.1/32", "192.0.2.3/32")
	if v, ok := a.sr.label(pfx("192.0.2.3/32"), ip("10.0.1.2")); !ok || v != 16103 {
		t.Errorf("a sends to c with label %d %v, want 16103", v, ok)
	}
}

// ---------------------------------------------------------------- configuration

const srConfigText = `segment-routing mpls
 global-block 17000 20999
 local-block 16000 16999
 set-attributes
  address-family ipv4
   sr-label-preferred
   explicit-null
  exit-address-family
 connected-prefix-sid-map
  address-family ipv4
   192.0.2.1/32 index 1 range 1
   192.0.2.101/32 absolute 17101 range 1
  exit-address-family
  address-family ipv6
   2001:db8::1/128 index 1001 range 1
  exit-address-family
 mapping-server
  prefix-sid-map
   address-family ipv4
    198.51.100.0/32 index 100 range 32
   exit-address-family
!
interface lo
 ip address 192.0.2.1 255.255.255.255
 ip router isis
 isis prefix-attributes n-flag-clear
 ip ospf 1 area 0
 ip ospf prefix-attributes n-flag-clear
!
router ospf 1
 router-id 192.0.2.1
 segment-routing mpls
 segment-routing prefix-sid-map advertise-local
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing mpls
 segment-routing prefix-sid-map receive disable
!
`

func TestSRIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(srConfigText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(srConfigText, "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "!" && !strings.Contains(text, l) {
			t.Errorf("%q is not in the saved configuration", l)
		}
	}
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !jsonEqual(c, again) {
		t.Errorf("the configuration changes when it is saved and loaded:\n%s", text)
	}
	if !c.OSPF.SR.on() || !c.ISIS.SR.IgnoreMap || !c.ISIS.Interfaces[0].NoNodeSID || !c.OSPF.Interfaces[0].NoNodeSID {
		t.Errorf("IGP settings lost: %+v %+v", c.OSPF.SR, c.ISIS.SR)
	}
	p := compileSR(c.srMPLS())
	if i, ok := p.connected(pfx("192.0.2.101/32")); !ok || i != 101 {
		t.Errorf("absolute 17101 in a block from 17000: index %d %v", i, ok)
	}
	if !p.HasLocal || p.Local != (SRBlock{16000, 16999}) {
		t.Errorf("local block %+v", p)
	}
}

func TestSRConfigErrors(t *testing.T) {
	for _, x := range []struct{ text, want string }{
		{"router-id 192.0.2.1\nsegment-routing mpls\n global-block 16000 23999\n local-block 23000 24000\n", "overlaps"},
		{"router-id 192.0.2.1\nsegment-routing mpls\n global-block 20000 16000\n", "global-block"},
		{"router-id 192.0.2.1\nsegment-routing mpls\n connected-prefix-sid-map\n  address-family ipv4\n   2001:db8::1/128 index 1 range 1\n", "2001:db8::1/128"},
		{"router-id 192.0.2.1\nvrf definition red\n rd 65000:1\n!\nrouter ospf 2 vrf red\n segment-routing mpls\n", "default table"},
	} {
		if _, err := parseIOS(x.text); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v, want an error with %q", x.text, err, x.want)
		}
	}
	// a default local block in the way of the global one is not an error
	c, err := parseIOS("router-id 192.0.2.1\nsegment-routing mpls\n global-block 15000 16999\n")
	if err != nil || compileSR(c.srMPLS()).HasLocal {
		t.Errorf("a global block over the default local block: %v", err)
	}
	// labels configured inside the block are reported
	c = &Config{SegmentRouting: &SegmentRoutingConfig{MPLS: &SRMPLSConfig{}}}
	if w := c.srLabelConflicts(srDefaultGlobal, map[string]uint32{"red": 16007}); len(w) != 1 || !strings.Contains(w[0], "red") {
		t.Errorf("VRF label in the block: %q", w)
	}
}

// ---------------------------------------------------------------- show commands

func TestSRShow(t *testing.T) {
	s, _, _ := testSR(newMainRIB(nil))
	c := srLoopMap(map[string]uint32{"192.0.2.1/32": 1})
	s.configure(compileSR(c), nil, nil)
	v := srTestView()
	v.Prefixes[pfx("192.0.2.1/32")] = &srPrefix{Local: true, Adverts: []srAdvert{srAd("r1", 1, 0)}}
	v.Prefixes[pfx("192.0.2.2/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}}
	v.Prefixes[pfx("192.0.2.3/32")] = &srPrefix{Paths: via("10.0.0.3"), Adverts: []srAdvert{srAd("r3", 2, 10)}}
	v.Adjs = []srOwnAdj{{Label: 24001, Node: "r2", NextHop: ip("10.0.0.2"), Ifindex: 1, Iface: "eth1"}}
	v.Mapping = []srMapping{{Prefix: pfx("198.51.100.0/32"), Index: 100, Range: 32, Pref: 128, Node: "r3"}}
	s.publish("isis", v, nil)
	st := s.Status()
	b, _ := json.Marshal(st)
	var back SRStatus
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	cl, _, _ := newVRFCLI(t)
	var buf bytes.Buffer
	cl.out = &buf
	cl.showSRState(back)
	cl.showSRIGP(back, back.IGPs[0])
	text := buf.String()
	for _, want := range []string{"ENABLED", "16000-23999", "192.0.2.1/32", "local", "24001", "eth1", "192.0.2.2/32 has it already", "no segment routing"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	t.Log("\n" + text)
}

func TestSRFailuresByReason(t *testing.T) {
	f := map[uint32]string{17: "busy"}
	for l := uint32(16001); l <= 16010; l++ {
		f[l] = "no MPLS"
	}
	got := srFailures(f)
	want := []string{"label 17: busy", "label 16001, 16002, 16003, 16004, 16005, 16006, 16007, 16008, and 2 more: no MPLS"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

// A kernel without MPLS refuses a route with a label, so the RIB must not get any there:
// turning segment routing on would take the IP routes away.
func TestSRNoLabelsWithoutKernelMPLS(t *testing.T) {
	for _, noKernel := range []bool{true, false} {
		m := newMainRIB(nil)
		s, _, _ := testSR(m)
		s.noPush.Store(noKernel)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); s.Run(ctx) }()
		s.configure(testSRParams(), nil, nil)
		v := srTestView()
		v.Prefixes[pfx("192.0.2.2/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}}
		s.publish("isis", v, nil)
		// Run has seen the view once the label table is written
		eventually(t, 10*time.Second, "label 16002", func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			_, ok := s.lfib[16002]
			return ok
		})
		labels := func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.labeler != nil }
		if noKernel {
			time.Sleep(100 * time.Millisecond)
			if labels() {
				t.Error("the RIB pushes labels the kernel cannot send")
			}
		} else {
			eventually(t, 10*time.Second, "labels in the RIB", labels)
		}
		cancel()
		<-done
	}
}
