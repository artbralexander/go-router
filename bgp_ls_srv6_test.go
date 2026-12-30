package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// The bytes are laid out by hand from the figures of RFC 9514 and RFC 9351.
func TestLinkStateSRv6FromISIS(t *testing.T) {
	reach := func(nbr byte, subs ...[]byte) []byte {
		b := slices.Concat(subs...)
		return append([]byte{0, 0, 0, 0, 0, nbr, 0, 0, 0, 10, byte(len(b))}, b...)
	}
	val := func(b []byte) []byte { return b[2:] }
	sid := func(s string, algo uint8, behavior uint16) srv6SID {
		return srv6SID{SID: ip(s), Behavior: behavior, Algo: algo, Block: 32, Node: 16, Func: 16}
	}
	entry := func(p string, algo uint8, end *srv6SID) []byte {
		return isisLocatorEntry(srv6Loc{Prefix: pfx(p), Algo: algo}, end)
	}
	mt := func(id byte, es ...[]byte) []byte { return append([]byte{0, id}, slices.Concat(es...)...) }
	end, flexEnd, stray := sid("2001:db8:1::1", 0, sidEnd), sid("2001:db8:8::1", 128, sidEnd), sid("2001:db8:9::1", 0, sidEnd)
	x := isisEndXSub(sid("2001:db8:1:40::", 0, sidEndX), nil)
	x[2], x[4] = 0x80, 7 // the B flag and the weight
	lan := isisEndXSub(sid("2001:db8:1:41::", 0, sidEndX), &sysID{0, 0, 0, 0, 0, 9})
	fad1 := []byte{isisSubFAD, 10, 128, 1, 0, 200, flexSubExcludeAny, 4, 0, 0, 0, 8}
	fad2 := []byte{isisSubFAD, 28, 128, 1, 0, 200, flexSubExcludeAny, 4, 0, 0, 0, 1, flexSubExcludeSRLG, 4, 0, 0, 0, 5, flexSubFlags, 1, 0x80, 77, 1, 9, 6, 2, 1, 1}
	fad2[1] = byte(len(fad2) - 2)
	capa := val(isisRouterCap(ip("192.0.2.1"), 0, isisSRv6Caps(128)...))
	v6 := append([]byte{0, 0, 0, 5, 0x20, 48, 0x20, 1, 0xd, 0xb8, 0, 1, 14}, isisFAPM(128, 77)...)
	v6 = append(v6, isisFAPM(129, 78)...)
	s := lsISISTestDB(map[string][]tlv{
		"0000000000010000": {{tlvRouterCap, capa}, {tlvRouterCap, append([]byte{192, 0, 2, 1, 0}, fad1...)}, {tlvIPv6Reach, v6},
			{tlvSRv6Locator, mt(0, entry("2001:db8:1::/48", 0, &end), entry("2001:db8:8::/48", 128, &flexEnd), entry("2001:db8:7::/48", 0, &stray))},
			{tlvSRv6Locator, mt(2, entry("2001:db8:1::/48", 0, &end))},
			{tlvExtISReach, reach(2, x, isisEndXSub(sid("2001:db8:99::", 0, sidEndX), nil))},        // the second is in no locator
			{tlvExtISReach, reach(3, lan, isisEndXSub(sid("2001:db8:1:42::", 128, sidEndX), nil))}}, // of another algorithm than its locator
		"0000000000010001": {{tlvRouterCap, append([]byte{192, 0, 2, 1, 0}, fad2...)}, // the rest of the definition
			{tlvRouterCap, []byte{192, 0, 2, 1, 1, isisSubFAD, 4, 130, 0, 0, 1}}}, // leaked from another level: not used there
		"0000000000020000": {{tlvExtISReach, reach(1)}}, "0000000000030000": {{tlvExtISReach, reach(1)}},
	})
	o := lsOrigin{lsProtoISIS2, 0, 65000}
	db := s.linkState(2)
	const me = "[N[c65000][s0000.0000.0001.00]]"
	lsHexAttrs(t, lsAttrOf(t, db, o, "[V][L2][I0x0]"+me), map[uint16][]string{
		lsTLVSRv6Cap: {"0000 0000"}, lsTLVSRAlgo: {"00 80"}, lsTLVNodeMSD: {"29 0a 2d 0a"},
		lsTLVFlexDef: {"80 01 00 c8  0410 0004 00000008  0413 0004 80000000  0415 0004 00000005  0416 0003 02 06 4d"}})
	lsHexAttrs(t, lsAttrOf(t, db, o, "[E][L2][I0x0]"+me+"[R[c65000][s0000.0000.0002.00]][L]"), map[uint16][]string{
		lsTLVEndX: {"0005 80 00 07 00 20010db8000100400000000000000000 04e4 0004 20101000"}})
	lsHexAttrs(t, lsAttrOf(t, db, o, "[E][L2][I0x0]"+me+"[R[c65000][s0000.0000.0003.00]][L]"), map[uint16][]string{
		lsTLVLANEndXISIS: {"0005 00 00 00 00 000000000009 20010db8000100410000000000000000 04e4 0004 20101000"}, lsTLVEndX: {}})
	lsHexAttrs(t, lsAttrOf(t, db, o, "[T][L2][I0x0]"+me+"[P[p2001:db8:1::/48]]"), map[uint16][]string{
		lsTLVPrefixMetric: {"00000005"}, lsTLVLocator: {"00 00 0000 00000000"}, lsTLVFlexMetric: {"80 00 0000 0000004d", "81 00 0000 0000004e"}})
	for _, p := range []string{"[P[p2001:db8:8::/48]]", "[P[t0x0002][p2001:db8:1::/48]]"} { // only a locator
		if a := lsAttrOf(t, db, o, "[T][L2][I0x0]"+me+p); len(a) != 1 || len(a[lsTLVLocator]) != 1 {
			t.Errorf("%s: %x", p, a)
		}
	}
	lsHexAttrs(t, lsAttrOf(t, db, o, "[S][L2][I0x0]"+me+"[S[s2001:db8:8::1]]"), map[uint16][]string{
		lsTLVBehavior: {"0001 00 80"}, lsTLVSIDStruct: {"20101000"}})
	got := lsTexts(db, o)
	for k, want := range map[string]string{
		"[V][L2][I0x0]" + me: "node_msd=type-41:10 type-45:10 node_flags=none sr_algorithms=0 128 srv6_capabilities=flags none " +
			"flex_algorithm=128 metric-type Delay calculation 0 priority 200 exclude-any bits 3 flags M exclude-srlg 5 with parts that the producer does not know: 0x064d",
		"[E][L2][I0x0]" + me + "[R[c65000][s0000.0000.0002.00]][L]": "igp_metric=10 srv6_endx_sid=2001:db8:1:40:: behavior End.X algorithm 0 weight 7 flags B block 32 node 16 function 16 argument 0",
		"[S][L2][I0x0]" + me + "[S[s2001:db8:1::1]]":                "srv6_endpoint_behavior=End algorithm 0 srv6_sid_structure=block 32 node 16 function 16 argument 0",
		"[S][L2][I0x0]" + me + "[S[t0x0002][s2001:db8:1::1]]":       "srv6_endpoint_behavior=End algorithm 0 srv6_sid_structure=block 32 node 16 function 16 argument 0",
	} {
		if got[k] != want {
			t.Errorf("%s:\n got  %s\n want %s", k, got[k], want)
		}
	}
	for k := range got {
		if strings.Contains(k, "2001:db8:9::1") {
			t.Errorf("a SID outside its locator: %s", k)
		}
	}
}

// lsTestLSDB6 fills a database.
func lsTestLSDB6(rid uint32, only, v4 bool) (*OSPF6, func(typ uint16, scope, id, adv uint32, body []byte)) {
	o := &OSPF6{rid: rid, v4: v4, cfg: &OSPF6Config{}, log: discardLogger(), lsdb: map[lsa6Key]*lsa6{}}
	o.cfg.ExtendedOnly = only
	return o, func(typ uint16, scope, id, adv uint32, body []byte) {
		k := lsa6Key{Type: typ, Scope: scope, ID: id, Adv: adv}
		l := buildLSA6(k, initialSeq, body)
		l.at = time.Now()
		o.lsdb[k] = l
	}
}

// OSPFv3 with both data planes, in the sparse mode (ordinary and extended LSAs) and with
// extended LSAs only: the objects are the same.
func TestLinkStateSRFromOSPFv3(t *testing.T) {
	loop, ext, inter := pfx("2001:db8::1/128"), pfx("2001:db8:60::/48"), pfx("2001:db8:50::1/128")
	var both [2]map[string]string
	for i, only := range []bool{false, true} {
		o, add := lsTestLSDB6(1, only, false)
		items := func(typ uint16, id, adv uint32, body []byte, s e6Subs) {
			if !only {
				add(typ, 0, id, adv, body)
			}
			if b, ok := extendLSA6(typ, body, false, !only, s); ok {
				add(lsa6ExtType(typ), 0, id, adv, b)
			}
		}
		subs := func(b []byte, opts uint8) e6Subs {
			return e6Subs{link: func(router6Link) []byte { return nil }, pfx: func(netip.Prefix) (uint8, []byte) { return opts, b }}
		}
		opts := uint32(ospf6OptR | ospf6OptV6)
		p2p := router6Link{Type: link6P2P, Metric: 10, IfaceID: 1, NbrIfaceID: 5, NbrRouterID: 2}
		x := srv6SID{SID: ip("fc00:0:1:40::"), Behavior: sidEndX, Block: 32, Node: 16, Func: 16}
		stray := x
		stray.SID = ip("fc00:0:9::")
		items(lsa6Router, 0, 1, encodeRouter6LSA(0, opts, []router6Link{p2p}), e6Subs{link: func(router6Link) []byte {
			return slices.Concat(ospf6AdjSID(srAdjSID{Label: 24001, Weight: 3}), ospf6AdjSID(srAdjSID{Label: 24002, LAN: true, NbrRID: 9}), ospf6EndX(x, 0), ospf6EndX(x, 9), ospf6EndX(stray, 0))
		}})
		items(lsa6Router, 0, 2, encodeRouter6LSA(3, opts, []router6Link{{Type: link6P2P, Metric: 10, IfaceID: 5, NbrIfaceID: 1, NbrRouterID: 1}}), subs(nil, 0))
		fapm := appendOTLV(nil, ospf6SubFAPM, []byte{128, 0x80, 0, 0, 0, 0, 0, 77})
		items(lsa6IntraPfx, 0, 1, encodeIntraPfx6LSA(lsa6Router, 0, 1, []pfx6{{Prefix: loop, Opts: ospf6PfxLA}}),
			subs(slices.Concat(ospf6PrefixSID(srPrefixSID{Index: 131, Algo: 128}), ospf6PrefixSID(srPrefixSID{Index: 1, NoPHP: true}),
				ospf6PrefixSID(srPrefixSID{Index: 7, Algo: 129}), ospf6PrefixSID(srPrefixSID{Index: 8, Algo: 129}), fapm), ospf6PfxN)) // two of 129: none counts
		items(lsa6InterPfx, 1, 2, encodeInterPfx6LSA(30, inter), subs(ospf6PrefixSID(srPrefixSID{Index: 50}), 0))
		items(lsa6External, 1, 2, encodeExternal6LSA(ext, 20, true, netip.Addr{}), subs(ospf6PrefixSID(srPrefixSID{Index: 60}), 0))
		add(lsa6EIntraPfx, 0, lsa6RangeID, 1, append(make([]byte, 12), ospf6Range(srMapping{Prefix: pfx("2001:db8:200::/64"), Index: 200, Range: 16})...))
		ri := encodeOSPFRI(ospfSRInfo{SRGB: []SRBlock{{16000, 23999}}, SRLB: []SRBlock{{15000, 15999}}, Algos: []uint8{0}, SRv6: true, MSD: map[uint8]int{41: 9}})
		add(lsa6RI, 0, 0, 1, appendOTLV(ri, ospfTLVFAD, slices.Concat([]byte{128, 0, 0, 5}, appendOTLV(nil, flexSubIncludeAll, []byte{0, 0, 0, 1}), appendOTLV(nil, 300, nil))))
		end := srv6SID{SID: ip("fc00:0:1::1"), Behavior: sidEnd, Block: 32, Node: 16, Func: 16}
		add(lsa6Locator, 0, 0, 1, encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:1::/48"), Type: loc6Intra, Options: ospf6PfxN}, &end))
		add(lsa6LocatorAS, 0, 0, 2, encodeOSPF6Locator(ospf6Locator{Prefix: ext, Type: loc6Ext1 + 1, Metric: 20}, nil)) // the external prefix is a locator
		add(lsa6Locator, 0, 1, 2, encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:5::/48"), Type: loc6Inter, Metric: loc6Unreach}, nil))
		add(lsa6Locator, 0, 0, 8, encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:8::/48"), Type: loc6Intra}, nil)) // nobody reaches 8

		org := lsOrigin{lsProtoOSPF6, 0, 65000}
		db := o.linkState()
		const me, r2 = "[N[c65000][a0.0.0.0][r0.0.0.1]]", "[N[c65000][a0.0.0.0][r0.0.0.2]]"
		lsHexAttrs(t, lsAttrOf(t, db, org, "[V][O3][I0x0]"+me), map[uint16][]string{
			lsTLVSRCap: {"00 00 001f40 0489 0003 003e80"}, lsTLVSRAlgo: {"00"}, lsTLVSRLB: {"00 00 0003e8 0489 0003 003a98"}, lsTLVNodeMSD: {"29 09"},
			lsTLVSRv6Cap: {"0000 0000"}, lsTLVFlexDef: {"80 00 00 05  0412 0004 00000001  0416 0003 06 012c"}})
		lsHexAttrs(t, lsAttrOf(t, db, org, "[E][O3][I0x0]"+me+"[R[c65000][a0.0.0.0][r0.0.0.2]][L[l1.5]]"), map[uint16][]string{
			lsTLVAdjSID: {"60 03 0000 005dc1"}, lsTLVLANAdjSID: {"60 00 0000 00000009 005dc2"},
			lsTLVEndX:        {"0005 00 00 00 00 fc000000000100400000000000000000 04e4 0004 20101000"},
			lsTLVLANEndXOSPF: {"0005 00 00 00 00 00000009 fc000000000100400000000000000000 04e4 0004 20101000"}})
		lsHexAttrs(t, lsAttrOf(t, db, org, "[T][O3][I0x0]"+me+"[P[o0x01][p2001:db8::1/128]]"), map[uint16][]string{
			lsTLVPrefixSID: {"40 00 0000 00000001", "00 80 0000 00000083"}, lsTLVPfxAttr: {"22"}, lsTLVFlexMetric: {"80 80 0000 0000004d"}})
		lsHexAttrs(t, lsAttrOf(t, db, org, "[T][O3][I0x0]"+me+"[P[o0x01][pfc00:0:1::/48]]"), map[uint16][]string{
			lsTLVLocator: {"20 00 0000 00000000"}, lsTLVPrefixMetric: {}})
		both[i] = lsTexts(db, org)
		for k, want := range map[string]string{
			"[T][O3][I0x0]" + me + "[P[p2001:db8:200::/64]]":                  "prefix_sid_range=size 16 flags none: index 200 algorithm 0 flags M",
			"[T][O3][I0x0]" + r2 + "[P[o0x02][p2001:db8:50::1/128]]":          "metric=30 prefix_sid=index 50 algorithm 0 flags none prefix_attributes=none",
			"[T][O3][I0x0][N[c65000][r0.0.0.2]][P[o0x04][p2001:db8:60::/48]]": "metric=20 prefix_sid=index 60 algorithm 0 flags none srv6_locator=algorithm 0 metric 20 flags none prefix_attributes=none",
			"[S][O3][I0x0]" + me + "[S[sfc00:0:1::1]]":                        "srv6_endpoint_behavior=End algorithm 0 srv6_sid_structure=block 32 node 16 function 16 argument 0",
		} {
			if both[i][k] != want {
				t.Errorf("extended only %v: %s:\n got  %s\n want %s", only, k, both[i][k], want)
			}
		}
		for k := range both[i] {
			if strings.Contains(k, "fc00:0:5:") || strings.Contains(k, "fc00:0:8:") {
				t.Errorf("a locator that cannot be reached: %s", k)
			}
		}

		// a change of an LSA that only this part reads is a change
		m := o.linkState().mark()
		k := lsa6Key{Type: lsa6RI, Adv: 1}
		o.lsdb[k] = buildLSA6(k, initialSeq+1, ri)
		if o.lsdb[k].at = time.Now(); o.linkState().mark() == m {
			t.Error("a new router information LSA does not change the mark")
		}
	}
	for k, v := range both[0] {
		if both[1][k] != v {
			t.Errorf("%s: %q, with extended LSAs only %q", k, v, both[1][k])
		}
	}
	if len(both[0]) != len(both[1]) {
		t.Errorf("%d and %d objects", len(both[0]), len(both[1]))
	}
}

// An IPv4 instance of OSPFv3 has SIDs of IPv4 prefixes.
func TestLinkStateSRFromOSPFv3IPv4(t *testing.T) {
	o, add := lsTestLSDB6(1, false, true)
	body := encodeIntraPfx6LSA(lsa6Router, 0, 1, []pfx6{{Prefix: pfx("192.0.2.1/32")}})
	x, _ := extendLSA6(lsa6IntraPfx, body, true, true, e6Subs{pfx: func(netip.Prefix) (uint8, []byte) { return 0, ospf6PrefixSID(srPrefixSID{Index: 1}) }})
	add(lsa6Router, 0, 0, 1, encodeRouter6LSA(0, ospf6OptR, nil))
	add(lsa6IntraPfx, 0, 0, 1, body)
	add(lsa6EIntraPfx, 0, 0, 1, x)
	add(lsa6EIntraPfx, 0, lsa6RangeID, 1, append(make([]byte, 12), ospf6Range(srMapping{Prefix: pfx("198.51.100.0/32"), Index: 200, Range: 16})...))
	add(lsa6Locator, 0, 0, 1, encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:1::/48"), Type: loc6Intra}, nil)) // has no place here
	const me = "[I0x0][N[c65000][a0.0.0.0][r0.0.0.1]]"
	lsWant(t, lsTexts(o.linkState(), lsOrigin{lsProtoOSPF6, 0, 65000}), "[V][O3]"+me, "node_flags=router",
		"[T][O3]"+me+"[P[o0x01][p192.0.2.1/32]]", "metric=0 prefix_sid=index 1 algorithm 0 flags none prefix_attributes=none",
		"[T][O3]"+me+"[P[p198.51.100.0/32]]", "prefix_sid_range=size 16 flags none: index 200 algorithm 0 flags M")
}

func TestLinkStateFlexFromOSPF(t *testing.T) {
	lsa := func(id uint32, body []byte) *ospfLSA {
		return buildLSA(lsaKey{lsaOpaqueArea, id, 1, 0}, optE, initialSeq, body)
	}
	d := flexDef{Algo: 128, Metric: flexMetricTE, Priority: 9, IncludeAny: flexGroup{5}, ExcludeSRLG: []uint32{7, 8}, PrefixMetric: true}
	second := d
	second.Priority = 200
	loop := lsAddrU32("192.0.2.1")
	x := parsedTLV(encodeOSPFExtPrefix(ospfExtPrefix{RouteType: ospfRTIntra, Prefix: pfx("192.0.2.1/32"), Node: true, SIDs: []srPrefixSID{{Index: 1, Node: true}}}))
	o := lsOSPFTestDB(1,
		buildLSA(lsaKey{lsaRouter, 1, 1, 0}, optE, initialSeq, encodeRouterLSA(0, []routerLink{{ID: loop, Data: 0xffffffff, Type: linkStub}})),
		lsa(ospfOpaqueID(ospfOpaqueRI, 0), encodeOSPFRI(ospfSRInfo{Algos: []uint8{0, 128}})),
		lsa(ospfOpaqueID(ospfOpaqueRI, 1), encodeOSPFRI(ospfSRInfo{Algos: []uint8{0, 199}, Defs: []flexDef{d}})), // definitions in an LSA of their own
		lsa(ospfOpaqueID(ospfOpaqueRI, 2), encodeOSPFRI(ospfSRInfo{Defs: []flexDef{second}})),                    // the first one counts
		lsa(ospfOpaqueID(ospfOpaquePfx, 1), appendOTLV(nil, ospfTLVPrefix, append(slices.Clone(x), ospfPrefixMetric(ospfFAPM{128, true, 44})...))))
	org := lsOrigin{lsProtoOSPF, 0, 65000}
	const me = "[O][I0x0][N[c65000][a0.0.0.0][r0.0.0.1]]"
	lsHexAttrs(t, lsAttrOf(t, o.linkState(), org, "[V]"+me), map[uint16][]string{lsTLVSRAlgo: {"00 80"},
		lsTLVFlexDef: {"80 02 00 09  0411 0004 00000005  0413 0004 80000000  0415 0008 00000007 00000008"}})
	lsWant(t, lsTexts(o.linkState(), org),
		"[V]"+me, "node_flags=none sr_algorithms=0 128 flex_algorithm=128 metric-type TE calculation 0 priority 9 include-any bits 0,2 flags M exclude-srlg 7,8",
		"[T]"+me+"[P[o0x01][p192.0.2.1/32]]", "flex_algorithm_metric=algorithm 128 metric 44 external type 2 metric=0 prefix_sid=index 1 algorithm 0 flags none prefix_attributes=N")
}

// What GoBGP or a router with BGP egress peer engineering sends is understood too.
func TestLinkStateSRv6Text(t *testing.T) {
	for _, x := range []struct {
		proto uint8
		t     uint16
		v     string
		want  string
	}{
		{7, lsTLVPeerNodeSID, "e0 05 0000 0000fdea c0000209", "AS 65002 router 192.0.2.9 weight 5 flags B,S,P"},
		{lsProtoOSPF6, lsTLVLocator, "a3 81 0000 0000000a", "algorithm 129 metric 10 flags AC,N,LA,NU"},
		{lsProtoISIS1, lsTLVLocator, "80 00 0000 0000000a", "algorithm 0 metric 10 flags D"},
		{lsProtoISIS1, lsTLVSRv6Cap, "4000 0000", "flags O"},
		{4, lsTLVBehavior, "7fff 01 00", "behavior 32767 algorithm 0 flags 0x01"},
		{4, lsTLVBehavior, "7fff 01", ""}, {4, lsTLVEndX, "0005 00", ""}, {4, lsTLVSIDStruct, "20", ""}, {4, lsTLVFlexDef, "80 00", ""}, {4, lsTLVFlexMetric, "80", ""},
	} {
		if s, ok := lsSRValue(x.proto, x.t, srHex(t, x.v)); s != x.want || ok != (x.want != "") {
			t.Errorf("tlv %d: %q %v, want %q", x.t, s, ok, x.want)
		}
	}
}

// Every router of a network with SRv6 derives the same objects.
func TestLinkStateSRv6AgreeISIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	var dbs []func() lsDB
	for i := 1; i <= 3; i++ {
		var cs []ISISIfaceConf
		var is []isisIf
		if i < 3 {
			cs, is = append(cs, fastIf("eth0")), append(is, isisIf{"eth0", "p", fmt.Sprintf("10.0.12.%d/24", i)})
		}
		if i > 1 {
			c := fastIf("eth1")
			c.Network = "broadcast"
			cs, is = append(cs, c), append(is, isisIf{"eth1", "lan", fmt.Sprintf("10.0.23.%d/24", i)})
		}
		cfg := isisCfg(fmt.Sprint("r", i), fmt.Sprintf("000%d", i), "", cs...)
		r := n.router(cfg, is...)
		go srv6ISISNode(t, r, fmt.Sprintf("fc00:0:%d::/48", i)).Run(n.ctx)
		inner := r.s.resolve
		r.s.resolve = func(name, addr string) (*ifaceInfo, error) {
			x, err := inner(name, addr)
			if err != nil {
				return nil, err
			}
			c := *x
			c.LL = ip(fmt.Sprintf("fe80::%d", i))
			return &c, nil
		}
		dbs = append(dbs, func() lsDB { return r.s.linkState(2) })
	}
	n.start()
	lsAgreeSR(t, lsOrigin{lsProtoISIS2, 0, 65000}, dbs, map[string]string{
		`^\[V\].*s0000.0000.0003.00\]\]$`:                              `srv6_capabilities=flags none`,
		`^\[S\].*s0000.0000.0003.00\]\]\[S\[(t0x0002\]\[)?sfc00:0:3:`:  `srv6_endpoint_behavior=.*algorithm 0 srv6_sid_structure=block`,
		`^\[T\].*s0000.0000.0001.00\]\].*pfc00:0:1::/48`:               `srv6_locator=algorithm 0 metric \d+ flags none`,
		`^\[E\].*N.*s0000.0000.0001.00\]\]\[R.*s0000.0000.0002.00\]\]`: `srv6_endx_sid=fc00:0:1:\S+ behavior End.X`,
		`^\[E\].*N.*s0000.0000.0003.00\]\]\[R`:                         `srv6_lan_endx_sid=fc00:0:3:\S+ behavior End.X neighbor 0000.0000.0002 `,
	})
}

func TestLinkStateSRv6AgreeOSPFv3(t *testing.T) {
	t.Parallel()
	for _, only := range []bool{false, true} {
		t.Run(fmt.Sprintf("only=%v", only), func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			l.prep = func(o *OSPF6) {
				n := srv6OSPF6Node(t, o, fmt.Sprintf("fc00:0:%d::/48", o.rid&0xff))
				go n.Run(l.ctx)
			}
			cfg := OSPF6Config{}
			cfg.ExtendedOnly = only
			link := func(seg string, net, n int) labIf6 {
				return labIf6{seg: seg, ll: fmt.Sprintf("fe80::%d:%d", net, n), cost: 10, bcast: seg == "lan"}
			}
			a := l.router("a", "192.0.2.1", cfg, link("ab", 1, 1))
			b := l.router("b", "192.0.2.2", cfg, link("ab", 1, 2), link("lan", 2, 2))
			c := l.router("c", "192.0.2.3", cfg, link("lan", 2, 3))
			d := l.router("d", "192.0.2.4", cfg, link("lan", 2, 4))
			lsAgreeSR(t, lsOrigin{lsProtoOSPF6, 0, 65000}, []func() lsDB{a.linkState, b.linkState, c.linkState, d.linkState}, map[string]string{
				`^\[V\].*r192.0.2.4\]\]$`:                       `node_msd=type-41:10 type-45:10 .*srv6_capabilities=flags none`,
				`^\[S\].*r192.0.2.4\]\]\[S\[sfc00:0:4:`:         `srv6_endpoint_behavior=End\S* algorithm 0 srv6_sid_structure=block`,
				`^\[T\].*r192.0.2.1\]\].*o0x01.*pfc00:0:1::/48`: `srv6_locator=algorithm 0 metric 0`,
				`^\[E\].*N.*r192.0.2.1\]\]\[R.*r192.0.2.2\]\]`:  `srv6_endx_sid=fc00:0:1:\S+ behavior End.X`,
				`^\[E\].*N.*r192.0.2.4\]\]\[R`:                  `srv6_lan_endx_sid=fc00:0:4:\S+ behavior End.X neighbor 192.0.2.\d`,
			})
		})
	}
}

func TestLinkStateSRAgreeOSPFv3(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	host := func(n int) string { return fmt.Sprintf("2001:db8::%d/128", n) }
	mk := func(name string, n int, ifs ...labIf6) *OSPF6 {
		c := srLoopMap(map[string]uint32{host(n): uint32(n)})
		if n == 1 {
			c.Mapping = []SRMap{{Prefix: "2001:db8:200::/128", Index: 100, Range: 16}}
		}
		_, o := l.srRouter(name, fmt.Sprint("192.0.2.", n), OSPF6Config{}, c, append(ifs, labIf6{addr: host(n), loop: true})...)
		return o
	}
	a := mk("a", 1, labIf6{seg: "ab", ll: "fe80::1:1", cost: 10})
	b := mk("b", 2, labIf6{seg: "ab", ll: "fe80::1:2", cost: 10}, labIf6{seg: "lan", ll: "fe80::2:2", cost: 10, bcast: true})
	c := mk("c", 3, labIf6{seg: "lan", ll: "fe80::2:3", cost: 10, bcast: true})
	lsAgreeSR(t, lsOrigin{lsProtoOSPF6, 0, 65000}, []func() lsDB{a.linkState, b.linkState, c.linkState}, map[string]string{
		`^\[V\].*r192.0.2.3\]\]$`:                        `sr_capabilities=16000-23999 sr_algorithms=0 sr_local_block=15000-15999`,
		`^\[E\].*N.*r192.0.2.1\]\]\[R.*r192.0.2.2\]\]`:   `adjacency_sid=label \d+ weight 0 flags V,L`,
		`^\[T\].*r192.0.2.3\]\].*2001:db8::3/128`:        `prefix_sid=index 3 algorithm 0 flags none prefix_attributes=.*N`,
		`^\[T\].*r192.0.2.1\]\]\[P\[p2001:db8:200::/128`: `prefix_sid_range=size 16 flags none: index 100 algorithm 0 flags M`,
	})
}

// SIDs of others are kept and listed; what breaks the syntax of the NLRI is not.
func TestLinkStateSIDRoutes(t *testing.T) {
	b, se, _ := lsBGP(t)
	v := binary.BigEndian.AppendUint64([]byte{7}, 5)
	v = appendLSTLV(v, lsTLVLocalNode, (&lsNodeDesc{AS: 65002, ID: []byte{192, 0, 2, 9}}).encode())
	good := appendLSTLV(nil, lsSID, appendLSTLV(v, lsTLVSID, ip("2001:db8:51d::1").AsSlice()))
	bad := appendLSTLV(nil, lsSID, appendLSTLV(appendLSTLV(slices.Clone(v), lsTLVSID, ip("2001:db8:51d::2").AsSlice()), lsTLVMTID, []byte{0, 2}))
	lsHandle(t, b, se, lsUpdate(&pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}}, LinkState: encodeLSAttr([]lsTLV{{lsTLVBehavior, []byte{0, 5, 0, 0}}})}, append(good, bad...), nil))
	rs, err := b.LinkState(url.Values{"type": {"srv6-sid"}})
	if err != nil || len(rs) != 1 {
		t.Fatalf("%v %+v", err, rs)
	}
	r := rs[0]
	if r.NLRIType != "srv6-sid" || r.Protocol != "bgp" || !strings.HasPrefix(r.Prefix, "[S][B][I0x5][N[c65002][r192.0.2.9]][S[s2001:db8:51d::1]]") ||
		len(r.Descriptors) != 1 || r.Descriptors[0] != (LSField{lsTLVSID, "srv6_sid", "2001:db8:51d::1"}) || len(r.Attributes) != 1 || r.Attributes[0].Value != "End.X algorithm 0" {
		t.Errorf("%+v", r)
	}
	if rs, _ := b.LinkState(url.Values{"type": {"node"}}); len(rs) != 0 {
		t.Errorf("listed as a node: %+v", rs)
	}
}

// The producer puts SIDs into BGP, counts them and takes them back.
func TestLinkStateProducerSIDs(t *testing.T) {
	b, _, _ := lsBGP(t)
	o, add := lsTestLSDB6(1, false, false)
	add(lsa6Router, 0, 0, 1, encodeRouter6LSA(0, ospf6OptR|ospf6OptV6, nil))
	end := srv6SID{SID: ip("fc00:0:1::1"), Behavior: sidEnd}
	add(lsa6Locator, 0, 0, 1, encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:1::/48"), Type: loc6Intra}, &end))
	p := &lsProducer{log: discardLogger()}
	p.set(b, 65000, []*lsFeed{{proto: lsProtoOSPF6, read: func() lsDB { return o.linkState() }}})
	now := time.Now()
	p.tick(now)
	if s := p.status(now); len(s) != 1 || s[0].SIDs != 1 || s[0].Prefixes6 != 1 || s[0].Nodes != 1 {
		t.Fatalf("%+v", s)
	}
	if rs, _ := b.LinkState(url.Values{"type": {"srv6-sid"}}); len(rs) != 1 {
		t.Fatalf("%+v", rs)
	}
	delete(o.lsdb, lsa6Key{Type: lsa6Locator, Adv: 1})
	p.tick(now.Add(time.Minute))
	if rs, _ := b.LinkState(url.Values{"type": {"srv6-sid"}}); len(rs) != 0 {
		t.Errorf("still there: %+v", rs)
	}
}

// Parts of a definition that RFC 9351 does not take as an IGP may send them: flags of
// another length than whole words, empty parts, flags in the second piece of a split one.
func TestLinkStateFlexParts(t *testing.T) {
	var ds lsFlexDefs
	ds.add([]byte{128, 0, 0, 1}, []otlv{{flexSubExcludeAny, nil}, {flexSubExcludeSRLG, nil}, {flexSubFlags, []byte{0}}}, true)
	ds.add([]byte{128, 0, 0, 1}, []otlv{{flexSubFlags, []byte{0x80, 1}}}, true)
	ds.add([]byte{129, 0, 0, 1}, []otlv{{flexSubFlags, nil}}, true)
	ts := ds.tlvs(lsProtoISIS2)
	if len(ts) != 2 || !slices.Equal(ts[0].V, srHex(t, "80 00 00 01  0410 0004 00000000  0413 0004 80010000")) || !slices.Equal(ts[1].V, []byte{129, 0, 0, 1}) {
		t.Errorf("%x", ts)
	}
}
