package main

import (
	"bytes"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// attributes of an object of a database, by TLV
func lsAttrOf(t *testing.T, db lsDB, o lsOrigin, key string) map[uint16][][]byte {
	t.Helper()
	for n, a := range db.objects(o) {
		if s := n.String(); s[:strings.LastIndex(s, "/")] == key {
			out := map[uint16][][]byte{}
			ts, err := parseLSTLVs(a)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range ts {
				out[x.T] = append(out[x.T], x.V)
			}
			return out
		}
	}
	t.Errorf("no object %s", key)
	return nil
}

func lsHexAttrs(t *testing.T, got map[uint16][][]byte, want map[uint16][]string) {
	t.Helper()
	for typ, w := range want {
		if len(got[typ]) != len(w) {
			t.Errorf("tlv %d: %x, want %v", typ, got[typ], w)
			continue
		}
		for i := range w {
			if !bytes.Equal(got[typ][i], srHex(t, w[i])) {
				t.Errorf("tlv %d: %x, want %s", typ, got[typ][i], w[i])
			}
		}
	}
}

// The bytes are laid out by hand from the figures of RFC 9085.
func TestLinkStateSRFromISIS(t *testing.T) {
	reach := func(nbr byte, metric byte, subs ...[]byte) []byte {
		b := bytes.Join(subs, nil)
		return append([]byte{0, 0, 0, 0, 0, nbr, 0, 0, 0, metric, byte(len(b))}, b...)
	}
	val := func(b []byte) []byte { return b[2:] }
	capa := val(isisRouterCap(ip("192.0.2.1"), 0, isisSRCap([]SRBlock{{16000, 23999}, {30000, 30099}}), appendTLV(nil, isisSubSRAlgo, []byte{0, 1}),
		isisSRLB(SRBlock{15000, 15999}), appendTLV(nil, isisSubSRMSPref, []byte{99}), appendTLV(nil, 23, []byte{1, 10})))
	subs := slices.Concat(isisPrefixSID(srPrefixSID{Index: 131, Algo: 128, Node: true}), []byte{isisSubPfxAttr, 1, isisAttrN}, isisPrefixSID(srPrefixSID{Index: 3, Node: true}),
		[]byte{isisSubPfxSID, 5, 0x08, 0, 1, 2, 3}, []byte{11, 4, 192, 0, 2, 1}) // the third SID has V without L: nobody may use it
	prefix := append([]byte{0, 0, 0, 0, 0x40 | 32, 192, 0, 2, 1, byte(len(subs))}, subs...)
	s := lsISISTestDB(map[string][]tlv{
		"0000000000010000": {{tlvRouterCap, capa},
			{tlvExtISReach, reach(2, 10, isisAdjSID(srAdjSID{Label: 24001}), []byte{15, 2, 1, 8})},
			{tlvExtISReach, reach(2, 10, isisAdjSID(srAdjSID{Label: 24002, V6: true, Weight: 5}))},
			{tlvExtISReach, reach(3, 5, isisAdjSID(srAdjSID{Label: 24003, LAN: true, Nbr: sysID{0, 0, 0, 0, 0, 9}}))},
			{tlvExtIPReach, prefix}, {tlvExtIPReach, []byte{0, 0, 0, 1, 24, 198, 51, 100}},
			{tlvSRBinding, val(isisBinding(srMapping{Prefix: pfx("198.51.100.0/24"), Index: 100, Range: 32}))},
			{tlvSRBinding, val(isisBinding(srMapping{Prefix: pfx("203.0.113.0/32"), Index: 200, Range: 16}))}},
		"0000000000010001": {{tlvRouterCap, val(isisRouterCap(ip("192.0.2.1"), 0, isisSRCap([]SRBlock{{40000, 40999}})))}}, // the first fragment's counts
		"0000000000020000": {{tlvExtISReach, reach(1, 20)}}, "0000000000030000": {{tlvExtISReach, reach(1, 5)}},
	})
	o := lsOrigin{lsProtoISIS2, 0, 65000}
	db := s.linkState(2)
	const me = "[N[c65000][s0000.0000.0001.00]]"
	lsHexAttrs(t, lsAttrOf(t, db, o, "[V][L2][I0x0]"+me), map[uint16][]string{
		lsTLVSRCap:  {"c0 00  001f40 0489 0003 003e80  000064 0489 0003 007530"},
		lsTLVSRAlgo: {"00 01"}, lsTLVSRLB: {"00 00 0003e8 0489 0003 003a98"}, lsTLVSRMSPref: {"63"}, lsTLVNodeMSD: {"01 0a"}})
	link := "[E][L2][I0x0]" + me + "[R[c65000][s0000.0000.0002.00]][L]"
	lsHexAttrs(t, lsAttrOf(t, db, o, link), map[uint16][]string{ // repeated for want of room: one object with both SIDs
		lsTLVAdjSID: {"30 00 0000 005dc1", "b0 05 0000 005dc2"}, lsTLVLinkMSD: {"01 08"}})
	lsHexAttrs(t, lsAttrOf(t, db, o, "[E][L2][I0x0]"+me+"[R[c65000][s0000.0000.0003.00]][L]"), map[uint16][]string{
		lsTLVLANAdjSID: {"30 00 0000 000000000009 005dc3"}})
	loop := "[T][L2][I0x0]" + me + "[P[p192.0.2.1/32]]"
	lsHexAttrs(t, lsAttrOf(t, db, o, loop), map[uint16][]string{ // algorithm 0 first
		lsTLVPrefixSID: {"40 00 0000 00000003", "40 80 0000 00000083"}, lsTLVPfxAttr: {"20"}, lsTLVSourceID: {"c0000201"}})
	lsHexAttrs(t, lsAttrOf(t, db, o, "[T][L2][I0x0]"+me+"[P[p203.0.113.0/32]]"), map[uint16][]string{
		lsTLVRange: {"00 00 0010 0486 0008 00 00 0000 000000c8"}, lsTLVPrefixMetric: {}, lsTLVPrefixFlags: {}})
	got := lsTexts(db, o)
	for k, want := range map[string]string{
		"[V][L2][I0x0]" + me: "node_msd=type-1:10 node_flags=none sr_capabilities=16000-23999 30000-30099 flags I,V sr_algorithms=0 1 sr_local_block=15000-15999 srms_preference=99",
		link:                 "link_msd=type-1:8 igp_metric=10 adjacency_sid=label 24001 weight 0 flags V,L adjacency_sid=label 24002 weight 5 flags F,V,L",
		loop:                 "prefix_flags=none metric=0 prefix_sid=index 3 algorithm 0 flags N prefix_sid=index 131 algorithm 128 flags N prefix_attributes=N source_router_id=192.0.2.1",
		"[T][L2][I0x0]" + me + "[P[p198.51.100.0/24]]": "prefix_flags=none metric=1 prefix_sid_range=size 32 flags none: index 100 algorithm 0 flags none",
	} {
		if got[k] != want {
			t.Errorf("%s:\n got  %s\n want %s", k, got[k], want)
		}
	}
}

func TestLinkStateSRFromOSPF(t *testing.T) {
	lsa := func(typ uint8, area, id, adv uint32, body []byte) *ospfLSA {
		return buildLSA(lsaKey{typ, id, adv, area}, optE, initialSeq, body)
	}
	a, b := lsAddrU32("10.0.12.1"), lsAddrU32("10.0.12.2")
	pref := uint8(7)
	loop, ext := lsAddrU32("192.0.2.1"), lsAddrU32("203.0.113.1")
	sid := func(rt uint8, p string, x srPrefixSID) []byte {
		return encodeOSPFExtPrefix(ospfExtPrefix{RouteType: rt, Prefix: pfx(p), Node: x.Node, SIDs: []srPrefixSID{x}})
	}
	d := lsOSPFTestDB(1,
		lsa(lsaRouter, 0, 1, 1, encodeRouterLSA(0, []routerLink{{ID: 2, Data: a, Type: linkP2P, Metric: 10}, {ID: loop, Data: 0xffffffff, Type: linkStub}})),
		lsa(lsaRouter, 0, 2, 2, encodeRouterLSA(3, []routerLink{{ID: 1, Data: b, Type: linkP2P, Metric: 11}})),
		lsa(lsaOpaqueArea, 0, ospfOpaqueID(ospfOpaqueRI, 0), 1, encodeOSPFRI(ospfSRInfo{SRGB: []SRBlock{{16000, 23999}}, SRLB: []SRBlock{{15000, 15999}}, Algos: []uint8{0}, Pref: &pref})),
		lsa(lsaOpaqueArea, 0, ospfOpaqueID(ospfOpaqueLink, 1), 1, encodeOSPFExtLink(ospfExtLink{Type: linkP2P, ID: 2, Data: a, SIDs: []srAdjSID{{Label: 24001, Weight: 3}, {Label: 24002, LAN: true, NbrRID: 9}}})),
		lsa(lsaOpaqueArea, 0, ospfOpaqueID(ospfOpaquePfx, 5), 1, sid(ospfRTIntra, "192.0.2.1/32", srPrefixSID{Index: 99})), // the lower ID counts
		lsa(lsaOpaqueArea, 0, ospfOpaqueID(ospfOpaquePfx, 1), 1, sid(ospfRTIntra, "192.0.2.1/32", srPrefixSID{Index: 1, Node: true, NoPHP: true})),
		lsa(lsaOpaqueArea, 0, ospfOpaqueID(ospfOpaquePfx, 2), 1, encodeOSPFExtPrefix(ospfExtPrefix{Prefix: pfx("198.51.100.0/32"), Range: 8, Inter: true, SIDs: []srPrefixSID{{Index: 40, Mapped: true}}})),
		lsa(lsaOpaqueArea, 0, ospfOpaqueID(ospfOpaquePfx, 3), 2, sid(ospfRTInter, "10.50.0.1/32", srPrefixSID{Index: 50})),
		lsa(lsaSummary, 0, lsAddrU32("10.50.0.1"), 2, encodeSummaryLSA(0xffffffff, 30)),
		lsa(lsaExternal, 0, ext, 2, encodeExternalLSATag(0xffffffff, 20, true, 0, 0)),
		lsa(lsaOpaqueAS, 0, ospfOpaqueID(ospfOpaquePfx, 4), 2, sid(ospfRTExt, "203.0.113.1/32", srPrefixSID{Index: 60})),
		lsa(lsaOpaqueArea, 0, ospfOpaqueID(ospfOpaquePfx, 1), 8, encodeOSPFExtPrefix(ospfExtPrefix{Prefix: pfx("198.51.100.64/32"), Range: 8, SIDs: []srPrefixSID{{Index: 70}}}))) // nobody reaches 8
	o := lsOrigin{lsProtoOSPF, 0, 65000}
	db := d.linkState()
	const me, r2 = "[N[c65000][a0.0.0.0][r0.0.0.1]]", "[N[c65000][a0.0.0.0][r0.0.0.2]]"
	lsHexAttrs(t, lsAttrOf(t, db, o, "[V][O][I0x0]"+me), map[uint16][]string{lsTLVSRCap: {"00 00 001f40 0489 0003 003e80"}, lsTLVSRAlgo: {"00"}, lsTLVSRLB: {"00 00 0003e8 0489 0003 003a98"}, lsTLVSRMSPref: {"07"}})
	lsHexAttrs(t, lsAttrOf(t, db, o, "[E][O][I0x0]"+me+"[R[c65000][a0.0.0.0][r0.0.0.2]][L[i10.0.12.1][n10.0.12.2]]"), map[uint16][]string{
		lsTLVAdjSID: {"60 03 0000 005dc1"}, lsTLVLANAdjSID: {"60 00 0000 00000009 005dc2"}})
	lsHexAttrs(t, lsAttrOf(t, db, o, "[T][O][I0x0]"+me+"[P[o0x01][p192.0.2.1/32]]"), map[uint16][]string{lsTLVPrefixSID: {"40 00 0000 00000001"}, lsTLVPfxAttr: {"40"}})
	got := lsTexts(db, o)
	for k, want := range map[string]string{
		"[V][O][I0x0]" + r2: "node_flags=external, abr",
		"[T][O][I0x0]" + me + "[P[o0x01][p192.0.2.1/32]]":              "metric=0 prefix_sid=index 1 algorithm 0 flags NP prefix_attributes=N",
		"[T][O][I0x0]" + me + "[P[p198.51.100.0/32]]":                  "prefix_sid_range=size 8 flags IA: index 40 algorithm 0 flags M",
		"[T][O][I0x0]" + r2 + "[P[o0x02][p10.50.0.1/32]]":              "metric=30 prefix_sid=index 50 algorithm 0 flags none prefix_attributes=none",
		"[T][O][I0x0][N[c65000][r0.0.0.2]][P[o0x04][p203.0.113.1/32]]": "metric=20 prefix_sid=index 60 algorithm 0 flags none prefix_attributes=none",
	} {
		if got[k] != want {
			t.Errorf("%s:\n got  %s\n want %s", k, got[k], want)
		}
	}
	for k := range got {
		if strings.Contains(k, "198.51.100.64") {
			t.Errorf("a range of a router that is gone: %s", k)
		}
	}
}

// lsAgreeSR waits until all routers derive the same objects and these have what want asks
// for: patterns of an object's name and of its attributes.
func lsAgreeSR(t *testing.T, o lsOrigin, dbs []func() lsDB, want map[string]string) {
	t.Helper()
	var last map[string]string
	missing := ""
	ok := func() bool {
		last = lsTexts(dbs[0](), o)
		for i, d := range dbs[1:] {
			if !reflect.DeepEqual(last, lsTexts(d(), o)) {
				missing = "router " + string(rune('1'+i)) + " differs from router 0"
				return false
			}
		}
		for k, v := range want {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(last)), func(x string) bool {
				return regexp.MustCompile(k).MatchString(x) && regexp.MustCompile(v).MatchString(last[x])
			}) {
				missing = k + " with " + v
				return false
			}
		}
		return true
	}
	for end := time.Now().Add(40 * time.Second); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s\n%v", missing, last)
		}
	}
}

func TestLinkStateSRAgreeOSPF(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	c1 := srLoopMap(map[string]uint32{"192.0.2.1/32": 1})
	c1.Mapping = []SRMap{{Prefix: "192.0.2.64/32", Index: 100, Range: 16}}
	_, r1 := l.srRouter("r1", "192.0.2.1", OSPFConfig{}, c1, labIf{seg: "p", addr: "10.0.12.1/24"}, labIf{addr: "192.0.2.1/32", loop: true})
	_, r2 := l.srRouter("r2", "192.0.2.2", OSPFConfig{}, srLoopMap(map[string]uint32{"192.0.2.2/32": 2}), labIf{seg: "p", addr: "10.0.12.2/24"},
		labIf{seg: "lan", addr: "10.0.23.2/24", bcast: true}, labIf{addr: "192.0.2.2/32", loop: true})
	_, r3 := l.srRouter("r3", "192.0.2.3", OSPFConfig{}, srLoopMap(map[string]uint32{"192.0.2.3/32": 3}), labIf{seg: "lan", addr: "10.0.23.3/24", bcast: true}, labIf{addr: "192.0.2.3/32", loop: true})
	_, r4 := l.srRouter("r4", "192.0.2.4", OSPFConfig{}, srLoopMap(map[string]uint32{"192.0.2.4/32": 4}), labIf{seg: "lan", addr: "10.0.23.4/24", bcast: true}, labIf{addr: "192.0.2.4/32", loop: true})
	lsAgreeSR(t, lsOrigin{lsProtoOSPF, 0, 65000}, []func() lsDB{r1.linkState, r2.linkState, r3.linkState, r4.linkState}, map[string]string{
		`^\[V\].*r192.0.2.4\]\]$`:                       `sr_capabilities=16000-23999 sr_algorithms=0 sr_local_block=15000-15999`,
		`^\[V\].*r192.0.2.1\]\]$`:                       `srms_preference=128`,
		`^\[E\].*N.*r192.0.2.1\]\]\[R.*r192.0.2.2\]\]`:  `adjacency_sid=label \d+ weight 0 flags V,L`,
		`^\[E\].*N.*r192.0.2.3\]\]\[R.*\[d10.0.23.`:     `lan_adjacency_sid=label \d+ neighbor 192.0.2.\d weight 0 flags V,L`,
		`^\[T\].*r192.0.2.3\]\].*192.0.2.3/32`:          `prefix_sid=index 3 algorithm 0 flags none prefix_attributes=N`,
		`^\[T\].*r192.0.2.1\]\]\[P\[p192.0.2.64/32\]\]`: `prefix_sid_range=size 16 flags none: index 100 algorithm 0 flags M`,
	})
}

func TestLinkStateSRAgreeISIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	lan := func(name string) ISISIfaceConf { c := fastIf(name); c.Network = "broadcast"; return c }
	r := []*isisRouter{
		n.router(isisCfg("r1", "0001", "", loopIf("lo"), fastIf("e1")), isisIf{"lo", "", "192.0.2.1/32"}, isisIf{"e1", "p", "10.0.12.1/24"}),
		n.router(isisCfg("r2", "0002", "", loopIf("lo"), fastIf("e1"), lan("e2")), isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "p", "10.0.12.2/24"}, isisIf{"e2", "lan", "10.0.23.2/24"}),
		n.router(isisCfg("r3", "0003", "", loopIf("lo"), lan("e1")), isisIf{"lo", "", "192.0.2.3/32"}, isisIf{"e1", "lan", "10.0.23.3/24"}),
		n.router(isisCfg("r4", "0004", "", loopIf("lo"), lan("e1")), isisIf{"lo", "", "192.0.2.4/32"}, isisIf{"e1", "lan", "10.0.23.4/24"}),
	}
	var dbs []func() lsDB
	for i, x := range r {
		c := srLoopMap(map[string]uint32{"192.0.2." + string(rune('1'+i)) + "/32": uint32(i + 1)})
		if i == 0 {
			c.Mapping = []SRMap{{Prefix: "192.0.2.64/32", Index: 100, Range: 16}}
		}
		n.srOn(x, c)
		x.s.cfg.SR.AdvertiseMap = i == 0
		dbs = append(dbs, func() lsDB { return x.s.linkState(2) })
	}
	n.start()
	lsAgreeSR(t, lsOrigin{lsProtoISIS2, 0, 65000}, dbs, map[string]string{
		`^\[V\].*s0000.0000.0004.00\]\]$`:                               `sr_capabilities=16000-23999 flags I,V sr_algorithms=0 sr_local_block=15000-15999`,
		`^\[E\].*N.*s0000.0000.0001.00\]\]\[R.*s0000.0000.0002.00\]\]`:  `adjacency_sid=label \d+ weight 0 flags V,L`,
		`^\[E\].*N.*s0000.0000.0003.00\]\]\[R.*s0000.0000.000\d.0[1-9]`: `lan_adjacency_sid=label \d+ neighbor 0000.0000.000\d weight 0 flags V,L`,
		`^\[T\].*s0000.0000.0003.00.*192.0.2.3/32`:                      `prefix_sid=index 3 algorithm 0 flags N prefix_attributes=N`,
		`^\[T\].*s0000.0000.0001.00\]\]\[P\[p192.0.2.64/32\]\]`:         `^prefix_sid_range=size 16 flags none: index 100 algorithm 0 flags none$`,
	})
}
