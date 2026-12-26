package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

func TestEVPNMcastRoutes(t *testing.T) {
	rd := rdIP(ip("192.0.2.1"), 10)
	esi := mhTestESI
	for _, c := range []struct {
		r    evpnRoute
		size int
	}{
		{evpnRoute{Type: evpnSMET, IP: ip("192.0.2.1"), Tail: []byte{mcV2 | mcV3 | mcExclude}}, 8 + 4 + 1 + 1 + 1 + 4 + 1},
		{evpnRoute{Type: evpnSMET, IP: ip("192.0.2.1"), Grp: ip("239.1.1.1"), Tail: []byte{mcV2}}, 8 + 4 + 1 + 1 + 4 + 1 + 4 + 1},
		{evpnRoute{Type: evpnSMET, IP: ip("2001:db8::1"), Src: ip("2001:db8::5"), Grp: ip("ff3e::1"), Tail: []byte{mcV2}}, 8 + 4 + 1 + 16 + 1 + 16 + 1 + 16 + 1},
		{evpnRoute{Type: evpnJoinSync, ESI: esi, IP: ip("192.0.2.1"), Src: ip("198.51.100.5"), Grp: ip("232.1.1.1"), Tail: []byte{mcV3}}, 8 + 10 + 4 + 5 + 5 + 5 + 1},
		{evpnRoute{Type: evpnLeaveSync, ESI: esi, IP: ip("192.0.2.1"), Grp: ip("239.1.1.1"), Tail: []byte{1, 2, 3, 4, 40, mcV2}}, 8 + 10 + 4 + 1 + 5 + 5 + 6},
	} {
		c.r.RD = rd
		n, extra := c.r.nlri()
		wire := appendEVPNNLRI(nil, n, extra)
		if wire[0] != c.r.Type || int(wire[1]) != c.size || len(wire) != c.size+2 {
			t.Errorf("%v: %d octets, want %d: %x", &c.r, len(wire)-2, c.size, wire)
		}
		x := map[nlri][]byte{}
		ns, err := decodeEVPNNLRI(wire, x)
		if err != nil || len(ns) != 1 {
			t.Fatal(err)
		}
		if again := appendEVPNNLRI(nil, ns[0], x[ns[0]]); !bytes.Equal(again, wire) {
			t.Errorf("a reflector would send %x for %x", again, wire)
		}
		r, err := evpnFromKey(ns[0].EVPN, x[ns[0]])
		if err != nil {
			t.Fatal(err)
		}
		if r.Type != c.r.Type || r.IP != c.r.IP || r.Src != c.r.Src || r.Grp != c.r.Grp || r.ESI != c.r.ESI || !bytes.Equal(r.Tail, c.r.Tail) {
			t.Errorf("read %+v, want %+v", r, c.r)
		}
		// other flags are the same route
		f := bytes.Clone(wire)
		f[len(f)-1] ^= mcExclude
		y := map[nlri][]byte{}
		ns2, err := decodeEVPNNLRI(f, y)
		if err != nil || ns2[0] != ns[0] {
			t.Errorf("a route with other flags is another route")
		}
		for i := 2; i < len(wire); i++ { // shorter
			b := bytes.Clone(wire[:i])
			b[1] = byte(i - 2)
			if _, err := decodeEVPNNLRI(b, map[nlri][]byte{}); err == nil {
				t.Errorf("%x accepted", b)
			}
		}
		if s := r.String(); s == "" || strings.Contains(s, "invalid") {
			t.Errorf("text %q", s)
		} else {
			t.Log(s)
		}
	}
}

func TestEVPNMcastFlags(t *testing.T) {
	g4, g6 := ip("239.1.1.1"), ip("ff0e::1")
	s4 := ip("198.51.100.1")
	for _, c := range []struct {
		f        uint8
		src, grp netip.Addr
		ok       bool
	}{
		{mcV2, netip.Addr{}, g4, true}, {mcV3 | mcExclude, netip.Addr{}, g4, true}, {mcV3, s4, g4, true}, {mcV2, netip.Addr{}, g6, true},
		{0, netip.Addr{}, g4, false}, {mcV2, s4, g4, false},
	} {
		if got := mcFlagsOK(c.f, c.src, c.grp); got != c.ok {
			t.Errorf("flags %x of (%v,%v): %v", c.f, c.src, c.grp, got)
		}
	}
	for _, s := range []string{"65000:100", "4200000001:9", ""} {
		rt := uint64(0x0102_c0000201_0007) // 192.0.2.1:7, from another implementation
		if s != "" {
			var err error
			if rt, err = parseRouteTarget(s); err != nil {
				t.Fatal(err)
			}
		}
		if got, ok := eviRTFrom([]uint64{encapVXLAN(), eviRT(rt)}); !ok || got != rt || isRouteTarget(eviRT(rt)) {
			t.Errorf("evi-rt of %s: %x %v", s, got, ok)
		}
		if _, ok := eviRTFrom([]uint64{eviRT(rt), eviRT(rt + 1)}); ok {
			t.Error("two EVI-RT communities")
		}
	}
	if a, b := mcastFlagsFrom([]uint64{mcastFlagsEC(true, false)}); !a || b {
		t.Error("multicast flags community")
	}
	if got := binary.BigEndian.AppendUint64(nil, mcastFlagsEC(true, true)); hex.EncodeToString(got) != "0609000300000000" {
		t.Errorf("%x", got)
	}
}

func TestMcFrames(t *testing.T) {
	mac := hwaddr("02:00:5e:10:00:01")
	for _, c := range []struct {
		dst  netip.Addr
		body []byte
		typ  byte
	}{
		{allHostsGroup, encodeIGMPQuery(netip.Addr{}, 100, true, 2, 125, nil), igmpQuery},
		{igmpV3ReportDest, encodeIGMPReportV3([]igmpRecord{{Type: igmpToExclude, Group: ip("239.1.1.1")}}), igmpReportV3},
		{allNodesGroup6, encodeMLDQuery(netip.Addr{}, mcQueryResp, true, 2, 125, nil), igmpQuery},
		{mldV2ReportDest, encodeMLDReportV2([]igmpRecord{{Type: igmpAllowNew, Group: ip("ff3e::1"), Sources: []netip.Addr{ip("2001:db8::1")}}}), igmpReportV3},
	} {
		f := mcFrame(mac, c.dst, c.body)
		h, ok := mcParseFrame(f)
		if !ok || h.Msg == nil || h.Msg.Type != c.typ || h.V6 != c.dst.Is6() {
			t.Fatalf("to %v: %+v %v %x", c.dst, h, ok, f)
		}
		for i := range f {
			mcParseFrame(f[:i])
		}
		g := bytes.Clone(f)
		g[len(g)-1] ^= 1
		if _, ok := mcParseFrame(g); ok {
			t.Error("bad checksum accepted")
		}
	}
}

func TestMDBMessage(t *testing.T) {
	e := mdbEntry{Grp: ip("239.1.1.1"), Src: ip("198.51.100.1"), Dst: ip("192.0.2.2")}
	b := mdbMsg(7, 7, e)
	if b[0] != 7 || binary.NativeEndian.Uint32(b[4:]) != 7 {
		t.Errorf("%x", b)
	}
	a := parseAttrs(b[brPortMsgLen:])
	x := a[mdbaSetEntry]
	if len(x) != mdbEntryLen || !bytes.Equal(x[8:12], e.Grp.AsSlice()) || binary.BigEndian.Uint16(x[24:]) != 0x0800 {
		t.Errorf("entry %x", x)
	}
	n := parseAttrs(a[mdbaSetEntryAttrs])
	if !bytes.Equal(n[mdbeAttrSource], e.Src.AsSlice()) || !bytes.Equal(n[mdbeAttrDst], e.Dst.AsSlice()) {
		t.Errorf("attributes %v", n)
	}
}

// The program against frames, alive and dead.
func TestMcProgram(t *testing.T) {
	const dev = 9
	ports, groups, lease := newVMHash(4, mcPortLen), newVMHash(mcGroupLen, 4), newVMArray(1, 8)
	vm := &bpfVM{maps: map[int]*vmMap{1: ports, 2: groups, 3: lease}, tails: map[int][]int32{4: {tcActUnspec, tcActShot}}, now: 100}
	binary.NativeEndian.PutUint64(lease.arr[0], 200)
	code, err := mcProgram(1, 2, 3, 4).assemble()
	if err != nil {
		t.Fatal(err)
	}
	set := func(flags uint32) { ports.hash[string(nlU32(dev))] = mcPortValue(flags) }
	entry := func(g, s string, v byte) {
		k := mcKey{Grp: ip(g)}
		if s != "" {
			k.Src = ip(s)
		}
		groups.hash[string(mcGroupKey(dev, k))] = []byte{v, 0, 0, 0}
	}
	entry("239.1.1.1", "", 1)
	entry("239.1.1.1", "198.51.100.9", 0)
	entry("239.1.1.2", "", 0)
	entry("239.1.1.3", "", mcGroupFlood)
	entry("ff0e::1", "", 1)
	data := func(src, dst string) []byte {
		s, d := ip(src), ip(dst)
		b := []byte{1, 0, 0x5e, 1, 1, 1, 2, 0, 0, 0, 0, 1, 8, 0}
		if d.Is4() {
			h := make([]byte, 40)
			h[0], h[9] = 0x45, 17
			copy(h[12:], s.AsSlice())
			copy(h[16:], d.AsSlice())
			return append(b, h...)
		}
		b[0], b[1], b[12], b[13] = 0x33, 0x33, 0x86, 0xdd
		h := make([]byte, 60)
		h[0], h[6] = 0x60, 17
		copy(h[8:], s.AsSlice())
		copy(h[24:], d.AsSlice())
		return append(b, h...)
	}
	const pass, drop, flood = "pass", "drop", "flood"
	run := func(f []byte) string {
		t.Helper()
		res, err := vm.runProg(code, vmRun{frame: f, tc: true, ifindex: dev})
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case int32(res.verdict) == tcActShot:
			return drop
		case !bytes.Equal(res.frame, f):
			if !bytes.Equal(res.frame[:6], []byte{255, 255, 255, 255, 255, 255}) || !bytes.Equal(res.frame[6:], f[6:]) {
				t.Fatalf("frame became %x", res.frame)
			}
			return flood
		}
		return pass
	}
	mac := hwaddr("02:00:00:00:00:01")
	rep4 := mcFrame(mac, igmpV3ReportDest, encodeIGMPReportV3([]igmpRecord{{Type: igmpToExclude, Group: ip("239.1.1.1")}}))
	rep2 := mcFrame(mac, ip("239.1.1.2"), encodeIGMPReportV2(ip("239.1.1.2")))
	rep6 := mcFrame(mac, mldV2ReportDest, encodeMLDReportV2([]igmpRecord{{Type: igmpToExclude, Group: ip("ff0e::1")}}))
	done := mcFrame(mac, allRoutersGroup6, encodeMLDReport(icmp6MLDDone, ip("ff0e::1")))
	uni := data("198.51.100.1", "198.51.100.2")
	uni[0] = 2
	bc := data("198.51.100.1", "239.1.1.2")
	copy(bc, []byte{255, 255, 255, 255, 255, 255})
	ns := data("fe80::1", "ff02::1:ff00:1")
	ns[14+6] = 58
	type want struct {
		name                       string
		f                          []byte
		alive, rest, dead, off, tx string // tx: a segment's port with a dead daemon
	}
	for _, w := range []want{
		{"group", data("198.51.100.1", "239.1.1.1"), pass, pass, flood, flood, pass},
		{"excluded source", data("198.51.100.9", "239.1.1.1"), drop, drop, flood, flood, pass},
		{"nobody", data("198.51.100.1", "239.1.1.2"), drop, drop, flood, flood, pass},
		{"list being changed", data("198.51.100.1", "239.1.1.3"), flood, flood, flood, flood, ""},
		{"unknown", data("198.51.100.1", "239.9.9.9"), drop, pass, flood, flood, pass},
		{"v6", data("2001:db8::1", "ff0e::1"), pass, pass, flood, flood, pass},
		{"v6 unknown", data("2001:db8::1", "ff0e::2"), drop, pass, flood, flood, pass},
		{"link-local", data("198.51.100.1", "224.0.0.5"), pass, pass, pass, pass, pass},
		{"link-local v6", ns, pass, pass, pass, pass, pass},
		{"igmp", rep4, drop, pass, "", pass, pass},
		{"igmp to the group", rep2, drop, drop, flood, flood, pass},
		{"mld", rep6, drop, pass, "", pass, pass},
		{"mld done", done, drop, pass, "", pass, pass},
		{"unicast", uni, pass, pass, pass, pass, pass},
		{"broadcast", bc, pass, pass, pass, pass, pass},
		{"short", uni[:10], pass, pass, pass, pass, pass},
	} {
		check := func(state, want string) {
			t.Helper()
			if got := run(w.f); want != "" && got != want {
				t.Errorf("%s, %s: %s, want %s", w.name, state, got, want)
			}
		}
		vm.now, vm.tails[4] = 100, []int32{tcActUnspec, tcActShot}
		set(mcFSelective | mcFQuiet4 | mcFQuiet6)
		check("alive", w.alive)
		set(mcFSelective | mcFRest4 | mcFRest6)
		check("with vteps that take all", w.rest)
		set(mcFSelective | mcFQuiet4 | mcFQuiet6)
		vm.now = 300
		check("lease over", w.dead)
		vm.now, vm.tails[4] = 100, nil
		check("process gone", w.dead)
		set(mcFHosts | mcFSelective)
		check("segment, process gone", w.tx)
		vm.tails[4] = []int32{tcActUnspec, tcActShot}
		set(0)
		check("not selective", w.off)
		delete(ports.hash, string(nlU32(dev)))
		check("other device", pass)
	}
}

func mcRouteSeeds() (out [][]byte) {
	for _, r := range []evpnRoute{
		{Type: evpnSMET, IP: ip("192.0.2.1"), Tail: []byte{mcV2 | mcV3 | mcExclude}},
		{Type: evpnSMET, IP: ip("2001:db8::1"), Src: ip("2001:db8::5"), Grp: ip("ff3e::1"), Tail: []byte{mcV2}},
		{Type: evpnJoinSync, IP: ip("192.0.2.1"), Src: ip("198.51.100.5"), Grp: ip("232.1.1.1"), Tail: []byte{mcV3}},
		{Type: evpnLeaveSync, IP: ip("192.0.2.1"), Grp: ip("239.1.1.1"), Tail: []byte{1, 2, 3, 4, 40, mcV2}},
	} {
		n, extra := r.nlri()
		out = append(out, appendEVPNNLRI(nil, n, extra))
	}
	return out
}

func mcFrameSeeds() [][]byte {
	mac := hwaddr("02:00:00:00:00:01")
	return [][]byte{
		mcFrame(mac, igmpV3ReportDest, encodeIGMPReportV3([]igmpRecord{{Type: igmpToInclude, Group: ip("232.1.1.1"), Sources: []netip.Addr{ip("198.51.100.5")}}})),
		mcFrame(mac, mldV2ReportDest, encodeMLDReportV2([]igmpRecord{{Type: igmpIsExclude, Group: ip("ff0e::1")}})),
		mcFrame(mac, allRoutersGroup, encodeIGMPLeave(ip("239.1.1.1"))),
	}
}
