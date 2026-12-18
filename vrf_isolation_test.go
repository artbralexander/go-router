package main

import (
	"bytes"
	"slices"
	"testing"
)

// The unreachable default that keeps a VRF table's lookups out of the main table.
func TestVRFUnreachableMsg(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, typ := range []uint16{rtmNewRoute, rtmDelRoute} {
			m := vrfUnreachableMsg(typ, 1001, v6)
			var l FwdLookup
			if err := parseRouteGet(m, &l, func(int) string { return "" }); err != nil {
				t.Fatal(err)
			}
			wantPfx, fam := "0.0.0.0/0", byte(afINET)
			if v6 {
				wantPfx, fam = "::/0", afINET6
			}
			if m[0] != fam || m[1] != 0 || l.Prefix != wantPfx || l.Type != "unreachable" || l.Table != 1001 ||
				l.Metric != 4278198272 || l.Proto != "boot" || l.Gateway != "" || l.Iface != "" {
				t.Errorf("v6=%v typ=%d: %+v", v6, typ, l)
			}
			// a table above 255 travels in RTA_TABLE only; a delete names no scope
			if m[4] != 0 {
				t.Errorf("rtm_table %d", m[4])
			}
			if wantScope := map[uint16]byte{rtmNewRoute: rtScopeUniverse, rtmDelRoute: rtScopeNowhere}[typ]; m[6] != wantScope {
				t.Errorf("scope %d", m[6])
			}
		}
	}
	// a small table id goes in the header too
	if m := vrfUnreachableMsg(rtmNewRoute, 10, false); m[4] != 10 || !bytes.Equal(rtattrs(t, m)[rtaTable], nlU32(10)) {
		t.Errorf("table 10: % x", m)
	}
	// the RIB's own discard default (protocol static, no metric) differs, so a
	// delete of one never removes the other
	r := routeMsg(rtmDelRoute, &Route{Prefix: pfx("0.0.0.0/0"), Type: "unreachable", Proto: "static"}, 1001)
	if r[5] == vrfUnreachableMsg(rtmDelRoute, 1001, false)[5] {
		t.Error("RIB discard routes use the same protocol as the VRF unreachable default")
	}
}

// On VPP, a VRF's table is a FIB of its own: VPP creates it with a default
// entry that drops, and never looks into another table. The router writes no
// default of its own there (the kernel's unreachable default is not a RIB
// route, so the tee never sees it), and a configured discard default still
// reaches VPP as one.
func TestVPPVRFTableDropsUnmatched(t *testing.T) {
	d, f, log := vppRig(t)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	vrf := &vppTeeFIB{inner: orderFIB{log}, dp: d, table: 1001}
	_ = vrf.Replace(rt("10.40.0.0/16", "10.1.0.2", 5))
	d.sync()
	ops := f.take()
	if !slices.Contains(ops, "table add 1001 v6=false") {
		t.Fatalf("VRF table not created in VPP: %q", ops)
	}
	for _, p := range []string{"0.0.0.0/0", "::/0"} {
		if r := f.route(1001, p); r != nil {
			t.Errorf("default %s written into the VRF table: %+v", p, r)
		}
	}
	_ = vrf.Replace(&Route{Prefix: pfx("0.0.0.0/0"), Type: "unreachable", Proto: "static"})
	d.sync()
	if r := f.route(1001, "0.0.0.0/0"); r == nil || len(r.Paths) != 1 || r.Paths[0].Type != vppPathUnreach {
		t.Errorf("configured discard default: %+v", r)
	}
}
