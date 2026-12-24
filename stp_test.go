package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// ---------------------------------------------------------------- codecs

// The digests are those other implementations and the standard give for these mappings.
func TestMSTDigest(t *testing.T) {
	var def, one, mod mstVLANMap
	for v := 1; v < 4095; v++ {
		one[v], mod[v] = 1, uint16(v%32+1)
	}
	for _, c := range []struct {
		name string
		m    *mstVLANMap
		want string
	}{
		{"every VLAN in the CIST", &def, "ac36177f50283cd4b83821d8ab26de62"},
		{"every VLAN in MSTI 1", &one, "e13a80f11ed0856acd4ee3476941c73b"},
		{"VLAN mod 32 + 1", &mod, "9d145c267dbe9fb5d893441be3ba08ce"},
	} {
		if d := c.m.digest(); hex.EncodeToString(d[:]) != c.want {
			t.Errorf("%s: %x, want %s", c.name, d, c.want)
		}
	}
}

func testMSTBPDU() *mstBPDU {
	mac := swMAC(3)
	var m mstVLANMap
	m[10] = 1
	return &mstBPDU{MST: true, ConfigID: newMSTConfigID("campus", 7, &m), IntCost: 200, CISTBr: makeBridgeID(8192, mac), Hops: 19,
		BPDU: BPDU{Type: bpduRST, Version: 3, Flags: 0x7e, Root: makeBridgeID(4096, mac), Cost: 20000, Bridge: makeBridgeID(4096, mac), Port: 0x8001,
			MsgAge: 1 << 8, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8},
		MSTIs: []mstiMsg{{Flags: 0x7c, Root: makeBridgeID(4096|1, mac), Cost: 5, BridgePrio: 0x80, PortPrio: 0x40, Hops: 18}, {Flags: 0x0e, Root: makeBridgeID(2, mac), Hops: 20}}}
}

func TestMSTBPDURoundTrip(t *testing.T) {
	in := testMSTBPDU()
	raw := encodeMSTBPDU(in)
	if len(raw) != 38+64+2*16 || raw[2] != 3 || raw[3] != bpduRST || raw[35] != 0 || raw[36] != 0 || raw[37] != 64+2*16 {
		t.Fatalf("%d bytes: % x", len(raw), raw)
	}
	out, err := decodeMSTBPDU(raw)
	if err != nil || !out.MST || out.ConfigID != in.ConfigID || out.BPDU != in.BPDU || out.IntCost != 200 || out.CISTBr != in.CISTBr || out.Hops != 19 || len(out.MSTIs) != 2 || out.MSTIs[0] != in.MSTIs[0] || out.MSTIs[1] != in.MSTIs[1] {
		t.Fatalf("%v\n got %+v\nwant %+v", err, out, in)
	}
	if out.MSTIs[0].MSTID() != 1 || out.MSTIs[0].Role() != bpduRoleDesig {
		t.Errorf("instance %d role %d", out.MSTIs[0].MSTID(), out.MSTIs[0].Role())
	}
	// an RSTP bridge reads the first 36 bytes
	if r, err := DecodeBPDU(raw); err != nil || r.Root != in.Root || r.Bridge != in.Bridge {
		t.Errorf("as an RST BPDU: %v %+v", err, r)
	}
	// an MST BPDU with a wrong length counts as an RST BPDU
	raw[37]--
	if m, err := decodeMSTBPDU(raw); err != nil || m.MST {
		t.Errorf("bad length: %v %+v", err, m)
	}
	if s := bpduText(encodeMSTBPDU(in)); !strings.Contains(s, `region "campus" revision 7`) || !strings.Contains(s, "MST1 root") {
		t.Error(s)
	}
}

func TestSSTPFrame(t *testing.T) {
	bpdu := EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, Root: makeBridgeID(4096+10, swMAC(1))})
	f := encodeSSTP(swMAC(1), 10, 10, bpdu)
	want := "01000ccccccd0200000000018100e00a0032aaaa0300000c010b"
	if got := hex.EncodeToString(f[:26]); got != want {
		t.Errorf("header %s\nwant   %s", got, want)
	}
	if tail := f[len(f)-6:]; !bytes.Equal(tail, []byte{0, 0, 0, 2, 0, 10}) {
		t.Errorf("originating VLAN TLV % x", tail)
	}
	for _, c := range [][3]int{{10, 10, len(f)}, {0, 1, len(f) - 4}, {20, 30, len(f)}} {
		f := encodeSSTP(swMAC(1), c[0], c[1], bpdu)
		b, tag, vlan, err := decodeSSTP(append(f, make([]byte, 9)...))
		if err != nil || tag != c[0] || vlan != c[1] || len(f) != c[2] || !bytes.Equal(b[:36], bpdu) {
			t.Errorf("%v: %v tag %d vlan %d", c, err, tag, vlan)
		}
		if d, err := DecodeBPDU(b); err != nil || d.Version != 2 {
			t.Errorf("%v: %v", c, err)
		}
	}
	// a configuration BPDU is one byte shorter; the TLV stays where it is
	if _, _, vlan, err := decodeSSTP(encodeSSTP(swMAC(1), 0, 99, EncodeBPDU(&BPDU{Type: bpduConfig}))); err != nil || vlan != 99 {
		t.Errorf("configuration BPDU: %v vlan %d", err, vlan)
	}
	for name, b := range map[string][]byte{"empty": nil, "IEEE group": EncodeBPDUFrame(swMAC(1), bpdu), "no SNAP": append(append([]byte{}, f[:18]...), make([]byte, 40)...), "cut": f[:30]} {
		if _, _, _, err := decodeSSTP(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---------------------------------------------------------------- MSTP

func TestMSTPLoadBalancing(t *testing.T) {
	w := newSwNet(t)
	w.mst("a", 1, swRegion("r", [3]uint16{4096, 4096, 8192}))
	w.mst("b", 2, swRegion("r", [3]uint16{8192, 8192, 4096}))
	c := w.mst("c", 3, swRegion("r", [3]uint16{32768, 32768, 32768}))
	w.link("a", "p1", "b", "p1")
	ca := w.link("c", "p1", "a", "p2")
	w.link("c", "p2", "b", "p2")
	w.up()
	w.run(3, nil) // proposals and agreements: no forward delay
	w.must(1, 10, 20)
	for _, x := range []struct {
		inst       int
		port, role string
	}{{0, "p1", "root"}, {0, "p2", "alternate"}, {1, "p1", "root"}, {1, "p2", "alternate"}, {2, "p1", "alternate"}, {2, "p2", "root"}} {
		if p := c.in(x.inst, x.port); p.Role != x.role {
			t.Errorf("MST%d %s is %s, want %s\n%s", x.inst, x.port, p.Role, x.role, w.dump())
		}
	}
	st := c.status()
	if st[0].RemainingHops != 19 || st[0].RegionalRoot != "1000.020000000001" || st[0].InternalCost != 20000 || st[0].RootCost != 0 || st[2].RootID != "1002.020000000002" || st[1].VLANs != "10-19" {
		t.Errorf("%+v", st)
	}
	// the uplink of instance 1 fails: it moves at once, and instance 2 does not notice
	flushed := c.flushes["p2"][2]
	w.set(ca, false)
	w.run(2, nil)
	w.must(1, 10, 20)
	if c.flushes["p2"][2] != flushed {
		t.Error("a topology change of the other instances flushed instance 2")
	}
}

func TestMSTPRegions(t *testing.T) {
	// regions r (a, b) and q (c, d), a ring; the CIST root is a
	w := newSwNet(t)
	w.mst("a", 1, swRegion("r", [3]uint16{4096, 32768, 32768}))
	w.mst("b", 2, swRegion("r", [3]uint16{8192, 4096, 32768}))
	w.mst("c", 3, swRegion("q", [3]uint16{16384, 32768, 32768}))
	d := w.mst("d", 4, swRegion("q", [3]uint16{32768, 4096, 4096}))
	w.link("a", "p1", "b", "p1")
	w.link("b", "p2", "c", "p1")
	w.link("c", "p2", "d", "p2")
	ad := w.link("a", "p2", "d", "p1")
	w.up()
	w.run(40, nil)
	w.must(1, 10, 20)
	// both ways into q cost the same outside; c has the better identifier and is q's regional
	// root, so d's link to a blocks: in the CIST and with it in every instance
	for i := range 3 {
		if p := d.in(i, "p1"); p.Role != "alternate" || p.State != "blocking" || p.Boundary != "MST" {
			t.Errorf("d p1 in MST%d: %+v", i, p)
		}
		if p := w.nodes["c"].in(i, "p1"); p.Role != map[bool]string{true: "root", false: "master"}[i == 0] || p.State != "forwarding" {
			t.Errorf("c p1 in MST%d: %+v", i, p)
		}
	}
	// a's instance 1 does not cross the boundary: each region has its own regional root
	if r := w.nodes["a"].status()[1].RootID; r != "1001.020000000002" {
		t.Errorf("a's MST1 root %s", r)
	}
	if r := w.nodes["c"].status()[1]; r.RootID != "1001.020000000004" || r.RootPort != "p2" {
		t.Errorf("c's MST1 %+v", r)
	}
	if st := d.status()[0]; st.RootID != "1000.020000000001" || st.RootCost != 20000 || st.RegionalRoot != "4000.020000000003" {
		t.Errorf("d's CIST %+v", st)
	}
	// the same name with another revision is another region too
	conf := swRegion("r", [3]uint16{8192, 4096, 32768})
	conf.Revision = 2
	w.nodes["b"].e.(*mstpBridge).SetConf(conf)
	w.pump()
	w.run(40, nil)
	w.must(1, 10, 20)
	if p := w.nodes["b"].in(1, "p1"); p.Role != "master" || p.Boundary != "MST" {
		t.Errorf("b left the region: %+v", p)
	}
	w.set(ad, false)
	w.run(40, nil)
	w.must(1, 10, 20)
}

func TestMSTPWithRSTPNeighbor(t *testing.T) {
	// the region hangs on an RSTP root with two links: one of them blocks for every VLAN
	w := newSwNet(t)
	w.rstp("x", 9, 4096)
	a := w.mst("a", 1, swRegion("r", [3]uint16{32768, 32768, 32768}))
	b := w.mst("b", 2, swRegion("r", [3]uint16{32768, 32768, 32768}))
	w.link("x", "p1", "a", "p1")
	w.link("x", "p2", "b", "p1")
	w.link("a", "p2", "b", "p2")
	w.up()
	w.run(3, nil)
	w.must(1, 10, 20)
	if p := a.in(1, "p1"); p.Role != "master" || p.Boundary != "RSTP" || p.State != "forwarding" {
		t.Errorf("a p1 in MST1 %+v", p)
	}
	if p := b.in(1, "p1"); p.Role != "alternate" || p.State != "blocking" {
		t.Errorf("b p1 in MST1 %+v", p)
	}
	if ty := stpPortType(a.in(0, "p1")); ty != "P2p Bound(RSTP)" {
		t.Error(ty)
	}
}

// The root's designated ports show the boundary too: they hear the neighbor's agreements.
func TestMSTPBoundaryOfDesignatedPorts(t *testing.T) {
	w := newSwNet(t)
	a := w.mst("a", 1, swRegion("r", [3]uint16{4096, 4096, 4096}))
	w.rstp("x", 9, 32768)
	w.mst("b", 2, swRegion("r", [3]uint16{32768, 32768, 32768}))
	w.link("a", "p1", "x", "p1")
	w.link("a", "p2", "b", "p1")
	w.up()
	w.run(3, nil)
	for port, want := range map[string]string{"p1": "RSTP", "p2": ""} {
		if p := a.in(1, port); p.Role != "designated" || p.State != "forwarding" || p.Boundary != want {
			t.Errorf("%+v", p)
		}
	}
}

func TestMSTPWithSTPNeighbor(t *testing.T) {
	w := newSwNet(t)
	a := w.mst("a", 1, swRegion("r", [3]uint16{32768, 32768, 32768}))
	a.port("p1", 1, rstpPortConf{})
	a.e.LinkChange("p1", true, 1000, true)
	root := makeBridgeID(4096, swMAC(9))
	hear := func() {
		a.e.Receive("p1", EncodeBPDU(&BPDU{Type: bpduConfig, Root: root, Bridge: root, Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}))
	}
	for i := range 40 {
		if i%2 == 0 {
			hear()
		}
		a.e.Tick()
	}
	p := a.in(1, "p1")
	if p.Role != "master" || p.State != "forwarding" || p.Boundary != "STP" || !p.Legacy {
		t.Errorf("MST1 %+v", p)
	}
	// a designated port toward such a bridge waits for the timers: nobody agrees
	a.port("p2", 2, rstpPortConf{})
	a.e.LinkChange("p2", true, 1000, true)
	for i := range 40 {
		if i%2 == 0 {
			hear()
			a.e.Receive("p2", EncodeBPDU(&BPDU{Type: bpduConfig, Root: makeBridgeID(61440, swMAC(8)), Bridge: makeBridgeID(61440, swMAC(8)), Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}))
		}
		a.e.Tick()
		if i == 25 && a.state("p2", 10) == kForwarding {
			t.Error("rapid transition of a designated port toward an 802.1D bridge")
		}
	}
	if a.state("p2", 1) != kForwarding || a.state("p2", 10) != kForwarding {
		t.Errorf("p2 %+v", a.in(1, "p2"))
	}
	// "clear spanning-tree detected-protocols"
	hear()
	a.e.DetectProtocols("p1")
	if a.in(0, "p1").Legacy {
		t.Error("still 802.1D after a restart of the migration")
	}
}

func TestMSTPLoopGuardAndDispute(t *testing.T) {
	w := newSwNet(t)
	w.mst("a", 1, swRegion("r", [3]uint16{4096, 4096, 32768}))
	w.mst("b", 2, swRegion("r", [3]uint16{8192, 8192, 4096}))
	c := w.mst("c", 3, swRegion("r", [3]uint16{32768, 32768, 32768}))
	w.link("a", "p1", "b", "p1")
	w.link("c", "p1", "a", "p2")
	c.port("p2", 2, rstpPortConf{LoopGuard: true})
	w.link("c", "p2", "b", "p2")
	w.up()
	w.run(5, nil)
	w.must(1, 10, 20)
	// b's BPDUs no longer reach c, traffic does: without loop guard c's blocked port would open
	w.nodes["b"].mute["p2"] = true
	w.run(60, nil)
	for i := range 3 {
		if p := c.in(i, "p2"); p.State != "blocking" || p.Inconsistent != "loop" {
			t.Errorf("MST%d %+v", i, p)
		}
	}
	w.nodes["b"].mute["p2"] = false
	w.run(60, nil)
	w.must(1, 10, 20)
	// the same without the guard: b hears that c's port is designated and forwards although
	// b's information is better, and blocks its own end (dispute)
	c.port("p2", 2, rstpPortConf{})
	w.nodes["b"].mute["p2"] = true
	w.run(60, nil)
	for _, v := range []int{1, 10, 20} {
		if err := w.check(v, false); err != nil {
			t.Error(err)
		}
	}
}

// A neighbor whose link stayed up while ours was down sends several BPDUs before it hears our
// first one. That is no one-way link: only disputes in three different seconds are reported.
func TestMSTPDisputeBurst(t *testing.T) {
	w := newSwNet(t)
	a := w.mst("a", 1, swRegion("r", [3]uint16{4096, 4096, 4096}))
	w.mst("b", 2, swRegion("r", [3]uint16{8192, 8192, 8192}))
	w.link("a", "p1", "b", "p1")
	w.up()
	w.run(5, nil)
	w.nodes["b"].mute["p1"] = true
	id := makeBridgeID(32768, swMAC(9))
	worse := EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, Flags: 0x3c, Root: id, Bridge: id, Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8})
	e := a.e.(*mstpBridge)
	seen := func() int { return e.ports["p1"].t[0].disputes }
	for range 5 {
		e.Receive("p1", worse)
	}
	if n := seen(); n != 1 {
		t.Errorf("a burst counts %d times", n)
	}
	w.run(10, nil)
	if n := seen(); n != 0 {
		t.Errorf("%d disputes are left after the burst", n)
	}
	for range 3 {
		e.Receive("p1", worse)
		w.run(1, nil)
	}
	if n := seen(); n != 4 {
		t.Errorf("a lasting dispute is not reported: %d", n)
	}
}

func TestMSTPGuards(t *testing.T) {
	w := newSwNet(t)
	a := w.mst("a", 1, swRegion("r", [3]uint16{8192, 8192, 8192}))
	b := w.mst("b", 2, swRegion("r", [3]uint16{4096, 32768, 32768}))
	a.port("p1", 1, rstpPortConf{RootGuard: true})
	w.link("a", "p1", "b", "p1")
	w.up()
	w.run(5, nil)
	// b would be the root of the CIST only: the instances go on
	if p := a.in(0, "p1"); p.Inconsistent != "root" || p.State != "blocking" {
		t.Errorf("CIST %+v", p)
	}
	if p := a.in(1, "p1"); p.Inconsistent != "" || p.State != "forwarding" {
		t.Errorf("MST1 %+v", p)
	}
	b.e.(*mstpBridge).SetConf(swRegion("r", [3]uint16{32768, 32768, 32768}))
	w.pump()
	w.run(30, nil)
	w.must(1, 10, 20)
	// BPDU guard on any port
	a.port("p1", 1, rstpPortConf{BPDUGuard: true, GuardAnyPort: true})
	b.e.(*mstpBridge).SetConf(swRegion("r", [3]uint16{4096, 32768, 32768})) // it has something to say
	w.pump()
	w.run(3, nil)
	if p := a.in(0, "p1"); !p.ErrDisabled || p.State != "disabled" {
		t.Errorf("BPDU guard: %+v", p)
	}
	a.port("p1", 1, rstpPortConf{})
	a.e.Recover("p1")
	w.pump()
	w.run(30, nil)
	w.must(1, 10, 20)
	// BPDU filter: silent and deaf
	a.port("p1", 1, rstpPortConf{Filter: true})
	n := a.tx["p1"]
	w.run(10, nil)
	if a.tx["p1"] != n || !a.in(0, "p1").Filter {
		t.Error("a filtered port sent BPDUs")
	}
}

func TestSTPFilterDefault(t *testing.T) {
	for _, kind := range []string{"mst", "rstp", "pvst"} {
		w := newSwNet(t)
		var a *swNode
		switch kind {
		case "mst":
			a = w.mst("a", 1, swRegion("r", [3]uint16{8192, 8192, 8192}))
		case "rstp":
			a = w.rstp("a", 1, 8192)
		default:
			a = w.pvst("a", 1, map[int]uint16{1: 8192})
		}
		a.port("p1", 1, rstpPortConf{AdminEdge: true, FilterEdge: true})
		a.e.LinkChange("p1", true, 1000, true)
		w.run(60, nil)
		sent := a.tx["p1"]
		if want := stpFilterEdgeTx; sent != want && !(kind == "pvst" && sent == 2*want) || a.state("p1", 1) != kForwarding {
			t.Errorf("%s: %d BPDUs after link up, state %d", kind, sent, a.state("p1", 1))
		}
		a.e.Receive("p1", EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, Flags: 0x0c, Root: makeBridgeID(61440, swMAC(9)), Bridge: makeBridgeID(61440, swMAC(9)), Port: 1, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}))
		w.run(10, nil)
		if a.tx["p1"] == sent {
			t.Errorf("%s: still silent after a BPDU came", kind)
		}
	}
}

func TestMSTPLinkTypeAndPortSettings(t *testing.T) {
	w := newSwNet(t)
	w.mst("a", 1, swRegion("r", [3]uint16{4096, 4096, 4096}))
	b := w.mst("b", 2, swRegion("r", [3]uint16{32768, 32768, 32768}))
	b.port("p1", 1, rstpPortConf{LinkType: "shared"})
	w.nodes["a"].port("p1", 1, rstpPortConf{LinkType: "shared"})
	w.link("a", "p1", "b", "p1")
	w.up()
	w.run(5, nil)
	if w.nodes["a"].state("p1", 1) == kForwarding {
		t.Error("a shared link went to forwarding without the delay")
	}
	w.run(40, nil)
	w.must(1, 10)
	// cost and priority of one instance move only that instance
	w.link("a", "p2", "b", "p2")
	w.up()
	w.run(40, nil)
	b.e.(*mstpBridge).AddPort("p2", mstpPortConf{rstpPortConf: rstpPortConf{No: 2}, TreeCost: map[int]int{1: 5}})
	w.pump()
	w.run(40, nil)
	w.must(1, 10, 20)
	if b.in(1, "p2").Role != "root" || b.in(0, "p1").Role != "root" || b.in(2, "p1").Role != "root" {
		t.Error(w.dump())
	}
}

// ---------------------------------------------------------------- Rapid PVST+

func TestPVSTRootPerVLAN(t *testing.T) {
	w := newSwNet(t)
	w.pvst("a", 1, map[int]uint16{1: 4096, 10: 4096, 20: 8192})
	w.pvst("b", 2, map[int]uint16{1: 8192, 10: 8192, 20: 4096})
	c := w.pvst("c", 3, map[int]uint16{1: 32768, 10: 32768, 20: 32768})
	w.link("a", "p1", "b", "p1")
	ca := w.link("c", "p1", "a", "p2")
	w.link("c", "p2", "b", "p2")
	w.up()
	w.run(3, nil)
	w.must(1, 10, 20)
	if c.in(10, "p1").Role != "root" || c.in(20, "p2").Role != "root" || c.in(20, "p1").State != "blocking" || c.status()[1].RootID != "100a.020000000001" {
		t.Error(w.dump())
	}
	w.set(ca, false)
	w.run(2, nil)
	w.must(1, 10, 20)
}

func TestPVSTFrames(t *testing.T) {
	w := newSwNet(t)
	a := w.pvst("a", 1, map[int]uint16{1: 4096, 10: 4096, 20: 4096})
	x := w.node("x") // a listener
	x.e = newRSTPBridge("x", rstpConf{}, swMAC(9), swIO1{x})
	a.port("p1", 1, rstpPortConf{})
	a.peers["p1"] = swEnd{x, "p1"}
	a.e.(*pvstBridge).AddPort("p1", pvstPortConf{rstpPortConf: rstpPortConf{No: 1}, Trunk: true, Native: 20, VLANs: []int{1, 10, 20}})
	a.e.LinkChange("p1", true, 1000, true)
	seen := map[[3]int]bool{}
	for _, f := range w.q {
		s := 0
		if f.sstp {
			s = 1
		}
		seen[[3]int{s, f.tag, f.vlan}] = true
	}
	for _, want := range [][3]int{{0, 0, 0}, {1, 1, 1}, {1, 10, 10}, {1, 0, 20}} {
		if !seen[want] {
			t.Errorf("no frame with SSTP, tag, VLAN %v; sent %v", want, seen)
		}
	}
	if len(seen) != 4 {
		t.Errorf("%v", seen)
	}
}

func TestPVSTNativeMismatch(t *testing.T) {
	w := newSwNet(t)
	a := w.pvst("a", 1, map[int]uint16{1: 4096, 10: 4096, 20: 4096})
	b := w.pvst("b", 2, map[int]uint16{1: 32768, 10: 32768, 20: 32768})
	w.link("a", "p1", "b", "p1")
	trunk := func(n *swNode, native int) {
		n.e.(*pvstBridge).AddPort("p1", pvstPortConf{rstpPortConf: rstpPortConf{No: 1}, Trunk: true, Native: native, VLANs: []int{1, 10, 20}})
	}
	trunk(b, 10)
	w.up()
	w.run(10, nil)
	for _, v := range []int{1, 10} {
		if p := b.in(v, "p1"); p.Inconsistent != "pvid" || p.State != "blocking" {
			t.Errorf("VLAN %d: %+v", v, p)
		}
	}
	if p := b.in(20, "p1"); p.State != "forwarding" {
		t.Errorf("VLAN 20 has nothing to do with it: %+v", p)
	}
	trunk(b, 1)
	w.run(30, nil)
	w.must(1, 10, 20)
	if a.in(10, "p1").Inconsistent != "" {
		t.Error("still inconsistent")
	}
}

// Root guard on a running port: also when the root is known over another port, which a guard
// that only compares roots would miss.
func TestPVSTRootGuardLive(t *testing.T) {
	w := newSwNet(t)
	a := w.pvst("a", 1, map[int]uint16{1: 32768, 10: 32768})
	w.pvst("b", 2, map[int]uint16{1: 4096, 10: 4096})
	l1 := w.link("a", "p1", "b", "p1")
	w.link("a", "p2", "b", "p2")
	w.up()
	w.run(3, nil)
	guard := func(on bool) {
		a.e.(*pvstBridge).AddPort("p1", pvstPortConf{rstpPortConf: rstpPortConf{No: 1, RootGuard: on}, Trunk: true, Native: 1, VLANs: []int{1, 10}})
		w.pump()
		w.run(4, nil)
	}
	if p := a.in(10, "p1"); p.Role != "root" {
		t.Fatal(w.dump())
	}
	guard(true)
	if p := a.in(10, "p1"); p.Inconsistent != "root" || p.State != "blocking" || a.in(10, "p2").Role != "root" || a.in(10, "p2").State != "forwarding" {
		t.Error(w.dump())
	}
	w.run(20, func() {
		if a.state("p1", 10) == kForwarding {
			t.Fatal("the guarded port forwards")
		}
	})
	guard(false)
	if p := a.in(10, "p1"); p.Role != "root" || p.State != "forwarding" || p.Inconsistent != "" {
		t.Error(w.dump())
	}
	w.set(l1, false)
	w.run(2, nil)
	w.must(1, 10)
}

// The neighbor of a trunk leaves the region and comes back: every instance finds its tree.
func TestMSTPRegionChangesLive(t *testing.T) {
	w := newSwNet(t)
	a := w.mst("a", 1, swRegion("r", [3]uint16{4096, 4096, 8192}))
	w.mst("b", 2, swRegion("r", [3]uint16{8192, 8192, 4096}))
	w.link("a", "p1", "b", "p1")
	w.link("a", "p2", "b", "p2")
	w.up()
	for range 2 {
		w.run(3, nil)
		w.must(1, 10, 20)
		if p := a.in(2, "p1"); p.Role != "root" || p.Boundary != "" || w.nodes["b"].in(1, "p1").Role != "root" {
			t.Fatal(w.dump())
		}
		a.e.(*mstpBridge).SetConf(swRegion("other", [3]uint16{4096, 4096, 8192}))
		w.pump()
		w.run(3, nil)
		w.must(1, 10, 20)
		if p := a.in(2, "p1"); p.Role != "designated" || p.Boundary != "MST" || w.nodes["b"].in(1, "p1").Role != "master" {
			t.Fatal(w.dump())
		}
		a.e.(*mstpBridge).SetConf(swRegion("r", [3]uint16{4096, 4096, 8192}))
		w.pump()
	}
}

func TestPVSTAccessPort(t *testing.T) {
	// a trunk at the other end of an access port: type inconsistent
	w := newSwNet(t)
	w.pvst("a", 1, map[int]uint16{1: 4096, 10: 4096})
	b := w.pvst("b", 2, map[int]uint16{1: 32768, 10: 32768})
	w.link("a", "p1", "b", "p1")
	access := pvstPortConf{rstpPortConf: rstpPortConf{No: 1}, Native: 10, VLANs: []int{10}}
	b.e.(*pvstBridge).AddPort("p1", access)
	w.up()
	w.run(10, nil)
	if p := b.in(10, "p1"); p.Inconsistent != "type" || p.State != "blocking" || stpPortType(p) != "*TYPE_Inc" {
		t.Errorf("%+v", p)
	}
	// two access ports talk ordinary BPDUs
	w.nodes["a"].e.(*pvstBridge).AddPort("p1", access)
	w.run(30, nil)
	if p := b.in(10, "p1"); p.Role != "root" || p.State != "forwarding" {
		t.Errorf("%+v", p)
	}
}

func TestPVSTWithRSTPNeighbor(t *testing.T) {
	// a switch with one tree takes part in VLAN 1's, and floods the others' SSTP frames
	w := newSwNet(t)
	w.pvst("a", 1, map[int]uint16{1: 4096, 10: 4096})
	x := w.rstp("x", 9, 32768)
	w.link("a", "p1", "x", "p1")
	w.link("a", "p2", "x", "p2")
	w.up()
	w.run(5, nil)
	if err := w.check(1, true); err != nil {
		t.Error(err)
	}
	if x.in(0, "p1").Role != "root" || x.in(0, "p2").Role != "alternate" {
		t.Error(w.dump())
	}
}

// A switch with plain PVST+ speaks 802.1D in each VLAN: that VLAN's tree answers in kind.
func TestPVSTWithOldPVSTNeighbor(t *testing.T) {
	w := newSwNet(t)
	a := w.pvst("a", 1, map[int]uint16{1: 32768, 10: 32768})
	a.port("p1", 1, rstpPortConf{})
	a.peers["p1"] = swEnd{w.node("x"), "p1"}
	a.e.LinkChange("p1", true, 1000, true)
	types := func(vlan int) map[string]bool {
		out := map[string]bool{}
		for _, f := range w.q {
			if b, err := DecodeBPDU(f.bpdu); err == nil && f.sstp && f.vlan == vlan {
				out[fmt.Sprintf("%d/%d", b.Version, b.Type)] = true
			}
		}
		w.q = nil
		return out
	}
	for range 4 { // past the migration delay
		a.e.Tick()
	}
	types(0)
	worse := &BPDU{Type: bpduConfig, Root: makeBridgeID(61440+10, swMAC(9)), Bridge: makeBridgeID(61440+10, swMAC(9)), Port: 1, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}
	a.e.(*pvstBridge).ReceiveSSTP("p1", 10, 10, EncodeBPDU(worse))
	for range 2 {
		a.e.Tick()
	}
	q := slices.Clone(w.q)
	if got := types(10); !got["0/0"] || got["2/2"] {
		t.Errorf("VLAN 10: %v", got)
	}
	w.q = q
	if got := types(1); got["0/0"] {
		t.Errorf("VLAN 1: %v", got)
	}
}

func TestPVSTGuardsAndVLANChanges(t *testing.T) {
	w := newSwNet(t)
	a := w.pvst("a", 1, map[int]uint16{1: 32768, 10: 32768})
	b := w.pvst("b", 2, map[int]uint16{1: 4096, 10: 4096})
	w.link("a", "p1", "b", "p1")
	eng := a.e.(*pvstBridge)
	conf := pvstPortConf{rstpPortConf: rstpPortConf{No: 1, BPDUGuard: true, GuardAnyPort: true}, Trunk: true, Native: 1, VLANs: []int{1, 10}}
	eng.AddPort("p1", conf)
	w.up()
	if a.state("p1", 1) != kDisabled || a.state("p1", 10) != kDisabled || !a.in(10, "p1").ErrDisabled {
		t.Errorf("BPDU guard takes the whole port: %+v", a.states)
	}
	conf.BPDUGuard = false
	eng.AddPort("p1", conf)
	a.e.Recover("p1")
	w.pump()
	w.run(30, nil)
	w.must(1, 10)
	// a VLAN is added on both, then removed again
	c := pvstConf{VLANs: map[int]rstpConf{1: {Priority: 32769}, 10: {Priority: 32778}, 20: {Priority: 32788}}}
	eng.SetConf(c)
	b.e.(*pvstBridge).SetConf(pvstConf{VLANs: map[int]rstpConf{1: {Priority: 4097}, 10: {Priority: 4106}, 20: {Priority: 4116}}})
	conf.VLANs = []int{1, 10, 20}
	conf.VLANCost = map[int]int{20: 77}
	conf.VLANPrio = map[int]int{20: 0}
	eng.AddPort("p1", conf)
	b.e.(*pvstBridge).AddPort("p1", pvstPortConf{rstpPortConf: rstpPortConf{No: 1}, Trunk: true, Native: 1, VLANs: []int{1, 10, 20}})
	w.pump()
	w.run(5, nil)
	w.must(1, 10, 20)
	if p := a.in(20, "p1"); p.Cost != 77 || p.Priority != 0 || p.Role != "root" {
		t.Errorf("%+v", p)
	}
	delete(c.VLANs, 20)
	eng.SetConf(c)
	if len(a.status()) != 2 {
		t.Errorf("%d trees", len(a.status()))
	}
}

func TestRSTPLoopGuardAndFilter(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.bridge("B", 8192, 2, simPorts(2))
	n.bridge("C", 32768, 3, map[string]rstpPortConf{"p1": {No: 1, LoopGuard: true}, "p2": {No: 2, LoopGuard: true}})
	n.connect("A", "p1", "B", "p1")
	n.connect("A", "p2", "C", "p1")
	n.connect("B", "p2", "C", "p2")
	n.up()
	n.run(5)
	n.want(map[string]string{"C.p1": "root/forwarding", "C.p2": "alternate/blocking"})
	n.down[simEnd{"B", "p2"}] = true
	n.run(60)
	if i := n.brs["C"].Instance(); i.Ports[1].Inconsistent != "loop" || n.state("C", "p2") != "blocking" {
		t.Errorf("%+v", i.Ports[1])
	}
	n.down[simEnd{"B", "p2"}] = false
	n.run(60)
	n.want(map[string]string{"C.p1": "root/forwarding", "C.p2": "alternate/blocking"})
}

// ---------------------------------------------------------------- random input

func TestSTPEnginesRandomInput(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	valid := [][]byte{encodeMSTBPDU(testMSTBPDU()), EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}), EncodeBPDU(&BPDU{Type: bpduTCN}), EncodeBPDU(&BPDU{Type: bpduConfig, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8})}
	w := newSwNet(t)
	a := w.mst("a", 1, swRegion("campus", [3]uint16{8192, 8192, 8192}))
	b := w.pvst("b", 2, map[int]uint16{1: 4096, 10: 4096})
	for _, n := range []*swNode{a, b} {
		for i, p := range []string{"p1", "p2"} {
			n.port(p, i+1, rstpPortConf{})
			n.e.LinkChange(p, true, 1000, true)
		}
	}
	before := recoveredPanics.Load()
	for i := range 20000 {
		m := mutate(r, valid[r.Intn(len(valid))])
		p := []string{"p1", "p2"}[r.Intn(2)]
		a.e.Receive(p, m)
		b.e.Receive(p, m)
		b.e.(*pvstBridge).ReceiveSSTP(p, r.Intn(12), r.Intn(12), m)
		if i%5 == 0 {
			a.e.Tick()
			b.e.Tick()
		}
		w.q = nil
	}
	if recoveredPanics.Load() != before {
		t.Error("a parser panicked")
	}
}
