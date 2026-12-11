package main

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// ---- codec

func TestBPDURoundTrip(t *testing.T) {
	mac := [6]byte{0x02, 0, 0, 0, 0, 0x01}
	in := &BPDU{Type: bpduRST, Version: 2, Flags: bpduFlagProposal | bpduFlagTC, Root: makeBridgeID(4096, mac), Cost: 20000,
		Bridge: makeBridgeID(32768, [6]byte{2, 0, 0, 0, 0, 9}), Port: 0x8003, MsgAge: 1 << 8, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}
	in.SetRole(bpduRoleDesig)
	raw := EncodeBPDU(in)
	if len(raw) != 36 {
		t.Fatalf("RST BPDU is %d bytes, want 36", len(raw))
	}
	out, err := DecodeBPDU(raw)
	if err != nil || *out != *in {
		t.Fatalf("round trip: %v\n got %+v\nwant %+v", err, out, in)
	}
	if out.Role() != bpduRoleDesig || out.Flags&bpduFlagProposal == 0 {
		t.Errorf("flags %02x role %d", out.Flags, out.Role())
	}

	cfg := &BPDU{Type: bpduConfig, Root: in.Root, Bridge: in.Bridge, Port: 1, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}
	raw = EncodeBPDU(cfg)
	if len(raw) != 35 {
		t.Errorf("config BPDU is %d bytes", len(raw))
	}
	if o, err := DecodeBPDU(raw); err != nil || *o != *cfg {
		t.Errorf("config round trip: %v %+v", err, o)
	}
	tcn := EncodeBPDU(&BPDU{Type: bpduTCN})
	if !bytes.Equal(tcn, []byte{0, 0, 0, 0x80}) {
		t.Errorf("TCN % x", tcn)
	}
	if o, err := DecodeBPDU(tcn); err != nil || o.Type != bpduTCN {
		t.Errorf("TCN decode: %v", err)
	}
}

func TestBPDUDecodeErrors(t *testing.T) {
	good := EncodeBPDU(&BPDU{Type: bpduRST, Version: 2})
	for name, raw := range map[string][]byte{
		"empty":        nil,
		"short":        {0, 0, 2},
		"protocol id":  append([]byte{0, 1}, good[2:]...),
		"truncated":    good[:30],
		"unknown type": {0, 0, 2, 0x55},
		"rst v0":       append([]byte{0, 0, 0}, good[3:]...),
		"config short": EncodeBPDU(&BPDU{Type: bpduConfig})[:20],
	} {
		if _, err := DecodeBPDU(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBPDUFrame(t *testing.T) {
	src := [6]byte{2, 0, 0, 0, 0, 7}
	raw := EncodeBPDU(&BPDU{Type: bpduRST, Version: 2})
	f := EncodeBPDUFrame(src, raw)
	if !bytes.Equal(f[:6], bpduMulticast) || !bytes.Equal(f[6:12], src[:]) || f[14] != 0x42 || f[15] != 0x42 || f[16] != 3 {
		t.Fatalf("frame % x", f[:20])
	}
	if n := int(f[12])<<8 | int(f[13]); n != 3+len(raw) {
		t.Errorf("length field %d", n)
	}
	got, err := DecodeBPDUFrame(append(f, make([]byte, 8)...)) // padding is ignored
	if err != nil || !bytes.Equal(got, raw) {
		t.Errorf("decode: %v % x", err, got)
	}
	bad := append([]byte{}, f...)
	bad[0] = 0x33
	if _, err := DecodeBPDUFrame(bad); err == nil {
		t.Error("wrong destination accepted")
	}
	bad = append([]byte{}, f...)
	bad[14] = 0xaa
	if _, err := DecodeBPDUFrame(bad); err == nil {
		t.Error("wrong LLC accepted")
	}
	if _, err := DecodeBPDUFrame(f[:10]); err == nil {
		t.Error("short frame accepted")
	}
}

func TestBridgeIDOrdering(t *testing.T) {
	a := makeBridgeID(4096, [6]byte{9, 9, 9, 9, 9, 9})
	b := makeBridgeID(32768, [6]byte{1, 1, 1, 1, 1, 1})
	if bytes.Compare(a[:], b[:]) >= 0 {
		t.Error("lower priority must win regardless of MAC")
	}
	if s := b.String(); s != "8000.010101010101" {
		t.Errorf("id string %q", s)
	}
	p1 := pvec{root: a, cost: 10, bridge: b, port: 1}
	p2 := pvec{root: a, cost: 10, bridge: b, port: 2}
	if p1.cmp(p2) >= 0 || p2.cmp(p1) <= 0 || p1.cmp(p1) != 0 {
		t.Error("vector comparison")
	}
	if (pvec{root: a, cost: 5}).cmp(pvec{root: a, cost: 6}) >= 0 {
		t.Error("lower cost must win")
	}
}

func TestSpeedCost(t *testing.T) {
	for mbps, want := range map[int]uint32{10: 2000000, 100: 200000, 1000: 20000, 10000: 2000, 100000: 200, 0: 20000, -1: 20000} {
		if got := speedCost(mbps); got != want {
			t.Errorf("speedCost(%d)=%d want %d", mbps, got, want)
		}
	}
}

// ---- simulation harness: several engines wired together without a kernel

type simIO struct {
	net     *simNet
	br      string
	states  map[string]int
	flushes map[string]int
	sent    map[string][]*BPDU
}

type simEnd struct{ br, port string }

type simDelivery struct {
	to   simEnd
	data []byte
}

type simNet struct {
	t     *testing.T
	brs   map[string]*rstpBridge
	ios   map[string]*simIO
	links map[simEnd]simEnd
	down  map[simEnd]bool // a cable that carries nothing, though the carrier stays up
	queue []simDelivery
}

func newSimNet(t *testing.T) *simNet {
	return &simNet{t: t, brs: map[string]*rstpBridge{}, ios: map[string]*simIO{}, links: map[simEnd]simEnd{}, down: map[simEnd]bool{}}
}

func (io *simIO) Send(port string, bpdu []byte) {
	if d, err := DecodeBPDU(bpdu); err == nil {
		io.sent[port] = append(io.sent[port], d)
	}
	e := simEnd{io.br, port}
	to, ok := io.net.links[e]
	if !ok || io.net.down[e] || io.net.down[to] {
		return
	}
	io.net.queue = append(io.net.queue, simDelivery{to, append([]byte{}, bpdu...)})
}
func (io *simIO) SetState(port string, st int) { io.states[port] = st }
func (io *simIO) Flush(port string)            { io.flushes[port]++ }

func (n *simNet) bridge(name string, prio uint16, last byte, ports map[string]rstpPortConf) *rstpBridge {
	io := &simIO{net: n, br: name, states: map[string]int{}, flushes: map[string]int{}, sent: map[string][]*BPDU{}}
	b := newRSTPBridge(name, rstpConf{Priority: prio}, [6]byte{2, 0, 0, 0, 0, last}, io)
	n.brs[name], n.ios[name] = b, io
	for p, c := range ports {
		b.AddPort(p, c)
	}
	return b
}

// ports is shorthand for n ports named p1..pn with distinct numbers.
func simPorts(n int) map[string]rstpPortConf {
	m := map[string]rstpPortConf{}
	for i := 1; i <= n; i++ {
		m[fmt.Sprintf("p%d", i)] = rstpPortConf{No: i}
	}
	return m
}

func (n *simNet) connect(a, ap, b, bp string) {
	n.links[simEnd{a, ap}] = simEnd{b, bp}
	n.links[simEnd{b, bp}] = simEnd{a, ap}
}

// up brings the carrier up on every connected port at 10 Gb/s full duplex.
func (n *simNet) up() {
	for e := range n.links {
		n.brs[e.br].LinkChange(e.port, true, 10000, true)
		n.pump()
	}
}

func (n *simNet) pump() {
	for i := 0; len(n.queue) > 0; i++ {
		if i > 100000 {
			n.t.Fatal("BPDU storm: the queue never drains")
		}
		d := n.queue[0]
		n.queue = n.queue[1:]
		n.brs[d.to.br].Receive(d.to.port, d.data)
	}
}

// run advances time by secs seconds.
func (n *simNet) run(secs int) {
	for i := 0; i < secs; i++ {
		for _, name := range sortedKeys(n.brs) {
			n.brs[name].Tick()
			n.pump()
		}
	}
}

func (n *simNet) state(br, port string) string { return kstateNames[n.ios[br].states[port]] }

func (n *simNet) role(br, port string) string {
	for _, p := range n.brs[br].Status().Ports {
		if p.Name == port {
			return p.Role
		}
	}
	return "?"
}

// want checks "role/state" strings for ports given as "br.port".
func (n *simNet) want(exp map[string]string) {
	n.t.Helper()
	for k, v := range exp {
		br, port, _ := strings.Cut(k, ".")
		if got := n.role(br, port) + "/" + n.state(br, port); got != v {
			n.t.Errorf("%s = %s, want %s", k, got, v)
		}
	}
}

func (n *simNet) dump() string {
	var sb strings.Builder
	for _, name := range sortedKeys(n.brs) {
		st := n.brs[name].Status()
		fmt.Fprintf(&sb, "%s root=%s cost=%d via=%q\n", name, st.RootID, st.RootCost, st.RootPort)
		for _, p := range st.Ports {
			fmt.Fprintf(&sb, "   %s %s/%s\n", p.Name, p.Role, p.State)
		}
	}
	return sb.String()
}

// ---- protocol behaviour

func TestRSTPTwoBridgesFastConvergence(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.bridge("B", 32768, 2, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.up()
	// no timers have run: the proposal/agreement handshake alone must open both ends
	n.want(map[string]string{"A.p1": "designated/forwarding", "B.p1": "root/forwarding"})
	if st := n.brs["B"].Status(); st.RootID != "1000.020000000001" || st.RootPort != "p1" || st.RootCost != 2000 {
		t.Errorf("B status %+v", st)
	}
	n.run(40)
	n.want(map[string]string{"A.p1": "designated/forwarding", "B.p1": "root/forwarding"})
}

func TestRSTPRootElectionByMAC(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 32768, 5, simPorts(1))
	n.bridge("B", 32768, 3, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.up()
	n.run(2)
	if n.brs["B"].Status().RootID != n.brs["B"].id.String() {
		t.Errorf("B (lower MAC) should be root:\n%s", n.dump())
	}
	n.want(map[string]string{"B.p1": "designated/forwarding", "A.p1": "root/forwarding"})
}

func TestRSTPTriangleBlocksOneLink(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.bridge("B", 32768, 2, simPorts(2))
	n.bridge("C", 32768, 3, simPorts(2))
	n.connect("A", "p1", "B", "p1")
	n.connect("A", "p2", "C", "p1")
	n.connect("B", "p2", "C", "p2")
	n.up()
	n.run(3)
	n.want(map[string]string{
		"A.p1": "designated/forwarding", "A.p2": "designated/forwarding",
		"B.p1": "root/forwarding", "B.p2": "designated/forwarding",
		"C.p1": "root/forwarding", "C.p2": "alternate/blocking",
	})
}

func TestRSTPRootPortFailoverIsFast(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.bridge("B", 32768, 2, simPorts(2))
	n.bridge("C", 32768, 3, simPorts(2))
	n.connect("A", "p1", "B", "p1")
	n.connect("A", "p2", "C", "p1")
	n.connect("B", "p2", "C", "p2")
	n.up()
	n.run(3)
	// C loses its root port: the alternate takes over without waiting for a timer
	n.brs["C"].LinkChange("p1", false, 0, false)
	n.brs["A"].LinkChange("p2", false, 0, false)
	n.pump()
	n.want(map[string]string{"C.p2": "root/forwarding", "B.p2": "designated/forwarding", "C.p1": "disabled/disabled"})
	if got := n.brs["C"].Status().RootCost; got != 4000 {
		t.Errorf("C cost to root %d, want 4000 (two 10G hops)", got)
	}
	if n.ios["B"].flushes["p1"] == 0 && n.ios["B"].flushes["p2"] == 0 {
		t.Error("topology change did not flush B's MAC table")
	}
	// the link returns: C goes back to its direct path and nothing loops
	n.brs["C"].LinkChange("p1", true, 10000, true)
	n.brs["A"].LinkChange("p2", true, 10000, true)
	n.pump()
	n.run(3)
	n.want(map[string]string{"C.p1": "root/forwarding", "C.p2": "alternate/blocking", "A.p2": "designated/forwarding"})
}

func TestRSTPRingOfFive(t *testing.T) {
	n := newSimNet(t)
	names := []string{"A", "B", "C", "D", "E"}
	for i, nm := range names {
		prio := uint16(32768)
		if nm == "A" {
			prio = 4096
		}
		n.bridge(nm, prio, byte(i+1), simPorts(2))
	}
	for i, nm := range names {
		n.connect(nm, "p2", names[(i+1)%5], "p1")
	}
	n.up()
	n.run(5)
	blocked := 0
	for _, nm := range names {
		for _, p := range n.brs[nm].Status().Ports {
			if p.State == "blocking" {
				blocked++
			}
			if p.State != "forwarding" && p.State != "blocking" {
				t.Errorf("%s.%s is %s after convergence\n%s", nm, p.Name, p.State, n.dump())
			}
		}
	}
	if blocked != 1 {
		t.Errorf("a ring needs exactly one blocked port, got %d\n%s", blocked, n.dump())
	}
	for _, nm := range names {
		if got := n.brs[nm].Status().RootID; got != n.brs["A"].id.String() {
			t.Errorf("%s root %s", nm, got)
		}
	}
}

func TestRSTPChainOfFourConvergesWithoutTimers(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.bridge("B", 32768, 2, simPorts(2))
	n.bridge("C", 32768, 3, simPorts(2))
	n.bridge("D", 32768, 4, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.connect("B", "p2", "C", "p1")
	n.connect("C", "p2", "D", "p1")
	n.up()
	n.run(2)
	n.want(map[string]string{"A.p1": "designated/forwarding", "B.p1": "root/forwarding", "B.p2": "designated/forwarding",
		"C.p1": "root/forwarding", "C.p2": "designated/forwarding", "D.p1": "root/forwarding"})
	if got := n.brs["D"].Status().RootCost; got != 6000 {
		t.Errorf("D cost %d, want 6000", got)
	}
}

func TestRSTPPriorityChangeMovesRoot(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	b := n.bridge("B", 32768, 2, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.up()
	n.run(2)
	// B is reconfigured with a better priority and takes over as root
	b2 := newRSTPBridge("B", rstpConf{Priority: 1024}, [6]byte{2, 0, 0, 0, 0, 2}, n.ios["B"])
	b2.AddPort("p1", rstpPortConf{No: 1})
	n.brs["B"] = b2
	_ = b
	b2.LinkChange("p1", true, 10000, true)
	n.pump()
	n.run(3)
	n.want(map[string]string{"B.p1": "designated/forwarding", "A.p1": "root/forwarding"})
}

func TestRSTPEdgePortForwardsImmediately(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, map[string]rstpPortConf{"p1": {No: 1}, "host": {No: 2, AdminEdge: true}})
	n.bridge("B", 32768, 2, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.brs["A"].LinkChange("host", true, 1000, true)
	if n.state("A", "host") != "forwarding" {
		t.Fatalf("edge port state %s", n.state("A", "host"))
	}
	n.up()
	n.run(2)
	// an edge port neither causes nor waits for a topology change
	for _, d := range n.ios["A"].sent["host"] {
		if d.Flags&bpduFlagTC != 0 {
			t.Error("edge port advertised a topology change")
		}
	}
	if !n.brs["A"].Status().Ports[0].Edge && !n.brs["A"].Status().Ports[1].Edge {
		t.Error("no port reports edge")
	}
}

func TestRSTPBPDUGuard(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, map[string]rstpPortConf{"host": {No: 1, AdminEdge: true, BPDUGuard: true}})
	n.brs["A"].LinkChange("host", true, 1000, true)
	if n.state("A", "host") != "forwarding" {
		t.Fatalf("edge port %s", n.state("A", "host"))
	}
	rogue := EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, Flags: bpduFlagProposal, Root: makeBridgeID(32768, [6]byte{9}), Bridge: makeBridgeID(32768, [6]byte{9}),
		Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8})
	n.brs["A"].Receive("host", rogue)
	if n.state("A", "host") != "disabled" {
		t.Errorf("bpduguard left the port %s", n.state("A", "host"))
	}
	if !n.brs["A"].Status().Ports[0].ErrDisabled {
		t.Error("status does not show error-disabled")
	}
	n.run(10)
	if n.state("A", "host") != "disabled" {
		t.Error("error-disabled port came back by itself")
	}
	// a link bounce clears it
	n.brs["A"].LinkChange("host", false, 0, false)
	n.brs["A"].LinkChange("host", true, 1000, true)
	if n.state("A", "host") != "forwarding" {
		t.Errorf("after a bounce: %s", n.state("A", "host"))
	}
}

func TestRSTPBPDUOnEdgeWithoutGuardLeavesEdge(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 32768, 1, map[string]rstpPortConf{"p1": {No: 1, AdminEdge: true}})
	n.bridge("B", 4096, 2, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.up()
	n.run(2)
	if st := n.brs["A"].Status().Ports[0]; st.Edge || st.Role != "root" {
		t.Errorf("a port that hears a bridge is not an edge port: %+v", st)
	}
	n.want(map[string]string{"A.p1": "root/forwarding", "B.p1": "designated/forwarding"})
}

func TestRSTPLegacyNeighborUsesTimers(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 32768, 5, simPorts(1))
	n.brs["A"].LinkChange("p1", true, 1000, true)
	root := makeBridgeID(4096, [6]byte{2, 0, 0, 0, 0, 1})
	legacy := EncodeBPDU(&BPDU{Type: bpduConfig, Root: root, Bridge: root, Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8})
	feed := func() { n.brs["A"].Receive("p1", legacy) }
	feed()
	st := n.brs["A"].Status().Ports[0]
	if st.Role != "root" || !st.Legacy {
		t.Fatalf("port %+v", st)
	}
	forwardAt := -1
	for s := 1; s <= 40; s++ {
		n.run(1)
		if s%2 == 0 {
			feed() // an 802.1D root repeats its BPDU every hello time
		}
		if n.state("A", "p1") == "forwarding" && forwardAt < 0 {
			forwardAt = s
		}
	}
	// 802.1D: listening for forward-delay, learning for forward-delay
	if forwardAt < 28 || forwardAt > 32 {
		t.Errorf("legacy port forwarded after %ds, want about 30", forwardAt)
	}
	if got := n.ios["A"].sent["p1"]; len(got) > 0 && got[len(got)-1].Type == bpduRST {
		t.Error("kept sending RST BPDUs to an 802.1D neighbor")
	}
}

func TestRSTPLegacyDesignatedSendsConfigBPDUs(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.brs["A"].LinkChange("p1", true, 1000, true)
	// an 802.1D bridge with a worse id answers with a configuration BPDU
	worse := makeBridgeID(32768, [6]byte{2, 0, 0, 0, 0, 9})
	n.brs["A"].Receive("p1", EncodeBPDU(&BPDU{Type: bpduConfig, Root: worse, Bridge: worse, Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}))
	n.run(2)
	last := n.ios["A"].sent["p1"][len(n.ios["A"].sent["p1"])-1]
	if last.Type != bpduConfig || last.Version != 0 {
		t.Errorf("last BPDU type %02x version %d, want a configuration BPDU", last.Type, last.Version)
	}
}

func TestRSTPNeighborSilenceAgesOutInfo(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.bridge("B", 32768, 2, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.up()
	n.run(2)
	if n.brs["B"].Status().RootPort != "p1" {
		t.Fatal("B did not find the root")
	}
	n.down[simEnd{"A", "p1"}] = true // the carrier stays up, BPDUs stop
	n.run(3)
	if n.brs["B"].Status().RootPort != "p1" {
		t.Error("B gave up on the root before 3 hello times")
	}
	n.run(3)
	st := n.brs["B"].Status()
	if st.RootPort != "" || st.RootID != n.brs["B"].id.String() {
		t.Errorf("B should have become its own root after 3 missed hellos: %+v", st)
	}
}

func TestRSTPRootGuard(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.bridge("B", 32768, 2, map[string]rstpPortConf{"p1": {No: 1}, "p2": {No: 2, RootGuard: true}})
	n.bridge("X", 1024, 3, simPorts(1)) // would take over as root
	n.connect("A", "p1", "B", "p1")
	n.connect("B", "p2", "X", "p1")
	n.up()
	n.run(4)
	if got := n.brs["B"].Status().RootID; got != n.brs["A"].id.String() {
		t.Errorf("root guard failed, B follows %s\n%s", got, n.dump())
	}
	st := n.brs["B"].Status().Ports[1]
	if st.Name != "p2" || !st.RootGuarded || st.State == "forwarding" {
		t.Errorf("guarded port %+v", st)
	}
	// once X stops announcing itself the port recovers
	n.down[simEnd{"X", "p1"}] = true
	n.run(10)
	if st := n.brs["B"].Status().Ports[1]; st.RootGuarded {
		t.Errorf("port still root-inconsistent: %+v", st)
	}
}

func TestRSTPTopologyChangeFlagAndFlush(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.bridge("B", 32768, 2, simPorts(1))
	n.bridge("C", 32768, 3, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.connect("A", "p2", "C", "p1")
	n.brs["A"].LinkChange("p1", true, 10000, true)
	n.brs["B"].LinkChange("p1", true, 10000, true)
	n.pump()
	n.run(3)
	before := n.ios["A"].flushes["p1"]
	sent := len(n.ios["A"].sent["p1"])
	// a new neighbor starts forwarding: A is told and flushes the other port
	n.brs["A"].LinkChange("p2", true, 10000, true)
	n.brs["C"].LinkChange("p1", true, 10000, true)
	n.pump()
	if n.ios["A"].flushes["p1"] == before {
		t.Error("A did not flush p1 on a topology change")
	}
	tc := 0
	for _, d := range n.ios["A"].sent["p1"][sent:] {
		if d.Flags&bpduFlagTC != 0 {
			tc++
		}
	}
	if tc == 0 {
		t.Error("A's BPDUs toward B carried no TC flag")
	}
	// B flushes too when it hears the flag
	if n.ios["B"].flushes["p1"] != 0 {
		t.Log("B flushed its root port, which is not required")
	}
	n.run(6)
	for _, d := range n.ios["A"].sent["p1"][len(n.ios["A"].sent["p1"])-1:] {
		if d.Flags&bpduFlagTC != 0 {
			t.Error("TC flag still set long after the change")
		}
	}
	if n.brs["A"].Status().TopoChanges == 0 {
		t.Error("topology change counter")
	}
}

func TestRSTPLegacyTCNIsAcknowledged(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.brs["A"].LinkChange("p1", true, 1000, true)
	worse := makeBridgeID(32768, [6]byte{2, 0, 0, 0, 0, 9})
	n.brs["A"].Receive("p1", EncodeBPDU(&BPDU{Type: bpduConfig, Root: worse, Bridge: worse, Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}))
	n.run(1)
	n.brs["A"].LinkChange("p2", true, 1000, true)
	n.run(1)
	n.brs["A"].Receive("p1", EncodeBPDU(&BPDU{Type: bpduTCN}))
	var acked bool
	for _, d := range n.ios["A"].sent["p1"] {
		if d.Type == bpduConfig && d.Flags&bpduFlagTCAck != 0 {
			acked = true
		}
	}
	if !acked {
		t.Error("TCN was not acknowledged with a TC-ack configuration BPDU")
	}
}

func TestRSTPOldMessageAgeIsIgnored(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 32768, 5, simPorts(1))
	n.brs["A"].LinkChange("p1", true, 1000, true)
	root := makeBridgeID(4096, [6]byte{2, 0, 0, 0, 0, 1})
	n.brs["A"].Receive("p1", EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, Flags: bpduRoleDesig << 2, Root: root, Bridge: root, Port: 0x8001,
		MsgAge: 20 << 8, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8}))
	if st := n.brs["A"].Status(); st.RootPort != "" {
		t.Errorf("a BPDU at max age was used: %+v", st)
	}
}

func TestRSTPGarbageDoesNotPanic(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.brs["A"].Receive("nope", []byte{1, 2, 3})
	n.brs["A"].Receive("p1", []byte{0, 0, 2, 2}) // link is down: ignored
	n.brs["A"].LinkChange("p1", true, 1000, true)
	n.brs["A"].Receive("p1", []byte{0, 0, 2, 2})
	n.brs["A"].Receive("p1", nil)
	n.run(2)
}

func TestRSTPRemovePort(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.bridge("B", 32768, 2, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.up()
	n.brs["A"].RemovePort("p1")
	n.brs["A"].RemovePort("zz")
	if len(n.brs["A"].Status().Ports) != 1 {
		t.Error("port not removed")
	}
	n.run(10)
}

func TestRSTPHoldCountLimitsBPDUBursts(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.brs["A"].LinkChange("p1", true, 1000, true)
	worse := makeBridgeID(32768, [6]byte{2, 0, 0, 0, 0, 9})
	inferior := EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, Flags: bpduRoleDesig << 2, Root: worse, Bridge: worse, Port: 0x8001, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8})
	for i := 0; i < 50; i++ {
		n.brs["A"].Receive("p1", inferior) // each one asks for a reply
	}
	if got := len(n.ios["A"].sent["p1"]); got > 7 {
		t.Errorf("%d BPDUs in one second, the hold count is 6 (+1 for the first)", got)
	}
}

func TestRSTPStatusFields(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(1))
	n.bridge("B", 32768, 2, simPorts(1))
	n.connect("A", "p1", "B", "p1")
	n.up()
	n.run(1)
	st := n.brs["B"].Status()
	p := st.Ports[0]
	if !st.Running || st.Hello != 2 || st.MaxAge != 20 || st.ForwardDelay != 15 || p.Priority != 128 || p.PortID != 0x8001 || p.Cost != 2000 ||
		!p.P2P || p.DesignRoot != "1000.020000000001" || p.RxBPDU == 0 || p.TxBPDU == 0 {
		t.Errorf("status %+v %+v", st, p)
	}
	if !strings.Contains(st.String(), "p1") {
		t.Errorf("String %q", st.String())
	}
}

func TestRSTPPortPriorityAndCostTieBreaks(t *testing.T) {
	// two parallel links to the root: equal cost, the lower designated port id wins
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.bridge("B", 32768, 2, simPorts(2))
	n.connect("A", "p1", "B", "p1")
	n.connect("A", "p2", "B", "p2")
	n.up()
	n.run(3)
	n.want(map[string]string{"B.p1": "root/forwarding", "B.p2": "alternate/blocking"})
	// a configured cost on p1 makes p2 the cheaper path
	n.brs["B"].AddPort("p1", rstpPortConf{No: 1, Cost: 5000000})
	n.pump()
	n.run(3)
	n.want(map[string]string{"B.p2": "root/forwarding", "B.p1": "alternate/blocking"})
}

// TestRSTPRandomTopologies builds random connected networks, lets them converge and checks
// the one property that matters: the links that forward at both ends form a spanning tree.
func TestRSTPRandomTopologies(t *testing.T) {
	for seed := 1; seed <= 60; seed++ {
		rng := rand.New(rand.NewSource(int64(seed)))
		nb := 3 + rng.Intn(6)
		n := newSimNet(t)
		names := make([]string, nb)
		portCount := make([]int, nb)
		type edge struct {
			a, b   int
			ap, bp string
		}
		var edges []edge
		add := func(a, b int) {
			portCount[a]++
			portCount[b]++
			edges = append(edges, edge{a, b, fmt.Sprintf("p%d", portCount[a]), fmt.Sprintf("p%d", portCount[b])})
		}
		for i := 1; i < nb; i++ {
			add(rng.Intn(i), i) // a random tree keeps it connected
		}
		for extra := rng.Intn(nb + 2); extra > 0; extra-- {
			a, b := rng.Intn(nb), rng.Intn(nb)
			if a != b {
				add(a, b)
			}
		}
		prios := []uint16{4096, 8192, 32768, 32768, 61440}
		for i := range names {
			names[i] = fmt.Sprintf("S%d", i)
			n.bridge(names[i], prios[rng.Intn(len(prios))], byte(i+1), simPorts(portCount[i]))
		}
		for _, e := range edges {
			n.connect(names[e.a], e.ap, names[e.b], e.bp)
		}
		n.up()
		n.run(8)

		// exactly one root, everyone agrees on it
		root := ""
		for _, nm := range names {
			st := n.brs[nm].Status()
			if root == "" {
				root = st.RootID
			} else if root != st.RootID {
				t.Fatalf("seed %d: bridges disagree on the root\n%s", seed, n.dump())
			}
		}
		// links forwarding at both ends must form a spanning tree
		parent := make([]int, nb)
		for i := range parent {
			parent[i] = i
		}
		var find func(int) int
		find = func(x int) int {
			for parent[x] != x {
				parent[x] = parent[parent[x]]
				x = parent[x]
			}
			return x
		}
		fwd := 0
		for _, e := range edges {
			if n.state(names[e.a], e.ap) == "forwarding" && n.state(names[e.b], e.bp) == "forwarding" {
				fwd++
				ra, rb := find(e.a), find(e.b)
				if ra == rb {
					t.Fatalf("seed %d: forwarding loop through %s-%s\n%s", seed, names[e.a], names[e.b], n.dump())
				}
				parent[ra] = rb
			}
		}
		if fwd != nb-1 {
			t.Fatalf("seed %d: %d forwarding links for %d bridges, want %d\n%s", seed, fwd, nb, nb-1, n.dump())
		}
	}
}

// A neighbor that stops sending while the carrier stays up (a switch that hangs, a cable
// through a media converter): the alternate port must take over once the old root
// information ages out, in about three hello times, not after two forward delays.
func TestRSTPSilentRootPortFailureFailsOverRapidly(t *testing.T) {
	n := newSimNet(t)
	n.bridge("A", 4096, 1, simPorts(2))
	n.bridge("B", 32768, 2, simPorts(3)) // p3: a host-facing port that is forwarding
	n.connect("A", "p1", "B", "p1")
	n.connect("A", "p2", "B", "p2")
	n.up()
	n.run(3)
	n.want(map[string]string{"B.p1": "root/forwarding", "B.p2": "alternate/blocking"})
	n.brs["B"].LinkChange("p3", true, 1000, true)
	n.pump()
	n.run(2)
	n.down[simEnd{"A", "p1"}] = true // A stops sending on p1 (and B's frames to it are lost)
	took := 0
	for ; took < 40; took++ {
		n.run(1)
		if n.role("B", "p2") == "root" && n.state("B", "p2") == "forwarding" {
			break
		}
	}
	if took > 8 {
		t.Errorf("failover took %d s, want about 3 hello times (6 s)\n%s", took, n.dump())
	}
}
