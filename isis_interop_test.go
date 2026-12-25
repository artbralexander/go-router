package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// isisRig is a level-2 router 0000.0000.0001 with a point-to-point circuit (ifindex 1)
// and an adjacency to 0000.0000.0002.
func isisRig(t *testing.T, style string, metric int) (*ISIS, *isisCircuit) {
	t.Helper()
	cfg := isisCfg("r1", "0000.0000.0001", "", ISISIfaceConf{Name: "eth0", Metric: metric})
	cfg.NET, cfg.MetricStyle = "49.0001.0000.0000.0001.00", style
	s, err := newISIS(&cfg, ip("10.255.0.1"), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	s.log = discardLogger()
	c := s.newCircuit(cfg.Interfaces[0], &ifaceInfo{Name: "eth0", Index: 1, MTU: 1500, Addr: ip("10.0.12.1"), Prefix: pfx("10.0.12.0/24"), Bits: 24}, 1)
	c.adjs = []*isisAdj{{sys: sysID{0, 0, 0, 0, 0, 2}, mask: 2, state: adjUp, ipv4: []netip.Addr{ip("10.0.12.2")}}}
	s.circuits = append(s.circuits, c)
	return s, c
}

func peerLSP(s *ISIS, tlvs ...[]byte) {
	var body []byte
	for _, t := range tlvs {
		body = append(body, t...)
	}
	id := lspID{0, 0, 0, 0, 0, 2}
	s.lv[2].lsdb[id] = s.makeLSP(s.lv[2], id, 1, 1200, 3, body)
}

func TestISISNarrowMetricAbove63(t *testing.T) {
	for _, style := range []string{"narrow", "transition", "wide"} {
		s, _ := isisRig(t, style, 100)
		s.originate(s.lv[2])
		peerLSP(s, appendTLV(nil, tlvExtISReach, []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 10, 0}),
			appendTLV(nil, tlvExtIPReach, appendIPReach(nil, pfx("192.0.2.0/24"), 5, false)))
		s.spf(s.lv[2])
		want := uint32(68)
		if style == "wide" {
			want = 105
		}
		if r := s.lv[2].routes[pfx("192.0.2.0/24")]; r == nil || r.Metric != want || r.NextHop != ip("10.0.12.2") {
			t.Errorf("%s: %+v, want metric %d", style, r, want)
		}
	}
}

func TestISISMetricLimitsAndDownBit(t *testing.T) {
	s, _ := isisRig(t, "wide", 10)
	s.originate(s.lv[2])
	back := appendTLV(nil, tlvExtISReach, []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 10, 0})
	old := func(p string, metric byte) []byte {
		a := pfx(p).Addr().As4()
		return append([]byte{metric, 0x80, 0x80, 0x80, a[0], a[1], a[2], a[3]}, net.CIDRMask(24, 32)...)
	}
	peerLSP(s, back, appendTLV(nil, tlvExtIPReach, appendIPReach(appendIPReach(nil, pfx("192.0.2.0/24"), 0xfe000001, false), pfx("203.0.113.0/24"), 0xfe000000, false)),
		appendTLV(nil, tlvIPIntReach, old("198.51.100.0/24", 0x80|7)))
	s.spf(s.lv[2])
	rt := s.lv[2].routes
	if rt[pfx("192.0.2.0/24")] != nil {
		t.Error("a prefix above the maximum path metric must not be used")
	}
	if r := rt[pfx("203.0.113.0/24")]; r == nil || r.Metric != isisMaxPathMetric {
		t.Errorf("the metric must saturate: %+v", r)
	}
	if r := rt[pfx("198.51.100.0/24")]; r == nil || r.Metric != 17 || !s.lv[2].down[pfx("198.51.100.0/24")] {
		t.Errorf("up/down bit of a narrow prefix: %+v, down %v", r, s.lv[2].down)
	}
	if _, ok := s.lv[2].leakUp[pfx("198.51.100.0/24")]; ok {
		t.Error("a prefix with the down bit must not go back up")
	}
	// a link at the maximum metric is not used
	s, _ = isisRig(t, "wide", 0xffffff)
	s.originate(s.lv[2])
	peerLSP(s, back, appendTLV(nil, tlvExtIPReach, appendIPReach(nil, pfx("192.0.2.0/24"), 5, false)))
	s.spf(s.lv[2])
	if r := s.lv[2].routes[pfx("192.0.2.0/24")]; r != nil {
		t.Errorf("link metric 16777215: %+v", r)
	}
}

// A neighbor without the three-way handshake (RFC 5303) is up as soon as it is heard.
func TestISISNeighborWithoutThreeWayHandshake(t *testing.T) {
	s, c := isisRig(t, "wide", 10)
	c.adjs = nil
	hello := func() []byte {
		b := append(isisHeader(isisP2PHello, 20), 2, 0, 0, 0, 0, 0, 2)
		b = binary.BigEndian.AppendUint16(b, 30)
		b = append(b, 0, 0, 1)
		b = appendTLV(b, tlvAreaAddr, []byte{3, 0x49, 0, 1})
		b = appendTLV(b, tlvIPIfAddr, []byte{10, 0, 12, 2})
		binary.BigEndian.PutUint16(b[17:], uint16(len(b)))
		return b
	}
	s.recvP2PHello(c, hello(), nil)
	if len(c.adjs) != 1 || c.adjs[0].state != adjUp {
		t.Fatalf("%+v", c.adjs)
	}
	s.recvP2PHello(c, hello(), nil)
	if c.adjs[0].state != adjUp {
		t.Error("the next hello must keep it up")
	}
	// our hello must not name a circuit ID the neighbor never told us: FRR drops it
	cc := &captureConn{}
	c.conn = cc
	s.sendP2PHello(c)
	h := parseHelloTLVs(cc.pdus[0][20:])
	if !h.has3way || h.rState != adjUp || h.rNbr != nil {
		t.Errorf("three-way option: state %d, neighbor %v; want Up without a neighbor", h.rState, h.rNbr)
	}
	c.adjs[0].tlv3way, c.adjs[0].extCirc = true, 77
	s.sendP2PHello(c)
	if h = parseHelloTLVs(cc.pdus[1][20:]); h.rNbr == nil || *h.rNbr != (sysID{0, 0, 0, 0, 0, 2}) {
		t.Errorf("a neighbor with the option must be named: %v", h.rNbr)
	}
}

type captureConn struct{ pdus [][]byte }

func (c *captureConn) Send(_ net.HardwareAddr, b []byte) error {
	c.pdus = append(c.pdus, append([]byte(nil), b...))
	return nil
}
func (c *captureConn) Recv([]byte) ([]byte, net.HardwareAddr, error) { select {} }
func (c *captureConn) Close() error                                  { return nil }

func TestISISCSNPRangesAndSize(t *testing.T) {
	for _, mtu := range []int{1500, 1400, 576} {
		s, c := isisRig(t, "wide", 10)
		cc := &captureConn{}
		c.conn, c.ifc.MTU, c.lan, c.id = cc, mtu, true, 5
		s.lv[2].auth = &ISISAuth{Type: "hmac-sha-256", Key: "k", KeyID: 1}
		const lsps = 250
		for i := range lsps {
			id := lspID{0, 0, 0, 1, 0, byte(i)}
			s.lv[2].lsdb[id] = &isisLSP{id: id, seq: 1, life: 1200, at: time.Now()}
		}
		s.sendCSNP(c, 2)
		var next lspID
		n := 0
		for i, b := range cc.pdus {
			if len(b) > mtu-3 {
				t.Errorf("mtu %d: CSNP of %d bytes", mtu, len(b))
			}
			if b[16] != 0 {
				t.Errorf("source circuit ID %d, want 0", b[16])
			}
			if lspID(b[17:25]) != next {
				t.Errorf("mtu %d: CSNP %d starts at %x, want %x", mtu, i, b[17:25], next)
			}
			next = lspID(b[25:33]).next()
			for _, v := range parseTLVs(b[33:]) {
				if v.t == tlvLSPEntries {
					n += len(v.v) / 16
				}
			}
		}
		if next != (lspID{}) || n != lsps {
			t.Errorf("mtu %d: %d entries, range ends before the last ID: %x", mtu, n, next)
		}
	}
}

// The refresh follows the age of each LSP, not the time of the last origination pass.
func TestISISRefreshAfterUnchangedOriginations(t *testing.T) {
	s, _ := isisRig(t, "wide", 10)
	lv := s.lv[2]
	s.originate(lv)
	id := lspID{0, 0, 0, 0, 0, 1}
	lv.lsdb[id].at = time.Now().Add(-s.lspRefresh() + time.Second)
	s.originate(lv) // nothing changed: the LSP keeps its age
	if lv.lsdb[id].seq != 1 {
		t.Fatalf("sequence %d", lv.lsdb[id].seq)
	}
	s.refreshDue(lv, time.Now())
	if lv.dirty {
		t.Error("too early")
	}
	s.refreshDue(lv, time.Now().Add(2*time.Second))
	if !lv.dirty {
		t.Error("the LSP would expire")
	}
}

func TestISISEqualCostThroughLAN(t *testing.T) {
	a, b := isisNode{0, 0, 0, 0, 0, 1}, isisNode{0, 0, 0, 0, 0, 9, 3}
	if !nodeBefore(b, a) || nodeBefore(a, b) || !nodeBefore(a, isisNode{0, 0, 0, 0, 0, 2}) {
		t.Error("pseudonodes come first at equal distance")
	}
}

func TestISISNoIPRouterISISStopsIt(t *testing.T) {
	text := "router-id 192.0.2.1\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n ip router isis\n isis metric 20\n isis priority 5\ninterface eth1\n ip address 198.51.100.1 255.255.255.0\n ip router isis\n isis metric 30\nrouter isis\n net 49.0001.0000.0000.0001.00\n"
	s := &cfgSession{c: &cliCtx{out: io.Discard}, exec: cliTree(), tree: parseCfgTree(text), modes: []string{modeGlobal, modeIf}}
	s.stack = []*cfgLine{s.tree[1]}
	s.negate("ip router isis")
	c, err := parseIOS(renderCfgTree(s.tree))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.ISIS.Interfaces) != 1 || c.ISIS.Interfaces[0].Name != "eth1" || c.ISIS.Interfaces[0].Metric != 30 {
		t.Errorf("IS-IS interfaces: %+v, want eth1 only", c.ISIS.Interfaces)
	}
}

// Hellos padded to an MTU above 1500 arrive with the type of long LLC frames.
func TestISISFrames(t *testing.T) {
	frame := func(field uint16, pdu []byte, pad int) []byte {
		f := append(make([]byte, 12), byte(field>>8), byte(field), 0xfe, 0xfe, 0x03)
		return append(append(f, pdu...), make([]byte, pad)...)
	}
	for _, n := range []int{27, 1497, 1498, 1597, 8997} {
		pdu := make([]byte, n)
		pdu[0], pdu[n-1] = 0x83, 0xaa
		if got := isisFramePDU(frame(isisFrameLen(n), pdu, 0)); !slices.Equal(got, pdu) {
			t.Errorf("a PDU of %d bytes comes back with %d", n, len(got))
		}
	}
	if isisFrameLen(1497) != 1500 || isisFrameLen(1498) != 0x8870 {
		t.Error("the length field ends at 1500")
	}
	small := make([]byte, 27)
	small[0] = 0x83
	if got := isisFramePDU(frame(30, small, 16)); len(got) != 27 {
		t.Errorf("Ethernet padding is part of the PDU: %d bytes", len(got))
	}
	for _, f := range [][]byte{nil, frame(0x0800, small, 0), frame(0x8870, small, 0)[:20], frame(3, small, 0)} {
		if isisFramePDU(f) != nil {
			t.Errorf("% x is no IS-IS frame", f)
		}
	}
}
