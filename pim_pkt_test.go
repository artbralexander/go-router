package main

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestPIMHelloRoundTrip(t *testing.T) {
	h := &pimHelloMsg{Holdtime: 105, DRPriority: 7, HasDRPrio: true, GenID: 0xdeadbeef, HasGenID: true,
		HasLAN: true, LANDelay: 500, OverrideMS: 2500, TrackingT: true, Secondary: []netip.Addr{ip("10.9.9.9")}}
	typ, body, err := pimParse(h.encode())
	if err != nil || typ != pimHello {
		t.Fatalf("%d %v", typ, err)
	}
	g, err := parsePIMHello(body)
	if err != nil {
		t.Fatal(err)
	}
	if g.Holdtime != 105 || g.DRPriority != 7 || !g.HasDRPrio || g.GenID != 0xdeadbeef || !g.HasLAN ||
		g.LANDelay != 500 || g.OverrideMS != 2500 || !g.TrackingT || len(g.Secondary) != 1 || g.Secondary[0] != ip("10.9.9.9") {
		t.Errorf("%+v", g)
	}
	// unknown options are skipped
	b := append([]byte{}, body...)
	b = append(b, 0x00, 0x63, 0x00, 0x02, 1, 2)
	if g, err := parsePIMHello(b); err != nil || g.Holdtime != 105 {
		t.Errorf("unknown option: %v %+v", err, g)
	}
	if _, err := parsePIMHello([]byte{0, 1, 0, 9, 1}); err == nil {
		t.Error("truncated option accepted")
	}
}

func TestPIMChecksum(t *testing.T) {
	m := (&pimHelloMsg{Holdtime: 30}).encode()
	if _, _, err := pimParse(m); err != nil {
		t.Fatal(err)
	}
	m[5] ^= 0xff
	if _, _, err := pimParse(m); err == nil {
		t.Error("corrupt message accepted")
	}
	if _, _, err := pimParse([]byte{0x10, 0, 0, 0}); err == nil {
		t.Error("PIM version 1 accepted")
	}
	// a Register is checksummed over the header and flags only
	r := (&pimRegisterMsg{Packet: []byte{1, 2, 3, 4, 5}}).encode()
	r[len(r)-1] ^= 1
	if _, _, err := pimParse(r); err != nil {
		t.Errorf("register payload must not be covered by the checksum: %v", err)
	}
}

func TestPIMJoinPruneRoundTrip(t *testing.T) {
	m := &pimJoinPruneMsg{Upstream: ip("10.0.0.2"), Holdtime: 210, Groups: []pimJPGroup{
		{Group: ip("239.1.1.1"), Joins: []pimSrc{{Addr: ip("192.0.2.9"), Wildcard: true}, {Addr: ip("10.5.5.5")}},
			Prunes: []pimSrc{{Addr: ip("10.6.6.6"), RPT: true}}},
		{Group: ip("232.2.2.2"), Joins: []pimSrc{{Addr: ip("10.7.7.7")}}},
	}}
	typ, body, err := pimParse(m.encode())
	if err != nil || typ != pimJoinPrune {
		t.Fatal(typ, err)
	}
	g, err := parsePIMJoinPrune(body)
	if err != nil {
		t.Fatal(err)
	}
	if g.Upstream != m.Upstream || g.Holdtime != 210 || len(g.Groups) != 2 {
		t.Fatalf("%+v", g)
	}
	a := g.Groups[0]
	if a.Group != ip("239.1.1.1") || len(a.Joins) != 2 || !a.Joins[0].Wildcard || a.Joins[0].Addr != ip("192.0.2.9") ||
		a.Joins[1].Wildcard || a.Joins[1].RPT || len(a.Prunes) != 1 || !a.Prunes[0].RPT || a.Prunes[0].Wildcard {
		t.Errorf("group 0: %+v", a)
	}
	if len(g.Groups[1].Joins) != 1 || g.Groups[1].Joins[0].Addr != ip("10.7.7.7") {
		t.Errorf("group 1: %+v", g.Groups[1])
	}
	if _, err := parsePIMJoinPrune(body[:len(body)-3]); err == nil {
		t.Error("truncated join/prune accepted")
	}
}

func TestPIMRegister(t *testing.T) {
	pkt := []byte{0x45, 0, 0, 20, 1, 2, 3, 4}
	typ, body, err := pimParse((&pimRegisterMsg{Border: true, Packet: pkt}).encode())
	if err != nil || typ != pimRegister {
		t.Fatal(typ, err)
	}
	r, err := parsePIMRegister(body)
	if err != nil || !r.Border || r.Null || !bytes.Equal(r.Packet, pkt) {
		t.Errorf("%v %+v", err, r)
	}
	typ, body, err = pimParse((&pimRegisterMsg{Null: true}).encode())
	if r, err2 := parsePIMRegister(body); err != nil || typ != pimRegister || err2 != nil || !r.Null || len(r.Packet) != 0 {
		t.Errorf("null register: %v %v %+v", err, err2, r)
	}
	typ, body, err = pimParse(encodePIMRegisterStop(ip("239.1.1.1"), ip("10.1.1.1")))
	if err != nil || typ != pimRegisterStop {
		t.Fatal(typ, err)
	}
	g, s, err := parsePIMRegisterStop(body)
	if err != nil || g != ip("239.1.1.1") || s != ip("10.1.1.1") {
		t.Errorf("%v %v %v", g, s, err)
	}
}

func TestIGMPCodec(t *testing.T) {
	q, err := parseIGMP(encodeIGMPQuery(netip.Addr{}, 100, false, 0, 0, nil))
	if err != nil || q.Type != igmpQuery || q.V3 || q.Group != ip("0.0.0.0") || q.MaxResp != 100 {
		t.Errorf("v2 query: %v %+v", err, q)
	}
	q, err = parseIGMP(encodeIGMPQuery(ip("239.1.1.1"), 10, true, 2, 125, []netip.Addr{ip("10.1.1.1")}))
	if err != nil || !q.V3 || q.QRV != 2 || q.QQIC != 125 || q.Group != ip("239.1.1.1") || len(q.Sources) != 1 {
		t.Errorf("v3 query: %v %+v", err, q)
	}
	r, err := parseIGMP(encodeIGMPReportV2(ip("239.5.5.5")))
	if err != nil || r.Type != igmpReportV2 || r.Group != ip("239.5.5.5") {
		t.Errorf("v2 report: %v %+v", err, r)
	}
	l, err := parseIGMP(encodeIGMPLeave(ip("239.5.5.5")))
	if err != nil || l.Type != igmpLeave {
		t.Errorf("leave: %v %+v", err, l)
	}
	v3, err := parseIGMP(encodeIGMPReportV3([]igmpRecord{
		{Type: igmpIsInclude, Group: ip("232.1.1.1"), Sources: []netip.Addr{ip("10.1.1.1"), ip("10.2.2.2")}},
		{Type: igmpToExclude, Group: ip("239.9.9.9")},
	}))
	if err != nil || len(v3.Records) != 2 || len(v3.Records[0].Sources) != 2 || v3.Records[1].Type != igmpToExclude {
		t.Errorf("v3 report: %v %+v", err, v3)
	}
	bad := encodeIGMPReportV2(ip("239.5.5.5"))
	bad[7] ^= 1
	if _, err := parseIGMP(bad); err == nil {
		t.Error("corrupt IGMP accepted")
	}
	for code, want := range map[byte]int{0: 0, 100: 100, 0x80: 128, 0x8f: 248} {
		if got := igmpMaxRespTime(code); got != want {
			t.Errorf("max resp %#x = %d, want %d", code, got, want)
		}
	}
}
