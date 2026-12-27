package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"
)

func unhexOAM(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The messages octet by octet, from the figures of Y.1731 clause 9 and G.8032 clause 10.3.
func TestOAMMessageLayouts(t *testing.T) {
	at := time.Unix(0x01020304, 0x05060708)
	dom := &CFMDomain{Name: "D1", Level: 5}
	id, err := dom.maid(&CFMService{Name: "S1"})
	if err != nil {
		t.Fatal(err)
	}
	mac := mac6{2, 0, 0, 0, 0, 9}
	pad := func(n int) string { return strings.Repeat("00", n) }
	dmm := dmmPDU(3, at, nil)
	for _, c := range []struct {
		name string
		p    *oamPDU
		want string
	}{
		{"CCM", (&ccmMsg{RDI: true, Period: 4, Seq: 0x11223344, MEPID: 0x155, MAID: id, Port: 2, Iface: 1}).pdu(5),
			"a0 01 84 46 11223344 0155 04 02 4431 02 02 5331" + pad(48-8) + pad(16) + "02 0001 02 04 0001 01 00"},
		{"LBM", lbPDU(oamLBM, 2, 7, []byte{0xaa, 0xbb}), "40 03 00 04 00000007 03 0002 aabb 00"},
		{"LTM", (&ltmMsg{ID: 9, TTL: 64, Origin: mac, Target: mac6{2, 0, 0, 0, 0, 1}}).pdu(5, ltmID(mac)),
			"a0 05 80 11 00000009 40 020000000009 020000000001 07 0008 0000020000000009 00"},
		{"LTR", (&ltrMsg{ID: 9, TTL: 63, Relay: oamRlyFDB, Forwarded: true, Ingress: &ltrPort{Action: 1, MAC: mac, Name: "e1"}}).pdu(5),
			"a0 04 c0 06 00000009 3f 02 08 0010" + pad(16) + "05 000b 01 020000000009 02 05 6531 00"},
		{"DMM", dmm, "61 2f 00 20 0102030405060708" + pad(24) + "00"},
		{"DMR", dmrFor(dmm, at.Add(1), at.Add(2)), "61 2e 00 20 0102030405060708 0102030405060709 010203040506070a" + pad(8) + "00"},
		{"SLM", (&slMsg{Source: 1, Test: 5, TxF: 6}).pdu(oamSLM, 0, nil), "00 37 00 10 0001 0000 00000005 00000006 00000000 00"},
		{"SLR", (&slMsg{Source: 1, Responder: 2, Test: 5, TxF: 6, TxB: 4}).pdu(oamSLR, 0, nil), "00 36 00 10 0001 0002 00000005 00000006 00000004 00"},
		{"R-APS NR,RB", (&rapsMsg{Request: rapsNR, RB: true, BPR: 1, Node: mac}).pdu(7), "e1 28 00 20 00 a0 020000000009" + pad(24) + "00"},
		{"R-APS SF,DNF", (&rapsMsg{Request: rapsSF, DNF: true, Node: mac}).pdu(7), "e1 28 00 20 b0 40 020000000009" + pad(24) + "00"},
	} {
		if got, want := c.p.encode(), unhexOAM(t, c.want); !bytes.Equal(got, want) {
			t.Errorf("%s\n got %x\nwant %x", c.name, got, want)
		}
		if p, err := parseOAM(append(c.p.encode(), 0, 0, 0)); err != nil || !bytes.Equal(p.encode(), c.p.encode()) {
			t.Errorf("%s does not come back: %v", c.name, err)
		}
	}
}

func TestOAMParseBack(t *testing.T) {
	id := [48]byte{1, 2, 1, 'x'}
	c := ccmMsg{Period: 5, Seq: 3, MEPID: 8191, MAID: id, Port: 1, Iface: 7, Sender: senderTLV("r1")}
	p, err := parseOAM(c.pdu(1).encode())
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseCCM(p)
	if err != nil || g.MEPID != 8191 || g.MAID != id || g.Port != 1 || g.Iface != 7 || senderText(g.Sender) != "r1" {
		t.Fatalf("%+v %v", g, err)
	}
	r := ltrMsg{ID: 4, TTL: 3, Relay: 1, Terminal: true, Egress: &ltrPort{Action: 3, Name: "eth9"}, NextID: [8]byte{1}, Sender: senderTLV("b")}
	p, _ = parseOAM(r.pdu(0).encode())
	if g, err := parseLTR(p); err != nil || !g.Terminal || g.Forwarded || g.Ingress != nil || g.Egress.Name != "eth9" || g.NextID != r.NextID {
		t.Fatalf("%+v %v", g, err)
	}
	for _, bad := range []string{"", "a0 01 04", "a0 01 04 45" + strings.Repeat("00", 80), "a0 03 00 04 0000", "a0 03 00 04 00000001 03", "a0 03 00 04 00000001 03 0009 00"} {
		if _, err := parseOAM(unhexOAM(t, bad)); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
	// a later version may have a longer fixed part
	if p, err := parseOAM(unhexOAM(t, "a1 03 00 06 00000001 9999 03 0001 07 00")); err != nil || string(p.tlv(oamTLVData)) != "\x07" {
		t.Errorf("a longer fixed part: %+v %v", p, err)
	}
	for _, req := range []uint8{1, 0xf} {
		p := (&rapsMsg{}).pdu(1)
		p.Body[0] = req << 4
		if _, err := parseRAPS(p); err == nil {
			t.Errorf("R-APS request %d is accepted", req)
		}
	}
}

func TestCFMNames(t *testing.T) {
	d := &CFMDomain{Name: "OPER", Level: 3}
	for _, c := range []struct{ id, svc, want, text string }{
		{"", "A1", "04 04 4f504552 02 02 4131", "OPER/A1"},
		{"", "300", "04 04 4f504552 03 02 012c", "OPER/300"},
		{"null", "vlan-id 100", "01 01 02 0064", "/100"},
		{"dns a.b", "vpn-id 5e:0a", "02 03 612e62 04 07 00005e 0000000a", "a.b/00005e:0000000a"},
		{"mac 0200.0000.0001 7", "x", "03 08 020000000001 0007 02 01 78", "02:00:00:00:00:01 7/x"},
		{"null", "icc ABC 12345", "01 20 0d 4142433132333435 0000000000", "/ABC12345"},
	} {
		d.ID = c.id
		id, err := d.maid(&CFMService{Name: c.svc})
		want := unhexOAM(t, c.want)
		if err != nil || !bytes.Equal(id[:len(want)], want) || strings.Trim(string(id[len(want):]), "\x00") != "" {
			t.Errorf("%s %s: %x %v", c.id, c.svc, id, err)
		}
		if got := strings.TrimRight(maidText(id), "\x00"); got != c.text {
			t.Errorf("%s %s reads %q", c.id, c.svc, got)
		}
	}
	d.ID = ""
	d.Name = strings.Repeat("d", 40)
	if _, err := d.maid(&CFMService{Name: "abcdef"}); err == nil {
		t.Error("48 octets are not enough for these names")
	}
}

// oamSeeds are frames of every message, as a port receives them (wireSeeds).
func oamSeeds() [][]byte {
	mac := mac6{2, 0, 0, 0, 0, 9}
	at := time.Unix(1, 2)
	dmm := dmmPDU(5, at, []byte{1})
	var out [][]byte
	for _, p := range []*oamPDU{
		(&ccmMsg{Period: 4, Seq: 1, MEPID: 2, MAID: [48]byte{1, 2, 1, 'x'}, Port: 2, Iface: 1, Sender: senderTLV("r1")}).pdu(5),
		lbPDU(oamLBM, 5, 7, []byte{1}), lbPDU(oamLBR, 5, 7, nil),
		(&ltmMsg{ID: 9, TTL: 64, Origin: mac, Target: mac}).pdu(5, ltmID(mac)),
		(&ltrMsg{ID: 9, TTL: 63, Relay: oamRlyFDB, Ingress: &ltrPort{Action: 1, MAC: mac, Name: "e1"}, Egress: &ltrPort{Action: 1, Name: "e2"}, Sender: senderTLV("b")}).pdu(5),
		dmm, dmrFor(dmm, at, at), (&slMsg{Source: 1, Test: 5, TxF: 6}).pdu(oamSLM, 5, nil), (&slMsg{Source: 1, Responder: 2}).pdu(oamSLR, 5, nil),
		(&rapsMsg{Request: rapsNR, RB: true, Node: mac}).pdu(7),
	} {
		out = append(out, oamFrame(oamGroup(5, false), mac, 0, 0, p.encode()))
	}
	return out
}

type oamNoHost struct{}

func (oamNoHost) Send(string, bool, []byte)                  {}
func (oamNoHost) MAC(string) (mac6, bool)                    { return mac6{2, 0, 0, 0, 0, 9}, true }
func (oamNoHost) Status(string, int) (bool, bool)            { return true, true }
func (oamNoHost) Egress(*cfmPoint, mac6) (string, int, bool) { return "eth2", 0, true }
func (oamNoHost) Alarm(cfmAlarm)                             {}
func (oamNoHost) Changed()                                   {}

var oamFuzzConfig = sync.OnceValue(func() *Config {
	c, err := parseIOS("router-id 1.1.1.1\n" + cfmTestB)
	if err != nil {
		panic(err)
	}
	return c
})

// oamFuzz gives a frame to a MEP and a MIP, and a bare PDU to every parser.
func oamFuzz(b []byte) {
	c, now := oamFuzzConfig(), time.Unix(1_800_000_000, 0)
	e := newCFMEngine(oamNoHost{})
	e.clock = func() time.Time { return now }
	e.configure(c.CFM, "b", planCFM(c), now)
	for spot := range e.spots {
		e.input(spot.port, spot.vid, oamDirIn, b, now, now)
		e.input(spot.port, spot.vid, oamDirOut, b, now, now)
	}
	e.tick(now.Add(time.Minute))
	if len(b) > 14 {
		b = b[14:]
	}
	if p, err := parseOAM(b); err == nil {
		parseCCM(p)
		parseLTM(p)
		parseLTR(p)
		parseSL(p)
		parseRAPS(p)
		senderText(p.tlv(oamTLVSender))
	}
}
