package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
)

func testESPSA() espSA {
	return espSA{Tunnel: "Tunnel1", IfID: 0x42000001, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.1"), SPI: 0x11223344,
		Suite: ikeSuite{Encr: ikeEncr{encrAESGCM, 256}}, Encr: bytes.Repeat([]byte{0xaa}, 36), V4: true, V6: true, Replay: 1024, Life: time.Hour}
}

// The layouts are those of linux/xfrm.h on 64-bit kernels.
func TestXfrmMessages(t *testing.T) {
	b, err := xfrmSA(testESPSA())
	if err != nil {
		t.Fatal(err)
	}
	at := func(off int, want string) {
		t.Helper()
		w, _ := hex.DecodeString(want)
		if !bytes.Equal(b[off:off+len(w)], w) {
			t.Errorf("offset %d: %x, want %s", off, b[off:off+len(w)], want)
		}
	}
	at(56, "c6336401")       // destination
	at(72, "1122334432")     // SPI, protocol 50
	at(80, "c0000201")       // source
	at(96, "ffffffffffffff") // no byte limit
	if v := binary.NativeEndian.Uint64(b[136:]); v != 3600 {
		t.Errorf("hard lifetime %d", v)
	}
	if binary.NativeEndian.Uint32(b[208:]) != 0x42000001 || binary.NativeEndian.Uint16(b[212:]) != afINET || b[214] != 1 || b[216] != xfrmStateUnspec {
		t.Errorf("reqid, family, mode, flags: %x", b[208:217])
	}
	if binary.NativeEndian.Uint16(b[224:]) != 4+64+8+36 || binary.NativeEndian.Uint16(b[226:]) != xfrmaAEAD || string(b[228:245]) != "rfc4106(gcm(aes))" ||
		binary.NativeEndian.Uint32(b[292:]) != 288 || binary.NativeEndian.Uint32(b[296:]) != 128 {
		t.Errorf("AEAD attribute: %x", b[224:300])
	}
	e, err := parseXfrmSA(b)
	if err != nil || e.IfID != 0x42000001 || e.SPI != 0x11223344 || e.Dst.String() != "198.51.100.1" {
		t.Errorf("read back %+v %v", e, err)
	}
	attrs := func(b []byte) map[uint16][]byte {
		m := map[uint16][]byte{}
		for b = b[xfrmSAInfoLen:]; len(b) >= 4; {
			l := int(binary.NativeEndian.Uint16(b))
			m[binary.NativeEndian.Uint16(b[2:])] = b[4:l]
			b = b[(l+3)&^3:]
		}
		return m
	}
	s := testESPSA()
	s.In, s.Encap, s.SPort, s.DPort, s.V6, s.ClearDF = true, true, 4500, 1025, false, true
	s.Suite = ikeSuite{Encr: ikeEncr{encrAESCBC, 256}, Integ: integSHA384, ESN: true}
	s.Encr, s.Integ = make([]byte, 32), make([]byte, 48)
	if b, err = xfrmSA(s); err != nil {
		t.Fatal(err)
	}
	a := attrs(b)
	if b[216] != xfrmStateESN|xfrmStateNoPMTU || binary.NativeEndian.Uint16(b[40:]) != afINET {
		t.Errorf("flags %d", b[216])
	}
	if e := a[xfrmaEncap]; len(e) != 24 || !bytes.Equal(e[2:6], []byte{0x11, 0x94, 0x04, 0x01}) {
		t.Errorf("encapsulation %x", e)
	}
	if r := a[xfrmaReplayESN]; len(r) != 24+128 || binary.NativeEndian.Uint32(r) != 32 || binary.NativeEndian.Uint32(r[20:]) != 1024 {
		t.Errorf("replay %x", r)
	}
	if h := a[xfrmaAuthTrunc]; binary.NativeEndian.Uint32(h[64:]) != 384 || binary.NativeEndian.Uint32(h[68:]) != 192 {
		t.Errorf("auth %x", h[:72])
	}
	if a[xfrmaSetMark] != nil {
		t.Error("the inbound SA must not touch marks")
	}
	for name, f := range map[string]func(*espSA){
		"short key":             func(s *espSA) { s.Encr = s.Encr[1:] },
		"no integrity with CBC": func(s *espSA) { s.Suite.Encr.ID = encrAESCBC },
		"no interface ID":       func(s *espSA) { s.IfID = 0 },
		"mixed families":        func(s *espSA) { s.Dst = netip.MustParseAddr("2001:db8::1") },
	} {
		s := testESPSA()
		f(&s)
		if _, err := xfrmSA(s); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	p := ipsecPolicies{Tunnel: "Tunnel1", IfID: 0x42000001, Local: netip.MustParseAddr("2001:db8::1"), Remote: netip.MustParseAddr("2001:db8::2"), V4: true}
	b = xfrmPolicy(p, xfrmPolicyFwd, xfrmSelector(afINET))
	if id, dir, fam, err := parseXfrmPolicy(b); err != nil || id != p.IfID || dir != xfrmPolicyFwd || binary.NativeEndian.Uint16(fam[40:]) != afINET || len(b) != xfrmPolInfoLen+4+xfrmTmplLen+8 {
		t.Errorf("policy %x %d %d %v (%d bytes)", id, dir, fam, err, len(b))
	}
	if tm := b[xfrmPolInfoLen+4:]; tm[15] != 1 || tm[28+15] != 2 || tm[20] != 50 || binary.NativeEndian.Uint16(tm[24:]) != afINET6 {
		t.Errorf("an inbound template goes from the peer to us: %x", tm[:64])
	}
	if len(xfrmPolicyID(1, 0, xfrmSelector(afINET))) != 72 || len(xfrmSAID(p.Local, 300)) != 24 {
		t.Error("ID lengths")
	}
}
