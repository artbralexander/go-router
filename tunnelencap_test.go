package main

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"reflect"
	"testing"
)

func mustEncode(t testing.TB, tlvs []tunnelTLV) []byte {
	t.Helper()
	v, err := encodeTunnelEncap(tlvs)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// RFC 9012 framing: 2-octet type and length per TLV; sub-TLVs below 128 have a 1-octet
// length, from 128 a 2-octet length.
func TestTunnelEncapFraming(t *testing.T) {
	tlvs := []tunnelTLV{
		{Type: 2, Sub: []tunnelSubTLV{
			{Type: subTLVEgress, Value: egressEndpoint(netip.MustParseAddr("192.0.2.1"))},
			{Type: subTLVUDPPort, Value: []byte{0x12, 0xb5}},
			{Type: 200, Value: []byte{0xaa}}}},
		{Type: tunnelEncapVXLAN},
	}
	got := hex.EncodeToString(mustEncode(t, tlvs))
	want := "0002" + "0014" + "060a" + "00000000" + "0001" + "c0000201" + "0802" + "12b5" + "c80001" + "aa" +
		"0008" + "0000"
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
	back, err := decodeTunnelEncap(mustEncode(t, tlvs))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back[0].Sub, tlvs[0].Sub) || back[1].Type != tunnelEncapVXLAN || len(back[1].Sub) != 0 {
		t.Fatalf("round trip: %+v", back)
	}
	if a, err := parseEgressEndpoint(egressEndpoint(netip.MustParseAddr("2001:db8::1"))); err != nil || a != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("IPv6 egress endpoint: %v %v", a, err)
	}
	if a, err := parseEgressEndpoint(make([]byte, 6)); err != nil || a.IsValid() {
		t.Fatalf("AFI 0 egress endpoint: %v %v", a, err)
	}
	if _, err := encodeTunnelEncap([]tunnelTLV{{Sub: []tunnelSubTLV{{Type: 1, Value: make([]byte, 256)}}}}); err == nil {
		t.Fatal("oversized 1-octet-length sub-TLV encoded")
	}
}

// RFC 9012 section 13: structural errors make the whole attribute malformed.
func TestTunnelEncapMalformed(t *testing.T) {
	for name, v := range map[string]string{
		"empty":                  "",
		"short TLV header":       "ff5700",
		"TLV length overrun":     "ff570005" + "0802ca",
		"sub-TLV length overrun": "ff570004" + "0805ca6c",
		"2-octet sub-TLV header": "ff570002" + "fd00",
		"2-octet overrun":        "ff570005" + "fd0005aa",
		"trailing byte":          "00080000" + "00",
	} {
		b, _ := hex.DecodeString(v)
		if _, err := decodeTunnelEncap(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Per-TLV checks: a TLV with a bad known sub-TLV is disregarded on its own.
func TestTunnelEncapValidTLV(t *testing.T) {
	ep := tunnelSubTLV{Type: subTLVEgress, Value: egressEndpoint(netip.MustParseAddr("192.0.2.1"))}
	port := tunnelSubTLV{Type: subTLVUDPPort, Value: []byte{0, 1}}
	for name, c := range map[string]struct {
		tlv  tunnelTLV
		want bool
	}{
		"good":            {tunnelTLV{Sub: []tunnelSubTLV{ep, port, {Type: 99, Value: []byte{1}}}}, true},
		"no sub-TLVs":     {tunnelTLV{}, true},
		"two endpoints":   {tunnelTLV{Sub: []tunnelSubTLV{ep, ep}}, false},
		"two ports":       {tunnelTLV{Sub: []tunnelSubTLV{port, port}}, false},
		"short port":      {tunnelTLV{Sub: []tunnelSubTLV{{Type: subTLVUDPPort, Value: []byte{1}}}}, false},
		"bad endpoint":    {tunnelTLV{Sub: []tunnelSubTLV{{Type: subTLVEgress, Value: []byte{0, 0, 0, 0, 0, 1, 1}}}}, false},
		"AFI/len clash":   {tunnelTLV{Sub: []tunnelSubTLV{{Type: subTLVEgress, Value: append(make([]byte, 4), 0, 2, 1, 2, 3, 4)}}}, false},
		"two encap s-TLV": {tunnelTLV{Sub: []tunnelSubTLV{{Type: subTLVEncapsulation}, {Type: subTLVEncapsulation}}}, false},
	} {
		if got := validTunnelTLV(c.tlv); got != c.want {
			t.Errorf("%s: valid=%v, want %v", name, got, c.want)
		}
	}
}

func encodedUpdateWith(t *testing.T, raw rawAttr) *bgpUpdateMsg {
	t.Helper()
	a := &pathAttrs{Origin: 0, NextHop: netip.MustParseAddr("10.0.0.1"), Unknown: []rawAttr{raw}}
	b := encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{netip.MustParsePrefix("10.255.0.1/32")}}, true)
	u, err := decodeUpdate(b[bgpHeaderLen:], true)
	if err != nil {
		t.Fatalf("UPDATE rejected: %v", err)
	}
	if len(u.NLRI) != 1 {
		t.Fatalf("route lost: %+v", u)
	}
	return u
}

// In an UPDATE the attribute is kept byte for byte (and re-sent so), a malformed one is
// discarded without touching the route or the session, and a received Partial bit is
// kept.
func TestTunnelEncapInUpdate(t *testing.T) {
	v := mustAttr(t, testSite())
	u := encodedUpdateWith(t, rawAttr{Flags: flagOptional | flagTransitive, Type: attrTunnelEncap, Value: v})
	if !bytes.Equal(u.Attrs.TunnelEncap, v) || u.Attrs.TunnelEncapPartial || len(u.Attrs.Unknown) != 0 {
		t.Fatalf("attribute not kept: partial=%v unknown=%v", u.Attrs.TunnelEncapPartial, u.Attrs.Unknown)
	}
	again := encodeUpdate(&bgpUpdateMsg{Attrs: u.Attrs.clone(), NLRI: u.NLRI}, true)
	u2, err := decodeUpdate(again[bgpHeaderLen:], true)
	if err != nil || !bytes.Equal(u2.Attrs.TunnelEncap, v) {
		t.Fatalf("not re-sent unchanged: %v", err)
	}

	u = encodedUpdateWith(t, rawAttr{Flags: flagOptional | flagTransitive | flagPartial, Type: attrTunnelEncap, Value: v})
	if !u.Attrs.TunnelEncapPartial {
		t.Fatal("partial bit lost")
	}
	again = encodeUpdate(&bgpUpdateMsg{Attrs: u.Attrs, NLRI: u.NLRI}, true)
	if u2, _ := decodeUpdate(again[bgpHeaderLen:], true); !u2.Attrs.TunnelEncapPartial {
		t.Fatal("partial bit not re-sent")
	}

	// A tunnel type we do not know is kept and passed on like any other.
	other := mustEncode(t, []tunnelTLV{{Type: 0x7777, Sub: []tunnelSubTLV{{Type: 42, Value: []byte("x")}}}})
	if u := encodedUpdateWith(t, rawAttr{Flags: flagOptional | flagTransitive, Type: attrTunnelEncap, Value: other}); !bytes.Equal(u.Attrs.TunnelEncap, other) {
		t.Fatal("unknown tunnel type not passed through")
	}

	for name, raw := range map[string]rawAttr{
		"malformed":      {Flags: flagOptional | flagTransitive, Type: attrTunnelEncap, Value: []byte{0xff, 0x57, 0, 9, 1}},
		"empty":          {Flags: flagOptional | flagTransitive, Type: attrTunnelEncap},
		"not transitive": {Flags: flagOptional, Type: attrTunnelEncap, Value: v},
	} {
		if u := encodedUpdateWith(t, raw); u.Attrs.TunnelEncap != nil {
			t.Errorf("%s: attribute kept", name)
		}
	}
}

func TestTunnelEncapSummary(t *testing.T) {
	v := mustAttr(t, testSite())
	v = append(v, mustEncode(t, []tunnelTLV{{Type: tunnelEncapVXLAN}, {Type: 2, Sub: []tunnelSubTLV{{Type: subTLVUDPPort}}},
		{Type: 13, Sub: []tunnelSubTLV{{Type: subTLVEgress, Value: egressEndpoint(netip.MustParseAddr("192.0.2.9"))}, {Type: subTLVUDPPort, Value: []byte{0x19, 0xeb}}}}})...)
	got := tunnelEncapSummary(v, defaultWGTunnelType, defaultWGContainerTLV)
	want := []string{"wireguard site 10.255.0.1 epoch 7, 3 endpoint(s), 3 VRF(s)",
		"type 8", "type 2 (malformed, ignored)", "type 13 endpoint 192.0.2.9 port 6635"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	if got := tunnelEncapSummary([]byte{1}, defaultWGTunnelType, defaultWGContainerTLV); !reflect.DeepEqual(got, []string{"malformed"}) {
		t.Fatalf("got %q", got)
	}
}

func FuzzTunnelEncap(f *testing.F) {
	f.Add(mustAttr(f, testSite()))
	f.Add([]byte{0xff, 0x57, 0, 3, 0x08, 0x01, 0x01})
	f.Add([]byte{0, 8, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		tlvs, err := decodeTunnelEncap(b)
		if err != nil {
			return
		}
		if e, err := encodeTunnelEncap(tlvs); err != nil || !bytes.Equal(e, b) {
			t.Fatalf("decode/encode not byte-exact for %x", b)
		}
		_ = tunnelEncapSummary(b, defaultWGTunnelType, defaultWGContainerTLV)
		s, err := parseWGSite(tlvs, defaultWGTunnelType, defaultWGContainerTLV)
		if err != nil || s == nil {
			return
		}
		// A parsed advertisement re-encodes into one that parses the same.
		v, err := s.attr(defaultWGTunnelType, defaultWGContainerTLV)
		if err != nil {
			return
		}
		tlvs2, err := decodeTunnelEncap(v)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := parseWGSite(tlvs2, defaultWGTunnelType, defaultWGContainerTLV)
		if err != nil || !reflect.DeepEqual(s, s2) {
			t.Fatalf("re-encoded advertisement differs: %v\n%+v\n%+v", err, s, s2)
		}
	})
}
