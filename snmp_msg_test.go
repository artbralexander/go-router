package main

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

// RFC 3414 appendix A.3: password "maplesyrup", engine ID 00..02.
func TestSNMPKeyLocalizationRFC3414(t *testing.T) {
	engine, _ := hex.DecodeString("000000000000000000000002")
	for _, c := range []struct {
		auth    usmAuthProto
		ku, kul string
	}{
		{usmMD5, "9faf3283884e92834ebc9847d8edd963", "526f5eed9fcce26f8964c2930787d82b"},
		{usmSHA, "9fb5cc0381497b3793528939ff788d5d79145211", "6695febc9288e36282235fc7151f128497b38f3f"},
	} {
		ku := usmPasswordToKey(c.auth, "maplesyrup")
		if hex.EncodeToString(ku) != c.ku {
			t.Errorf("%s Ku = %x", c.auth, ku)
		}
		if kul := usmLocalize(c.auth, ku, engine); hex.EncodeToString(kul) != c.kul {
			t.Errorf("%s Kul = %x", c.auth, kul)
		}
	}
}

func TestSNMPBEROIDAndIntegers(t *testing.T) {
	for _, s := range []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.2021.10.1.3.1", "2.999.4294967295", "0.0"} {
		o := mustOID(s)
		got, err := berDecodeOID(berOIDBytes(o))
		if err != nil || got.String() != s {
			t.Errorf("OID %s: got %v %v", s, got, err)
		}
	}
	for _, n := range []int64{0, 1, 127, 128, -1, -129, 255, 256, 1<<31 - 1, -1 << 31} {
		if got, err := berInt(berIntBytes(n)); err != nil || got != n {
			t.Errorf("int %d: got %d %v", n, got, err)
		}
	}
	for _, n := range []uint64{0, 127, 128, 1<<32 - 1, 1<<64 - 1} {
		if got, err := berUint(berUintBytes(n)); err != nil || got != n {
			t.Errorf("uint %d: got %d %v", n, got, err)
		}
	}
	if mustOID("1.3.6.1.2").cmp(mustOID("1.3.6.1.2.0")) >= 0 || mustOID("1.3.7").cmp(mustOID("1.3.6.9")) <= 0 {
		t.Error("OID order")
	}
}

func TestSNMPCommunityRoundTrip(t *testing.T) {
	p := snmpPDU{Type: pduGetBulk, RequestID: 77, ErrorStatus: 0, ErrorIndex: 10, VarBinds: []varBind{
		{mustOID("1.3.6.1.2.1.1.3.0"), vTicks(12345)},
		{mustOID("1.3.6.1.2.1.31.1.1.1.6.2"), vCounter64(1 << 40)},
		{mustOID("1.3.6.1.2.1.4.20.1.1.10.0.0.1"), vIP([4]byte{10, 0, 0, 1})},
		{mustOID("1.3.6.1.2.1.1.1.0"), vStr("bgprouter")},
		{mustOID("1.3.6.1.2.1.1.9.0"), vException(berEndOfMibView)},
		{mustOID("1.3.6.1.2.1.1.2.0"), vOID(oidSysObject)},
		{mustOID("1.3.6.1.2.1.1.7.0"), vInt(-5)},
	}}
	m, err := decodeSNMP(encodeCommunity(1, []byte("public"), p))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != 1 || string(m.Community) != "public" || m.PDU.Type != pduGetBulk || m.PDU.RequestID != 77 || m.PDU.ErrorIndex != 10 {
		t.Fatalf("header: %+v", m)
	}
	for i, vb := range p.VarBinds {
		g := m.PDU.VarBinds[i]
		if g.Name.cmp(vb.Name) != 0 || g.Value.String() != vb.Value.String() || g.Value.Type != vb.Value.Type {
			t.Errorf("varbind %d: %v %v", i, g.Name, g.Value)
		}
	}
}

func TestSNMPv3AuthPrivRoundTrip(t *testing.T) {
	engine, _ := hex.DecodeString("80001f8880aabbccddeeff0011")
	for _, auth := range []usmAuthProto{usmMD5, usmSHA, usmSHA224, usmSHA256, usmSHA384, usmSHA512} {
		keys := newUSMKeys(auth, "authpass1", true, "privpass1", engine)
		if want := map[usmAuthProto]int{usmMD5: 12, usmSHA: 12, usmSHA224: 16, usmSHA256: 24, usmSHA384: 32, usmSHA512: 48}[auth]; auth.macLen() != want || len(keys.mac([]byte("x"))) != want {
			t.Fatalf("%s: MAC length %d, want %d (RFC 7860)", auth, auth.macLen(), want)
		}
		if n, _ := usmAuthByName(auth.String()); n != auth {
			t.Fatalf("%s does not parse back", auth)
		}
		m := &snmpMessage{Version: 3, MsgID: 9, MaxSize: 1500, Flags: flagAuth | flagPriv | flagReportable,
			Sec:       usmParams{EngineID: engine, Boots: 3, Time: 1000, User: []byte("ops")},
			ContextID: engine, PDU: snmpPDU{Type: pduGet, RequestID: 5, VarBinds: []varBind{{oidSysUpTime, snmpValue{Type: berNull}}}}}
		salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		raw, err := encodeV3(m, keys, salt)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, berOIDBytes(oidSysUpTime)) {
			t.Fatal("PDU not encrypted")
		}
		d, err := decodeSNMP(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !keys.authenticate(raw, d.authOff) {
			t.Fatalf("%s: own message does not authenticate", auth)
		}
		bad := bytes.Clone(raw)
		bad[len(bad)-1] ^= 1
		if keys.authenticate(bad, d.authOff) {
			t.Fatal("tampered message authenticates")
		}
		other := newUSMKeys(auth, "otherpass", true, "privpass1", engine)
		if other.authenticate(raw, d.authOff) {
			t.Fatal("wrong key authenticates")
		}
		plain, err := aesCFB(keys.privKey, d.Sec.Boots, d.Sec.Time, d.Sec.PrivParams, d.Encrypted, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.decodeScopedPDU(plain); err != nil {
			t.Fatal(err)
		}
		if d.PDU.RequestID != 5 || len(d.PDU.VarBinds) != 1 || d.PDU.VarBinds[0].Name.cmp(oidSysUpTime) != 0 || string(d.Sec.User) != "ops" {
			t.Fatalf("decoded %+v", d)
		}
	}
}

func TestSNMPRejectsMalformed(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":            {},
		"long length":      {0x30, 0x84, 0xff, 0xff, 0xff, 0xff},
		"indefinite":       {0x30, 0x80, 0, 0},
		"version 2":        encodeCommunity(2, []byte("x"), snmpPDU{Type: pduGet}),
		"truncated":        encodeCommunity(1, []byte("x"), snmpPDU{Type: pduGet, VarBinds: []varBind{{oidSysUpTime, vInt(1)}}})[:20],
		"v1 trap":          {0x30, 0x0b, 0x02, 0x01, 0x00, 0x04, 0x01, 'x', 0xa4, 0x03, 0x02, 0x01, 0x00},
		"oid continuation": {0x30, 0x14, 0x02, 0x01, 0x01, 0x04, 0x01, 'x', 0xa0, 0x0c, 0x02, 0x01, 0, 0x02, 0x01, 0, 0x02, 0x01, 0, 0x30, 0x01, 0x80},
	} {
		if _, err := decodeSNMP(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// RFC 7860 users: the agent answers a SHA-256 user with privacy, and the grammar,
// rendering and redaction take every SHA-2 keyword.
func TestSNMPv3SHA2Users(t *testing.T) {
	text := "router-id 1.1.1.1\nhostname edge\nsnmp-server engineID local 80001f8804626770726f75746572\nsnmp-server group OPS v3 priv\n" +
		"snmp-server user carol OPS v3 auth sha-256 carolpass1 priv aes 128 carolpriv1\n" +
		"snmp-server user dave OPS v3 auth sha-512 davepass12 priv aes 128 davepriv12\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	if !strings.Contains(out, "auth sha-256 carolpass1 priv aes 128 carolpriv1") {
		t.Fatal(out)
	}
	if back, err := parseIOS(out); err != nil || renderIOS(back) != out {
		t.Fatalf("round trip: %v", err)
	}
	if h := redactIOS(out); strings.Contains(h, "carolpass1") || strings.Contains(h, "davepriv12") {
		t.Fatalf("not redacted:\n%s", h)
	}
	if _, err := parseIOS("router-id 1.1.1.1\nsnmp-server group G v3 auth\nsnmp-server user u G v3 auth sha-1 longenough\n"); err == nil {
		t.Fatal("sha-1 accepted")
	}
	a := monAgent(t, text)
	from := netip.MustParseAddr("192.0.2.7")
	disc, _ := encodeV3(&snmpMessage{Version: 3, MsgID: 1, MaxSize: 1500, Flags: flagReportable, PDU: snmpPDU{Type: pduGet, RequestID: 1}}, nil, nil)
	rep, _ := decodeSNMP(a.process(disc, from))
	for _, u := range []struct{ name, auth, pw, priv string }{{"carol", "sha-256", "carolpass1", "carolpriv1"}, {"dave", "sha-512", "davepass12", "davepriv12"}} {
		ap, _ := usmAuthByName(u.auth)
		keys := newUSMKeys(ap, u.pw, true, u.priv, rep.Sec.EngineID)
		m := &snmpMessage{Version: 3, MsgID: 2, MaxSize: 1500, Flags: flagAuth | flagPriv | flagReportable,
			Sec:       usmParams{EngineID: rep.Sec.EngineID, Boots: rep.Sec.Boots, Time: rep.Sec.Time, User: []byte(u.name)},
			ContextID: rep.Sec.EngineID, PDU: snmpPDU{Type: pduGet, RequestID: 7, VarBinds: []varBind{{mustOID("1.3.6.1.2.1.1.5.0"), snmpValue{Type: berNull}}}}}
		raw, _ := encodeV3(m, keys, []byte{1, 2, 3, 4, 5, 6, 7, 8})
		out := a.process(raw, from)
		r, err := decodeSNMP(out)
		if err != nil || r.Flags&flagPriv == 0 || !keys.authenticate(out, r.authOff) {
			t.Fatalf("%s: %v %+v", u.name, err, r)
		}
		plain, err := aesCFB(keys.privKey, r.Sec.Boots, r.Sec.Time, r.Sec.PrivParams, r.Encrypted, true)
		if err != nil || r.decodeScopedPDU(plain) != nil || r.PDU.VarBinds[0].Value.String() != `"edge"` {
			t.Fatalf("%s: %+v", u.name, r.PDU)
		}
	}
}
