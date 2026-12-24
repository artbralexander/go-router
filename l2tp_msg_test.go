package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func l2tpSeedMsg() *l2tpMsg {
	m := l2tp3Msg(l2tpSCCRQ)
	m.Ns, m.Nr = 3, 7
	m.add(avpHostName, true, []byte("pe1")).addU32(avpRouterID, true, 0xc0000201).addU32(avpAssignedCCID, true, 99)
	m.add(avpPWCapabilities, true, []byte{0, 5, 0, 4}).add(avpAuthNonce, true, l2tpRandom(16)).add(avpTieBreaker, true, l2tpRandom(8))
	return m
}

func l2tpSeedCall() *l2tpMsg {
	m := l2tp3Msg(l2tpICRQ).addU32(avpLocalSession, true, 77).addU32(avpRemoteSession, true, 0)
	m.ID = 0x01020304
	m.addU16(avpPWType, true, 5).add(avpRemoteEndID, true, []byte("100")).add(avpAssignedCookie, true, []byte("cookie88"))
	return m.addU16(avpCircuitStatus, true, 3)
}

func l2tpHiddenSeed() []byte {
	m := l2tpSeedCall()
	m.hide("x")
	return m.encode()
}

// l2tpParse is everything that reads a message before the engine trusts it.
func l2tpParse(b []byte) {
	if m, err := l2tpDecode(b); err == nil {
		m.verifyDigest([]L2TPDigest{{Secret: "x"}, {Secret: "y", Hash: "sha"}}, []byte("nonce"))
		_ = m.unhide("x")
		_ = m.unknownMandatory()
		_, _ = m.result()
	}
}

func TestL2TPCodec(t *testing.T) {
	m := l2tpSeedCall()
	m.Ns, m.Nr = 3, 7
	b := m.encode()
	// T, L and S bits, version 3, the length, the connection ID, Ns and Nr; then the
	// message type AVP with its M bit
	if got := hex.EncodeToString(b[:20]); got != "c803004f010203040003000780080000"+"0000000a" || len(b) != 0x4f {
		t.Fatalf("header %s, %#x bytes", got, len(b))
	}
	d, err := l2tpDecode(append(b, 1, 2, 3)) // padding is ignored
	if err != nil || d.typ() != l2tpICRQ || d.ID != m.ID || d.Ns != 3 || d.Nr != 7 || !bytes.Equal(d.encode(), b) {
		t.Fatalf("%+v %v", d, err)
	}
	if v, ok := d.u32(avpLocalSession); !ok || v != 77 {
		t.Error("session ID", v, ok)
	}
	if _, ok := d.u32(avpPWType); ok {
		t.Error("a value of the wrong length was accepted")
	}
	// version 2: tunnel and session ID
	v2 := &l2tpMsg{Ver: 2, ID: 9, SID: 11}
	v2.addU16(avpMessageType, true, l2tpHello)
	if d, err := l2tpDecode(v2.encode()); err != nil || d.Ver != 2 || d.ID != 9 || d.SID != 11 || d.typ() != l2tpHello {
		t.Errorf("v2: %+v %v", d, err)
	}
	if d, err := l2tpDecode((&l2tpMsg{Ver: 3, ID: 1}).encode()); err != nil || !d.isAck() || d.typ() != 0 {
		t.Errorf("empty message: %+v %v", d, err)
	}
	edit := func(at int, v byte) []byte { x := slices.Clone(b); x[at] = v; return x }
	for name, bad := range map[string][]byte{
		"empty": {}, "short": b[:11], "data": edit(0, 0x08), "version": edit(1, 4), "length beyond": edit(3, 0x50), "length below": edit(3, 11),
		"AVP length 5": edit(13, 5), "AVP beyond": edit(12, 0x83), "first not a type": edit(17, 1), "first hidden": edit(12, 0xc0), "first reserved": edit(12, 0x84),
	} {
		if d, err := l2tpDecode(bad); err == nil {
			t.Errorf("%s accepted: %+v", name, d)
		}
	}
}

func TestL2TPUnknownMandatory(t *testing.T) {
	m := l2tp3Msg(l2tpHello)
	m.AVPs = append(m.AVPs, l2tpAVP{Vendor: l2tpVendorCisco, Type: 1, Mandatory: true}, l2tpAVP{Type: 999}, l2tpAVP{Vendor: 5, Type: 1})
	if s := m.unknownMandatory(); s != "" {
		t.Error("optional or Cisco's:", s)
	}
	m.AVPs = append(m.AVPs, l2tpAVP{Type: 999, Mandatory: true})
	if s := m.unknownMandatory(); s != "vendor 0 attribute 999" {
		t.Error(s)
	}
}

func TestL2TPHiddenAVPs(t *testing.T) {
	for _, ver := range []uint8{2, 3} {
		m := l2tpSeedCall()
		m.Ver = ver
		m.ID = 5
		m.hide("s3cret")
		b := m.encode()
		if bytes.Contains(b, []byte("cookie88")) {
			t.Fatal("the cookie is in clear")
		}
		d, err := l2tpDecode(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := d.get(avpAssignedCookie); ok {
			t.Error("a hidden value was handed out")
		}
		if err := d.unhide("s3cret"); err != nil {
			t.Fatal(err)
		}
		if v, _ := d.get(avpAssignedCookie); string(v) != "cookie88" {
			t.Errorf("v%d: %q", ver, v)
		}
		if id, _ := d.u32(avpLocalSession); id != 77 {
			t.Errorf("v%d: session %d", ver, id)
		}
		for secret, want := range map[string]string{"": "no password"} {
			d, _ := l2tpDecode(b)
			if err := d.unhide(secret); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("secret %q: %v", secret, err)
			}
		}
		d, _ = l2tpDecode(b)
		if err := d.unhide("wrong"); err == nil {
			if v, _ := d.get(avpAssignedCookie); string(v) == "cookie88" {
				t.Error("opened with the wrong secret")
			}
		}
	}
	// RFC 2661 section 4.3, computed by hand for one block: b1 = MD5(type + secret + RV)
	rv := []byte("0123456789abcdef")
	ks := md5.Sum(slices.Concat([]byte{0, 7}, []byte("pw"), rv))
	if got := l2tpObscure([]byte{0, 1, 'x'}, 7, []byte("pw"), rv, false); !bytes.Equal(got, []byte{ks[0], 1 ^ ks[1], 'x' ^ ks[2]}) {
		t.Errorf("%x", got)
	}
	// without a random vector
	m := l2tp3Msg(l2tpICRQ)
	m.AVPs = append(m.AVPs, l2tpAVP{Type: avpAssignedCookie, Hidden: true, Val: make([]byte, 16)})
	if m.unhide("x") == nil {
		t.Error("hidden AVP without a random vector accepted")
	}
}

func TestL2TPDigest(t *testing.T) {
	nonces := []byte("sender-nonce+receiver-nonce")
	m := l2tpSeedCall()
	for _, d := range []L2TPDigest{{Secret: "one"}, {Secret: "one", Hash: "sha"}, {}} {
		b := m.encodeSigned([]L2TPDigest{d}, nonces)
		r, err := l2tpDecode(b)
		if err != nil {
			t.Fatal(err)
		}
		if !r.verifyDigest([]L2TPDigest{{Secret: "other"}, d}, nonces) {
			t.Errorf("%+v does not verify", d)
		}
		if r.verifyDigest([]L2TPDigest{{Secret: "other"}}, nonces) || r.verifyDigest([]L2TPDigest{d}, nil) || r.verifyDigest(nil, nonces) {
			t.Errorf("%+v verifies with another secret or nonce", d)
		}
		for i := range b { // every octet is covered
			x := slices.Clone(b)
			x[i] ^= 1
			if r, err := l2tpDecode(x); err == nil && r.verifyDigest([]L2TPDigest{d}, nonces) {
				t.Errorf("%+v: octet %d changed and still valid", d, i)
			}
		}
	}
	// The formula of RFC 3931 section 5.4.1, written out: shared key = HMAC-MD5(secret,
	// 2), digest = HMAC-hash(shared key, nonces + message with a zero digest).
	b := m.encodeSigned([]L2TPDigest{{Secret: "one", Hash: "sha"}}, nonces)
	k := hmac.New(md5.New, []byte("one"))
	k.Write([]byte{2})
	h := hmac.New(sha1.New, k.Sum(nil))
	zero := slices.Clone(b)
	at := l2tpHeaderLen + 8 + 7
	clear(zero[at : at+20])
	h.Write(nonces)
	h.Write(zero)
	if b[at-1] != 1 || !bytes.Equal(b[at:at+20], h.Sum(nil)) {
		t.Errorf("digest %x", b[at:at+20])
	}
	// two digests, to change the secret: a peer with either one takes the message
	b = m.encodeSigned([]L2TPDigest{{Secret: "new", Hash: "sha"}, {Secret: "old"}}, nonces)
	r, _ := l2tpDecode(b)
	for _, d := range []L2TPDigest{{Secret: "new", Hash: "sha"}, {Secret: "old"}} {
		if !r.verifyDigest([]L2TPDigest{d}, nonces) {
			t.Errorf("rotation: %+v", d)
		}
	}
	// an acknowledgment is signed too, so it becomes an explicit one
	r, _ = l2tpDecode((&l2tpMsg{Ver: 3, ID: 1}).encodeSigned([]L2TPDigest{{Secret: "one"}}, nil))
	if r.typ() != l2tpACK || !r.isAck() || !r.verifyDigest([]L2TPDigest{{Secret: "one"}}, nil) {
		t.Errorf("%+v", r)
	}
}

func TestL2TPResultText(t *testing.T) {
	m := l2tp3Msg(l2tpCDN).add(avpResultCode, true, l2tpResult(24, 6, "no\x1b[31m VC\n"))
	if code, text := m.result(); code != 24 || text != "no such circuit at the peer, error 6 (no[31m VC)" {
		t.Error(code, text)
	}
	m = l2tp3Msg(l2tpStopCCN).add(avpResultCode, true, l2tpResult(6, 0, ""))
	if _, text := m.result(); text != "being shut down" {
		t.Error(text)
	}
	if _, text := l2tp3Msg(l2tpCDN).result(); text != "no reason given" {
		t.Error(text)
	}
}
