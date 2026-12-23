package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func ikeHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Vectors of NIST's ACVP server for the IKEv2 key derivation (SP 800-135), those whose
// inputs are whole bytes.
func TestIKEKeyDerivationVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/ikev2-kdf.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct{ Hash, NI, NR, GIR, GIR2, SPII, SPIR, Seed, DKM, Child, DH, Rekey string }
	if err := json.Unmarshal(data, &vs); err != nil || len(vs) == 0 {
		t.Fatal(err, len(vs))
	}
	for i, v := range vs {
		prf := map[string]uint16{"sha256": prfSHA256, "sha384": prfSHA384, "sha512": prfSHA512}[v.Hash]
		ni, nr, seed := ikeHex(t, v.NI), ikeHex(t, v.NR), ikeHex(t, v.Seed)
		want := ikeHex(t, v.DKM)
		var spiI, spiR ikeSPI
		copy(spiI[:], ikeHex(t, v.SPII))
		copy(spiR[:], ikeHex(t, v.SPIR))
		if got := ikePRFPlus(prf, seed, len(want), ni, nr, spiI[:], spiR[:]); !bytes.Equal(got, want) {
			t.Errorf("%d: prf+ is wrong", i)
		}
		for _, s := range []ikeSuite{{PRF: prf, Encr: ikeEncr{encrAESGCM, 256}}, {PRF: prf, Encr: ikeEncr{encrAESCBC, 128}, Integ: integSHA256}} {
			k := deriveIKEKeys(s, seed, ni, nr, spiI, spiR)
			got := bytes.Join([][]byte{k.D, k.Ai, k.Ar, k.Ei, k.Er, k.Pi, k.Pr}, nil)
			if n := min(len(got), len(want)); !bytes.Equal(got[:n], want[:n]) {
				t.Errorf("%d: IKE keys are wrong", i)
			}
			skd := k.D
			if len(want) < len(skd) {
				continue
			}
			ck := func(shared []byte, want []byte) {
				c := deriveChildKeys(prf, skd, s, shared, ni, nr)
				got := bytes.Join([][]byte{c.EncrI, c.IntegI, c.EncrR, c.IntegR}, nil)
				if n := min(len(got), len(want)); n == 0 || !bytes.Equal(got[:n], want[:n]) {
					t.Errorf("%d: child keys are wrong", i)
				}
			}
			ck(nil, ikeHex(t, v.Child))
			if v.GIR != "" {
				ck(ikeHex(t, v.GIR2), ikeHex(t, v.DH))
				if got := ikePRF(prf, append(append([]byte{}, ni...), nr...), ikeHex(t, v.GIR)); !bytes.Equal(got, seed) {
					t.Errorf("%d: SKEYSEED is wrong", i)
				}
				if got := ikePRF(prf, skd, ikeHex(t, v.GIR2), ni, nr); !bytes.Equal(got, ikeHex(t, v.Rekey)) {
					t.Errorf("%d: SKEYSEED of a rekeyed SA is wrong", i)
				}
			}
		}
	}
}

// The SHA-256 of the primes as printed in RFC 3526.
func TestMODPPrimes(t *testing.T) {
	for group, want := range map[uint16]string{
		groupMODP2048: "d66436f79bbd6b2e38c0ffbd079be904d2641415e2e67140e09448be9a60890e",
		groupMODP3072: "48cf8b092fbce4359d9871abf74f98e25b6163379eaa15cd9087e800c6d1c55c",
		groupMODP4096: "4ee95187682bcb230ad26a95205f6920e84708f6251b3894329b09ec23919e33",
	} {
		p := modpPrime(group)
		if got := fmt.Sprintf("%x", sha256.Sum256(p.Bytes())); got != want {
			t.Errorf("group %d: the prime differs from RFC 3526", group)
		}
		if q := new(big.Int).Rsh(p, 1); !p.ProbablyPrime(1) || !q.ProbablyPrime(1) {
			t.Errorf("group %d: not a safe prime", group)
		}
	}
	for _, g := range []uint16{1, 2, 5, 22, 0} {
		if _, err := newIKEDH(g, rand.Reader); err == nil {
			t.Errorf("group %d must not exist", g)
		}
	}
}

func TestIKEDHVectors(t *testing.T) {
	for _, v := range []struct {
		group              uint16
		curve              ecdh.Curve
		i, gi, r, gr, girx string
	}{
		{groupP256, ecdh.P256(), "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
			"DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C37725811805271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3",
			"C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53",
			"D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF6356FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
			"D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE"},
		{groupP384, ecdh.P384(), "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194",
			"667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA" +
				"9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C",
			"41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942E0308312916B8ED2960E4BD55A7448FC",
			"E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571" +
				"DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C",
			"11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746"},
		{groupP521, ecdh.P521(), "0037ADE9319A89F4DABDB3EF411AACCCA5123C61ACAB57B5393DCE47608172A095AA85A30FE1C2952C6771D937BA9777F5957B2639BAB072462F68C27A57382D4A52",
			"0015417E84DBF28C0AD3C278713349DC7DF153C897A1891BD98BAB4357C9ECBEE1E3BF42E00B8E380AEAE57C2D107564941885942AF5A7F4601723C4195D176CED3E" +
				"017CAE20B6641D2EEB695786D8C946146239D099E18E1D5A514C739D7CB4A10AD8A788015AC405D7799DC75E7B7D5B6CF2261A6A7F1507438BF01BEB6CA3926F9582",
			"0145BA99A847AF43793FDD0E872E7CDFA16BE30FDC780F97BCCC3F078380201E9C677D600B343757A3BDBF2A3163E4C2F869CCA7458AA4A4EFFC311F5CB151685EB9",
			"00D0B3975AC4B799F5BEA16D5E13E9AF971D5E9B984C9F39728B5E5739735A219B97C356436ADC6E95BB0352F6BE64A6C2912D4EF2D0433CED2B6171640012D9460F" +
				"015C68226383956E3BD066E797B623C27CE0EAC2F551A10C2C724D9852077B87220B6536C5C408A1D2AEBB8E86D678AE49CB57091F4732296579AB44FCD17F0FC56A",
			"01144C7D79AE6956BC8EDB8E7C787C4521CB086FA64407F97894E5E6B2D79B04D1427E73CA4BAA240A34786859810C06B3C715A3A8CC3151F2BEE417996D19F3DDEA"},
	} {
		for _, side := range [][3]string{{v.i, v.gi, v.gr}, {v.r, v.gr, v.gi}} {
			k, err := v.curve.NewPrivateKey(ikeHex(t, side[0]))
			if err != nil {
				t.Fatal(err)
			}
			if got := k.PublicKey().Bytes()[1:]; !bytes.Equal(got, ikeHex(t, side[1])) {
				t.Errorf("group %d: public value is wrong", v.group)
			}
			s, err := (&ikeDH{Group: v.group, ec: k}).Shared(ikeHex(t, side[2]))
			if err != nil || !bytes.Equal(s, ikeHex(t, v.girx)) {
				t.Errorf("group %d: shared secret is wrong: %v", v.group, err)
			}
		}
	}
}

func TestIKEDHAgreesAndRefusesBadValues(t *testing.T) {
	for g := range ikeGroups {
		a, err := newIKEDH(g, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := newIKEDH(g, rand.Reader)
		sa, err1 := a.Shared(b.Public)
		sb, err2 := b.Shared(a.Public)
		if err1 != nil || err2 != nil || !bytes.Equal(sa, sb) {
			t.Errorf("group %d: no agreement", g)
		}
		n := len(b.Public)
		bad := map[string][]byte{"empty": nil, "short": b.Public[:n-1], "long": append([]byte{0}, b.Public...), "zero": make([]byte, n)}
		if p := modpPrime(g); p != nil {
			bad["one"] = big.NewInt(1).FillBytes(make([]byte, n))
			bad["p-1"] = new(big.Int).Sub(p, big.NewInt(1)).Bytes()
			bad["p"] = p.Bytes()
		} else if g != groupX25519 {
			off := bytes.Clone(b.Public)
			off[n-1] ^= 1
			bad["not on the curve"] = off
		}
		for name, pub := range bad {
			if _, err := a.Shared(pub); err == nil {
				t.Errorf("group %d: accepted %s", g, name)
			}
		}
	}
}

var testIKESuites = []ikeSuite{
	{Encr: ikeEncr{encrAESGCM, 128}, PRF: prfSHA256}, {Encr: ikeEncr{encrAESGCM, 256}, PRF: prfSHA512},
	{Encr: ikeEncr{encrAESCBC, 128}, Integ: integSHA256, PRF: prfSHA256}, {Encr: ikeEncr{encrAESCBC, 256}, Integ: integSHA384, PRF: prfSHA384},
	{Encr: ikeEncr{encrAESCBC, 256}, Integ: integSHA512, PRF: prfSHA512},
}

func testSK(t testing.TB, s ikeSuite) *skCipher {
	c, err := newSKCipher(s, bytes.Repeat([]byte{7}, s.Encr.keyLen()), bytes.Repeat([]byte{9}, integKeyLen(s.Integ)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIKESealing(t *testing.T) {
	rnd := mrand.New(mrand.NewSource(1))
	for _, s := range testIKESuites {
		c := testSK(t, s)
		for _, size := range []int{0, 1, 13, 14, 15, 16, 100, 1100, 1300, 5000} {
			for _, max := range []int{0, 576, 1200} {
				data := make([]byte, size)
				rnd.Read(data)
				ps := []ikePayload{{Type: ikePNonce, Body: data}, {Type: ikePDelete, Body: []byte{1, 0, 0, 0}}}
				ds, err := sealIKE(c, ikeHeader{Exchange: ikeInfo, ID: 3}, ps, max, rnd)
				if err != nil {
					t.Fatal(err)
				}
				var plain []byte
				var inner uint8
				for i, d := range ds {
					if max > 0 && len(d) > max {
						t.Errorf("%s: %d bytes, limit %d", s, len(d), max)
					}
					m, err := parseIKE(d)
					if err != nil {
						t.Fatal(err)
					}
					if len(ds) > 1 && (m.Sealed.Frag != i+1 || m.Sealed.Total != len(ds)) {
						t.Errorf("fragment %d/%d numbered %d/%d", i+1, len(ds), m.Sealed.Frag, m.Sealed.Total)
					}
					p, err := c.open(m.Sealed.AAD, m.Sealed.Body)
					if err != nil {
						t.Fatalf("%s size %d: %v", s, size, err)
					}
					plain = append(plain, p...)
					if i == 0 {
						inner = m.Sealed.Inner
					}
				}
				got, err := parseIKEPayloads(inner, plain)
				if err != nil || len(got) != 2 || !bytes.Equal(got[0].Body, data) {
					t.Fatalf("%s size %d max %d: %v", s, size, max, err)
				}
			}
		}
		// any changed bit is noticed
		ds, _ := sealIKE(c, ikeHeader{Exchange: ikeInfo}, []ikePayload{{Type: ikePNonce, Body: []byte("secret")}}, 0, rnd)
		for i := range ds[0] {
			b := bytes.Clone(ds[0])
			b[i] ^= 1 << rnd.Intn(8)
			if m, err := parseIKE(b); err == nil && m.Sealed != nil {
				if _, err := c.open(m.Sealed.AAD, m.Sealed.Body); err == nil {
					t.Errorf("%s: change in byte %d was accepted", s, i)
				}
			}
		}
	}
}

func TestIKEMessageRoundTrips(t *testing.T) {
	props := []ikeProposal{{Num: 1, Proto: ikeProtoESP, SPI: []byte{1, 2, 3, 4}, Transforms: []ikeTransform{{Type: ikeTEncr, ID: 20, KeyLen: 256}, {Type: ikeTESN}}},
		{Num: 2, Proto: ikeProtoESP, SPI: []byte{1, 2, 3, 4}, Transforms: []ikeTransform{{Type: ikeTInteg, ID: 12}}}}
	got, err := parseIKESA(encodeIKESA(props))
	if err != nil || fmt.Sprint(got) != fmt.Sprint(props) {
		t.Errorf("SA: %v %v", got, err)
	}
	ts, err := parseIKETS(encodeIKETS(anyTS(true, true)))
	if err != nil || len(ts) != 2 || ts[0] != ikeTSAny4 || ts[1] != ikeTSAny6 {
		t.Errorf("TS: %v %v", ts, err)
	}
	d, err := parseIKEDelete(ikeDelete{Proto: ikeProtoESP, SPIs: []uint32{1, 0xffffffff}}.payload().Body)
	if err != nil || len(d.SPIs) != 2 || d.SPIs[1] != 0xffffffff {
		t.Errorf("delete: %v %v", d, err)
	}
	for _, id := range []ikeID{ikeAddrID(netip.MustParseAddr("192.0.2.1")), ikeAddrID(netip.MustParseAddr("2001:db8::1")), {ikeIDFQDN, "a.example.com"}} {
		if got, err := parseIKEID(id.body()); err != nil || got != id {
			t.Errorf("ID: %v %v", got, err)
		}
	}
	if s := (ikeID{ikeIDFQDN, "a\n\x1b[31mb"}).String(); strings.ContainsAny(s, "\n\x1b") {
		t.Errorf("control characters of a peer reach the log: %q", s)
	}
	if s := fmt.Sprintf("%v %+v %s %#v", secretBytes("k3y"), ikeKeys{D: secretBytes("k3y")}, secretBytes("k3y"), secretBytes("k3y")); strings.Contains(s, "k3y") || strings.Contains(s, "107 51") {
		t.Errorf("a key prints: %s", s)
	}
	b, _ := json.Marshal(espSA{Encr: secretBytes("k3y")})
	if !strings.Contains(string(b), redacted) {
		t.Errorf("a key marshals: %s", b)
	}
}

func TestIKEProposalChoice(t *testing.T) {
	strong := ikePropConf{Encr: []ikeEncr{{encrAESGCM, 256}, {encrAESCBC, 256}}, Integ: []uint16{integSHA384, integSHA256}, PRF: []uint16{prfSHA384}, Groups: []uint16{groupP384, groupP256}, ESN: true}
	weak := ikePropConf{Encr: []ikeEncr{{encrAESCBC, 128}}, Integ: []uint16{integSHA256}, PRF: []uint16{prfSHA384, prfSHA256}, Groups: []uint16{groupP256}}
	offer := ikeOffer([]ikePropConf{weak, strong}, ikeProtoIKE, nil, nil)
	if len(offer) != 3 {
		t.Fatalf("%d proposals", len(offer))
	}
	p, s, ok := chooseProposal(offer, []ikePropConf{strong, weak}, ikeProtoIKE, 0, dhRule{prefer: groupP256})
	if !ok || s.String() != "aes-gcm-256/prf-sha384/group19" {
		t.Errorf("chose %s", s)
	}
	back, ok := checkAnswer(offer, []ikeProposal{p}, 0)
	if !ok || back != s {
		t.Errorf("the initiator reads %s", back)
	}
	bad := func(name string, f func(*ikeProposal)) {
		q := p
		q.Transforms = append([]ikeTransform{}, p.Transforms...)
		f(&q)
		if _, ok := checkAnswer(offer, []ikeProposal{q}, 0); ok {
			t.Errorf("accepted an answer with %s", name)
		}
	}
	bad("a weaker key", func(q *ikeProposal) { q.Transforms[0].KeyLen = 128 })
	bad("no key exchange", func(q *ikeProposal) { q.Transforms = q.Transforms[:2] })
	bad("two ciphers", func(q *ikeProposal) { q.Transforms = append(q.Transforms, q.Transforms[0]) })
	bad("another number", func(q *ikeProposal) { q.Num = 9 })
	bad("an unknown attribute", func(q *ikeProposal) { q.Transforms[0].other = true })
	if _, _, ok := chooseProposal(offer, []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 128}}, PRF: []uint16{prfSHA256}, Groups: []uint16{groupP256}}}, ikeProtoIKE, 0, dhRule{}); ok {
		t.Error("chose something without a common cipher")
	}
	esp := ikeOffer([]ikePropConf{strong}, ikeProtoESP, []byte{1, 2, 3, 4}, nil)
	if _, s, ok := chooseProposal(esp, []ikePropConf{strong}, ikeProtoESP, 4, dhRule{}); !ok || s.String() != "aes-gcm-256/esn" {
		t.Errorf("esp: %v %s", ok, s)
	}
	if _, _, ok := chooseProposal(esp, []ikePropConf{strong}, ikeProtoESP, 4, dhRule{groups: []uint16{groupP256}, require: true}); ok {
		t.Error("PFS is required and the offer has none")
	}
	null := []ikeProposal{{Num: 1, Proto: ikeProtoESP, SPI: []byte{1, 2, 3, 4}, Transforms: []ikeTransform{{Type: ikeTEncr, ID: encrAESCBC, KeyLen: 256}, {Type: ikeTInteg, ID: integNone}}}}
	if _, _, ok := chooseProposal(null, []ikePropConf{strong}, ikeProtoESP, 4, dhRule{}); ok {
		t.Error("CBC without integrity was accepted")
	}
}

type ikeTestCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newIKETestCA(t testing.TB, name string) *ikeTestCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2700000000, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ikeTestCA{c, key}
}

func (ca *ikeTestCA) issue(t testing.TB, key crypto.Signer, dns string, edit func(*x509.Certificate)) *x509.Certificate {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2600000000, 0)}
	if edit != nil {
		edit(tpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestIKESignatures(t *testing.T) {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := []crypto.Signer{r}
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		k, _ := ecdsa.GenerateKey(c, rand.Reader)
		keys = append(keys, k)
	}
	msg := []byte("signed octets")
	for _, k := range keys {
		for _, peer := range [][]uint16{{2, 3, 4}, {4}, nil} {
			m, sig, err := ikeSign(k, msg, peer)
			if _, isRSA := k.(*rsa.PrivateKey); isRSA && peer == nil {
				if err == nil {
					t.Error("an RSA signature without RFC 7427 needs SHA-1 and must be refused")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := ikeVerify(k.Public(), m, msg, sig); err != nil {
				t.Errorf("%T method %d: %v", k, m, err)
			}
			if ikeVerify(k.Public(), m, []byte("other octets"), sig) == nil {
				t.Errorf("%T method %d: signature of other data accepted", k, m)
			}
			for _, o := range keys {
				if o != k && ikeVerify(o.Public(), m, msg, sig) == nil {
					t.Errorf("signature of another key accepted")
				}
			}
		}
	}
	// RSASSA-PSS, which strongSwan sends if asked to
	sha := pkix.AlgorithmIdentifier{Algorithm: ikeSigHashes[0].oid, Parameters: asn1.NullRawValue}
	shaDER, _ := asn1.Marshal(sha)
	params, _ := asn1.Marshal(struct {
		Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		MGF  pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		Salt int                      `asn1:"explicit,tag:2"`
	}{sha, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}, Parameters: asn1.RawValue{FullBytes: shaDER}}, 32})
	alg, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, Parameters: asn1.RawValue{FullBytes: params}})
	h := sha256.Sum256(msg)
	s, _ := rsa.SignPSS(rand.Reader, r, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: 32})
	if err := ikeVerify(r.Public(), ikeAuthSig, msg, append(append([]byte{byte(len(alg))}, alg...), s...)); err != nil {
		t.Errorf("PSS: %v", err)
	}
	if err := ikeVerify(r.Public(), ikeAuthRSASHA1, msg, s); err == nil || !strings.Contains(err.Error(), "SHA-1") {
		t.Errorf("SHA-1: %v", err)
	}
}

func TestIKECertificateChecks(t *testing.T) {
	ca, other := newIKETestCA(t, "Test CA"), newIKETestCA(t, "Other CA")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	now := time.Unix(1800000000, 0)
	id := ikeID{ikeIDFQDN, "peer.example.com"}
	good := ca.issue(t, k, "peer.example.com", nil)
	pay := func(c *x509.Certificate) []ikePayload {
		return []ikePayload{{Type: ikePCert, Body: append([]byte{4}, c.Raw...)}}
	}
	if _, err := verifyIKECert(roots, id, pay(good), now); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyIKECert(roots, ikeID{ikeIDDN, string(good.RawSubject)}, pay(good), now); err != nil {
		t.Error(err)
	}
	for name, f := range map[string]func() error{
		"another identity": func() error {
			_, e := verifyIKECert(roots, ikeID{ikeIDFQDN, "x.example.com"}, pay(good), now)
			return e
		},
		"key-id": func() error {
			_, e := verifyIKECert(roots, ikeID{ikeIDKeyID, "peer.example.com"}, pay(good), now)
			return e
		},
		"expired": func() error { _, e := verifyIKECert(roots, id, pay(good), time.Unix(2650000000, 0)); return e },
		"other CA": func() error {
			_, e := verifyIKECert(roots, id, pay(other.issue(t, k, "peer.example.com", nil)), now)
			return e
		},
		"none": func() error { _, e := verifyIKECert(roots, id, nil, now); return e },
		"garbage": func() error {
			_, e := verifyIKECert(roots, id, []ikePayload{{Type: ikePCert, Body: []byte{4, 1, 2}}}, now)
			return e
		},
		"wrong usage": func() error {
			_, e := verifyIKECert(roots, id, pay(ca.issue(t, k, "peer.example.com", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment })), now)
			return e
		},
	} {
		if f() == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}
