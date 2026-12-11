package main

import (
	"bytes"
	"crypto/ed25519"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var certNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func testCert(site string, wgKey [32]byte, sign ed25519.PrivateKey, role uint8, rts ...string) wgCert {
	c := wgCert{Serial: 42, SiteID: netip.MustParseAddr(site), WGKey: wgKey, Role: role,
		NotBefore: certNow.Add(-time.Hour), NotAfter: certNow.Add(30 * 24 * time.Hour)}
	c.SignKey = [32]byte(sign.Public().(ed25519.PublicKey))
	for _, r := range rts {
		c.RTs = append(c.RTs, mustRT(r))
	}
	return c
}

// signedSite is testSite with a root-issued certificate and the site's signature.
func signedSite(root ed25519.PrivateKey) (*wgSiteAdvert, ed25519.PrivateKey) {
	s := testSite()
	sign := testKey(20)
	s.Cert = issueCert(testCert("10.255.0.1", s.PublicKey, sign, certRoleSpoke, "203873:100", "203873:200", "203873:300"), root)
	s.sign(sign, defaultWGTunnelType)
	return s, sign
}

func trustOf(roots ...ed25519.PrivateKey) *meshTrust {
	t := &meshTrust{}
	for _, r := range roots {
		t.Roots = append(t.Roots, r.Public().(ed25519.PublicKey))
	}
	return t
}

func TestMeshCertVerify(t *testing.T) {
	root := testKey(10)
	tr := trustOf(root)
	c := testCert("10.255.0.2", [32]byte{1}, testKey(11), certRoleSpoke, "203873:100")
	b := issueCert(c, root)
	got, err := tr.verifyCert(b, certNow)
	if err != nil {
		t.Fatal(err)
	}
	c.RootID = rootKeyID(root.Public().(ed25519.PublicKey))
	c.NotBefore, c.NotAfter = c.NotBefore.UTC(), c.NotAfter.UTC()
	if got.Serial != 42 || got.SiteID != c.SiteID || got.WGKey != c.WGKey || got.SignKey != c.SignKey ||
		got.Role != certRoleSpoke || len(got.RTs) != 1 || !got.NotAfter.Equal(c.NotAfter) || got.RootID != c.RootID {
		t.Fatalf("decoded %+v", got)
	}

	// A second root (rotation) is found by its key ID.
	root2 := testKey(12)
	if _, err := trustOf(root, root2).verifyCert(issueCert(c, root2), certNow); err != nil {
		t.Fatalf("second root: %v", err)
	}

	for name, tc := range map[string]struct {
		cert []byte
		tr   *meshTrust
		now  time.Time
		want string
	}{
		"unknown root":  {issueCert(c, testKey(13)), tr, certNow, "unknown root"},
		"expired":       {b, tr, c.NotAfter, "expired"},
		"not yet valid": {b, tr, c.NotBefore.Add(-time.Second), "not valid before"},
		"revoked":       {b, &meshTrust{Roots: tr.Roots, Revoked: map[uint64]bool{42: true}}, certNow, "revoked"},
		"tampered":      {bytes.Replace(b, []byte{10, 255, 0, 2}, []byte{10, 255, 0, 3}, 1), tr, certNow, "bad signature"},
		"bad role": {func() []byte {
			x := c
			x.Role = 9
			return issueCert(x, root)
		}(), tr, certNow, "unknown role"},
	} {
		if _, err := tc.tr.verifyCert(tc.cert, tc.now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
}

func TestMeshCertEncoding(t *testing.T) {
	root := testKey(10)
	tr := trustOf(root)
	c := testCert("2001:db8::2", [32]byte{1}, testKey(11), certRoleAnchor)
	c.RootID = rootKeyID(root.Public().(ed25519.PublicKey))
	sign := func(tbs []byte) []byte {
		return appendInner(tbs, certSignature, ed25519.Sign(root, certSignedBytes(tbs)))
	}
	// A later, non-critical field is covered by the signature and skipped.
	if _, err := tr.verifyCert(sign(appendInner(c.tbs(), 50, []byte("future"))), certNow); err != nil {
		t.Errorf("non-critical extension: %v", err)
	}
	// An unknown critical field (128 and up) rejects the certificate.
	if _, err := tr.verifyCert(sign(appendInner(c.tbs(), 200, []byte("constraint"))), certNow); err == nil {
		t.Error("unknown critical field accepted")
	}
	full := sign(c.tbs())
	for name, b := range map[string][]byte{
		"signature not last": appendInner(full, certSerial, make([]byte, 8)),
		"no signature":       c.tbs(),
		"truncated":          full[:len(full)-5],
		"short key":          sign(appendInner(nil, certWGKey, []byte{1})),
		"two site IDs":       sign(appendInner(c.tbs(), certSiteID, []byte{1, 2, 3, 4})),
		"missing field": sign(func() []byte {
			x := c.tbs()
			return x[11:] // drop the serial
		}()),
	} {
		if _, err := tr.verifyCert(b, certNow); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMeshAcceptSite(t *testing.T) {
	root := testKey(10)
	tr := trustOf(root)
	s, sign := signedSite(root)
	if _, err := tr.acceptSite(s, defaultWGTunnelType, certNow); err != nil {
		t.Fatal(err)
	}
	// It survives the wire.
	tlvs, _ := decodeTunnelEncap(mustAttr(t, s))
	w, err := parseWGSite(tlvs, defaultWGTunnelType, defaultWGContainerTLV)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.acceptSite(w, defaultWGTunnelType, certNow); err != nil {
		t.Fatalf("after the wire: %v", err)
	}

	resign := func(f func(*wgSiteAdvert)) *wgSiteAdvert {
		c, _ := signedSite(root)
		f(c)
		c.sign(sign, defaultWGTunnelType)
		return c
	}
	nk := [32]byte{7}
	for name, tc := range map[string]struct {
		s    *wgSiteAdvert
		want string
	}{
		"no certificate": {resign(func(c *wgSiteAdvert) { c.Cert = nil }), "no certificate"},
		"other site":     {resign(func(c *wgSiteAdvert) { c.SiteID = netip.MustParseAddr("10.255.0.9") }), "certificate is for"},
		"other WG key":   {resign(func(c *wgSiteAdvert) { c.PublicKey[0] ^= 1 }), "does not match"},
		"VRF not allowed": {resign(func(c *wgSiteAdvert) {
			c.VRFs = append(c.VRFs, wgVRFEntry{RT: mustRT("203873:999"), Port: 1})
		}), "not allowed"},
		"unsigned":              {func() *wgSiteAdvert { c, _ := signedSite(root); c.Signature = nil; return c }(), "signature"},
		"next key without cert": {resign(func(c *wgSiteAdvert) { c.NextKey = &nk }), "next key without"},
		"next cert for another key": {resign(func(c *wgSiteAdvert) {
			c.NextKey = &nk
			c.NextCert = issueCert(testCert("10.255.0.1", [32]byte{8}, sign, certRoleSpoke), root)
		}), "does not match its certificate"},
	} {
		if _, err := tr.acceptSite(tc.s, defaultWGTunnelType, certNow); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
	ok := resign(func(c *wgSiteAdvert) {
		c.NextKey = &nk
		c.NextCert = issueCert(testCert("10.255.0.1", nk, sign, certRoleSpoke), root)
	})
	if _, err := tr.acceptSite(ok, defaultWGTunnelType, certNow); err != nil {
		t.Fatalf("next key with its certificate: %v", err)
	}
}

// The point of the root: an anchor, even with its own valid certificate, cannot make
// a site advertisement that spokes accept, and observed endpoints count only when an
// anchor signed them.
func TestMeshAnchorCannotForge(t *testing.T) {
	root := testKey(10)
	tr := trustOf(root)
	anchorSign := testKey(30)
	anchorCert, err := tr.verifyCert(issueCert(testCert("10.255.255.1", [32]byte{3}, anchorSign, certRoleAnchor), root), certNow)
	if err != nil {
		t.Fatal(err)
	}

	// Rogue peer: the anchor swaps in its own WireGuard key and re-signs.
	s, _ := signedSite(root)
	s.PublicKey = [32]byte{0xee}
	s.sign(anchorSign, defaultWGTunnelType)
	if _, err := tr.acceptSite(s, defaultWGTunnelType, certNow); err == nil {
		t.Fatal("anchor-forged advertisement accepted")
	}
	// It cannot mint a certificate either: only the root can.
	s, _ = signedSite(root)
	s.Cert = issueCert(testCert("10.255.0.1", s.PublicKey, anchorSign, certRoleSpoke, "203873:100"), anchorSign)
	s.sign(anchorSign, defaultWGTunnelType)
	if _, err := tr.acceptSite(s, defaultWGTunnelType, certNow); err == nil {
		t.Fatal("anchor-issued certificate accepted")
	}

	// Observed endpoints: accepted from the anchor, refused from a spoke or a forger.
	s, _ = signedSite(root)
	e := wgEndpoint{LocalPort: 51822, Addr: netip.MustParseAddr("203.0.113.5"), Port: 40001, Seq: 2000}
	s.addObserved(e, anchorCert.SiteID, anchorSign, defaultWGTunnelType)
	obs := s.Endpoints[len(s.Endpoints)-1]
	if err := acceptObserved(s, obs, anchorCert, defaultWGTunnelType); err != nil {
		t.Fatal(err)
	}
	spokeCert := *anchorCert
	spokeCert.Role = certRoleSpoke
	if err := acceptObserved(s, obs, &spokeCert, defaultWGTunnelType); err == nil {
		t.Error("observed record from a spoke accepted")
	}
	if err := acceptObserved(s, obs, nil, defaultWGTunnelType); err == nil {
		t.Error("observed record without an observer certificate accepted")
	}
	other := *anchorCert
	other.SiteID = netip.MustParseAddr("10.255.255.2")
	if err := acceptObserved(s, obs, &other, defaultWGTunnelType); err == nil {
		t.Error("observed record with the wrong observer accepted")
	}
	forged := obs
	forged.Addr = netip.MustParseAddr("198.18.0.1")
	if err := acceptObserved(s, forged, anchorCert, defaultWGTunnelType); err == nil {
		t.Error("altered observed record accepted")
	}
	// Observed records do not touch the site's signature.
	if _, err := tr.acceptSite(s, defaultWGTunnelType, certNow); err != nil {
		t.Fatalf("site with observed records: %v", err)
	}
}

func FuzzMeshCert(f *testing.F) {
	root := testKey(10)
	f.Add(issueCert(testCert("10.255.0.2", [32]byte{1}, testKey(11), certRoleSpoke, "203873:100"), root))
	tr := trustOf(root)
	f.Fuzz(func(t *testing.T, b []byte) {
		c, tbs, sig, err := parseCert(b)
		if err != nil {
			return
		}
		if len(sig) != ed25519.SignatureSize || !bytes.Equal(b[:len(tbs)], tbs) {
			t.Fatalf("signed part or signature wrong: %d %d", len(tbs), len(sig))
		}
		_ = c
		_, _ = tr.verifyCert(b, certNow)
	})
}

func TestMeshCertASN(t *testing.T) {
	root := testKey(10)
	tr := trustOf(root)
	c := testCert("10.255.0.2", [32]byte{1}, testKey(11), certRoleSpoke, "203873:100")
	c.ASN = 4200000002
	got, err := tr.verifyCert(issueCert(c, root), certNow)
	if err != nil || got.ASN != 4200000002 {
		t.Fatalf("ASN %d, %v", got.ASN, err)
	}
	if err := got.checkASN(4200000002); err != nil {
		t.Fatal(err)
	}
	if err := got.checkASN(4200000003); err == nil || !strings.Contains(err.Error(), "certificate says AS 4200000002") {
		t.Fatalf("wrong origin AS accepted: %v", err)
	}
	// Without an ASN in the certificate, any origin is accepted.
	c.ASN = 0
	got, _ = tr.verifyCert(issueCert(c, root), certNow)
	if err := got.checkASN(65000); err != nil {
		t.Fatal(err)
	}
}
