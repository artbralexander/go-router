package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"
)

// testIssuer is an issuer with the key n and the serial 900+n, approved at time now.
func testIssuer(t testing.TB, root ed25519.PrivateKey, n byte, now time.Time, life time.Duration) *wgIssuer {
	t.Helper()
	key := testKey(n)
	raw := signIssuerCert(wgIssuerCert{Serial: 900 + uint64(n), Key: [32]byte(key.Public().(ed25519.PublicKey)),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), Lifetime: life}, root)
	i, err := newWGIssuer(raw, key, trustOf(root), now)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// testGrant is a token for the site 10.255.0.N with the AS that the simulated worlds give it.
func testGrant(root ed25519.PrivateKey, i *wgIssuer, n byte, now time.Time, change func(*wgGrant)) (grant []byte, token ed25519.PrivateKey) {
	token = testKey(200 + n%50)
	g := wgGrant{Token: [32]byte(token.Public().(ed25519.PublicKey)), Issuer: i.Cert.issuerID(), Uses: 1}
	g.Serial, g.SiteID, g.ASN, g.Role = 500+uint64(n), ip(fmt.Sprintf("10.255.0.%d", n)), 4200000000+uint32(n), certRoleSpoke
	g.RTs = append(g.RTs, mustRT("65000:100"))
	g.NotBefore, g.NotAfter, g.RenewUntil = now.Add(-time.Minute), now.Add(24*time.Hour), now.Add(90*24*time.Hour)
	if change != nil {
		change(&g)
	}
	return signGrant(g, root), token
}

func mustJoin(t testing.TB, grant []byte, token ed25519.PrivateKey, wg [32]byte, sign ed25519.PrivateKey) *wgJoinRequest {
	t.Helper()
	q, err := parseJoinRequest(joinRequestBytes(grant, bindGrant(grant, wg, [32]byte(sign.Public().(ed25519.PublicKey)), token)))
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func renewableCert(n byte, root ed25519.PrivateKey, change func(*wgCert)) []byte {
	_, pub := enKey(n)
	c := testCert(fmt.Sprintf("10.255.0.%d", n), pub, testKey(100+n), certRoleSpoke, "65000:100")
	c.Serial, c.ASN, c.RenewUntil = uint64(n), 4200000000+uint32(n), certNow.Add(90*24*time.Hour)
	if change != nil {
		change(&c)
	}
	return issueCert(c, root)
}

// A certificate is prolonged again and again, stays the same certificate, and ends with the
// root's approval.
func TestIssuerRenews(t *testing.T) {
	root := testKey(10)
	tr, i := trustOf(root), testIssuer(t, root, 30, certNow, 40*24*time.Hour)
	orig := renewableCert(2, root, nil)
	raw, now, n := orig, certNow, 0
	first, err := tr.verifyCert(orig, now)
	if err != nil {
		t.Fatal(err)
	}
	for c := first; renewable(c) == ""; n++ {
		if n > 20 {
			t.Fatal("no end")
		}
		now = renewAt(c)
		if left := c.NotAfter.Sub(now); left <= 0 || left > renewWindow {
			t.Fatalf("due %v before its end", left)
		}
		next, err := i.renew(raw, c, now)
		if err != nil {
			t.Fatal(err)
		}
		d, err := tr.verifyCert(next, now)
		if err != nil {
			t.Fatal(err)
		}
		if !d.NotAfter.After(c.NotAfter) || d.NotAfter.After(first.RenewUntil) || d.NotAfter.Sub(now) > i.Cert.Lifetime {
			t.Fatalf("from %v to %v", c.NotAfter, d.NotAfter)
		}
		if !bytes.Equal(certRootPart(next, d), certRootPart(orig, first)) || d.Serial != first.Serial || d.SiteID != first.SiteID ||
			d.WGKey != first.WGKey || d.SignKey != first.SignKey || d.Role != first.Role || d.ASN != first.ASN || fmt.Sprint(d.RTs) != fmt.Sprint(first.RTs) {
			t.Fatalf("%+v became %+v", first, d)
		}
		if len(next) != issuedSize(3+len(orig), false) {
			t.Fatalf("%d octets from %d, foretold %d", len(next), len(orig), issuedSize(3+len(orig), false))
		}
		raw, c = next, d
	}
	if n < 2 {
		t.Fatalf("%d renewals", n)
	}
	c, _ := tr.authentic(raw)
	if !c.NotAfter.Equal(first.RenewUntil) {
		t.Errorf("it ends %v, the approval %v", c.NotAfter, first.RenewUntil)
	}
	if _, err := i.renew(raw, c, c.NotAfter.Add(time.Hour)); err == nil {
		t.Error("renewed after the end of the approval")
	}
	plain := renewableCert(3, root, func(c *wgCert) { c.RenewUntil = time.Time{} })
	c, _ = tr.authentic(plain)
	if _, err := i.renew(plain, c, certNow); err == nil || renewable(c) == "" {
		t.Error("renewed without an approval")
	}
}

// What an issuer, or who has stolen its key, signs beyond its limits is worth nothing.
func TestIssuerCannotExceedTheRoot(t *testing.T) {
	root, other := testKey(10), testKey(12)
	tr, i := trustOf(root, other), testIssuer(t, root, 30, certNow, 24*time.Hour)
	foreign := testIssuer(t, other, 31, certNow, 24*time.Hour)
	self := &wgIssuer{Cert: i.Cert, key: i.key}
	own := *i.Cert
	own.Lifetime = issuerMaxLifetime
	self.raw = signIssuerCert(own, i.key) // it approves itself
	// and says that the root did
	forged := &wgIssuer{Cert: i.Cert, key: i.key}
	me, real := i.Cert.issuerID(), i.Cert.RootID
	forged.raw = sealCert(issuerContext, bytes.Replace(self.raw[:len(self.raw)-3-ed25519.SignatureSize], me[:], real[:], 1), i.key)
	base := renewableCert(2, root, nil)
	part := func(b []byte) []byte { return appendInner(nil, certBase, b) }
	now, day := certNow, certNow.Add(24*time.Hour)
	_, pub := enKey(9)
	grant, token := testGrant(root, i, 9, now, nil)
	q := mustJoin(t, grant, token, pub, testKey(109))
	good := q.Raw
	thief := bindGrant(grant, pub, [32]byte(testKey(109).Public().(ed25519.PublicKey)), i.key)
	for name, tc := range map[string]struct {
		i                   *wgIssuer
		part                []byte
		issued, joined, end time.Time
		want                string
	}{
		"good":                       {i, part(base), now, time.Time{}, day, ""},
		"longer than it may":         {i, part(base), now, time.Time{}, day.Add(time.Second), "issuer may"},
		"dated ahead":                {i, part(base), now.Add(48 * time.Hour), time.Time{}, now.Add(72 * time.Hour), "future"},
		"before its time":            {i, part(base), now.Add(-2 * time.Hour), time.Time{}, now.Add(time.Hour), "issuer may"},
		"past the approval":          {i, part(renewableCert(2, root, func(c *wgCert) { c.RenewUntil = now.Add(time.Hour) })), now, time.Time{}, day, "root allows"},
		"never approved":             {i, part(renewableCert(2, root, func(c *wgCert) { c.RenewUntil = time.Time{} })), now, time.Time{}, day, "root allows"},
		"a certificate of its own":   {i, part(renewableCert(2, i.key, nil)), now, time.Time{}, day, "root"},
		"of another root":            {foreign, part(base), now, time.Time{}, day, "another root"},
		"an issuer by itself":        {self, part(base), now, time.Time{}, day, "another root"},
		"an issuer in root's name":   {forged, part(base), now, time.Time{}, day, "signature of the root"},
		"a changed site":             {i, part(bytes.Replace(base, []byte{10, 255, 0, 2}, []byte{10, 255, 0, 3}, 1)), now, time.Time{}, day, "signature of the root"},
		"a join":                     {i, good, now, now, day, ""},
		"a join without the token":   {i, thief.append(part(grant)), now, now, day, "join token"},
		"a join after its time":      {i, good, now.Add(23 * time.Hour), now.Add(25 * time.Hour), now.Add(40 * time.Hour), "time of its token"},
		"a join without a time":      {i, good, now, time.Time{}, day, "malformed"},
		"a certificate that joined":  {i, part(base), now, now, day, "malformed"},
		"keys beside a certificate":  {i, thief.append(part(base)), now, now, day, ""},
		"a grant without keys":       {i, part(grant), now, time.Time{}, day, ""},
		"an issued one as its base":  {i, nil, now, time.Time{}, day, "malformed"},
		"more than fits a datagram ": {i, part(renewableCert(2, root, func(c *wgCert) { c.RTs = make([]uint64, 70) })), now, time.Time{}, day, "octets"},
	} {
		p := tc.part
		if name == "an issued one as its base" {
			b, err := i.seal(part(base), now, time.Time{}, day)
			if err != nil {
				t.Fatal(err)
			}
			p = part(b)
		}
		b, err := tc.i.seal(p, tc.issued, tc.joined, tc.end)
		if err == nil {
			_, err = tr.verifyCert(b, now)
		}
		switch bad := name == "keys beside a certificate" || name == "a grant without keys"; {
		case tc.want == "" && !bad && err != nil:
			t.Errorf("%s: %v", name, err)
		case (tc.want != "" || bad) && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	b, _ := i.seal(part(base), now, time.Time{}, day)
	// revocations: of the site, and of the issuer
	for _, serial := range []uint64{2, i.Cert.Serial} {
		r := *tr
		r.Revoked = map[uint64]bool{serial: true}
		if _, err := r.verifyCert(b, now); err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Errorf("serial %d revoked: %v", serial, err)
		}
	}
	// no octet of it can be changed
	for n := range b {
		x := bytes.Clone(b)
		x[n] ^= 1
		if _, err := tr.verifyCert(x, now); err == nil {
			t.Fatalf("octet %d of %d is not protected", n, len(b))
		}
	}
	// a field of the future
	tbs := appendInner(part(base), certIssuer, i.raw)
	tbs = appendCertTime(appendCertTime(tbs, certIssued, now), certNotAfter, day)
	if _, err := tr.verifyCert(sealCert(issuedContext, appendInner(tbs, 200, []byte{1}), i.key), now); err == nil {
		t.Error("an unknown critical field was skipped")
	}
	if _, err := tr.verifyCert(sealCert(issuedContext, appendInner(tbs, 50, []byte{1}), i.key), now); err != nil {
		t.Error("an unknown field that is not critical:", err)
	}
}

func TestIssuerCertificateChecks(t *testing.T) {
	root := testKey(10)
	tr := trustOf(root)
	key := testKey(30)
	make1 := func(change func(*wgIssuerCert), by ed25519.PrivateKey) []byte {
		c := wgIssuerCert{Serial: 930, Key: [32]byte(key.Public().(ed25519.PublicKey)), NotBefore: certNow, NotAfter: certNow.Add(time.Hour), Lifetime: time.Hour}
		change(&c)
		return signIssuerCert(c, by)
	}
	for want, raw := range map[string][]byte{
		"unknown root":     make1(func(*wgIssuerCert) {}, testKey(66)),
		"not valid before": make1(func(c *wgIssuerCert) { c.NotBefore = certNow.Add(time.Second) }, root),
		"expired":          make1(func(c *wgIssuerCert) { c.NotAfter = certNow }, root),
		"malformed":        make1(func(c *wgIssuerCert) { c.Lifetime = 2 * issuerMaxLifetime }, root),
		"another key":      make1(func(c *wgIssuerCert) { c.Key[0] ^= 1 }, root),
	} {
		if _, err := newWGIssuer(raw, key, tr, certNow); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	raw := make1(func(*wgIssuerCert) {}, root)
	if _, err := newWGIssuer(raw, key, tr, certNow); err != nil {
		t.Fatal(err)
	}
	if _, err := newWGIssuer(raw, key, &meshTrust{Roots: tr.Roots, Revoked: map[uint64]bool{930: true}}, certNow); err == nil {
		t.Error("a revoked issuer works")
	}
	// one kind is never taken for another
	if _, err := tr.verifyCert(raw, certNow); err == nil {
		t.Error("an issuer's certificate is a site's")
	}
	if _, err := tr.verifyIssuer(renewableCert(2, root, nil), certNow); err == nil {
		t.Error("a site's certificate is an issuer's")
	}
	if _, err := tr.verifyCRL(raw); err == nil {
		t.Error("an issuer's certificate is a revocation list")
	}
}

func TestTokenBook(t *testing.T) {
	root := testKey(10)
	tr, i := trustOf(root), testIssuer(t, root, 30, certNow, 24*time.Hour)
	book := &wgTokenBook{Began: certNow.Add(-time.Hour).Unix()}
	request := func(n, keys byte, change func(*wgGrant)) *wgJoinRequest {
		grant, token := testGrant(root, i, n, certNow, change)
		_, pub := enKey(keys)
		q := mustJoin(t, grant, token, pub, testKey(keys))
		if err := i.checkJoin(q, tr); err != nil {
			t.Fatal(err)
		}
		return q
	}
	q := request(2, 2, nil)
	joined, changed, err := book.use(q, certNow)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	// the same again: the answer was lost
	if again, changed, err := book.use(q, certNow.Add(time.Hour)); err != nil || changed || !again.Equal(joined) {
		t.Fatal(again, changed, err)
	}
	if _, _, err := book.use(request(2, 3, nil), certNow); err == nil || !strings.Contains(err.Error(), "used already") {
		t.Fatal("other keys with the same token:", err)
	}
	// it cannot be written: the use did not happen
	p := request(4, 4, func(g *wgGrant) { g.Uses = 2 })
	if _, _, err := book.use(p, certNow); err != nil {
		t.Fatal(err)
	}
	book.forget(p)
	if len(book.Used) != 1 {
		t.Fatal(book.Used)
	}
	for k, keys := range []byte{4, 5, 6} {
		_, _, err := book.use(request(4, keys, func(g *wgGrant) { g.Uses = 2 }), certNow)
		if (err == nil) != (k < 2) {
			t.Errorf("use %d of 2: %v", k+1, err)
		}
	}
	for want, change := range map[string]func(*wgGrant){
		"expired":          func(g *wgGrant) { g.NotAfter = certNow },
		"not valid before": func(g *wgGrant) { g.NotBefore = certNow.Add(2 * time.Hour) },
		"older than this":  func(g *wgGrant) { g.NotBefore = certNow.Add(-2 * time.Hour) },
		"used already":     func(g *wgGrant) { g.Uses = tokenMaxUses + 1 },
	} {
		if _, changed, err := book.use(request(7, 7, change), certNow); err == nil || changed || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	// a full book forgets what ended long ago, and takes nothing when nothing did
	for n := range tokenBookMax {
		book.Used[fmt.Sprint(n)] = &wgTokenUsed{End: certNow.Unix()}
	}
	if _, _, err := book.use(request(8, 8, nil), certNow); err == nil {
		t.Error("the book has no limit")
	}
	later := certNow.Add(tokenBookKeep + 25*time.Hour)
	late, token := testGrant(root, i, 8, later, nil)
	_, pub := enKey(8)
	if _, _, err := book.use(mustJoin(t, late, token, pub, testKey(8)), later); err != nil || len(book.Used) != 1 {
		t.Error(len(book.Used), err)
	}
}

func TestJoinRequestChecks(t *testing.T) {
	root := testKey(10)
	tr, i := trustOf(root), testIssuer(t, root, 30, certNow, 24*time.Hour)
	_, pub := enKey(2)
	sign := testKey(102)
	grant, token := testGrant(root, i, 2, certNow, nil)
	good := mustJoin(t, grant, token, pub, sign)
	check := func(name, want string, q *wgJoinRequest, tr *meshTrust) {
		t.Helper()
		if err := i.checkJoin(q, tr); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	check("good", "", good, tr)
	check("without the token", "not signed with the token", mustJoin(t, grant, testKey(77), pub, sign), tr)
	check("the zero key", "unusable", mustJoin(t, grant, token, [32]byte{}, sign), tr)
	g, tok := testGrant(testKey(66), i, 2, certNow, nil)
	check("another root", "another root", mustJoin(t, g, tok, pub, sign), tr)
	g, tok = testGrant(root, testIssuer(t, root, 31, certNow, time.Hour), 2, certNow, nil)
	check("another issuer", "another issuer", mustJoin(t, g, tok, pub, sign), tr)
	check("revoked", "revoked", good, &meshTrust{Roots: tr.Roots, Revoked: map[uint64]bool{502: true}})
	g, tok = testGrant(root, i, 2, certNow, func(g *wgGrant) { g.Role = 7 })
	check("a role of nobody", "role", mustJoin(t, g, tok, pub, sign), tr)
	// nothing in it can be changed
	for n := range good.Raw {
		x := bytes.Clone(good.Raw)
		x[n] ^= 1
		if q, err := parseJoinRequest(x); err == nil && i.checkJoin(q, tr) == nil {
			t.Fatalf("octet %d is not protected", n)
		}
	}
	// a token is no certificate
	if _, err := tr.verifyCert(grant, certNow); err == nil {
		t.Error("a grant was taken for a certificate")
	}
	joined := certNow.Add(-time.Minute)
	raw, err := i.join(good, joined, certNow)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tr.verifyCert(raw, certNow)
	if err != nil || c.WGKey != pub || !c.joined().Equal(joined) || c.SiteID != ip("10.255.0.2") || len(raw) != issuedSize(len(good.Raw), true) {
		t.Fatalf("%+v %v", c, err)
	}
	// it is renewed like any other, and remembers when it joined
	next, err := i.renew(raw, c, certNow.Add(20*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := tr.verifyCert(next, certNow.Add(30*time.Hour)); err != nil || !d.joined().Equal(joined) {
		t.Fatal(d, err)
	}
}
