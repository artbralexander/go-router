package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- the engine alone

// issues makes a simulated anchor an issuer, with a book that is written to saved.
func (x *enNode) issues(life time.Duration) (i *wgIssuer, saved *[]byte) {
	i, saved = testIssuer(x.w.t, x.w.root, 30, x.w.now, life), new([]byte)
	x.conf.Issuer = i
	x.e.issuing = certIssuing{book: &wgTokenBook{Began: x.w.now.Add(-time.Hour).Unix()}, save: func(b *wgTokenBook) (err error) {
		*saved, err = json.Marshal(b)
		return err
	}}
	c := x.conf
	x.e.configure(&c, x.clock())
	return i, saved
}

func (x *enNode) want(raw []byte) *certWant {
	c, err := x.conf.Trust.authentic(raw)
	if err != nil {
		x.w.t.Fatal(err)
	}
	return &certWant{Priv: x.conf.Priv, Pub: x.conf.Pub, ASN: x.conf.ASN, Raw: raw, Cert: c, Trust: x.conf.Trust, Anchors: x.conf.Anchors}
}

// A router that restarts again and again in the last minutes of its certificate is admitted, and
// gets the next one: each restart puts the time of its requests further ahead.
func TestCertRestartsBeforeTheEnd(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	a.issues(40 * 24 * time.Hour)
	end := w.now.Add(5 * time.Minute)
	raw := renewableCert(2, w.root, func(c *wgCert) { c.NotAfter, c.RenewUntil = end, end.Add(time.Minute) })
	s.conf.Cert = raw
	s.boot()
	for range 4 {
		w.run(20 * time.Second)
		s.boot()
	}
	w.run(20 * time.Second)
	if s.e.clock <= uint64(end.UnixMilli()) {
		t.Fatal("the test is wrong: the requests are not ahead")
	}
	w.wantUp(s, a)
	if a.e.counts["clock"] != 0 {
		t.Error("refused for its clock")
	}
	s.e.wantCert(s.want(raw))
	w.run(20 * time.Second)
	if s.e.gotCert() == nil {
		t.Errorf("no certificate: %+v", s.e.cert)
	}
}

// A site asks until it has its certificate, over a network that loses half of everything; also
// when the old one has expired. The tunnel is not touched, and recorded requests change nothing.
func TestCertRenewalOverTheNetwork(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	a.issues(40 * 24 * time.Hour)
	raw := renewableCert(2, w.root, nil)
	s.conf.Cert = raw
	s.boot()
	w.run(3 * time.Second)
	w.wantUp(s, a)
	before, _ := json.Marshal(a.peers[s.conf.ID].enrolledPeer.Renew)
	shakes := s.peers[a.conf.ID].hs
	w.loss = 0.5
	renew := func(raw []byte) []byte {
		t.Helper()
		s.e.wantCert(s.want(raw))
		start := w.now
		for s.e.gotCert() == nil {
			if w.now.Sub(start) > 10*time.Minute {
				t.Fatalf("no certificate: %+v", s.e.cert)
			}
			w.run(100 * time.Millisecond)
		}
		got := s.e.gotCert()
		s.e.wantCert(nil)
		if s.e.gotCert() != nil {
			t.Fatal("it is still there")
		}
		return got
	}
	first := renew(raw)
	if after, _ := json.Marshal(a.peers[s.conf.ID].enrolledPeer.Renew); !bytes.Equal(before, after) || w.now.Sub(shakes) < 2*time.Minute && !s.peers[a.conf.ID].hs.Equal(shakes) {
		t.Error("the tunnel was made again")
	}
	w.now = w.now.Add(45 * 24 * time.Hour) // it has expired since
	c, _ := s.conf.Trust.authentic(first)
	if w.now.Before(c.NotAfter) {
		t.Fatal("the test is wrong")
	}
	second := renew(first)
	if c, err := s.conf.Trust.verifyCert(second, w.now); err != nil || c.Serial != 2 {
		t.Fatal(c, err)
	}
	// everything recorded, sent again by somebody else
	w.loss = 0
	n, file := a.replies, a.e.file(true)
	had, _ := json.Marshal(file)
	for _, p := range w.log {
		w.now = w.now.Add(10 * time.Second)
		if res := a.e.request(enrollFrom{Addr: ap("198.51.100.7:4000")}, p.msg, a.clock()); res != "replayed" && res != "not-renewed" && res != "certificate" { // the last: the first certificate has expired
			t.Fatalf("a recorded request: %s", res)
		}
	}
	if now, _ := json.Marshal(a.e.file(true)); !bytes.Equal(had, now) || a.replies != n {
		t.Fatal("a recorded request changed something or was answered")
	}
}

func TestCertRequestsRefusedInSilence(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	priv, pub := enKey(2)
	good := renewableCert(2, w.root, nil)
	ask := func(key secretKey, info enrollInfo) string {
		t.Helper()
		w.now = w.now.Add(10 * time.Second)
		if info.Time == 0 {
			info.Time = uint64(w.now.UnixMilli())
		}
		if info.ASN == 0 {
			info.ASN = 4200000002
		}
		msg, _, err := sealEnroll(wgCertRequest, key, a.conf.Pub, info, nil)
		if err != nil {
			t.Fatal(err)
		}
		return a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, msg, w.now)
	}
	if got := ask(priv, enrollInfo{Cert: good}); got != "no-issuer" {
		t.Fatalf("an anchor without an issuer: %s", got)
	}
	i, saved := a.issues(40 * 24 * time.Hour)
	a.conf.Trust.Revoked = map[uint64]bool{77: true, 931: true}
	c := a.conf
	a.e.configure(&c, w.now)
	issuedBy := func(x *wgIssuer) []byte {
		c, _ := trustOf(w.root).authentic(good)
		raw, err := x.renew(good, c, certNow)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	other := testIssuer(t, w.root, 31, certNow, 41*24*time.Hour)
	join := func(change func(*wgGrant), token ed25519.PrivateKey) []byte {
		g, tok := testGrant(w.root, i, 2, certNow, change)
		if token != nil {
			tok = token
		}
		return mustJoin(t, g, tok, pub, testKey(102)).Raw
	}
	stolen, _ := enKey(5)
	for name, tc := range map[string]struct {
		key  secretKey
		info enrollInfo
		want string
	}{
		"nothing":               {priv, enrollInfo{}, "not-renewed"},
		"stolen certificate":    {stolen, enrollInfo{Cert: good}, "not-renewed"},
		"unknown root":          {priv, enrollInfo{Cert: renewableCert(2, testKey(66), nil)}, "not-renewed"},
		"revoked":               {priv, enrollInfo{Cert: renewableCert(2, w.root, func(c *wgCert) { c.Serial = 77 })}, "not-renewed"},
		"of a revoked issuer":   {priv, enrollInfo{Cert: issuedBy(other)}, "not-renewed"},
		"not approved":          {priv, enrollInfo{Cert: renewableCert(2, w.root, func(c *wgCert) { c.RenewUntil = time.Time{} })}, "not-renewed"},
		"approval over":         {priv, enrollInfo{Cert: renewableCert(2, w.root, func(c *wgCert) { c.NotAfter, c.RenewUntil = certNow, certNow })}, "not-renewed"},
		"another AS":            {priv, enrollInfo{ASN: 65001, Cert: good}, "not-renewed"},
		"clock far ahead":       {priv, enrollInfo{Time: 1 << 62, Cert: good}, "not-renewed"},
		"nothing to gain":       {priv, enrollInfo{Cert: renewableCert(2, w.root, func(c *wgCert) { c.NotAfter = c.RenewUntil })}, "not-renewed"},
		"a grant alone":         {priv, enrollInfo{Join: true, Cert: good}, "not-joined"},
		"join, other key":       {stolen, enrollInfo{Join: true, Cert: join(nil, nil)}, "not-joined"},
		"join, other token":     {priv, enrollInfo{Join: true, Cert: join(nil, testKey(78))}, "not-joined"},
		"join, revoked":         {priv, enrollInfo{Join: true, Cert: join(func(g *wgGrant) { g.Serial = 77 }, nil)}, "not-joined"},
		"join, expired":         {priv, enrollInfo{Join: true, Cert: join(func(g *wgGrant) { g.NotAfter = certNow }, nil)}, "not-joined"},
		"join as the anchor":    {priv, enrollInfo{Join: true, Cert: join(func(g *wgGrant) { g.SiteID = a.conf.ID }, nil)}, "not-joined"},
		"join, the anchor's AS": {priv, enrollInfo{Join: true, Cert: join(func(g *wgGrant) { g.ASN = a.conf.ASN }, nil)}, "not-joined"},
		"join, other family":    {priv, enrollInfo{Join: true, Cert: join(func(g *wgGrant) { g.SiteID = ip("2001:db8::2") }, nil)}, "not-joined"},
		"a request as a grant":  {priv, enrollInfo{Cert: join(nil, nil)}, "not-renewed"},
	} {
		if got := ask(tc.key, tc.info); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	// what cannot be written is not given out
	save := a.e.issuing.save
	a.e.issuing.save = func(*wgTokenBook) error { return errors.New("disk full") }
	if got := ask(priv, enrollInfo{Join: true, Cert: join(nil, nil)}); got != "not-joined" || len(a.e.issuing.book.Used) != 0 {
		t.Error("joined with a full disk:", got)
	}
	a.e.issuing.book, a.e.issuing.save = nil, save
	if got := ask(priv, enrollInfo{Join: true, Cert: join(nil, nil)}); got != "not-joined" {
		t.Error("joined without a book:", got)
	}
	if a.replies != 0 || len(*saved) != 0 || len(a.e.peers()) != 0 {
		t.Fatalf("%d answers, book %s", a.replies, *saved)
	}
	// every octet counts
	msg, _, _ := sealEnroll(wgCertRequest, priv, a.conf.Pub, enrollInfo{Time: uint64(w.now.UnixMilli()), ASN: 4200000002, Cert: good}, nil)
	for n := 0; n < len(msg)-16; n += 11 {
		w.now = w.now.Add(time.Second)
		bad := bytes.Clone(msg)
		bad[n] ^= 1
		copy(bad[len(bad)-16:], enrollMAC(a.conf.Pub, bad[:len(bad)-16]))
		if a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, bad, w.now); a.replies != 0 {
			t.Fatalf("octet %d changed, and answered", n)
		}
	}
	// a flood costs no more than one of enrollments
	opened := 0
	for n := range 5000 {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(n >> 8), byte(n)}), 1)
		if a.e.request(enrollFrom{Addr: from}, msg, w.now) != "rate-limited" {
			opened++
		}
	}
	if opened > enrollBurst {
		t.Errorf("%d requests opened at once", opened)
	}
}

// A token is good once. Its request may be repeated, because the answer may be lost, and only
// its owner can read the answer.
func TestJoinOverTheNetwork(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	i, saved := a.issues(24 * time.Hour)
	priv, pub := enKey(2)
	grant, token := testGrant(w.root, i, 2, w.now, nil)
	q := mustJoin(t, grant, token, pub, testKey(102))
	var answers [][]byte
	a.e.send = func(_ enrollFrom, m []byte) { answers = append(answers, m) }
	ask := func(key secretKey, raw []byte) (string, *enrollPending) {
		w.now = w.now.Add(10 * time.Second)
		msg, p, err := sealEnroll(wgCertRequest, key, a.conf.Pub, enrollInfo{Time: uint64(w.now.UnixMilli()), ASN: 4200000002, Join: true, Cert: raw}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, msg, w.now), p
	}
	res, p := ask(priv, q.Raw)
	if res != "joined" || len(answers) != 1 || !bytes.Contains(*saved, []byte("10.255.0.2")) {
		t.Fatal(res, len(answers), string(*saved))
	}
	if bytes.Contains(*saved, []byte(base64.StdEncoding.EncodeToString(token.Seed()))) {
		t.Fatal("the book has the token")
	}
	info, err := p.open(answers[0])
	if err != nil {
		t.Fatal(err)
	}
	if c, err := trustOf(w.root).verifyCert(info.Cert, w.now); err != nil || c.WGKey != pub {
		t.Fatal(c, err)
	}
	was := slices.Clone(*saved)
	if res, _ := ask(priv, q.Raw); res != "joined" || !bytes.Equal(was, *saved) {
		t.Error("asked again:", res)
	}
	thief, tpub := enKey(3)
	if res, _ := ask(thief, mustJoin(t, grant, token, tpub, testKey(103)).Raw); res != "not-joined" || len(answers) != 2 {
		t.Error("a used token:", res)
	}
	if _, err := p.open(answers[1]); err == nil {
		t.Error("the answer fits another request")
	}
}

// ---------------------------------------------------------------- key store

func TestSiteCertificateChoice(t *testing.T) {
	root := testKey(10)
	tr, i := trustOf(root), testIssuer(t, root, 30, certNow, 40*24*time.Hour)
	ks := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	orig := renewableCert(2, root, nil)
	if err := ks.write("SITE", keyKindCert, orig); err != nil {
		t.Fatal(err)
	}
	c, _ := tr.authentic(orig)
	next, err := i.renew(orig, c, certNow)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, tr *meshTrust, now time.Time, want []byte) {
		t.Helper()
		if got, err := ks.siteCertificate("SITE", tr, now); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %v, the renewed one %v", name, err, bytes.Equal(got, next))
		}
	}
	renewed := func(b []byte) {
		t.Helper()
		if err := ks.replace("SITE"+keyRenewedSuffix, keyKindCert, b); err != nil {
			t.Fatal(err)
		}
	}
	check("nothing renewed", tr, certNow, orig)
	renewed(next)
	check("renewed", tr, certNow, next)
	revoked := &meshTrust{Roots: tr.Roots, Revoked: map[uint64]bool{i.Cert.Serial: true}}
	check("issuer revoked", revoked, certNow, orig)
	check("issuer revoked, both ended", revoked, certNow.Add(60*24*time.Hour), orig)
	check("both ended", tr, certNow.Add(60*24*time.Hour), next)
	renewed([]byte("rubbish"))
	check("rubbish", tr, certNow, orig)
	x, _ := tr.authentic(renewableCert(3, root, nil))
	strange, _ := i.renew(renewableCert(3, root, nil), x, certNow)
	renewed(strange)
	check("another certificate", tr, certNow, orig)
	// the operator imports the next certificate by hand under the same name
	renewed(next)
	newer := renewableCert(2, root, func(c *wgCert) { c.Serial = 20 })
	if err := ks.replace("SITE", keyKindCert, newer); err != nil {
		t.Fatal(err)
	}
	check("imported by hand", tr, certNow, newer)
}

// ---------------------------------------------------------------- whole routers

// resign changes the certificate of a router and has the root sign it again.
func (x *meshNode) resign(change func(*wgCert)) *meshNode {
	x.w.t.Helper()
	raw, err := x.keys.certificate("SITE")
	if err != nil {
		x.w.t.Fatal(err)
	}
	c, _, _, err := parseCert(raw)
	if err != nil {
		x.w.t.Fatal(err)
	}
	change(c)
	if err := x.keys.replace("SITE", keyKindCert, issueCert(*c, testKey(10))); err != nil {
		x.w.t.Fatal(err)
	}
	return x
}

// short: it ends after d, and the root has approved a day.
func short(d time.Duration) func(*wgCert) {
	return func(c *wgCert) { c.NotAfter, c.RenewUntil = time.Now().Add(d), time.Now().Add(24*time.Hour) }
}

const meshIssuerLine = "issuer key ISSUER certificate ISSUER-CERT"

func (x *meshNode) issuer() *meshNode {
	x.w.t.Helper()
	i := testIssuer(x.w.t, testKey(10), 30, time.Now(), time.Hour)
	if err := errors.Join(x.keys.write("ISSUER", keyKindEd25519, i.key.Seed()), x.keys.write("ISSUER-CERT", keyKindIssuer, i.raw),
		(&wgTokenBook{Began: time.Now().Add(-time.Hour).Unix()}).write(filepath.Join(x.dir, tokenBookFile))); err != nil {
		x.w.t.Fatal(err)
	}
	return x
}

func (x *meshNode) renewal() wgRenewStatus {
	if r := x.m.renewal.Load(); r != nil {
		return *r
	}
	return wgRenewStatus{}
}

// The certificates of an anchor and of two sites end within seconds. They are renewed, and
// neither a tunnel nor a session notices, also after the old ones have ended.
func TestWGMeshRenewsWithoutInterruption(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText, meshIssuerLine).issuer().resign(short(25 * time.Second)).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).resign(short(25 * time.Second)).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).resign(short(25 * time.Second)).boot()
	all := []*meshNode{a, b, c}
	ends := time.Now().Add(25 * time.Second)
	b.lan("10.44.2.0/24")
	c.lan("10.44.3.0/24")
	up := func() bool { return b.forwards("10.44.3.0/24", c) && c.forwards("10.44.2.0/24", b) }
	w.wait("the customer networks", up)
	w.wait("the renewals", func() bool {
		return !slices.ContainsFunc(all, func(x *meshNode) bool { return x.renewal().Issuer == 0 })
	})
	w.mu.Lock()
	conns := []int{len(a.conns), len(b.conns), len(c.conns)}
	shakes := []time.Time{b.peerOf("wg-ctl", a.key("wg-ctl")).LastHandshake, b.peerOf("wg-red", c.key("wg-red")).LastHandshake}
	w.mu.Unlock()
	for time.Now().Before(ends.Add(3 * time.Second)) {
		if !up() {
			t.Fatal("the routes were interrupted")
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.mu.Lock()
	if !b.peerOf("wg-ctl", a.key("wg-ctl")).LastHandshake.Equal(shakes[0]) || !b.peerOf("wg-red", c.key("wg-red")).LastHandshake.Equal(shakes[1]) {
		t.Error("a tunnel was made again")
	}
	if now := []int{len(a.conns), len(b.conns), len(c.conns)}; !slices.Equal(now, conns) {
		t.Errorf("sessions were opened again: %v, before %v", now, conns)
	}
	w.mu.Unlock()
	for _, x := range all {
		for id, r := range x.m.view.Load().sites {
			if r.cert.chain == nil || !r.cert.NotAfter.After(ends) {
				t.Errorf("%s has the old certificate of %s", x.name, id)
			}
		}
	}
	// the renewed one is used after a restart
	b.halt(true)
	b.boot()
	b.lan("10.44.2.0/24")
	w.wait("the restarted site", up)
}

// A site that was away until its certificate had ended renews it and comes back by itself. One
// that is revoked meanwhile does not.
func TestWGMeshRenewsAfterTheEnd(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText, meshIssuerLine, "trust revoke serial 3").issuer().boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).resign(short(-time.Minute)).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).resign(short(-time.Minute)).boot()
	w.wait("the site", func() bool { return a.sees(b) && b.sees(a) })
	if c.renewal().Issuer != 0 || a.sees(c) {
		t.Error("the revoked site is back")
	}
	if r := c.renewal(); r.Tries == 0 || r.Reason == "" {
		t.Errorf("the revoked site says %+v", r)
	}
	if a.m.enroll.status(time.Now()).Refused == "" {
		t.Error("the anchor does not say whom it refused")
	}
}

// A revocation list that is imported at one router takes effect at all, and stays. Nothing
// brings an older one back.
func TestWGMeshRevocationList(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	w.wait("the sites", func() bool { return b.sees(c) && c.sees(b) })
	root, now := testKey(10), time.Now()
	imports := func(x *meshNode, l *wgCRL) {
		t.Helper()
		if err := x.keys.replace(crlName(l.RootID), keyKindCRL, l.raw); err != nil {
			t.Fatal(err)
		}
	}
	number := func(x *meshNode) uint64 {
		x.b.mu.Lock()
		defer x.b.mu.Unlock()
		if l := x.m.trust.listStatus(); len(l) == 1 {
			return l[0].Number
		}
		return 0
	}
	// harmless first, at a spoke: it reaches the others over the anchor
	one := testCRL(t, root, 1, now, 77)
	imports(b, one)
	w.wait("list 1", func() bool { return number(a) == 1 && number(b) == 1 && number(c) == 1 })
	w.wait("what the sites say of it", func() bool {
		r := a.m.view.Load().sites[c.id]
		return r != nil && r.site.listOf(one.RootID) == 1
	})
	if !b.sees(c) {
		t.Error("the list cost a site")
	}
	two := testCRL(t, root, 2, now, 3, 77)
	imports(b, two)
	w.wait("the end of the revoked site", func() bool {
		return number(a) == 2 && !a.sees(c) && !b.sees(c) && !slices.Contains(a.sessions(), c.name)
	})
	// it is on the disks: a restart of both changes nothing, and neither does the old list
	a.halt(true)
	b.halt(true)
	imports(b, one)
	a.boot()
	b.boot()
	w.wait("list 2 after a restart", func() bool { return a.sees(b) && number(a) == 2 && number(b) == 2 })
	if l, err := b.keys.crl(one.RootID, trustOf(root)); err != nil || l.Number != 2 {
		t.Error("the disk has", l, err)
	}
	imports(a, one)
	w.wait("the disk repaired", func() bool { l, err := a.keys.crl(one.RootID, trustOf(root)); return err == nil && l.Number == 2 })
	if number(a) != 2 || a.sees(c) {
		t.Error("the old list is in force")
	}
	// a list of somebody else is not passed on
	a.b.mu.Lock()
	before := a.m.trust.Lists
	why := a.m.offerList(&session{}, testCRL(t, testKey(66), 9, now, 2).raw)
	forged := slices.Clone(testCRL(t, root, 9, now, 2).raw)
	forged[len(forged)-1] ^= 1
	why2 := a.m.offerList(&session{}, forged)
	none := len(a.m.newLists) == 0
	a.b.mu.Unlock()
	if why == "" || why2 == "" || !none || len(before) != 1 {
		t.Errorf("a stranger's list: %q, %q", why, why2)
	}
	// taken back
	imports(a, testCRL(t, root, 3, now, 77))
	w.wait("list 3", func() bool { return number(a) == 3 && number(b) == 3 })
	c.halt(true)
	c.boot()
	// it has list 2 on its disk and no session over which a newer one could come: the operator
	// imports it there as well
	w.wait("why it is idle", func() bool { return strings.Contains(c.renewal().Reason, "revoked") })
	if number(c) != 2 || a.sees(c) {
		t.Errorf("the site has list %d", number(c))
	}
	imports(c, testCRL(t, root, 3, now, 77))
	w.wait("the site that is not revoked any more", func() bool { return a.sees(c) && b.sees(c) })
}

// A new site joins with a token: its own commands, the anchor's answer, its own configuration.
func TestWGMeshJoin(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText, meshIssuerLine).issuer().boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	w.wait("the first site", func() bool { return a.sees(b) })
	_, apub := enKey(1)
	i := testIssuer(t, testKey(10), 30, time.Now(), time.Hour)
	rootDir := t.TempDir()
	if err := (&keyStore{dir: rootDir}).write("ROOT", keyKindEd25519, testKey(10).Seed()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runMeshTool([]string{"token", "create", "-dir", rootDir, "-root", "ROOT", "-issuer", base64.StdEncoding.EncodeToString(i.Cert.Key[:]),
		"-site", "10.255.0.9", "-asn", "4200000009", "-rt", "65000:100", "-serial", "59", "-anchor", "192.0.2.1," + base64.StdEncoding.EncodeToString(apub[:])}, strings.NewReader(""), &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	token := out.String()
	exchange := func(_ string, to netip.AddrPort, ask func() ([]byte, error), answer func([]byte) bool) error {
		msg, err := ask()
		if err != nil {
			return err
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		var reply []byte
		e := a.m.enroll
		e.mu.Lock()
		send := e.send
		e.send = func(_ enrollFrom, m []byte) { reply = m }
		e.mu.Unlock()
		res := e.request(enrollFrom{Addr: ap("192.0.2.9:40000")}, msg, time.Now())
		e.mu.Lock()
		e.send = send
		e.mu.Unlock()
		if to != ap("192.0.2.1:51819") || reply == nil || !answer(reply) {
			return errors.New("no answer: " + res)
		}
		return nil
	}
	uplink := func(string, netip.Addr) (string, netip.Addr, error) { return "Dialer0", ip("192.0.2.9"), nil }
	join := func(dir string) (string, error) {
		var out bytes.Buffer
		err := meshJoin([]string{"-dir", dir}, strings.NewReader(token), &out, time.Now(), exchange, uplink)
		return out.String(), err
	}
	x := w.node(9, meshSpokeText) // its keys and its certificate are not used
	x.keys = &keyStore{dir: filepath.Join(x.dir, "joined")}
	w.wait("the issuer", func() bool { s := a.m.issuerSt.Load(); return s != nil && s.Problem == "" })
	said, err := join(x.keys.dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(said, strings.TrimSpace(token)) {
		t.Error("the token is shown")
	}
	if other, err := join(t.TempDir()); err == nil {
		t.Error("the token is good twice:", other)
	}
	if _, err := join(x.keys.dir); err == nil {
		t.Error("joined again over the certificate that is there")
	}
	lines := said[strings.Index(said, "wireguard mesh\n"):]
	vrf := x.text[strings.Index(x.text, "vrf definition"):strings.Index(x.text, "router bgp")]
	x.text = "router-id 10.255.0.9\n" + strings.Replace(lines, "router bgp", "!\n"+vrf+"router bgp", 1)
	x.boot()
	x.lan("10.44.9.0/24")
	w.wait("the new site", func() bool { return a.sees(x) && b.sees(x) && b.forwards("10.44.9.0/24", x) })
	if st := a.m.issuerSt.Load(); st.TokensUsed != 1 {
		t.Errorf("%+v", st)
	}
	// the record of used tokens is on the disk, and holds over a restart
	a.halt(true)
	a.boot()
	w.wait("the issuer after a restart", func() bool { s := a.m.issuerSt.Load(); return s != nil && s.TokensUsed == 1 })
	if _, err := join(t.TempDir()); err == nil {
		t.Error("the token is good again after a restart")
	}
	// lost: no token from before is taken. Damaged: none at all
	a.halt(true)
	book := filepath.Join(a.dir, tokenBookFile)
	if err := os.Remove(book); err != nil {
		t.Fatal(err)
	}
	a.boot()
	w.wait("the issuer without its record", func() bool { return a.m.issuerSt.Load() != nil })
	if _, err := join(t.TempDir()); err == nil {
		t.Error("the token is good again without the record")
	}
	a.halt(true)
	if err := os.WriteFile(book, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.boot()
	w.wait("the complaint about the record", func() bool { s := a.m.issuerSt.Load(); return s != nil && strings.Contains(s.Problem, tokenBookFile) })
	if _, err := join(t.TempDir()); err == nil {
		t.Error("the token is good with a damaged record")
	}
}

// With a shared secret every site makes its next certificate itself, and that interrupts
// nothing either.
func TestWGMeshSharedSecretReissues(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	shared := func(x *meshNode) *meshNode {
		x.text = strings.Replace(x.text, " signing key SIGN\n certificate SITE\n", " shared-secret key SECRET\n", 1)
		n := strings.Index(x.text, " trust root-key")
		x.text = x.text[:n] + x.text[n+strings.Index(x.text[n:], "\n")+1:]
		if err := x.keys.write("SECRET", keyKindEd25519, testKey(99).Seed()); err != nil {
			t.Fatal(err)
		}
		return x
	}
	a := shared(w.node(1, meshAnchorText)).boot()
	b := shared(w.node(2, meshSpokeText, a.anchorLine())).boot()
	c := shared(w.node(3, meshSpokeText, a.anchorLine())).boot()
	all := []*meshNode{a, b, c}
	b.lan("10.44.2.0/24")
	up := func() bool { return c.forwards("10.44.2.0/24", b) }
	w.wait("the customer network", up)
	conns := func() (out []int) {
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, x := range all {
			out = append(out, len(x.conns))
		}
		return out
	}
	before := conns()
	// the same certificates, as they are nine days before their end
	root, err := sharedRoot(a.keys, "SECRET")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range all {
		raw, err := x.keys.certificate(sharedCertName)
		if err != nil {
			t.Fatal(err)
		}
		c, _, _, err := parseCert(raw)
		if err != nil {
			t.Fatal(err)
		}
		c.NotBefore, c.NotAfter = time.Now().Add(-21*24*time.Hour), time.Now().Add(9*24*time.Hour)
		if err := x.keys.replace(sharedCertName, keyKindCert, issueCert(*c, root)); err != nil {
			t.Fatal(err)
		}
	}
	seen := false
	w.wait("the next certificates", func() bool {
		if !up() {
			t.Error("the route was interrupted")
			return true
		}
		for _, x := range all {
			raw, err := x.keys.certificate(sharedCertName)
			if err != nil {
				return false
			}
			if c, _, _, err := parseCert(raw); err != nil || time.Until(c.NotAfter) < 29*24*time.Hour {
				return false
			}
		}
		seen = true
		return true
	})
	time.Sleep(3 * time.Second)
	if !seen || !up() || !slices.Equal(before, conns()) {
		t.Errorf("sessions %v, before %v", conns(), before)
	}
}
