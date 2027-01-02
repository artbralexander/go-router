package main

import (
	"context"
	"crypto/ed25519"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What "test wireguard mesh" says about certificates, issuers, join tokens and revocation
// lists. The rest of the command is in wgmesh_doctor_test.go.

// endsIn: the certificate ends after d, and the root's approval after until.
func endsIn(d, until time.Duration) func(*wgCert) {
	return func(c *wgCert) { c.NotAfter, c.RenewUntil = time.Now().Add(d), time.Now().Add(until) }
}

// joinedCert replaces the certificate by one that the issuer of meshNode.issuer made for a token.
func (x *meshNode) joinedCert(change func(*wgGrant)) {
	x.w.t.Helper()
	n, now := x.id.As4()[3], time.Now()
	_, pub := enKey(n)
	i := testIssuer(x.w.t, testKey(10), 30, now, time.Hour)
	grant, token := testGrant(testKey(10), i, n, now, change)
	raw, err := i.join(mustJoin(x.w.t, grant, token, pub, testKey(100+n)), now, now)
	if err == nil {
		err = x.keys.replace("SITE", keyKindCert, raw)
	}
	if err != nil {
		x.w.t.Fatal(err)
	}
}

func (x *meshNode) list(number uint64, serials ...uint64) {
	x.w.t.Helper()
	l := testCRL(x.w.t, testKey(10), number, time.Now(), serials...)
	if err := x.keys.replace(crlName(l.RootID), keyKindCRL, l.raw); err != nil {
		x.w.t.Fatal(err)
	}
}

func (x *meshNode) renewalSays(reason string) {
	x.w.t.Helper()
	x.w.wait("the renewal: "+reason, func() bool { return strings.Contains(x.renewal().Reason, reason) })
}

func TestWGMeshDoctorOwnCertificate(t *testing.T) {
	t.Parallel()
	const own = "own certificate"
	for _, c := range []struct {
		name        string
		change      func(x *meshNode)
		reason      string // wait until the worker says so
		step, state string
		found, do   string
	}{
		{"ended, approval lasts", func(x *meshNode) { x.resign(short(-time.Minute)) }, "no answer",
			own, "failed", "no issuer has renewed it: no anchor has answered", "a new certificate from the root is not needed"},
		{"approval over", func(x *meshNode) { x.resign(endsIn(-time.Minute, -time.Minute)) }, "last renewal",
			own, "failed", "the root approved renewals only until", "issue a new certificate"},
		{"revoked by a list", func(x *meshNode) { x.list(4, 2) }, "",
			own, "failed", "revoked by list 4 of the root", "crl issue -remove 2"},
		{"issuer revoked", func(x *meshNode) { x.joinedCert(nil); x.list(4, 930) }, "",
			own, "failed", "the issuer that signed the certificate (serial 930) is revoked by list 4", "join again with a new token"},
		{"no answer", func(x *meshNode) { x.resign(short(10 * time.Minute)) }, "no answer",
			"renewal", "warning", "no anchor has answered", "a new certificate from the root is not needed"},
		{"its issuer ends", func(x *meshNode) {
			now := time.Now()
			i := testIssuer(x.w.t, testKey(10), 30, now, time.Hour)
			c := i.Cert
			c.NotAfter = now.Add(5 * time.Minute)
			i, err := newWGIssuer(signIssuerCert(*c, testKey(10)), i.key, trustOf(testKey(10)), now)
			if err != nil {
				x.w.t.Fatal(err)
			}
			x.resign(short(2 * time.Minute))
			raw, _ := x.keys.certificate("SITE")
			old, _, _, _ := parseCert(raw)
			if raw, err = i.renew(raw, old, now.Add(-50*time.Minute)); err == nil {
				err = x.keys.replace("SITE"+keyRenewedSuffix, keyKindCert, raw)
			}
			if err != nil {
				x.w.t.Fatal(err)
			}
		}, "", "renewal", "warning", "the certificate of the issuer (serial 930) ends at the same time", "on the anchor that has the issuer"},
		{"later", func(x *meshNode) { x.resign(endsIn(20*time.Hour, 48*time.Hour)) }, "",
			"renewal", "ok", "renews itself from", ""},
		{"the last one", func(x *meshNode) { x.resign(endsIn(20*time.Hour, 20*time.Hour)) }, "last renewal",
			own, "warning", "valid, but only for 20h", "issue a new certificate"},
		{"never", nil, "", own, "warning", "valid, but only for 24h", "issue a new certificate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			x := alone(t, c.change)
			if c.reason != "" {
				x.renewalSays(c.reason)
			}
			r := x.doctor(doctor{}, "")
			if c.state == "failed" {
				r.first(t, c.step, c.state, c.found, c.do)
				return
			}
			r.has(t, c.state, c.step, c.found)
			r.advises(t, c.step, c.state, c.do)
		})
	}

	// the clock: an issuer signed it later than now
	x := alone(t, func(x *meshNode) {
		x.joinedCert(func(g *wgGrant) { g.NotBefore = time.Now().Add(-48 * time.Hour) })
	})
	x.doctor(doctor{now: -30 * time.Hour, ntp: &NTPStatus{Synchronized: true}}, "").first(t, own, "failed", "issued in the future", "compare the clocks")
}

func (r wgTestReport) advises(t *testing.T, step, state, do string) {
	t.Helper()
	for _, c := range r.Checks {
		if c.Step == step && c.State == state && strings.Contains(c.Do, do) {
			return
		}
	}
	t.Errorf("no advice at %s %s with %q", state, step, do)
}

// Restarts put the time of the next request ahead. That is not a clock that went back.
func TestWGMeshDoctorClockAfterRestarts(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	for range 3 {
		w.wait("the session", func() bool { return len(b.sessions()) == 1 })
		b.halt(true)
		b.boot()
	}
	w.wait("the session", func() bool { return len(b.sessions()) == 1 })
	b.doctor(doctor{}, "").has(t, "ok", "clock", "")
	b.doctor(doctor{now: -time.Hour}, "").first(t, "clock", "failed", "went back", "set the clock")
}

func TestWGMeshDoctorIssuer(t *testing.T) {
	t.Parallel()
	now := time.Now()
	put := func(x *meshNode, name, kind string, data []byte) {
		if err := x.keys.replace(name, kind, data); err != nil {
			x.w.t.Fatal(err)
		}
	}
	changed := func(x *meshNode, root byte, f func(*wgIssuerCert)) {
		i := testIssuer(x.w.t, testKey(10), 30, now, time.Hour)
		f(i.Cert)
		put(x, "ISSUER-CERT", keyKindIssuer, signIssuerCert(*i.Cert, testKey(root)))
	}
	for _, c := range []struct {
		name             string
		change           func(x *meshNode)
		state, found, do string
	}{
		{"good", func(*meshNode) {}, "ok", "renews certificates until", ""},
		{"missing", func(x *meshNode) { _ = os.Remove(filepath.Join(x.keys.dir, "ISSUER-CERT")) }, "failed", "the issuer does not work", "must be in the key store"},
		{"another root", func(x *meshNode) {
			changed(x, 11, func(c *wgIssuerCert) { c.RootID = rootKeyID(trustOf(testKey(11)).Roots[0]) })
		}, "failed", "unknown root", "\"trust root-key\" has to sign it"},
		{"another key", func(x *meshNode) { put(x, "ISSUER", keyKindEd25519, testKey(31).Seed()) }, "failed", "for another key", "do not belong together"},
		{"expired", func(x *meshNode) { changed(x, 10, func(c *wgIssuerCert) { c.NotAfter = now.Add(-time.Minute) }) }, "failed", "expired", "mesh issuer issue"},
		{"ends soon", func(x *meshNode) { changed(x, 10, func(c *wgIssuerCert) { c.NotAfter = now.Add(30 * time.Minute) }) }, "warning", "ends soon", "mesh issuer issue"},
		{"revoked", func(x *meshNode) { x.list(3, 930) }, "failed", "revoked", "Sites that joined at the old one need new tokens"},
		{"record damaged", func(x *meshNode) { _ = os.WriteFile(filepath.Join(x.dir, tokenBookFile), []byte("{"), 0o600) }, "warning", "no join token is taken", "from a backup, or delete it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newMeshWorld(t)
			a := w.node(1, meshAnchorText, meshIssuerLine).issuer()
			c.change(a)
			a.boot()
			w.wait("the first pass", func() bool { return a.m.view.Load().control != nil })
			r := a.doctor(doctor{}, "")
			if c.state == "failed" {
				r.first(t, "issuer", c.state, c.found, c.do)
			} else {
				r.has(t, c.state, "issuer", c.found)
				r.advises(t, "issuer", c.state, c.do)
			}
			if c.state == "failed" { // not what is asked with a site
				a.doctor(doctor{}, "10.255.0.9").has(t, "warning", "issuer", c.found)
			}
		})
	}
}

// What an anchor refused, and what it says to do. The requests are real ones.
func TestWGMeshDoctorRefusedCertificates(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText, meshIssuerLine, "trust revoke serial 23").issuer().boot()
	w.wait("the issuer", func() bool { s := a.m.issuerSt.Load(); return s != nil && s.Problem == "" })
	root, now := testKey(10), time.Now()
	i := testIssuer(t, root, 30, now, time.Hour)
	_, apub := enKey(1)
	from := byte(0)
	ask := func(n byte, join bool, raw []byte, at time.Time) string {
		t.Helper()
		priv, _ := enKey(n)
		msg, _, err := sealEnroll(wgCertRequest, priv, apub, enrollInfo{Time: uint64(at.UnixMilli()), ASN: 4200000000 + uint32(n), Join: join, Cert: raw}, nil)
		if err != nil {
			t.Fatal(err)
		}
		from++
		return a.m.enroll.request(enrollFrom{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, from}), 40000)}, msg, now)
	}
	token := func(n byte, change func(*wgGrant)) []byte {
		_, pub := enKey(n)
		grant, tok := testGrant(root, i, n, now, change)
		return joinRequestBytes(grant, bindGrant(grant, pub, [32]byte(testKey(100+n).Public().(ed25519.PublicKey)), tok))
	}
	cert := func(n byte, change func(*wgCert)) []byte {
		return renewableCert(n, root, func(c *wgCert) {
			c.NotBefore, c.NotAfter, c.RenewUntil = now.Add(-time.Hour), now.Add(time.Minute), now.Add(time.Hour)
			if change != nil {
				change(c)
			}
		})
	}
	for _, c := range []struct {
		n             byte
		name          string
		join          bool
		raw           []byte
		at            time.Time
		step, why, do string
	}{
		{20, "expired token", true, token(20, func(g *wgGrant) { g.NotAfter = now.Add(-time.Second) }), now, "join token", "expired", "make a new token"},
		{21, "another issuer", true, token(21, func(g *wgGrant) { g.Issuer = [8]byte{1} }), now, "join token", "for another issuer", "-issuer of this anchor"},
		{22, "older than the record", true, token(22, func(g *wgGrant) { g.NotBefore = now.Add(-9 * time.Hour) }), now, "join token", "older than", "nobody knows whether it was used"},
		{23, "revoked token", true, token(23, func(g *wgGrant) { g.Serial = 23 }), now, "join token", "is revoked", "another serial"},
		{24, "anchor's AS", true, token(24, func(g *wgGrant) { g.ASN = 4200000001 }), now, "join token", "AS of this anchor", "an AS of its own"},
		{25, "early token", true, token(25, func(g *wgGrant) { g.NotBefore = now.Add(3 * time.Hour) }), now, "join token", "not valid before", "clock of this router is behind"},
		{30, "revoked", false, cert(30, func(c *wgCert) { c.Serial = 23 }), now, "renewal", "revoked by \"trust revoke serial\"", "needs a new certificate"},
		{31, "no approval", false, cert(31, func(c *wgCert) { c.RenewUntil = time.Time{} }), now, "renewal", "has not approved", "the root has to issue"},
		{32, "approval over", false, cert(32, func(c *wgCert) {
			c.NotBefore, c.NotAfter, c.RenewUntil = now.Add(-2*time.Hour), now.Add(-time.Hour), now.Add(-time.Minute)
		}), now, "renewal", "approved renewals until", "the root has to issue"},
		{34, "too early", false, cert(34, func(c *wgCert) { c.NotAfter, c.RenewUntil = now.Add(3*time.Hour), now.Add(9*time.Hour) }), now, "renewal", "longer than the 1h0m0s that this issuer gives", "gets the renewal from that time on"},
		{35, "nothing left", false, cert(35, func(c *wgCert) { c.NotAfter, c.RenewUntil = now.Add(time.Hour/2), now.Add(time.Hour/2) }), now, "renewal", "approved renewals until", "the root has to issue"},
		{33, "wrong clock", false, cert(33, nil), now.Add(100 * 24 * time.Hour), "renewal", "its clock", "set the clock of the site"},
	} {
		if res := ask(c.n, c.join, c.raw, c.at); res != "not-renewed" && res != "not-joined" {
			t.Fatalf("%s: %s", c.name, res)
		}
		r := a.doctor(doctor{}, netip.AddrFrom4([4]byte{10, 255, 0, c.n}).String())
		r.first(t, c.step, "failed", c.why, c.do)
	}

	// a used token: first the site that did not come, then another router with the same token
	if res := ask(40, true, token(40, nil), now); res != "joined" {
		t.Fatal(res)
	}
	a.doctor(doctor{}, "10.255.0.40").first(t, "join token", "failed", "but has not enrolled here", "test wireguard mesh")
	grant, tok := testGrant(root, i, 40, now, nil)
	_, pub := enKey(41)
	other := joinRequestBytes(grant, bindGrant(grant, pub, [32]byte(testKey(141).Public().(ed25519.PublicKey)), tok))
	if res := ask(41, true, other, now); res != "not-joined" {
		t.Fatal(res)
	}
	a.doctor(doctor{}, "10.255.0.40").first(t, "join token", "failed", "used already", "revoke its serial")
	if ask(40, true, token(40, nil), now) != "joined" {
		t.Fatal("the same router is refused")
	}
	a.doctor(doctor{}, "10.255.0.40").first(t, "join token", "failed", "but has not enrolled here", "")
	a.doctor(doctor{}, "").has(t, "warning", "join token", "refused: site 10.255.0.21")

	// an anchor without an issuer says so once, and that it need not be a fault
	b := w.node(5, meshAnchorText).boot()
	w.wait("the other anchor", func() bool { return b.m.view.Load().control != nil })
	a, apub = b, b.key("wg-ctl")
	if res := ask(34, false, cert(34, nil), now); res != "no-issuer" {
		t.Fatal(res)
	}
	b.doctor(doctor{}, "").has(t, "skipped", "issuer", "1 site asked here")
	b.doctor(doctor{}, "10.255.0.34").first(t, "renewal", "failed", "has no issuer", "turn one on")
}

// A revoked site, seen from the anchor and from itself: it has not got the list.
func TestWGMeshDoctorRevokedByList(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText)
	a.list(7, 2)
	a.boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	w.wait("the other site and its list", func() bool {
		r := a.m.view.Load().sites[c.id]
		return r != nil && r.site.listOf(r.cert.RootID) == 7
	})
	w.wait("the refusal", func() bool { return a.m.enroll.status(time.Now()).Requests["certificate"] > 0 })
	a.doctor(doctor{}, b.name).first(t, "enrollment", "failed", "revoked by list 7", "another serial")
	a.doctor(doctor{}, "").has(t, "ok", "revocation list", "list 7 is in force here and at 1 other site")
	b.doctor(doctor{}, "").first(t, "anchor 192.0.2.1:51819", "unknown", "revoked by a list that this router does not have", "on the anchor, run its test")
}

func TestWGMeshDoctorListsDiffer(t *testing.T) {
	root := testKey(10)
	l := testCRL(t, root, 5, time.Now(), 77)
	with := func(n uint64) *wgLearned {
		s := &wgSiteAdvert{}
		if n > 0 {
			tr := trustOf(root)
			tr.addList(testCRL(t, root, n, time.Now(), 77))
			s.Extra = tr.listExtra()
		}
		return &wgLearned{site: s, cert: &wgCert{RootID: l.RootID}}
	}
	run := func(own *wgCRL, sites ...uint64) wgTestReport {
		x := &wgTester{c: &Config{WGMesh: &WGMeshConfig{}}, trust: *trustOf(root), view: &wgView{sites: map[netip.Addr]*wgLearned{}}}
		if own != nil {
			x.trust.addList(own)
		}
		for i, n := range sites {
			x.view.sites[netip.AddrFrom4([4]byte{10, 255, 0, byte(i + 2)})] = with(n)
		}
		x.lists()
		return x.r
	}
	if r := run(nil, 0, 0); len(r.Checks) != 0 {
		t.Errorf("no list anywhere: %+v", r.Checks)
	}
	run(l, 5, 5).has(t, "ok", "revocation list", "at 2 other sites")
	r := run(l, 5, 4, 0)
	r.has(t, "warning", "revocation list", "list 5 is in force here, but not at 2 sites")
	r.advises(t, "revocation list", "warning", "crl import\" there")
	r = run(l, 5, 6)
	r.has(t, "warning", "revocation list", "there is a list 6, and this router has only number 5")
	r.advises(t, "revocation list", "warning", "crl import\" here")
	run(nil, 6).has(t, "warning", "revocation list", "this router has none")
}

// A router with keys from "bgprouter mesh join" and no configuration.
func TestWGMeshDoctorUnfinishedJoin(t *testing.T) {
	w := newMeshWorld(t)
	x := w.node(9, meshSpokeText)
	test := func() wgTestReport {
		return wgMeshTest(context.Background(), wgTestEnv{}, &Config{}, nil, x.keys, netip.Addr{}, time.Now())
	}
	test().first(t, "configuration", "failed", "there is no \"wireguard mesh\" in the configuration", "configure it") // not from a token
	x.joinedCert(nil)
	test().first(t, "configuration", "failed", "has joined the mesh as site 10.255.0.9", "\"certificate SITE\"")
	_ = os.Remove(filepath.Join(x.keys.dir, "SITE"))
	test().first(t, "configuration", "failed", "the keys WG and SIGN have no certificate", "again with the same token")
}

// A site whose certificate is revoked while it runs is idle, and shows no anchor as connected.
func TestWGMeshIdleShowsNoSession(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	w.wait("the session", func() bool {
		as := b.m.enroll.status(time.Now()).Anchors
		return len(as) == 1 && as[0].Session
	})
	b.list(1, 2)
	w.wait("the idle mesh", func() bool { return b.m.view.Load().problem != "" })
	as := b.m.enroll.status(time.Now()).Anchors
	if len(as) != 1 || as[0].Session || as[0].State != "idle" {
		t.Errorf("%+v", as)
	}
	// Taken back by the next list: it goes on by itself. The anchor needs the list as well: it may
	// have the first one, and then lets nobody in who could bring it the second.
	a.list(2, 77)
	b.list(2, 77)
	w.wait("the session again", func() bool {
		as := b.m.enroll.status(time.Now()).Anchors
		return len(b.sessions()) == 1 && as[0].Session && as[0].State == "enrolled"
	})
}

// A damaged state file, and a damaged list in the key store: no revocation is lost.
func TestWGMeshListSurvivesDamage(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	w.wait("the sites", func() bool { return a.sees(b) && a.sees(c) })
	a.list(3, 2)
	number := func(x *meshNode) uint64 {
		x.b.mu.Lock()
		defer x.b.mu.Unlock()
		if l := x.m.trust.listStatus(); len(l) == 1 {
			return l[0].Number
		}
		return 0
	}
	w.wait("the list", func() bool { return number(a) == 3 && number(c) == 3 && !a.sees(b) })
	root := rootKeyID(trustOf(testKey(10)).Roots[0])
	file := filepath.Join(a.keys.dir, crlName(root))
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// while it runs: the list in force is written again
	if err := os.WriteFile(file, good[:len(good)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	w.wait("the list on the disk again", func() bool { now, _ := os.ReadFile(file); return string(now) == string(good) })
	// the state file: it has only the number
	a.halt(true)
	state := filepath.Join(a.dir, "wg-mesh-state.json")
	if err := os.WriteFile(state, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.boot()
	w.wait("the other site", func() bool { return a.sees(c) })
	if number(a) != 3 || a.sees(b) {
		t.Errorf("list %d, the revoked site is known: %v", number(a), a.sees(b))
	}
	w.wait("the number in the new state file", func() bool {
		now, _ := os.ReadFile(state)
		return strings.Contains(string(now), crlName(root)[len("mesh-crl-"):])
	})
	// both lost: a neighbor brings the list back
	a.halt(true)
	_, _ = os.Remove(file), os.WriteFile(state, []byte("{"), 0o600)
	a.boot()
	w.wait("the list from the neighbor", func() bool { return number(a) == 3 })
}
