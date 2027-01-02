package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// wgCertFuzz runs every parser of what a mesh router is given by others about certificates.
func wgCertFuzz(b []byte) {
	tr := trustOf(testKey(10))
	parseCert(b)
	parseIssuerCert(b)
	parseGrant(b)
	parseJoinRequest(b)
	tr.verifyCert(b, certNow)
	tr.verifyIssuer(b, certNow)
	tr.verifyCRL(b)
	parseToken(tokenPrefix + base64.RawURLEncoding.EncodeToString(b))
	(&wgSiteAdvert{Extra: b}).listOf([8]byte{1})
}

func wgCertSeeds(t testing.TB) [][]byte {
	root := testKey(10)
	i := testIssuer(t, root, 30, certNow, 24*time.Hour)
	orig := renewableCert(2, root, nil)
	c, _, _, err := parseCert(orig)
	if err != nil {
		t.Fatal(err)
	}
	c.RenewUntil = certNow.Add(90 * 24 * time.Hour)
	c.NotAfter = certNow.Add(time.Hour)
	next, err := i.renew(orig, c, certNow)
	if err != nil {
		t.Fatal(err)
	}
	grant, token := testGrant(root, i, 3, certNow, nil)
	_, pub := enKey(3)
	q := mustJoin(t, grant, token, pub, testKey(103))
	joined, err := i.join(q, certNow, certNow)
	if err != nil {
		t.Fatal(err)
	}
	l := testCRL(t, root, 4, certNow, 1, 2, 3000)
	tr := trustOf(root)
	tr.addList(l)
	tok, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(testToken(t, i, nil).text(), tokenPrefix))
	return [][]byte{orig, next, joined, i.raw, grant, q.Raw, l.raw, tr.listExtra(), tok}
}

func testToken(t testing.TB, i *wgIssuer, change func(*wgToken)) *wgToken {
	t.Helper()
	root := testKey(10)
	_, pub := enKey(1)
	tok := &wgToken{seed: secretKey(testKey(203).Seed()), Root: root.Public().(ed25519.PublicKey),
		Anchors: []WGAnchorConf{{Address: "192.0.2.1", Port: 51820, Key: base64.StdEncoding.EncodeToString(pub[:])}}}
	tok.grant, _ = testGrant(root, i, 3, certNow, func(g *wgGrant) { g.Token = [32]byte(tok.key().Public().(ed25519.PublicKey)) })
	if change != nil {
		change(tok)
	}
	return tok
}

func TestJoinTokenText(t *testing.T) {
	i := testIssuer(t, testKey(10), 30, certNow, time.Hour)
	tok := testToken(t, i, func(k *wgToken) {
		k.Direct = true
		k.Anchors = append(k.Anchors, WGAnchorConf{Address: "2001:db8::1", Port: 4500, EnrollPort: 4501, Key: k.Anchors[0].Key})
	})
	text := tok.text()
	got, err := parseToken(" " + text + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if got.seed != tok.seed || !bytes.Equal(got.grant, tok.grant) || !got.Direct || len(got.Anchors) != 2 || got.Anchors[0] != tok.Anchors[0] || got.Anchors[1] != tok.Anchors[1] {
		t.Fatalf("%+v", got.Anchors)
	}
	if got.Grant.SiteID != ip("10.255.0.3") || got.String() != "[redacted]" {
		t.Fatal(got.Grant)
	}
	// a token that was copied in part, or with a wrong letter
	for n := range len(text) {
		if _, err := parseToken(text[:n]); err == nil {
			t.Fatalf("the first %d letters are a token", n)
		}
		x := []byte(text)
		if x[n]++; string(x) != text {
			if _, err := parseToken(string(x)); err == nil && n < len(text)-1 { // the last letter has unused bits
				t.Fatalf("letter %d changed", n)
			}
		}
	}
	for name, change := range map[string]func(*wgToken){
		"no anchor":         func(k *wgToken) { k.Anchors = nil },
		"another root":      func(k *wgToken) { k.Root = testKey(66).Public().(ed25519.PublicKey) },
		"another seed":      func(k *wgToken) { k.seed[0] ^= 1 },
		"multicast anchor":  func(k *wgToken) { k.Anchors[0].Address = "224.0.0.1" },
		"anchor port 0":     func(k *wgToken) { k.Anchors[0].Port = 0 },
		"too many anchors":  func(k *wgToken) { k.Anchors = append(k.Anchors, make([]WGAnchorConf, 9)...) },
		"a certificate":     func(k *wgToken) { k.grant = renewableCert(2, testKey(10), nil) },
		"nothing to redeem": func(k *wgToken) { k.grant = nil },
	} {
		tok := testToken(t, i, change)
		for n := range tok.Anchors {
			if tok.Anchors[n].Address == "" {
				tok.Anchors[n] = tok.Anchors[0]
			}
		}
		if _, err := parseToken(tok.text()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestJoinTokenTool(t *testing.T) {
	dir, adir := t.TempDir(), filepath.Join(t.TempDir(), "keys")
	call := func(stdin string, args ...string) (string, error) {
		var out bytes.Buffer
		err := runMeshTool(args, strings.NewReader(stdin), &out, certNow)
		return strings.TrimSpace(out.String()), err
	}
	must := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	root := must(call("", "key", "generate", "-dir", dir, "ed25519", "ROOT"))
	key := must(call("", "key", "generate", "-dir", adir, "ed25519", "ISSUER"))
	raw := must(call("", "issuer", "issue", "-dir", dir, "-root", "ROOT", "-serial", "2", "-key", key))
	must(call(raw, "issuer", "import", "-dir", adir, "ISSUER-CERT"))
	if b, err := readTokenBook(filepath.Join(filepath.Dir(adir), tokenBookFile)); err != nil || b.Began > certNow.Unix() {
		t.Error(b, err)
	}
	ks := &keyStore{dir: adir}
	sign, err := ks.signingKey("ISSUER")
	if err != nil {
		t.Fatal(err)
	}
	rk, _ := base64.StdEncoding.DecodeString(root)
	rawCert, err := ks.issuerCertificate("ISSUER-CERT")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newWGIssuer(rawCert, sign, &meshTrust{Roots: []ed25519.PublicKey{rk}}, certNow); err != nil {
		t.Error(err)
	}
	for _, bad := range [][]string{{"-serial", "0", "-key", key}, {"-serial", "2", "-key", "x"}, {"-serial", "2", "-key", root}, {"-serial", "2", "-key", key, "-lifetime", "1s"},
		{"-serial", "2", "-key", key, "-valid", "1h"}, {"-serial", "2", "-key", key, "-root", "NONE"}} {
		if out, err := call("", append([]string{"issuer", "issue", "-dir", dir, "-root", "ROOT"}, bad...)...); err == nil || out != "" {
			t.Error(bad, out)
		}
	}
	base := []string{"token", "create", "-dir", dir, "-root", "ROOT", "-issuer", key, "-site", "10.255.0.9", "-asn", "65009"}
	anchor := "192.0.2.1," + key
	tok := must(call("", append(base, "-anchor", anchor, "-anchor", "2001:db8::1,"+key+",4500,4501", "-rt", "65000:1,65000:2", "-role", "anchor", "-uses", "2")...))
	show := must(call(tok+"\n", "token", "show"))
	for _, want := range []string{"Site 10.255.0.9 (anchor), AS 65009", "at most 2 time", "65000:1 65000:2", "2001:db8::1 port 4500, enrollment port 4501"} {
		if !strings.Contains(show, want) {
			t.Errorf("no %q in\n%s", want, show)
		}
	}
	if strings.Contains(show, tok) {
		t.Error("the token is shown")
	}
	var rts []string
	for n := range 60 {
		rts = append(rts, fmt.Sprintf("65000:%d", n+1))
	}
	many := strings.Join(rts, ",")
	for _, bad := range [][]string{{}, {"-anchor", "192.0.2.1"}, {"-anchor", "224.0.0.1," + key}, {"-anchor", anchor + ",0"}, {"-anchor", anchor + ",70000"}, {"-anchor", anchor, "-uses", "0"},
		{"-anchor", anchor, "-uses", "17"}, {"-anchor", anchor, "-valid", "1s"}, {"-anchor", anchor, "-valid", "800h"}, {"-anchor", anchor, "-renew-for", "1h"}, {"-anchor", anchor, "-site", "x"},
		{"-anchor", anchor, "-asn", "0"}, {"-anchor", anchor, "-role", "king"}, {"-anchor", anchor, "-rt", "x"}, {"-anchor", anchor, "-issuer", "x"}, {"-anchor", anchor, "-rt", many}, {"-anchor", anchor, "left"}} {
		if out, err := call("", append(base, bad...)...); err == nil || out != "" {
			t.Errorf("%v: %q", bad, out)
		}
	}
}

// What "mesh join" does before it asks, and how it goes on after a failure.
func TestMeshJoinCommand(t *testing.T) {
	i := testIssuer(t, testKey(10), 30, certNow, 24*time.Hour)
	tok := testToken(t, i, nil)
	uplink := func(vrf string, to netip.Addr) (string, netip.Addr, error) {
		switch vrf {
		case "none":
			return "", netip.Addr{}, errors.New("no route")
		case "lan":
			return "eth0", ip("10.1.1.2"), nil
		}
		return "Dialer0", ip("192.0.2.9"), nil
	}
	var asked [][]byte
	book := &wgTokenBook{Began: 1}
	apriv, apub := enKey(1)
	broken := false
	exchange := func(_ string, to netip.AddrPort, ask func() ([]byte, error), answer func([]byte) bool) error {
		msg, err := ask()
		if err != nil {
			return err
		}
		asked = append(asked, msg)
		o, err := openEnroll(wgCertRequest, apriv, apub, msg)
		if err != nil {
			t.Fatal(err)
		}
		q, err := parseJoinRequest(o.Info.Cert)
		if err != nil || !o.Info.Join || i.checkJoin(q, trustOf(testKey(10))) != nil || o.Static != q.binding.WGKey {
			t.Fatal(err, o.Info)
		}
		joined, _, err := book.use(q, certNow)
		if err != nil {
			return err
		}
		raw, err := i.join(q, joined, certNow)
		if err != nil {
			t.Fatal(err)
		}
		if broken {
			return errors.New("the answer was lost")
		}
		reply, err := o.reply(enrollInfo{ASN: 65001, Cert: raw})
		if err != nil {
			t.Fatal(err)
		}
		if answer([]byte("rubbish")) || !answer(reply) {
			t.Error("the answer was not taken, or rubbish was")
		}
		return nil
	}
	join := func(dir string, args ...string) (string, error) {
		var out bytes.Buffer
		err := meshJoin(append([]string{"-dir", dir}, args...), strings.NewReader(tok.text()), &out, certNow, exchange, uplink)
		return out.String(), err
	}
	// nothing is asked when the site could not be configured
	for _, bad := range [][]string{{"-vrf", "none"}, {"-address", "x"}, {"-nat", "-address", "192.0.2.9"}, {tok.text()}} {
		if _, err := join(t.TempDir(), bad...); err == nil || len(asked) != 0 {
			t.Errorf("%v: %v, asked %d times", bad, err, len(asked))
		}
	}
	// the answer is lost: the same keys are used again, and the token is not wasted
	dir := filepath.Join(t.TempDir(), "keys")
	broken = true
	if _, err := join(dir); err == nil {
		t.Fatal("joined without an answer")
	}
	broken = false
	out, err := join(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{" certificate SITE\n", " site-id 10.255.0.3\n", " endpoint advertise ipv4 dynamic\n", " source-interface Dialer0\n", " anchor 192.0.2.1 port 51820 key ", "router bgp 4200000003"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	for n, msg := range asked {
		if bytes.Contains(msg, tok.seed[:]) || bytes.Contains(msg, tok.grant) {
			t.Errorf("request %d shows the token or its grant", n)
		}
	}
	if secret := tok.text(); strings.Contains(out, secret) {
		t.Error("the token is shown")
	}
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		b, _ := os.ReadFile(filepath.Join(dir, f.Name()))
		if strings.Contains(string(b), base64.StdEncoding.EncodeToString(tok.seed[:])) {
			t.Errorf("%s has the token", f.Name())
		}
	}
	// the configuration is one that the router takes
	for _, args := range [][]string{{}, {"-vrf", "lan"}, {"-nat"}, {"-address", "192.0.2.9"}, {"-source-interface", "Dialer7"}} {
		lines, err := tok2(t, tok).configuration("WG", "SIGN", "SITE", argOf(args, "-source-interface"), argOf(args, "-vrf"), argOf(args, "-address"), len(args) == 1, uplink)
		if err != nil {
			t.Error(args, err)
			continue
		}
		vrf := ""
		if argOf(args, "-vrf") != "" {
			vrf = "vrf definition lan\n!\n"
		}
		c, err := parseIOS("router-id 10.255.0.3\n" + vrf + lines)
		if err != nil {
			t.Errorf("%v: %v\n%s", args, err, lines)
			continue
		}
		mode := c.WGMesh.Endpoints[0].Mode
		if want := map[string]string{"": "dynamic", "-vrf": "nat", "-nat": "nat", "-address": "static", "-source-interface": "dynamic"}[firstOf(args)]; mode != want {
			t.Errorf("%v: endpoint %s, want %s", args, mode, want)
		}
	}
	anchor := testToken(t, i, func(k *wgToken) {
		k.grant, _ = testGrant(testKey(10), i, 3, certNow, func(g *wgGrant) {
			g.Role, g.Token = certRoleAnchor, [32]byte(k.key().Public().(ed25519.PublicKey))
		})
	})
	if _, err := tok2(t, anchor).configuration("WG", "SIGN", "SITE", "", "lan", "", false, uplink); err == nil {
		t.Error("an anchor behind NAT")
	}
}

func tok2(t *testing.T, k *wgToken) *wgToken {
	t.Helper()
	x, err := parseToken(k.text())
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func firstOf(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func argOf(s []string, name string) string {
	if len(s) == 2 && s[0] == name {
		return s[1]
	}
	return ""
}

func TestIssuerLine(t *testing.T) {
	text := "router-id 10.255.0.1\nwireguard mesh\n local-identity key WG\n signing key SIGN\n certificate SITE\n site-id 10.255.0.1\n role anchor\n endpoint advertise ipv4 static 192.0.2.1\n issuer key ISSUER certificate ISSUER-CERT\n trust root-key " + testRootKey + "\n!\nrouter bgp 65001\n!\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if i := c.WGMesh.Issuer; i == nil || i.Key != "ISSUER" || i.Certificate != "ISSUER-CERT" {
		t.Fatalf("%+v", i)
	}
	if !strings.Contains(renderIOS(c), "\n issuer key ISSUER certificate ISSUER-CERT\n") {
		t.Error(renderIOS(c))
	}
	// of a router that is no anchor: a warning, the router runs
	c, err = parseIOS(strings.Replace(text, " role anchor\n", "", 1))
	if err != nil || c.WGMesh.issuerProblem() == "" {
		t.Error(err)
	}
	if _, err := parseIOS(strings.Replace(text, "key ISSUER ", "key ../x ", 1)); err == nil {
		t.Error("a path as the name of a key")
	}
}
