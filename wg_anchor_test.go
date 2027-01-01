package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// asAnchor runs the rest of the test as a small anchor. Such a test is not parallel: the
// parallel ones wait until it is over.
func asAnchor(t *testing.T) {
	t.Helper()
	anchorMode.Store(true)
	t.Cleanup(func() { anchorMode.Store(false) })
}

const anchorText = `router-id 10.255.0.1
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.0.1
 role anchor
 discovery-only
 endpoint advertise ipv4 static 192.0.2.1
 trust root-key AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
router bgp 4200000001
`

// What a release of the small anchor accepted, every later one accepts.
func TestAnchorConfigurationsStillRun(t *testing.T) {
	asAnchor(t)
	files, _ := filepath.Glob("testdata/config-compat/*-small-anchor*.cfg")
	if len(files) == 0 {
		t.Fatal("no configuration of a small anchor")
	}
	for _, f := range files {
		c, err := loadConfig(f)
		if err == nil {
			err = admitConfig(c)
		}
		if err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestAnchorRefusesTheRest(t *testing.T) {
	load := func(text string) *Config {
		t.Helper()
		c, err := parseIOS(text)
		if err != nil {
			t.Fatalf("%v\n%s", err, text)
		}
		return c
	}
	if err := admitConfig(load("router-id 10.0.0.1\nhostname r1\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n")); err != nil {
		t.Fatal("a router refuses:", err)
	}
	asAnchor(t)
	if err := admitConfig(load(anchorText)); err != nil {
		t.Fatal(err)
	}
	mesh := func(line string) string {
		return strings.Replace(anchorText, " role anchor\n", " role anchor\n "+line+"\n", 1)
	}
	for _, x := range []struct{ text, says string }{
		{"hostname r1\n" + anchorText, `"hostname r1"`},
		{"ip routing\n" + anchorText, `"ip routing"`},
		{"interface eth0\n ip address 192.0.2.1 255.255.255.0\n" + anchorText, `"interface `},
		{"interface Loopback0\n ip address 10.255.0.1 255.255.255.255\n" + anchorText, `"interface `},
		{"vrf definition red\n rd 1:1\n" + anchorText, `"vrf definition red"`},
		{"ntp server 192.0.2.5\n" + anchorText, `"ntp server 192.0.2.5"`},
		{"ip route 10.0.0.0 255.0.0.0 192.0.2.254\n" + anchorText, `"ip route `},
		{"router ospf 1\n network 10.0.0.0 0.255.255.255 area 0\n" + anchorText, `"router ospf 1"`},
		{"logging persistent\n" + anchorText, `"logging persistent`},
		{"vrf definition red\n rd 1:1\nlogging host 192.0.2.5 vrf red\n" + anchorText, `"vrf definition red"`},
		{mesh("direct-peering"), `"direct-peering" under "wireguard mesh"`},
		{anchorText + " network 10.0.0.0/8\n", `"network 10.0.0.0`},
		{anchorText + " redistribute connected\n", `"redistribute connected`},
		{anchorText + " bgp graceful-restart\n", `"bgp graceful-restart`},
		{anchorText + " neighbor 192.0.2.9 remote-as 65000\n", `neighbor 192.0.2.9 needs "transport overlay"`},
		{anchorText + " neighbor G peer-group\n neighbor G remote-as external\n bgp listen range 192.0.2.0/24 peer-group G\n", `the listen range 192.0.2.0/24 needs`},
		{strings.Replace(anchorText, " role anchor\n", " role spoke\n", 1), `"role spoke"`},
		{strings.Replace(strings.Replace(anchorText, " role anchor\n", "", 1), " discovery-only\n", "", 1), `with "role anchor"`},
		{"router-id 10.255.0.1\n", `needs "wireguard mesh"`},
		{strings.Replace(anchorText, "router bgp 4200000001\n", "", 1), `needs "router bgp ASN"`},
	} {
		if err := admitConfig(load(x.text)); err == nil || !strings.Contains(err.Error(), x.says) {
			t.Errorf("want %s, got %v\n%s", x.says, err, x.text)
		}
	}
	if err := admitConfig(load(mesh("relay\n relay rendezvous-only\n relay port 53000 count 32\n relay rate-limit total 1000\n relay rate-limit site 500\n relay rate-limit pair 100\n relay maximum-pairs total 50\n relay maximum-pairs site 5"))); err != nil {
		t.Error(err)
	}
	// a neighbor that has its transport from its group
	if err := admitConfig(load(anchorText + " neighbor G peer-group\n neighbor G remote-as external\n neighbor G transport overlay\n neighbor 10.255.0.7 peer-group G\n")); err != nil {
		t.Error(err)
	}
}

// Somebody who moves an anchor from a router to a small one is told which lines to leave out.
func TestAnchorNamesTheLinesOfARouter(t *testing.T) {
	asAnchor(t)
	c, err := loadConfig("testdata/config-compat/v0.5.0-wg-mesh-anchor.cfg")
	if err != nil {
		t.Fatal(err)
	}
	if err := admitConfig(c); err == nil || !strings.Contains(err.Error(), "hostname anchor") || !strings.Contains(err.Error(), "interface ") {
		t.Fatal(err)
	}
}

func TestAnchorUnits(t *testing.T) {
	c, err := parseIOS(anchorText)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: c, anchor: true, mrib: newMainRIB(nil), st: newUnitState()}
	var got []string
	for _, u := range r.unitList(nil, c) {
		got = append(got, u.name)
	}
	if len(got) != len(anchorUnits) {
		t.Fatalf("units %v, want %v", got, anchorUnits)
	}
	if a := r.anchorListen(c); a != "10.255.0.1:179" {
		t.Error("BGP listens on", a)
	}
	// the relay, and with it its ports, only when "relay" itself is there
	for _, x := range []struct {
		lines string
		on    bool
	}{{"", false}, {" relay port 53000 count 8\n relay rate-limit total 1000\n relay rendezvous-only\n", false}, {" relay\n", true}, {" relay\n relay rendezvous-only\n", true}} {
		c, err := parseIOS(strings.Replace(anchorText, " role anchor\n", " role anchor\n"+x.lines, 1))
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range r.unitList(nil, c) {
			if u.name == "wireguard-relay" && (u.spec(c) != nil) != x.on {
				t.Errorf("the relay runs: %v, with %q", !x.on, x.lines)
			}
		}
		if (c.WGMesh.relayOffer() != nil) != x.on {
			t.Errorf("the relay is offered: %v, with %q", !x.on, x.lines)
		}
	}
	r.anchor = false
	if n := len(r.unitList(nil, c)); n < 50 || r.anchorListen(c) != "" {
		t.Error("a router has", n, "units, listens on", r.anchorListen(c))
	}
}

func TestAnchorAPI(t *testing.T) {
	h := anchorAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for _, x := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/api/anything", 200}, {"POST", "/api/config", 200}, {"POST", "/api/config/session", 200}, {"PUT", "/api/config", 200},
		{"POST", "/api/bgp/clear", 200}, {"POST", "/api/wgmesh/enrollment/clear", 200},
		{"POST", "/api/reload", 501}, {"POST", "/api/clock", 501}, {"POST", "/api/configure-host", 501}, {"DELETE", "/api/conntrack", 501},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(x.method, x.path, nil))
		if w.Code != x.code {
			t.Errorf("%s %s: %d", x.method, x.path, w.Code)
		}
	}
}

func TestAnchorHealth(t *testing.T) {
	const okStatus, okPaths, okSystem = `{"Enrollment":{"Port":51819}}`, `{}`, `{}`
	for _, x := range []struct{ status, paths, system, says string }{
		{okStatus, okPaths, okSystem, ""},
		// one site's trouble, or a route, is not the anchor's
		{okStatus, `{"Problems":["wg-ctl site 10.255.0.2: another site has it too","wg-ctl route to 10.255.0.2: no"]}`, okSystem, ""},
		{`{"Reasons":["certificate expired"],"Enrollment":{"Port":51819}}`, okPaths, okSystem, "certificate expired"},
		{`{"Enrollment":{"Port":51819,"Problem":"address already in use"}}`, okPaths, okSystem, "enrollment port 51819: address already in use"},
		{`{}`, okPaths, okSystem, "does not run"},
		{okStatus, `{"Problem":"nft: not found"}`, okSystem, "nft: not found"},
		{okStatus, `{"Problems":["wg-ctl settings: address already in use"]}`, okSystem, "wg-ctl settings"},
		{okStatus, okPaths, `{"degraded":["bgp"]}`, "not running: bgp"},
		{"", okPaths, okSystem, "unreachable"},
	} {
		err := anchorHealth(func(path string, v any) error {
			text := map[string]string{"/api/wgmesh/status": x.status, "/api/wgmesh/paths": x.paths, "/api/system": x.system}[path]
			if text == "" {
				return errors.New("unreachable")
			}
			return json.Unmarshal([]byte(text), v)
		})
		if (err == nil) != (x.says == "") || err != nil && !strings.Contains(err.Error(), x.says) {
			t.Errorf("want %q, got %v", x.says, err)
		}
	}
}

// From nothing to an anchor that can start, with the commands that init prints.
func TestAnchorInit(t *testing.T) {
	dir, issuer := t.TempDir(), t.TempDir()
	path := filepath.Join(dir, "config.json")
	anchor := func(stdin string, args ...string) (string, int) {
		var out, errOut bytes.Buffer
		code := runAnchor(args, strings.NewReader(stdin), &out, &errOut)
		anchorMode.Store(false) // "check" sets it
		return out.String() + errOut.String(), code
	}
	mesh := func(stdin string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runMeshTool(args, strings.NewReader(stdin), &out, time.Now()); err != nil {
			t.Fatal(args, err)
		}
		return strings.TrimSpace(out.String())
	}
	root := mesh("", "key", "generate", "-dir", issuer, "ed25519", "ROOT")
	for _, bad := range [][]string{
		{"init", "-config", path},
		{"init", "-config", path, "-address", "192.0.2.1", "-site-id", "10.255.0.1", "-asn", "4200000001"},
		{"init", "-config", path, "-address", "0.0.0.0", "-site-id", "10.255.0.1", "-asn", "4200000001", "-root-key", root},
		{"init", "-config", path, "-address", "192.0.2.1", "-site-id", "fd00::1", "-asn", "4200000001", "-root-key", root},
		{"init", "-config", path, "-address", "192.0.2.1", "-site-id", "10.255.0.1", "-asn", "4200000001", "-root-key", "x"},
		{"dance"},
	} {
		if out, code := anchor("", bad...); code == 0 {
			t.Error(bad, out)
		}
		if l, _ := os.ReadDir(dir); len(l) != 0 {
			t.Fatal("left something behind:", bad)
		}
	}
	args := []string{"init", "-config", path, "-address", "192.0.2.1,2001:db8::1", "-site-id", "10.255.0.1", "-asn", "4200000001", "-root-key", root}
	out, code := anchor("", args...)
	if code != 0 {
		t.Fatal(out)
	}
	var issue []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "bgprouter mesh cert issue ") {
			issue = strings.Fields(strings.TrimSuffix(l, " > anchor.b64"))[2:]
		}
	}
	if len(issue) < 5 || !strings.Contains(out, "anchor 192.0.2.1 port 51820 key ") || !strings.Contains(out, "anchor 2001:db8::1 port 51820 key ") {
		t.Fatal(out)
	}
	for i := range issue {
		issue[i] = strings.Replace(issue[i], "./issuer", issuer, 1)
	}
	mesh(mesh("", issue...), "cert", "import", "-dir", filepath.Join(dir, "keys"), "SITE")
	if out, code := anchor("", "check", "-config", path); code != 0 {
		t.Fatal(out)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.WGMesh.Relay != nil || !strings.Contains(out, `add the line "relay"`) || !strings.Contains(out, "52000 to 52063") {
		t.Error("the relay is turned on, or init does not say how:", out)
	}
	if !c.WGMesh.DiscoveryOnly {
		t.Error("not discovery-only")
	}
	if _, err := c.WGMesh.localAdvert(keyStoreFor(path), c.BGP.ASN, nil, nil, time.Now()); err != nil {
		t.Error(err)
	}
	if out, code := anchor("", args...); code == 0 || !strings.Contains(out, "exists already") {
		t.Error("a second init:", out)
	}
	// with the configuration gone, the keys, and so the sites' anchor lines, stay
	os.Remove(path)
	if again, code := anchor("", args...); code != 0 || again[strings.Index(again, "Open"):] != out[strings.Index(out, "Open"):] {
		t.Error("other keys:", again)
	}
	if err := os.WriteFile(path, []byte("router-id 10.0.0.1\nhostname x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := anchor("", "check", "-config", path); code != exitConfig || !strings.Contains(out, "hostname x") {
		t.Error(code, out)
	}
}

func TestAnchorInitSharedSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "config.json")
	run := func(secret string) (string, int) {
		var out bytes.Buffer
		code := runAnchor([]string{"init", "-config", path, "-address", "192.0.2.1", "-site-id", "fd00:255::1", "-router-id", "10.255.0.1", "-asn", "4200000001",
			"-shared-secret", "-relay-vpn-routes"}, strings.NewReader(secret), &out, &out)
		return out.String(), code
	}
	if out, code := run("short"); code == 0 {
		t.Fatal(out)
	}
	if out, code := run("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n"); code != 0 || strings.Contains(out, "AQID") || strings.Contains(out, "direct-peering") {
		t.Fatal(out)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.WGMesh.DiscoveryOnly || c.WGMesh.SharedSecretKey != "SECRET" {
		t.Fatalf("%+v", c.WGMesh)
	}
	asAnchor(t)
	if err := admitConfig(c); err != nil {
		t.Fatal(err)
	}
}

// "init -issuer": an anchor that renews certificates and takes join tokens, with the commands
// that init prints.
func TestAnchorInitIssuer(t *testing.T) {
	dir, offline := t.TempDir(), t.TempDir()
	path, ks := filepath.Join(dir, "config.json"), filepath.Join(dir, "keys")
	mesh := func(stdin string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runMeshTool(args, strings.NewReader(stdin), &out, time.Now()); err != nil {
			t.Fatal(args, err)
		}
		return strings.TrimSpace(out.String())
	}
	root := mesh("", "key", "generate", "-dir", offline, "ed25519", "ROOT")
	var out bytes.Buffer
	if code := runAnchor([]string{"init", "-config", path, "-address", "192.0.2.1", "-site-id", "10.255.0.1", "-asn", "4200000001", "-root-key", root, "-issuer"}, strings.NewReader(""), &out, &out); code != 0 {
		t.Fatal(out.String())
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if l = strings.TrimSpace(l); !strings.HasPrefix(l, "bgprouter mesh ") || !strings.Contains(l, " issue ") {
			continue
		}
		cmd, _, _ := strings.Cut(strings.ReplaceAll(l, "./issuer", offline), " > ")
		made := mesh("", strings.Fields(cmd)[2:]...)
		if strings.Contains(l, "mesh issuer") {
			mesh(made, "issuer", "import", "-dir", ks, "ISSUER-CERT")
		} else {
			mesh(made, "cert", "import", "-dir", ks, "SITE")
		}
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	asAnchor(t)
	if err := admitConfig(c); err != nil {
		t.Fatal(err)
	}
	keys, trust := keyStoreFor(path), c.WGMesh.trust()
	key, err := keys.signingKey(c.WGMesh.Issuer.Key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := keys.issuerCertificate(c.WGMesh.Issuer.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	i, err := newWGIssuer(raw, key, &trust, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	site, err := keys.certificate("SITE")
	if err != nil {
		t.Fatal(err)
	}
	a, err := trust.verifyCert(site, time.Now())
	if err != nil || renewable(a) != "" || a.Serial == i.Cert.Serial {
		t.Fatal(a, err)
	}
	if _, err := i.renew(site, a, renewAt(a)); err != nil {
		t.Error("the anchor cannot renew its own certificate:", err)
	}
}
