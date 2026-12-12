package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestWGMeshTool(t *testing.T) {
	rootDir, siteDir := t.TempDir(), t.TempDir()
	call := func(dir, stdin string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		a := append([]string{args[0], args[1], "-dir", dir}, args[2:]...)
		if err := runMeshTool(a, strings.NewReader(stdin), &out, certNow); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String())
	}
	root := call(rootDir, "", "key", "generate", "ed25519", "ROOT")
	wg := call(siteDir, "", "key", "generate", "wireguard", "WG")
	sign := call(siteDir, "", "key", "generate", "ed25519", "SIGN")
	if !validB64Key(root) || !validB64Key(wg) || !validB64Key(sign) || wg != call(siteDir, "", "key", "show", "WG") {
		t.Fatal("missing public key")
	}
	cert := call(rootDir, "", "cert", "issue", "-root", "ROOT", "-role", "anchor", "-site", "10.1.1.1", "-asn", "4200000001", "-wg", wg, "-sign", sign, "-rt", "65000:1,65000:2", "-serial", "9", "-valid", "2h")
	call(siteDir, cert, "cert", "import", "SITE")
	local := &WGMeshConfig{IdentityKey: "WG", SigningKey: "SIGN", Certificate: "SITE", SiteID: "10.1.1.1", TrustRoots: []string{root}, Role: "anchor", Endpoints: []WGEndpointConf{{Mode: "static", Family: "ipv4", Address: "192.0.2.1"}}}
	ks := &keyStore{dir: siteDir}
	if _, err := local.localAdvert(ks, 4200000001, []wgVRFEntry{{RT: mustRT("65000:1"), Port: 51901}}, nil, certNow); err != nil {
		t.Fatal(err)
	}
	if _, err := local.localAdvert(ks, 4200000001, nil, nil, certNow.Add(2*time.Hour)); err == nil {
		t.Fatal("expired certificate")
	}
	for _, cmd := range []string{"key generate -dir " + siteDir + " wireguard WG", "cert import -dir " + siteDir + " bad", "cert issue -serial 1 -asn 1 -site ::1", "key show -dir " + siteDir + " ROOT", "cert issue -serial 1 -asn 4294967296"} {
		var out bytes.Buffer
		if err := runMeshTool(strings.Fields(cmd), strings.NewReader("invalid"), &out, certNow); err == nil || out.Len() != 0 {
			t.Fatal("bad provisioning request", cmd)
		}
	}
}

// "mesh key import" takes the private key on stdin, so two sites given the same value hold the
// same shared secret.
func TestWGMeshToolKeyImport(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	var pubs []string
	for _, dir := range []string{a, b} {
		var out bytes.Buffer
		if err := runMeshTool([]string{"key", "import", "-dir", dir, "ed25519", "SECRET"}, strings.NewReader(secret+"\n"), &out, certNow); err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, strings.TrimSpace(out.String()))
	}
	if pubs[0] == "" || pubs[0] != pubs[1] {
		t.Fatalf("same secret, different keys: %v", pubs)
	}
	ra, err := sharedRoot(&keyStore{dir: a}, "SECRET")
	rb, err2 := sharedRoot(&keyStore{dir: b}, "SECRET")
	if err != nil || err2 != nil || !bytes.Equal(ra, rb) {
		t.Fatal("two sites derived different roots from the same secret")
	}
	var out bytes.Buffer
	if err := runMeshTool([]string{"key", "import", "-dir", a, "ed25519", "SECRET"}, strings.NewReader(secret), &out, certNow); err == nil {
		t.Fatal("import overwrote an existing key")
	}
	if err := runMeshTool([]string{"key", "import", "-dir", a, "ed25519", "SHORT"}, strings.NewReader("abc"), &out, certNow); err == nil {
		t.Fatal("a short secret was accepted")
	}
}
