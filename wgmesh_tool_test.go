package main

import (
	"bytes"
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
