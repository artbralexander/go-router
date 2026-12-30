package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// sharedRig is site B from localSiteRig switched to shared-secret mode: no root, signing key or
// certificate in its configuration, only the secret.
func sharedRig(t *testing.T, secretSeed byte) (*Config, *keyStore, time.Time) {
	t.Helper()
	e, keys, now := localSiteRig(t)
	if err := keys.write("SECRET", keyKindEd25519, testKey(secretSeed).Seed()); err != nil {
		t.Fatal(err)
	}
	c := e.r.config()
	c.WGMesh.TrustRoots, c.WGMesh.SigningKey, c.WGMesh.Certificate = nil, "", ""
	c.WGMesh.SharedSecretKey = "SECRET"
	return c, keys, now
}

func sharedAdvert(t *testing.T, c *Config, keys *keyStore, now time.Time) *wgSiteAdvert {
	t.Helper()
	st, local := prepareMesh(c, keys, now, func(string) []netip.Addr { return []netip.Addr{ip("198.51.100.7")} })
	if local == nil {
		t.Fatalf("no advertisement: %v", st.Reasons)
	}
	return local
}

func TestWGSharedSecretIssuesAndVerifies(t *testing.T) {
	c, keys, now := sharedRig(t, 41)
	a := sharedAdvert(t, c, keys, now)
	if len(a.Cert) == 0 {
		t.Fatal("no certificate was issued")
	}
	// Another site holding the same secret trusts it, with nothing else shared.
	other := &keyStore{dir: t.TempDir()}
	if err := other.write("S", keyKindEd25519, testKey(41).Seed()); err != nil {
		t.Fatal(err)
	}
	peer := &WGMeshConfig{SharedSecretKey: "S"}
	trust := peer.trustFor(other)
	cert, err := trust.acceptSite(a, c.WGMesh.tunnelType(), now)
	if err != nil {
		t.Fatalf("a site with the same secret refused the advertisement: %v", err)
	}
	if cert.ASN != c.BGP.ASN || cert.Role != certRoleSpoke || cert.SiteID != a.SiteID || cert.Serial != sharedSerial(a.SiteID) {
		t.Fatalf("certificate fields: %+v", cert)
	}
	// A different secret does not.
	if err := other.write("W", keyKindEd25519, testKey(42).Seed()); err != nil {
		t.Fatal(err)
	}
	wrong := (&WGMeshConfig{SharedSecretKey: "W"}).trustFor(other)
	if _, err := wrong.acceptSite(a, c.WGMesh.tunnelType(), now); err == nil {
		t.Fatal("a site with another secret accepted the advertisement")
	}
	// Without the secret there is no trust at all.
	if tr := (&WGMeshConfig{}).trustFor(other); len(tr.Roots) != 0 {
		t.Fatal("roots without a secret")
	}
}

func TestWGSharedSecretCertificateLifecycle(t *testing.T) {
	c, keys, now := sharedRig(t, 41)
	sharedAdvert(t, c, keys, now)
	first, err := keys.certificate(sharedCertName)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing changes, nothing is reissued.
	sharedAdvert(t, c, keys, now.Add(time.Hour))
	if again, _ := keys.certificate(sharedCertName); !bytes.Equal(first, again) {
		t.Fatal("certificate reissued without a reason")
	}
	// Close to its end it is renewed.
	sharedAdvert(t, c, keys, now.Add(sharedCertLife-sharedCertRefresh/2))
	if renewed, _ := keys.certificate(sharedCertName); bytes.Equal(first, renewed) {
		t.Fatal("certificate not renewed before it expired")
	}
	// A new identity key gets a new certificate for that key.
	c.WGMesh.IdentityKey = "wrong-wg"
	a := sharedAdvert(t, c, keys, now)
	priv, _ := keys.wireguardKey("wrong-wg")
	pub, _ := wgPublicKey(priv)
	if a.PublicKey != pub {
		t.Fatal("advertisement does not carry the new key")
	}
	tr := (&WGMeshConfig{SharedSecretKey: "SECRET"}).trustFor(keys)
	if _, err := tr.acceptSite(a, c.WGMesh.tunnelType(), now); err != nil {
		t.Fatalf("the certificate for the new key does not verify: %v", err)
	}
	// The signing key is created once and kept.
	k1, _ := keys.signingKey(sharedSignName)
	sharedAdvert(t, c, keys, now)
	if k2, _ := keys.signingKey(sharedSignName); !bytes.Equal(k1, k2) {
		t.Fatal("the signing key changed")
	}
}

func TestWGSharedSecretNextKey(t *testing.T) {
	c, keys, now := sharedRig(t, 41)
	c.WGMesh.NextIdentityKey = "wrong-wg"
	a := sharedAdvert(t, c, keys, now)
	if a.NextKey == nil || len(a.NextCert) == 0 {
		t.Fatal("the next key was not announced with a certificate")
	}
	tr := (&WGMeshConfig{SharedSecretKey: "SECRET"}).trustFor(keys)
	if _, err := tr.acceptSite(a, c.WGMesh.tunnelType(), now); err != nil {
		t.Fatalf("next-key advertisement does not verify: %v", err)
	}
}

func TestWGSharedSecretConfig(t *testing.T) {
	base := "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n anchor 192.0.2.1 port 51820 key " + testAnchorKey + "\n shared-secret key S\n"
	cfg, err := parseIOS(base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WGMesh.SharedSecretKey != "S" {
		t.Fatalf("not parsed: %+v", cfg.WGMesh)
	}
	again, err := parseIOS(renderIOS(cfg))
	if err != nil || again.WGMesh.SharedSecretKey != "S" {
		t.Fatalf("round trip: %v %+v", err, again)
	}
	// the secret stands for the certificate of the next key too (parseIOS ends in parseConfig)
	next, err := parseIOS(base + " next-identity key K2\n rotation-delay 60\n")
	if err != nil {
		t.Fatal(err)
	}
	if again, err = parseIOS(renderIOS(next)); err != nil || again.WGMesh.NextIdentityKey != "K2" || again.WGMesh.NextCertificate != "" || !reflect.DeepEqual(again, next) {
		t.Fatalf("round trip with a next key: %v %+v", err, again)
	}
	raw, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	if again, err = parseConfig(raw); err != nil || again.WGMesh.NextIdentityKey != "K2" {
		t.Fatalf("JSON with a next key: %v", err)
	}
	if _, err := parseIOS(strings.Replace(base, "shared-secret key S", "trust root-key "+testRootKey, 1) + " next-identity key K2\n"); err == nil {
		t.Error("a next key without a certificate or a shared secret was accepted")
	}
	for name, extra := range map[string]string{
		"with a root":             " trust root-key " + testRootKey + "\n",
		"with a signing key":      " signing key SK\n",
		"with a certificate":      " certificate C\n",
		"with a next certificate": " next-identity key K2\n next-certificate C2\n",
	} {
		if _, err := parseIOS(base + extra); err == nil {
			t.Errorf("shared-secret %s was accepted", name)
		}
	}
	if _, err := parseIOS(base + " shared-secret key ../x\n"); err == nil {
		t.Error("bad secret name accepted")
	}
}
