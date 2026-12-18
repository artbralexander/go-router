package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testUpgradeKey signs the packages the tests build; its public key is the one the
// tests' routers trust. Set once, before any test runs.
var testUpgradeKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

func init() {
	dir, err := os.MkdirTemp("", "upgrade-keys")
	if err != nil {
		panic(err)
	}
	writeTestKey(dir, testUpgradeKey.Public().(ed25519.PublicKey))
	upgradeKeysDir = dir
}

func writeTestKey(dir string, pub ed25519.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	p := filepath.Join(dir, upgradeKeyID(pub)+".pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		panic(err)
	}
	return p
}

func signWith(m upgradeManifest, k ed25519.PrivateKey) upgradeManifest {
	m.Key = upgradeKeyID(k.Public().(ed25519.PublicKey))
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(k, m.signedMessage()))
	return m
}

func signTestManifest(m upgradeManifest) upgradeManifest { return signWith(m, testUpgradeKey) }

// The plain-text form is what the build script and the install lab sign with openssl:
// it must not change without both changing too.
func TestUpgradeSignedMessage(t *testing.T) {
	m := upgradeManifest{Format: 1, Product: "bgprouter", Version: "0.3.0-abc", Features: []string{"uuid-root"},
		Files: map[string]packageFile{"vmlinuz": {3, "AA"}, "initramfs": {2, "bb"}, "rootfs.tar.gz": {1, "cc"}}}
	want := "bgprouter upgrade package\nformat 1\nproduct bgprouter\nversion 0.3.0-abc\nfeatures uuid-root\n" +
		"file initramfs 2 bb\nfile rootfs.tar.gz 1 cc\nfile vmlinuz 3 aa\n"
	if got := string(m.signedMessage()); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// the key ID is what the build script computes from the DER public key
	pub := testUpgradeKey.Public().(ed25519.PublicKey)
	if id := upgradeKeyID(pub); len(id) != 16 {
		t.Fatal(id)
	}
}

func TestUpgradeSignatureChecks(t *testing.T) {
	keys, err := trustedUpgradeKeys(upgradeKeysDir)
	if err != nil || len(keys) != 1 {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
	m := upgradeManifest{Format: 1, Product: "bgprouter", Version: "2.0", Files: map[string]packageFile{"vmlinuz": {1, "aa"}}}
	if _, err := checkSignature(signTestManifest(m), keys); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSignature(m, keys); err != errUnsigned {
		t.Fatal("unsigned:", err)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	if _, err := checkSignature(signWith(m, other), keys); err == nil || !strings.Contains(err.Error(), "does not trust") {
		t.Fatal("untrusted key:", err)
	}
	for name, change := range map[string]func(*upgradeManifest){
		"version":   func(x *upgradeManifest) { x.Version = "9.9" },
		"checksum":  func(x *upgradeManifest) { x.Files["vmlinuz"] = packageFile{1, "ab"} },
		"size":      func(x *upgradeManifest) { x.Files["vmlinuz"] = packageFile{2, "aa"} },
		"features":  func(x *upgradeManifest) { x.Features = []string{featureUUIDRoot} },
		"signature": func(x *upgradeManifest) { x.Signature = "AAAA" + x.Signature[4:] },
	} {
		s := signTestManifest(m)
		s.Files = map[string]packageFile{"vmlinuz": {1, "aa"}}
		change(&s)
		if _, err := checkSignature(s, keys); err == nil || !strings.Contains(err.Error(), "changed after it was signed") {
			t.Errorf("%s changed: %v", name, err)
		}
	}
	// a stray file in the key directory is reported, the good keys still count
	dir := t.TempDir()
	writeTestKey(dir, testUpgradeKey.Public().(ed25519.PublicKey))
	os.WriteFile(filepath.Join(dir, "junk.pem"), []byte("not a key"), 0o644)
	if keys, err := trustedUpgradeKeys(dir); len(keys) != 1 || err == nil || !strings.Contains(err.Error(), "junk.pem") {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
}

// install refuses packages that are not signed by a trusted key, before it touches a
// slot; a package signed before signing existed still reads on an old router.
func TestUpgradeInstallRefusesUnsigned(t *testing.T) {
	s := newTestSystem(t)
	pkg := testPackage(t, "2.0", false)
	var mj []byte
	m, err := readPackage(bytes.NewReader(pkg), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(upgradeManifest) upgradeManifest{
		"unsigned": func(x upgradeManifest) upgradeManifest { x.Key, x.Signature = "", ""; return x },
		"untrusted": func(x upgradeManifest) upgradeManifest {
			return signWith(x, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)))
		},
		"tampered": func(x upgradeManifest) upgradeManifest { x.Version = "6.6"; return x },
	} {
		mj, _ = json.Marshal(edit(m))
		s.write(t, filepath.Join(s.flash(), name+".upg"), string(replaceManifest(t, pkg, mj)))
		s.cmds = nil
		err := s.install(context.Background(), "flash:"+name+".upg", io.Discard)
		if err == nil || len(s.cmds) != 0 {
			t.Errorf("%s: installed (%v), commands %v", name, err, s.cmds)
		}
	}
	// routers from before signing ignore the two fields: the package still reads
	var old struct {
		Format  int                    `json:"format"`
		Version string                 `json:"version"`
		Files   map[string]packageFile `json:"files"`
	}
	if err := json.Unmarshal(mustManifestJSON(t, pkg), &old); err != nil || old.Version != "2.0" || len(old.Files) != 3 {
		t.Fatalf("an old router cannot read the manifest: %v %+v", err, old)
	}
}

// replaceManifest returns pkg with another manifest.json and the same members.
func replaceManifest(t *testing.T, pkg, manifest []byte) []byte {
	t.Helper()
	r := tar.NewReader(bytes.NewReader(pkg))
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		if h.Name == "manifest.json" {
			b = manifest
		}
		_ = w.WriteHeader(&tar.Header{Name: h.Name, Mode: 0o644, Size: int64(len(b))})
		_, _ = w.Write(b)
	}
	_ = w.Close()
	return buf.Bytes()
}

func mustManifestJSON(t *testing.T, pkg []byte) []byte {
	t.Helper()
	r := tar.NewReader(bytes.NewReader(pkg))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	return b
}
