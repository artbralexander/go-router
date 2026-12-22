package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Throwaway keys of the tests. They are derived from constants, so they are worthless
// as secrets, and no image or router trusts them.
func testSignKey(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
}

func testPub(n byte) ed25519.PublicKey { return testSignKey(n).Public().(ed25519.PublicKey) }
func testKeyID(n byte) string          { return upgradeKeyID(testPub(n)) }

func testPubPEM(n byte) string {
	der, _ := base64.StdEncoding.DecodeString(upgradeKeyText(testPub(n)))
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testPrivPEM(t *testing.T, n byte) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(testSignKey(n))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func testTrust() upgradeTrust {
	return upgradeTrust{image: map[string]ed25519.PublicKey{testKeyID(1): testPub(1)}}
}

func signTest(m upgradeManifest, keys ...byte) upgradeManifest {
	m.Signatures = nil
	msg, _ := m.signedMessage()
	for _, k := range keys {
		m.Signatures = append(m.Signatures, packageSignature{testKeyID(k), base64.StdEncoding.EncodeToString(ed25519.Sign(testSignKey(k), msg))})
	}
	return m
}

// signedPackage is testPackage with a build time, signed by keys; edit changes the
// manifest after signing.
func signedPackage(t testing.TB, version string, built int64, edit func(*upgradeManifest), keys ...byte) []byte {
	t.Helper()
	files := map[string][]byte{"vmlinuz": []byte("kernel " + version), "initramfs": []byte("initramfs"), "rootfs.tar.gz": []byte("root files")}
	m := upgradeManifest{Format: 1, Product: "bgprouter", Version: version, Built: built, Features: []string{featureUUIDRoot}, Files: map[string]packageFile{}}
	for n, b := range files {
		sum := sha256.Sum256(b)
		m.Files[n] = packageFile{Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])}
	}
	m = signTest(m, keys...)
	if edit != nil {
		edit(&m)
	}
	return tarPackage(t, m, files)
}

func tarPackage(t testing.TB, m upgradeManifest, files map[string][]byte) []byte {
	t.Helper()
	mj, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(name string, b []byte) {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	add("manifest.json", mj)
	for _, n := range packageMembers {
		if files[n] != nil {
			add(n, files[n])
		}
	}
	_ = w.Close()
	return buf.Bytes()
}

// The text is the interface between every release that signs and every one that checks:
// a change here makes routers refuse the images of other releases.
func TestUpgradeSignedMessage(t *testing.T) {
	h := strings.Repeat("ab", 32)
	m := upgradeManifest{Format: 1, Product: "bgprouter", Version: "0.3.0-abc", Built: 1766361600, Features: []string{"zz", featureUUIDRoot},
		Files: map[string]packageFile{"vmlinuz": {3, h}, "initramfs": {2, h}, "rootfs.tar.gz": {1, h}}}
	want := "bgprouter upgrade package\nformat 1\nproduct bgprouter\nversion 0.3.0-abc\nbuilt 1766361600\nfeature uuid-root\nfeature zz\n" +
		"file initramfs 2 " + h + "\nfile rootfs.tar.gz 1 " + h + "\nfile vmlinuz 3 " + h + "\n"
	got, err := m.signedMessage()
	if err != nil || string(got) != want {
		t.Fatalf("%v, got\n%s\nwant\n%s", err, got, want)
	}
	// values that would make the text ambiguous are never signed nor accepted
	for name, edit := range map[string]func(*upgradeManifest){
		"line break in the version": func(m *upgradeManifest) { m.Version = "1\nbuilt 5" },
		"no version":                func(m *upgradeManifest) { m.Version = "" },
		"no build time":             func(m *upgradeManifest) { m.Built = 0 },
		"feature with a line break": func(m *upgradeManifest) { m.Features = []string{"a\nfile x"} },
		"missing member":            func(m *upgradeManifest) { delete(m.Files, "vmlinuz") },
		"extra member":              func(m *upgradeManifest) { m.Files["x"] = packageFile{1, h} },
		"short checksum":            func(m *upgradeManifest) { m.Files["vmlinuz"] = packageFile{3, "ab"} },
		"negative size":             func(m *upgradeManifest) { m.Files["vmlinuz"] = packageFile{-3, h} },
	} {
		x := m
		x.Files = map[string]packageFile{"vmlinuz": {3, h}, "initramfs": {2, h}, "rootfs.tar.gz": {1, h}}
		edit(&x)
		if _, err := x.signedMessage(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func (s *testSystem) trustImageKeys(t *testing.T, keys ...byte) {
	t.Helper()
	for _, k := range keys {
		s.write(t, filepath.Join(s.root, imageKeysDir, testKeyID(k)+".pem"), testPubPEM(k))
	}
}

// tryInstall installs a package from flash: and reports what happened. A refusal must
// not have run a single command: nothing may touch the other slot before the check.
func (s *testSystem) tryInstall(t *testing.T, pkg []byte, opt installOptions) (string, error) {
	t.Helper()
	s.write(t, filepath.Join(s.flash(), "x.upg"), string(pkg))
	s.write(t, filepath.Join(s.boot, "b", "version"), "0.9\n")
	s.cmds = nil
	_ = os.Remove(filepath.Join(s.boot, "trial"))
	var out bytes.Buffer
	err := s.install(context.Background(), "flash:x.upg", opt, &out)
	if err != nil && (len(s.cmds) != 0 || s.slotVersion("b") != "0.9") {
		t.Errorf("refused (%v), but the slot was touched: %v", err, s.cmds)
	}
	return out.String(), err
}

func TestUpgradeInstallChecksSignature(t *testing.T) {
	const now = 1766361600
	good := signedPackage(t, "2.0", now, nil, 1)
	other := signedPackage(t, "1.5", now, nil, 1)
	m, err := readPackage(bytes.NewReader(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	changedKernel := bytes.Replace(good, []byte("kernel 2.0"), []byte("kernel 6.6"), 1)
	oversized := signedPackage(t, "2.0", now, func(m *upgradeManifest) { m.Features = []string{strings.Repeat("a", maxManifest)} }, 1)
	any := installOptions{Unverified: true, Older: true}
	for _, c := range []struct {
		name string
		pkg  []byte
		opt  installOptions
		want string // part of the error; "" when it installs
	}{
		{"signed", good, installOptions{}, ""},
		{"signed by the old and the new key", signedPackage(t, "2.0", now, nil, 7, 1), installOptions{}, ""},
		{"unsigned", signedPackage(t, "2.0", now, nil), installOptions{}, "not signed"},
		{"unsigned, wrong override", signedPackage(t, "2.0", now, nil), installOptions{Older: true}, "not signed"},
		{"unsigned, overridden", signedPackage(t, "2.0", now, nil), installOptions{Unverified: true}, ""},
		{"wrong key", signedPackage(t, "2.0", now, nil, 2), installOptions{}, "does not trust"},
		{"wrong key, overridden", signedPackage(t, "2.0", now, nil, 2), installOptions{Unverified: true}, ""},
		{"wrong key under a trusted key's name", signedPackage(t, "2.0", now, func(m *upgradeManifest) { m.Signatures[0].Key = testKeyID(1) }, 2), any, "does not match"},
		{"signature of another image", signedPackage(t, "2.0", now, func(x *upgradeManifest) { x.Signatures = m.Signatures }), any, "does not match"},
		{"changed version", signedPackage(t, "2.0", now, func(m *upgradeManifest) { m.Version = "9" }, 1), any, "does not match"},
		{"changed build time", signedPackage(t, "2.0", now, func(m *upgradeManifest) { m.Built++ }, 1), any, "does not match"},
		{"dropped feature", signedPackage(t, "2.0", now, func(m *upgradeManifest) { m.Features = nil }, 1), any, "does not match"},
		{"signature that is no base64", signedPackage(t, "2.0", now, func(m *upgradeManifest) { m.Signatures[0].Sig = "!" }, 1), any, "does not match"},
		{"empty signature", signedPackage(t, "2.0", now, func(m *upgradeManifest) { m.Signatures[0].Sig = "" }, 1), any, "does not match"},
		{"changed kernel", changedKernel, any, "does not match its checksum"},
		{"truncated", good[:len(good)/2], any, "damaged"},
		{"truncated between members", good[:bytes.LastIndex(good, []byte("rootfs.tar.gz"))], any, "is missing"},
		{"oversized manifest", oversized, any, "too large"},
		{"older", signedPackage(t, "1.0", now-86400, nil, 1), installOptions{}, "before the running one"},
		{"older, wrong override", signedPackage(t, "1.0", now-86400, nil, 1), installOptions{Unverified: true}, "before the running one"},
		{"older, overridden", signedPackage(t, "1.0", now-86400, nil, 1), installOptions{Older: true}, ""},
	} {
		s := newTestSystem(t)
		s.trustImageKeys(t, 1)
		s.write(t, filepath.Join(s.root, imageBuiltFile), strconv.Itoa(now))
		out, err := s.tryInstall(t, c.pkg, c.opt)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q\n%s", c.name, err, c.want, out)
		}
		if c.want == "" && c.opt == (installOptions{}) && !strings.Contains(out, "Signed with trusted key "+testKeyID(1)+" (image)") {
			t.Errorf("%s: the signer is not named: %s", c.name, out)
		}
		if err == nil && c.opt.Unverified && !strings.Contains(out, "WARNING") {
			t.Errorf("%s: no warning: %s", c.name, out)
		}
	}
}

// An image from a build without keys behaves as before signing, and says so.
func TestUpgradeWithoutKeys(t *testing.T) {
	for name, pkg := range map[string][]byte{"unsigned": signedPackage(t, "2", 5, nil), "signed": signedPackage(t, "2", 5, nil, 1), "before signing": testPackage(t, "2", false)} {
		s := newTestSystem(t)
		s.write(t, filepath.Join(s.root, imageBuiltFile), "9")
		out, err := s.tryInstall(t, pkg, installOptions{})
		if err != nil || !strings.Contains(out, "trusts no upgrade key") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	// a key that cannot be read must not switch the check off
	s := newTestSystem(t)
	s.write(t, filepath.Join(s.root, imageKeysDir, "bad.pem"), "junk")
	if _, err := s.tryInstall(t, testPackage(t, "2", false), installOptions{}); err == nil || !strings.Contains(err.Error(), "bad.pem") {
		t.Error("image keys damaged:", err)
	}
	s = newTestSystem(t)
	s.write(t, filepath.Join(s.root, upgradeTrustFile), `{"keys":["junk"]}`)
	if _, err := s.tryInstall(t, testPackage(t, "2", false), installOptions{}); err == nil {
		t.Error("operator keys damaged: installed")
	}
	if _, err := s.addKey(upgradeKeyText(testPub(1))); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Error("a damaged key store was overwritten:", err)
	}
}

// Routers from before signing parse the manifest with these fields only.
func TestUpgradeOldRouterReadsSignedPackage(t *testing.T) {
	var old struct {
		Format   int                    `json:"format"`
		Product  string                 `json:"product"`
		Version  string                 `json:"version"`
		Features []string               `json:"features,omitempty"`
		Files    map[string]packageFile `json:"files"`
	}
	r := tar.NewReader(bytes.NewReader(signedPackage(t, "2.0", 7, nil, 1, 2, 3, 4, 5, 6, 7, 8)))
	h, err := r.Next()
	if err != nil || h.Name != "manifest.json" {
		t.Fatal(h, err)
	}
	b, _ := io.ReadAll(io.LimitReader(r, 64<<10))
	if err := json.Unmarshal(b, &old); err != nil || old.Format != 1 || old.Product != "bgprouter" || old.Version != "2.0" || len(old.Files) != 3 {
		t.Fatalf("%v %+v", err, old)
	}
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil || old.Files[h.Name].Size != h.Size { // any other member is refused there
			t.Fatal(h, err)
		}
	}
}

func TestUpgradeKeyManagement(t *testing.T) {
	s := newTestSystem(t)
	pkg := func(k byte) []byte { return signedPackage(t, "2", 5, nil, k) }
	refused := func(what, want string, k byte) {
		t.Helper()
		if _, err := s.tryInstall(t, pkg(k), installOptions{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
	}
	accepted := func(what string, k byte) {
		t.Helper()
		if out, err := s.tryInstall(t, pkg(k), installOptions{}); err != nil || !strings.Contains(out, "trusted key "+testKeyID(k)) {
			t.Errorf("%s: %v\n%s", what, err, out)
		}
	}
	// the first key added switches the check on
	if s.authenticity().Required {
		t.Fatal("required without keys")
	}
	if id, err := s.addKey(testPubPEM(2)); err != nil || id != testKeyID(2) {
		t.Fatal(id, err)
	}
	accepted("added key", 2)
	refused("another key", "does not trust", 3)
	if err := s.deleteKey(testKeyID(2)); err != nil || s.authenticity().Required {
		t.Fatal("deleting the last key:", err)
	}
	if !fileExists(filepath.Join(s.root, upgradeTrustFile)) {
		t.Error("the file must stay, or the other slot's copy survives the next upgrade")
	}

	// rotation: the image brings key 1, the operator adds 2, then 1 leaks
	s.trustImageKeys(t, 1)
	if _, err := s.addKey(upgradeKeyText(testPub(2))); err != nil {
		t.Fatal(err)
	}
	accepted("image key", 1)
	accepted("operator key", 2)
	if err := s.deleteKey(testKeyID(1)); err == nil || !strings.Contains(err.Error(), "revoke it instead") {
		t.Error("deleted an image key:", err)
	}
	if err := s.revokeKey(testKeyID(1)); err != nil {
		t.Fatal(err)
	}
	refused("revoked", "revoked", 1)
	if _, err := s.tryInstall(t, pkg(1), installOptions{Unverified: true}); err == nil {
		t.Error("the override accepts a revoked key")
	}
	if out, err := s.tryInstall(t, signedPackage(t, "2", 5, nil, 1, 2), installOptions{}); err != nil {
		t.Error("a good signature next to one by a revoked key:", err, out)
	}
	st := s.authenticity()
	if len(st.Keys) != 2 || st.Keys[0].State != "revoked" || st.Keys[0].Source != "image" || st.Keys[1].State != "trusted" {
		t.Errorf("%+v", st)
	}
	// revoking the last key closes the router
	if err := s.revokeKey(testKeyID(2)); err != nil {
		t.Fatal(err)
	}
	refused("nothing left", "revoked", 2)
	refused("nothing left", "does not trust", 3)
	// adding a key again takes the local revocation back
	if _, err := s.addKey(upgradeKeyText(testPub(1))); err != nil {
		t.Fatal(err)
	}
	accepted("trusted again", 1)

	// a revocation shipped with the image beats a key added by hand
	s.write(t, filepath.Join(s.root, imageKeysDir, "revoked"), "# leaked\n"+testKeyID(5)+" # laptop\n")
	if _, err := s.addKey(upgradeKeyText(testPub(5))); err == nil {
		t.Error("added a key the image revokes")
	}
	refused("revoked by the image", "revoked", 5)
	for _, bad := range []string{"", "zz", "../x", testKeyID(1) + "\n"} {
		if s.revokeKey(bad) == nil || s.deleteKey(bad) == nil {
			t.Errorf("key ID %q accepted", bad)
		}
	}
	for _, bad := range []string{"", "junk", string(testPrivPEM(t, 1)), testPubPEM(1) + testPubPEM(2)} {
		if _, err := s.addKey(bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
}

// Deleting or revoking a key must survive the copy of the configuration into a slot
// that still has the old key file.
func TestUpgradeTrustFollowsTheRouter(t *testing.T) {
	s := newTestSystem(t)
	store := func(root string) *upgrader { return &upgrader{root: root} }
	old := store(s.slots["/dev/sda2"]) // the slot the router comes from
	if _, err := old.addKey(upgradeKeyText(testPub(1))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.addKey(upgradeKeyText(testPub(1))); err != nil {
		t.Fatal(err)
	}
	if err := old.deleteKey(testKeyID(1)); err != nil {
		t.Fatal(err)
	}
	if err := old.revokeKey(testKeyID(2)); err != nil {
		t.Fatal(err)
	}
	s.write(t, filepath.Join(s.slots["/dev/sda2"], "etc", "shadow"), "root:x:1::\n")
	s.write(t, filepath.Join(s.root, "etc", "shadow"), "root:y:1::\n")
	s.write(t, filepath.Join(s.root, migrateMarker), "a\n")
	s.write(t, s.cmdline, "root=/dev/sda3 bgpslot=b")
	if err := s.migrate(); err != nil {
		t.Fatal(err)
	}
	if tr := s.trust(); len(tr.operator) != 0 || !tr.revoked(testKeyID(2)) {
		t.Errorf("%+v", tr)
	}
}

func TestUpgradeSignImage(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "new.upg")
	key := filepath.Join(dir, "key.pem")
	write := func(p string, b []byte) {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	build := func(built int64) {
		b := installPackage(t, "3.0", []string{featureUUIDRoot})
		m, err := readPackage(bytes.NewReader(b), nil)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		_, _ = readPackage(bytes.NewReader(b), func(n string, r io.Reader) error { files[n], _ = io.ReadAll(r); return nil })
		m.Built = built
		write(pkg, tarPackage(t, m, files))
	}
	build(5)
	write(key, testPrivPEM(t, 1))
	var out bytes.Buffer
	if err := signImage([]string{"--key", key, pkg}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), testKeyID(1)) || !strings.Contains(out.String(), "itself does not trust") {
		t.Error(out.String())
	}
	// a second key, from standard input, and the first again: one signature each
	for _, k := range []byte{2, 1} {
		if err := signImage([]string{"--key", "-", pkg}, bytes.NewReader(testPrivPEM(t, k)), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	m, sum, err := checkPackage(pkg)
	if err != nil || len(m.Signatures) != 2 {
		t.Fatal(m.Signatures, err)
	}
	if st, _ := testTrust().check(m); st != sigVerified {
		t.Error("state", st)
	}
	if b, _ := os.ReadFile(pkg + ".sha256"); string(b) != sum+"  new.upg\n" {
		t.Errorf("sha256 file %q", b)
	}
	before, _ := os.ReadFile(pkg)
	if bytes.Contains(before, testSignKey(1).Seed()) || bytes.Contains(before, []byte(base64.StdEncoding.EncodeToString(testSignKey(1).Seed()))) {
		t.Error("the private key is in the package")
	}
	// refusals leave the package alone, and never quote the key
	enc := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("SECRETSECRET")})
	for name, b := range map[string][]byte{"no PEM": []byte("SECRETSECRET"), "public key": []byte(testPubPEM(1)), "passphrase": enc} {
		err := signImage([]string{"--key", "-", pkg}, bytes.NewReader(b), io.Discard)
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after, _ := os.ReadFile(pkg); !bytes.Equal(before, after) {
		t.Error("a refused signature changed the package")
	}
	build(0)
	if err := signImage([]string{"--key", key, pkg}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "build time") {
		t.Error("signed a package that cannot be ordered:", err)
	}
	if err := signImage([]string{pkg}, nil, io.Discard); err == nil {
		t.Error("no key given")
	}

	// the keys the build puts into the image
	keys := filepath.Join(dir, "keys")
	_ = os.Mkdir(keys, 0o755)
	write(filepath.Join(keys, "README.md"), []byte("text"))
	write(filepath.Join(keys, "a.pem"), []byte(testPubPEM(1)))
	write(filepath.Join(keys, "revoked"), []byte(testKeyID(2)+"\r\n"))
	out.Reset()
	if err := checkKeyDir([]string{keys}, &out); err != nil || out.String() != "trusts upgrade key "+testKeyID(1)+"\nrevokes upgrade key "+testKeyID(2)+"\n" {
		t.Error(err, out.String())
	}
	write(filepath.Join(keys, "b.pem"), testPrivPEM(t, 3))
	if err := checkKeyDir([]string{keys}, io.Discard); err == nil {
		t.Error("a private key would go into the image")
	}
}

// The keys in vm/upgrade-keys, if any, must be readable, or no image can be built.
func TestUpgradeRepositoryKeys(t *testing.T) {
	if _, _, err := readKeyDir(filepath.Join("vm", "upgrade-keys")); err != nil {
		t.Error(err)
	}
}
