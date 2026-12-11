package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// RFC 7748 section 6.1 test vectors: WireGuard public keys are X25519 public keys.
func TestKeyStoreX25519Vectors(t *testing.T) {
	for _, v := range [][2]string{
		{"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"},
		{"5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"},
	} {
		priv, _ := hex.DecodeString(v[0])
		pub, err := wgPublicKey(secretKey(priv))
		if err != nil || hex.EncodeToString(pub[:]) != v[1] {
			t.Fatalf("public key %x, %v; want %s", pub, err, v[1])
		}
	}
}

func TestKeyStoreGenerate(t *testing.T) {
	s := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	wg, err := s.generate("MESH-B", keyKindWireGuard)
	if err != nil {
		t.Fatal(err)
	}
	if wg.Kind != keyKindWireGuard || wg.PublicKey == "" || wg.Fingerprint == "" || wg.Error != "" {
		t.Fatalf("info %+v", wg)
	}
	priv, err := s.wireguardKey("MESH-B")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := wgPublicKey(priv)
	if base64.StdEncoding.EncodeToString(pub[:]) != wg.PublicKey {
		t.Fatal("stored public key does not match the private key")
	}
	if _, err := s.generate("MESH-B", keyKindWireGuard); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwrote a key: %v", err)
	}

	sg, err := s.generate("SIGN-B", keyKindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := s.signingKey("SIGN-B")
	if err != nil || base64.StdEncoding.EncodeToString(sk.Public().(ed25519.PublicKey)) != sg.PublicKey {
		t.Fatalf("signing key: %v", err)
	}
	// Kinds are not interchangeable.
	if _, err := s.signingKey("MESH-B"); err == nil {
		t.Error("wireguard key loaded as a signing key")
	}
	if _, err := s.wireguardKey("SIGN-B"); err == nil {
		t.Error("signing key loaded as a wireguard key")
	}
	if _, err := s.generate("X", "rsa"); err == nil {
		t.Error("unknown kind accepted")
	}
	for _, bad := range []string{"", "../etc/passwd", "a/b", ".hidden", strings.Repeat("a", 65)} {
		if _, err := s.generate(bad, keyKindWireGuard); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}

	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(s.dir, "MESH-B"))
		if st.Mode().Perm() != 0o600 {
			t.Errorf("key file mode %v", st.Mode().Perm())
		}
		d, _ := os.Stat(s.dir)
		if d.Mode().Perm() != 0o700 {
			t.Errorf("key dir mode %v", d.Mode().Perm())
		}
		_ = os.Chmod(filepath.Join(s.dir, "MESH-B"), 0o644)
		if _, err := s.wireguardKey("MESH-B"); err == nil || !strings.Contains(err.Error(), "readable by others") {
			t.Errorf("world-readable key loaded: %v", err)
		}
		_ = os.Chmod(filepath.Join(s.dir, "MESH-B"), 0o600)
	}

	l := s.list()
	if len(l) != 2 || l[0].Name != "MESH-B" || l[1].Name != "SIGN-B" {
		t.Fatalf("list %+v", l)
	}
	if err := s.remove("MESH-B"); err != nil {
		t.Fatal(err)
	}
	if err := s.remove("MESH-B"); err == nil {
		t.Error("removed a missing key")
	}
}

func TestKeyStoreImport(t *testing.T) {
	s := &keyStore{dir: t.TempDir()}
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	k, err := s.importKey("A", keyKindWireGuard, base64.StdEncoding.EncodeToString(priv))
	if err != nil || k.PublicKey != base64.StdEncoding.EncodeToString(mustHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")) {
		t.Fatalf("%+v %v", k, err)
	}
	cert := issueCert(testCert("10.255.0.2", [32]byte{1}, testKey(11), certRoleSpoke, "203873:100"), testKey(10))
	ci, err := s.importKey("CERT-B", keyKindCert, base64.StdEncoding.EncodeToString(cert))
	if err != nil || ci.Kind != keyKindCert {
		t.Fatalf("cert import: %+v %v", ci, err)
	}
	if got, err := s.certificate("CERT-B"); err != nil || !bytes.Equal(got, cert) {
		t.Fatalf("cert read back: %v", err)
	}
	for name, c := range map[string][2]string{
		"short":    {keyKindWireGuard, base64.StdEncoding.EncodeToString([]byte{1, 2})},
		"not b64":  {keyKindEd25519, "***"},
		"bad cert": {keyKindCert, base64.StdEncoding.EncodeToString([]byte{1, 2, 3})},
		"bad kind": {"rsa", base64.StdEncoding.EncodeToString(priv)},
	} {
		if _, err := s.importKey("I-"+strings.ReplaceAll(name, " ", ""), c[0], c[1]); err == nil {
			t.Errorf("%s: imported", name)
		}
	}
	for name, text := range map[string]string{
		"no header":  "kind: wireguard\ndata: AAAA\n",
		"bad kind":   "bgprouter-key v1\nkind: rsa\ndata: " + base64.StdEncoding.EncodeToString(priv) + "\n",
		"bad length": "bgprouter-key v1\nkind: wireguard\ndata: AAAA\n",
	} {
		if _, _, err := parseKeyFile(name, text); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// Private keys must not leak through fmt, slog or JSON.
func TestKeyStoreRedaction(t *testing.T) {
	var k secretKey
	copy(k[:], bytes.Repeat([]byte{0xab}, 32))
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "key", k)
	out := fmt.Sprintf("%v %+v %#v %s", k, k, k, k) + buf.String()
	if strings.Contains(strings.ToLower(out), "abab") || strings.Contains(out, "171") {
		t.Fatalf("key leaked: %s", out)
	}
	if _, err := json.Marshal(struct{ K secretKey }{k}); err == nil {
		t.Fatal("key marshalled to JSON")
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
