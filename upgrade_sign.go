package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Upgrade packages are signed. The manifest lists every member with its size and
// SHA-256, so a signature over the manifest covers the whole package. It is an Ed25519
// signature over a plain-text form of the manifest (signedMessage), which the build
// script writes with openssl and the install lab with Python; the router checks it
// against the public keys in upgradeKeysDir, which every image carries for the key it
// was built with. The two JSON fields are unknown to routers from before signing,
// which therefore still install signed packages.

// upgradeKeysDir holds the trusted public keys, one PEM file (SubjectPublicKeyInfo)
// each. Replaced by tests.
var upgradeKeysDir = "/etc/bgprouter/upgrade-keys"

// signedMessage is what the signature covers: one line per fact, members sorted.
func (m upgradeManifest) signedMessage() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "bgprouter upgrade package\nformat %d\nproduct %s\nversion %s\n", m.Format, m.Product, m.Version)
	fs := append([]string(nil), m.Features...)
	sort.Strings(fs)
	fmt.Fprintf(&b, "features %s\n", strings.Join(fs, ","))
	names := make([]string, 0, len(m.Files))
	for n := range m.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "file %s %d %s\n", n, m.Files[n].Size, strings.ToLower(m.Files[n].SHA256))
	}
	return []byte(b.String())
}

// upgradeKeyID names a key: the first 16 hex digits of the SHA-256 of its 32 bytes.
func upgradeKeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

// trustedUpgradeKeys reads the public keys the router accepts packages from. A file
// that is not an Ed25519 public key is skipped, and named in the error.
func trustedUpgradeKeys(dir string) (map[string]ed25519.PublicKey, error) {
	keys := map[string]ed25519.PublicKey{}
	files, _ := filepath.Glob(filepath.Join(dir, "*.pem"))
	var bad []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			bad = append(bad, filepath.Base(f))
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			bad = append(bad, filepath.Base(f))
			continue
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		pub, ok := k.(ed25519.PublicKey)
		if err != nil || !ok {
			bad = append(bad, filepath.Base(f))
			continue
		}
		keys[upgradeKeyID(pub)] = pub
	}
	if len(bad) > 0 {
		return keys, fmt.Errorf("not Ed25519 public keys: %s", strings.Join(bad, ", "))
	}
	return keys, nil
}

var errUnsigned = errors.New("the package is not signed")

// checkSignature reports which trusted key signed the package.
func checkSignature(m upgradeManifest, keys map[string]ed25519.PublicKey) (string, error) {
	if m.Signature == "" {
		return "", errUnsigned
	}
	pub, ok := keys[m.Key]
	if !ok {
		return m.Key, fmt.Errorf("the package is signed with key %s, which this router does not trust (keys are in %s)", m.Key, upgradeKeysDir)
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !ed25519.Verify(pub, m.signedMessage(), sig) {
		return m.Key, errors.New("the signature does not match: the package was changed after it was signed")
	}
	return m.Key, nil
}

// authenticate is the check install makes: a valid signature by a trusted key.
func authenticate(m upgradeManifest) (string, error) {
	keys, kerr := trustedUpgradeKeys(upgradeKeysDir)
	id, err := checkSignature(m, keys)
	if errors.Is(err, errUnsigned) {
		err = fmt.Errorf("%w: only packages signed with a key in %s are installed", err, upgradeKeysDir)
	}
	if err != nil && kerr != nil {
		err = fmt.Errorf("%w (%v)", err, kerr)
	}
	return id, err
}
