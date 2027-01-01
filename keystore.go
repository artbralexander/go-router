package main

// Named key store for the WireGuard mesh (docs/wg-mesh-design.md, section 17.4).
//
// The configuration names keys (local-identity key MESH-B, signing key SIGN-B) and never
// contains them. Keys live one per file in <config dir>/keys, mode 0600, directory 0700,
// and a key file that group or others can read is refused. Private keys never leave
// this file: the API and the CLI see public keys and fingerprints, and the key types
// print as [redacted] if anything ever logs them.
//
// File format (text, so an operator can inspect it):
//
//	bgprouter-key v1
//	kind: wireguard | ed25519 | cert
//	data: <base64>
//
// wireguard and ed25519 hold the 32-byte private key (ed25519: the seed), preshared the
// 32-byte symmetric key of a WireGuard peer; cert holds a
// root-signed site certificate (public, kept here so it is managed like the keys), issuer and
// crl the certificate of an issuer and a revocation list of the mesh.

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

const (
	keyKindWireGuard = "wireguard"
	keyKindEd25519   = "ed25519"
	keyKindCert      = "cert"
	keyKindPreshared = "preshared" // symmetric key of a WireGuard peer
	keyKindIssuer    = "issuer"    // certificate of an issuer of the mesh (wgmesh_issuer.go)
)

var keyNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// secretKey is 32 bytes of private key material. It never prints.
type secretKey [32]byte

func (secretKey) String() string       { return "[redacted]" }
func (secretKey) GoString() string     { return "[redacted]" }
func (secretKey) LogValue() slog.Value { return slog.StringValue("[redacted]") }
func (k secretKey) MarshalText() ([]byte, error) {
	return nil, errors.New("private keys are not serialised")
}

// wgPublicKey derives the X25519 public key of a WireGuard private key. The kernel
// clamps the private key; X25519 clamps internally, so the result is the same.
func wgPublicKey(priv secretKey) ([32]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(k.PublicKey().Bytes()), nil
}

// keyFingerprint is the first 8 bytes of the public key's SHA-256, base64.
func keyFingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return base64.RawStdEncoding.EncodeToString(h[:8])
}

// storedKey is a key as the API shows it.
type storedKey struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	PublicKey   string `json:"public_key,omitempty"` // base64
	Fingerprint string `json:"fingerprint,omitempty"`
	Error       string `json:"error,omitempty"`
}

type keyStore struct {
	dir string
}

// keyStoreFor returns the store next to the configuration file.
func keyStoreFor(cfgPath string) *keyStore {
	return &keyStore{dir: filepath.Join(filepath.Dir(cfgPath), "keys")}
}

func (s *keyStore) path(name string) (string, error) {
	if !keyNameRE.MatchString(name) {
		return "", fmt.Errorf("invalid key name %q", name)
	}
	return filepath.Join(s.dir, name), nil
}

// generate creates a new key. It never overwrites one: delete it first.
func (s *keyStore) generate(name, kind string) (storedKey, error) {
	var data []byte
	switch kind {
	case keyKindWireGuard:
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return storedKey{}, err
		}
		data = k.Bytes()
	case keyKindEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return storedKey{}, err
		}
		data = priv.Seed()
	default:
		return storedKey{}, fmt.Errorf("unknown key kind %q", kind)
	}
	if err := s.write(name, kind, data); err != nil {
		return storedKey{}, err
	}
	return s.info(name), nil
}

// importKey stores a key given in base64: a private key (wireguard, ed25519) or a
// certificate (cert).
func (s *keyStore) importKey(name, kind, b64 string) (storedKey, error) {
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return storedKey{}, fmt.Errorf("key data: %w", err)
	}
	switch kind {
	case keyKindWireGuard, keyKindEd25519, keyKindPreshared:
		if len(data) != 32 {
			return storedKey{}, fmt.Errorf("%s key must be 32 bytes, got %d", kind, len(data))
		}
	case keyKindCert:
		if _, _, _, err := parseCert(data); err != nil {
			return storedKey{}, err
		}
	case keyKindIssuer:
		if _, _, _, err := parseIssuerCert(data); err != nil {
			return storedKey{}, err
		}
	default:
		return storedKey{}, fmt.Errorf("unknown key kind %q", kind)
	}
	if err := s.write(name, kind, data); err != nil {
		return storedKey{}, err
	}
	return s.info(name), nil
}

func (s *keyStore) write(name, kind string, data []byte) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("key %s already exists", name)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "bgprouter-key v1\nkind: %s\ndata: %s\n", kind, base64.StdEncoding.EncodeToString(data))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(p)
	}
	return err
}

// replace writes a key in place of the one of that name, which stays when that fails.
func (s *keyStore) replace(name, kind string, data []byte) error {
	next := name + ".new"
	to, err := s.path(name)
	if err != nil {
		return err
	}
	from, err := s.path(next)
	if err != nil {
		return err
	}
	_ = os.Remove(from)
	if err := s.write(next, kind, data); err != nil {
		return err
	}
	return os.Rename(from, to)
}

func (s *keyStore) remove(name string) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("no key %s", name)
	} else {
		return err
	}
}

// read returns a key's kind and data, refusing files others can read.
func (s *keyStore) read(name string) (string, []byte, error) {
	p, err := s.path(name)
	if err != nil {
		return "", nil, err
	}
	st, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, fmt.Errorf("no key %s", name)
	}
	if err != nil {
		return "", nil, err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", nil, fmt.Errorf("key %s: file mode %v is readable by others; chmod 600 it", name, st.Mode().Perm())
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", nil, err
	}
	return parseKeyFile(name, string(b))
}

func parseKeyFile(name, text string) (string, []byte, error) {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 3 || strings.TrimSpace(lines[0]) != "bgprouter-key v1" {
		return "", nil, fmt.Errorf("key %s: not a bgprouter key file", name)
	}
	kind, ok1 := strings.CutPrefix(strings.TrimSpace(lines[1]), "kind: ")
	b64, ok2 := strings.CutPrefix(strings.TrimSpace(lines[2]), "data: ")
	data, err := base64.StdEncoding.DecodeString(b64)
	if !ok1 || !ok2 || err != nil {
		return "", nil, fmt.Errorf("key %s: malformed key file", name)
	}
	switch kind {
	case keyKindWireGuard, keyKindEd25519, keyKindPreshared:
		if len(data) != 32 {
			return "", nil, fmt.Errorf("key %s: wrong length", name)
		}
	case keyKindCert, keyKindIssuer, keyKindCRL:
	case keyKindRSA, keyKindEC: // PKI key pairs, PKCS#8 (pki.go)
		if _, err := pkiPublicInfo(data); err != nil {
			return "", nil, fmt.Errorf("key %s: malformed %s key", name, kind)
		}
	default:
		return "", nil, fmt.Errorf("key %s: unknown kind %q", name, kind)
	}
	return kind, data, nil
}

// wireguardKey loads a WireGuard private key.
func (s *keyStore) wireguardKey(name string) (secretKey, error) {
	kind, data, err := s.read(name)
	if err != nil {
		return secretKey{}, err
	}
	if kind != keyKindWireGuard {
		return secretKey{}, fmt.Errorf("key %s is a %s key, not a wireguard key", name, kind)
	}
	return secretKey(data), nil
}

// presharedKey loads a WireGuard preshared key.
func (s *keyStore) presharedKey(name string) (secretKey, error) {
	kind, data, err := s.read(name)
	if err != nil {
		return secretKey{}, err
	}
	if kind != keyKindPreshared {
		return secretKey{}, fmt.Errorf("key %s is a %s key, not a preshared key", name, kind)
	}
	return secretKey(data), nil
}

// signingKey loads an Ed25519 signing key.
func (s *keyStore) signingKey(name string) (ed25519.PrivateKey, error) {
	kind, data, err := s.read(name)
	if err != nil {
		return nil, err
	}
	if kind != keyKindEd25519 {
		return nil, fmt.Errorf("key %s is a %s key, not an ed25519 key", name, kind)
	}
	return ed25519.NewKeyFromSeed(data), nil
}

// certificate loads a stored certificate.
func (s *keyStore) certificate(name string) ([]byte, error) {
	kind, data, err := s.read(name)
	if err != nil {
		return nil, err
	}
	if kind != keyKindCert {
		return nil, fmt.Errorf("key %s is a %s key, not a certificate", name, kind)
	}
	return data, nil
}

// issuerCertificate loads the certificate of an issuer of the mesh.
func (s *keyStore) issuerCertificate(name string) ([]byte, error) {
	kind, data, err := s.read(name)
	if err != nil {
		return nil, err
	}
	if kind != keyKindIssuer {
		return nil, fmt.Errorf("key %s is a %s key, not an issuer's certificate", name, kind)
	}
	return data, nil
}

// info describes a key for the API: public part and fingerprint, never the secret.
func (s *keyStore) info(name string) storedKey {
	k := storedKey{Name: name}
	kind, data, err := s.read(name)
	if err != nil {
		k.Error = err.Error()
		return k
	}
	k.Kind = kind
	var pub []byte
	switch kind {
	case keyKindWireGuard:
		p, err := wgPublicKey(secretKey(data))
		if err != nil {
			k.Error = err.Error()
			return k
		}
		pub = p[:]
	case keyKindEd25519:
		pub = ed25519.NewKeyFromSeed(data).Public().(ed25519.PublicKey)
	case keyKindCert:
		if c, _, _, err := parseCert(data); err == nil {
			pub = c.WGKey[:]
		}
	case keyKindIssuer:
		if c, _, _, err := parseIssuerCert(data); err == nil {
			pub = c.Key[:]
		}
	case keyKindRSA, keyKindEC: // pki.go
		if p, err := pkiPublicInfo(data); err == nil {
			pub = p
		}
	}
	if pub != nil {
		k.PublicKey = base64.StdEncoding.EncodeToString(pub)
		k.Fingerprint = keyFingerprint(pub)
	}
	return k
}

// list describes every stored key, sorted by name.
func (s *keyStore) list() []storedKey {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var out []storedKey
	for _, e := range ents {
		if !e.IsDir() && keyNameRE.MatchString(e.Name()) {
			out = append(out, s.info(e.Name()))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
