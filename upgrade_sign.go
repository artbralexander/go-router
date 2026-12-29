package main

// ============================================================================
// Signed upgrade packages. The manifest lists every member with its size and
// SHA-256, so a signature over the manifest covers the whole package. The
// signatures are Ed25519 over a plain-text form of the manifest (signedMessage)
// and sit in a manifest field that releases from before signing ignore, so
// those still install signed packages.
//
// Which keys count is decided on the router: those the running image carries
// (imageKeysDir) and those the operator added, minus the revoked ones
// (upgradeTrustFile). See docs/upgrades.md, "Signed images".
// ============================================================================

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// imageKeysDir is part of the image: *.pem are the public keys its builder
	// trusts, "revoked" lists the IDs of keys that must no longer be. It is replaced
	// with every upgrade.
	imageKeysDir = "usr/share/bgprouter/upgrade-keys"
	// imageBuiltFile holds the build time of the running image, in Unix seconds.
	imageBuiltFile = "usr/share/bgprouter/built"
	// upgradeTrustFile holds what the operator added and revoked on this router. It is
	// one file, never removed once written, so that the copy between the slots replaces
	// it as a whole and cannot bring a deleted key back.
	upgradeTrustFile = "etc/bgprouter/upgrade-trust.json"
)

// packageSignature is one signature over the manifest. A package can carry several,
// so that routers which know only the old key and those which know only the new one
// both accept it while a key is being replaced.
type packageSignature struct {
	Key string `json:"key"` // upgradeKeyID of the public key
	Sig string `json:"sig"` // base64
}

const maxSignatures = 8

var (
	upgradeKeyIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sha256HexRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	featureRE      = regexp.MustCompile(`^[a-z0-9-]+$`)
)

// signedMessage is what a signature covers: one line per fact, lists sorted. It
// refuses values that could make two manifests read the same.
func (m upgradeManifest) signedMessage() ([]byte, error) {
	bad := func(what string) ([]byte, error) { return nil, fmt.Errorf("the manifest has no valid %s", what) }
	if m.Version == "" || len(m.Version) > 200 || strings.ContainsFunc(m.Version, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return bad("version")
	}
	if m.Built <= 0 {
		return bad("build time")
	}
	fs := slices.Clone(m.Features)
	sort.Strings(fs)
	var b strings.Builder
	fmt.Fprintf(&b, "bgprouter upgrade package\nformat %d\nproduct %s\nversion %s\nbuilt %d\n", m.Format, m.Product, m.Version, m.Built)
	for _, f := range fs {
		if !featureRE.MatchString(f) {
			return bad("feature list")
		}
		fmt.Fprintf(&b, "feature %s\n", f)
	}
	if m.isPatch() {
		if err := m.Patch.valid(); err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "patch %s\nkernel %s\ntext %s\n", m.Patch.Name, m.Patch.Kernel, m.Patch.Text)
	} else if m.Patch != nil {
		return bad("product")
	}
	names := slices.Clone(m.members())
	sort.Strings(names)
	if len(m.Files) != len(names) {
		return bad("file list")
	}
	for _, n := range names {
		f, ok := m.Files[n]
		if !ok || f.Size < 0 || !sha256HexRE.MatchString(f.SHA256) {
			return bad("entry for " + n)
		}
		fmt.Fprintf(&b, "file %s %d %s\n", n, f.Size, f.SHA256)
	}
	return []byte(b.String()), nil
}

// upgradeKeyID names a key: the first 16 hex digits of the SHA-256 of its 32 bytes.
func upgradeKeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

// parseUpgradeKey reads a public key: a PEM file, or only the base64 text inside it,
// which fits on a command line.
func parseUpgradeKey(text string) (ed25519.PublicKey, error) {
	errKey := errors.New("not an Ed25519 public key (the base64 line of the PEM file, starting MCowBQYDK2VwAyEA)")
	var der []byte
	if blk, rest := pem.Decode([]byte(text)); blk != nil {
		if blk.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
			return nil, errKey
		}
		der = blk.Bytes
	} else if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text)); err == nil {
		der = b
	}
	k, err := x509.ParsePKIXPublicKey(der)
	pub, ok := k.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errKey
	}
	return pub, nil
}

func upgradeKeyText(pub ed25519.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub) // cannot fail for this key type
	return base64.StdEncoding.EncodeToString(der)
}

// ---------------------------------------------------------------- trust

// upgradeTrust is what this router accepts.
type upgradeTrust struct {
	image, operator map[string]ed25519.PublicKey
	imageRevoked    []string
	localRevoked    []string
	// problem is set when keys or revocations exist but could not be read. The router
	// then still enforces: damage must not switch the check off.
	problem error
	damaged bool // the operator's file is the one that could not be read
}

// enforce reports whether packages need a trusted signature: from the moment the
// router knows any key. A key that was revoked counts too, so that revoking the last
// one closes the router instead of opening it.
func (t upgradeTrust) enforce() bool {
	return len(t.image)+len(t.operator)+len(t.imageRevoked)+len(t.localRevoked) > 0 || t.problem != nil
}

func (t upgradeTrust) revoked(id string) bool {
	return slices.Contains(t.imageRevoked, id) || slices.Contains(t.localRevoked, id)
}

func (t upgradeTrust) key(id string) (pub ed25519.PublicKey, source string) {
	if k, ok := t.image[id]; ok {
		return k, "image"
	}
	return t.operator[id], "operator"
}

// readKeyDir reads the keys an image carries.
func readKeyDir(dir string) (keys map[string]ed25519.PublicKey, revoked []string, err error) {
	keys = map[string]ed25519.PublicKey{}
	es, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return keys, nil, nil
	}
	if err != nil {
		return keys, nil, err
	}
	var errs []error
	for _, e := range es {
		name := e.Name()
		if name != "revoked" && !strings.HasSuffix(name, ".pem") {
			continue // a README, say
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if name == "revoked" {
			for _, l := range strings.Split(string(b), "\n") {
				l, _, _ = strings.Cut(l, "#")
				if l = strings.TrimSpace(l); l == "" {
					continue
				}
				if !upgradeKeyIDRE.MatchString(l) {
					errs = append(errs, fmt.Errorf("%s: %q is not a key ID", name, l))
					continue
				}
				revoked = append(revoked, l)
			}
			continue
		}
		pub, err := parseUpgradeKey(string(b))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		keys[upgradeKeyID(pub)] = pub
	}
	return keys, revoked, errors.Join(errs...)
}

// operatorTrust is the content of upgradeTrustFile.
type operatorTrust struct {
	Keys    []string `json:"keys"`
	Revoked []string `json:"revoked"`
}

func parseOperatorTrust(b []byte) (o operatorTrust, keys map[string]ed25519.PublicKey, err error) {
	keys = map[string]ed25519.PublicKey{}
	if err := json.Unmarshal(b, &o); err != nil {
		return o, keys, err
	}
	for _, t := range o.Keys {
		pub, err := parseUpgradeKey(t)
		if err != nil {
			return o, keys, err
		}
		keys[upgradeKeyID(pub)] = pub
	}
	for _, id := range o.Revoked {
		if !upgradeKeyIDRE.MatchString(id) {
			return o, keys, fmt.Errorf("%q is not a key ID", id)
		}
	}
	return o, keys, nil
}

func (u *upgrader) trust() upgradeTrust {
	var t upgradeTrust
	var err error
	t.image, t.imageRevoked, err = readKeyDir(filepath.Join(u.root, imageKeysDir))
	if err != nil {
		t.problem = fmt.Errorf("/%s: %w", imageKeysDir, err)
	}
	b, err := os.ReadFile(filepath.Join(u.root, upgradeTrustFile))
	if os.IsNotExist(err) {
		return t
	}
	var o operatorTrust
	if err == nil {
		o, t.operator, err = parseOperatorTrust(b)
	}
	if err != nil {
		t.operator, t.damaged = nil, true
		t.problem = errors.Join(t.problem, fmt.Errorf("/%s: %w", upgradeTrustFile, err))
	}
	t.localRevoked = o.Revoked
	return t
}

// changeTrust edits the operator's file. A damaged file is not overwritten: it may
// hold a revocation.
func (u *upgrader) changeTrust(edit func(t upgradeTrust, keys map[string]ed25519.PublicKey, revoked []string) ([]string, error)) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	t := u.trust()
	file := filepath.Join(u.root, upgradeTrustFile)
	if t.damaged {
		return fmt.Errorf("the key store is damaged, repair or delete the file from the Linux shell: %w", t.problem)
	}
	keys := map[string]ed25519.PublicKey{}
	for id, k := range t.operator {
		keys[id] = k
	}
	revoked, err := edit(t, keys, slices.Clone(t.localRevoked))
	if err != nil {
		return err
	}
	o := operatorTrust{Keys: []string{}, Revoked: append([]string{}, revoked...)}
	for _, id := range sortedKeys(keys) {
		o.Keys = append(o.Keys, upgradeKeyText(keys[id]))
	}
	b, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	return writeFileSync(file, append(b, '\n'))
}

// addKey trusts a key. It takes back a revocation made on this router, but not one
// that came with the image.
func (u *upgrader) addKey(text string) (id string, err error) {
	pub, err := parseUpgradeKey(text)
	if err != nil {
		return "", err
	}
	id = upgradeKeyID(pub)
	return id, u.changeTrust(func(t upgradeTrust, keys map[string]ed25519.PublicKey, revoked []string) ([]string, error) {
		if slices.Contains(t.imageRevoked, id) {
			return nil, fmt.Errorf("key %s is revoked by the running image", id)
		}
		if _, ok := t.image[id]; !ok {
			keys[id] = pub
		}
		return slices.DeleteFunc(revoked, func(r string) bool { return r == id }), nil
	})
}

// revokeKey refuses a key from now on, wherever it comes from, later images included.
func (u *upgrader) revokeKey(id string) error {
	if !upgradeKeyIDRE.MatchString(id) {
		return fmt.Errorf("%q is not a key ID (16 hexadecimal digits, see \"show software authenticity\")", id)
	}
	return u.changeTrust(func(_ upgradeTrust, keys map[string]ed25519.PublicKey, revoked []string) ([]string, error) {
		delete(keys, id)
		if !slices.Contains(revoked, id) {
			revoked = append(revoked, id)
		}
		return revoked, nil
	})
}

// deleteKey forgets a key added on this router.
func (u *upgrader) deleteKey(id string) error {
	return u.changeTrust(func(t upgradeTrust, keys map[string]ed25519.PublicKey, revoked []string) ([]string, error) {
		if _, ok := keys[id]; !ok {
			if _, ok := t.image[id]; ok {
				return nil, fmt.Errorf("key %s is part of the running image; revoke it instead", id)
			}
			return nil, fmt.Errorf("no key %s was added on this router", id)
		}
		delete(keys, id)
		return revoked, nil
	})
}

// ---------------------------------------------------------------- checking

type sigState int

const (
	sigNone     sigState = iota // unsigned
	sigUnknown                  // signed, by keys this router does not know
	sigRevoked                  // signed with a revoked key
	sigInvalid                  // a signature by a known key that does not match
	sigVerified                 // signed by a trusted key
)

// check reports what the signatures of a manifest are worth here, and the key that
// decided it. One good signature is enough.
func (t upgradeTrust) check(m upgradeManifest) (sigState, string) {
	state, key := sigNone, ""
	msg, err := m.signedMessage()
	for i, s := range m.Signatures {
		if i == maxSignatures {
			break
		}
		got := sigUnknown
		if pub, _ := t.key(s.Key); t.revoked(s.Key) {
			got = sigRevoked
		} else if pub != nil {
			got = sigInvalid
			if sig, e := base64.StdEncoding.DecodeString(s.Sig); e == nil && err == nil && ed25519.Verify(pub, msg, sig) {
				got = sigVerified
			}
		}
		if got > state {
			state, key = got, s.Key
		}
	}
	return state, printable(key)
}

// printable keeps text from an unverified package from controlling the terminal.
func printable(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
}

// installOptions are the operator's explicit overrides.
type installOptions struct {
	Unverified bool // accept a package without a signature, or by an unknown key
	Older      bool // accept a signed package older than the running image
}

func (u *upgrader) runningBuilt() int64 {
	n, _ := strconv.ParseInt(readTrimmed(filepath.Join(u.root, imageBuiltFile)), 10, 64)
	return n
}

func builtText(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC") }

// admit decides whether a package may be installed, and says what it found. The
// caller has read the package and checked its members against the manifest.
func (u *upgrader) admit(m upgradeManifest, opt installOptions, out io.Writer) error {
	t := u.trust()
	state, key := t.check(m)
	built := u.runningBuilt()
	older := m.Built > 0 && built > 0 && m.Built < built && !m.isPatch() // a patch is tied to its kernel instead
	what := ""
	switch state {
	case sigVerified:
		_, source := t.key(key)
		fmt.Fprintf(out, "Signed with trusted key %s (%s)\n", key, source)
		if older && !opt.Older {
			return fmt.Errorf("this image was built %s, before the running one (%s): to go back on purpose, use \"install SOURCE older\"",
				builtText(m.Built), builtText(built))
		}
		if older {
			slog.Warn("installing an image older than the running one, as told", "version", m.Version, "built", builtText(m.Built))
		}
		return nil
	case sigInvalid:
		return fmt.Errorf("the signature by key %s does not match: the image was changed after it was signed", key)
	case sigRevoked:
		return fmt.Errorf("the image is signed with key %s, which is revoked", key)
	case sigUnknown:
		what = fmt.Sprintf("the image is signed with key %s, which this router does not trust", key)
	default:
		what = "the image is not signed"
	}
	if older {
		fmt.Fprintf(out, "NOTE: the image says it was built %s, before the running one (%s)\n", builtText(m.Built), builtText(built))
	}
	if !t.enforce() {
		fmt.Fprintf(out, "NOTE: %s. This router trusts no upgrade key, so nobody has checked who made it.\n", what)
		return nil
	}
	if !opt.Unverified {
		err := fmt.Errorf("%s: if you are sure where it comes from, use \"install SOURCE unverified\"", what)
		if t.problem != nil {
			err = fmt.Errorf("%w (some keys could not be read: %v)", err, strings.ReplaceAll(t.problem.Error(), "\n", "; "))
		}
		return err
	}
	slog.Warn("installing an image without a trusted signature, as told", "version", printable(m.Version), "reason", what)
	fmt.Fprintf(out, "WARNING: %s; installing it anyway\n", what)
	return nil
}

// AuthenticityStatus is "show software authenticity".
type AuthenticityStatus struct {
	Required bool           `json:"required"` // install demands a trusted signature
	Built    int64          `json:"built,omitempty"`
	Keys     []AuthenticKey `json:"keys"`
	Problem  string         `json:"problem,omitempty"`
}

type AuthenticKey struct {
	ID     string `json:"id"`
	Source string `json:"source"` // image, operator
	State  string `json:"state"`  // trusted, revoked
	Key    string `json:"key,omitempty"`
}

func (u *upgrader) authenticity() AuthenticityStatus {
	t := u.trust()
	s := AuthenticityStatus{Required: t.enforce(), Built: u.runningBuilt(), Keys: []AuthenticKey{}}
	if t.problem != nil {
		s.Problem = strings.ReplaceAll(t.problem.Error(), "\n", "; ")
	}
	seen := map[string]bool{}
	add := func(id, source string, pub ed25519.PublicKey) {
		if seen[id] {
			return
		}
		seen[id] = true
		k := AuthenticKey{ID: id, Source: source, State: "trusted"}
		if t.revoked(id) {
			k.State = "revoked"
		}
		if pub != nil {
			k.Key = upgradeKeyText(pub)
		}
		s.Keys = append(s.Keys, k)
	}
	for _, id := range sortedKeys(t.image) {
		add(id, "image", t.image[id])
	}
	for _, id := range sortedKeys(t.operator) {
		add(id, "operator", t.operator[id])
	}
	for _, id := range t.imageRevoked {
		add(id, "image", nil)
	}
	for _, id := range t.localRevoked {
		add(id, "operator", nil)
	}
	return s
}

// ---------------------------------------------------------------- the build side

// checkKeyDir is "bgprouter system check-keys DIR", for vm/mkimage.sh: a build must
// not ship keys the router cannot read, nor a private one.
func checkKeyDir(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: bgprouter system check-keys DIR")
	}
	keys, revoked, err := readKeyDir(args[0])
	if err != nil {
		return err
	}
	for _, id := range sortedKeys(keys) {
		if !slices.Contains(revoked, id) {
			fmt.Fprintf(out, "trusts upgrade key %s\n", id)
		}
	}
	for _, id := range revoked {
		fmt.Fprintf(out, "revokes upgrade key %s\n", id)
	}
	return nil
}

// readSigningKey reads a PKCS #8 private key in PEM. Its errors never quote the input.
func readSigningKey(r io.Reader) (ed25519.PrivateKey, error) {
	b, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return nil, errors.New("cannot read the signing key")
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("the signing key is not a PEM file")
	}
	if blk.Type == "ENCRYPTED PRIVATE KEY" {
		return nil, errors.New("the signing key has a passphrase: use vm/sign.sh, or \"openssl pkey -in KEY | bgprouter system sign-image --key - FILE\"")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	priv, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("the signing key is not an Ed25519 private key (openssl genpkey -algorithm ed25519)")
	}
	return priv, nil
}

// signImage is "bgprouter system sign-image --key KEYFILE|- PACKAGE". It runs where the
// private key is, never on a router or in the build container.
func signImage(args []string, stdin io.Reader, out io.Writer) error {
	usage := errors.New("usage: bgprouter system sign-image --key KEYFILE|- PACKAGE")
	fs := flag.NewFlagSet("sign-image", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyFile := fs.String("key", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 1 || *keyFile == "" {
		return usage
	}
	if *keyFile != "-" {
		f, err := os.Open(*keyFile)
		if err != nil {
			return err
		}
		defer f.Close()
		stdin = f
	}
	priv, err := readSigningKey(stdin)
	if err != nil {
		return err
	}
	pkg := fs.Arg(0)
	m, _, err := checkPackage(pkg)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	id := upgradeKeyID(pub)
	msg, err := m.signedMessage()
	if err != nil {
		return fmt.Errorf("cannot sign this package: %w", err)
	}
	m.Signatures = slices.DeleteFunc(m.Signatures, func(s packageSignature) bool { return s.Key == id })
	if len(m.Signatures) >= maxSignatures {
		return fmt.Errorf("the package has %d signatures already", len(m.Signatures))
	}
	m.Signatures = append(m.Signatures, packageSignature{id, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))})
	var carried, revoked []string
	if !m.isPatch() {
		if carried, revoked, err = packageKeys(pkg); err != nil {
			return err
		}
	}
	if err := replaceManifest(pkg, m); err != nil {
		return err
	}
	again, sum, err := checkPackage(pkg)
	if err != nil {
		return err
	}
	if st, _ := (upgradeTrust{image: map[string]ed25519.PublicKey{id: pub}}).check(again); st != sigVerified {
		return errors.New("the signature could not be verified after writing it")
	}
	if err := os.WriteFile(pkg+".sha256", []byte(sum+"  "+filepath.Base(pkg)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed %s, version %s, built %s\nKey %s\nSHA-256 %s\n", filepath.Base(pkg), m.Version, builtText(m.Built), id, sum)
	if m.isPatch() {
		return nil
	}
	if !slices.Contains(carried, id) || slices.Contains(revoked, id) {
		fmt.Fprintf(out, "NOTE: this image itself does not trust key %s: a router that runs it will not take\n"+
			"      the next image signed with it. Expected only for the last image signed with an old key.\n", id)
	}
	return nil
}

// packageKeys lists the IDs of the keys the root file system in a package carries.
func packageKeys(pkg string) (ids, revoked []string, err error) {
	dir, err := os.MkdirTemp("", "upgrade-keys")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	f, err := os.Open(pkg)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	_, err = readPackage(f, func(member string, r io.Reader) error {
		if member != "rootfs.tar.gz" {
			return nil
		}
		z, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		for tr := tar.NewReader(z); ; {
			h, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			p := path.Clean("/" + h.Name)
			if h.Typeflag != tar.TypeReg || path.Dir(p) != "/"+imageKeysDir {
				continue
			}
			b, err := io.ReadAll(io.LimitReader(tr, 64<<10))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(p)), b, 0o600); err != nil {
				return err
			}
		}
	})
	if err != nil {
		return nil, nil, err
	}
	keys, revoked, err := readKeyDir(dir)
	return sortedKeys(keys), revoked, err
}

// replaceManifest rewrites a package with another manifest and the same members.
func replaceManifest(pkg string, m upgradeManifest) error {
	mj, err := json.Marshal(m)
	if err != nil {
		return err
	}
	in, err := os.Open(pkg)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := pkg + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // gone already when all went well
	err = func() error {
		r, w := tar.NewReader(in), tar.NewWriter(f)
		for {
			h, err := r.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			var body io.Reader = r
			if h.Name == "manifest.json" {
				h.Size, body = int64(len(mj)), strings.NewReader(string(mj))
			}
			if err := w.WriteHeader(&tar.Header{Name: h.Name, Mode: 0o644, Size: h.Size}); err != nil {
				return err
			}
			if _, err := io.Copy(w, body); err != nil {
				return err
			}
		}
		if err := w.Close(); err != nil {
			return err
		}
		return f.Sync()
	}()
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	_ = in.Close() // Windows does not rename over an open file
	return os.Rename(tmp, pkg)
}
