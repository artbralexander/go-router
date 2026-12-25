package main

// PKI: trustpoints, certificates and the RSA and EC keys behind them.
//
// A trustpoint names a key pair in the key store (keystore.go, never in the
// configuration) and holds certificates in the configuration, as IOS does with
// "crypto pki certificate chain": the router's own certificate and the CA
// certificates that vouch for it or for a peer. Certificates are public, so they
// stay readable in show running-config; private keys never leave the key store.
//
// Enrollment:
//   - selfsigned: "crypto pki enroll NAME" signs a certificate with the trustpoint's
//     own key. It is a CA certificate, so the trustpoint can also be a local CA.
//   - trustpoint ISSUER: the certificate is issued by another trustpoint's key (a
//     local CA); the issuer's certificate becomes this trustpoint's CA certificate.
//   - terminal (default): "crypto pki enroll NAME" prints a PKCS#10 request; the
//     signed certificate and the CA certificates come back with "crypto pki import".
//
// Users: "ip http secure-trustpoint NAME" (web UI), "logging host ... transport tls
// trustpoint NAME" (server verified by the CA certificates, the router's certificate
// presented as a client certificate). Expired certificates are refused where they
// are imported and where they would be used; validation of the configuration does
// not look at the clock, so that an expired certificate never stops a boot.
//
// Only standard library crypto is used: crypto/x509, crypto/rsa, crypto/ecdsa.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	keyKindRSA = "rsa" // PKCS#8 DER of an RSA private key
	keyKindEC  = "ec"  // PKCS#8 DER of an ECDSA private key (P-256 or P-384)

	pkiDefaultValidity = 365 // days of a self-signed or locally issued certificate
	pkiExpiryWarnDays  = 30
)

// PKIConfig is "crypto pki ...".
type PKIConfig struct {
	TrustPoints []TrustPoint `json:"trustpoints,omitempty"`
}

// TrustPoint is "crypto pki trustpoint NAME" and its "crypto pki certificate chain".
type TrustPoint struct {
	Name string `json:"name"`
	// Enrollment is "terminal" (default, ""), "selfsigned", "trustpoint" (Issuer signs) or
	// "acme" (acme_run.go).
	Enrollment      string   `json:"enrollment,omitempty"`
	Issuer          string   `json:"issuer,omitempty"`
	SubjectName     string   `json:"subject_name,omitempty"`      // CN=...,O=...
	SubjectAltNames []string `json:"subject_alt_names,omitempty"` // DNS names and IP addresses
	ValidityDays    int      `json:"validity_days,omitempty"`     // 0: 365
	KeyPair         string   `json:"key_pair,omitempty"`          // key store label; "" means the trustpoint name
	KeyType         string   `json:"key_type,omitempty"`          // rsa (default) or ec, for a key enroll generates
	KeySize         int      `json:"key_size,omitempty"`          // rsa 2048/3072/4096, ec 256/384
	// Certificate is the router's certificate, CACertificates the chain above it or the
	// CAs that verify peers (base64 DER, rendered in hex as on IOS).
	Certificate    string   `json:"certificate,omitempty"`
	CACertificates []string `json:"ca_certificates,omitempty"`
	// Revocation of the certificates of peers (pki_revoke.go): crl, ocsp, none, in the
	// order they are tried. Empty: not checked.
	Revocation []string `json:"revocation_check,omitempty"`
	CRLURL     string   `json:"crl_url,omitempty"`  // instead of those in the certificates
	OCSPURL    string   `json:"ocsp_url,omitempty"` // likewise
	// ACME: the server and account, when the router renews by itself (percent of the
	// certificate's lifetime, 0: never) and how it reaches the server.
	ACME        *ACMEConfig `json:"acme,omitempty"`
	AutoEnroll  int         `json:"auto_enroll,omitempty"`
	VRF         string      `json:"vrf,omitempty"` // to reach the server, and to fetch CRLs and OCSP answers in
	SourceIface string      `json:"source_interface,omitempty"`
}

func (tp TrustPoint) keyLabel() string {
	if tp.KeyPair != "" {
		return tp.KeyPair
	}
	return tp.Name
}

func (tp TrustPoint) keyKind() string {
	if tp.KeyType == "" {
		return keyKindRSA
	}
	return tp.KeyType
}

func (tp TrustPoint) keyBits() int {
	switch {
	case tp.KeySize != 0:
		return tp.KeySize
	case tp.keyKind() == keyKindEC:
		return 256
	}
	return 2048
}

func (tp TrustPoint) validity() int {
	if tp.ValidityDays != 0 {
		return tp.ValidityDays
	}
	return pkiDefaultValidity
}

func (c *Config) trustPoint(name string) *TrustPoint {
	if c == nil || c.PKI == nil {
		return nil
	}
	for i := range c.PKI.TrustPoints {
		if c.PKI.TrustPoints[i].Name == name {
			return &c.PKI.TrustPoints[i]
		}
	}
	return nil
}

var subjectKeys = map[string]bool{"CN": true, "O": true, "OU": true, "L": true, "ST": true, "C": true, "SERIALNUMBER": true}

// parseSubject reads "CN=name,O=org,OU=unit,L=city,ST=state,C=country".
func parseSubject(s string) (pkix.Name, error) {
	var n pkix.Name
	if strings.ContainsAny(s, "\\\"+;") {
		return n, fmt.Errorf("subject-name %q: escapes, quotes and multi-valued names are not supported", s)
	}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		k = strings.ToUpper(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if !ok || !subjectKeys[k] || v == "" || len(v) > 64 {
			return n, fmt.Errorf("subject-name %q: expected KEY=VALUE pairs with CN, O, OU, L, ST, C or SERIALNUMBER", s)
		}
		switch k {
		case "CN":
			n.CommonName = v
		case "O":
			n.Organization = append(n.Organization, v)
		case "OU":
			n.OrganizationalUnit = append(n.OrganizationalUnit, v)
		case "L":
			n.Locality = append(n.Locality, v)
		case "ST":
			n.Province = append(n.Province, v)
		case "C":
			if len(v) != 2 {
				return n, fmt.Errorf("subject-name %q: C is a two-letter country code", s)
			}
			n.Country = append(n.Country, v)
		case "SERIALNUMBER":
			n.SerialNumber = v
		}
	}
	return n, nil
}

var sanDNSRE = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$`)

func validSAN(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return len(s) <= 253 && sanDNSRE.MatchString(s)
}

// derCert decodes one base64 DER certificate of the model.
func derCert(b64 string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	return c, nil
}

// certs parses the trustpoint's certificates.
func (tp TrustPoint) certs() (leaf *x509.Certificate, cas []*x509.Certificate, err error) {
	if tp.Certificate != "" {
		if leaf, err = derCert(tp.Certificate); err != nil {
			return nil, nil, err
		}
	}
	for _, s := range tp.CACertificates {
		c, err := derCert(s)
		if err != nil {
			return nil, nil, fmt.Errorf("ca %w", err)
		}
		cas = append(cas, c)
	}
	return leaf, cas, nil
}

// chainError says why leaf does not chain to cas (nil when there are no CAs or when it
// does). The clock is not consulted.
func chainError(leaf *x509.Certificate, cas []*x509.Certificate) error {
	if leaf == nil || len(cas) == 0 {
		return nil
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	nroots := 0
	for _, c := range cas {
		if bytes.Equal(c.RawIssuer, c.RawSubject) {
			roots.AddCert(c)
			nroots++
		} else {
			inter.AddCert(c)
		}
	}
	if nroots == 0 {
		// only intermediates: the topmost one is trusted as given
		for _, c := range cas {
			roots.AddCert(c)
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: leaf.NotBefore.Add(time.Second),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return fmt.Errorf("the certificate does not chain to the CA certificates: %v", err)
	}
	return nil
}

var tpNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// validatePKI checks the trustpoints and every reference to one.
func validatePKI(c *Config) error {
	seen := map[string]bool{}
	if c.PKI != nil {
		for _, tp := range c.PKI.TrustPoints {
			if !tpNameRE.MatchString(tp.Name) {
				return fmt.Errorf("crypto pki trustpoint %q: invalid name", tp.Name)
			}
			if seen[tp.Name] {
				return fmt.Errorf("crypto pki trustpoint %s: defined twice", tp.Name)
			}
			seen[tp.Name] = true
		}
		for _, tp := range c.PKI.TrustPoints {
			if err := validateTrustPoint(c, tp); err != nil {
				return fmt.Errorf("crypto pki trustpoint %s: %w", tp.Name, err)
			}
		}
	}
	if c.Web != nil && c.Web.TrustPoint != "" && !seen[c.Web.TrustPoint] {
		return fmt.Errorf("ip http secure-trustpoint %s: no such trustpoint", c.Web.TrustPoint)
	}
	if c.System != nil && c.System.Logging != nil {
		for _, h := range c.System.Logging.Hosts {
			if h.TrustPoint == "" {
				continue
			}
			if h.Transport != "tls" || h.CAFile != "" {
				return fmt.Errorf("logging host %s: trustpoint needs transport tls and no ca-file", h.Host)
			}
			if !seen[h.TrustPoint] {
				return fmt.Errorf("logging host %s: no trustpoint %s", h.Host, h.TrustPoint)
			}
		}
	}
	return nil
}

func validateTrustPoint(c *Config, tp TrustPoint) error {
	switch tp.Enrollment {
	case "", "terminal", "selfsigned":
		if tp.Issuer != "" {
			return fmt.Errorf("an issuer needs enrollment trustpoint")
		}
	case "trustpoint":
		if tp.Issuer == tp.Name {
			return fmt.Errorf("enrollment trustpoint: a trustpoint cannot issue its own certificate (use selfsigned)")
		}
		iss := c.trustPoint(tp.Issuer)
		if iss == nil {
			return fmt.Errorf("enrollment trustpoint %s: no such trustpoint", tp.Issuer)
		}
		if iss.Enrollment == "trustpoint" || iss.Enrollment == "acme" {
			return fmt.Errorf("enrollment trustpoint %s: the issuer must be selfsigned or terminal", tp.Issuer)
		}
	case "acme":
		if tp.Issuer != "" {
			return fmt.Errorf("an issuer needs enrollment trustpoint")
		}
	default:
		return fmt.Errorf("enrollment must be terminal, selfsigned, trustpoint NAME or acme")
	}
	if err := validateACME(c, tp); err != nil {
		return err
	}
	if tp.SubjectName != "" {
		if _, err := parseSubject(tp.SubjectName); err != nil {
			return err
		}
	}
	if err := tp.validateRevocation(); err != nil {
		return err
	}
	for _, s := range tp.SubjectAltNames {
		if !validSAN(s) {
			return fmt.Errorf("subject-alt-name %q: expected a DNS name or an IP address", s)
		}
	}
	if tp.ValidityDays < 0 || tp.ValidityDays > 36500 {
		return fmt.Errorf("validity is 1-36500 days")
	}
	if tp.KeyPair != "" && !keyNameRE.MatchString(tp.KeyPair) {
		return fmt.Errorf("key pair %q: invalid label", tp.KeyPair)
	}
	switch tp.KeyType {
	case "", keyKindRSA:
		if tp.KeySize != 0 && tp.KeySize != 2048 && tp.KeySize != 3072 && tp.KeySize != 4096 {
			return fmt.Errorf("rsakeypair: modulus is 2048, 3072 or 4096")
		}
	case keyKindEC:
		if tp.KeySize != 0 && tp.KeySize != 256 && tp.KeySize != 384 {
			return fmt.Errorf("eckeypair: key size is 256 or 384")
		}
	default:
		return fmt.Errorf("key type must be rsa or ec")
	}
	leaf, cas, err := tp.certs()
	if err != nil {
		return err
	}
	return chainError(leaf, cas)
}

// ---- keys

// generatePKIKey creates an RSA or EC key pair in the store. It never overwrites one.
func (s *keyStore) generatePKIKey(name, kind string, bits int) (storedKey, error) {
	var key crypto.Signer
	var err error
	switch {
	case kind == keyKindRSA && (bits == 2048 || bits == 3072 || bits == 4096):
		key, err = rsa.GenerateKey(rand.Reader, bits)
	case kind == keyKindEC && bits == 256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case kind == keyKindEC && bits == 384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		return storedKey{}, fmt.Errorf("key: rsa takes 2048, 3072 or 4096 bits, ec 256 or 384")
	}
	if err != nil {
		return storedKey{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return storedKey{}, err
	}
	if err := s.write(name, kind, der); err != nil {
		return storedKey{}, err
	}
	return s.info(name), nil
}

// importPKIKey stores a PEM private key (PKCS#8, PKCS#1 RSA or SEC 1 EC). Encrypted
// keys are refused: decrypt them first.
func (s *keyStore) importPKIKey(name string, data []byte) (storedKey, error) {
	key, err := parsePEMKey(data)
	if err != nil {
		return storedKey{}, err
	}
	kind := keyKindRSA
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		kind = keyKindEC
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return storedKey{}, err
	}
	if err := s.write(name, kind, der); err != nil {
		return storedKey{}, err
	}
	return s.info(name), nil
}

var errNoPEMKey = errors.New("no PEM private key found")

func parsePEMKey(data []byte) (crypto.Signer, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, errNoPEMKey
		}
		if b.Headers["Proc-Type"] != "" || b.Type == "ENCRYPTED PRIVATE KEY" {
			return nil, errors.New("encrypted private keys are not supported: decrypt the key first")
		}
		var k any
		var err error
		switch b.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		return checkPKIKey(k)
	}
}

func checkPKIKey(k any) (crypto.Signer, error) {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA keys shorter than 2048 bits are refused")
		}
		return k, nil
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, fmt.Errorf("EC keys must be on P-256 or P-384")
		}
		return k, nil
	}
	return nil, fmt.Errorf("only RSA and EC keys are supported")
}

// pkiSigner loads an RSA or EC private key.
func (s *keyStore) pkiSigner(name string) (crypto.Signer, error) {
	kind, data, err := s.read(name)
	if err != nil {
		return nil, err
	}
	if kind != keyKindRSA && kind != keyKindEC {
		return nil, fmt.Errorf("key %s is a %s key, not an rsa or ec key", name, kind)
	}
	k, err := x509.ParsePKCS8PrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", name, err)
	}
	return checkPKIKey(k)
}

// pkiKeyDesc describes a public key: "RSA 2048" or "EC P-256".
func pkiKeyDesc(pub any) string {
	switch p := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", p.N.BitLen())
	case *ecdsa.PublicKey:
		return "EC " + p.Curve.Params().Name
	}
	return "unknown"
}

// pkiPublicInfo is the key store's view of an RSA or EC key: the public key (DER,
// SubjectPublicKeyInfo) for the fingerprint.
func pkiPublicInfo(data []byte) ([]byte, error) {
	k, err := x509.ParsePKCS8PrivateKey(data)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return x509.MarshalPKIXPublicKey(s.Public())
}

func samePublicKey(a, b crypto.PublicKey) bool {
	e, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && e.Equal(b)
}

// ---- issuing

func (tp TrustPoint) template(now time.Time) (*x509.Certificate, error) {
	subj := pkix.Name{CommonName: tp.Name}
	if tp.SubjectName != "" {
		var err error
		if subj, err = parseSubject(tp.SubjectName); err != nil {
			return nil, err
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial.Add(serial, big.NewInt(1)), Subject: subj,
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(time.Duration(tp.validity()) * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	for _, s := range tp.SubjectAltNames {
		if a, err := netip.ParseAddr(s); err == nil {
			t.IPAddresses = append(t.IPAddresses, net.IP(a.AsSlice()))
		} else {
			t.DNSNames = append(t.DNSNames, s)
		}
	}
	return t, nil
}

// selfSign makes a self-signed CA certificate for tp with key.
func selfSign(tp TrustPoint, key crypto.Signer, now time.Time) ([]byte, error) {
	t, err := tp.template(now)
	if err != nil {
		return nil, err
	}
	t.IsCA, t.BasicConstraintsValid = true, true
	t.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	return x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
}

// issueCert signs a certificate for tp's public key with a local CA.
func pkiIssueCert(tp TrustPoint, pub crypto.PublicKey, ca *x509.Certificate, caKey crypto.Signer, now time.Time) ([]byte, error) {
	if !ca.IsCA {
		return nil, fmt.Errorf("the issuer's certificate is not a CA certificate")
	}
	if err := certTimeError(ca, now); err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	if !samePublicKey(ca.PublicKey, caKey.Public()) {
		return nil, fmt.Errorf("the issuer's key pair does not match its certificate")
	}
	t, err := tp.template(now)
	if err != nil {
		return nil, err
	}
	t.BasicConstraintsValid = true
	if t.NotAfter.After(ca.NotAfter) {
		t.NotAfter = ca.NotAfter
	}
	return x509.CreateCertificate(rand.Reader, t, ca, pub, caKey)
}

// certRequest makes a PKCS#10 request for tp, PEM encoded.
func certRequest(tp TrustPoint, key crypto.Signer) ([]byte, error) {
	t, err := tp.template(time.Now())
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: t.Subject,
		DNSNames: t.DNSNames, IPAddresses: t.IPAddresses}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// certTimeError refuses a certificate outside its validity period.
func certTimeError(c *x509.Certificate, now time.Time) error {
	switch {
	case now.After(c.NotAfter):
		return fmt.Errorf("certificate %q expired on %s", c.Subject.String(), c.NotAfter.UTC().Format(time.RFC3339))
	case now.Before(c.NotBefore):
		return fmt.Errorf("certificate %q is not valid before %s (check the clock)", c.Subject.String(), c.NotBefore.UTC().Format(time.RFC3339))
	}
	return nil
}

// pemCerts reads every CERTIFICATE block.
func pemCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM certificate found")
	}
	return out, nil
}

func certB64(c *x509.Certificate) string { return base64.StdEncoding.EncodeToString(c.Raw) }

// importCerts puts PEM certificates into tp. kind "ca" replaces the CA certificates;
// kind "certificate" sets the router's certificate (the first one; further ones join
// the CA certificates), which must match pub, the trustpoint's key. Expired
// certificates are refused, and so is a router certificate that does not chain to the
// CA certificates.
func importCerts(tp *TrustPoint, kind string, data []byte, pub crypto.PublicKey, now time.Time) error {
	certs, err := pemCerts(data)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if err := certTimeError(c, now); err != nil {
			return err
		}
	}
	leaf, cas, err := tp.certs()
	if err != nil {
		return err
	}
	switch kind {
	case "ca":
		for _, c := range certs {
			if !c.IsCA && !bytes.Equal(c.RawIssuer, c.RawSubject) {
				return fmt.Errorf("certificate %q is not a CA certificate", c.Subject.String())
			}
		}
		cas = certs
	case "certificate":
		leaf = certs[0]
		if pub == nil {
			return fmt.Errorf("trustpoint %s has no key pair %s: generate or import it first", tp.Name, tp.keyLabel())
		}
		if !samePublicKey(leaf.PublicKey, pub) {
			return fmt.Errorf("the certificate does not match key pair %s", tp.keyLabel())
		}
		for _, c := range certs[1:] {
			if !slices.ContainsFunc(cas, func(o *x509.Certificate) bool { return o.Equal(c) }) {
				cas = append(cas, c)
			}
		}
	default:
		return fmt.Errorf("import certificate or ca")
	}
	if err := chainError(leaf, cas); err != nil {
		return err
	}
	tp.Certificate = ""
	if leaf != nil {
		tp.Certificate = certB64(leaf)
	}
	tp.CACertificates = nil
	for _, c := range cas {
		tp.CACertificates = append(tp.CACertificates, certB64(c))
	}
	return nil
}

// ---- runtime: the trustpoints the users (web UI, syslog) look up

type pkiSnap struct {
	tps  map[string]TrustPoint
	keys *keyStore
}

var pkiState atomic.Pointer[pkiSnap]

func setPKIState(c *Config, keys *keyStore) {
	s := &pkiSnap{tps: map[string]TrustPoint{}, keys: keys}
	if c != nil && c.PKI != nil {
		for _, tp := range c.PKI.TrustPoints {
			s.tps[tp.Name] = acmeOverlay(tp)
		}
	}
	pkiState.Store(s)
}

func pkiLookup(name string) (TrustPoint, *keyStore, error) {
	s := pkiState.Load()
	if s == nil {
		return TrustPoint{}, nil, fmt.Errorf("trustpoint %s: PKI not started", name)
	}
	tp, ok := s.tps[name]
	if !ok {
		return TrustPoint{}, nil, fmt.Errorf("no trustpoint %s", name)
	}
	return tp, s.keys, nil
}

// pkiTLSCertificate is tp's certificate, chain and key for a TLS endpoint. It refuses
// a missing or expired certificate and a key that does not match.
func pkiTLSCertificate(name string, now time.Time) (tls.Certificate, error) {
	tp, keys, err := pkiLookup(name)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, cas, err := tp.certs()
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("trustpoint %s: %w", name, err)
	}
	if leaf == nil {
		return tls.Certificate{}, fmt.Errorf("trustpoint %s has no certificate: crypto pki enroll %s, or crypto pki import %s certificate", name, name, name)
	}
	if err := certTimeError(leaf, now); err != nil {
		return tls.Certificate{}, fmt.Errorf("trustpoint %s: %w", name, err)
	}
	key, err := keys.pkiSigner(tp.keyLabel())
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("trustpoint %s: %w", name, err)
	}
	if !samePublicKey(leaf.PublicKey, key.Public()) {
		return tls.Certificate{}, fmt.Errorf("trustpoint %s: the certificate does not match key pair %s", name, tp.keyLabel())
	}
	out := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	for _, c := range cas {
		if !bytes.Equal(c.Raw, leaf.Raw) {
			out.Certificate = append(out.Certificate, c.Raw)
		}
	}
	return out, nil
}

// pkiRoots are the certificates a trustpoint trusts: its CA certificates, or its own
// certificate when it is self-signed and has none.
func pkiRoots(name string) (*x509.CertPool, error) {
	cas, err := pkiCAs(name)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range cas {
		pool.AddCert(c)
	}
	return pool, nil
}

// pkiCAs are the CA certificates of a trustpoint; a self-signed certificate is its own.
func pkiCAs(name string) ([]*x509.Certificate, error) {
	tp, _, err := pkiLookup(name)
	if err != nil {
		return nil, err
	}
	leaf, cas, err := tp.certs()
	if err != nil {
		return nil, fmt.Errorf("trustpoint %s: %w", name, err)
	}
	if len(cas) == 0 && leaf != nil && bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		cas = []*x509.Certificate{leaf}
	}
	if len(cas) == 0 {
		return nil, fmt.Errorf("trustpoint %s has no CA certificate: crypto pki import %s ca", name, name)
	}
	return cas, nil
}

// ---- status

// PKICertStatus is one certificate in "show crypto pki certificates".
type PKICertStatus struct {
	TrustPoint  string   `json:"trustpoint"`
	Usage       string   `json:"usage"` // certificate or ca
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	Serial      string   `json:"serial"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	DaysLeft    int      `json:"days_left"`
	Status      string   `json:"status"` // valid, expiring, expired, not yet valid
	SANs        []string `json:"subject_alt_names,omitempty"`
	Key         string   `json:"key"`
	Fingerprint string   `json:"sha256_fingerprint"`
}

// PKITrustPointStatus is one trustpoint in "show crypto pki trustpoints".
type PKITrustPointStatus struct {
	Name       string          `json:"name"`
	Enrollment string          `json:"enrollment"`
	KeyPair    string          `json:"key_pair"`
	KeyStatus  string          `json:"key_status"` // present, or why not
	UsedBy     []string        `json:"used_by,omitempty"`
	Certs      []PKICertStatus `json:"certificates"`
	Error      string          `json:"error,omitempty"`
}

func certStatus(tpName, usage string, c *x509.Certificate, now time.Time) PKICertStatus {
	fp := sha256.Sum256(c.Raw)
	s := PKICertStatus{TrustPoint: tpName, Usage: usage, Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		Serial: strings.ToUpper(hex.EncodeToString(c.SerialNumber.Bytes())), NotBefore: c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter: c.NotAfter.UTC().Format(time.RFC3339), DaysLeft: int(c.NotAfter.Sub(now).Hours() / 24),
		Key: pkiKeyDesc(c.PublicKey), Fingerprint: strings.ToUpper(hex.EncodeToString(fp[:]))}
	s.SANs = append(s.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		s.SANs = append(s.SANs, ip.String())
	}
	switch {
	case now.After(c.NotAfter):
		s.Status = "expired"
	case now.Before(c.NotBefore):
		s.Status = "not yet valid"
	case c.NotAfter.Sub(now) < pkiExpiryWarnDays*24*time.Hour:
		s.Status = "expiring"
	default:
		s.Status = "valid"
	}
	return s
}

func (tp TrustPoint) enrollmentText() string {
	switch tp.Enrollment {
	case "selfsigned":
		return "selfsigned"
	case "trustpoint":
		return "trustpoint " + tp.Issuer
	case "acme":
		if tp.ACME != nil {
			return strings.TrimSpace("acme " + tp.ACME.URL)
		}
		return "acme"
	}
	return "terminal"
}

func pkiStatus(c *Config, keys *keyStore, now time.Time) []PKITrustPointStatus {
	out := []PKITrustPointStatus{}
	if c == nil || c.PKI == nil {
		return out
	}
	for _, tp := range c.PKI.TrustPoints {
		tp = acmeOverlay(tp)
		st := PKITrustPointStatus{Name: tp.Name, Enrollment: tp.enrollmentText(), KeyPair: tp.keyLabel(), Certs: []PKICertStatus{}}
		var key crypto.Signer
		if keys != nil {
			var kerr error
			key, kerr = keys.pkiSigner(tp.keyLabel())
			st.KeyStatus = "present"
			if kerr != nil {
				st.KeyStatus = kerr.Error()
			}
		}
		if c.Web != nil && c.Web.TrustPoint == tp.Name {
			st.UsedBy = append(st.UsedBy, "ip http secure-trustpoint")
		}
		if c.System != nil && c.System.Logging != nil {
			for _, h := range c.System.Logging.Hosts {
				if h.TrustPoint == tp.Name {
					st.UsedBy = append(st.UsedBy, "logging host "+h.Host)
				}
			}
		}
		if c.Supplicant != nil {
			for _, p := range c.Supplicant.Profiles {
				if p.TrustPoint == tp.Name {
					st.UsedBy = append(st.UsedBy, "eap profile "+p.Name)
				}
			}
		}
		if c.GNMI != nil && c.GNMI.TrustPoint == tp.Name {
			st.UsedBy = append(st.UsedBy, "gnxi secure-trustpoint")
		}
		if c.usesTelemetryProfile(tp.Name) {
			st.UsedBy = append(st.UsedBy, "telemetry")
		}
		leaf, cas, err := tp.certs()
		if err != nil {
			st.Error = err.Error()
		}
		if leaf != nil {
			st.Certs = append(st.Certs, certStatus(tp.Name, "certificate", leaf, now))
			if key != nil && !samePublicKey(leaf.PublicKey, key.Public()) {
				st.Error = "the certificate does not match key pair " + tp.keyLabel()
			}
		}
		for _, ca := range cas {
			st.Certs = append(st.Certs, certStatus(tp.Name, "ca", ca, now))
		}
		out = append(out, st)
	}
	return out
}

// pkiExpiryCheck logs certificates that expired or expire within 30 days.
func pkiExpiryCheck(c *Config, now time.Time) {
	for _, st := range pkiStatus(c, nil, now) {
		for _, cs := range st.Certs {
			switch cs.Status {
			case "expired":
				slog.Error("certificate expired: renew it (crypto pki enroll or crypto pki import)", "trustpoint", cs.TrustPoint,
					"usage", cs.Usage, "subject", cs.Subject, "not_after", cs.NotAfter)
			case "expiring":
				if tp := c.trustPoint(cs.TrustPoint); tp.Enrollment == "acme" && tp.AutoEnroll != 0 {
					continue // renewed in time, or a failed renewal is logged (acme_run.go)
				}
				slog.Warn("certificate expires soon", "trustpoint", cs.TrustPoint, "usage", cs.Usage, "subject", cs.Subject,
					"not_after", cs.NotAfter, "days_left", cs.DaysLeft)
			case "not yet valid":
				slog.Warn("certificate not yet valid: check the clock", "trustpoint", cs.TrustPoint, "subject", cs.Subject, "not_before", cs.NotBefore)
			}
		}
	}
}

// pkiSyslogTLS completes a syslog client's TLS settings from a trustpoint: its CA
// certificates verify the server; its certificate, if it has one, is the client
// certificate (mutual TLS). An expired client certificate is refused.
func pkiSyslogTLS(cfg *tls.Config, name string, now time.Time) (*tls.Config, error) {
	roots, err := pkiRoots(name)
	if err != nil {
		return nil, err
	}
	cfg.RootCAs = roots
	pkiRevokeTLS(cfg, name)
	tp, _, _ := pkiLookup(name)
	if tp.Certificate != "" {
		cert, err := pkiTLSCertificate(name, now)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// pkiWebTLS is the web UI's TLS configuration with a trustpoint: the certificate is
// looked up for every handshake, so that a renewed certificate is served at once.
func pkiWebTLS(name string) (*tls.Config, error) {
	cert, err := pkiTLSCertificate(name, time.Now())
	if err != nil {
		return nil, err
	}
	pkiExpiryCheckOne(name, cert.Leaf, time.Now())
	get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		c, err := pkiTLSCertificate(name, time.Now())
		if err != nil {
			slog.Warn("web UI certificate refused", "err", err)
			return nil, err
		}
		return &c, nil
	}
	return &tls.Config{GetCertificate: get, MinVersion: tls.VersionTLS12}, nil
}

func pkiExpiryCheckOne(name string, c *x509.Certificate, now time.Time) {
	if c != nil && c.NotAfter.Sub(now) < pkiExpiryWarnDays*24*time.Hour {
		slog.Warn("certificate expires soon", "trustpoint", name, "subject", c.Subject.String(), "not_after", c.NotAfter.UTC().Format(time.RFC3339))
	}
}
