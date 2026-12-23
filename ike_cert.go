package main

// Certificate authentication in IKE_AUTH through the PKI's trustpoints: signature
// authentication (RFC 7427) with RSA and ECDSA over SHA2, and the older ECDSA methods of
// RFC 4754 for peers without it. The only RSA method without RFC 7427 signs a SHA-1 hash
// and is refused.
//
// A peer's certificate must chain to the CA certificates of the trustpoint, be valid
// now, carry the identity the peer claims, and that identity must match the profile.
// The trustpoint says whether revocation is checked (pki_revoke.go): when the peer has
// proven everything else, and again while the SA is up.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ikeCertStore does the certificate side of IKE_AUTH; pkiCertStore is the real one.
type ikeCertStore interface {
	// request is the body of a CERTREQ payload, nil if there is nothing to ask for
	request(trustpoint string) []byte
	sign(trustpoint, kind string, signed []byte, hashes []uint16) (certs [][]byte, method uint8, sig []byte, err error)
	// verify may answer errRevokePending: ask again. recheck says later on whether the
	// certificate has been revoked meanwhile
	verify(trustpoint, kind string, id ikeID, ps []ikePayload, method uint8, signed, sig []byte, now time.Time) (recheck func() error, err error)
	// subject is the identity used when none is configured
	subject(trustpoint string) (ikeID, error)
}

const (
	ikeAuthRSASHA1 = 1
	ikeAuthShared  = 2
	ikeAuthECDSA   = 9 // P-256 with SHA-256; 10 and 11 are P-384 and P-521
	ikeAuthSig     = 14
)

// ikeSigHashes are the hashes of RFC 7427 this router signs and verifies with.
var ikeSigHashes = []struct {
	id   uint16
	hash crypto.Hash
	rsa  byte // last byte of the sha*WithRSAEncryption OID
	ec   byte // of ecdsa-with-SHA*
	oid  asn1.ObjectIdentifier
}{
	{2, crypto.SHA256, 0x0b, 0x02, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
	{3, crypto.SHA384, 0x0c, 0x03, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}},
	{4, crypto.SHA512, 0x0d, 0x04, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}},
}

func ikeSigHashList() []byte {
	var b []byte
	for _, h := range ikeSigHashes {
		b = binary.BigEndian.AppendUint16(b, h.id)
	}
	return b
}

func rsaAlgID(last byte) []byte {
	return []byte{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, last, 0x05, 0x00}
}

func ecdsaAlgID(last byte) []byte {
	return []byte{0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, last}
}

func hashSum(h crypto.Hash, b []byte) []byte {
	x := h.New()
	x.Write(b)
	return x.Sum(nil)
}

// ikeSign signs with the strongest hash both ends support that fits the key.
func ikeSign(key crypto.Signer, signed []byte, peer []uint16) (method uint8, sig []byte, err error) {
	order := []int{0, 1, 2}
	ec, isEC := key.Public().(*ecdsa.PublicKey)
	if isEC && ec.Curve.Params().BitSize == 384 {
		order = []int{1, 2, 0}
	}
	for _, i := range order {
		h := ikeSigHashes[i]
		if !slices.Contains(peer, h.id) {
			continue
		}
		s, err := key.Sign(rand.Reader, hashSum(h.hash, signed), h.hash)
		if err != nil {
			return 0, nil, err
		}
		alg := rsaAlgID(h.rsa)
		if isEC {
			alg = ecdsaAlgID(h.ec)
		}
		return ikeAuthSig, append(append([]byte{byte(len(alg))}, alg...), s...), nil
	}
	if !isEC {
		return 0, nil, errors.New("the peer supports RSA signatures with SHA-1 only")
	}
	i, size := 0, (ec.Curve.Params().BitSize+7)/8
	if size == 48 {
		i = 1
	} else if size != 32 {
		return 0, nil, errors.New("no signature method for this key")
	}
	der, err := key.Sign(rand.Reader, hashSum(ikeSigHashes[i].hash, signed), ikeSigHashes[i].hash)
	if err != nil {
		return 0, nil, err
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		return 0, nil, err
	}
	return uint8(ikeAuthECDSA + i), append(rs.R.FillBytes(make([]byte, size)), rs.S.FillBytes(make([]byte, size))...), nil
}

var errIKESignature = errors.New("the peer's signature is wrong")

// ikeVerify checks a signature by a certificate's public key.
func ikeVerify(pub crypto.PublicKey, method uint8, signed, sig []byte) error {
	ec, _ := pub.(*ecdsa.PublicKey)
	rk, _ := pub.(*rsa.PublicKey)
	switch {
	case ec == nil && rk == nil:
		return errors.New("the peer's certificate has an unsupported key type")
	case rk != nil && rk.N.BitLen() < 2048:
		return fmt.Errorf("the peer's RSA key has %d bits, at least 2048 are required", rk.N.BitLen())
	case ec != nil && ec.Curve.Params().BitSize < 256:
		return errors.New("the peer's elliptic curve is too small")
	}
	switch method {
	case ikeAuthECDSA, ikeAuthECDSA + 1, ikeAuthECDSA + 2:
		i := int(method - ikeAuthECDSA)
		if ec == nil || ec.Curve.Params().BitSize != []int{256, 384, 521}[i] || len(sig) != 2*((ec.Curve.Params().BitSize+7)/8) {
			return errIKESignature
		}
		n := len(sig) / 2
		if !ecdsa.Verify(ec, hashSum(ikeSigHashes[i].hash, signed), new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])) {
			return errIKESignature
		}
		return nil
	case ikeAuthSig:
	case ikeAuthRSASHA1:
		return errors.New("the peer signs with SHA-1, which is refused; it must support RFC 7427")
	default:
		return fmt.Errorf("the peer did not authenticate with a certificate (method %d)", method)
	}
	if len(sig) < 1 || len(sig) < 1+int(sig[0]) {
		return errIKESignature
	}
	alg, val := sig[1:1+int(sig[0])], sig[1+int(sig[0]):]
	for _, h := range ikeSigHashes {
		switch {
		case ec != nil && bytes.Equal(alg, ecdsaAlgID(h.ec)):
			if !ecdsa.VerifyASN1(ec, hashSum(h.hash, signed), val) {
				return errIKESignature
			}
			return nil
		case rk != nil && bytes.Equal(alg, rsaAlgID(h.rsa)):
			if rsa.VerifyPKCS1v15(rk, h.hash, hashSum(h.hash, signed), val) != nil {
				return errIKESignature
			}
			return nil
		}
	}
	if rk != nil {
		if h, ok := pssHash(alg); ok {
			if rsa.VerifyPSS(rk, h, hashSum(h, signed), val, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: h}) != nil {
				return errIKESignature
			}
			return nil
		}
	}
	return errors.New("the peer signs with an algorithm that is not accepted")
}

// pssHash reads the hash of an RSASSA-PSS algorithm identifier; the mask generation must
// use the same one.
func pssHash(alg []byte) (crypto.Hash, bool) {
	var a pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(alg, &a); err != nil || len(rest) != 0 || !a.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}) {
		return 0, false
	}
	var p struct {
		Hash    pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		MGF     pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		Salt    int                      `asn1:"explicit,tag:2"`
		Trailer int                      `asn1:"optional,explicit,tag:3,default:1"`
	}
	if rest, err := asn1.Unmarshal(a.Parameters.FullBytes, &p); err != nil || len(rest) != 0 || p.Trailer != 1 ||
		!p.MGF.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}) {
		return 0, false
	}
	var m pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(p.MGF.Parameters.FullBytes, &m); err != nil || !m.Algorithm.Equal(p.Hash.Algorithm) {
		return 0, false
	}
	for _, h := range ikeSigHashes {
		if p.Hash.Algorithm.Equal(h.oid) {
			return h.hash, true
		}
	}
	return 0, false
}

func ikeKeyKind(pub crypto.PublicKey) string {
	if _, ok := pub.(*ecdsa.PublicKey); ok {
		return ikeAuthEC
	}
	return ikeAuthRSA
}

// certHasID says whether a certificate was issued to an identity.
func certHasID(c *x509.Certificate, id ikeID) bool {
	switch id.Type {
	case ikeIDDN:
		return id.Data == string(c.RawSubject)
	case ikeIDFQDN:
		return slices.ContainsFunc(c.DNSNames, func(n string) bool { return eqFold(n, id.Data) })
	case ikeIDEmail:
		return slices.ContainsFunc(c.EmailAddresses, func(n string) bool { return eqFold(n, id.Data) })
	case ikeIDIPv4, ikeIDIPv6:
		a, _ := netip.AddrFromSlice([]byte(id.Data))
		for _, ip := range c.IPAddresses {
			if b, ok := netip.AddrFromSlice(ip); ok && b.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// verifyIKECert checks a peer's certificate chain against the trusted ones; it returns the
// ways to them, each beginning with the peer's certificate.
func verifyIKECert(roots *x509.CertPool, id ikeID, ps []ikePayload, now time.Time) ([][]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, p := range ps {
		if p.Type != ikePCert || len(p.Body) < 2 || p.Body[0] != 4 {
			continue // only "X.509 certificate - signature"; URLs are never fetched
		}
		c, err := x509.ParseCertificate(p.Body[1:])
		if err != nil {
			return nil, errors.New("the peer's certificate cannot be parsed")
		}
		if certs = append(certs, c); len(certs) > 8 {
			return nil, errors.New("the peer sent too many certificates")
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("the peer sent no certificate")
	}
	leaf, inter := certs[0], x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, fmt.Errorf("the peer's certificate is not accepted: %v", err)
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return nil, errors.New("the peer's certificate is not for signatures")
	}
	if !certHasID(leaf, id) {
		return nil, fmt.Errorf("the peer's certificate was not issued to %s", id)
	}
	return chains, nil
}

// ---------------------------------------------------------------- trustpoints

type pkiCertStore struct{}

func (pkiCertStore) request(name string) []byte {
	tp, _, err := pkiLookup(name)
	if err != nil {
		return nil
	}
	leaf, cas, err := tp.certs()
	if err != nil {
		return nil
	}
	if len(cas) == 0 && leaf != nil {
		cas = []*x509.Certificate{leaf}
	}
	b := []byte{4}
	for _, c := range cas {
		h := sha1.Sum(c.RawSubjectPublicKeyInfo) // names a CA (RFC 7296 3.7), protects nothing
		b = append(b, h[:]...)
	}
	return b
}

func (pkiCertStore) sign(name, kind string, signed []byte, hashes []uint16) ([][]byte, uint8, []byte, error) {
	c, err := pkiTLSCertificate(name, time.Now())
	if err != nil {
		return nil, 0, nil, err
	}
	key, ok := c.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, 0, nil, fmt.Errorf("trustpoint %s: the key cannot sign", name)
	}
	if ikeKeyKind(key.Public()) != kind {
		return nil, 0, nil, fmt.Errorf("the key of trustpoint %s is not for authentication local %s", name, kind)
	}
	method, sig, err := ikeSign(key, signed, hashes)
	if err != nil {
		return nil, 0, nil, err
	}
	certs := c.Certificate[:1:1]
	for _, der := range c.Certificate[1:] {
		if x, err := x509.ParseCertificate(der); err == nil && !bytes.Equal(x.RawIssuer, x.RawSubject) {
			certs = append(certs, der) // the peer has the root, or does not trust it
		}
	}
	return certs, method, sig, nil
}

func (pkiCertStore) verify(name, kind string, id ikeID, ps []ikePayload, method uint8, signed, sig []byte, now time.Time) (func() error, error) {
	roots, err := pkiRoots(name)
	if err != nil {
		return nil, err
	}
	chains, err := verifyIKECert(roots, id, ps, now)
	if err != nil {
		return nil, err
	}
	leaf := chains[0][0]
	if ikeKeyKind(leaf.PublicKey) != kind {
		return nil, fmt.Errorf("the peer's certificate is not for authentication remote %s", kind)
	}
	if err := ikeVerify(leaf.PublicKey, method, signed, sig); err != nil {
		return nil, err
	}
	// only now: nothing is fetched for somebody who shows another's certificate
	check := func() error { return pkiRevoked(name, chains) }
	return check, check()
}

func (pkiCertStore) subject(name string) (ikeID, error) {
	tp, _, err := pkiLookup(name)
	if err != nil {
		return ikeID{}, err
	}
	leaf, _, err := tp.certs()
	if err != nil {
		return ikeID{}, err
	}
	if leaf == nil {
		return ikeID{}, fmt.Errorf("trustpoint %s has no certificate", name)
	}
	return ikeID{ikeIDDN, string(leaf.RawSubject)}, nil
}

// ikeDNText renders a distinguished name sent by a peer.
func ikeDNText(der []byte) string {
	var seq pkix.RDNSequence
	if rest, err := asn1.Unmarshal(der, &seq); err != nil || len(rest) != 0 {
		return "(not readable)"
	}
	return ikePrintable(strings.TrimSpace(seq.String()))
}
