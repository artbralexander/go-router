package main

// OCSP messages (RFC 6960) for "revocation-check ocsp" (pki_revoke.go): the request for
// one certificate, and the answer with its checks. The certificate ID uses SHA-1, which
// is what responders understand; it only names the certificate. Signatures made with
// SHA-1 are refused.

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

var (
	oidSHA1         = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidOCSPBasic    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPNonce    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	errOCSPNotParse = errors.New("the OCSP answer cannot be parsed")
)

type ocspCertID struct {
	Hash     pkix.AlgorithmIdentifier
	NameHash []byte
	KeyHash  []byte
	Serial   *big.Int
}

type ocspRequest struct {
	TBS struct {
		List []struct{ ID ocspCertID }
		Exts []pkix.Extension `asn1:"explicit,tag:2,optional"`
	}
}

type ocspResponse struct {
	Status asn1.Enumerated
	Bytes  struct {
		Type asn1.ObjectIdentifier
		Data []byte
	} `asn1:"explicit,tag:0,optional"`
}

type ocspBasic struct {
	TBS   asn1.RawValue
	Alg   pkix.AlgorithmIdentifier
	Sig   asn1.BitString
	Certs []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type ocspData struct {
	Version   int `asn1:"explicit,tag:0,default:0,optional"`
	Responder asn1.RawValue
	Produced  time.Time `asn1:"generalized"`
	List      []ocspSingle
	Exts      []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type ocspSingle struct {
	ID         ocspCertID
	Status     asn1.RawValue
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"generalized,explicit,tag:0,optional"`
	Exts       []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

// certKeyHash is the SHA-1 of a certificate's public key bits, without algorithm.
func certKeyHash(c *x509.Certificate) ([]byte, error) {
	var spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	if rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) != 0 {
		return nil, errors.New("the certificate's public key cannot be parsed")
	}
	h := sha1.Sum(spki.Key.RightAlign())
	return h[:], nil
}

func newOCSPID(cert, issuer *x509.Certificate) (ocspCertID, error) {
	key, err := certKeyHash(issuer)
	name := sha1.Sum(cert.RawIssuer)
	return ocspCertID{pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.NullRawValue}, name[:], key, cert.SerialNumber}, err
}

func encodeOCSPRequest(cert, issuer *x509.Certificate, nonce []byte) ([]byte, error) {
	id, err := newOCSPID(cert, issuer)
	if err != nil {
		return nil, err
	}
	var r ocspRequest
	r.TBS.List = []struct{ ID ocspCertID }{{id}}
	if nonce != nil {
		v, err := asn1.Marshal(nonce)
		if err != nil {
			return nil, err
		}
		r.TBS.Exts = []pkix.Extension{{Id: oidOCSPNonce, Value: v}}
	}
	return asn1.Marshal(r)
}

// ocspSigAlg names the signature algorithms accepted from a CA or responder.
func ocspSigAlg(a pkix.AlgorithmIdentifier) x509.SignatureAlgorithm {
	rsaOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1}
	ecOID := asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3}
	for i, h := range ikeSigHashes {
		switch {
		case a.Algorithm.Equal(append(slices.Clone(rsaOID), int(h.rsa))):
			return []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA}[i]
		case a.Algorithm.Equal(append(slices.Clone(ecOID), int(h.ec))):
			return []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}[i]
		}
	}
	if der, err := asn1.Marshal(a); err == nil {
		switch h, _ := pssHash(der); h {
		case crypto.SHA256:
			return x509.SHA256WithRSAPSS
		case crypto.SHA384:
			return x509.SHA384WithRSAPSS
		case crypto.SHA512:
			return x509.SHA512WithRSAPSS
		}
	}
	if a.Algorithm.Equal(asn1.ObjectIdentifier{1, 3, 101, 112}) {
		return x509.PureEd25519
	}
	return x509.UnknownSignatureAlgorithm
}

// strongSig says whether a certificate or list is signed with an algorithm that counts.
func strongSig(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519:
		return true
	}
	return false
}

// revokeAnswer is what a CA says about a certificate.
type revokeAnswer struct {
	revoked bool
	at      time.Time // of the revocation
	reason  int
	from    time.Time // thisUpdate
	until   time.Time // nextUpdate
}

var ocspStatusNames = map[asn1.Enumerated]string{1: "malformed request", 2: "internal error", 3: "try later", 5: "the request must be signed", 6: "unauthorized"}

const (
	revokeSkew     = 5 * time.Minute // the CA's clock may be ahead of ours
	ocspNoNextLife = time.Hour       // an answer without nextUpdate counts so long after thisUpdate
)

// parseOCSP reads an answer about cert and checks its signature, times and nonce.
func parseOCSP(b []byte, cert, issuer *x509.Certificate, nonce []byte, now time.Time) (revokeAnswer, error) {
	var out revokeAnswer
	var r ocspResponse
	if rest, err := asn1.Unmarshal(b, &r); err != nil || len(rest) != 0 {
		return out, errOCSPNotParse
	}
	if r.Status != 0 {
		return out, fmt.Errorf("the OCSP responder answers: %s", orStr(ocspStatusNames[r.Status], fmt.Sprintf("error %d", r.Status)))
	}
	if !r.Bytes.Type.Equal(oidOCSPBasic) {
		return out, errOCSPNotParse
	}
	var basic ocspBasic
	if rest, err := asn1.Unmarshal(r.Bytes.Data, &basic); err != nil || len(rest) != 0 {
		return out, errOCSPNotParse
	}
	var d ocspData
	if rest, err := asn1.Unmarshal(basic.TBS.FullBytes, &d); err != nil || len(rest) != 0 || d.Version != 0 {
		return out, errOCSPNotParse
	}
	signer, err := ocspSigner(d.Responder, basic.Certs, issuer, now)
	if err != nil {
		return out, err
	}
	alg := ocspSigAlg(basic.Alg)
	if alg == x509.UnknownSignatureAlgorithm {
		return out, errors.New("the OCSP answer is signed with an algorithm that is not accepted")
	}
	if basic.Sig.BitLength%8 != 0 || signer.CheckSignature(alg, basic.TBS.FullBytes, basic.Sig.Bytes) != nil {
		return out, errors.New("the signature of the OCSP answer is wrong")
	}
	for _, x := range d.Exts {
		switch {
		case x.Id.Equal(oidOCSPNonce):
			var got []byte
			if rest, err := asn1.Unmarshal(x.Value, &got); err != nil || len(rest) != 0 {
				got = x.Value // some responders send the bytes without a wrapping
			}
			if nonce != nil && !bytes.Equal(got, nonce) {
				return out, errors.New("the OCSP answer is for another request (nonce)")
			}
		case x.Critical:
			return out, errors.New("the OCSP answer has an unknown critical extension")
		}
	}
	want, err := newOCSPID(cert, issuer)
	if err != nil {
		return out, err
	}
	for _, s := range d.List {
		if !s.ID.Hash.Algorithm.Equal(oidSHA1) || !bytes.Equal(s.ID.NameHash, want.NameHash) || !bytes.Equal(s.ID.KeyHash, want.KeyHash) ||
			s.ID.Serial == nil || s.ID.Serial.Cmp(want.Serial) != 0 {
			continue
		}
		if slices.ContainsFunc(s.Exts, func(x pkix.Extension) bool { return x.Critical }) {
			return out, errors.New("the OCSP answer has an unknown critical extension")
		}
		out.from, out.until = s.ThisUpdate, s.NextUpdate
		if out.until.IsZero() {
			out.until = out.from.Add(ocspNoNextLife)
		}
		if err := revokeTimes(out.from, out.until, now); err != nil {
			return out, fmt.Errorf("the OCSP answer %w", err)
		}
		if s.Status.Class != asn1.ClassContextSpecific {
			return out, errOCSPNotParse
		}
		switch s.Status.Tag {
		case 0:
			return out, nil
		case 1:
			var info struct {
				At     time.Time       `asn1:"generalized"`
				Reason asn1.Enumerated `asn1:"explicit,tag:0,optional"`
			}
			// revoked, whatever the details look like
			if _, err := asn1.UnmarshalWithParams(s.Status.FullBytes, &info, "tag:1"); err == nil {
				out.at, out.reason = info.At, int(info.Reason)
			}
			out.revoked = true
			return out, nil
		}
		return out, errors.New("the OCSP responder does not know the certificate")
	}
	return out, errors.New("the OCSP answer is about another certificate")
}

func revokeTimes(from, until, now time.Time) error {
	switch {
	case from.After(now.Add(revokeSkew)):
		return errors.New("is from the future: is the router's clock right?")
	case now.After(until.Add(revokeSkew)):
		return fmt.Errorf("is out of date since %s", until.UTC().Format(time.RFC3339))
	}
	return nil
}

// ocspSigner is the certificate that must have signed: the issuer itself, or one that it
// has authorized directly.
func ocspSigner(id asn1.RawValue, certs []asn1.RawValue, issuer *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	if id.Class != asn1.ClassContextSpecific || !id.IsCompound || id.Tag != 1 && id.Tag != 2 {
		return nil, errOCSPNotParse
	}
	is := func(c *x509.Certificate) bool {
		if id.Tag == 1 {
			return bytes.Equal(id.Bytes, c.RawSubject)
		}
		var h []byte
		rest, err := asn1.Unmarshal(id.Bytes, &h)
		own, kerr := certKeyHash(c)
		return err == nil && kerr == nil && len(rest) == 0 && bytes.Equal(h, own)
	}
	if is(issuer) {
		return issuer, nil
	}
	for i, raw := range certs {
		if i == 4 {
			break
		}
		c, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil || !is(c) {
			continue
		}
		switch {
		case !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning):
			return nil, errors.New("the OCSP responder's certificate is not for signing OCSP answers")
		case now.Before(c.NotBefore) || now.After(c.NotAfter):
			return nil, errors.New("the OCSP responder's certificate has expired")
		case !bytes.Equal(c.RawIssuer, issuer.RawSubject) || !strongSig(c.SignatureAlgorithm) || c.CheckSignatureFrom(issuer) != nil:
			return nil, errors.New("the OCSP responder's certificate is not from the CA that issued the certificate")
		}
		return c, nil
	}
	return nil, errors.New("the OCSP answer is not signed by the CA or a responder of it")
}
