package main

// Site certificates for the WireGuard mesh (docs/wg-mesh-design.md, section 18.3).
//
// One offline root key (Ed25519) is the only thing spokes trust. Every site, anchors
// included, holds a certificate signed by the root: serial, site ID, WireGuard key,
// signing key, role, allowed VRFs (route targets) and a validity window. Anchors only
// distribute certificates, they cannot make one, so a compromised anchor cannot inject
// a WireGuard peer.
//
// Encoding: fields as TLVs (type 1 octet, length 2 octets), the signature TLV last. The
// signature covers the bytes before it exactly as received, so fields added later are
// covered without re-encoding. Unknown field types below 128 are skipped; from 128 they
// are critical, and a certificate with an unknown critical field is rejected.
//
// A certificate that an issuer renewed contains the root's part whole and begins with another
// field (wgmesh_issuer.go).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

const (
	certSerial    = 1
	certSiteID    = 2
	certWGKey     = 3
	certSignKey   = 4
	certRole      = 5
	certRT        = 6
	certNotBefore = 7
	certNotAfter  = 8
	certRootID    = 9
	certASN       = 10 // optional: the site's ASN (one ASN per site, section 20)
	certRenew     = 11 // optional: until when an issuer may prolong the certificate
	certSignature = 127

	certRoleSpoke  = 1
	certRoleAnchor = 2
)

var errCert = errors.New("malformed mesh certificate")

type wgCert struct {
	Serial    uint64
	SiteID    netip.Addr
	WGKey     [32]byte
	SignKey   [32]byte // Ed25519 public key
	Role      uint8
	RTs       []uint64 // allowed VRFs
	NotBefore time.Time
	NotAfter  time.Time
	RootID    [8]byte // names the root key that signed it (rootKeyID)
	ASN       uint32  // 0 = not bound to an ASN

	RenewUntil time.Time // zero: no issuer may prolong it
	chain      *wgChain  // of a certificate from an issuer: how it follows from the root
}

// rootKeyID is the first 8 bytes of the SHA-256 of a root public key.
func rootKeyID(pub ed25519.PublicKey) [8]byte {
	h := sha256.Sum256(pub)
	return [8]byte(h[:8])
}

func (c *wgCert) tbs() []byte {
	var b []byte
	b = appendInner(b, certSerial, binary.BigEndian.AppendUint64(nil, c.Serial))
	b = appendInner(b, certSiteID, addrBytes(c.SiteID))
	b = appendInner(b, certWGKey, c.WGKey[:])
	b = appendInner(b, certSignKey, c.SignKey[:])
	b = appendInner(b, certRole, []byte{c.Role})
	for _, rt := range c.RTs {
		b = appendInner(b, certRT, binary.BigEndian.AppendUint64(nil, rt))
	}
	b = appendCertTime(b, certNotBefore, c.NotBefore)
	b = appendCertTime(b, certNotAfter, c.NotAfter)
	b = appendInner(b, certRootID, c.RootID[:])
	if c.ASN != 0 {
		b = appendInner(b, certASN, binary.BigEndian.AppendUint32(nil, c.ASN))
	}
	if !c.RenewUntil.IsZero() {
		b = appendCertTime(b, certRenew, c.RenewUntil)
	}
	return b
}

func certTime(x []byte) time.Time {
	return time.Unix(int64(binary.BigEndian.Uint64(x)), 0).UTC()
}

func appendCertTime(b []byte, typ uint8, t time.Time) []byte {
	return appendInner(b, typ, binary.BigEndian.AppendUint64(nil, uint64(t.Unix())))
}

func certSignedBytes(tbs []byte) []byte {
	return append([]byte("bgprouter-wgmesh-cert-v1\x00"), tbs...)
}

// issueCert signs c with the root key (offline, on the machine holding the root).
func issueCert(c wgCert, root ed25519.PrivateKey) []byte {
	c.RootID = rootKeyID(root.Public().(ed25519.PublicKey))
	tbs := c.tbs()
	return appendInner(tbs, certSignature, ed25519.Sign(root, certSignedBytes(tbs)))
}

// parseCert decodes a certificate without checking its signature. It returns the
// signed part as received.
func parseCert(b []byte) (_ *wgCert, _ []byte, _ []byte, err error) {
	defer recoverInput("wg-mesh certificate", &err)
	if len(b) > 0 && b[0] == certBase {
		return parseIssuedCert(b)
	}
	c, seen, tbs, sig, err := parseCertFields(b)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, need := range []uint8{certSerial, certSiteID, certWGKey, certSignKey, certRole, certNotBefore, certNotAfter, certRootID} {
		if !seen[need] {
			return nil, nil, nil, fmt.Errorf("%w: field %d missing", errCert, need)
		}
	}
	return c, tbs, sig, nil
}

// parseCertFields reads the fields of a certificate that the root signed, up to its signature.
func parseCertFields(b []byte) (*wgCert, map[uint8]bool, []byte, []byte, error) {
	c := &wgCert{}
	seen := map[uint8]bool{}
	all := b
	for len(b) > 0 {
		if len(b) < 3 {
			return nil, nil, nil, nil, errCert
		}
		typ, l := b[0], int(binary.BigEndian.Uint16(b[1:]))
		if len(b) < 3+l {
			return nil, nil, nil, nil, errCert
		}
		x := b[3 : 3+l]
		if typ == certSignature {
			if l != ed25519.SignatureSize || len(b) != 3+l {
				return nil, nil, nil, nil, errCert // the signature is last
			}
			tbs := all[:len(all)-len(b)]
			return c, seen, tbs, slices.Clone(x), nil
		}
		if seen[typ] && typ != certRT {
			return nil, nil, nil, nil, errCert
		}
		seen[typ] = true
		fixed := map[uint8]int{certSerial: 8, certWGKey: 32, certSignKey: 32, certRole: 1, certRT: 8, certNotBefore: 8, certNotAfter: 8, certRootID: 8, certASN: 4, certRenew: 8}
		if n, ok := fixed[typ]; ok && l != n {
			return nil, nil, nil, nil, errCert
		}
		switch typ {
		case certSerial:
			c.Serial = binary.BigEndian.Uint64(x)
		case certSiteID:
			a, ok := netip.AddrFromSlice(x)
			if !ok {
				return nil, nil, nil, nil, errCert
			}
			c.SiteID = a
		case certWGKey:
			c.WGKey = [32]byte(x)
		case certSignKey:
			c.SignKey = [32]byte(x)
		case certRole:
			c.Role = x[0]
		case certRT:
			c.RTs = append(c.RTs, binary.BigEndian.Uint64(x))
		case certNotBefore:
			c.NotBefore = certTime(x)
		case certNotAfter:
			c.NotAfter = certTime(x)
		case certRootID:
			c.RootID = [8]byte(x)
		case certRenew:
			c.RenewUntil = certTime(x)
		case certASN:
			c.ASN = binary.BigEndian.Uint32(x)
		default:
			if typ >= 128 {
				return nil, nil, nil, nil, fmt.Errorf("%w: unknown critical field %d", errCert, typ)
			}
		}
		b = b[3+l:]
	}
	return nil, nil, nil, nil, fmt.Errorf("%w: no signature", errCert)
}

// meshTrust is what a site trusts: root keys and revoked serials, typed here or on the lists
// that the roots signed (wgmesh_crl.go).
type meshTrust struct {
	Roots   []ed25519.PublicKey
	Revoked map[uint64]bool
	Lists   map[[8]byte]*wgCRL // by root; never changed, only replaced
}

func (t *meshTrust) root(id [8]byte) ed25519.PublicKey {
	for _, r := range t.Roots {
		if rootKeyID(r) == id {
			return r
		}
	}
	return nil
}

// revokedSerial: a list governs only what its own root signed.
func (t *meshTrust) revokedSerial(root [8]byte, serial uint64) bool {
	return t.Revoked[serial] || t.Lists[root].has(serial)
}

// revokedBy says who has revoked a serial, "" when nobody has.
func (t *meshTrust) revokedBy(root [8]byte, serial uint64) string {
	switch l := t.Lists[root]; {
	case t.Revoked[serial]:
		return "by \"trust revoke serial\" here"
	case l.has(serial):
		return fmt.Sprintf("by list %d of the root", l.Number)
	}
	return ""
}

// authentic checks everything about a certificate that time and revocations do not change.
func (t *meshTrust) authentic(b []byte) (*wgCert, error) {
	c, tbs, sig, err := parseCert(b)
	if err != nil {
		return nil, err
	}
	root := t.root(c.RootID)
	switch {
	case root == nil:
		return nil, fmt.Errorf("certificate %d: signed by an unknown root", c.Serial)
	case c.Role != certRoleSpoke && c.Role != certRoleAnchor:
		return nil, fmt.Errorf("certificate %d: unknown role %d", c.Serial, c.Role)
	case c.chain != nil:
		if err := c.chain.check(c, root, tbs, sig); err != nil {
			return nil, fmt.Errorf("certificate %d: %w", c.Serial, err)
		}
	case !ed25519.Verify(root, certSignedBytes(tbs), sig):
		return nil, fmt.Errorf("certificate %d: bad signature", c.Serial)
	}
	return c, nil
}

// current says why an authentic certificate is not good at time now.
func (t *meshTrust) current(c *wgCert, now time.Time) error {
	switch {
	case now.Before(c.NotBefore):
		return fmt.Errorf("certificate %d: not valid before %s", c.Serial, c.NotBefore.Format(time.RFC3339))
	case t.revokedSerial(c.RootID, c.Serial): // before the end: no renewal helps then
		return fmt.Errorf("certificate %d: revoked %s", c.Serial, t.revokedBy(c.RootID, c.Serial))
	case !now.Before(c.NotAfter):
		more := ""
		if now.Before(c.RenewUntil) {
			more = ", and no issuer has renewed it"
		} else if !c.RenewUntil.IsZero() {
			more = ", and so has the time that the root approved"
		}
		return fmt.Errorf("certificate %d: expired %s%s", c.Serial, c.NotAfter.Format(time.RFC3339), more)
	case c.chain != nil && t.revokedSerial(c.RootID, c.chain.Issuer.Serial):
		return fmt.Errorf("certificate %d: its issuer (serial %d) is revoked %s", c.Serial, c.chain.Issuer.Serial, t.revokedBy(c.RootID, c.chain.Issuer.Serial))
	case c.chain != nil && c.chain.Issued.After(now.Add(issuerClockSlack)):
		return fmt.Errorf("certificate %d: issued in the future, %s", c.Serial, c.chain.Issued.Format(time.RFC3339))
	}
	return nil
}

// verifyCert checks a certificate against the trusted roots at time now.
func (t *meshTrust) verifyCert(b []byte, now time.Time) (*wgCert, error) {
	c, err := t.authentic(b)
	if err == nil {
		err = t.current(c, now)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// holds tells whether a certificate that was verified once is still good: neither the time nor
// the trusted roots nor the revoked serials have changed that.
func (t *meshTrust) holds(c *wgCert, now time.Time) bool {
	return t.root(c.RootID) != nil && t.current(c, now) == nil
}

// acceptSite applies section 18.3 to a received advertisement: valid certificate,
// matching site ID and key, the site's signature by the certificate's signing key, and
// every VRF entry allowed by the certificate. A next key needs its own certificate for
// the same site.
func (t *meshTrust) acceptSite(s *wgSiteAdvert, tunnelType uint16, now time.Time) (*wgCert, error) {
	if len(s.Cert) == 0 {
		return nil, fmt.Errorf("site %s: no certificate", s.SiteID)
	}
	c, err := t.verifyCert(s.Cert, now)
	if err != nil {
		return nil, fmt.Errorf("site %s: %w", s.SiteID, err)
	}
	if c.SiteID != s.SiteID {
		return nil, fmt.Errorf("site %s: certificate is for %s", s.SiteID, c.SiteID)
	}
	if c.WGKey != s.PublicKey {
		return nil, fmt.Errorf("site %s: WireGuard key does not match the certificate", s.SiteID)
	}
	if !s.verify(ed25519.PublicKey(c.SignKey[:]), tunnelType) {
		return nil, fmt.Errorf("site %s: bad or missing signature", s.SiteID)
	}
	for _, v := range s.VRFs {
		if !slices.Contains(c.RTs, v.RT) {
			return nil, fmt.Errorf("site %s: VRF %s not allowed by its certificate", s.SiteID, rtStrings([]uint64{v.RT})[0])
		}
	}
	if s.NextKey != nil {
		if len(s.NextCert) == 0 {
			return nil, fmt.Errorf("site %s: next key without a certificate", s.SiteID)
		}
		n, err := t.verifyCert(s.NextCert, now)
		if err != nil {
			return nil, fmt.Errorf("site %s next key: %w", s.SiteID, err)
		}
		if n.SiteID != s.SiteID || n.WGKey != *s.NextKey {
			return nil, fmt.Errorf("site %s: next key does not match its certificate", s.SiteID)
		}
	}
	return c, nil
}

// checkASN applies section 20.1: an advertisement whose origin AS differs from the
// ASN in the site's certificate is refused. Certificates without an ASN accept any.
func (c *wgCert) checkASN(origin uint32) error {
	if c.ASN != 0 && c.ASN != origin {
		return fmt.Errorf("site %s: advertised from AS %d, certificate says AS %d", c.SiteID, origin, c.ASN)
	}
	return nil
}

// acceptObserved checks an observed endpoint record: the observer must hold a valid
// anchor certificate (from its own advertisement) and must have signed the record.
// The observed site itself must already have been accepted.
func acceptObserved(s *wgSiteAdvert, e wgEndpoint, observer *wgCert, tunnelType uint16) error {
	switch {
	case observer == nil:
		return fmt.Errorf("observed by %s: no accepted certificate for the observer", e.Observer)
	case observer.Role != certRoleAnchor:
		return fmt.Errorf("observed by %s: not an anchor", e.Observer)
	case observer.SiteID != e.Observer:
		return fmt.Errorf("observed by %s: certificate is for %s", e.Observer, observer.SiteID)
	case !s.verifyObserved(e, ed25519.PublicKey(observer.SignKey[:]), tunnelType):
		return fmt.Errorf("observed by %s: bad signature", e.Observer)
	}
	return nil
}
