package main

// Issuers of the WireGuard mesh (docs/wg-mesh-internals.md, "Issuers"): certificates that are
// prolonged without the offline root, and sites that join with a token.
//
// Everything that a certificate allows is signed by the root: the site, its role, AS and route
// targets, and until when it may be prolonged. An issuer is a key on an anchor, with a
// certificate of the root. It adds one thing: an end of validity. A certificate that it made
// contains the root's part whole and the issuer's certificate, and every receiver checks all of
// it, so an issuer, or its thief, can make nothing that the root did not approve:
//
//	128 base     the root-signed certificate, or the root-signed grant of a join token
//	3, 4, 132    of a grant: the keys that the site made, signed with the key of the token
//	129 issuer   the issuer's certificate
//	130 issued, 131 joined (of a grant), 8 end
//	127          the issuer's signature over all before it
//
// This file has no I/O and no clock.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	certBase    = 128
	certIssuer  = 129
	certIssued  = 130
	certJoined  = 131
	certBinding = 132

	// of a grant only
	grantToken  = 12 // the public key of the token
	grantIssuer = 13 // the issuer that may redeem it
	grantUses   = 14

	// of an issuer's certificate; serial, validity and root as in a site's
	issuerKeyField = 3
	issuerLifetime = 15

	certContext    = "bgprouter-wgmesh-cert-v1\x00"
	issuerContext  = "bgprouter-wgmesh-issuer-v1\x00"
	issuedContext  = "bgprouter-wgmesh-issued-v1\x00"
	grantContext   = "bgprouter-wgmesh-grant-v1\x00"
	bindingContext = "bgprouter-wgmesh-join-v1\x00"

	// issuerClockSlack is how far ahead of ours an issuer's clock may be.
	issuerClockSlack = 24 * time.Hour
	// grantClockSlack is how far behind the clock of an issuer may be when a token is new.
	grantClockSlack = time.Hour

	issuerMinLifetime     = time.Minute
	issuerMaxLifetime     = 365 * 24 * time.Hour
	defaultIssuerLifetime = 30 * 24 * time.Hour
)

var errIssuer = errors.New("malformed issuer certificate")

// certFields walks over the fields of something signed: each type at most once, except many,
// and the signature last. It returns the part before the signature, and that.
func certFields(b []byte, bad error, many uint8, field func(typ uint8, x []byte) error) (tbs, sig []byte, err error) {
	all, seen := b, map[uint8]bool{}
	for len(b) >= 3 {
		typ, l := b[0], int(binary.BigEndian.Uint16(b[1:]))
		if len(b) < 3+l {
			return nil, nil, bad
		}
		x := b[3 : 3+l]
		if typ == certSignature {
			if l != ed25519.SignatureSize || len(b) != 3+l {
				return nil, nil, bad
			}
			return all[:len(all)-len(b)], bytes.Clone(x), nil
		}
		if seen[typ] && typ != many {
			return nil, nil, bad
		}
		seen[typ] = true
		if err := field(typ, x); err != nil {
			return nil, nil, err
		}
		b = b[3+l:]
	}
	return nil, nil, bad
}

func signedWith(context string, tbs []byte) []byte { return append([]byte(context), tbs...) }

// sealCert appends the signature.
func sealCert(context string, tbs []byte, key ed25519.PrivateKey) []byte {
	return appendInner(slices.Clone(tbs), certSignature, ed25519.Sign(key, signedWith(context, tbs)))
}

// ---------------------------------------------------------------- the issuer's certificate

// wgIssuerCert is what the root allows an issuer: to sign ends of validity, each at most
// Lifetime ahead, until NotAfter. Its serial is from the same numbers as those of the sites.
type wgIssuerCert struct {
	Serial              uint64
	Key                 [32]byte // Ed25519
	NotBefore, NotAfter time.Time
	RootID              [8]byte
	Lifetime            time.Duration
}

// issuerID names an issuer by its key: a token stays good when the issuer gets a new certificate.
func (c *wgIssuerCert) issuerID() [8]byte { return rootKeyID(c.Key[:]) }

func signIssuerCert(c wgIssuerCert, root ed25519.PrivateKey) []byte {
	id := rootKeyID(root.Public().(ed25519.PublicKey))
	b := appendInner(nil, certSerial, binary.BigEndian.AppendUint64(nil, c.Serial))
	b = appendInner(b, issuerKeyField, c.Key[:])
	b = appendCertTime(b, certNotBefore, c.NotBefore)
	b = appendCertTime(b, certNotAfter, c.NotAfter)
	b = appendInner(b, certRootID, id[:])
	b = appendInner(b, issuerLifetime, binary.BigEndian.AppendUint64(nil, uint64(c.Lifetime/time.Second)))
	return sealCert(issuerContext, b, root)
}

func parseIssuerCert(b []byte) (_ *wgIssuerCert, tbs, sig []byte, err error) {
	defer recoverInput("wg-mesh issuer certificate", &err)
	c, n := &wgIssuerCert{}, 0
	tbs, sig, err = certFields(b, errIssuer, 0, func(typ uint8, x []byte) error {
		size, ok := map[uint8]int{certSerial: 8, issuerKeyField: 32, certNotBefore: 8, certNotAfter: 8, certRootID: 8, issuerLifetime: 8}[typ]
		if !ok {
			if typ >= 128 {
				return fmt.Errorf("%w: unknown critical field %d", errIssuer, typ)
			}
			return nil
		}
		if len(x) != size {
			return errIssuer
		}
		n++
		switch typ {
		case certSerial:
			c.Serial = binary.BigEndian.Uint64(x)
		case issuerKeyField:
			c.Key = [32]byte(x)
		case certNotBefore:
			c.NotBefore = certTime(x)
		case certNotAfter:
			c.NotAfter = certTime(x)
		case certRootID:
			c.RootID = [8]byte(x)
		case issuerLifetime:
			s := binary.BigEndian.Uint64(x)
			if s < uint64(issuerMinLifetime/time.Second) || s > uint64(issuerMaxLifetime/time.Second) {
				return errIssuer
			}
			c.Lifetime = time.Duration(s) * time.Second
		}
		return nil
	})
	if err == nil && n != 6 {
		err = errIssuer
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return c, tbs, sig, nil
}

// verifyIssuer checks an issuer's certificate at time now.
func (t *meshTrust) verifyIssuer(b []byte, now time.Time) (*wgIssuerCert, error) {
	c, tbs, sig, err := parseIssuerCert(b)
	if err != nil {
		return nil, err
	}
	root := t.root(c.RootID)
	switch {
	case root == nil:
		return nil, errors.New("the issuer's certificate is signed by an unknown root")
	case !ed25519.Verify(root, signedWith(issuerContext, tbs), sig):
		return nil, errors.New("the issuer's certificate has a bad signature")
	case now.Before(c.NotBefore):
		return nil, fmt.Errorf("the issuer's certificate is not valid before %s", c.NotBefore.Format(time.RFC3339))
	case !now.Before(c.NotAfter):
		return nil, fmt.Errorf("the issuer's certificate expired %s", c.NotAfter.Format(time.RFC3339))
	case t.revokedSerial(c.RootID, c.Serial):
		return nil, fmt.Errorf("the issuer's certificate (serial %d) is revoked", c.Serial)
	}
	return c, nil
}

// ---------------------------------------------------------------- grants

// wgGrant is the root's part of a join token: a certificate without keys. Who has the token's
// private key may bind keys of his own to it between NotBefore and NotAfter.
type wgGrant struct {
	wgCert
	Token  [32]byte
	Issuer [8]byte
	Uses   uint32
}

func signGrant(g wgGrant, root ed25519.PrivateKey) []byte {
	g.RootID = rootKeyID(root.Public().(ed25519.PublicKey))
	var b []byte
	// the fields of a certificate without the two keys
	for t := g.tbs(); len(t) > 0; {
		n := 3 + int(binary.BigEndian.Uint16(t[1:]))
		if t[0] != certWGKey && t[0] != certSignKey {
			b = append(b, t[:n]...)
		}
		t = t[n:]
	}
	b = appendInner(b, grantToken, g.Token[:])
	b = appendInner(b, grantIssuer, g.Issuer[:])
	b = appendInner(b, grantUses, binary.BigEndian.AppendUint32(nil, g.Uses))
	return sealCert(grantContext, b, root)
}

func parseGrant(b []byte) (_ *wgGrant, tbs, sig []byte, err error) {
	defer recoverInput("wg-mesh grant", &err)
	c, seen, tbs, sig, err := parseCertFields(b)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, need := range []uint8{certSerial, certSiteID, certRole, certNotBefore, certNotAfter, certRootID, certASN, certRenew, grantToken, grantIssuer, grantUses} {
		if !seen[need] {
			return nil, nil, nil, fmt.Errorf("%w: field %d of the grant missing", errCert, need)
		}
	}
	if seen[certWGKey] || seen[certSignKey] {
		return nil, nil, nil, errCert
	}
	g := &wgGrant{wgCert: *c}
	_, _, err = certFields(b, errCert, certRT, func(typ uint8, x []byte) error {
		switch {
		case typ == grantToken && len(x) == 32:
			g.Token = [32]byte(x)
		case typ == grantIssuer && len(x) == 8:
			g.Issuer = [8]byte(x)
		case typ == grantUses && len(x) == 4:
			g.Uses = binary.BigEndian.Uint32(x)
		case typ >= grantToken && typ <= grantUses:
			return errCert
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return g, tbs, sig, nil
}

// wgBinding ties the keys that a site made itself to a grant.
type wgBinding struct {
	WGKey, SignKey [32]byte
	Sig            []byte
}

func bindingSigned(grant []byte, wg, sign [32]byte) []byte {
	h := sha256.Sum256(grant)
	return slices.Concat([]byte(bindingContext), h[:], wg[:], sign[:])
}

func bindGrant(grant []byte, wg, sign [32]byte, token ed25519.PrivateKey) wgBinding {
	return wgBinding{wg, sign, ed25519.Sign(token, bindingSigned(grant, wg, sign))}
}

func (w wgBinding) append(b []byte) []byte {
	b = appendInner(b, certWGKey, w.WGKey[:])
	b = appendInner(b, certSignKey, w.SignKey[:])
	return appendInner(b, certBinding, w.Sig)
}

// ---------------------------------------------------------------- issued certificates

// wgChain is how a certificate from an issuer follows from the root.
type wgChain struct {
	Issued, Joined time.Time // Joined: of a grant
	Issuer         *wgIssuerCert
	issuerRaw      []byte
	base           []byte
	grant          *wgGrant
	binding        wgBinding
}

// rootPart is what stays the same over all renewals.
func (h *wgChain) rootPart() []byte {
	b := appendInner(nil, certBase, h.base)
	if h.grant != nil {
		b = h.binding.append(b)
	}
	return b
}

// certRootPart is the root's part of any certificate: two certificates with the same one are
// the same certificate at different times.
func certRootPart(raw []byte, c *wgCert) []byte {
	if c.chain != nil {
		return c.chain.rootPart()
	}
	return appendInner(nil, certBase, raw)
}

// issued is the last certificate date of c: what its lifetime counts from.
func (c *wgCert) issued() time.Time {
	if c.chain != nil {
		return c.chain.Issued
	}
	return c.NotBefore
}

func (c *wgCert) joined() time.Time {
	if c.chain != nil {
		return c.chain.Joined
	}
	return time.Time{}
}

func parseIssuedCert(b []byte) (_ *wgCert, _, _ []byte, err error) {
	defer recoverInput("wg-mesh issued certificate", &err)
	h, end := &wgChain{}, time.Time{}
	seen := map[uint8]bool{}
	tbs, sig, err := certFields(b, errCert, 0, func(typ uint8, x []byte) error {
		seen[typ] = true
		size, ok := map[uint8]int{certBase: len(x), certIssuer: len(x), certIssued: 8, certJoined: 8, certNotAfter: 8,
			certWGKey: 32, certSignKey: 32, certBinding: ed25519.SignatureSize}[typ]
		if !ok {
			if typ >= 128 {
				return fmt.Errorf("%w: unknown critical field %d", errCert, typ)
			}
			return nil
		}
		if len(x) != size {
			return errCert
		}
		switch typ {
		case certBase:
			h.base = bytes.Clone(x)
		case certIssuer:
			h.issuerRaw = bytes.Clone(x)
		case certIssued:
			h.Issued = certTime(x)
		case certJoined:
			h.Joined = certTime(x)
		case certNotAfter:
			end = certTime(x)
		case certWGKey:
			h.binding.WGKey = [32]byte(x)
		case certSignKey:
			h.binding.SignKey = [32]byte(x)
		case certBinding:
			h.binding.Sig = bytes.Clone(x)
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	joins := seen[certBinding]
	if !seen[certBase] || !seen[certIssuer] || !seen[certIssued] || !seen[certNotAfter] ||
		seen[certJoined] != joins || seen[certWGKey] != joins || seen[certSignKey] != joins {
		return nil, nil, nil, errCert
	}
	if h.Issuer, _, _, err = parseIssuerCert(h.issuerRaw); err != nil {
		return nil, nil, nil, err
	}
	var c wgCert
	if joins {
		if h.grant, _, _, err = parseGrant(h.base); err != nil {
			return nil, nil, nil, err
		}
		c = h.grant.wgCert
		c.WGKey, c.SignKey = h.binding.WGKey, h.binding.SignKey
	} else {
		if len(h.base) > 0 && h.base[0] == certBase {
			return nil, nil, nil, errCert // of the root, not of an issuer
		}
		p, _, _, err := parseCert(h.base)
		if err != nil {
			return nil, nil, nil, err
		}
		c = *p
	}
	c.NotAfter, c.chain = end, h
	return &c, tbs, sig, nil
}

// check verifies the chain of c: every signature, and that the issuer stayed inside of what the
// root allowed it and the site. Nothing here depends on the time of now.
func (h *wgChain) check(c *wgCert, root ed25519.PublicKey, tbs, sig []byte) error {
	_, itbs, isig, err := parseIssuerCert(h.issuerRaw)
	if err != nil {
		return err
	}
	var btbs, bsig []byte
	context := certContext
	if h.grant != nil {
		_, btbs, bsig, err = parseGrant(h.base)
		context = grantContext
	} else {
		_, btbs, bsig, err = parseCert(h.base)
	}
	i := h.Issuer
	switch {
	case err != nil:
		return err
	case i.RootID != c.RootID:
		return errors.New("its issuer belongs to another root")
	case !ed25519.Verify(root, signedWith(context, btbs), bsig) || !ed25519.Verify(root, signedWith(issuerContext, itbs), isig):
		return errors.New("bad signature of the root in it")
	case h.grant != nil && !ed25519.Verify(h.grant.Token[:], bindingSigned(h.base, c.WGKey, c.SignKey), h.binding.Sig):
		return errors.New("bad signature of the join token in it")
	case !ed25519.Verify(i.Key[:], signedWith(issuedContext, tbs), sig):
		return errors.New("bad signature of the issuer")
	case c.RenewUntil.IsZero() || c.NotAfter.After(c.RenewUntil):
		return errors.New("prolonged beyond what the root allows")
	case c.NotAfter.After(i.NotAfter) || h.Issued.Before(i.NotBefore) || h.Issued.After(c.NotAfter) || c.NotAfter.Sub(h.Issued) > i.Lifetime:
		return errors.New("prolonged beyond what the issuer may")
	case h.grant != nil && (h.Joined.Before(c.NotBefore) || h.Joined.After(h.grant.NotAfter) || h.Joined.After(h.Issued.Add(grantClockSlack))):
		return errors.New("joined outside of the time of its token")
	}
	return nil
}

// ---------------------------------------------------------------- issuing

// wgIssuer is an issuer with its private key, on an anchor.
type wgIssuer struct {
	Cert *wgIssuerCert
	raw  []byte
	key  ed25519.PrivateKey
}

func newWGIssuer(raw []byte, key ed25519.PrivateKey, t *meshTrust, now time.Time) (*wgIssuer, error) {
	c, err := t.verifyIssuer(raw, now)
	if err != nil {
		return nil, err
	}
	if c.Key != [32]byte(key.Public().(ed25519.PublicKey)) {
		return nil, errors.New("the issuer's certificate is for another key")
	}
	return &wgIssuer{c, raw, key}, nil
}

// end is how far a certificate can be prolonged now.
func (i *wgIssuer) end(until, now time.Time) time.Time {
	end := now.Add(i.Cert.Lifetime)
	for _, t := range []time.Time{i.Cert.NotAfter, until} {
		if t.Before(end) {
			end = t
		}
	}
	return end.UTC().Truncate(time.Second)
}

func (i *wgIssuer) seal(rootPart []byte, issued, joined, end time.Time) ([]byte, error) {
	b := appendInner(slices.Clone(rootPart), certIssuer, i.raw)
	b = appendCertTime(b, certIssued, issued)
	if !joined.IsZero() {
		b = appendCertTime(b, certJoined, joined)
	}
	b = sealCert(issuedContext, appendCertTime(b, certNotAfter, end), i.key)
	if len(b) > enrollMaxCert {
		return nil, fmt.Errorf("the certificate would have %d octets, more than the %d that fit an enrollment: use fewer route targets", len(b), enrollMaxCert)
	}
	return b, nil
}

// renew prolongs an authentic certificate, which may have expired. The caller has checked that
// it is not revoked and who presents it.
func (i *wgIssuer) renew(raw []byte, c *wgCert, now time.Time) ([]byte, error) {
	now = now.UTC().Truncate(time.Second)
	end := i.end(c.RenewUntil, now)
	switch {
	case c.RenewUntil.IsZero():
		return nil, errors.New("the root has not approved renewals of this certificate")
	case !now.Before(c.RenewUntil):
		return nil, fmt.Errorf("the root approved renewals until %s", c.RenewUntil.Format(time.RFC3339))
	case c.RootID != i.Cert.RootID:
		return nil, errors.New("the issuer belongs to another root")
	case !end.After(c.NotAfter) && end.Before(i.Cert.NotAfter.Truncate(time.Second)) && end.Before(c.RenewUntil.Truncate(time.Second)):
		// not yet: what the site has lasts longer than what it would get
		return nil, fmt.Errorf("it is good until %s already, longer than the %v that this issuer gives: it is prolonged from %s on",
			c.NotAfter.Format(time.RFC3339), i.Cert.Lifetime, c.NotAfter.Add(-i.Cert.Lifetime).Format(time.RFC3339))
	case !end.After(c.NotAfter) && !end.Before(c.RenewUntil.Truncate(time.Second)):
		return nil, fmt.Errorf("the root approved renewals until %s, and it is good until then already", c.RenewUntil.Format(time.RFC3339))
	case !end.After(c.NotAfter):
		return nil, fmt.Errorf("it is good until %s already, and the issuer can go no further", c.NotAfter.Format(time.RFC3339))
	}
	return i.seal(certRootPart(raw, c), now, c.joined(), end)
}

// wgJoinRequest is what a site with a token sends: the grant and its binding.
type wgJoinRequest struct {
	Raw     []byte
	Grant   *wgGrant
	binding wgBinding
	tbs     []byte
	sig     []byte
}

func joinRequestBytes(grant []byte, w wgBinding) []byte {
	return w.append(appendInner(nil, certBase, grant))
}

func parseJoinRequest(b []byte) (_ *wgJoinRequest, err error) {
	defer recoverInput("wg-mesh join request", &err)
	q := &wgJoinRequest{Raw: bytes.Clone(b)}
	rest, n := b, 0
	for _, want := range []struct {
		typ  uint8
		size int
	}{{certBase, -1}, {certWGKey, 32}, {certSignKey, 32}, {certBinding, ed25519.SignatureSize}} {
		if len(rest) < 3 || rest[0] != want.typ {
			return nil, errCert
		}
		l := int(binary.BigEndian.Uint16(rest[1:]))
		if len(rest) < 3+l || want.size >= 0 && l != want.size {
			return nil, errCert
		}
		x := rest[3 : 3+l]
		switch want.typ {
		case certBase:
			if q.Grant, q.tbs, q.sig, err = parseGrant(x); err != nil {
				return nil, err
			}
			n = l
		case certWGKey:
			q.binding.WGKey = [32]byte(x)
		case certSignKey:
			q.binding.SignKey = [32]byte(x)
		case certBinding:
			q.binding.Sig = bytes.Clone(x)
		}
		rest = rest[3+l:]
	}
	if len(rest) != 0 || n == 0 {
		return nil, errCert
	}
	return q, nil
}

func (q *wgJoinRequest) grantRaw() []byte {
	return q.Raw[3 : 3+int(binary.BigEndian.Uint16(q.Raw[1:]))]
}

// checkJoin checks a request against the root and the issuer, without regard to the time and to
// how often the token was used.
func (i *wgIssuer) checkJoin(q *wgJoinRequest, t *meshTrust) error {
	g := q.Grant
	root := t.root(g.RootID)
	switch {
	case root == nil || g.RootID != i.Cert.RootID:
		return errors.New("the token is from another root")
	case !ed25519.Verify(root, signedWith(grantContext, q.tbs), q.sig):
		return errors.New("the token's grant has a bad signature")
	case !ed25519.Verify(g.Token[:], bindingSigned(q.grantRaw(), q.binding.WGKey, q.binding.SignKey), q.binding.Sig):
		return errors.New("the keys are not signed with the token")
	case g.Issuer != i.Cert.issuerID():
		return errors.New("the token is for another issuer")
	case t.revokedSerial(g.RootID, g.Serial):
		return fmt.Errorf("the token (serial %d) is revoked", g.Serial)
	case g.Role != certRoleSpoke && g.Role != certRoleAnchor:
		return errors.New("the token has an unknown role")
	case q.binding.WGKey == [32]byte{} || q.binding.SignKey == [32]byte{} || q.binding.WGKey == q.binding.SignKey:
		return errors.New("the site's keys are unusable")
	}
	return nil
}

// join makes the first certificate of a site that came with a token.
func (i *wgIssuer) join(q *wgJoinRequest, joined, now time.Time) ([]byte, error) {
	now, joined = now.UTC().Truncate(time.Second), joined.UTC().Truncate(time.Second)
	end := i.end(q.Grant.RenewUntil, now)
	if !end.After(now) {
		return nil, fmt.Errorf("the root approved this site until %s", q.Grant.RenewUntil.Format(time.RFC3339))
	}
	return i.seal(q.Raw, now, joined, end)
}

// ---------------------------------------------------------------- used tokens

// wgTokenBook remembers which tokens were used, by the hash of their public key. It is written
// before the answer is sent. When it is lost, nobody knows any more which tokens were used: then
// only those made after Began are taken.
type wgTokenBook struct {
	Began int64                   `json:"began"` // Unix time
	Used  map[string]*wgTokenUsed `json:"used,omitempty"`
}

type wgTokenUsed struct {
	Site string       `json:"site"`
	End  int64        `json:"end"` // of the token
	By   []wgTokenUse `json:"by"`
}

type wgTokenUse struct {
	Keys   string `json:"keys"` // hash of the keys that were bound
	Joined int64  `json:"joined"`
}

const (
	tokenBookMax  = 4096
	tokenBookKeep = 30 * 24 * time.Hour // after the end of a token, for answers that were lost
	tokenMaxUses  = 16
	tokenMaxValid = 30 * 24 * time.Hour
)

func tokenHash(b ...[]byte) string {
	h := sha256.Sum256(slices.Concat(b...))
	return fmt.Sprintf("%x", h[:])
}

// use says when the site joined, and whether the book changed. The same keys may come again:
// the answer may have been lost. Nothing is changed by an error.
func (b *wgTokenBook) use(q *wgJoinRequest, now time.Time) (joined time.Time, changed bool, err error) {
	g := q.Grant
	token, keys := tokenHash(g.Token[:]), tokenHash(q.binding.WGKey[:], q.binding.SignKey[:])
	u := b.Used[token]
	if u != nil {
		for _, x := range u.By {
			if x.Keys == keys {
				return time.Unix(x.Joined, 0).UTC(), false, nil
			}
		}
	}
	switch {
	case g.NotBefore.Unix() < b.Began:
		return joined, false, errors.New("the token is older than this issuer's record of used tokens: make a new one")
	case now.Add(grantClockSlack).Before(g.NotBefore):
		return joined, false, fmt.Errorf("the token is not valid before %s", g.NotBefore.Format(time.RFC3339))
	case !now.Before(g.NotAfter):
		return joined, false, fmt.Errorf("the token expired %s", g.NotAfter.Format(time.RFC3339))
	case u != nil && uint32(len(u.By)) >= g.Uses || g.Uses == 0 || g.Uses > tokenMaxUses:
		return joined, false, errors.New("the token has been used already")
	}
	if u == nil {
		for k, x := range b.Used {
			if now.Unix() > x.End+int64(tokenBookKeep/time.Second) {
				delete(b.Used, k)
			}
		}
		if len(b.Used) >= tokenBookMax {
			return joined, false, errors.New("too many tokens were used lately")
		}
		if b.Used == nil {
			b.Used = map[string]*wgTokenUsed{}
		}
		u = &wgTokenUsed{Site: g.SiteID.String(), End: g.NotAfter.Unix()}
		b.Used[token] = u
	}
	joined = now.UTC().Truncate(time.Second)
	if joined.Before(g.NotBefore) {
		joined = g.NotBefore
	}
	u.By = append(u.By, wgTokenUse{keys, joined.Unix()})
	return joined, true, nil
}

// forget takes back the last use, when it could not be written.
func (b *wgTokenBook) forget(q *wgJoinRequest) {
	token := tokenHash(q.Grant.Token[:])
	if u := b.Used[token]; u != nil && len(u.By) > 0 {
		if u.By = u.By[:len(u.By)-1]; len(u.By) == 0 {
			delete(b.Used, token)
		}
	}
}
