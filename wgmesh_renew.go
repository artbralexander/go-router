package main

// Renewal of certificates and the use of join tokens (docs/wg-mesh-internals.md, "Renewal" and
// "Join tokens"): what a site asks an anchor that has an issuer, and what that answers. The
// certificates are in wgmesh_issuer.go.
//
// The messages are those of enrollment with other types: the same Noise pattern, sizes, port
// and limits. They need no tunnel, so a router whose certificate has expired can still renew it
// while the root's approval lasts.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	wgCertRequest = 3 // after enrollRequest and enrollReply
	wgCertReply   = 4

	// enFlagJoin in a wgCertRequest: it has the grant of a token instead of a certificate.
	enFlagJoin = 8

	renewFirstRetry = 2 * time.Second
	renewMaxRetry   = time.Hour
	renewDeadRetry  = time.Minute // without a valid certificate the router is out of the mesh
	renewWindow     = 10 * 24 * time.Hour

	keyRenewedSuffix = ".renewed"
	tokenBookFile    = "wg-issuer.json"
)

// ---------------------------------------------------------------- when

// renewable says why an issuer cannot prolong a certificate, "" when it can.
func renewable(c *wgCert) string {
	switch {
	case c.RenewUntil.IsZero():
		return "the root has not approved renewals: issue the next certificate by hand"
	case !c.NotAfter.Before(c.RenewUntil):
		return "this is the last renewal that the root approved: issue the next certificate by hand"
	}
	return ""
}

// renewAt is when a certificate is due: in the last third of its time, at most ten days before
// its end. Sites that were made together ask at different times.
func renewAt(c *wgCert) time.Time {
	window := min(c.NotAfter.Sub(c.issued())/3, renewWindow)
	h := sha256.Sum256(addrBytes(c.SiteID))
	spread := time.Duration(float64(window) / 4 * float64(binary.BigEndian.Uint16(h[:])) / 65536)
	return c.NotAfter.Add(spread - window)
}

// expiryWarning is how long before its end a certificate deserves a warning. One that is
// renewed by itself is a reason only when that should have happened long ago.
func expiryWarning(c *wgCert) time.Duration {
	if renewable(c) == "" {
		return min(c.NotAfter.Sub(c.issued())/6, renewWindow/2, certWarnWindow)
	}
	return certWarnWindow
}

// ---------------------------------------------------------------- key store

// siteCertificate is the certificate to use under a name: the one that was imported, or what
// became of it by renewals, which is kept beside it and never replaces it.
func (s *keyStore) siteCertificate(name string, t *meshTrust, now time.Time) ([]byte, error) {
	orig, err := s.certificate(name)
	if err != nil {
		return nil, err
	}
	o, _, _, err := parseCert(orig)
	if err != nil {
		return orig, nil // whoever uses it says what is wrong
	}
	raw, err := s.certificate(name + keyRenewedSuffix)
	if err != nil || len(raw) == 0 || raw[0] != certBase {
		return orig, nil
	}
	c, err := t.authentic(raw)
	if err != nil || !bytes.Equal(certRootPart(raw, c), certRootPart(orig, o)) {
		return orig, nil // of a certificate that had the name before
	}
	later := c.NotAfter.After(o.NotAfter)
	switch good, was := t.current(c, now) == nil, t.current(o, now) == nil; {
	case good != was:
		later = good
	case !good: // both have ended: an issuer prolongs the one that is not revoked
		later = later && !t.revokedSerial(c.RootID, c.chain.Issuer.Serial)
	}
	if later {
		return raw, nil
	}
	return orig, nil
}

// ---------------------------------------------------------------- client

// certWant is the certificate that the worker wants prolonged.
type certWant struct {
	Priv    secretKey
	Pub     [32]byte
	ASN     uint32
	Raw     []byte
	Cert    *wgCert
	Trust   meshTrust
	Anchors []enrollAnchorConf
}

// certClient asks the anchors in turn. It works without the rest of enrollment, which is silent
// while this router has no valid certificate.
type certClient struct {
	want    *certWant
	got     []byte
	pending []*enrollPending
	next    time.Time
	backoff time.Duration
	tries   int
	asked   netip.AddrPort
	reason  string
}

// wantCert sets what to ask for; nil: nothing.
func (e *wgEnroll) wantCert(w *certWant) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := &e.cert
	if w == nil || c.want == nil || c.want.Pub != w.Pub || !bytes.Equal(c.want.Raw, w.Raw) {
		*c = certClient{backoff: renewFirstRetry}
	}
	c.want = w
}

// gotCert is the renewed certificate that came, until wantCert has another wish.
func (e *wgEnroll) gotCert() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cert.got
}

type certTarget struct {
	to  netip.AddrPort
	key [32]byte
}

func (e *wgEnroll) certTargets(w *certWant) (out []certTarget) {
	for _, ac := range w.Anchors {
		keys := [][32]byte{ac.Key}
		for _, a := range e.anchors {
			if a.Pin == ac.Key {
				keys = a.keys()
			}
		}
		for _, k := range keys {
			for _, to := range ac.Asks {
				out = append(out, certTarget{to, k})
			}
		}
	}
	return out
}

// certTick sends a request that is due. Caller holds mu.
func (e *wgEnroll) certTick(now time.Time) {
	c := &e.cert
	if c.want == nil || c.got != nil || now.Before(c.next) {
		return
	}
	targets := e.certTargets(c.want)
	if len(targets) == 0 {
		c.reason = `there is no "anchor" line to ask`
		return
	}
	x := targets[c.tries%len(targets)]
	c.tries++
	wait := c.backoff
	if c.tries%len(targets) == 0 {
		c.backoff = min(renewMaxRetry, 2*c.backoff)
		if c.reason == "" {
			c.reason = "no answer yet: an anchor answers only when it has an issuer that may prolong this certificate"
		}
	}
	if left := c.want.Cert.NotAfter.Sub(now); left <= 0 {
		wait = min(wait, renewDeadRetry)
	} else {
		wait = min(wait, max(renewFirstRetry, left/8))
	}
	c.next, c.asked = now.Add(e.jitter(wait)), x.to
	t, err := e.stampLocked(now)
	if err != nil {
		c.reason = err.Error()
		return
	}
	msg, p, err := sealEnroll(wgCertRequest, c.want.Priv, x.key, enrollInfo{Time: t, ASN: c.want.ASN, Cert: c.want.Raw}, nil)
	if err != nil {
		c.reason = err.Error()
		return
	}
	c.pending = append(c.pending, p)
	if len(c.pending) > enrollOutstanding {
		c.pending = slices.Delete(c.pending, 0, len(c.pending)-enrollOutstanding)
	}
	if e.ask != nil {
		if err := e.ask(x.to, msg); err != nil {
			c.reason = err.Error()
		}
	}
}

// certAnswer takes an answer to a request for a certificate. Caller holds mu.
func (e *wgEnroll) certAnswer(msg []byte, now time.Time) bool {
	c := &e.cert
	if c.want == nil || c.got != nil {
		return false
	}
	for _, p := range c.pending {
		info, err := p.open(msg)
		if err != nil {
			continue
		}
		n, err := c.want.Trust.verifyCert(info.Cert, now)
		switch {
		case err != nil:
			c.reason = "the answer is refused: " + err.Error()
		case !bytes.Equal(certRootPart(info.Cert, n), certRootPart(c.want.Raw, c.want.Cert)):
			c.reason = "the answer is refused: it is another certificate"
		case !n.NotAfter.After(c.want.Cert.NotAfter):
			c.reason = "the answer is refused: it ends no later"
		default:
			c.got, c.reason, c.pending = bytes.Clone(info.Cert), "", nil
			e.wake()
		}
		return true
	}
	return false
}

// ---------------------------------------------------------------- issuer

// certIssuing is the issuer's side of an anchor.
type certIssuing struct {
	book *wgTokenBook // nil: it cannot be read, and no token is taken
	save func(*wgTokenBook) error
}

// certAsk takes a wgCertRequest. Nothing that is refused is answered, and a request that was
// recorded and sent again changes nothing: a renewal must be newer than the last request of its
// site, and a token is bound to the keys that came with it. Caller holds mu.
func (e *wgEnroll) certAsk(from enrollFrom, msg []byte, now time.Time) (string, string) {
	c := e.conf
	if c == nil || !c.Server {
		return "idle", "the mesh is idle"
	}
	ids := append([]enrollIdentity{{Priv: c.Priv, Pub: c.Pub}}, c.Also...)
	i := slices.IndexFunc(ids, func(x enrollIdentity) bool { return enrollCheap(wgCertRequest, x.Pub, msg) })
	if i < 0 { // for the operator's test
		e.refusals.add(enrollRefusal(from.Addr, "other-key", "the request is sealed to another key than this anchor's", now))
		return "malformed", ""
	}
	if !e.allowed(from.Addr.Addr(), now) {
		return "rate-limited", "too many requests"
	}
	o, err := openEnroll(wgCertRequest, ids[i].Priv, ids[i].Pub, msg)
	if err != nil {
		return "undecryptable", err.Error()
	}
	if c.Issuer == nil {
		return "no-issuer", certClaim(o) + "it asks for a certificate, and this anchor has no issuer"
	}
	res, raw, why := "renewed", []byte(nil), ""
	if o.Info.Join {
		res = "joined"
		raw, why = e.certJoin(from, o, now)
	} else {
		raw, why = e.certRenew(from, o, now)
	}
	if why != "" {
		return "not-" + res, why
	}
	answer, err := o.reply(enrollInfo{ASN: c.ASN, DiscoveryOnly: c.DiscoveryOnly, Cert: raw})
	if err != nil {
		return "not-" + res, err.Error()
	}
	if c, _, _, err := parseCert(raw); err == nil {
		e.refusals.taken(refusalKind("not-"+res), c.SiteID.String(), "")
	}
	if e.send != nil {
		e.send(from, answer)
	}
	return res, ""
}

// certClaim is the site that asks for a certificate, as it says: for a message.
func certClaim(o *enrollOpened) string {
	if !o.Info.Join {
		return enrollClaim(o.Info.Cert)
	}
	if q, err := parseJoinRequest(o.Info.Cert); err == nil {
		return "site " + q.Grant.SiteID.String() + ": "
	}
	return ""
}

func (e *wgEnroll) certRenew(from enrollFrom, o *enrollOpened, now time.Time) ([]byte, string) {
	c := e.conf
	cert, err := c.Trust.authentic(o.Info.Cert)
	if err != nil {
		return nil, certClaim(o) + err.Error()
	}
	id := cert.SiteID
	last := e.seen[id]
	if r := e.sites[id]; r != nil {
		last = r.Time
	}
	switch {
	case cert.WGKey != o.Static:
		return nil, fmt.Sprintf("site %s: certificate is for another WireGuard key", id)
	case cert.ASN != 0 && cert.ASN != o.Info.ASN:
		return nil, fmt.Sprintf("site %s: the AS %d is not the certificate's", id, o.Info.ASN)
	case o.Info.Time <= last:
		return nil, fmt.Sprintf("site %s: not newer than its last request", id)
	}
	// an expired certificate is good enough here, a revoked one or one of a revoked issuer not
	at := now
	if !at.Before(cert.NotAfter) {
		at = cert.NotAfter.Add(-time.Second)
	}
	if err := c.Trust.current(cert, at); err != nil {
		return nil, fmt.Sprintf("site %s: %v", id, err)
	}
	raw, err := c.Issuer.renew(o.Info.Cert, cert, now)
	if err != nil {
		return nil, fmt.Sprintf("site %s: %v", id, err)
	}
	if o.Info.Time > uint64(cert.RenewUntil.Add(enrollClockSlack).UnixMilli()) {
		return nil, fmt.Sprintf("site %s: its clock is more than a day past the end of its approval", id)
	}
	if r := e.sites[id]; r != nil {
		r.Time = o.Info.Time
	} else {
		e.remember(id, o.Info.Time)
	}
	e.dirty = true
	slog.Info("wireguard mesh: certificate renewed", "site", id, "serial", cert.Serial, "from", from.Addr)
	return raw, ""
}

func (e *wgEnroll) certJoin(from enrollFrom, o *enrollOpened, now time.Time) ([]byte, string) {
	c := e.conf
	q, err := parseJoinRequest(o.Info.Cert)
	if err != nil {
		return nil, err.Error()
	}
	id := q.Grant.SiteID
	if err := c.Issuer.checkJoin(q, &c.Trust); err != nil {
		return nil, fmt.Sprintf("site %s: %v", id, err)
	}
	switch {
	case q.binding.WGKey != o.Static:
		return nil, fmt.Sprintf("site %s: the token was bound to another WireGuard key", id)
	case id == c.ID || q.Grant.ASN == c.ASN:
		return nil, fmt.Sprintf("site %s: the token has the site ID or the AS of this anchor", id)
	case !id.IsGlobalUnicast() || id.Is4In6() || id.Is4() != c.ID.Is4():
		return nil, fmt.Sprintf("site %s: the token's site ID is not a unicast address of our family", id)
	case e.issuing.book == nil || e.issuing.save == nil:
		return nil, fmt.Sprintf("site %s: this anchor cannot read its record of used tokens (%s)", id, tokenBookFile)
	}
	joined, changed, err := e.issuing.book.use(q, now)
	if err != nil {
		return nil, fmt.Sprintf("site %s: %v", id, err)
	}
	raw, err := c.Issuer.join(q, joined, now)
	if err == nil && changed {
		err = e.issuing.save(e.issuing.book) // before the answer: a token must not be good twice after a crash
	}
	if err != nil {
		if changed {
			e.issuing.book.forget(q)
		}
		return nil, fmt.Sprintf("site %s: %v", id, err)
	}
	if changed {
		slog.Info("wireguard mesh: site joined with a token", "site", id, "serial", q.Grant.Serial, "remote_as", q.Grant.ASN, "role", certRoleName(q.Grant.Role), "from", from.Addr, "fingerprint", keyFingerprint(o.Static[:]))
	}
	return raw, ""
}

// ---------------------------------------------------------------- worker

// wgRenewStatus is what the operator sees of our own certificate.
type wgRenewStatus struct {
	Serial   uint64
	Expires  time.Time
	Approved time.Time `json:",omitzero"` // until when it can be prolonged
	Renewed  time.Time `json:",omitzero"` // last
	Due      time.Time `json:",omitzero"`
	Issuer   uint64    `json:",omitempty"` // serial of the issuer that signed it
	Tries    int       `json:",omitempty"`
	Asked    string    `json:",omitempty"`
	Reason   string    `json:",omitempty"`
}

// wgIssuerStatus is what the operator sees of an anchor's issuer.
type wgIssuerStatus struct {
	Serial      uint64
	Fingerprint string
	Expires     time.Time
	Lifetime    string
	TokensUsed  int
	Problem     string `json:",omitempty"`
}

// certPass keeps our certificate alive. It runs before anything needs the certificate, and also
// while the mesh is idle for want of a valid one.
func (w *wgWorker) certPass(now time.Time) {
	m := w.cfg.WGMesh
	w.issuerPass(now)
	if m.SharedSecretKey != "" || m.Certificate == "" {
		w.enroll.wantCert(nil)
		w.renewal.Store(nil)
		return
	}
	idName, name := m.IdentityKey, m.Certificate
	if w.rot != nil && w.rot.Done {
		idName, name = w.rot.KeyName, w.rot.CertName
	}
	st := &wgRenewStatus{}
	want, err := w.certWant(idName, name, now, st)
	if err != nil {
		st.Reason = err.Error()
	}
	if want != nil {
		got := w.enroll.gotCert()
		if got == nil && w.issuer != nil {
			if raw, err := w.issuer.renew(want.Raw, want.Cert, now); err == nil {
				got = raw
			} else {
				st.Reason = "our own issuer cannot renew it: " + err.Error()
			}
		}
		if got != nil {
			c, err := w.trust.verifyCert(got, now)
			if err == nil && bytes.Equal(certRootPart(got, c), certRootPart(want.Raw, want.Cert)) {
				if err = w.keys.replace(name+keyRenewedSuffix, keyKindCert, got); err == nil {
					slog.Info("wireguard mesh: our certificate was renewed", "serial", c.Serial, "until", c.NotAfter, "issuer", c.chain.Issuer.Serial)
					want = nil
					*st = wgRenewStatus{}
					st.fill(c)
				}
			}
			if err != nil {
				w.note("certificate renewal", err)
			}
		}
	}
	w.enroll.wantCert(want)
	if want != nil {
		w.enroll.mu.Lock()
		c := &w.enroll.cert
		st.Tries = c.tries
		if c.asked.IsValid() {
			st.Asked = c.asked.String()
		}
		if c.reason != "" {
			st.Reason = c.reason
		}
		w.enroll.mu.Unlock()
	}
	w.renewal.Store(st)
}

func (s *wgRenewStatus) fill(c *wgCert) {
	s.Serial, s.Expires, s.Approved = c.Serial, c.NotAfter, c.RenewUntil
	if c.chain != nil {
		s.Renewed, s.Issuer = c.chain.Issued, c.chain.Issuer.Serial
	}
	if s.Reason = renewable(c); s.Reason == "" {
		s.Due = renewAt(c)
	}
}

// certWant is our certificate when it is due for a renewal, else nil.
func (w *wgWorker) certWant(idName, name string, now time.Time, st *wgRenewStatus) (*certWant, error) {
	raw, err := w.keys.siteCertificate(name, &w.trust, now)
	if err != nil {
		return nil, err
	}
	c, err := w.trust.authentic(raw)
	if err != nil {
		return nil, err
	}
	st.fill(c)
	if w.trust.revokedSerial(c.RootID, c.Serial) {
		return nil, fmt.Errorf("certificate %d is revoked", c.Serial)
	}
	if st.Reason != "" || now.Before(st.Due) {
		return nil, nil
	}
	priv, err := w.keys.wireguardKey(idName)
	if err != nil {
		return nil, err
	}
	pub, err := wgPublicKey(priv)
	if err != nil || pub != c.WGKey {
		return nil, errors.New("the certificate is not for the identity key")
	}
	asn := c.ASN
	if asn == 0 {
		asn = w.b.cfg.ASN
	}
	return &certWant{Priv: priv, Pub: pub, ASN: asn, Raw: raw, Cert: c, Trust: w.trust, Anchors: w.cfg.WGMesh.enrollAnchors(pub)}, nil
}

// issuerPass looks at the issuer of the configuration. Without a good one the anchor goes on as
// an anchor that has none.
func (w *wgWorker) issuerPass(now time.Time) {
	m := w.cfg.WGMesh
	w.issuer = nil
	if m.Issuer == nil || m.issuerProblem() != "" {
		w.issuerSt.Store(nil)
		return
	}
	st := &wgIssuerStatus{}
	defer w.issuerSt.Store(st)
	if w.book == nil {
		w.loadBook(now)
	}
	key, err := w.keys.signingKey(m.Issuer.Key)
	var raw []byte
	if err == nil {
		raw, err = w.keys.issuerCertificate(m.Issuer.Certificate)
	}
	if err == nil {
		w.issuer, err = newWGIssuer(raw, key, &w.trust, now)
	}
	if err != nil {
		st.Problem = err.Error()
		w.note("issuer", err)
		return
	}
	c := w.issuer.Cert
	st.Serial, st.Fingerprint, st.Expires, st.Lifetime = c.Serial, keyFingerprint(c.Key[:]), c.NotAfter, c.Lifetime.String()
	if w.book == nil {
		st.Problem = "no join token is taken: the record of used tokens (" + tokenBookFile + ") cannot be read. Repair or delete it; tokens made before that are refused then"
	} else {
		w.enroll.mu.Lock()
		st.TokensUsed = len(w.book.Used)
		w.enroll.mu.Unlock()
		if left := c.NotAfter.Sub(now); left < c.Lifetime {
			st.Problem = "the issuer's certificate ends soon, and what it signs ends with it: make a new one with the root (serial " + fmt.Sprint(c.Serial) + " has it now)"
		}
	}
}

func (w *wgWorker) loadBook(now time.Time) {
	path := filepath.Join(filepath.Dir(w.keys.dir), tokenBookFile)
	b, err := readTokenBook(path)
	if errors.Is(err, fs.ErrNotExist) {
		b = &wgTokenBook{Began: now.Unix()}
		err = b.write(path)
	}
	if err != nil {
		w.note("record of used tokens", err)
		return
	}
	w.book = b
	w.enroll.mu.Lock()
	w.enroll.issuing = certIssuing{book: b, save: func(b *wgTokenBook) error { return b.write(path) }}
	w.enroll.mu.Unlock()
}

func readTokenBook(path string) (*wgTokenBook, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b := &wgTokenBook{}
	if err := json.Unmarshal(data, b); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if b.Began == 0 {
		return nil, fmt.Errorf("%s: no beginning", filepath.Base(path))
	}
	for k, u := range b.Used {
		if u == nil {
			return nil, fmt.Errorf("%s: empty entry %s", filepath.Base(path), k)
		}
	}
	return b, nil
}

func (b *wgTokenBook) write(path string) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// ---------------------------------------------------------------- show

func (c *cliCtx) showWGCertificate(r *wgRenewStatus, i *wgIssuerStatus) {
	in := func(t time.Time) string {
		d := time.Until(t).Round(time.Minute)
		if d <= 0 {
			return "now"
		}
		return "in " + d.String()
	}
	if r != nil && r.Serial != 0 {
		fmt.Fprintf(c.out, "  Certificate %d ends %s", r.Serial, r.Expires.UTC().Format(time.RFC3339))
		if r.Issuer != 0 {
			fmt.Fprintf(c.out, ", renewed %s by issuer %d", r.Renewed.UTC().Format(time.RFC3339), r.Issuer)
		}
		fmt.Fprintln(c.out)
		if !r.Due.IsZero() {
			fmt.Fprintf(c.out, "    Renews itself %s, until %s\n", in(r.Due), r.Approved.UTC().Format(time.RFC3339))
		}
	}
	if r != nil && r.Reason != "" {
		try := ""
		if r.Tries > 0 {
			try = fmt.Sprintf(" (%d requests, last to %s)", r.Tries, r.Asked)
		}
		fmt.Fprintf(c.out, "    Renewal: %s%s\n", r.Reason, try)
	}
	if i != nil {
		if i.Serial != 0 {
			fmt.Fprintf(c.out, "  Issuer %d, key %s: ends %s, prolongs by %s, %d join tokens used\n", i.Serial, i.Fingerprint, i.Expires.UTC().Format(time.RFC3339), i.Lifetime, i.TokensUsed)
		}
		if i.Problem != "" {
			fmt.Fprintf(c.out, "    Issuer: %s\n", i.Problem)
		}
	}
}
