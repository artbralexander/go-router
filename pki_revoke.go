package main

// Revocation of certificates: "revocation-check crl ocsp none" in a trustpoint
// (docs/pki.md). Every certificate a peer sends below a CA certificate of the trustpoint
// is looked up in its issuer's revocation list, or asked for at the issuer's OCSP
// responder. The methods count in the order given: when one gives no answer, the next is
// tried, and "none" accepts. Without "none" a certificate that cannot be checked is
// refused.
//
// check never waits: while an answer is being fetched it returns errRevokePending, and
// the caller asks again. Nothing is fetched for a peer that has not proven to hold the
// key of a certificate of the CA; the URLs come from the CA, which signed them.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	revokeCRL  = "crl"
	revokeOCSP = "ocsp"
	revokeNone = "none"

	revokeFetchTime = 10 * time.Second // per URL
	revokeRetry     = time.Minute      // after a failure
	revokeRefresh   = time.Hour        // ask again for what is still valid, when it is used
	revokeMaxCRL    = 32 << 20
	revokeMaxOCSP   = 256 << 10
	revokeMaxKept   = 512
	revokeMaxBusy   = 8
)

var (
	errRevokePending = errors.New("the revocation check is running")
	errRevoked       = errors.New("revoked")
)

var revokeReasons = map[int]string{1: "key compromise", 2: "CA compromise", 3: "affiliation changed", 4: "superseded", 5: "cessation of operation", 6: "on hold", 9: "privilege withdrawn", 10: "AA compromise"}

func (a revokeAnswer) text() string {
	s := ""
	if !a.at.IsZero() {
		s = " since " + a.at.UTC().Format("2006-01-02")
	}
	if r := revokeReasons[a.reason]; r != "" {
		s += " (" + r + ")"
	}
	return s
}

// ---------------------------------------------------------------- revocation lists

type crlEntry struct {
	at     time.Time
	reason int
}

type crlList struct {
	from, until     time.Time
	revoked         map[string]crlEntry
	points          []string // if not nil: only for certificates that name one of these
	onlyUser, onlCA bool
}

var (
	oidCRLPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCRLDelta = asn1.ObjectIdentifier{2, 5, 29, 27}
)

// parseCRL reads a list, DER or PEM, and checks that the CA signed it.
func parseCRL(b []byte, issuer *x509.Certificate) (*crlList, error) {
	if p, _ := pem.Decode(b); p != nil && p.Type == "X509 CRL" {
		b = p.Bytes
	}
	rl, err := x509.ParseRevocationList(b)
	if err != nil {
		return nil, errors.New("the CRL cannot be parsed")
	}
	switch {
	case !bytes.Equal(rl.RawIssuer, issuer.RawSubject):
		return nil, errors.New("the CRL is of another CA")
	case !strongSig(rl.SignatureAlgorithm):
		return nil, errors.New("the CRL is signed with an algorithm that is not accepted")
	case rl.CheckSignatureFrom(issuer) != nil:
		return nil, errors.New("the signature of the CRL is wrong")
	case rl.NextUpdate.IsZero():
		return nil, errors.New("the CRL does not say when the next one comes")
	}
	l := &crlList{from: rl.ThisUpdate, until: rl.NextUpdate, revoked: map[string]crlEntry{}}
	for _, x := range rl.Extensions {
		switch {
		case x.Id.Equal(oidCRLPoint):
			if err := l.point(x.Value); err != nil {
				return nil, err
			}
		case x.Id.Equal(oidCRLDelta):
			return nil, errors.New("the CRL is only a delta")
		case x.Critical:
			return nil, errors.New("the CRL has an unknown critical extension")
		}
	}
	for _, e := range rl.RevokedCertificateEntries {
		for _, x := range e.Extensions {
			if x.Critical {
				return nil, errors.New("the CRL has an unknown critical extension")
			}
		}
		l.revoked[string(e.SerialNumber.Bytes())] = crlEntry{e.RevocationTime, e.ReasonCode}
	}
	return l, nil
}

// point reads the issuing distribution point: which certificates the list is about.
func (l *crlList) point(b []byte) error {
	var p struct {
		Point    asn1.RawValue  `asn1:"optional,tag:0"`
		User     bool           `asn1:"optional,tag:1"`
		CA       bool           `asn1:"optional,tag:2"`
		Reasons  asn1.BitString `asn1:"optional,tag:3"`
		Indirect bool           `asn1:"optional,tag:4"`
		Attr     bool           `asn1:"optional,tag:5"`
	}
	if rest, err := asn1.Unmarshal(b, &p); err != nil || len(rest) != 0 {
		return errors.New("the CRL's issuing distribution point cannot be parsed")
	}
	if p.Indirect || p.Attr || p.Reasons.BitLength != 0 {
		return errors.New("the CRL covers only some reasons or other CAs' certificates")
	}
	l.onlyUser, l.onlCA = p.User, p.CA
	if len(p.Point.FullBytes) == 0 {
		return nil
	}
	l.points = []string{}
	var full asn1.RawValue
	if _, err := asn1.Unmarshal(p.Point.Bytes, &full); err != nil || full.Class != asn1.ClassContextSpecific || full.Tag != 0 {
		return nil // by a name relative to the CA's: no certificate matches
	}
	for rest := full.Bytes; len(rest) > 0; {
		var n asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &n); err != nil {
			return errors.New("the CRL's issuing distribution point cannot be parsed")
		}
		if n.Class == asn1.ClassContextSpecific && n.Tag == 6 {
			l.points = append(l.points, string(n.Bytes))
		}
	}
	return nil
}

// about says whether the list would have the certificate if it were revoked.
func (l *crlList) about(c *x509.Certificate) error {
	if l.onlyUser && c.IsCA || l.onlCA && !c.IsCA || l.points != nil && !slices.ContainsFunc(l.points, func(p string) bool { return slices.Contains(c.CRLDistributionPoints, p) }) {
		return errors.New("the CRL is about other certificates of the CA")
	}
	return nil
}

func (l *crlList) answer(c *x509.Certificate) revokeAnswer {
	a := revokeAnswer{from: l.from, until: l.until}
	if e, ok := l.revoked[string(c.SerialNumber.Bytes())]; ok {
		a.revoked, a.at, a.reason = true, e.at, e.reason
	}
	return a
}

// ---------------------------------------------------------------- the cache

// revokeItem is a revocation list, or the OCSP answer about one certificate.
type revokeItem struct {
	kind, tp, name string // name: the CA, or the certificate
	urls           []string
	crl            *crlList
	ocsp           *revokeAnswer
	url            string // where it came from
	fetched, tried time.Time
	used           time.Time
	busy           bool
	err            string
}

func (i *revokeItem) until() time.Time {
	switch {
	case i.crl != nil:
		return i.crl.until
	case i.ocsp != nil:
		return i.ocsp.until
	}
	return time.Time{}
}

func (i *revokeItem) valid(now time.Time) bool {
	u := i.until()
	return !u.IsZero() && !now.After(u.Add(revokeSkew))
}

type revokeChecker struct {
	mu    sync.Mutex
	items map[string]*revokeItem
	busy  int
	now   func() time.Time
	fetch func(ctx context.Context, tp TrustPoint, url string, post []byte) ([]byte, error)
}

func newRevokeChecker() *revokeChecker {
	return &revokeChecker{items: map[string]*revokeItem{}, now: time.Now, fetch: revokeFetch}
}

// pkiRevocations is the router's cache, for all trustpoints.
var pkiRevocations = newRevokeChecker()

// revokeFetch gets a list, or posts an OCSP request.
func revokeFetch(ctx context.Context, tp TrustPoint, to string, post []byte) ([]byte, error) {
	tr := &http.Transport{DialContext: listDialer(tp.VRF, tp.SourceIface), TLSHandshakeTimeout: revokeFetchTime, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || !revokeURL(r.URL.String()) {
			return errors.New("redirected too often, or to no HTTP server")
		}
		return nil
	}}
	method, body, limit := http.MethodGet, io.Reader(nil), int64(revokeMaxCRL)
	if post != nil {
		method, body, limit = http.MethodPost, bytes.NewReader(post), revokeMaxOCSP
	}
	req, err := http.NewRequestWithContext(ctx, method, to, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "bgprouter")
	if post != nil {
		req.Header.Set("Content-Type", "application/ocsp-request")
		req.Header.Set("Accept", "application/ocsp-response")
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return readLimited(resp.Body, limit)
}

func revokeURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// check says whether a chain (the peer's certificate first, the trusted one last) may be
// used: nil, errRevokePending, an error that is errRevoked, or why it cannot be known.
func (k *revokeChecker) check(tp TrustPoint, chain []*x509.Certificate) error {
	if len(tp.Revocation) == 0 || tp.Revocation[0] == revokeNone {
		return nil
	}
	var first error
	for i := 0; i+1 < len(chain); i++ {
		err := k.checkOne(tp, chain[i], chain[i+1])
		if errors.Is(err, errRevoked) {
			return err
		}
		if first == nil || errors.Is(first, errRevokePending) && err != nil {
			first = err
		}
	}
	return first
}

func (k *revokeChecker) checkOne(tp TrustPoint, cert, issuer *x509.Certificate) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	var why []string
	for _, m := range tp.Revocation {
		if m == revokeNone {
			return nil
		}
		urls, own := cert.CRLDistributionPoints, tp.CRLURL
		if m == revokeOCSP {
			urls, own = cert.OCSPServer, tp.OCSPURL
		}
		if own != "" {
			urls = []string{own}
		}
		urls = slices.DeleteFunc(slices.Clone(urls), func(u string) bool { return !revokeURL(u) })
		if len(urls) == 0 {
			why = append(why, m+": the certificate names no HTTP server for it")
			continue
		}
		ans, err := k.lookup(m, tp, cert, issuer, urls[:min(len(urls), 4)], now)
		switch {
		case errors.Is(err, errRevokePending):
			return err
		case err != nil:
			why = append(why, m+": "+err.Error())
			continue
		case ans.revoked:
			return fmt.Errorf("the certificate %s is %w%s", certName(cert), errRevoked, ans.text())
		}
		return nil
	}
	return fmt.Errorf("it cannot be checked whether the certificate %s is revoked: %s", certName(cert), strings.Join(why, "; "))
}

func certName(c *x509.Certificate) string {
	return fmt.Sprintf("%s (serial %X)", ikeDNText(c.RawSubject), c.SerialNumber)
}

// lookup asks the cache and starts to fetch what it lacks. k.mu is held.
func (k *revokeChecker) lookup(kind string, tp TrustPoint, cert, issuer *x509.Certificate, urls []string, now time.Time) (revokeAnswer, error) {
	ca := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	key := fmt.Sprintf("%s|%s|%x|%s", kind, tp.Name, ca, strings.Join(urls, " "))
	name := ikeDNText(issuer.RawSubject)
	if kind == revokeOCSP {
		key += "|" + cert.SerialNumber.String()
		name = certName(cert)
	}
	i := k.items[key]
	if i == nil {
		i = &revokeItem{kind: kind, tp: tp.Name, name: name, urls: urls}
		k.evict()
		k.items[key] = i
	}
	i.used = now
	ok := i.valid(now)
	since := now.Sub(i.tried)
	if !i.busy && k.busy < revokeMaxBusy && (!ok && (since < 0 || since >= revokeRetry) || ok && now.Sub(i.fetched) >= revokeRefresh && since >= revokeRetry) {
		i.busy, i.tried = true, now
		k.busy++
		go k.get(i, tp, cert, issuer)
	}
	switch {
	case ok && i.crl != nil:
		if err := i.crl.about(cert); err != nil {
			return revokeAnswer{}, err
		}
		return i.crl.answer(cert), nil
	case ok:
		return *i.ocsp, nil
	case i.busy || i.err == "":
		return revokeAnswer{}, errRevokePending
	}
	return revokeAnswer{}, errors.New(i.err)
}

func (k *revokeChecker) evict() {
	if len(k.items) < revokeMaxKept {
		return
	}
	var old string
	for n, i := range k.items {
		if !i.busy && (old == "" || i.used.Before(k.items[old].used)) {
			old = n
		}
	}
	delete(k.items, old)
}

func (k *revokeChecker) get(i *revokeItem, tp TrustPoint, cert, issuer *x509.Certificate) {
	var crl *crlList
	var ocsp *revokeAnswer
	from, err := "", errors.New("no server")
	func() {
		defer recoverInput("revocation answer", &err)
		for _, u := range i.urls {
			ctx, cancel := context.WithTimeout(context.Background(), revokeFetchTime)
			from = u
			if crl, ocsp, err = k.getOne(ctx, i.kind, tp, u, cert, issuer); err == nil {
				cancel()
				return
			}
			cancel()
		}
	}()
	k.mu.Lock()
	defer k.mu.Unlock()
	i.busy = false
	k.busy--
	if err != nil {
		i.err = err.Error()
		slog.Warn("pki: revocation information not available", "trustpoint", tp.Name, "method", i.kind, "for", i.name, "err", err)
		return
	}
	i.crl, i.ocsp, i.err, i.url, i.fetched = crl, ocsp, "", from, k.now()
	slog.Debug("pki: revocation information", "trustpoint", tp.Name, "method", i.kind, "for", i.name, "until", i.until())
}

func (k *revokeChecker) getOne(ctx context.Context, kind string, tp TrustPoint, u string, cert, issuer *x509.Certificate) (*crlList, *revokeAnswer, error) {
	if kind == revokeCRL {
		b, err := k.fetch(ctx, tp, u, nil)
		if err != nil {
			return nil, nil, err
		}
		l, err := parseCRL(b, issuer)
		if err == nil {
			if err = revokeTimes(l.from, l.until, k.now()); err != nil {
				err = fmt.Errorf("the CRL %w", err)
			}
		}
		return l, nil, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	req, err := encodeOCSPRequest(cert, issuer, nonce)
	if err != nil {
		return nil, nil, err
	}
	b, err := k.fetch(ctx, tp, u, req)
	if err != nil {
		return nil, nil, err
	}
	a, err := parseOCSP(b, cert, issuer, nonce, k.now())
	return nil, &a, err
}

// clear forgets everything, or what one trustpoint fetched.
func (k *revokeChecker) clear(tp string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for key, i := range k.items {
		if !i.busy && (tp == "" || i.tp == tp) {
			delete(k.items, key)
			n++
		}
	}
	return n
}

// PKIRevocation is one line of "show crypto pki crls".
type PKIRevocation struct {
	TrustPoint string    `json:"trustpoint"`
	Method     string    `json:"method"`
	Name       string    `json:"name"` // the CA of a CRL, the certificate of an OCSP answer
	URL        string    `json:"url,omitempty"`
	Revoked    int       `json:"revoked"` // certificates in the list; 1 or 0 with OCSP
	ThisUpdate time.Time `json:"this_update,omitzero"`
	NextUpdate time.Time `json:"next_update,omitzero"`
	Fetched    time.Time `json:"fetched,omitzero"`
	Error      string    `json:"error,omitempty"`
	Fetching   bool      `json:"fetching,omitempty"`
}

func (k *revokeChecker) status() []PKIRevocation {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := []PKIRevocation{}
	for _, i := range k.items {
		s := PKIRevocation{TrustPoint: i.tp, Method: i.kind, Name: i.name, URL: orStr(i.url, i.urls[0]), Fetched: i.fetched, Error: i.err, Fetching: i.busy}
		if i.crl != nil {
			s.Revoked, s.ThisUpdate, s.NextUpdate = len(i.crl.revoked), i.crl.from, i.crl.until
		} else if i.ocsp != nil {
			s.ThisUpdate, s.NextUpdate = i.ocsp.from, i.ocsp.until
			if i.ocsp.revoked {
				s.Revoked = 1
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b PKIRevocation) int {
		return strings.Compare(a.TrustPoint+a.Method+a.Name+a.URL, b.TrustPoint+b.Method+b.Name+b.URL)
	})
	return out
}

// ---------------------------------------------------------------- users

// pkiRevoked checks the verified chains of one certificate against the trustpoint's
// configuration of now. One good chain is enough, unless another has something revoked.
func pkiRevoked(name string, chains [][]*x509.Certificate) error {
	tp, _, err := pkiLookup(name)
	if err != nil {
		return err
	}
	return pkiRevocations.checkAny(tp, chains)
}

func (k *revokeChecker) checkAny(tp TrustPoint, chains [][]*x509.Certificate) error {
	good := false
	var why error
	for _, c := range chains {
		err := k.check(tp, c)
		switch {
		case errors.Is(err, errRevoked):
			return err
		case err == nil:
			good = true
		case why == nil || errors.Is(err, errRevokePending):
			why = err
		}
	}
	if good || len(chains) == 0 {
		return nil
	}
	return why
}

// pkiRevokeTLS adds the check to a TLS client that has the time to wait for it.
func pkiRevokeTLS(cfg *tls.Config, name string) {
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 {
			return errors.New("the server's certificate was not verified")
		}
		err := errRevokePending
		for end := time.Now().Add(4 * revokeFetchTime); errors.Is(err, errRevokePending) && time.Now().Before(end); {
			if err = pkiRevoked(name, cs.VerifiedChains); errors.Is(err, errRevokePending) {
				time.Sleep(50 * time.Millisecond)
			}
		}
		return err
	}
}

// validateRevocation checks a trustpoint's lines.
func (tp TrustPoint) validateRevocation() error {
	for i, m := range tp.Revocation {
		switch {
		case m != revokeCRL && m != revokeOCSP && m != revokeNone:
			return fmt.Errorf("revocation-check: %q is not crl, ocsp or none", m)
		case slices.Contains(tp.Revocation[:i], m):
			return fmt.Errorf("revocation-check: %s is there twice", m)
		case i > 0 && tp.Revocation[i-1] == revokeNone:
			return errors.New("revocation-check: \"none\" accepts every certificate, so it must be the last")
		}
	}
	for what, u := range map[string]string{"ocsp url": tp.OCSPURL, "crl query": tp.CRLURL} {
		if u != "" && !revokeURL(u) {
			return fmt.Errorf("%s: %q is not an http or https URL", what, u)
		}
	}
	return nil
}
