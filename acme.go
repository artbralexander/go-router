package main

// ACME client (RFC 8555) for PKI trustpoints ("enrollment protocol acme"): the protocol
// itself, without timers, files or sockets of its own. acme_run.go decides when to ask
// for a certificate and keeps the result; acme_solve.go answers the challenges.
//
// The flow of one certificate: directory, account (made once, with the operator's
// consent to the terms of service and, where the CA wants it, an external account
// binding), order, one authorization per name, a challenge answered for each, the
// certificate request, the chain. An order that was interrupted is taken up again by its
// URL, so that a restart does not cost the CA, or its rate limits, a second one.
//
// Everything the server says is outside data: sizes are limited, its URLs must be https,
// and its texts are cleaned before they reach a log or a terminal.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	acmeMaxReply  = 1 << 20
	acmeErrPrefix = "urn:ietf:params:acme:error:"
)

var acmeB64 = base64.RawURLEncoding

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	Meta       struct {
		TermsOfService          string `json:"termsOfService"`
		ExternalAccountRequired bool   `json:"externalAccountRequired"`
	} `json:"meta"`
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeOrder struct {
	Status         string           `json:"status"`
	Identifiers    []acmeIdentifier `json:"identifiers"`
	Authorizations []string         `json:"authorizations"`
	Finalize       string           `json:"finalize"`
	Certificate    string           `json:"certificate"`
	Error          *acmeProblem     `json:"error"`
}

type acmeAuthz struct {
	Status     string          `json:"status"`
	Identifier acmeIdentifier  `json:"identifier"`
	Wildcard   bool            `json:"wildcard"`
	Challenges []acmeChallenge `json:"challenges"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Token  string       `json:"token"`
	Status string       `json:"status"`
	Error  *acmeProblem `json:"error"`
}

// acmeProblem is an error document (RFC 7807).
type acmeProblem struct {
	Type        string `json:"type"`
	Detail      string `json:"detail"`
	Status      int    `json:"status"`
	Subproblems []struct {
		Type       string         `json:"type"`
		Detail     string         `json:"detail"`
		Identifier acmeIdentifier `json:"identifier"`
	} `json:"subproblems"`
	retryAfter time.Duration
}

func (p *acmeProblem) kind() string { return strings.TrimPrefix(p.Type, acmeErrPrefix) }

func (p *acmeProblem) Error() string {
	s := acmeText(p.kind())
	if s == "" {
		s = fmt.Sprintf("HTTP %d", p.Status)
	}
	if d := acmeText(p.Detail); d != "" {
		s += ": " + d
	}
	for i, sub := range p.Subproblems {
		if i == 4 {
			break
		}
		s += fmt.Sprintf("; %s: %s", acmeText(sub.Identifier.Value), acmeText(sub.Detail))
	}
	return s
}

// acmeText is a server's text, fit for a log line and a terminal.
func acmeText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 || r == 0xfffd {
			return ' '
		}
		return r
	}, s)
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return strings.TrimSpace(s)
}

type acmeClient struct {
	hc    *http.Client
	url   string // of the directory
	dir   acmeDirectory
	key   *ecdsa.PrivateKey // P-256
	kid   string            // the account's URL
	nonce string
	sleep func(context.Context, time.Duration) error
}

func acmeSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func acmeURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("the server gave a URL that is not https: %q", acmeText(s))
	}
	return nil
}

// ---- signing

// acmeJWK is the account's public key in the canonical form of RFC 7638.
func acmeJWK(k *ecdsa.PrivateKey) (string, error) {
	pub, err := k.PublicKey.ECDH()
	if err != nil {
		return "", err
	}
	b := pub.Bytes() // 4 | X | Y
	if len(b) != 65 {
		return "", errors.New("the account key must be an EC P-256 key")
	}
	return fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, acmeB64.EncodeToString(b[1:33]), acmeB64.EncodeToString(b[33:])), nil
}

// acmeKeyAuth is the answer to a challenge: the token and the account key's thumbprint.
func acmeKeyAuth(k *ecdsa.PrivateKey, token string) (string, error) {
	jwk, err := acmeJWK(k)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(jwk))
	return token + "." + acmeB64.EncodeToString(sum[:]), nil
}

func acmeJWS(protected any, payload []byte, sign func([]byte) ([]byte, error)) ([]byte, error) {
	h, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	p, b := acmeB64.EncodeToString(h), acmeB64.EncodeToString(payload)
	sig, err := sign([]byte(p + "." + b))
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"protected": p, "payload": b, "signature": acmeB64.EncodeToString(sig)})
}

func acmeES256(k *ecdsa.PrivateKey) func([]byte) ([]byte, error) {
	return func(msg []byte) ([]byte, error) {
		sum := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	}
}

type acmeHeader struct {
	Alg   string          `json:"alg"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
	KID   string          `json:"kid,omitempty"`
	Nonce string          `json:"nonce,omitempty"`
	URL   string          `json:"url"`
}

// acmeEAB binds the account key to an account the operator has at the CA (RFC 8555 7.3.4).
func acmeEAB(jwk, kid, key, newAccount string) (json.RawMessage, error) {
	mac, err := acmeEABKey(key)
	if err != nil {
		return nil, err
	}
	return acmeJWS(acmeHeader{Alg: "HS256", KID: kid, URL: newAccount}, []byte(jwk), func(msg []byte) ([]byte, error) {
		h := hmac.New(sha256.New, mac)
		h.Write(msg)
		return h.Sum(nil), nil
	})
}

// acmeEABKey decodes the MAC key; CAs hand it out in base64url, some in plain base64.
func acmeEABKey(s string) ([]byte, error) {
	s = strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(s, "="))
	b, err := acmeB64.DecodeString(s)
	if err != nil || len(b) < 16 {
		return nil, errors.New("the external account binding key must be base64url of at least 16 bytes")
	}
	return b, nil
}

// ---- requests

func (c *acmeClient) do(ctx context.Context, method, u string, body []byte, accept string) (*http.Response, []byte, error) {
	if err := acmeURL(u); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "bgprouter")
	if body != nil {
		req.Header.Set("Content-Type", "application/jose+json")
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, nil, fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	b, err := readLimited(resp.Body, acmeMaxReply)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	if n := resp.Header.Get("Replay-Nonce"); n != "" && len(n) <= 512 {
		c.nonce = n
	}
	return resp, b, nil
}

func acmeParseProblem(status int, body []byte, retry time.Duration) *acmeProblem {
	p := &acmeProblem{}
	if json.Unmarshal(body, p) != nil {
		p = &acmeProblem{}
	}
	p.Status, p.retryAfter = status, retry
	return p
}

func (c *acmeClient) connect(ctx context.Context) error {
	resp, b, err := c.do(ctx, http.MethodGet, c.url, nil, "application/json")
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return acmeParseProblem(resp.StatusCode, b, retryAfter(resp.Header.Get("Retry-After"), time.Now()))
	}
	if json.Unmarshal(b, &c.dir) != nil || c.dir.NewNonce == "" || c.dir.NewAccount == "" || c.dir.NewOrder == "" {
		return fmt.Errorf("%s is not an ACME directory", c.url)
	}
	return nil
}

// acmeNonceTries is how often one request is sent when the server refuses its nonce. Each
// answer brings a new one, and giving up in the middle of an order makes the next attempt
// wait ten minutes: with a CA behind several servers a few refusals in a row are normal.
const acmeNonceTries = 12

// post sends a signed request. payload nil is POST-as-GET. A refused nonce is replaced
// and the request sent again, as RFC 8555 6.5 asks.
func (c *acmeClient) post(ctx context.Context, u string, payload any, accept string) (*http.Response, []byte, error) {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, nil, err
		}
	}
	for try := 0; ; try++ {
		if c.nonce == "" {
			if _, _, err := c.do(ctx, http.MethodHead, c.dir.NewNonce, nil, ""); err != nil {
				return nil, nil, err
			}
			if c.nonce == "" {
				return nil, nil, errors.New("the server gave no nonce")
			}
		}
		h := acmeHeader{Alg: "ES256", KID: c.kid, Nonce: c.nonce, URL: u}
		c.nonce = ""
		if h.KID == "" {
			jwk, err := acmeJWK(c.key)
			if err != nil {
				return nil, nil, err
			}
			h.JWK = json.RawMessage(jwk)
		}
		msg, err := acmeJWS(h, body, acmeES256(c.key))
		if err != nil {
			return nil, nil, err
		}
		resp, b, err := c.do(ctx, http.MethodPost, u, msg, accept)
		if err != nil {
			return nil, nil, err
		}
		if resp.StatusCode < 300 {
			return resp, b, nil
		}
		p := acmeParseProblem(resp.StatusCode, b, retryAfter(resp.Header.Get("Retry-After"), time.Now()))
		if p.kind() != "badNonce" || try == acmeNonceTries-1 {
			return nil, nil, p
		}
	}
}

func (c *acmeClient) get(ctx context.Context, u string, out any) (*http.Response, error) {
	resp, b, err := c.post(ctx, u, nil, "application/json")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return nil, errors.New("the server's answer is not JSON")
	}
	return resp, nil
}

func acmeContacts(email string) []string {
	if email == "" {
		return []string{}
	}
	return []string{"mailto:" + email}
}

// register makes the account, or finds the one the key already has.
func (c *acmeClient) register(ctx context.Context, a *ACMEConfig) error {
	if c.dir.Meta.TermsOfService != "" && !a.AgreeTerms {
		return fmt.Errorf("the CA's terms of service must be accepted: read %s, then configure enrollment protocol acme terms-of-service agreed",
			acmeText(c.dir.Meta.TermsOfService))
	}
	if c.dir.Meta.ExternalAccountRequired && a.EABKeyID == "" {
		return errors.New("the CA wants an external account binding: enrollment protocol acme eab KEY-ID KEY")
	}
	req := map[string]any{"termsOfServiceAgreed": a.AgreeTerms}
	if a.Contact != "" {
		req["contact"] = acmeContacts(a.Contact)
	}
	if a.EABKeyID != "" {
		jwk, err := acmeJWK(c.key)
		if err != nil {
			return err
		}
		if req["externalAccountBinding"], err = acmeEAB(jwk, a.EABKeyID, a.EABKey, c.dir.NewAccount); err != nil {
			return err
		}
	}
	c.kid = ""
	resp, _, err := c.post(ctx, c.dir.NewAccount, req, "application/json")
	if err != nil {
		return fmt.Errorf("account: %w", err)
	}
	loc := resp.Header.Get("Location")
	if err := acmeURL(loc); err != nil {
		return fmt.Errorf("account: %w", err)
	}
	c.kid = loc
	return nil
}

// ---- issuing

// acmeSolver answers challenges of one type.
type acmeSolver interface {
	kind() string // http-01 or dns-01
	// present makes the answer for a name available; ready is called once after the last.
	present(ctx context.Context, name, token, keyAuth string) error
	ready(ctx context.Context) error
	cleanup()
}

// acmeRequest is one certificate to be had.
type acmeRequest struct {
	names  []string
	key    crypto.Signer // the certificate's key pair
	solver acmeSolver
	order  string // URL of an order to take up again, "" for none
	// placed is called when the CA has an order of ours ("": the order is of no more use)
	placed func(url string)
	step   func(string) // what is being done, for the show command
}

func acmeIdent(name string) acmeIdentifier {
	if _, err := netip.ParseAddr(name); err == nil {
		return acmeIdentifier{"ip", name}
	}
	return acmeIdentifier{"dns", name}
}

func acmeSameNames(ids []acmeIdentifier, names []string) bool {
	if len(ids) != len(names) {
		return false
	}
	for _, id := range ids {
		if !slices.Contains(names, strings.ToLower(id.Value)) {
			return false
		}
	}
	return true
}

// acmeCSR asks for the names only: public CAs refuse a common name that is not one of
// them and leave out the rest of a subject.
func acmeCSR(names []string, key crypto.Signer) ([]byte, error) {
	t := &x509.CertificateRequest{}
	for _, n := range names {
		if a, err := netip.ParseAddr(n); err == nil {
			t.IPAddresses = append(t.IPAddresses, a.AsSlice())
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, t, key)
}

// obtain gets a certificate chain, the router's certificate first.
func (c *acmeClient) obtain(ctx context.Context, q acmeRequest) ([]*x509.Certificate, error) {
	var o acmeOrder
	if q.order != "" {
		var p *acmeProblem
		_, err := c.get(ctx, q.order, &o)
		if errors.As(err, &p) && p.kind() == "accountDoesNotExist" || err != nil && !errors.As(err, &p) {
			return nil, err
		}
		if err != nil || o.Status == "invalid" || !acmeSameNames(o.Identifiers, q.names) {
			q.order, o = "", acmeOrder{}
			q.placed("")
		}
	}
	if q.order == "" {
		q.step("ordering")
		var ids []acmeIdentifier
		for _, n := range q.names {
			ids = append(ids, acmeIdent(n))
		}
		resp, b, err := c.post(ctx, c.dir.NewOrder, map[string]any{"identifiers": ids}, "application/json")
		if err != nil {
			return nil, fmt.Errorf("order: %w", err)
		}
		q.order = resp.Header.Get("Location")
		if json.Unmarshal(b, &o) != nil || acmeURL(q.order) != nil {
			return nil, errors.New("order: the server's answer makes no sense")
		}
		q.placed(q.order)
	}
	if o.Status == "pending" {
		if err := c.authorize(ctx, o.Authorizations, q); err != nil {
			return nil, err
		}
	}
	q.step("waiting for the certificate")
	finalized := false
	for i := 0; ; i++ {
		resp, err := c.get(ctx, q.order, &o)
		if err != nil {
			return nil, fmt.Errorf("order: %w", err)
		}
		switch o.Status {
		case "valid":
			return c.chain(ctx, o.Certificate)
		case "invalid":
			q.placed("")
			if o.Error != nil {
				return nil, fmt.Errorf("order: %w", o.Error)
			}
			return nil, errors.New("the CA rejected the order")
		case "ready":
			if finalized {
				break // the server's answer is behind
			}
			csr, err := acmeCSR(q.names, q.key)
			if err != nil {
				return nil, err
			}
			if _, _, err := c.post(ctx, o.Finalize, map[string]string{"csr": acmeB64.EncodeToString(csr)}, "application/json"); err != nil {
				var p *acmeProblem
				if errors.As(err, &p) && p.kind() == "orderNotReady" {
					break
				}
				return nil, fmt.Errorf("certificate request: %w", err)
			}
			finalized = true
		}
		if err := c.pause(ctx, resp, i); err != nil {
			return nil, err
		}
	}
}

// pause waits between two polls: as long as the server says, else 1 s growing to 10 s.
func (c *acmeClient) pause(ctx context.Context, resp *http.Response, i int) error {
	d := retryAfter(resp.Header.Get("Retry-After"), time.Now())
	if d == 0 {
		d = time.Duration(min(i+1, 10)) * time.Second
	}
	if err := c.sleep(ctx, min(d, time.Minute)); err != nil {
		return fmt.Errorf("gave up waiting for the CA: %w", err)
	}
	return nil
}

// authorize proves control over every name that the CA does not trust us with yet.
func (c *acmeClient) authorize(ctx context.Context, urls []string, q acmeRequest) error {
	if len(urls) > 200 {
		return errors.New("the order has too many authorizations")
	}
	type pending struct{ name, authz, challenge string }
	var todo []pending
	defer q.solver.cleanup()
	q.step("preparing the " + q.solver.kind() + " challenge")
	for _, u := range urls {
		var a acmeAuthz
		if _, err := c.get(ctx, u, &a); err != nil {
			return fmt.Errorf("authorization: %w", err)
		}
		name := acmeText(a.Identifier.Value)
		if a.Status == "valid" {
			continue
		}
		if a.Status != "pending" {
			q.placed("")
			return fmt.Errorf("%s: the authorization is %s", name, acmeText(a.Status))
		}
		i := slices.IndexFunc(a.Challenges, func(ch acmeChallenge) bool { return ch.Type == q.solver.kind() })
		if i < 0 {
			q.placed("")
			return fmt.Errorf("%s: the CA offers no %s challenge", name, q.solver.kind())
		}
		ch := a.Challenges[i]
		if !acmeToken(ch.Token) {
			return fmt.Errorf("%s: the CA sent a malformed token", name)
		}
		// the name goes into a DNS update: only one of ours
		if !slices.ContainsFunc(q.names, func(n string) bool { return strings.EqualFold(strings.TrimPrefix(n, "*."), a.Identifier.Value) }) {
			return fmt.Errorf("the CA asks about %s, which was not ordered", name)
		}
		auth, err := acmeKeyAuth(c.key, ch.Token)
		if err != nil {
			return err
		}
		if err := q.solver.present(ctx, strings.ToLower(a.Identifier.Value), ch.Token, auth); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if ch.Status == "pending" {
			todo = append(todo, pending{name, u, ch.URL})
		} else { // "processing", from before an interruption
			todo = append(todo, pending{name, u, ""})
		}
	}
	if len(todo) == 0 {
		return nil
	}
	if err := q.solver.ready(ctx); err != nil {
		return err
	}
	q.step("waiting for the CA to validate the names")
	for _, p := range todo {
		if p.challenge == "" {
			continue
		}
		if _, _, err := c.post(ctx, p.challenge, struct{}{}, "application/json"); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
	}
	for _, p := range todo {
		for i := 0; ; i++ {
			var a acmeAuthz
			resp, err := c.get(ctx, p.authz, &a)
			if err != nil {
				return fmt.Errorf("%s: %w", p.name, err)
			}
			if a.Status == "valid" {
				break
			}
			if a.Status != "pending" {
				q.placed("") // an order with a failed authorization is lost
				for _, ch := range a.Challenges {
					if ch.Type == q.solver.kind() && ch.Error != nil {
						return fmt.Errorf("%s: validation failed: %w", p.name, ch.Error)
					}
				}
				return fmt.Errorf("%s: validation failed (%s)", p.name, acmeText(a.Status))
			}
			if err := c.pause(ctx, resp, i); err != nil {
				return fmt.Errorf("%s: %w", p.name, err)
			}
		}
	}
	return nil
}

// acmeToken: base64url, as RFC 8555 8.1 has it; it becomes part of a path.
func acmeToken(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
}

func (c *acmeClient) chain(ctx context.Context, u string) ([]*x509.Certificate, error) {
	_, b, err := c.post(ctx, u, nil, "application/pem-certificate-chain")
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	return acmeParseChain(b)
}

func acmeParseChain(b []byte) ([]*x509.Certificate, error) {
	certs, err := pemCerts(b)
	if err != nil {
		return nil, err
	}
	if len(certs) > 10 {
		return nil, errors.New("the certificate chain is too long")
	}
	return certs, nil
}

// acmeCheckCert says why an issued chain cannot replace the certificate in use.
func acmeCheckCert(chain []*x509.Certificate, names []string, pub crypto.PublicKey, now time.Time) error {
	leaf := chain[0]
	if !samePublicKey(leaf.PublicKey, pub) {
		return errors.New("the certificate is not for our key pair")
	}
	for _, n := range names {
		ok := slices.ContainsFunc(leaf.DNSNames, func(d string) bool { return strings.EqualFold(d, n) })
		if a, err := netip.ParseAddr(n); err == nil {
			ok = leaf.VerifyHostname(a.String()) == nil
		}
		if !ok {
			return fmt.Errorf("the certificate does not cover %s", n)
		}
	}
	if err := certTimeError(leaf, now); err != nil {
		return err
	}
	return chainError(leaf, chain[1:])
}
