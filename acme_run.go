package main

// When ACME certificates are ordered, and where they are kept (acme.go is the protocol).
//
// A certificate from ACME is not part of the configuration: it is replaced every few
// weeks without anyone typing "write memory", and a renewal must neither add a revision,
// nor meet a configuration lock or a trial, nor be lost by a restart. It lives in
// <config dir>/acme/TRUSTPOINT.json, next to the key store, and is laid over the
// trustpoint wherever its certificate is read (acmeOverlay). The configuration's own
// certificate chain, if there is one, serves until the first certificate arrives.
//
// The certificate in use is only ever replaced by one that passed acmeCheckCert, in one
// atomic write. A failed attempt changes nothing but the schedule.
//
// Not running into the CA's rate limits is a matter of the schedule, which is on disk too:
//   - the next renewal counts from when the certificate was issued, so that a new
//     certificate is never due at once, whatever its dates or our clock say;
//   - an attempt that cost the CA an order is followed by one after 10 minutes, then
//     1, 4, 12 and 24 hours; one that did not reach it by 15 s doubling to an hour;
//   - what the CA asks for (Retry-After) is obeyed, by "crypto pki enroll" as well;
//   - an interrupted order is taken up again instead of ordering a second time;
//   - an attempt whose start cannot be written to disk is not made.

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ACMEConfig is "enrollment protocol acme ..." of a trustpoint.
type ACMEConfig struct {
	URL          string `json:"url,omitempty"`            // of the directory
	Auth         string `json:"authentication,omitempty"` // http01 ("", the default) or dns01
	DDNSMethod   string `json:"ddns_method,omitempty"`    // dns01: ip ddns update method with DDNS parameters
	DNSDelay     int    `json:"dns_delay,omitempty"`      // dns01: seconds until the CA is told (default 15)
	Contact      string `json:"contact,omitempty"`        // mail address of the account
	AgreeTerms   bool   `json:"terms_agreed,omitempty"`
	EABKeyID     string `json:"eab_key_id,omitempty"` // external account binding
	EABKey       string `json:"eab_key,omitempty"`
	CATrustPoint string `json:"ca_trustpoint,omitempty"` // CA certificates that verify the ACME server
}

const (
	acmeLetsEncrypt      = "https://acme-v02.api.letsencrypt.org/directory"
	autoEnrollDefault    = 66 // percent of the lifetime
	acmeAttemptTimeout   = 15 * time.Minute
	acmeUnreachableFirst = 15 * time.Second
)

var acmeBackoff = []time.Duration{10 * time.Minute, time.Hour, 4 * time.Hour, 12 * time.Hour, 24 * time.Hour}

var acmeMailRE = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]+@[A-Za-z0-9.-]+$`)

func validateACME(c *Config, tp TrustPoint) error {
	if tp.AutoEnroll != 0 && (tp.AutoEnroll < 10 || tp.AutoEnroll > 95) {
		return fmt.Errorf("auto-enroll is 10-95 percent of the certificate's lifetime")
	}
	if tp.VRF != "" && validName(tp.VRF) != nil {
		return fmt.Errorf("vrf %q: bad VRF name", tp.VRF)
	}
	if tp.SourceIface != "" {
		if err := validIfname(tp.SourceIface); err != nil {
			return fmt.Errorf("source interface: %w", err)
		}
	}
	a := tp.ACME
	if tp.Enrollment != "acme" {
		if a != nil {
			return fmt.Errorf("acme settings need enrollment protocol acme")
		}
		return nil
	}
	if a == nil {
		return nil
	}
	if a.URL != "" && acmeURL(a.URL) != nil {
		return fmt.Errorf("enrollment protocol acme url: the directory's https URL is expected")
	}
	switch a.Auth {
	case "", "http01":
		if a.DDNSMethod != "" || a.DNSDelay != 0 {
			return fmt.Errorf("a ddns method and delay need authentication dns01")
		}
	case "dns01":
		if m := ddnsMethodOf(c, a.DDNSMethod); m == nil || m.DDNS == nil {
			return fmt.Errorf("authentication dns01 %s: no ip ddns update method of that name with DDNS (RFC 2136) parameters", a.DDNSMethod)
		}
		if a.DNSDelay < 0 || a.DNSDelay > 3600 {
			return fmt.Errorf("authentication dns01 delay is 1-3600 seconds")
		}
	default:
		return fmt.Errorf("enrollment protocol acme authentication is http01 or dns01")
	}
	if a.Contact != "" && !acmeMailRE.MatchString(a.Contact) {
		return fmt.Errorf("enrollment protocol acme contact: a mail address is expected")
	}
	if (a.EABKeyID == "") != (a.EABKey == "") || len(a.EABKeyID) > 512 || strings.ContainsAny(a.EABKeyID, " \t\r\n") {
		return fmt.Errorf("enrollment protocol acme eab takes a key ID and a key")
	}
	if a.EABKey != "" && a.EABKey != redacted {
		if _, err := acmeEABKey(a.EABKey); err != nil {
			return err
		}
	}
	if a.CATrustPoint != "" && (a.CATrustPoint == tp.Name || c.trustPoint(a.CATrustPoint) == nil) {
		return fmt.Errorf("enrollment protocol acme ca-trustpoint %s: no such other trustpoint", a.CATrustPoint)
	}
	return nil
}

func ddnsMethodOf(c *Config, name string) *DDNSMethod {
	if c == nil || c.DDNS == nil {
		return nil
	}
	for i := range c.DDNS.Methods {
		if c.DDNS.Methods[i].Name == name {
			return &c.DDNS.Methods[i]
		}
	}
	return nil
}

// acmeNames are the names to be certified: the subject alternative names, or else the
// common name.
func (tp TrustPoint) acmeNames() []string {
	var out []string
	for _, s := range tp.SubjectAltNames {
		if a, err := netip.ParseAddr(s); err == nil {
			s = a.String()
		}
		out = appendUnique(out, strings.ToLower(s))
	}
	if len(out) == 0 && tp.SubjectName != "" {
		if n, err := parseSubject(tp.SubjectName); err == nil && n.CommonName != "" {
			out = []string{strings.ToLower(n.CommonName)}
		}
	}
	return out
}

// acmeMissing says what keeps a trustpoint from being enrolled, "" for nothing. These are
// not configuration errors: the lines are typed one after another.
func (tp TrustPoint) acmeMissing() string {
	a := tp.ACME
	names := tp.acmeNames()
	if a == nil || a.URL == "" {
		return "enrollment protocol acme url is missing"
	}
	if len(names) == 0 {
		return "no name: subject-alt-name is missing"
	}
	for _, n := range names {
		_, err := netip.ParseAddr(n)
		switch {
		case err == nil && a.Auth == "dns01":
			return n + ": an address cannot be validated with dns01"
		case err == nil:
		case !validSAN(n) || !strings.Contains(n, "."):
			return n + ": not a full DNS name"
		case strings.HasPrefix(n, "*.") && a.Auth != "dns01":
			return n + ": a wildcard needs authentication dns01"
		}
	}
	return ""
}

func acmeHash(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// acmeWants identifies what a certificate is for: another CA, name or key pair needs a
// new certificate.
func (tp TrustPoint) acmeWants() string {
	names := slices.Clone(tp.acmeNames())
	slices.Sort(names)
	return acmeHash([]any{tp.ACME.URL, names, tp.keyLabel()})
}

// acmeSettings identifies everything that can make an attempt fail: when it changes, the
// next attempt does not wait for the back-off. With dns01 that is also the server, zone and
// key of the update method, which c has.
func (tp TrustPoint) acmeSettings(c *Config) string {
	tp.Certificate, tp.CACertificates, tp.AutoEnroll = "", nil, 0
	if m := tp.acmeDNSMethod(c); m != nil {
		return acmeHash([]any{tp, m.DDNS})
	}
	return acmeHash(tp)
}

// acmeDNSMethod is the update method that dns01 uses, nil without.
func (tp TrustPoint) acmeDNSMethod(c *Config) *DDNSMethod {
	if tp.Enrollment != "acme" || tp.ACME == nil || tp.ACME.Auth != "dns01" {
		return nil
	}
	return ddnsMethodOf(c, tp.ACME.DDNSMethod)
}

// pkiSpec is the pki unit's slice of the configuration: the trustpoints, and the update
// methods with which they answer dns01 challenges.
func pkiSpec(c *Config) any {
	if c.PKI == nil {
		return nil
	}
	var ms []*DDNSUpdate
	for _, tp := range c.PKI.TrustPoints {
		if m := tp.acmeDNSMethod(c); m != nil {
			ms = append(ms, m.DDNS)
		}
	}
	return struct {
		PKI     any
		Methods []*DDNSUpdate
	}{c.PKI, ms}
}

// acmeAccountID names an account: one per CA and external account.
func acmeAccountID(a *ACMEConfig) string { return acmeHash([]string{a.URL, a.EABKeyID})[:12] }

func acmeAccountKey(a *ACMEConfig) string { return "acme-" + acmeAccountID(a) }

// ---- state on disk

// acmeState is <config dir>/acme/TRUSTPOINT.json.
type acmeState struct {
	Chain  []string  `json:"chain,omitempty"` // base64 DER, the router's certificate first
	For    string    `json:"for,omitempty"`   // acmeWants of the certificate
	Issued time.Time `json:"issued,omitzero"` // when it arrived
	Order  string    `json:"order,omitempty"` // an unfinished order, and what it is for
	OrdFor string    `json:"order_for,omitempty"`

	LastTry   time.Time `json:"last_try,omitzero"`
	Failures  int       `json:"failures,omitempty"` // in a row
	LastError string    `json:"last_error,omitempty"`
	NextTry   time.Time `json:"next_try,omitzero"`
	Settings  string    `json:"settings,omitempty"`  // acmeSettings of the failures
	WaitUntil time.Time `json:"wait_until,omitzero"` // the CA asked for it
	WaitURL   string    `json:"wait_url,omitempty"`
}

type acmeAccount struct {
	Directory string `json:"directory"`
	URL       string `json:"url"`
	Contact   string `json:"contact,omitempty"`
}

func (st *acmeState) leaf() *x509.Certificate {
	if len(st.Chain) == 0 {
		return nil
	}
	c, err := derCert(st.Chain[0])
	if err != nil {
		return nil
	}
	return c
}

// due is when the next automatic attempt is to be made and why; ok is false for never.
// settings are the trustpoint's acmeSettings.
func (st *acmeState) due(tp TrustPoint, settings string, keyOK bool) (at time.Time, why string, ok bool) {
	if tp.AutoEnroll == 0 || tp.acmeMissing() != "" {
		return at, "", false
	}
	leaf := st.leaf()
	switch {
	case leaf == nil:
		why = "no certificate"
	case st.For != tp.acmeWants():
		why = "the settings changed"
	case !keyOK:
		why = "the key pair changed"
	default:
		why = "renewal"
		at = st.renewal(leaf, tp.AutoEnroll)
	}
	if st.Failures > 0 && st.Settings == settings && st.NextTry.After(at) {
		at = st.NextTry
	}
	if st.WaitURL == tp.ACME.URL && st.WaitUntil.After(at) {
		at = st.WaitUntil
	}
	return at, why, true
}

// renewal is percent of the time from the issue to the expiry, a little earlier by an
// amount that differs from certificate to certificate: many routers configured on one
// day must not all come back on one day. A clock that was wrong makes for a small or
// negative life, hence the minute.
func (st *acmeState) renewal(leaf *x509.Certificate, percent int) time.Time {
	life := leaf.NotAfter.Sub(st.Issued)
	sum := sha256.Sum256(leaf.Raw)
	spread := min(life/50, 6*time.Hour)
	early := time.Duration(float64(spread) * float64(binary.BigEndian.Uint32(sum[:])) / (1 << 32))
	return st.Issued.Add(max(life/100*time.Duration(percent)-early, time.Minute))
}

// failed notes an attempt that got nothing and when the next one may be made.
func (st *acmeState) failed(tp TrustPoint, settings string, now time.Time, err error, spent bool) {
	if st.Settings != settings {
		st.Failures = 0
	}
	st.Settings = settings
	st.Failures++
	st.LastError = err.Error()
	d := acmeBackoff[min(st.Failures, len(acmeBackoff))-1]
	if !spent {
		d = min(acmeUnreachableFirst<<min(st.Failures-1, 10), time.Hour)
	}
	// up to a tenth longer, different for every router
	h := sha256.Sum256([]byte(tp.Name + now.String()))
	st.NextTry = now.Add(d + d/10*time.Duration(h[0])/256)
	var p *acmeProblem
	if errors.As(err, &p) {
		wait := p.retryAfter
		if wait == 0 && p.kind() == "rateLimited" {
			wait = time.Hour
		}
		if wait > 0 {
			st.WaitUntil, st.WaitURL = now.Add(wait), tp.ACME.URL
		}
	}
}

// ---- manager

type acmeManager struct {
	dir     string // of the state files
	keys    *keyStore
	running func() *Config // the running configuration
	log     *slog.Logger
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	kick    chan struct{}
	ctx     context.Context // ends with the unit
	stop    context.CancelFunc

	work sync.Mutex // one attempt at a time

	mu     sync.Mutex
	cfg    *Config // as last configured: r.config() follows a moment later
	states map[string]*acmeState
	busy   string // trustpoint of the running attempt
	busyIs string // its acmeSettings
	step   string
	cancel context.CancelFunc

	halt func() // stops the supervised loop
}

var acmeRT atomic.Pointer[acmeManager]

func newACMEManager(ctx context.Context, dir string, keys *keyStore, running func() *Config) *acmeManager {
	m := &acmeManager{dir: dir, keys: keys, running: running, log: slog.With("svc", "acme"), now: time.Now, sleep: acmeSleep,
		kick: make(chan struct{}, 1), states: map[string]*acmeState{}}
	m.ctx, m.stop = context.WithCancel(ctx)
	return m
}

func (m *acmeManager) path(tp string) string { return filepath.Join(m.dir, tp+".json") }

// state returns a trustpoint's state, reading it from disk the first time. m.mu is held.
func (m *acmeManager) state(tp string) *acmeState {
	if st := m.states[tp]; st != nil {
		return st
	}
	st := &acmeState{}
	if b, err := os.ReadFile(m.path(tp)); err == nil {
		if err := json.Unmarshal(b, st); err != nil {
			m.log.Error("the state file is damaged: a new certificate will be needed", "file", m.path(tp), "err", err)
			st = &acmeState{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		m.log.Error("cannot read the state file", "err", err)
	}
	m.states[tp] = st
	return st
}

// update changes a trustpoint's state in memory and on disk.
func (m *acmeManager) update(tp string, f func(*acmeState)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := *m.state(tp)
	f(&n)
	m.states[tp] = &n
	return m.write(m.path(tp), n)
}

func (m *acmeManager) write(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err == nil {
		if err = os.MkdirAll(m.dir, 0o700); err == nil {
			err = atomicWriteFile(path, append(b, '\n'), 0o600)
		}
	}
	return err
}

// configure takes a new configuration. An attempt for settings that are gone is ended.
func (m *acmeManager) configure(c *Config) {
	m.mu.Lock()
	m.cfg = c
	if m.busy != "" {
		if tp := c.trustPoint(m.busy); tp == nil || tp.acmeSettings(c) != m.busyIs {
			m.cancel()
		}
	}
	m.mu.Unlock()
	m.wake()
}

func (m *acmeManager) wake() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// acmeOverlay puts a trustpoint's ACME certificate in the place of the configured one.
func acmeOverlay(tp TrustPoint) TrustPoint {
	m := acmeRT.Load()
	if m == nil || tp.Enrollment != "acme" {
		return tp
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if st := m.state(tp.Name); st.leaf() != nil {
		tp.Certificate, tp.CACertificates = st.Chain[0], slices.Clone(st.Chain[1:])
	}
	return tp
}

func (m *acmeManager) keyMatches(tp TrustPoint, st *acmeState) bool {
	leaf := st.leaf()
	k, err := m.keys.pkiSigner(tp.keyLabel())
	return leaf != nil && err == nil && samePublicKey(leaf.PublicKey, k.Public())
}

// next is the trustpoint whose turn comes first and when.
func (m *acmeManager) next() (tp TrustPoint, at time.Time, why string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil || m.cfg.PKI == nil {
		return
	}
	for _, t := range m.cfg.PKI.TrustPoints {
		if t.Enrollment != "acme" {
			continue
		}
		st := m.state(t.Name)
		if a, w, yes := st.due(t, t.acmeSettings(m.cfg), m.keyMatches(t, st)); yes && (!ok || a.Before(at)) {
			tp, at, why, ok = t, a, w, true
		}
	}
	return
}

// run orders what is due. The wait is at most an hour long: the clock may be set.
func (m *acmeManager) run(ctx context.Context) error {
	for {
		wait := time.Hour
		if tp, at, why, ok := m.next(); ok {
			if wait = min(at.Sub(m.now()), wait); wait <= 0 {
				m.log.Info("requesting a certificate", "trustpoint", tp.Name, "reason", why)
				if err := m.enroll(tp.Name, true); err != nil && ctx.Err() != nil {
					return nil
				}
				wait = time.Second // whatever happens, no spinning
			}
		}
		t := time.NewTimer(max(wait, time.Second))
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-m.kick:
			t.Stop()
		case <-t.C:
		}
	}
}

// prune deletes the states of trustpoints that are gone once their certificate is of no
// use to anyone. A certificate that is still valid stays: the trustpoint may come back
// with a rollback, and must not cost the CA a new order then.
func (m *acmeManager) prune(c *Config) {
	files, _ := filepath.Glob(filepath.Join(m.dir, "*.json"))
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		if strings.HasPrefix(name, "account-") && c.trustPoint(name) == nil {
			continue
		}
		m.mu.Lock()
		if st := m.state(name); c.trustPoint(name) == nil {
			if leaf := st.leaf(); (leaf == nil || m.now().After(leaf.NotAfter)) && m.now().After(st.WaitUntil) {
				_ = os.Remove(f)
			}
			delete(m.states, name)
		}
		m.mu.Unlock()
	}
}

// close ends a running attempt and waits until it has cleaned up.
func (m *acmeManager) close() {
	m.stop()
	m.work.Lock()
	defer m.work.Unlock()
}

// enroll makes one attempt for a trustpoint. The operator's ("auto" false) does not wait
// for the back-off, but does for what the CA asked.
func (m *acmeManager) enroll(name string, auto bool) error {
	m.work.Lock()
	defer m.work.Unlock()
	if m.ctx.Err() != nil {
		return errors.New("ACME is stopping")
	}
	now := m.now()
	m.mu.Lock()
	ptr := m.cfg.trustPoint(name)
	if ptr == nil || ptr.Enrollment != "acme" {
		m.mu.Unlock()
		return fmt.Errorf("trustpoint %s has no enrollment protocol acme", name)
	}
	tp, st, settings := *ptr, m.state(name), ptr.acmeSettings(m.cfg)
	if why := tp.acmeMissing(); why != "" {
		m.mu.Unlock()
		return errors.New(why)
	}
	if st.WaitURL == tp.ACME.URL && st.WaitUntil.After(now) {
		m.mu.Unlock()
		return fmt.Errorf("the CA asked us to wait until %s (%s)", st.WaitUntil.UTC().Format(time.RFC3339), st.LastError)
	}
	if auto { // the operator may have been quicker
		if at, _, ok := st.due(tp, settings, m.keyMatches(tp, st)); !ok || at.After(now) {
			m.mu.Unlock()
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(m.ctx, acmeAttemptTimeout)
	defer cancel()
	m.busy, m.busyIs, m.step, m.cancel = name, settings, "contacting the CA", cancel
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.busy, m.step, m.cancel = "", "", nil
		m.mu.Unlock()
		m.wake()
	}()

	spent := false
	chain, err := m.attempt(ctx, tp, &spent)
	if err != nil {
		if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("interrupted: %w", err) // stopping, or the settings changed: not a failure
		}
		var n acmeState
		werr := m.update(name, func(st *acmeState) { st.failed(tp, settings, m.now(), err, spent); n = *st })
		if werr != nil {
			m.log.Error("cannot write the state file", "err", werr)
		}
		at := m.log.Warn
		if leaf := n.leaf(); leaf == nil || leaf.NotAfter.Sub(m.now()) < leaf.NotAfter.Sub(leaf.NotBefore)/6 {
			at = m.log.Error
		}
		args := []any{"trustpoint", name, "err", err, "failures", n.Failures}
		if tp.AutoEnroll != 0 {
			args = append(args, "next_try", n.NextTry.UTC().Format(time.RFC3339))
		}
		at("no certificate from the CA; the one in use stays", args...)
		return err
	}
	var b64 []string
	for _, c := range chain {
		b64 = append(b64, certB64(c))
	}
	werr := m.update(name, func(st *acmeState) {
		*st = acmeState{Chain: b64, For: tp.acmeWants(), Issued: m.now(), LastTry: st.LastTry}
	})
	m.publish()
	if werr != nil {
		// it serves from memory; after a restart the older one is back
		m.log.Error("the new certificate is in use but cannot be written to disk", "err", werr)
	}
	m.log.Info("certificate installed", "trustpoint", name, "names", strings.Join(tp.acmeNames(), ","),
		"issuer", chain[0].Issuer.String(), "not_after", chain[0].NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// publish shows the users of trustpoints a new certificate.
func (m *acmeManager) publish() {
	m.mu.Lock()
	c := m.cfg
	m.mu.Unlock()
	setPKIState(c, m.keys)
}

func (m *acmeManager) setStep(s string) {
	m.mu.Lock()
	m.step = s
	m.mu.Unlock()
}

func (m *acmeManager) attempt(ctx context.Context, tp TrustPoint, spent *bool) (_ []*x509.Certificate, err error) {
	defer recoverInput("acme", &err)
	a := tp.ACME
	if err := m.update(tp.Name, func(st *acmeState) { st.LastTry = m.now() }); err != nil {
		return nil, fmt.Errorf("the state cannot be written to disk, so nothing is ordered: %w", err)
	}
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	run := m.running()
	if run == nil {
		run = cfg
	}
	var solver acmeSolver = &acmeHTTP01{vrf: tp.VRF, cfg: run}
	if a.Auth == "dns01" {
		dm := ddnsMethodOf(cfg, a.DDNSMethod) // the running configuration may still have the one before the change
		if dm == nil || dm.DDNS == nil {
			return nil, fmt.Errorf("no ip ddns update method %s", a.DDNSMethod)
		}
		solver = &acmeDNS01{update: *dm.DDNS, vrf: tp.VRF, delay: time.Duration(orInt(a.DNSDelay, acmeDNSDelay)) * time.Second,
			sleep: m.sleep, send: ddnsSend}
	} else if _, err := acmeWebHas(run, tp.VRF); err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if a.CATrustPoint != "" {
		roots, err := pkiRoots(a.CATrustPoint)
		if err != nil {
			return nil, err
		}
		tc.RootCAs = roots
	}
	tr := &http.Transport{DialContext: listDialer(tp.VRF, tp.SourceIface), TLSClientConfig: tc, TLSHandshakeTimeout: 15 * time.Second,
		ForceAttemptHTTP2: true, Proxy: nil}
	defer tr.CloseIdleConnections()
	c := &acmeClient{url: a.URL, sleep: m.sleep, hc: &http.Client{Transport: tr, Timeout: time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}} // a signed request names its URL
	key, _, err := pkiEnsureKey(m.keys, tp)
	if err != nil {
		return nil, err
	}
	if err := c.connect(ctx); err != nil {
		return nil, err
	}
	if err := m.account(ctx, c, a, false); err != nil {
		return nil, err
	}
	m.mu.Lock()
	st := *m.state(tp.Name)
	m.mu.Unlock()
	q := acmeRequest{names: tp.acmeNames(), key: key, solver: solver, step: m.setStep,
		placed: func(u string) {
			*spent = true
			if err := m.update(tp.Name, func(st *acmeState) { st.Order, st.OrdFor = u, tp.acmeWants() }); err != nil {
				m.log.Warn("cannot write the state file", "err", err)
			}
		}}
	if st.Order != "" && st.OrdFor == tp.acmeWants() {
		q.order, *spent = st.Order, true
	}
	chain, err := c.obtain(ctx, q)
	var p *acmeProblem
	if errors.As(err, &p) && p.kind() == "accountDoesNotExist" {
		// the CA forgot the account, as test servers do: make it again, once
		if err := m.account(ctx, c, a, true); err != nil {
			return nil, err
		}
		q.order = ""
		chain, err = c.obtain(ctx, q)
	}
	if err != nil {
		return nil, err
	}
	m.setStep("checking the certificate")
	// a CA that does not date back, and a clock a little behind
	if d := chain[0].NotBefore.Sub(m.now()); d > 0 && d < 5*time.Minute {
		if err := m.sleep(ctx, d+time.Second); err != nil {
			return nil, err
		}
	}
	if err := acmeCheckCert(chain, q.names, key.Public(), m.now()); err != nil {
		q.placed("") // the same order would give the same certificate
		return nil, fmt.Errorf("the CA's certificate is refused: %w", err)
	}
	return chain, nil
}

// account opens the account of a CA, registering when there is none (or fresh is set).
func (m *acmeManager) account(ctx context.Context, c *acmeClient, a *ACMEConfig, fresh bool) error {
	name, path := acmeAccountKey(a), filepath.Join(m.dir, "account-"+acmeAccountID(a)+".json")
	signer, err := m.keys.pkiSigner(name)
	if err != nil {
		if _, _, rerr := m.keys.read(name); rerr == nil {
			return fmt.Errorf("account key: %w", err)
		}
		if _, err = m.keys.generatePKIKey(name, keyKindEC, 256); err != nil {
			return fmt.Errorf("account key: %w", err)
		}
		if signer, err = m.keys.pkiSigner(name); err != nil {
			return fmt.Errorf("account key: %w", err)
		}
		fresh = true
	}
	k, ok := signer.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("account key %s is not an EC key", name)
	}
	c.key = k
	var acc acmeAccount
	if b, err := os.ReadFile(path); err == nil && !fresh {
		_ = json.Unmarshal(b, &acc)
	}
	if acc.Directory == a.URL && acmeURL(acc.URL) == nil {
		c.kid = acc.URL
		if acc.Contact == a.Contact {
			return nil
		}
		if _, _, err := c.post(ctx, acc.URL, map[string]any{"contact": acmeContacts(a.Contact)}, "application/json"); err != nil {
			var p *acmeProblem
			if !errors.As(err, &p) || p.kind() != "accountDoesNotExist" {
				return fmt.Errorf("account contact: %w", err)
			}
		} else {
			acc.Contact = a.Contact
			return m.write(path, acc)
		}
	}
	m.setStep("registering an account")
	if err := c.register(ctx, a); err != nil {
		return err
	}
	m.log.Info("account registered", "url", a.URL, "key", name)
	return m.write(path, acmeAccount{Directory: a.URL, URL: c.kid, Contact: a.Contact})
}

// ---- unit

// startACME follows the trustpoints; it runs only while one uses ACME.
func (r *Router) startACME(c *Config) {
	use := c.PKI != nil && slices.ContainsFunc(c.PKI.TrustPoints, func(tp TrustPoint) bool { return tp.Enrollment == "acme" })
	m := acmeRT.Load()
	if !use {
		r.stopACME()
		return
	}
	if m == nil {
		m = newACMEManager(r.ctx, filepath.Join(filepath.Dir(r.cfgPath), "acme"), keyStoreFor(r.cfgPath), r.config)
		m.prune(c)
		m.configure(c)
		m.halt = r.super.start(m.ctx, "acme", m.run)
		acmeRT.Store(m)
		return
	}
	m.configure(c)
}

func (r *Router) stopACME() {
	if m := acmeRT.Swap(nil); m != nil {
		m.stop() // ends a running attempt, which halt then waits for
		m.halt()
		m.close()
	}
}

// ACMEStatus is one trustpoint in "show crypto pki acme".
type ACMEStatus struct {
	TrustPoint     string   `json:"trustpoint"`
	URL            string   `json:"url,omitempty"`
	Names          []string `json:"names"`
	Authentication string   `json:"authentication"`
	State          string   `json:"state"` // valid, none, expired, incomplete
	Detail         string   `json:"detail,omitempty"`
	Step           string   `json:"step,omitempty"` // of the running attempt
	AccountKey     string   `json:"account_key,omitempty"`
	Issued         string   `json:"issued,omitempty"`
	NotAfter       string   `json:"not_after,omitempty"`
	AutoEnroll     int      `json:"auto_enroll,omitempty"` // percent, 0: off
	NextAttempt    string   `json:"next_attempt,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	LastTry        string   `json:"last_try,omitempty"`
	Failures       int      `json:"failures,omitempty"`
	LastError      string   `json:"last_error,omitempty"`
	WaitUntil      string   `json:"wait_until,omitempty"` // the CA asked for it
}

func acmeStatus() []ACMEStatus {
	out := []ACMEStatus{}
	m := acmeRT.Load()
	if m == nil {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	date := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	for _, tp := range m.cfg.PKI.TrustPoints {
		if tp.Enrollment != "acme" {
			continue
		}
		s := ACMEStatus{TrustPoint: tp.Name, Names: append([]string{}, tp.acmeNames()...), Authentication: "http01", AutoEnroll: tp.AutoEnroll}
		if a := tp.ACME; a != nil {
			s.URL, s.Authentication = a.URL, orStr(a.Auth, "http01")
			if a.URL != "" {
				s.AccountKey = acmeAccountKey(a)
			}
		}
		st := m.state(tp.Name)
		s.State = "none"
		if leaf := st.leaf(); leaf != nil {
			s.State, s.Issued, s.NotAfter = "valid", date(st.Issued), date(leaf.NotAfter)
			if certTimeError(leaf, now) != nil {
				s.State = "expired"
			}
		}
		if why := tp.acmeMissing(); why != "" {
			s.Detail = why
			if s.State == "none" {
				s.State = "incomplete"
			}
		}
		if m.busy == tp.Name {
			s.Step = m.step
		}
		if at, why, ok := st.due(tp, tp.acmeSettings(m.cfg), m.keyMatches(tp, st)); ok {
			if at.Before(now) {
				at = now
			}
			s.NextAttempt, s.Reason = date(at), why
		}
		s.LastTry, s.Failures, s.LastError = date(st.LastTry), st.Failures, st.LastError
		if st.WaitUntil.After(now) {
			s.WaitUntil = date(st.WaitUntil)
		}
		out = append(out, s)
	}
	return out
}
