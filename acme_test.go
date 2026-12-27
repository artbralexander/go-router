package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func init() {
	// tests cannot listen on port 80; the responder takes a free port instead (on Linux
	// acme_port_linux_test.go then takes one that nobody else can get)
	if l, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		acmeHTTPPort = l.Addr().(*net.TCPAddr).Port
		l.Close()
	}
}

// fakeACME is a strict little ACME server. It checks signatures, nonces and URLs, and
// validates http-01 against 127.0.0.1.
type fakeACME struct {
	t      *testing.T
	srv    *httptest.Server
	caKey  *ecdsa.PrivateKey
	ca     *x509.Certificate
	now    func() time.Time
	life   time.Duration
	tos    string
	eab    []byte // the MAC key wanted, nil for none
	failIt string // validation error to give
	refuse string // problem type every new order gets
	retry  string // Retry-After with it
	badKey bool   // certificates for another key
	stuck  bool   // validations never finish

	mu       sync.Mutex
	nonces   map[string]bool
	accounts map[string]*ecdsa.PublicKey // URL -> key
	contacts []string
	orders   map[string]*fakeOrder
	n        int
	newOrd   int
	issued   int
	requests int
	hc       *http.Client
	checkDNS func(name, val string) bool
}

type fakeOrder struct {
	names  []string
	status map[string]string // per name: pending, valid, invalid
	err    string
	state  string
	cert   []byte
	acct   string
}

func newFakeACME(t *testing.T) *fakeACME {
	f := &fakeACME{t: t, now: time.Now, life: 90 * 24 * time.Hour, nonces: map[string]bool{}, accounts: map[string]*ecdsa.PublicKey{},
		orders: map[string]*fakeOrder{}, hc: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}}
	f.caKey, f.ca = testCA(t, time.Now().AddDate(20, 0, 0))
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) problem(w http.ResponseWriter, code int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": acmeErrPrefix + typ, "detail": detail, "status": code})
}

func (f *fakeACME) serve(w http.ResponseWriter, req *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	f.n++
	nonce := fmt.Sprintf("nonce-%d", f.n)
	f.nonces[nonce] = true
	w.Header().Set("Replay-Nonce", nonce)
	base := f.srv.URL
	if req.URL.Path == "/dir" {
		_ = json.NewEncoder(w).Encode(map[string]any{"newNonce": base + "/nonce", "newAccount": base + "/acct", "newOrder": base + "/order",
			"meta": map[string]any{"termsOfService": f.tos, "externalAccountRequired": f.eab != nil}})
		return
	}
	if req.URL.Path == "/nonce" {
		return
	}
	body, _ := io.ReadAll(req.Body)
	var jws struct{ Protected, Payload, Signature string }
	if req.Method != http.MethodPost || json.Unmarshal(body, &jws) != nil {
		f.problem(w, 405, "malformed", "POST a JWS")
		return
	}
	var h struct {
		Alg, KID, Nonce, URL string
		JWK                  *struct{ Crv, Kty, X, Y string }
	}
	hb, _ := acmeB64.DecodeString(jws.Protected)
	payload, _ := acmeB64.DecodeString(jws.Payload)
	sig, _ := acmeB64.DecodeString(jws.Signature)
	_ = json.Unmarshal(hb, &h)
	if !f.nonces[h.Nonce] || f.n%7 == 0 {
		f.problem(w, 400, "badNonce", "stale")
		return
	}
	delete(f.nonces, h.Nonce)
	if h.URL != base+req.URL.Path || h.Alg != "ES256" || len(sig) != 64 || (h.KID == "") == (h.JWK == nil) {
		f.problem(w, 400, "malformed", "bad header")
		return
	}
	var pub *ecdsa.PublicKey
	if h.JWK != nil {
		x, _ := acmeB64.DecodeString(h.JWK.X)
		y, _ := acmeB64.DecodeString(h.JWK.Y)
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	} else if pub = f.accounts[h.KID]; pub == nil {
		f.problem(w, 400, "accountDoesNotExist", "who?")
		return
	}
	sum := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		f.problem(w, 400, "malformed", "bad signature")
		return
	}
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := req.URL.Path
	switch {
	case path == "/acct":
		var a struct {
			TermsOfServiceAgreed   bool
			Contact                []string
			ExternalAccountBinding *struct{ Protected, Payload, Signature string }
		}
		_ = json.Unmarshal(payload, &a)
		if f.tos != "" && !a.TermsOfServiceAgreed {
			f.problem(w, 403, "userActionRequired", "agree")
			return
		}
		if f.eab != nil {
			e := a.ExternalAccountBinding
			if e == nil {
				f.problem(w, 403, "externalAccountRequired", "bind")
				return
			}
			mac := hmac.New(sha256.New, f.eab)
			mac.Write([]byte(e.Protected + "." + e.Payload))
			got, _ := acmeB64.DecodeString(e.Signature)
			jwk, _ := acmeB64.DecodeString(e.Payload)
			if !hmac.Equal(got, mac.Sum(nil)) || !strings.Contains(string(jwk), h.JWK.X) {
				f.problem(w, 403, "unauthorized", "bad binding")
				return
			}
		}
		u := fmt.Sprintf("%s/acct/%d", base, len(f.accounts)+1)
		f.accounts[u], f.contacts = pub, a.Contact
		w.Header().Set("Location", u)
		reply(201, map[string]string{"status": "valid"})
	case strings.HasPrefix(path, "/acct/"):
		var a struct{ Contact []string }
		_ = json.Unmarshal(payload, &a)
		f.contacts = a.Contact
		reply(200, map[string]string{"status": "valid"})
	case path == "/order":
		if f.refuse != "" {
			if f.retry != "" {
				w.Header().Set("Retry-After", f.retry)
			}
			f.problem(w, 429, f.refuse, "no\x1b[31m more")
			return
		}
		var o struct{ Identifiers []acmeIdentifier }
		_ = json.Unmarshal(payload, &o)
		f.newOrd++
		ord := &fakeOrder{status: map[string]string{}, state: "pending", acct: h.KID}
		for _, id := range o.Identifiers {
			ord.names = append(ord.names, id.Value)
			ord.status[id.Value] = "pending"
		}
		id := fmt.Sprint(f.newOrd)
		f.orders[id] = ord
		w.Header().Set("Location", base+"/order/"+id)
		reply(201, f.order(id))
	case strings.HasPrefix(path, "/order/"):
		id := strings.TrimPrefix(path, "/order/")
		if f.orders[id] == nil {
			f.problem(w, 404, "malformed", "no such order")
			return
		}
		reply(200, f.order(id))
	case strings.HasPrefix(path, "/authz/"), strings.HasPrefix(path, "/chall/"):
		p := strings.Split(path, "/")
		ord, name := f.orders[p[2]], ""
		name = ord.names[atoi(p[3])]
		if p[1] == "chall" {
			f.validate(ord, name, p[4], acmeTok(p[2], p[3]), pub)
		}
		typ := "dns"
		if net.ParseIP(name) != nil {
			typ = "ip"
		}
		var chs []map[string]any
		for _, k := range []string{"dns-01", "http-01"} {
			c := map[string]any{"type": k, "url": base + "/chall/" + p[2] + "/" + p[3] + "/" + k, "token": acmeTok(p[2], p[3]), "status": ord.status[name]}
			if ord.status[name] == "invalid" {
				c["error"] = map[string]any{"type": acmeErrPrefix + "unauthorized", "detail": ord.err}
			}
			chs = append(chs, c)
		}
		reply(200, map[string]any{"status": ord.status[name], "identifier": acmeIdentifier{typ, strings.TrimPrefix(name, "*.")}, "challenges": chs})
	case strings.HasPrefix(path, "/final/"):
		id := strings.TrimPrefix(path, "/final/")
		ord := f.orders[id]
		if f.order(id)["status"] != "ready" {
			f.problem(w, 403, "orderNotReady", "not yet")
			return
		}
		var q struct{ CSR string }
		_ = json.Unmarshal(payload, &q)
		der, _ := acmeB64.DecodeString(q.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil || csr.Subject.String() != "" || len(csr.DNSNames)+len(csr.IPAddresses) != len(ord.names) {
			f.problem(w, 400, "badCSR", "no")
			return
		}
		key := csr.PublicKey
		if f.badKey {
			key = f.caKey.Public()
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(1000 + f.issued)), NotBefore: f.now().Add(-time.Hour), NotAfter: f.now().Add(f.life),
			DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		c, err := x509.CreateCertificate(rand.Reader, tmpl, f.ca, key, f.caKey)
		if err != nil {
			f.t.Error(err)
		}
		f.issued++
		ord.cert = append(pemOf(c), pemOf(f.ca.Raw)...)
		reply(200, f.order(id))
	case strings.HasPrefix(path, "/cert/"):
		_, _ = w.Write(f.orders[strings.TrimPrefix(path, "/cert/")].cert)
	default:
		f.problem(w, 404, "malformed", path)
	}
}

func acmeTok(a, b string) string { return "tok_" + a + "-" + b }

func (f *fakeACME) validate(ord *fakeOrder, name, kind, tok string, pub *ecdsa.PublicKey) {
	if f.stuck {
		return
	}
	jwk, _ := acmeJWK(&ecdsa.PrivateKey{PublicKey: *pub})
	th := sha256.Sum256([]byte(jwk))
	want := tok + "." + acmeB64.EncodeToString(th[:])
	ok := false
	if kind == "dns-01" {
		s := sha256.Sum256([]byte(want))
		ok = f.checkDNS != nil && f.checkDNS("_acme-challenge."+strings.TrimPrefix(name, "*."), acmeB64.EncodeToString(s[:]))
	} else if resp, err := f.hc.Get(fmt.Sprintf("http://127.0.0.1:%d%s%s", acmeHTTPPort, acmeHTTPPath, tok)); err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		ok = string(b) == want
	}
	ord.status[name] = "valid"
	if !ok || f.failIt != "" {
		ord.status[name], ord.err = "invalid", orStr(f.failIt, "wrong answer")
	}
}

func (f *fakeACME) order(id string) map[string]any {
	ord, base := f.orders[id], f.srv.URL
	st := "ready"
	var ids []acmeIdentifier
	var az []string
	for i, n := range ord.names {
		ids = append(ids, acmeIdent(n))
		az = append(az, fmt.Sprintf("%s/authz/%s/%d", base, id, i))
		if ord.status[n] == "invalid" {
			st = "invalid"
		} else if ord.status[n] == "pending" && st == "ready" {
			st = "pending"
		}
	}
	out := map[string]any{"identifiers": ids, "authorizations": az, "finalize": base + "/final/" + id}
	if ord.cert != nil {
		st = "valid"
		out["certificate"] = base + "/cert/" + id
	}
	out["status"] = st
	return out
}

// acmeRig is a manager with the fake server, a clock that only moves when told, and no
// waiting between polls.
type acmeRig struct {
	f   *fakeACME
	m   *acmeManager
	cfg *Config
	clk time.Time
	dir string
}

func acmeTestConfig(t *testing.T, f *fakeACME, lines string) *Config {
	t.Helper()
	c, err := parseIOS("router-id 192.0.2.1\nip ddns update method DYN\n DDNS\n  server 192.0.2.53\n  zone example.net\n" +
		"crypto pki trustpoint SRV\n!\ncrypto pki trustpoint WEB\n enrollment protocol acme url " + f.srv.URL + "/dir\n" +
		" enrollment protocol acme ca-trustpoint SRV\n eckeypair WEB\n auto-enroll\n" + lines)
	if err != nil {
		t.Fatal(err)
	}
	c.trustPoint("SRV").CACertificates = []string{certB64(f.srv.Certificate())}
	return c
}

func newACMERig(t *testing.T, lines string) *acmeRig {
	t.Helper()
	g := &acmeRig{f: newFakeACME(t), clk: time.Now(), dir: t.TempDir()}
	g.f.now = func() time.Time { return g.clk }
	g.cfg = acmeTestConfig(t, g.f, lines)
	g.boot(t)
	fw := acmeFirewall
	acmeFirewall = func(string, bool) error { return nil }
	t.Cleanup(func() {
		acmeFirewall = fw
		acmeRT.Store(nil)
		setPKIState(nil, nil)
	})
	return g
}

// boot is a restart: nothing but the disk is kept.
func (g *acmeRig) boot(t *testing.T) {
	keys := &keyStore{dir: filepath.Join(g.dir, "keys")}
	g.m = newACMEManager(t.Context(), filepath.Join(g.dir, "acme"), keys, func() *Config { return g.cfg })
	g.m.now = func() time.Time { return g.clk }
	g.m.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	acmeRT.Store(g.m)
	g.set(g.cfg)
}

func (g *acmeRig) set(c *Config) {
	g.cfg = c
	g.m.configure(c)
	setPKIState(c, g.m.keys)
}

func (g *acmeRig) due() (time.Time, string) {
	_, at, why, ok := g.m.next()
	if !ok {
		return time.Time{}, ""
	}
	return at, why
}

func (g *acmeRig) leaf(t *testing.T) *x509.Certificate {
	t.Helper()
	c, err := pkiTLSCertificate("WEB", g.clk)
	if err != nil {
		t.Fatal(err)
	}
	return c.Leaf
}

func TestACMEHTTP01AndRestart(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n subject-alt-name 192.0.2.1\n enrollment protocol acme contact admin@example.com\n")
	if _, err := pkiTLSCertificate("WEB", g.clk); err == nil {
		t.Fatal("a certificate before any was issued")
	}
	if _, why := g.due(); why != "no certificate" {
		t.Fatal(why)
	}
	if err := g.m.enroll("WEB", true); err != nil {
		t.Fatal(err)
	}
	c := g.leaf(t)
	if c.DNSNames[0] != "gw.example.net" || c.IPAddresses[0].String() != "192.0.2.1" || g.f.contacts[0] != "mailto:admin@example.com" {
		t.Fatalf("%v %v %v", c.DNSNames, c.IPAddresses, g.f.contacts)
	}
	// the responder is gone
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", acmeHTTPPort), time.Second); err == nil {
		conn.Close()
		t.Error("the http-01 listener is still open")
	}
	// the configuration does not have it, the status does
	if text := renderIOS(g.cfg); strings.Contains(text, "certificate chain WEB") {
		t.Error("the certificate is in the configuration")
	}
	st := pkiStatus(g.cfg, g.m.keys, g.clk)
	if len(st[1].Certs) != 2 || st[1].Certs[0].Status != "valid" || !strings.HasPrefix(st[1].Enrollment, "acme https://") {
		t.Fatalf("%+v", st[1])
	}
	if m := pkiKeyUsers(acmeAccountKey(g.cfg.trustPoint("WEB").ACME), g.cfg); m != "WEB" {
		t.Error("the account key is not in use:", m)
	}
	at, why := g.due()
	// 66 % of the time from now to the expiry, up to 6 hours early
	want := g.clk.Add(g.f.life * 66 / 100)
	if why != "renewal" || at.After(want.Add(time.Minute)) || at.Before(want.Add(-6*time.Hour-time.Minute)) {
		t.Fatalf("%s %s, want %s", why, at, want)
	}

	g.boot(t)
	if !g.leaf(t).Equal(c) {
		t.Fatal("another certificate after a restart")
	}
	if at2, _ := g.due(); !at2.Equal(at) {
		t.Fatalf("the renewal moved from %s to %s", at, at2)
	}
	if err := g.m.enroll("WEB", true); err != nil || g.f.newOrd != 1 {
		t.Fatalf("ordered before the time: %v, %d orders", err, g.f.newOrd)
	}
	// the renewal, with the account made before
	g.clk = at.Add(time.Second)
	if err := g.m.enroll("WEB", true); err != nil {
		t.Fatal(err)
	}
	if g.leaf(t).Equal(c) || g.f.newOrd != 2 || len(g.f.accounts) != 1 {
		t.Fatalf("not renewed: %d orders, %d accounts", g.f.newOrd, len(g.f.accounts))
	}
}

func TestACMEKeepsTheOldCertificate(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n")
	if err := g.m.enroll("WEB", true); err != nil {
		t.Fatal(err)
	}
	old := g.leaf(t)
	at, _ := g.due()
	g.clk = at.Add(time.Second)
	for name, breakIt := range map[string]func(on bool){
		"validation": func(on bool) { g.f.failIt = map[bool]string{true: "Fetching http://gw: timeout"}[on] },
		"other key":  func(on bool) { g.f.badKey = on },
	} {
		breakIt(true)
		err := g.m.enroll("WEB", false)
		breakIt(false)
		if err == nil || !g.leaf(t).Equal(old) {
			t.Fatalf("%s: err %v, or the old certificate is gone", name, err)
		}
		t.Log(err)
	}
	st := acmeStatus()[0]
	if st.Failures != 2 || st.State != "valid" || st.LastError == "" {
		t.Fatalf("%+v", st)
	}
	// the back-off survives a restart, and ends when the operator changes something
	next, _ := g.due()
	if d := next.Sub(g.clk); d < time.Hour || d > 66*time.Minute {
		t.Fatalf("next try in %s", d)
	}
	g.boot(t)
	if n, _ := g.due(); !n.Equal(next) || !g.leaf(t).Equal(old) {
		t.Fatal("the restart lost the back-off or the certificate")
	}
	g.set(acmeTestConfig(t, g.f, " subject-alt-name gw.example.net\n enrollment protocol acme contact admin@example.com\n"))
	if n, _ := g.due(); n.After(g.clk) {
		t.Fatal("still waiting after a change of settings")
	}
	// another name: due at once, and the old certificate serves until then
	g.set(acmeTestConfig(t, g.f, " subject-alt-name gw2.example.net\n"))
	if _, why := g.due(); why != "the settings changed" || !g.leaf(t).Equal(old) {
		t.Fatal(why)
	}
	if err := g.m.enroll("WEB", true); err != nil || g.leaf(t).DNSNames[0] != "gw2.example.net" {
		t.Fatal(err)
	}
	// no ACME certificate at all: the configured chain serves
	g.m.states["WEB"] = &acmeState{}
	tp := *g.cfg.trustPoint("WEB")
	tp.Certificate = certB64(old)
	if got := acmeOverlay(tp); got.Certificate != certB64(old) {
		t.Fatal("the configured certificate is not used")
	}
}

// A server that refuses everything, for 45 days: how often is it asked?
func TestACMENeverLoops(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(f *fakeACME)
		max   int
	}{
		{"validation fails", func(f *fakeACME) { f.failIt = "no" }, 50},
		{"useless certificates", func(f *fakeACME) { f.badKey = true }, 50},
		{"certificates of an hour", func(f *fakeACME) { f.life = time.Hour }, 20}, // of the first 20 attempts
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newACMERig(t, " subject-alt-name gw.example.net\n")
			c.setup(g.f)
			start, week, n := g.clk, 0, 0
			for ; g.clk.Sub(start) < 45*24*time.Hour && n < 100; n++ {
				if n == 20 && c.max == 20 {
					if g.clk.Sub(start) < 10*time.Hour {
						t.Fatalf("20 certificates in %s", g.clk.Sub(start))
					}
					return
				}
				at, _ := g.due()
				if at.After(g.clk) {
					g.clk = at
				}
				if g.clk.Sub(start) < 7*24*time.Hour {
					week++
				}
				_ = g.m.enroll("WEB", true)
				if at, _ := g.due(); !at.After(g.clk) {
					t.Fatal("due again at once")
				}
				if n%10 == 0 {
					g.boot(t)
				}
			}
			t.Logf("%d orders in 45 days, %d attempts in the first week", g.f.newOrd, week)
			if g.f.newOrd > c.max || week > 12 {
				t.Fatalf("%d orders in 45 days, %d attempts in the first week", g.f.newOrd, week)
			}
		})
	}
}

// The back-off ends when the update method of dns01 is corrected, once, and the attempt uses
// the new method although the running configuration still has the old one.
func TestACMEDNSMethodEndsBackoff(t *testing.T) {
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer dns.Close()
	var asked atomic.Int32
	go func() { // refuses every update
		buf := make([]byte, 4096)
		for {
			n, from, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			b := append([]byte(nil), buf[:n]...)
			b[2], b[3] = b[2]|0x80, rcodeRefused
			_, _ = dns.WriteTo(b, from)
		}
	}()
	g := newACMERig(t, " subject-alt-name gw.example.net\n enrollment protocol acme authentication dns01 DYN\n")
	with := func(change func(m *DDNSMethod)) *Config {
		c := *g.cfg
		d := *c.DDNS
		d.Methods = slices.Clone(d.Methods)
		u := *d.Methods[0].DDNS
		d.Methods[0].DDNS = &u
		change(&d.Methods[0])
		c.DDNS = &d
		return &c
	}
	g.set(with(func(m *DDNSMethod) { m.DDNS.Server = "127.0.0.1"; m.DDNS.Port = 1 })) // nobody there
	if err := g.m.enroll("WEB", true); err == nil {
		t.Fatal("no error")
	}
	waits := func(what string) {
		t.Helper()
		if at, _ := g.due(); !at.After(g.clk) {
			t.Fatal("due at once " + what)
		}
	}
	waits("after a failure")
	g.set(with(func(m *DDNSMethod) { m.IntervalMax = 3600 }))
	waits("after a change that cannot matter")

	old := g.cfg
	fixed := with(func(m *DDNSMethod) { m.DDNS.Port = dns.LocalAddr().(*net.UDPAddr).Port })
	if jsonOf(pkiSpec(old)) == jsonOf(pkiSpec(fixed)) {
		t.Error("the pki unit does not notice the change")
	}
	g.m.running = func() *Config { return old }
	g.m.configure(fixed)
	if at, _ := g.due(); at.After(g.clk) {
		t.Fatalf("still waiting until %s", at)
	}
	if err := g.m.enroll("WEB", true); err == nil || asked.Load() == 0 {
		t.Fatalf("the new method's server was asked %d times: %v", asked.Load(), err)
	}
	waits("after the attempt with the new method")
	g.m.configure(fixed)
	waits("with the same method again")
	g.cfg = fixed
	g.boot(t)
	waits("after a restart")
}

func TestACMERateLimit(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n")
	g.f.refuse, g.f.retry = "rateLimited", "7200"
	err := g.m.enroll("WEB", false)
	if err == nil || !strings.Contains(err.Error(), "rateLimited") || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("%q", err)
	}
	g.f.refuse = ""
	n := g.f.requests
	g.boot(t)
	if err := g.m.enroll("WEB", false); err == nil || !strings.Contains(err.Error(), "wait until") || g.f.requests != n {
		t.Fatalf("the operator's attempt went out: %v", err)
	}
	if at, _ := g.due(); at.Sub(g.clk) < 2*time.Hour-time.Second {
		t.Fatal(at)
	}
	g.clk = g.clk.Add(2*time.Hour + time.Minute)
	if err := g.m.enroll("WEB", true); err != nil {
		t.Fatal(err)
	}
}

func TestACMEResumesAnOrder(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n")
	g.f.stuck = true
	polls := 0
	g.m.sleep = func(ctx context.Context, _ time.Duration) error {
		if polls++; polls > 5 {
			g.m.stop() // the router goes down while the CA is thinking
		}
		return ctx.Err()
	}
	if err := g.m.enroll("WEB", true); err == nil {
		t.Fatal("no error")
	}
	g.f.stuck = false
	g.boot(t)
	if st := g.m.state("WEB"); st.Failures != 0 || st.Order == "" {
		t.Fatalf("%+v", st)
	}
	if err := g.m.enroll("WEB", true); err != nil {
		t.Fatal(err)
	}
	if g.f.newOrd != 1 {
		t.Fatalf("%d orders", g.f.newOrd)
	}
	// the CA forgets us (a test server restarted): a new account, a new order
	g.f.accounts, g.f.orders = map[string]*ecdsa.PublicKey{}, map[string]*fakeOrder{}
	if err := g.m.enroll("WEB", false); err != nil {
		t.Fatal(err)
	}
}

func TestACMEAccountRules(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n")
	g.f.tos = "https://ca.example/terms"
	if err := g.m.enroll("WEB", false); err == nil || !strings.Contains(err.Error(), "https://ca.example/terms") {
		t.Fatal(err)
	}
	g.f.eab = []byte("0123456789abcdef0123456789abcdef")
	agreed := " subject-alt-name gw.example.net\n enrollment protocol acme terms-of-service agreed\n"
	g.set(acmeTestConfig(t, g.f, agreed))
	if err := g.m.enroll("WEB", false); err == nil || !strings.Contains(err.Error(), "external account binding") {
		t.Fatal(err)
	}
	if len(g.f.accounts) != 0 {
		t.Fatal("registered without consent")
	}
	g.set(acmeTestConfig(t, g.f, agreed+" enrollment protocol acme eab kid-1 "+base64.StdEncoding.EncodeToString(g.f.eab)+"\n"))
	if err := g.m.enroll("WEB", false); err != nil {
		t.Fatal(err)
	}
	// a new contact is told to the CA, the account stays
	g.set(acmeTestConfig(t, g.f, agreed+" enrollment protocol acme contact ops@example.com\n enrollment protocol acme eab kid-1 "+base64.StdEncoding.EncodeToString(g.f.eab)+"\n"))
	if err := g.m.enroll("WEB", false); err != nil || len(g.f.accounts) != 1 || g.f.contacts[0] != "mailto:ops@example.com" {
		t.Fatal(err, g.f.accounts, g.f.contacts)
	}
}

func TestACMEDNS01(t *testing.T) {
	g := newACMERig(t, "")
	c := acmeTestConfig(t, g.f, " subject-alt-name example.net\n subject-alt-name *.example.net\n enrollment protocol acme authentication dns01 DYN delay 40\n")
	g.set(c)
	tp := *c.trustPoint("WEB")
	if why := tp.acmeMissing(); why != "" {
		t.Fatal(why)
	}
	// the solver as attempt makes it, with the zone in memory
	zone := map[string]bool{}
	s := &acmeDNS01{update: *c.DDNS.Methods[0].DDNS, delay: time.Second, sleep: g.m.sleep,
		send: func(_ context.Context, u *DDNSUpdate, _ string, id uint16, msg []byte) error {
			m, err := parseDNSMsg(msg)
			if err != nil || m.ID != id || m.opcode() != dnsOpUpdate || len(m.Auth) != 1 {
				return fmt.Errorf("bad update %v %+v", err, m)
			}
			rr := m.Auth[0]
			k := nameKey(rr.Name) + " " + string(rr.Data[1:])
			switch {
			case rr.Class == dnsClassIN && rr.TTL == acmeTXTTTL && int(rr.Data[0]) == len(rr.Data)-1:
				zone[k] = true
			case rr.Class == dnsClassNONE && rr.TTL == 0 && zone[k]:
				delete(zone, k)
			default:
				return fmt.Errorf("unexpected record %+v", rr)
			}
			return nil
		}}
	seen := 0
	g.f.checkDNS = func(name, val string) bool {
		seen = max(seen, len(zone))
		return zone[name+" "+val] || zone[name+". "+val]
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	acc, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cl := &acmeClient{url: tp.ACME.URL, sleep: g.m.sleep, hc: g.f.srv.Client(), key: acc}
	if err := cl.connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := cl.register(t.Context(), tp.ACME); err != nil {
		t.Fatal(err)
	}
	q := acmeRequest{names: tp.acmeNames(), key: k, solver: s, placed: func(string) {}, step: func(string) {}}
	chain, err := cl.obtain(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if err := acmeCheckCert(chain, q.names, k.Public(), g.clk); err != nil {
		t.Fatal(err)
	}
	if seen != 2 || len(zone) != 0 {
		t.Fatalf("%d records at validation, %d left", seen, len(zone))
	}
	if err := s.present(t.Context(), "gw.example.org", "", "x"); err == nil {
		t.Error("a name outside the zone was accepted")
	}
	if err := s.present(t.Context(), strings.Repeat("a.", 118)+"example.net", "", "x"); err == nil {
		t.Error("a name that is too long was accepted")
	}
}

func TestACMECheckCert(t *testing.T) {
	caKey, ca := testCA(t, time.Now().AddDate(1, 0, 0))
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	mk := func(from, to time.Time, names ...string) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(5), NotBefore: from, NotAfter: to, DNSNames: names}, ca, k.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	good := mk(now.Add(-time.Hour), now.Add(time.Hour), "a.example.net", "*.example.net")
	_, other := testCA(t, now.AddDate(1, 0, 0))
	for name, c := range map[string]struct {
		chain []*x509.Certificate
		names []string
		ok    bool
	}{
		"good":            {[]*x509.Certificate{good, ca}, []string{"a.example.net", "*.example.net"}, true},
		"missing name":    {[]*x509.Certificate{good, ca}, []string{"b.example.net"}, false},
		"expired":         {[]*x509.Certificate{mk(now.Add(-2*time.Hour), now.Add(-time.Hour), "a.example.net"), ca}, []string{"a.example.net"}, false},
		"of another CA":   {[]*x509.Certificate{good, other}, []string{"a.example.net"}, false},
		"of another host": {[]*x509.Certificate{ca}, []string{"a.example.net"}, false},
	} {
		if err := acmeCheckCert(c.chain, c.names, k.Public(), now); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestACMEConfig(t *testing.T) {
	parse := func(s string) (*Config, error) { return parseIOS("router-id 192.0.2.1\n" + s) }
	text := `ip ddns update method DYN
 DDNS
  server 192.0.2.53
  zone example.net
!
crypto pki trustpoint CA
!
crypto pki trustpoint WEB
 enrollment protocol acme url https://ca.example/directory
 enrollment protocol acme authentication dns01 DYN delay 40
 enrollment protocol acme contact admin@example.com
 enrollment protocol acme eab kid-1 MDEyMzQ1Njc4OWFiY2RlZg
 enrollment protocol acme terms-of-service agreed
 enrollment protocol acme ca-trustpoint CA
 auto-enroll 50
 vrf MGMT
 source interface lan0
 subject-alt-name *.example.net
`
	c, err := parse(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if l != "!" && !strings.Contains(out, l+"\n") {
			t.Errorf("lost %q", l)
		}
	}
	back, err := parse(out)
	if err != nil || !reflect.DeepEqual(back.PKI, c.PKI) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	js, _ := json.Marshal(c)
	if back, err = parseConfig(js); err != nil || !reflect.DeepEqual(back.PKI, c.PKI) {
		t.Fatalf("JSON round trip: %v", err)
	}
	c, err = parse("crypto pki trustpoint W\n enrollment protocol acme url LetsEncrypt\n enrollment protocol acme authentication http01\n auto-enroll\n")
	if err != nil || c.trustPoint("W").ACME.URL != acmeLetsEncrypt || c.trustPoint("W").AutoEnroll != 66 || !strings.Contains(renderIOS(c), " auto-enroll\n") {
		t.Fatal(err, renderIOS(c))
	}
	if why := c.trustPoint("W").acmeMissing(); !strings.Contains(why, "subject-alt-name") {
		t.Error(why)
	}
	// a later enrollment line takes the ACME settings with it
	c, err = parse("crypto pki trustpoint W\n enrollment protocol acme url LetsEncrypt\n enrollment selfsigned\n")
	if err != nil || strings.Contains(renderIOS(c), "acme") {
		t.Fatal(err, renderIOS(c))
	}
	tp := "crypto pki trustpoint W\n enrollment protocol acme "
	for _, bad := range []string{
		tp + "url http://ca.example/directory\n",
		tp + "authentication dns01 NONE\n",
		tp + "contact nobody\n",
		tp + "eab kid short\n",
		tp + "ca-trustpoint W\n",
		tp + "ca-trustpoint NONE\n",
		tp + "url LetsEncrypt\n auto-enroll 99\n",
		"crypto pki trustpoint B\n enrollment trustpoint W\n" + tp + "url LetsEncrypt\n",
	} {
		if _, err := parse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for names, want := range map[string]string{
		"*.example.net":                 "wildcard",
		"router":                        "not a full DNS name",
		"gw.example.net":                "",
		"192.0.2.1":                     "",
		"GW.Example.net gw.example.net": "",
	} {
		x := TrustPoint{ACME: &ACMEConfig{URL: "https://ca.example/"}, SubjectAltNames: strings.Fields(names)}
		if got := x.acmeMissing(); !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("%s: %q", names, got)
		}
	}
}

func TestACMEFirewallOpensOnlyForTheChallenge(t *testing.T) {
	c := &Config{VRFs: []VRFConfig{{Name: "red"}}}
	rules := func() string { return strings.Join(controlPlaneRules(c), "\n") }
	port := fmt.Sprintf("tcp dport %d", acmeHTTPPort)
	if strings.Contains(rules(), "acme") {
		t.Fatal("open without a challenge")
	}
	if err := acmeFirewall("", true); err != nil {
		t.Fatal(err)
	}
	if r := rules(); !strings.Contains(r, `iifname != { "red" } `+port) {
		t.Fatal(r)
	}
	_ = acmeFirewall("", false)
	_ = acmeFirewall("red", true)
	if r := rules(); !strings.Contains(r, `iifname "red" `+port) {
		t.Fatal(r)
	}
	_ = acmeFirewall("red", false)
	if strings.Contains(rules(), "acme") {
		t.Fatal("still open")
	}
}

func TestACMESharesPort80WithTheWebUI(t *testing.T) {
	web := func(w WebConfig) *Config { w.Listen = fmt.Sprintf("0.0.0.0:%d", acmeHTTPPort); return &Config{Web: &w} }
	for name, c := range map[string]struct {
		cfg  *Config
		vrf  string
		has  bool
		fail bool
	}{
		"no web UI":    {&Config{}, "", false, false},
		"other port":   {&Config{Web: &WebConfig{Listen: "0.0.0.0:8080"}}, "", false, false},
		"plain":        {web(WebConfig{}), "", true, false},
		"https":        {web(WebConfig{TLS: true}), "", false, true},
		"access-class": {web(WebConfig{AccessClass: "ADMINS"}), "", false, true},
		"other vrf":    {web(WebConfig{VRF: "mgmt"}), "", false, true},
	} {
		if has, err := acmeWebHas(c.cfg, c.vrf); has != c.has || (err != nil) != c.fail {
			t.Errorf("%s: %v %v", name, has, err)
		}
	}
	login := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) })
	h := acmeHTTPHandler(login)
	s := &acmeHTTP01{}
	_ = s.present(t.Context(), "gw.example.net", "tok", "tok.thumb")
	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w.Code, w.Body.String()
	}
	if code, body := get(acmeHTTPPath + "tok"); code != 200 || body != "tok.thumb" {
		t.Fatal(code, body)
	}
	if code, _ := get(acmeHTTPPath + "other"); code != 401 {
		t.Fatal(code)
	}
	s.cleanup()
	if code, _ := get(acmeHTTPPath + "tok"); code != 401 {
		t.Fatal("the token outlived the challenge")
	}
}

func TestACMEUnreachableAndPrune(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n")
	g.f.srv.Close()
	var last time.Duration
	for i := 0; i < 12; i++ {
		if err := g.m.enroll("WEB", false); err == nil {
			t.Fatal("no error")
		}
		at, _ := g.due()
		if i == 0 && at.Sub(g.clk) > 20*time.Second {
			t.Fatal("the first retry waits too long", at.Sub(g.clk))
		}
		last = at.Sub(g.clk)
	}
	if last < time.Hour || last > 66*time.Minute {
		t.Fatal(last)
	}
	if g.m.enroll("NONE", false) == nil {
		t.Error("enrolled a trustpoint that is not there")
	}
	// a state that cannot be written: nothing is ordered
	bad := filepath.Join(g.dir, "file")
	_ = os.WriteFile(bad, nil, 0o600)
	g.m.dir = filepath.Join(bad, "x")
	if err := g.m.enroll("WEB", false); err == nil || !strings.Contains(err.Error(), "nothing is ordered") {
		t.Fatal(err)
	}
	g.m.dir = filepath.Join(g.dir, "acme")
	f := g.m.path("WEB")
	g.m.prune(g.cfg)
	if _, err := os.Stat(f); err != nil {
		t.Fatal("pruned a state in use")
	}
	g.m.prune(&Config{})
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("not pruned", err)
	}
}

// acmeAnswers runs the client against a server that answers everything with b.
func acmeAnswers(b []byte) {
	key := acmeFuzzKey()
	left := 20
	c := &acmeClient{url: "https://ca.example/dir", key: key, sleep: func(context.Context, time.Duration) error {
		if left--; left < 0 {
			return context.Canceled
		}
		return nil
	}, hc: &http.Client{Transport: acmeTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Replay-Nonce": {"n"}, "Location": {"https://ca.example/x"}}, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})}}
	if c.connect(context.Background()) != nil {
		c.dir = acmeDirectory{NewNonce: "https://ca.example/n", NewAccount: "https://ca.example/a", NewOrder: "https://ca.example/o"}
	}
	_ = c.register(context.Background(), &ACMEConfig{AgreeTerms: true})
	s := &acmeDNS01{update: DDNSUpdate{Zone: "example.net"}, sleep: c.sleep, send: func(context.Context, *DDNSUpdate, string, uint16, []byte) error { return nil }}
	q := acmeRequest{names: []string{"gw.example.net"}, key: key, solver: s, placed: func(string) {}, step: func(string) {}}
	if chain, err := c.obtain(context.Background(), q); err == nil {
		_ = acmeCheckCert(chain, q.names, key.Public(), time.Now())
	}
	_ = acmeParseProblem(400, b, 0).Error()
}

type acmeTripper func(*http.Request) (*http.Response, error)

func (f acmeTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var acmeFuzzKey = sync.OnceValue(func() *ecdsa.PrivateKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k
})

func acmeFuzzSeeds(t testing.TB) [][]byte {
	const dir = `"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a","newOrder":"https://ca.example/o",`
	const rest = `"identifiers":[{"type":"dns","value":"gw.example.net"}],"identifier":{"type":"dns","value":"gw.example.net"},"authorizations":["https://ca.example/z"],` +
		`"finalize":"https://ca.example/f","certificate":"https://ca.example/c","type":"urn:ietf:params:acme:error:dns","detail":"d","subproblems":[{"detail":"x"}],` +
		`"challenges":[{"type":"dns-01","url":"https://ca.example/h","token":"abc","status":"pending","error":{"type":"t","detail":"u"}}]}`
	var out [][]byte
	for _, st := range []string{"pending", "ready", "valid", "invalid"} {
		out = append(out, []byte("{"+dir+`"status":"`+st+`",`+rest))
	}
	return out
}

func TestShowACME(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n enrollment protocol acme eab kid-1 MDEyMzQ1Njc4OWFiY2RlZg\n")
	e := newE2ERig(t, renderIOS(g.cfg))
	exec := func(line string) string {
		e.out.Reset()
		if err := e.c.exec(cliTree(), line); err != nil {
			return err.Error()
		}
		return e.out.String()
	}
	g.f.failIt = "Connection refused"
	if got := exec("crypto pki enroll WEB"); !strings.Contains(got, "Connection refused") {
		t.Fatal(got)
	}
	wantLines(t, exec("show crypto pki acme"), "Trustpoint WEB:", "Certificate:     none", "Failures:        1 in a row", "Connection refused", "(no certificate)")
	g.f.failIt = ""
	got := exec("crypto pki enroll WEB")
	wantLines(t, got, "This can take some minutes", "Certificate installed: gw.example.net, issued by CN=Test CA")
	if strings.Contains(got, "write memory") {
		t.Error("told to save a certificate that is not in the configuration")
	}
	got = exec("show crypto pki acme WEB")
	t.Log(got)
	wantLines(t, got, "Names:           gw.example.net", "Certificate:     valid", "after 66% of the lifetime", "(renewal)")
	if strings.Contains(got, "MDEy") {
		t.Error("the EAB key is shown")
	}
	if got := exec("crypto pki export WEB pem terminal"); strings.Count(got, "BEGIN CERTIFICATE") != 2 {
		t.Error(got)
	}
	if got := exec("crypto pki import WEB pem url " + e.path); !strings.Contains(got, "crypto pki enroll WEB") {
		t.Error(got)
	}
	if got := exec("show crypto pki acme NONE"); !strings.Contains(got, "No trustpoint") {
		t.Error(got)
	}
}

// A certificate of six days that renews itself is not an alert until the renewal is overdue.
func TestACMECallHomeAlert(t *testing.T) {
	g := newACMERig(t, " subject-alt-name gw.example.net\n")
	g.f.life = 6 * 24 * time.Hour
	if err := g.m.enroll("WEB", true); err != nil {
		t.Fatal(err)
	}
	g.cfg.CallHome = &CallHomeConfig{}
	bad := func(at time.Duration) bool {
		for _, c := range chCertConds(g.cfg, g.clk.Add(at)) {
			if c.Object == "WEB" {
				return c.Bad
			}
		}
		t.Fatal("no condition for the certificate")
		return false
	}
	if bad(0) || bad(4*24*time.Hour) || !bad(5*24*time.Hour+time.Hour) || !bad(7*24*time.Hour) {
		t.Error(bad(0), bad(4*24*time.Hour), bad(5*24*time.Hour+time.Hour), bad(7*24*time.Hour))
	}
	g.cfg.trustPoint("WEB").AutoEnroll = 0
	if !bad(0) {
		t.Error("without auto-enroll it is one at once")
	}
}

// Found by lab/acme on a busy machine: one late answer from the DNS server left the
// challenge records behind.
func TestACMEDNS01RetriesUpdates(t *testing.T) {
	zone, sent := map[string]bool{}, 0
	refuse := false
	s := &acmeDNS01{update: DDNSUpdate{Server: "192.0.2.53", Zone: "example.net"},
		send: func(_ context.Context, _ *DDNSUpdate, _ string, _ uint16, msg []byte) error {
			sent++
			if refuse {
				return fmt.Errorf("%w: server answered REFUSED", errDDNSPermanent)
			}
			m, err := parseDNSMsg(msg)
			if err != nil {
				return err
			}
			k := nameKey(m.Auth[0].Name) + string(m.Auth[0].Data)
			if m.Auth[0].Class == dnsClassIN {
				zone[k] = true
			} else {
				delete(zone, k)
			}
			if sent%2 == 1 { // carried out, but the answer is lost
				return context.DeadlineExceeded
			}
			return nil
		}}
	for _, v := range []string{"a", "b"} {
		if err := s.present(t.Context(), "example.net", "", v); err != nil {
			t.Fatal(err)
		}
	}
	if len(zone) != 2 || sent != 4 {
		t.Fatalf("%d records, %d updates", len(zone), sent)
	}
	s.cleanup()
	if len(zone) != 0 || sent != 8 {
		t.Errorf("%d records left, %d updates", len(zone), sent)
	}
	refuse, sent = true, 0
	if err := s.present(t.Context(), "example.net", "", "c"); !errors.Is(err, errDDNSPermanent) || sent != 1 {
		t.Errorf("refused: %v after %d updates", err, sent)
	}
}

// A request goes through after several refused nonces, each with the nonce of the refusal,
// and a server that refuses all of them is given up.
func TestACMERefusedNonces(t *testing.T) {
	for _, refuse := range []int{0, 1, acmeNonceTries - 1, 1000} {
		posts := 0
		c := &acmeClient{key: acmeFuzzKey(), nonce: "n0", hc: &http.Client{Transport: acmeTripper(func(r *http.Request) (*http.Response, error) {
			var m struct{ Protected string }
			if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
				t.Fatal(err)
			}
			h, _ := base64.RawURLEncoding.DecodeString(m.Protected)
			if want := fmt.Sprintf(`"nonce":"n%d"`, posts); !strings.Contains(string(h), want) {
				t.Errorf("request %d: header %s, want %s", posts, h, want)
			}
			posts++
			code, body := 200, `{}`
			if posts <= refuse {
				code, body = 400, `{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale"}`
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Replay-Nonce": {fmt.Sprintf("n%d", posts)}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
		_, _, err := c.post(context.Background(), "https://ca.example/o", nil, "")
		if want := min(refuse+1, acmeNonceTries); posts != want || (err != nil) != (refuse >= acmeNonceTries) {
			t.Errorf("%d refusals: %d requests, want %d; %v", refuse, posts, want, err)
		}
	}
}
