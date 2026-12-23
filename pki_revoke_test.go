package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var revokeNow = time.Unix(1800000000, 0).UTC()

// newCRLCA is a CA that may sign revocation lists.
func newCRLCA(t testing.TB, name string) *ikeTestCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2700000000, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ikeTestCA{c, key}
}

func (ca *ikeTestCA) crl(t testing.TB, serials []int64, edit func(*x509.RevocationList)) []byte {
	tpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: revokeNow.Add(-time.Hour), NextUpdate: revokeNow.Add(24 * time.Hour)}
	for _, s := range serials {
		tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: revokeNow.Add(-2 * time.Hour), ReasonCode: 1})
	}
	if edit != nil {
		edit(tpl)
	}
	b, err := x509.CreateRevocationList(rand.Reader, tpl, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type ocspTestAnswer struct {
	status       int // tag
	cert, issuer *x509.Certificate
	signer       *ikeTestCA
	byKey        bool
	certs        [][]byte
	nonce        []byte
	from, next   time.Time
	alg          asn1.ObjectIdentifier
	edit         func(*ocspData)
}

func (a ocspTestAnswer) bytes(t testing.TB) []byte {
	must := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	id, err := newOCSPID(a.cert, a.issuer)
	if err != nil {
		t.Fatal(err)
	}
	st := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: a.status}
	if a.status == 1 {
		st.IsCompound, st.Bytes = true, append(must(asn1.RawValue{Tag: asn1.TagGeneralizedTime, Bytes: []byte("20260101000000Z")}), 0xa0, 3, 10, 1, 1)
	}
	d := ocspData{Responder: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: a.signer.cert.RawSubject}, Produced: a.from,
		List: []ocspSingle{{ID: id, Status: st, ThisUpdate: a.from, NextUpdate: a.next}}}
	if a.byKey {
		h, _ := certKeyHash(a.signer.cert)
		d.Responder.Tag, d.Responder.Bytes = 2, must(h)
	}
	if a.nonce != nil {
		d.Exts = []pkix.Extension{{Id: oidOCSPNonce, Value: must(a.nonce)}}
	}
	if a.edit != nil {
		a.edit(&d)
	}
	tbs := must(d)
	sum := sha256.Sum256(tbs)
	sig, err := a.signer.key.(crypto.Signer).Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	basic := ocspBasic{TBS: asn1.RawValue{FullBytes: tbs}, Alg: pkix.AlgorithmIdentifier{Algorithm: a.alg}, Sig: asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}}
	for _, c := range a.certs {
		basic.Certs = append(basic.Certs, asn1.RawValue{FullBytes: c})
	}
	var r ocspResponse
	r.Bytes.Type, r.Bytes.Data = oidOCSPBasic, must(basic)
	return must(r)
}

var oidECDSA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}

func TestOCSPAnswers(t *testing.T) {
	ca, other := newCRLCA(t, "CA"), newCRLCA(t, "other CA")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := ca.issue(t, key, "peer.example.com", nil)
	rkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	eku := func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning} }
	resp := &ikeTestCA{ca.issue(t, rkey, "ocsp.example.com", eku), rkey}
	plain := &ikeTestCA{ca.issue(t, rkey, "ocsp.example.com", nil), rkey}
	foreign := &ikeTestCA{other.issue(t, rkey, "ocsp.example.com", eku), rkey}
	expired := &ikeTestCA{ca.issue(t, rkey, "ocsp.example.com", func(c *x509.Certificate) { eku(c); c.NotAfter = revokeNow.Add(-time.Hour) }), rkey}
	nonce := bytes.Repeat([]byte{7}, 16)
	good := ocspTestAnswer{cert: cert, issuer: ca.cert, signer: ca, from: revokeNow.Add(-time.Minute), next: revokeNow.Add(time.Hour), nonce: nonce, alg: oidECDSA256}
	for name, x := range map[string]struct {
		f    func(a *ocspTestAnswer)
		want string // "" good, "revoked", or part of the error
	}{
		"good":                          {func(a *ocspTestAnswer) {}, ""},
		"revoked":                       {func(a *ocspTestAnswer) { a.status = 1 }, "revoked"},
		"unknown":                       {func(a *ocspTestAnswer) { a.status = 2 }, "does not know"},
		"by key hash":                   {func(a *ocspTestAnswer) { a.byKey = true }, ""},
		"without a nonce":               {func(a *ocspTestAnswer) { a.nonce = nil }, ""},
		"another nonce":                 {func(a *ocspTestAnswer) { a.nonce = []byte("0123456789") }, "nonce"},
		"a responder of the CA":         {func(a *ocspTestAnswer) { a.signer, a.certs = resp, [][]byte{resp.cert.Raw} }, ""},
		"the responder, by key":         {func(a *ocspTestAnswer) { a.signer, a.certs, a.byKey = resp, [][]byte{ca.cert.Raw, resp.cert.Raw}, true }, ""},
		"a responder without its cert":  {func(a *ocspTestAnswer) { a.signer = resp }, "not signed by the CA"},
		"any certificate of the CA":     {func(a *ocspTestAnswer) { a.signer, a.certs = plain, [][]byte{plain.cert.Raw} }, "not for signing OCSP"},
		"another CA's responder":        {func(a *ocspTestAnswer) { a.signer, a.certs = foreign, [][]byte{foreign.cert.Raw} }, "not from the CA"},
		"an expired responder":          {func(a *ocspTestAnswer) { a.signer, a.certs = expired, [][]byte{expired.cert.Raw} }, "expired"},
		"another CA":                    {func(a *ocspTestAnswer) { a.signer = other }, "not signed by the CA"},
		"another CA with the CA's name": {func(a *ocspTestAnswer) { a.signer = &ikeTestCA{ca.cert, other.key} }, "signature"},
		"SHA-1":                         {func(a *ocspTestAnswer) { a.alg = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1} }, "algorithm"},
		"out of date":                   {func(a *ocspTestAnswer) { a.from, a.next = revokeNow.Add(-3*time.Hour), revokeNow.Add(-time.Hour) }, "out of date"},
		"no next update, new":           {func(a *ocspTestAnswer) { a.next = time.Time{} }, ""},
		"no next update, old":           {func(a *ocspTestAnswer) { a.from, a.next = revokeNow.Add(-3*time.Hour), time.Time{} }, "out of date"},
		"from the future":               {func(a *ocspTestAnswer) { a.from = revokeNow.Add(time.Hour) }, "future"},
		"about another certificate": {func(a *ocspTestAnswer) {
			a.cert = ca.issue(t, key, "x", func(c *x509.Certificate) { c.SerialNumber = big.NewInt(9) })
		}, "another certificate"},
		"about another CA's certificate": {func(a *ocspTestAnswer) { a.issuer = other.cert }, "another certificate"},
		"unknown critical extension": {func(a *ocspTestAnswer) {
			a.edit = func(d *ocspData) {
				d.List[0].Exts = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}, Critical: true}}
			}
		}, "critical"},
	} {
		a := good
		x.f(&a)
		b := a.bytes(t)
		got, err := parseOCSP(b, cert, ca.cert, nonce, revokeNow)
		switch {
		case x.want == "" && (err != nil || got.revoked), x.want == "revoked" && (err != nil || !got.revoked || got.reason != 1 || got.at.Year() != 2026):
			t.Errorf("%s: %+v %v", name, got, err)
		case x.want != "" && x.want != "revoked" && (err == nil || !strings.Contains(err.Error(), x.want)):
			t.Errorf("%s: %+v %v", name, got, err)
		}
		// no change of a byte may turn an answer into another one
		if name == "revoked" {
			for i := range b {
				for _, bit := range []byte{1, 0x80} {
					m := bytes.Clone(b)
					m[i] ^= bit
					if g, err := parseOCSP(m, cert, ca.cert, nonce, revokeNow); err == nil && !g.revoked {
						t.Fatalf("byte %d changed: the certificate is good", i)
					}
				}
			}
		}
	}
	if _, err := parseOCSP([]byte{0x30, 3, 10, 1, 6}, cert, ca.cert, nil, revokeNow); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Error(err)
	}
	// the request, as "openssl ocsp -reqin" reads it
	b, err := encodeOCSPRequest(cert, ca.cert, nonce)
	if err != nil {
		t.Fatal(err)
	}
	var r ocspRequest
	if rest, err := asn1.Unmarshal(b, &r); err != nil || len(rest) != 0 || len(r.TBS.List) != 1 || r.TBS.List[0].ID.Serial.Cmp(cert.SerialNumber) != 0 || len(r.TBS.Exts) != 1 {
		t.Errorf("%x %v", b, err)
	}
}

func crlIDP(t testing.TB, uri string, flags ...byte) func(*x509.RevocationList) {
	var in []byte
	if uri != "" {
		u := append([]byte{0x86, byte(len(uri))}, uri...)
		u = append([]byte{0xa0, byte(len(u))}, u...)
		in = append([]byte{0xa0, byte(len(u))}, u...)
	}
	for _, f := range flags {
		in = append(in, 0x80|f, 1, 0xff)
	}
	return func(l *x509.RevocationList) {
		l.ExtraExtensions = []pkix.Extension{{Id: oidCRLPoint, Critical: true, Value: append([]byte{0x30, byte(len(in))}, in...)}}
	}
}

func TestCRLs(t *testing.T) {
	ca, other := newCRLCA(t, "CA"), newCRLCA(t, "CA") // the same name
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := ca.issue(t, key, "peer.example.com", func(c *x509.Certificate) { c.CRLDistributionPoints = []string{"http://ca.example.com/1.crl"} })
	for name, x := range map[string]struct {
		b    []byte
		want string
	}{
		"empty":                 {ca.crl(t, nil, nil), ""},
		"others":                {ca.crl(t, []int64{3, 4, 200}, nil), ""},
		"revoked":               {ca.crl(t, []int64{3, 2}, nil), "revoked"},
		"PEM":                   {pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: ca.crl(t, []int64{2}, nil)}), "revoked"},
		"another CA":            {other.crl(t, nil, nil), "signature"},
		"out of date":           {ca.crl(t, nil, func(l *x509.RevocationList) { l.NextUpdate = revokeNow.Add(-30 * time.Minute) }), "out of date"},
		"for this point":        {ca.crl(t, []int64{2}, crlIDP(t, "http://ca.example.com/1.crl")), "revoked"},
		"for another point":     {ca.crl(t, nil, crlIDP(t, "http://ca.example.com/2.crl")), "other certificates"},
		"for CA certificates":   {ca.crl(t, nil, crlIDP(t, "", 2)), "other certificates"},
		"for user certificates": {ca.crl(t, []int64{2}, crlIDP(t, "", 1)), "revoked"},
		"indirect":              {ca.crl(t, nil, crlIDP(t, "", 4)), "other CAs"},
		"delta": {ca.crl(t, nil, func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: oidCRLDelta, Critical: true, Value: []byte{2, 1, 1}}}
		}), "delta"},
		"unknown critical": {ca.crl(t, nil, func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}, Critical: true, Value: []byte{5, 0}}}
		}), "critical"},
		"not a list":             {[]byte("<html>not found</html>"), "cannot be parsed"},
		"the issuer's own cert.": {ca.cert.Raw, "cannot be parsed"},
	} {
		l, err := parseCRL(x.b, ca.cert)
		if err == nil {
			err = revokeTimes(l.from, l.until, revokeNow)
		}
		if err == nil {
			err = l.about(cert)
		}
		revoked := err == nil && l.answer(cert).revoked
		if revoked != (x.want == "revoked") || !revoked && (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: revoked %v, %v", name, revoked, err)
		}
	}
}

// waitRevoke repeats a check until it has an answer.
func waitRevoke(t testing.TB, k *revokeChecker, tp TrustPoint, chain ...*x509.Certificate) error {
	t.Helper()
	for range 2000 {
		if err := k.checkAny(tp, [][]*x509.Certificate{chain}); !errors.Is(err, errRevokePending) {
			return err
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no answer")
	return nil
}

func TestRevocationMethods(t *testing.T) {
	ca := newCRLCA(t, "CA")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := ca.issue(t, key, "peer.example.com", func(c *x509.Certificate) {
		c.CRLDistributionPoints, c.OCSPServer = []string{"ldap://ca.example.com/x", "http://dead.example.com/", "http://ca.example.com/crl"}, []string{"http://ca.example.com/ocsp"}
	})
	bare := ca.issue(t, key, "peer.example.com", nil)
	now := revokeNow
	var crlOK, ocspOK bool
	var asked []string
	var serials []int64
	k := newRevokeChecker()
	k.now = func() time.Time { return now }
	k.fetch = func(_ context.Context, tp TrustPoint, u string, post []byte) ([]byte, error) {
		k.mu.Lock() // the test reads and writes with it held too
		defer k.mu.Unlock()
		asked = append(asked, u)
		switch {
		case u == "http://ca.example.com/crl" && post == nil && crlOK:
			return ca.crl(t, serials, func(l *x509.RevocationList) { l.ThisUpdate, l.NextUpdate = now, now.Add(24*time.Hour) }), nil
		case u == "http://ca.example.com/ocsp" && post != nil && ocspOK:
			return ocspTestAnswer{cert: cert, issuer: ca.cert, signer: ca, from: now, next: now.Add(24 * time.Hour), alg: oidECDSA256}.bytes(t), nil
		}
		return nil, errors.New("connection refused")
	}
	set := func(crl, ocsp bool, revoked ...int64) {
		k.clear("")
		k.mu.Lock()
		crlOK, ocspOK, serials, asked = crl, ocsp, revoked, nil
		k.mu.Unlock()
	}
	tp := func(m ...string) TrustPoint { return TrustPoint{Name: "T", Revocation: m} }
	for _, x := range []struct {
		name      string
		crl, ocsp bool
		tp        TrustPoint
		cert      *x509.Certificate
		want      string
	}{
		{"not configured", false, false, tp(), cert, ""},
		{"none", false, false, tp("none"), cert, ""},
		{"crl", true, false, tp("crl"), cert, ""},
		{"no crl", false, true, tp("crl"), cert, "cannot be checked"},
		{"no crl, then ocsp", false, true, tp("crl", "ocsp"), cert, ""},
		{"no crl, then none", false, false, tp("crl", "none"), cert, ""},
		{"nothing answers", false, false, tp("ocsp", "crl"), cert, "crl: connection refused"},
		{"names no server", true, true, tp("ocsp", "crl"), bare, "names no HTTP server"},
		{"names no server, none", true, true, tp("ocsp", "none"), bare, ""},
		{"a server from the configuration", true, false, TrustPoint{Name: "T", Revocation: []string{"crl"}, CRLURL: "http://ca.example.com/crl"}, bare, ""},
	} {
		set(x.crl, x.ocsp)
		if err := waitRevoke(t, k, x.tp, x.cert, ca.cert); (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", x.name, err)
		}
	}
	// revoked is final, whatever comes after it
	set(true, true, 2)
	if err := waitRevoke(t, k, tp("crl", "ocsp", "none"), cert, ca.cert); !errors.Is(err, errRevoked) || !strings.Contains(err.Error(), "key compromise") {
		t.Error(err)
	}
	st := k.status()
	if len(st) != 1 || st[0].Revoked != 1 || st[0].URL != "http://ca.example.com/crl" || st[0].Name != "CN=CA" {
		t.Errorf("%+v", st)
	}
	// asked once, then from the cache; again after an hour, with the old answer meanwhile
	set(true, true)
	for range 10 {
		if err := waitRevoke(t, k, tp("crl"), cert, ca.cert); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int { k.mu.Lock(); defer k.mu.Unlock(); return len(asked) }
	if n := count(); n != 2 { // the dead server, the live one
		t.Errorf("fetched %d times", n)
	}
	k.mu.Lock()
	now, serials = now.Add(61*time.Minute), []int64{2}
	k.mu.Unlock()
	var err error
	for range 2000 {
		if err = k.checkAny(tp("crl"), [][]*x509.Certificate{{cert, ca.cert}}); err != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !errors.Is(err, errRevoked) {
		t.Error("the new list does not count:", err)
	}
	// a list that ran out does not count, a failure is not repeated at once
	set(true, false)
	_ = waitRevoke(t, k, tp("crl"), cert, ca.cert)
	k.mu.Lock()
	now, crlOK = now.Add(25*time.Hour), false
	k.mu.Unlock()
	if err := waitRevoke(t, k, tp("crl"), cert, ca.cert); err == nil {
		t.Error("an old list counts")
	}
	n := count()
	for range 5 {
		_ = waitRevoke(t, k, tp("crl"), cert, ca.cert)
	}
	if count() != n {
		t.Error("a dead server is asked again at once")
	}
	// the cache has an end
	set(true, true)
	for i := range int64(revokeMaxKept + 50) {
		c := *cert
		c.SerialNumber = big.NewInt(i + 100)
		_ = k.checkOne(tp("ocsp"), &c, ca.cert)
	}
	if len(k.status()) > revokeMaxKept+revokeMaxBusy {
		t.Errorf("%d items", len(k.status()))
	}
}

func TestIKERevocation(t *testing.T) {
	ca := newCRLCA(t, "CA")
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	for _, who := range []int{0, 1} { // which end checks: the initiator, the responder
		state, fetch := errRevokePending, false
		n := newIKEPair(t, 11, func(_ int, c *ikeConnConf) { c.Disabled = true })
		names := []string{"a.example.com", "b.example.com"}
		for i := range n.ends {
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			s := &testCertStore{roots: pool, key: key, cert: ca.issue(t, key, names[i], nil)}
			if i == who {
				s.revoked = func() error {
					if fetch {
						fetch = false
						return errRevokePending
					}
					return state
				}
			}
			n.ends[i].e.certs = s
			n.ends[i].configure(func(i int, c *ikeConnConf) {
				c.AuthLocal, c.AuthRemote, c.TrustPoint, c.PSKLocal, c.PSKRemote = ikeAuthEC, ikeAuthEC, "T", nil, nil
				c.LocalID, c.RemoteIDs, c.Passive = ikeID{ikeIDFQDN, names[i]}, []ikeIDMatch{{ID: ikeID{ikeIDFQDN, names[1-i]}}}, i == 1
			})
		}
		up := func() bool { c := n.ends[who].conn(); return len(c.sas) == 1 && c.sas[0].state == saUp }
		n.run(8 * time.Second)
		if up() {
			t.Fatal("up before the check has an answer")
		}
		state = nil
		n.until(5*time.Second, "up when it has", n.settled)
		n.run(20 * time.Minute)
		if !n.settled() {
			t.Fatal("does not stay up")
		}
		state = errors.New("no server answers") // no reason to end an SA
		n.run(10 * time.Minute)
		if !n.settled() {
			t.Fatal("ended although the certificate is not known to be revoked")
		}
		// the answer that was kept has expired: the check starts a download and asks again
		fetch = true
		state = errRevoked
		n.until(6*time.Minute, "asked", func() bool { return !fetch })
		n.until(30*time.Second, "down when revoked", func() bool { return !up() })
		n.run(time.Minute)
		if up() || len(n.ends[who].k.sas) != 0 || !strings.Contains(n.ends[who].conn().lastErr, "revoked") {
			t.Errorf("end %d: %d SAs, %q", who, len(n.ends[who].k.sas), n.ends[who].conn().lastErr)
		}
		// an answer that never comes
		state = errRevokePending
		n.run(3 * time.Minute)
		if up() || len(n.ends[who].e.sas) > 3 {
			t.Errorf("end %d: %d SAs kept", who, len(n.ends[who].e.sas))
		}
	}
}

// The whole way over HTTP, with the trustpoint of a configuration and TLS.
func TestRevocationTLS(t *testing.T) {
	ca := newCRLCA(t, "CA")
	var list []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/crl" {
			http.Redirect(w, r, "/crl", http.StatusFound)
			return
		}
		_, _ = w.Write(list)
	}))
	defer srv.Close()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := ca.issue(t, key, "log.example.com", func(c *x509.Certificate) { c.CRLDistributionPoints = []string{srv.URL + "/old"} })
	c := &Config{PKI: &PKIConfig{TrustPoints: []TrustPoint{{Name: "RT", Revocation: []string{"crl"}, CACertificates: []string{base64.StdEncoding.EncodeToString(ca.cert.Raw)}}}}}
	setPKIState(c, nil)
	defer setPKIState(nil, nil)
	now := time.Now()
	try := func() error {
		pkiRevocations.clear("RT")
		cfg, err := pkiSyslogTLS(&tls.Config{ServerName: "log.example.com"}, "RT", now)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			if s, err := ln.Accept(); err == nil {
				_, _ = io.Copy(io.Discard, s)
				s.Close()
			}
		}()
		a, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		return tls.Client(a, cfg).Handshake()
	}
	recent := func(l *x509.RevocationList) { l.ThisUpdate, l.NextUpdate = now.Add(-time.Hour), now.Add(time.Hour) }
	list = ca.crl(t, []int64{5}, recent)
	if err := try(); err != nil {
		t.Error(err)
	}
	list = ca.crl(t, []int64{2}, recent)
	if err := try(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("revoked: %v", err)
	}
	list = nil
	if err := try(); err == nil || !strings.Contains(err.Error(), "cannot be checked") {
		t.Errorf("no list: %v", err)
	}
}

func TestRevocationConfig(t *testing.T) {
	text := `router-id 10.0.0.1
vrf definition WAN
!
crypto pki trustpoint T
 revocation-check crl ocsp none
 ocsp url http://ocsp.example.com/
 crl query http://ca.example.com/ca.crl
 vrf WAN
!
end
`
	c := ipsecParse(t, text)
	tp := c.trustPoint("T")
	if !reflect.DeepEqual(tp.Revocation, []string{"crl", "ocsp", "none"}) || tp.OCSPURL != "http://ocsp.example.com/" || tp.VRF != "WAN" {
		t.Fatalf("%+v", tp)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, " ") && !strings.Contains(out, l+"\n") {
			t.Errorf("%q is lost in\n%s", l, out)
		}
	}
	if !reflect.DeepEqual(ipsecParse(t, out).PKI, c.PKI) {
		t.Error("changed by a round trip")
	}
	// ACME has the same setting, and with it a VRF that is not there (yet) loads
	if _, err := parseIOS(strings.Replace(text, "vrf WAN\n!", "vrf NONE\n!", 1)); err != nil {
		t.Error(err)
	}
	for from, to := range map[string]string{"crl ocsp none": "none crl", "check crl ocsp": "check crl crl", "ocsp none": "ldap", "http://ocsp": "ldap://ocsp"} {
		if _, err := parseIOS(strings.Replace(text, from, to, 1)); err == nil {
			t.Errorf("%q was accepted", to)
		}
	}
}

// Parsers for the fuzz tests: the signature is not checked before most of the parsing.
func wireOCSP(b []byte) {
	_, _ = parseOCSP(b, wireCACert(), wireCACert(), nil, revokeNow)
	_ = (&crlList{}).point(b)
}

func wireCRL(b []byte) { _, _ = parseCRL(b, wireCACert()) }

var wireCACert = sync.OnceValue(func() *x509.Certificate { return newCRLCA(new(testing.T), "CA").cert })
