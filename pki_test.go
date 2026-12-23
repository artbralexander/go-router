package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func pemOf(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }

// testCA is an outside CA: its key and certificate.
func testCA(t *testing.T, notAfter time.Time) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return k, c
}

// signFor issues a leaf for pub with the test CA.
func signFor(t *testing.T, caKey *ecdsa.PrivateKey, ca *x509.Certificate, pub any, notBefore, notAfter time.Time, ips ...string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "router"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPKISubjectAndSAN(t *testing.T) {
	n, err := parseSubject("CN=gw.example.net, O=Example,OU=Net,C=DE,ST=Bavaria,L=Munich")
	if err != nil || n.CommonName != "gw.example.net" || n.Country[0] != "DE" || n.Locality[0] != "Munich" {
		t.Fatalf("%v %+v", err, n)
	}
	for _, bad := range []string{"", "CN", "XX=1", "CN=a\\,b", "C=DEU", "CN=a;O=b", "CN=" + strings.Repeat("a", 65)} {
		if _, err := parseSubject(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for s, ok := range map[string]bool{"gw.example.net": true, "*.example.net": true, "192.0.2.1": true, "2001:db8::1": true,
		"-bad": false, "a b": false, "a..b": false} {
		if validSAN(s) != ok {
			t.Errorf("validSAN(%q) = %v", s, !ok)
		}
	}
}

func TestPKIKeys(t *testing.T) {
	s := &keyStore{dir: t.TempDir()}
	for _, c := range []struct {
		kind string
		bits int
		desc string
	}{{keyKindRSA, 2048, "RSA 2048"}, {keyKindEC, 256, "EC P-256"}, {keyKindEC, 384, "EC P-384"}} {
		name := c.kind + strconv.Itoa(c.bits)
		k, err := s.generatePKIKey(name, c.kind, c.bits)
		if err != nil || k.Kind != c.kind || k.Fingerprint == "" {
			t.Fatalf("%v %+v", err, k)
		}
		sig, err := s.pkiSigner(name)
		if err != nil || pkiKeyDesc(sig.Public()) != c.desc {
			t.Fatalf("%v %v", err, sig)
		}
		if runtime.GOOS != "windows" {
			if fi, _ := os.Stat(filepath.Join(s.dir, name)); fi.Mode().Perm() != 0o600 {
				t.Fatalf("mode %v", fi.Mode())
			}
		}
		if _, err := s.generatePKIKey(name, c.kind, c.bits); err == nil {
			t.Fatal("overwrote a key")
		}
	}
	for _, bad := range []struct {
		kind string
		bits int
	}{{keyKindRSA, 1024}, {keyKindEC, 521}, {"dsa", 2048}} {
		if _, err := s.generatePKIKey("bad", bad.kind, bad.bits); err == nil {
			t.Errorf("generated %v", bad)
		}
	}
	// imports: PKCS#1, SEC 1, PKCS#8; refused: encrypted, short RSA, garbage
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(ek)
	sec1, _ := x509.MarshalECPrivateKey(ek)
	for name, b := range map[string]*pem.Block{
		"pkcs1": {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)},
		"sec1":  {Type: "EC PRIVATE KEY", Bytes: sec1},
		"pkcs8": {Type: "PRIVATE KEY", Bytes: p8},
	} {
		data := append(pemOf([]byte{1}), pem.EncodeToMemory(b)...) // a certificate block first is skipped
		if _, err := s.importPKIKey(name, data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	short, _ := rsa.GenerateKey(rand.Reader, 1024)
	for name, data := range map[string][]byte{
		"encrypted": pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}}),
		"proc-type": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte{1}}),
		"short":     pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(short)}),
		"garbage":   []byte("hello"),
		"bad der":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2}}),
	} {
		if _, err := s.importPKIKey("i"+strings.ReplaceAll(name, " ", ""), data); err == nil {
			t.Errorf("%s: imported", name)
		}
	}
	// a key file with a bad body is refused when read
	if _, _, err := parseKeyFile("x", "bgprouter-key v1\nkind: ec\ndata: AAAA\n"); err == nil {
		t.Error("parsed a malformed ec key")
	}
	if len(pkiKeys(s)) != 6 {
		t.Errorf("keys %+v", pkiKeys(s))
	}
}

func TestPKISelfSignedAndLocalCA(t *testing.T) {
	now := time.Now()
	s := &keyStore{dir: t.TempDir()}
	root := TrustPoint{Name: "ROOT", Enrollment: "selfsigned", SubjectName: "CN=Lab Root,O=Lab", ValidityDays: 3650}
	web := TrustPoint{Name: "WEB", Enrollment: "trustpoint", Issuer: "ROOT", SubjectName: "CN=gw", SubjectAltNames: []string{"gw.example.net", "192.0.2.1"}, KeyType: keyKindEC}
	rk, _, err := pkiEnsureKey(s, root)
	if err != nil {
		t.Fatal(err)
	}
	der, err := selfSign(root, rk, now)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	if !ca.IsCA || ca.Subject.CommonName != "Lab Root" || ca.NotAfter.Sub(now) < 3649*24*time.Hour {
		t.Fatalf("%+v", ca)
	}
	wk, gen, err := pkiEnsureKey(s, web)
	if err != nil || !gen || pkiKeyDesc(wk.Public()) != "EC P-256" {
		t.Fatal(err, gen)
	}
	if _, gen, _ := pkiEnsureKey(s, web); gen {
		t.Fatal("generated twice")
	}
	leafDER, err := pkiIssueCert(web, wk.Public(), ca, rk, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	if leaf.IsCA || leaf.DNSNames[0] != "gw.example.net" || !leaf.IPAddresses[0].Equal(net.ParseIP("192.0.2.1")) || leaf.NotAfter.After(ca.NotAfter) {
		t.Fatalf("%+v", leaf)
	}
	if err := chainError(leaf, []*x509.Certificate{ca}); err != nil {
		t.Fatal(err)
	}
	// the issuer must be a CA, valid, and its key must match
	if _, err := pkiIssueCert(web, wk.Public(), leaf, wk, now); err == nil {
		t.Error("a leaf issued a certificate")
	}
	if _, err := pkiIssueCert(web, wk.Public(), ca, wk, now); err == nil {
		t.Error("issued with the wrong key")
	}
	if _, err := pkiIssueCert(web, wk.Public(), ca, rk, now.Add(3651*24*time.Hour)); err == nil {
		t.Error("an expired CA issued a certificate")
	}
	// a request carries the subject and the names
	csrPEM, err := certRequest(web, wk)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != "gw" || len(csr.IPAddresses) != 1 {
		t.Fatalf("%v %+v", err, csr)
	}
}

func TestPKIImport(t *testing.T) {
	now := time.Now()
	caKey, ca := testCA(t, now.Add(48*time.Hour))
	otherKey, other := testCA(t, now.Add(48*time.Hour))
	routerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := signFor(t, caKey, ca, routerKey.Public(), now.Add(-time.Hour), now.Add(24*time.Hour))
	tp := &TrustPoint{Name: "T"}

	if err := importCerts(tp, "ca", pemOf(good), nil, now); err == nil {
		t.Error("a leaf imported as a CA")
	}
	if err := importCerts(tp, "certificate", pemOf(good), nil, now); err == nil || !strings.Contains(err.Error(), "key pair") {
		t.Errorf("no key: %v", err)
	}
	if err := importCerts(tp, "ca", pemOf(ca.Raw), nil, now); err != nil || len(tp.CACertificates) != 1 {
		t.Fatal(err)
	}
	// wrong key, expired, not yet valid, wrong CA
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := importCerts(tp, "certificate", pemOf(good), wrongKey.Public(), now); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("wrong key: %v", err)
	}
	expired := signFor(t, caKey, ca, routerKey.Public(), now.Add(-48*time.Hour), now.Add(-time.Hour))
	if err := importCerts(tp, "certificate", pemOf(expired), routerKey.Public(), now); err == nil || !strings.Contains(err.Error(), "expired on") {
		t.Errorf("expired: %v", err)
	}
	future := signFor(t, caKey, ca, routerKey.Public(), now.Add(time.Hour), now.Add(48*time.Hour))
	if err := importCerts(tp, "certificate", pemOf(future), routerKey.Public(), now); err == nil || !strings.Contains(err.Error(), "not valid before") {
		t.Errorf("future: %v", err)
	}
	foreign := signFor(t, otherKey, other, routerKey.Public(), now.Add(-time.Hour), now.Add(24*time.Hour))
	if err := importCerts(tp, "certificate", pemOf(foreign), routerKey.Public(), now); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Errorf("foreign: %v", err)
	}
	if err := importCerts(tp, "certificate", pemOf(good), routerKey.Public(), now); err != nil || tp.Certificate == "" {
		t.Fatal(err)
	}
	// replacing the CA with one the certificate does not chain to is refused
	if err := importCerts(tp, "ca", pemOf(other.Raw), nil, now); err == nil {
		t.Error("CA replaced under the certificate")
	}
	if err := importCerts(tp, "ca", []byte("nothing"), nil, now); err == nil {
		t.Error("imported nothing")
	}
	// the configuration validates and round-trips through IOS
	cfg := &Config{RouterID: "192.0.2.1", PKI: &PKIConfig{TrustPoints: []TrustPoint{*tp}}}
	b, _ := json.Marshal(cfg)
	c, err := parseConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	if !strings.Contains(text, "crypto pki certificate chain T\n certificate ") || !strings.Contains(text, " certificate ca 07\n") || !strings.Contains(text, "  quit\n") {
		t.Fatalf("%s", text)
	}
	back, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if back.PKI.TrustPoints[0].Certificate != tp.Certificate || back.PKI.TrustPoints[0].CACertificates[0] != tp.CACertificates[0] {
		t.Fatal("certificates changed in the round trip")
	}
	// a corrupted certificate is refused by validation
	bad := strings.Replace(text, "  quit\n", "  00\n  quit\n", 1)
	if _, err := parseIOS(bad); err == nil {
		t.Error("accepted a corrupted certificate")
	}
}

func TestPKIIOS(t *testing.T) {
	text := `hostname gw
router-id 192.0.2.1
ip http server 127.0.0.1:8443
ip http secure-server
ip http secure-trustpoint WEB
logging host 198.51.100.2 transport tls port 6514 trustpoint LOG
crypto pki trustpoint ROOT
 enrollment selfsigned
 subject-name CN=Lab Root,O=Lab
 validity 3650
 rsakeypair ROOTKEY 3072
!
crypto pki trustpoint WEB
 enrollment trustpoint ROOT
 subject-alt-name gw.example.net
 subject-alt-name 192.0.2.1
 eckeypair WEB 384
!
crypto pki trustpoint LOG
!
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	tps := c.PKI.TrustPoints
	if len(tps) != 3 || tps[0].KeyPair != "ROOTKEY" || tps[0].KeySize != 3072 || tps[1].KeyPair != "" || tps[1].KeyType != keyKindEC ||
		tps[1].Issuer != "ROOT" || c.Web.TrustPoint != "WEB" || c.System.Logging.Hosts[0].TrustPoint != "LOG" || tps[0].SubjectName != "CN=Lab Root,O=Lab" {
		t.Fatalf("%+v %+v", tps, c.Web)
	}
	out := renderIOS(c)
	again, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if out2 := renderIOS(again); out2 != out {
		t.Fatalf("round trip:\n%s\n---\n%s", out, out2)
	}
	for _, s := range []string{"ip http secure-trustpoint WEB", "trustpoint LOG", " enrollment trustpoint ROOT", " eckeypair WEB 384", " validity 3650"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	for _, bad := range []string{
		"crypto pki trustpoint A\n enrollment trustpoint B\n",
		"crypto pki trustpoint A\n enrollment trustpoint A\n",
		"crypto pki trustpoint A\n enrollment selfsigned\ncrypto pki trustpoint B\n enrollment trustpoint A\ncrypto pki trustpoint C\n enrollment trustpoint B\n",
		"crypto pki trustpoint A\n subject-name CN\n",
		"crypto pki trustpoint A\n subject-alt-name -x\n",
		"crypto pki trustpoint A\n rsakeypair K 2500\n",
		"crypto pki trustpoint A\n eckeypair K 300\n",
		"crypto pki trustpoint A\n validity 40000\n",
		"crypto pki certificate chain NONE\n",
		"crypto pki trustpoint A\ncrypto pki certificate chain A\n certificate ca 01\n  ZZ\n",
		"ip http server 127.0.0.1:1\nip http secure-trustpoint NONE\n",
		"crypto pki trustpoint A\nlogging host 192.0.2.9 transport tcp\nlogging host 192.0.2.9 transport tls trustpoint NONE\n",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

// pkiRig makes ROOT (self-signed) and WEB (issued by ROOT) in a key store and
// publishes them.
func pkiRig(t *testing.T) (*Config, *keyStore) {
	t.Helper()
	keys := &keyStore{dir: t.TempDir()}
	c, err := parseIOS(`router-id 192.0.2.1
crypto pki trustpoint ROOT
 enrollment selfsigned
crypto pki trustpoint WEB
 enrollment trustpoint ROOT
 subject-alt-name 127.0.0.1
 eckeypair WEB
`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root, web := c.trustPoint("ROOT"), c.trustPoint("WEB")
	rk, _, _ := pkiEnsureKey(keys, *root)
	der, _ := selfSign(*root, rk, now)
	root.Certificate = certB64(mustCert(t, der))
	wk, _, _ := pkiEnsureKey(keys, *web)
	leaf, err := pkiIssueCert(*web, wk.Public(), mustCert(t, der), rk, now)
	if err != nil {
		t.Fatal(err)
	}
	web.Certificate, web.CACertificates = certB64(mustCert(t, leaf)), []string{root.Certificate}
	if err := validatePKI(c); err != nil {
		t.Fatal(err)
	}
	setPKIState(c, keys)
	return c, keys
}

func mustCert(t *testing.T, der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPKIWebAndSyslogTLS(t *testing.T) {
	c, keys := pkiRig(t)
	defer pkiState.Store(nil)
	now := time.Now()
	cert, err := pkiTLSCertificate("WEB", now)
	if err != nil || len(cert.Certificate) != 2 {
		t.Fatal(err)
	}
	if _, err := pkiTLSCertificate("WEB", now.Add(400*24*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
	if _, err := pkiTLSCertificate("NONE", now); err == nil {
		t.Error("no trustpoint")
	}
	// the web UI serves WEB's certificate, verified by ROOT
	c.Web = &WebConfig{Listen: "127.0.0.1:0", TLS: true, TrustPoint: "WEB"}
	ln, err := webListen(c, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })}
	go srv.Serve(ln)
	defer srv.Close()
	roots, err := pkiRoots("WEB")
	if err != nil {
		t.Fatal(err)
	}
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	resp, err := cl.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// without ROOT the certificate is not trusted
	if _, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}).Get("https://" + ln.Addr().String() + "/"); err == nil {
		t.Error("verified without the CA")
	}
	// a trustpoint without a certificate cannot serve
	c.PKI.TrustPoints = append(c.PKI.TrustPoints, TrustPoint{Name: "EMPTY"})
	setPKIState(c, keys)
	c.Web.TrustPoint = "EMPTY"
	if _, err := webListen(c, ""); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("empty trustpoint: %v", err)
	}
	if _, err := pkiRoots("EMPTY"); err == nil {
		t.Error("roots from an empty trustpoint")
	}

	// syslog: mutual TLS. The server trusts ROOT for clients and presents a ROOT-issued
	// certificate; the client uses WEB as its trustpoint.
	srvCert, err := pkiTLSCertificate("WEB", now)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg := &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	clientCfg, err := syslogTLSConfig(SyslogHost{Host: "127.0.0.1", Transport: "tls", TrustPoint: "WEB"})
	if err != nil || len(clientCfg.Certificates) != 1 {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	errc := make(chan error, 1)
	go func() {
		s := tls.Server(a, serverCfg)
		err := s.Handshake()
		if err == nil && len(s.ConnectionState().PeerCertificates) == 0 {
			err = io.ErrUnexpectedEOF
		}
		errc <- err
	}()
	cc := tls.Client(b, clientCfg)
	if err := cc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	// the pipe itself: closing a TLS side waits 5 s for a reader of its last alert
	a.Close()
	b.Close()
}

func TestPKIStatus(t *testing.T) {
	c, keys := pkiRig(t)
	defer pkiState.Store(nil)
	c.Web = &WebConfig{TrustPoint: "WEB"}
	now := time.Now()
	st := pkiStatus(c, keys, now)
	if len(st) != 2 || st[1].Name != "WEB" || len(st[1].Certs) != 2 || st[1].Certs[0].Status != "valid" || st[1].KeyStatus != "present" ||
		st[1].UsedBy[0] != "ip http secure-trustpoint" || st[1].Certs[0].SANs[0] != "127.0.0.1" {
		t.Fatalf("%+v", st)
	}
	later := pkiStatus(c, keys, now.Add(350*24*time.Hour))
	if later[1].Certs[0].Status != "expiring" {
		t.Errorf("%+v", later[1].Certs[0])
	}
	if pkiStatus(c, keys, now.Add(400*24*time.Hour))[1].Certs[0].Status != "expired" {
		t.Error("not expired")
	}
	// a missing key and a certificate for another key are reported
	_ = keys.remove("WEB")
	st = pkiStatus(c, keys, now)
	if st[1].KeyStatus == "present" {
		t.Errorf("%+v", st[1])
	}
	pkiExpiryCheck(c, now.Add(400*24*time.Hour)) // logs, must not panic
}

// TestPKINoKeyMaterialInConfig: the configuration holds certificates only.
func TestPKINoKeyMaterialInConfig(t *testing.T) {
	c, _ := pkiRig(t)
	defer pkiState.Store(nil)
	text := renderIOS(c)
	b, _ := json.Marshal(c)
	for _, s := range []string{text, string(b)} {
		if strings.Contains(s, "PRIVATE") || strings.Contains(strings.ToLower(s), "bgprouter-key") {
			t.Fatal("key material in the configuration")
		}
	}
}

// TestPKINoTrustpointTakesItsChain: as on IOS, a trustpoint goes with its certificates, and
// only with its own.
func TestPKINoTrustpointTakesItsChain(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname gw\n")
	_, ca := testCA(t, time.Now().Add(48*time.Hour))
	file := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(file, pemOf(ca.Raw), 0o600)
	e.mustApply(t, "crypto pki trustpoint LAB", "exit", "crypto pki trustpoint LAB2", "end")
	for _, n := range []string{"LAB", "LAB2"} {
		if err := e.c.exec(cliTree(), "crypto pki import "+n+" ca url "+file); err != nil {
			t.Fatal(err)
		}
	}
	e.mustApply(t, "no crypto pki trustpoint LAB", "end")
	if c := e.r.config(); c.trustPoint("LAB") != nil || c.trustPoint("LAB2") == nil || len(c.trustPoint("LAB2").CACertificates) != 1 {
		t.Fatalf("%+v", c.PKI)
	}
}

func TestPKICLIE2E(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname gw\n")
	exec := func(line string) string {
		e.out.Reset()
		if err := e.c.exec(cliTree(), line); err != nil {
			return err.Error()
		}
		return e.out.String()
	}
	e.mustApply(t, "crypto pki trustpoint ROOT", "enrollment selfsigned", "subject-name CN=Lab Root", "exit",
		"crypto pki trustpoint WEB", "enrollment trustpoint ROOT", "subject-alt-name 127.0.0.1", "eckeypair WEB", "exit",
		"crypto pki trustpoint EXT", "subject-name CN=gw", "subject-alt-name 192.0.2.1", "eckeypair EXT", "end")
	if got := exec("crypto pki enroll WEB"); !strings.Contains(got, "no certificate") {
		t.Fatal(got)
	}
	if got := exec("crypto pki enroll ROOT"); !strings.Contains(got, "Generated a new key pair") || !strings.Contains(got, "Certificate installed: CN=Lab Root") {
		t.Fatal(got)
	}
	if got := exec("crypto pki enroll WEB"); !strings.Contains(got, "issued by CN=Lab Root") {
		t.Fatal(got)
	}
	run := exec("show running-config")
	wantLines(t, run, "crypto pki certificate chain ROOT", " certificate self-signed", "crypto pki certificate chain WEB", " certificate ca")
	if strings.Contains(run, "PRIVATE") {
		t.Fatal("key in the configuration")
	}
	got := exec("show crypto pki certificates WEB")
	wantLines(t, got, "Status: valid", "Subject alternative names: 127.0.0.1", "Associated Trustpoints: WEB", "CA Certificate")
	wantLines(t, exec("show crypto pki trustpoints"), "Trustpoint ROOT:", "Enrollment: trustpoint ROOT", "Key pair: WEB (present)")
	wantLines(t, exec("show crypto key mypubkey ec"), "% Key pair: WEB", "EC P-256", "BEGIN PUBLIC KEY")
	if got := exec("crypto pki export WEB pem terminal"); strings.Count(got, "BEGIN CERTIFICATE") != 2 {
		t.Fatal(got)
	}
	if got := exec("crypto key zeroize ec WEB"); !strings.Contains(got, "used by trustpoint WEB") {
		t.Fatal(got)
	}

	// terminal enrollment: a request, signed outside, imported from a file
	got = exec("crypto pki enroll EXT")
	if !strings.Contains(got, "BEGIN CERTIFICATE REQUEST") {
		t.Fatal(got)
	}
	b, _ := pem.Decode([]byte(got[strings.Index(got, "-----BEGIN"):]))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caKey, ca := testCA(t, now.Add(48*time.Hour))
	signed := signFor(t, caKey, ca, csr.PublicKey, now.Add(-time.Hour), now.Add(24*time.Hour), "192.0.2.1")
	file := filepath.Join(t.TempDir(), "bundle.pem")
	os.WriteFile(file, append(pemOf(signed), pemOf(ca.Raw)...), 0o600)
	if got := exec("crypto pki import EXT pem url " + file); !strings.Contains(got, "Certificate certificate accepted") && !strings.Contains(got, "accepted") {
		t.Fatal(got)
	}
	tp := e.r.config().trustPoint("EXT")
	if tp.Certificate == "" || len(tp.CACertificates) != 1 {
		t.Fatalf("%+v", tp)
	}
	// an expired certificate is refused with its date
	old := signFor(t, caKey, ca, csr.PublicKey, now.Add(-48*time.Hour), now.Add(-time.Hour))
	os.WriteFile(file, pemOf(old), 0o600)
	if got := exec("crypto pki import EXT pem url " + file); !strings.Contains(got, "expired on") {
		t.Fatal(got)
	}
	// a bundle with its own key goes into a trustpoint without one, from the terminal
	e.mustApply(t, "crypto pki trustpoint IMP", "end")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kder, _ := x509.MarshalPKCS8PrivateKey(k)
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})) +
		string(pemOf(signFor(t, caKey, ca, k.Public(), now.Add(-time.Hour), now.Add(24*time.Hour)))) + string(pemOf(ca.Raw))
	lines := append(strings.Split(strings.TrimSpace(bundle), "\n"), "quit")
	e.c.readLine = func(string) (string, error) {
		if len(lines) == 0 {
			return "", io.EOF
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
	if got := exec("crypto pki import IMP pem terminal"); !strings.Contains(got, "accepted") {
		t.Fatal(got)
	}
	if s, err := keyStoreFor(e.path).pkiSigner("IMP"); err != nil || !samePublicKey(s.Public(), k.Public()) {
		t.Fatal(err)
	}
	if strings.Contains(exec("show running-config"), "PRIVATE") {
		t.Fatal("imported key in the configuration")
	}
	// PPPoE server sessions: none
	if got := exec("show pppoe server sessions"); !strings.Contains(got, "No PPPoE server sessions") {
		t.Fatal(got)
	}
	if got := exec("clear pppoe session all"); !strings.Contains(got, "Cleared 0") {
		t.Fatal(got)
	}
}
