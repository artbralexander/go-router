package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func authReq(remote, user, pass string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	if user != "" {
		r.SetBasicAuth(user, pass)
	}
	return r
}

func TestWebPasswordHashed(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","web":{"listen":"10.0.0.1:443","password":"s3cret"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Web.Password, "$6$") || !webPasswordMatches(c.Web.Password, "s3cret") || webPasswordMatches(c.Web.Password, "s3cre") {
		t.Fatalf("stored %q", c.Web.Password)
	}
	// a hash is kept as it is: parsing the rendered configuration does not hash it again
	again, err := parseIOS(renderIOS(c))
	if err != nil || again.Web.Password != c.Web.Password {
		t.Fatalf("round trip: %v %q", err, again.Web.Password)
	}
	if !strings.Contains(renderIOS(c), "username admin secret $6$") {
		t.Fatal("the hash is not what the configuration shows")
	}
}

func TestWebLoginLimit(t *testing.T) {
	cfg := &WebConfig{Listen: "10.0.0.1:443", Username: "admin"}
	cfg.Password, _ = hashSecret("s3cret")
	a := newWebAuth(cfg)
	now := time.Unix(1000, 0)
	a.now = func() time.Time { return now }
	try := func(remote, pass string) int {
		w := httptest.NewRecorder()
		if a.check(w, authReq(remote, "admin", pass)) {
			return 200
		}
		return w.Code
	}
	for i := 0; i < webMaxFailures; i++ {
		if c := try("192.0.2.9:1000", "guess"); c != 401 {
			t.Fatalf("failure %d: %d", i, c)
		}
	}
	// the address is blocked, even with the right password; another one is not
	if c := try("192.0.2.9:1001", "s3cret"); c != http.StatusTooManyRequests {
		t.Fatalf("blocked address: %d", c)
	}
	if c := try("192.0.2.10:1000", "s3cret"); c != 200 {
		t.Fatalf("other address: %d", c)
	}
	// asking without credentials (the browser's first request) is not a failure
	for i := 0; i < 10; i++ {
		w := httptest.NewRecorder()
		a.check(w, authReq("192.0.2.11:1", "", ""))
	}
	if c := try("192.0.2.11:1", "s3cret"); c != 200 {
		t.Fatalf("requests without credentials counted as failures: %d", c)
	}
	now = now.Add(webFailWindow)
	if c := try("192.0.2.9:1002", "s3cret"); c != 200 {
		t.Fatalf("after the wait: %d", c)
	}
}

// A configuration from before passwords were required on loopback still loads, but
// the web UI serves nothing until a password is set.
func TestWebNeedsPassword(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nip http server 127.0.0.1:8080\n")
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: c}
	w := httptest.NewRecorder()
	r.webHandler(c.Web).ServeHTTP(w, authReq("127.0.0.1:5", "", ""))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "username NAME secret PASSWORD") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if _, err := parseIOS("router-id 1.1.1.1\nip http server 10.0.0.1:8080\n"); err == nil {
		t.Fatal("no password off loopback was accepted")
	}
	if _, err := parseIOS("router-id 1.1.1.1\nip http secure-server\n"); err == nil || !strings.Contains(err.Error(), "ip http server") {
		t.Fatalf("secure-server without a listener: %v", err)
	}
}

func TestWebHTTPS(t *testing.T) {
	old := webTLSDir
	webTLSDir = t.TempDir()
	defer func() { webTLSDir = old }()
	c, err := parseIOS("hostname gw\nrouter-id 1.1.1.1\nip http server 127.0.0.1:0\nip http secure-server\nusername admin secret s3cret\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Web.TLS || !strings.Contains(renderIOS(c), "ip http server 127.0.0.1:0\nip http secure-server\n") {
		t.Fatalf("not rendered:\n%s", renderIOS(c))
	}
	ln, err := webListen(c, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: (&Router{cfg: c}).webHandler(c.Web)}
	go srv.Serve(ln)
	defer srv.Close()

	pem, err := os.ReadFile(filepath.Join(webTLSDir, "web.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(webTLSDir, "web.key")); fi == nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("key file %v", fi)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "gw"}}}
	req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
	req.SetBasicAuth("admin", "s3cret")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.TLS == nil {
		t.Fatalf("HTTPS: %d", resp.StatusCode)
	}
	// the certificate is kept: a second start serves the same one
	first := pem
	ln2, err := webListen(c, "")
	if err != nil {
		t.Fatal(err)
	}
	ln2.Close()
	if again, _ := os.ReadFile(filepath.Join(webTLSDir, "web.crt")); string(again) != string(first) {
		t.Fatal("the certificate was replaced")
	}
	// one that does not load is reported, not overwritten
	os.WriteFile(filepath.Join(webTLSDir, "web.crt"), []byte("junk"), 0o644)
	if _, err := webListen(c, ""); err == nil {
		t.Fatal("a broken certificate was accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(webTLSDir, "web.crt")); string(b) != "junk" {
		t.Fatal("the operator's file was overwritten")
	}
}
