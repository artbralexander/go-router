package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const webTestConfig = `{
  "router_id": "10.0.0.1",
  "static_routes": [{"prefix": "10.9.0.0/16", "next_hop": "10.0.0.254"}],
  "web": {"listen": "0.0.0.0:8080", "username": "admin", "password": "s3cret"}
}`

func testWeb(t *testing.T) (*Router, *httptest.Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(webTestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: cfg, cfgPath: path, reload: make(chan struct{}, 1), mrib: newMainRIB(nil), started: time.Now()}
	srv := httptest.NewServer(r.webHandler(cfg.Web))
	t.Cleanup(srv.Close)
	return r, srv, path
}

func webReq(t *testing.T, method, url, body string, auth, csrf bool) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if auth {
		req.SetBasicAuth("admin", "s3cret")
	}
	if csrf {
		req.Header.Set("X-Requested-With", "bgprouter")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestWebAuthAndStatic(t *testing.T) {
	_, srv, _ := testWeb(t)
	if code, _ := webReq(t, "GET", srv.URL+"/", "", false, false); code != 401 {
		t.Fatalf("unauthenticated GET: %d", code)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.SetBasicAuth("admin", "wrong")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	code, body := webReq(t, "GET", srv.URL+"/", "", true, false)
	if code != 200 || !strings.Contains(body, "<title>bgprouter</title>") {
		t.Fatalf("index: %d", code)
	}
	for _, f := range []string{"/app.js", "/app.css"} {
		if code, _ := webReq(t, "GET", srv.URL+f, "", true, false); code != 200 {
			t.Fatalf("%s: %d", f, code)
		}
	}
	resp, _ := http.DefaultClient.Do(func() *http.Request {
		r, _ := http.NewRequest("GET", srv.URL+"/", nil)
		r.SetBasicAuth("admin", "s3cret")
		return r
	}())
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers missing: %v", resp.Header)
	}
}

func TestWebConfigRedactionAndSave(t *testing.T) {
	r, srv, path := testWeb(t)
	code, raw := webReq(t, "GET", srv.URL+"/api/config/raw", "", true, false)
	if code != 200 || strings.Contains(raw, "s3cret") || !strings.Contains(raw, redacted) {
		t.Fatalf("raw config not redacted (%d): %s", code, raw)
	}
	if _, parsed := webReq(t, "GET", srv.URL+"/api/config", "", true, false); strings.Contains(parsed, "s3cret") {
		t.Fatal("/api/config leaks the password")
	}
	// POST without the CSRF header is refused
	if code, _ := webReq(t, "POST", srv.URL+"/api/config", raw, true, false); code != 403 {
		t.Fatalf("POST without X-Requested-With: %d", code)
	}
	// invalid configurations are rejected and nothing is written
	for _, bad := range []string{`{"router_id": "nope"}`, `{"router_id":"10.0.0.1","bogus":1}`, `not json`,
		`{"router_id":"10.0.0.1","static_routes":[{"prefix":"10.0.0.0/8","next_hop":"fe80::1"}]}`} {
		code, body := webReq(t, "POST", srv.URL+"/api/config", bad, true, true)
		if code != 400 || !strings.Contains(body, `"ok":false`) {
			t.Fatalf("bad config %q: %d %s", bad, code, body)
		}
	}
	if code, _ := webReq(t, "POST", srv.URL+"/api/config/validate", raw, true, true); code != 200 {
		t.Fatal("valid config failed validation")
	}
	if b, _ := os.ReadFile(path); string(b) != webTestConfig {
		t.Fatal("config file changed by a rejected POST")
	}
	// save: the redacted password is kept, the old file becomes .bak, and the route is
	// applied to the running router without restarting it
	var m map[string]any
	json.Unmarshal([]byte(raw), &m)
	m["static_routes"] = []any{map[string]any{"prefix": "10.8.0.0/16", "next_hop": "10.0.0.253"}}
	nb, _ := json.Marshal(m)
	code, body := webReq(t, "POST", srv.URL+"/api/config", string(nb), true, true)
	if code != 200 || !strings.Contains(body, `"reloading":false`) {
		t.Fatalf("save: %d %s", code, body)
	}
	if got := r.config().StaticRoutes; len(got) != 1 || got[0].Prefix != "10.8.0.0/16" {
		t.Fatalf("running configuration not updated: %+v", got)
	}
	saved, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !webPasswordMatches(saved.Web.Password, "s3cret") || saved.StaticRoutes[0].Prefix != "10.8.0.0/16" {
		t.Fatalf("saved config %+v %+v", saved.Web, saved.StaticRoutes)
	}
	if b, _ := os.ReadFile(path + ".bak"); string(b) != webTestConfig {
		t.Fatal("previous config not kept as .bak")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("config file mode %v is readable by others", fi.Mode())
	}
	// only what a running router cannot change asks for a restart
	saved.API = "/run/bgprouter/other.sock"
	nb, _ = json.Marshal(saved)
	if code, body := webReq(t, "POST", srv.URL+"/api/config", string(nb), true, true); code != 200 || !strings.Contains(body, `"reloading":true`) {
		t.Fatalf("api address change: %d %s", code, body)
	}
	select {
	case <-r.reload:
	case <-time.After(2 * time.Second):
		t.Fatal("no reload requested")
	}
}

func TestConfigValidation(t *testing.T) {
	ok := func(s string) *Config {
		t.Helper()
		c, err := parseConfig([]byte(s))
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return c
	}
	c := ok(`{"router_id":"1.1.1.1"}`)
	if *c.IPForwarding {
		t.Error("forwarding should default off for a pure routing config")
	}
	c = ok(`{"router_id":"1.1.1.1","wan":{"interface":"eth0"},"dns":{}}`)
	if !*c.IPForwarding || c.WAN.Mode != "dhcp" || c.DNS.Domain != "lan" || c.DNS.CacheSize != 2000 {
		t.Errorf("home defaults not applied: %+v %+v %+v", *c.IPForwarding, c.WAN, c.DNS)
	}
	ok(`{"router_id":"1.1.1.1","web":{"listen":"127.0.0.1:8080"}}`) // loopback: password optional
	bad := []string{
		`{"router_id":"1.1.1.1","web":{"listen":"0.0.0.0:80"}}`,
		`{"router_id":"1.1.1.1","web":{"listen":"nonsense"}}`,
		`{"router_id":"1.1.1.1","static_routes":[{"prefix":"10.0.0.0/8","next_hop":"10.0.0.1","distance":300}]}`,
		`{"router_id":"1.1.1.1","dhcp":{"interfaces":[{"name":"lan1","range_start":"x","range_end":"10.0.0.9"}]}}`,
		`{"router_id":"1.1.1.1","firewall":{"rules":[{"action":"nope"}]}}`,
		`{"router_id":"1.1.1.1","dns":{"hosts":{"a":"b"}}}`,
		`{"router_id":"1.1.1.1","unknown_section":{}}`,
	}
	for _, s := range bad {
		if _, err := parseConfig([]byte(s)); err == nil {
			t.Errorf("accepted: %s", s)
		}
	}
	// the lab configuration must stay valid
	if _, err := loadConfig("lab/gorouter.json"); err != nil {
		t.Fatalf("lab config: %v", err)
	}
}

// Regression: after an SSH user was added, every later "configure terminal" failed with
// 'username alex ssh secret: Incomplete command', because redaction hid the SSH hash and
// posting the text back replaced it with the web password.
func TestWebConfigRoundTripKeepsSSHUsers(t *testing.T) {
	r, srv, _ := testWeb(t)
	cfgText := "router-id 10.0.0.1\nip ssh server\nusername alex ssh secret hunter2\nusername alex ssh public-key " + testEd25519 + "\nusername admin secret s3cret\nip http server 0.0.0.0:8080\nend\n"
	if code, body := webReq(t, "POST", srv.URL+"/api/config?save=0", cfgText, true, true); code != 200 {
		t.Fatalf("post: %d %s", code, body)
	}
	for round := 0; round < 3; round++ {
		code, shown := webReq(t, "GET", srv.URL+"/api/config/ios", "", true, false)
		if code != 200 {
			t.Fatalf("get: %d", code)
		}
		if strings.Contains(shown, "hunter2") || strings.Contains(shown, "s3cret") {
			t.Fatalf("plaintext leaked:\n%s", shown)
		}
		if !strings.Contains(shown, "username admin secret ********") || !strings.Contains(shown, "username alex ssh secret $6$") {
			t.Fatalf("redaction:\n%s", shown)
		}
		code, body := webReq(t, "POST", srv.URL+"/api/config?save=0", shown, true, true)
		if code != 200 {
			t.Fatalf("round %d: posting the shown configuration back failed: %d %s", round, code, body)
		}
		cfg := r.config()
		if cfg.Web == nil || !webPasswordMatches(cfg.Web.Password, "s3cret") {
			t.Fatalf("round %d: web password changed: %+v", round, cfg.Web)
		}
		if cfg.SSH == nil || len(cfg.SSH.Users) != 1 || !strings.HasPrefix(cfg.SSH.Users[0].Secret, "$6$") || len(cfg.SSH.Users[0].Keys) != 1 {
			t.Fatalf("round %d: ssh user damaged: %+v", round, cfg.SSH)
		}
	}
}

func TestRedactIOS(t *testing.T) {
	in := "username admin secret s3cret\nusername alex ssh secret $6$abc$def\nusername alex ssh public-key ssh-ed25519 AAAA\nhostname r1"
	want := "username admin secret ********\nusername alex ssh secret $6$abc$def\nusername alex ssh public-key ssh-ed25519 AAAA\nhostname r1"
	if got := redactIOS(in); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
