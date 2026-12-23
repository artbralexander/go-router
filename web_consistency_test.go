package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Every element the UI script looks up exists in the page, and every tab has its section.
func TestWebUIElementsExist(t *testing.T) {
	js, err := webFiles.ReadFile("webui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	hist, err := webFiles.ReadFile("webui/history.js") // the History tab
	if err != nil {
		t.Fatal(err)
	}
	js = append(js, hist...)
	html, err := webFiles.ReadFile("webui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`\$\("#([a-z0-9-]+)"\)`).FindAllStringSubmatch(string(js), -1) {
		if !strings.Contains(string(html), `id="`+m[1]+`"`) {
			t.Errorf("app.js uses #%s, which index.html does not have", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`data-tab="([a-z]+)"`).FindAllStringSubmatch(string(html), -1) {
		if !strings.Contains(string(html), `id="tab-`+m[1]+`"`) || !strings.Contains(string(js), m[1]+": ") {
			t.Errorf("tab %s has no section or loader", m[1])
		}
	}
}

// The IOS editor of the Advanced tab: the redacted text it shows validates and saves as it
// is, its hidden secrets filled in from the running configuration.
func TestWebIOSEditorRoundTrip(t *testing.T) {
	r, srv, _ := testWeb(t)
	code, text := webReq(t, "GET", srv.URL+"/api/config/ios", "", true, false)
	if code != 200 || strings.Contains(text, "s3cret") || !strings.Contains(text, redacted) {
		t.Fatalf("IOS text not redacted (%d):\n%s", code, text)
	}
	edited := "hostname edited\n" + text
	if code, body := webReq(t, "POST", srv.URL+"/api/config/validate", edited, true, true); code != 200 {
		t.Fatalf("validate: %d %s", code, body)
	}
	if code, body := webReq(t, "POST", srv.URL+"/api/config", edited, true, true); code != 200 {
		t.Fatalf("save: %d %s", code, body)
	}
	cfg := takePending()
	t.Cleanup(func() { setPending(nil) })
	if cfg == nil {
		cfg = r.config()
	}
	if cfg.Hostname != "edited" || cfg.Web == nil || !webPasswordMatches(cfg.Web.Password, "s3cret") {
		t.Fatalf("saved configuration: hostname %q web %+v", cfg.Hostname, cfg.Web)
	}
}

// A login below privilege 15 sees every status panel of the UI and changes nothing.
func TestWebReadOnlyLoginSeesStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	conf := `{"router_id": "10.0.0.1", "web": {"listen": "0.0.0.0:8080", "username": "admin", "password": "s3cret", "privilege": 1}}`
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: cfg, cfgPath: path, reload: make(chan struct{}, 1), mrib: newMainRIB(nil), started: time.Now()}
	srv := httptest.NewServer(r.webHandler(cfg.Web))
	t.Cleanup(srv.Close)
	js, _ := webFiles.ReadFile("webui/app.js")
	hist, _ := webFiles.ReadFile("webui/history.js")
	js = append(js, hist...)
	paths := regexp.MustCompile(`"(/api/[a-z0-9/-]+)"`).FindAllStringSubmatch(string(js), -1)
	if len(paths) < 15 {
		t.Fatalf("only %d endpoints found in app.js", len(paths))
	}
	for _, m := range paths {
		if m[1] == "/api/config" || m[1] == "/api/config/validate" {
			continue // POST only
		}
		code, body := webReq(t, "GET", srv.URL+m[1], "", true, false)
		if code == http.StatusForbidden || code >= 500 {
			t.Errorf("GET %s as privilege 1: %d %s", m[1], code, body)
		}
	}
	if code, body := webReq(t, "GET", srv.URL+"/api/system/session", "", true, false); code != 200 || !strings.Contains(body, `"privilege": 1`) && !strings.Contains(body, `"privilege":1`) {
		t.Errorf("session: %d %s", code, body)
	}
	if code, _ := webReq(t, "POST", srv.URL+"/api/config", "hostname x\nrouter-id 10.0.0.1\n", true, true); code != http.StatusForbidden {
		t.Errorf("privilege 1 saved a configuration: %d", code)
	}
}
