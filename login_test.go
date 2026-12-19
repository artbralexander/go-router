package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoginPolicyConfig(t *testing.T) {
	text := "router-id 1.1.1.1\nsecurity passwords min-length 10\nlogin block-for 120 attempts 3 within 60\nline vty 0 4\n session-limit 4\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	s := c.System
	if s.PasswordMinLength != 10 || *s.LoginBlock != (LoginBlock{120, 3, 60}) || s.Lines.VTY.SessionLimit != 4 {
		t.Fatalf("%+v", s)
	}
	out := renderIOS(c)
	for _, l := range []string{"security passwords min-length 10\n", "login block-for 120 attempts 3 within 60\n", " session-limit 4\n"} {
		if !strings.Contains(out, l) {
			t.Fatalf("%q missing:\n%s", l, out)
		}
	}
	if back, err := parseIOS(out); err != nil || renderIOS(back) != out {
		t.Fatalf("round trip %v", err)
	}
	// short new secrets are refused, long ones and existing hashes pass
	base := "router-id 1.1.1.1\nsecurity passwords min-length 10\nip http server 127.0.0.1:8080\nip ssh server\n"
	for _, bad := range []string{"username admin secret short\n", "username op privilege 1 secret short\n", "username alex ssh secret short\n"} {
		if _, err := parseIOS(base + bad); err == nil || !strings.Contains(err.Error(), "min-length") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	h, _ := hashSecret("x")
	for _, good := range []string{"username admin secret longenough1\n", "username op privilege 1 secret " + h + "\n", "username alex ssh secret " + h + "\n"} {
		if _, err := parseIOS(base + good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"line console 0\n session-limit 2\n", "login block-for 0 attempts 1 within 1\n", "security passwords min-length 65\n"} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLoginBlockFor(t *testing.T) {
	loginBlockCfg.Store(&LoginBlock{BlockFor: 300, Attempts: 2, Within: 30})
	defer loginBlockCfg.Store(nil)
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
	// failures spread beyond the window do not block
	try("192.0.2.9:1", "x")
	now = now.Add(31 * time.Second)
	try("192.0.2.9:1", "x")
	if c := try("192.0.2.9:1", "s3cret"); c != 200 {
		t.Fatalf("blocked by failures outside the window: %d", c)
	}
	try("192.0.2.9:1", "x")
	try("192.0.2.9:1", "x")
	if c := try("192.0.2.9:1", "s3cret"); c != http.StatusTooManyRequests {
		t.Fatalf("not blocked: %d", c)
	}
	now = now.Add(299 * time.Second)
	if c := try("192.0.2.9:1", "s3cret"); c != http.StatusTooManyRequests {
		t.Fatalf("block ended early: %d", c)
	}
	now = now.Add(2 * time.Second)
	if c := try("192.0.2.9:1", "s3cret"); c != 200 {
		t.Fatalf("block did not end: %d", c)
	}
}

func TestSessionLimit(t *testing.T) {
	c, _ := parseIOS("router-id 1.1.1.1\nline vty 0 4\n session-limit 1\n")
	r := &Router{cfg: c}
	open := &aaaSession{Kind: "vty", User: "a", ID: "test-limit-1"}
	aaaRT.mu.Lock()
	if aaaRT.sessions == nil {
		aaaRT.sessions = map[string]*aaaSession{}
	}
	for _, s := range aaaRT.sessions {
		if s.Kind == "vty" {
			aaaRT.mu.Unlock()
			t.Skip("another test holds a vty session")
		}
	}
	aaaRT.sessions[open.ID] = open
	aaaRT.mu.Unlock()
	defer func() { aaaRT.mu.Lock(); delete(aaaRT.sessions, open.ID); aaaRT.mu.Unlock() }()
	if err := r.sessionLimit(&aaaSession{Kind: "vty", User: "b"}, 1000); err == nil {
		t.Fatal("second vty session allowed")
	}
	if err := r.sessionLimit(&aaaSession{Kind: "vty", User: "root"}, 0); err != nil {
		t.Fatal("root refused:", err)
	}
	if err := r.sessionLimit(&aaaSession{Kind: "con", User: "c"}, 1000); err != nil {
		t.Fatal("console refused:", err)
	}
}
