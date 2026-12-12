package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A configuration that fails to start must not be retried: first the previous unsaved
// one runs again, and if that fails too the saved file does.
func TestFailedApplyIsDropped(t *testing.T) {
	t.Cleanup(func() { setPending(nil) })
	setPending(nil)
	first, second := &Config{}, &Config{}
	applyPending(first)
	applyPending(second)
	revertPending(errors.New("boom"))
	if takePending() != first || lastApplyError() != "boom" {
		t.Fatalf("want the previous configuration, got %p %q", takePending(), lastApplyError())
	}
	revertPending(errors.New("again"))
	if takePending() != nil || lastApplyError() != "boom" {
		t.Fatalf("want the saved file, got %p %q", takePending(), lastApplyError())
	}
	applyPending(second)
	if lastApplyError() != "" {
		t.Fatal("a new change keeps the old error")
	}
}

func TestCLIReportsStartFailure(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == http.MethodPost:
			posts++
			io.WriteString(w, `{"ok":true,"reloading":true}`)
		case req.URL.Path == "/api/system":
			io.WriteString(w, `{"reloading":false,"config_error":"pppoe: stat /dev/ppp: no such file or directory"}`)
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	var out strings.Builder
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out}
	s := &cfgSession{c: c, modes: []string{modeGlobal}, dirty: true, cur: "hostname new\n",
		batch: []string{"hostname a", "hostname new"}, good: cfgSnap{text: "hostname old\n", modes: []string{modeGlobal}}}
	s.flush()
	if posts != 1 || s.cur != "hostname old\n" {
		t.Fatalf("posts %d, candidate %q", posts, s.cur)
	}
	wantLines(t, out.String(), "% Configuration rejected: pppoe: stat /dev/ppp")
}
