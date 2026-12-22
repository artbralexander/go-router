package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// stalled is a client that sends its request and then does nothing: it neither reads the
// answer nor finishes the body. at is closed when the handler waits for it.
type stalled struct {
	h    http.Header
	once sync.Once
	at   chan struct{}
	gone chan struct{}
}

func (s *stalled) wait() {
	s.once.Do(func() { close(s.at) })
	<-s.gone
}
func (s *stalled) Header() http.Header         { return s.h }
func (s *stalled) WriteHeader(int)             {}
func (s *stalled) Write(b []byte) (int, error) { s.wait(); return 0, io.ErrClosedPipe }
func (s *stalled) Read(b []byte) (int, error)  { s.wait(); return 0, io.ErrUnexpectedEOF }
func (s *stalled) Close() error                { return nil }

// apiEndpoints finds the registered endpoints in the source: "METHOD PATH".
func apiEndpoints(t *testing.T) []string {
	files, _ := filepath.Glob("*.go")
	re := regexp.MustCompile(`(?:HandleFunc|Handle|status|local)\("(?:([A-Z]+) )?(/(?:api|metrics)[^"]*)"`)
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if m[1] != "POST" {
				out = append(out, "GET "+m[2])
			}
			if m[1] != "GET" {
				out = append(out, "POST "+m[2])
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) < 100 {
		t.Fatalf("only %d endpoints found", len(out))
	}
	return out
}

// TestAPIStalledClientBlocksNobody: a configuration change needs the state lock alone, and
// while it waits every other request waits behind it. No request may therefore keep the
// lock while it waits for its client: one browser on a dead link would stop the router's
// whole API, the CLI included.
func TestAPIStalledClientBlocksNobody(t *testing.T) {
	g := newModelRig(t, "router-id 192.0.2.1\nvrf definition red\n!\nrouter bgp 65001\n neighbor 10.0.0.2 remote-as 65002\n")
	h := g.r.webHandler(nil)
	for _, ep := range apiEndpoints(t) {
		method, path, _ := strings.Cut(ep, " ")
		if strings.HasSuffix(path, "/") {
			continue // the subtree the other endpoints are in
		}
		c := &stalled{h: http.Header{}, at: make(chan struct{}), gone: make(chan struct{})}
		req := httptest.NewRequest(method, regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(path, "x"), nil)
		if method == "POST" {
			req.Body, req.ContentLength = c, 100
			req.Header.Set("X-Requested-With", "bgprouter")
			req.Header.Set("Content-Type", "application/json")
		}
		done := make(chan struct{})
		go func() { defer close(done); h.ServeHTTP(c, req) }()
		select {
		case <-c.at:
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: neither answered nor asked its client for anything", ep)
		}
		if !g.r.stateMu.TryLock() {
			t.Errorf("%s keeps the state lock while its client does not read or write", ep)
		} else {
			g.r.stateMu.Unlock()
		}
		close(c.gone)
		<-done
	}
}

// TestAPIDNSSECTestHoldsNoLock: "test ip dns dnssec" waits for the upstream servers, up to
// 25 seconds when they are silent.
func TestAPIDNSSECTestHoldsNoLock(t *testing.T) {
	h := sharedHierarchy(t)
	asked, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	up, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		once.Do(func() { close(asked) })
		<-answer
		return h.answer(q)
	})
	d, _ := testDNSCfg(t, &DNSConfig{DNSSEC: &DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{rootAnchor(h)}}}, up)
	r := &Router{dns: d, cfg: &Config{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest("GET", "/api/dns/dnssec/test?name=www.sec.test", nil)
		r.apiHandler().ServeHTTP(httptest.NewRecorder(), req.WithContext(markAPISocket(req.Context(), nil)))
	}()
	select {
	case <-asked:
	case <-done:
		t.Error("answered without asking the upstream server")
	}
	if !r.stateMu.TryLock() {
		t.Error("the state lock is held while the upstream server is asked")
	} else {
		r.stateMu.Unlock()
	}
	close(answer)
	<-done
}
