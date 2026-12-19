package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// dnsCLIRig serves the DNS endpoints of a Router holding a real forwarder and
// dynamic DNS client, and returns a CLI talking to it.
func dnsCLIRig(t *testing.T) (*Router, *cliCtx, *strings.Builder) {
	t.Helper()
	up, _ := fakeUpstream(t)
	d, _ := testDNS(t, up)
	r := &Router{dns: d}
	r.ddns = newDDNSClient(&DDNSConfig{Methods: []DDNSMethod{{Name: "dyn", HTTP: []string{"http://x/?h=<h>&a=<a>"}}},
		Interfaces: []DDNSInterface{{Interface: "eth0", Hostname: "gw.example.net", Methods: []string{"dyn"}}}}, nil)
	r.ddns.log = discardLogger()
	r.ddns.addrs = func(string) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("198.51.100.4/24")}, nil
	}
	r.ddns.send = func(context.Context, *DDNSMethod, string, string, netip.Addr, netip.Addr, *ddnsMethodState) (string, error) {
		return "good 198.51.100.4", nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/dns", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(r.dns.Status()) })
	mux.HandleFunc("/api/dns/cache", r.handleDNSCache)
	mux.HandleFunc("/api/dns/cache/clear", r.handleDNSCacheClear)
	mux.HandleFunc("/api/dns/hosts", r.handleDNSHosts)
	mux.HandleFunc("/api/ddns", r.handleDDNS)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return r, &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}, out
}

func TestCLIShowDNS(t *testing.T) {
	r, c, out := dnsCLIRig(t)
	ask(t, r.dns, lanClient, "web.example.org", dnsTypeA)
	ask(t, r.dns, lanClient, "nx.example", dnsTypeA)
	ask(t, r.dns, lanClient, "nas.lan", dnsTypeA)

	got := cliRun(t, c, out, "show dns")
	wantLines(t, got, "Domain", "lan", "queries", "Upstream servers", "127.0.0.1")
	got = cliRun(t, c, out, "show dns cache")
	wantLines(t, got, "web.example.org", "A", "192.0.2.1", "nx.example", "NXDOMAIN")
	got = cliRun(t, c, out, "show dns cache web.example.org")
	if strings.Contains(got, "nx.example") || !strings.Contains(got, "web.example.org") {
		t.Fatalf("filtered cache:\n%s", got)
	}
	got = cliRun(t, c, out, "show hosts")
	wantLines(t, got, "nas.lan", "10.50.0.5", "laptop.lan")
	got = cliRun(t, c, out, "clear dns cache nx.example")
	wantLines(t, got, "1")
	if r.dns.cache.len() != 1 {
		t.Fatalf("cache has %d entries", r.dns.cache.len())
	}
	cliRun(t, c, out, "clear dns cache")
	if r.dns.cache.len() != 0 {
		t.Fatal("cache not cleared")
	}
	r.ddns.poll(t.Context())
	got = cliRun(t, c, out, "show ip ddns update")
	wantLines(t, got, "eth0", "gw.example.net", "dyn", "198.51.100.4", "good")
}

func TestDNSAPIErrors(t *testing.T) {
	r := &Router{}
	for _, path := range []string{"/api/dns/cache", "/api/dns/hosts", "/api/ddns"} {
		w := httptest.NewRecorder()
		h := map[string]http.HandlerFunc{"/api/dns/cache": r.handleDNSCache, "/api/dns/hosts": r.handleDNSHosts, "/api/ddns": r.handleDDNS}[path]
		h(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s without a forwarder: %d", path, w.Code)
		}
	}
	r.dns, _ = testDNS(t)
	w := httptest.NewRecorder()
	r.handleDNSCacheClear(w, httptest.NewRequest("GET", "/api/dns/cache/clear", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("GET clear: %d", w.Code)
	}
	w = httptest.NewRecorder()
	r.handleDNSCacheClear(w, httptest.NewRequest("POST", "/api/dns/cache/clear?name="+strings.Repeat("a", 70), nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad name: %d", w.Code)
	}
}
