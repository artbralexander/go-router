package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRejectCategory(t *testing.T) {
	for why, want := range map[string]string{
		"not a host route":                                                      "not-host-route",
		"first AS is not the neighbor's":                                        "first-as",
		"older than the newest version seen":                                    "old-version",
		"site 10.0.0.1: certificate revoked":                                    "revoked",
		"site 10.0.0.1: certificate has expired":                                "expired",
		"site 10.0.0.1: bad or missing signature":                               "bad-signature",
		"site 10.0.0.1: advertised from AS 1, certificate says AS 2":            "asn-mismatch",
		"next key does not follow the current epoch":                            "next-key",
		"tunnel encapsulation attribute: truncated (5 bytes)":                   "bad-attribute",
		"the revocation list has a bad signature":                               "revocation-list",
		"site 10.0.0.1: its issuer (serial 7) is revoked by list 3 of the root": "issuer-revoked",
		"site 10.0.0.1: revoked by list 3 of the root":                          "revoked",
		"site 10.0.0.1: expired 2027-01-01, and no issuer has renewed it":       "expired",
		"site 10.0.0.1: its issuer belongs to another mesh":                     "bad-issuer",
		"something we never wrote":                                              "other",
	} {
		if got := rejectCategory(why); got != want {
			t.Errorf("%q: %s, want %s", why, got, want)
		}
	}
}

// meshWithSite returns a mesh whose view holds the verified site of cacheRig, stale or not.
func meshWithSite(t *testing.T, stale bool) (*wgMesh, netipAddr, time.Time) {
	t.Helper()
	m, s, id, _, now := cacheRig(t)
	if stale {
		m.b.sessionDown(s)
	}
	sites := m.exchange(nil, now.Add(time.Minute))
	m.view.Store(&wgView{sites: sites, paths: []wgPathStatus{
		{Site: id.String(), Device: "wg-ctl", LastHandshake: now.Add(-30 * time.Second), Result: "success", Backoff: 60},
		{Site: id.String(), Device: "wg-red"},
	}})
	return m, id, now.Add(time.Minute)
}

type netipAddr = netip.Addr

func TestWGMetrics(t *testing.T) {
	m, id, now := meshWithSite(t, true)
	m.rejected.Add(2)
	m.countReject("older than the newest version seen")
	m.countReject("older than the newest version seen")
	m.countReject("not a host route")
	m.own.Store(&wgCert{SiteID: ip("10.255.0.1"), NotAfter: now.Add(48 * time.Hour)})
	out := m.metrics(now)
	for _, want := range []string{
		"bgprouter_wg_up 1",
		`bgprouter_wg_handshake_age_seconds{device="wg-ctl",site="` + id.String() + `"} 90`,
		`bgprouter_wg_path_probe{device="wg-ctl",site="` + id.String() + `",result="success"} 1`,
		`bgprouter_wg_path_probe_backoff_seconds{device="wg-ctl",site="` + id.String() + `"} 60`,
		`bgprouter_wg_rejected_adverts_total{reason="old-version"} 2`,
		`bgprouter_wg_rejected_adverts_total{reason="not-host-route"} 1`,
		"bgprouter_wg_stale_sites 1",
		`bgprouter_wg_sites{state="fresh"} 0`,
		`bgprouter_wg_direct_sessions{state="established"} 0`,
		`bgprouter_wg_cert_expiry_seconds{site="10.255.0.1",self="true"} 172800`,
		`bgprouter_wg_cert_expiry_seconds{site="` + id.String() + `",self="false"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, `device="wg-red",site="`+id.String()+`"} `) && strings.Contains(out, "handshake_age_seconds{device=\"wg-red\"") {
		t.Error("handshake age reported for a device that never handshook")
	}
	// A fresh site is counted as fresh.
	m2, _, now2 := meshWithSite(t, false)
	if o := m2.metrics(now2); !strings.Contains(o, `bgprouter_wg_sites{state="fresh"} 1`) || !strings.Contains(o, "bgprouter_wg_stale_sites 0") {
		t.Errorf("fresh site not counted:\n%s", o)
	}
	m.view.Store(&wgView{problem: "no endpoint"})
	if !strings.Contains(m.metrics(now), "bgprouter_wg_up 0") {
		t.Error("idle mesh reported up")
	}
}

func TestWGMetricsEndpoint(t *testing.T) {
	m, _, _ := meshWithSite(t, false)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("cannot listen:", err)
	}
	addr := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.serveMetrics(ctx, addr); close(done) }()
	var body string
	for i := 0; i < 50; i++ {
		resp, err := http.Get("http://" + addr + "/metrics")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(b)
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Fatalf("content type %q", ct)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(body, "bgprouter_wg_up 1") {
		t.Fatalf("no metrics served: %q", body)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("metrics server did not stop")
	}
}

func TestWGCertificateExpiryWarning(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	m, id, now := meshWithSite(t, false)
	// The site's certificate (from the rig) ends in an hour: inside the window.
	m.warnExpiry(now)
	if !strings.Contains(buf.String(), "certificate expires soon") || !strings.Contains(buf.String(), id.String()) {
		t.Fatalf("no warning: %q", buf.String())
	}
	buf.Reset()
	m.warnExpiry(now.Add(time.Hour)) // an hour later: not repeated within a day
	if buf.Len() != 0 {
		t.Fatalf("warned again within a day: %q", buf.String())
	}
	m.warnExpiry(now.Add(25 * time.Hour))
	// (the certificate has expired by then, and the warning is repeated once a day)
	if buf.Len() == 0 {
		t.Fatal("no repeat after a day")
	}
	// Our own certificate, far from expiry: silent.
	buf.Reset()
	m2, _, now2 := meshWithSite(t, false)
	m2.view.Store(&wgView{})
	m2.own.Store(&wgCert{SiteID: ip("10.255.0.1"), NotAfter: now2.Add(30 * 24 * time.Hour)})
	m2.warnExpiry(now2)
	if buf.Len() != 0 {
		t.Fatalf("warned about a certificate 30 days from expiry: %q", buf.String())
	}
	m2.own.Store(&wgCert{SiteID: ip("10.255.0.1"), NotAfter: now2.Add(6 * 24 * time.Hour)})
	m2.warnExpiry(now2)
	if !strings.Contains(buf.String(), "(this site)") {
		t.Fatalf("no warning for our own certificate: %q", buf.String())
	}
}

func TestShowWGSites(t *testing.T) {
	m, id, now := meshWithSite(t, true)
	m.own.Store(&wgCert{SiteID: ip("10.255.0.1"), Serial: 7, ASN: 65000, NotAfter: now.Add(10 * 24 * time.Hour)})
	st := m.sites(now)
	if len(st.Sites) != 1 || !st.Sites[0].Stale || st.Sites[0].AdvertAge != time.Minute || st.Sites[0].CertRemaining <= 0 || st.Own == nil {
		t.Fatalf("sites %+v", st)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) }))
	defer srv.Close()
	var out strings.Builder
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out, host: "r1"}
	if err := c.showWGSites(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"This site 10.255.0.1", "serial 7", "WireGuard mesh sites: 1", id.String(), "stale (no anchor vouches for it)", "advertisement 1m0s old"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}
