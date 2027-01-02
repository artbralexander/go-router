package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Observability of the WireGuard mesh: a Prometheus text endpoint (off unless
// "metrics listen" is configured), a warning before a certificate expires, and
// "show wireguard mesh sites".

// certWarnWindow is how far ahead of expiry the log starts warning, and certWarnEvery how
// often it repeats the warning for the same certificate.
const (
	certWarnWindow = 7 * 24 * time.Hour
	certWarnEvery  = 24 * time.Hour
)

// rejectCategory maps the reason text of a refused advertisement to a short, fixed label,
// so the metric has a bounded set of series (the text names sites and addresses).
func rejectCategory(why string) string {
	for _, c := range []struct{ sub, label string }{
		{"not a host route", "not-host-route"},
		{"discovery not enabled", "family-disabled"},
		{"site ID is not", "bad-site-id"},
		{"our own site", "own-site"},
		{"speaks for itself", "not-its-own"},
		{"AS path loop", "as-path"},
		{"first AS", "first-as"},
		{"maximum-prefix", "max-prefix"},
		{"no tunnel encapsulation", "no-attribute"},
		{"tunnel encapsulation attribute", "bad-attribute"},
		{"site advertisement:", "bad-advertisement"},
		{"no WireGuard advertisement", "bad-advertisement"},
		{"does not match the prefix", "bad-advertisement"},
		{"next key", "next-key"},
		{"configured anchor", "anchor-mismatch"},
		{"unusable endpoint", "bad-endpoint"},
		{"older than", "old-version"},
		{"revocation list", "revocation-list"},
		{"its issuer (serial", "issuer-revoked"},
		{"revoked", "revoked"},
		{"expired", "expired"},
		{"not yet valid", "expired"},
		{"its issuer belongs", "bad-issuer"},
		{"of the issuer", "bad-issuer"},
		{"what the root allows", "bad-issuer"},
		{"what the issuer may", "bad-issuer"},
		{"the time of its token", "bad-issuer"},
		{"of the root in it", "bad-issuer"},
		{"of the join token in it", "bad-issuer"},
		{"signature", "bad-signature"},
		{"advertised from AS", "asn-mismatch"},
		{"certificate", "certificate"},
		{"VRF", "route-target"},
	} {
		if strings.Contains(why, c.sub) {
			return c.label
		}
	}
	return "other"
}

func (m *wgMesh) countReject(why string) {
	m.rejMu.Lock()
	if m.rejBy == nil {
		m.rejBy = map[string]uint64{}
	}
	m.rejBy[rejectCategory(why)]++
	m.rejMu.Unlock()
}

func (m *wgMesh) rejectCounts() map[string]uint64 {
	m.rejMu.Lock()
	defer m.rejMu.Unlock()
	out := make(map[string]uint64, len(m.rejBy))
	for k, v := range m.rejBy {
		out[k] = v
	}
	return out
}

// warnExpiry logs a warning for our own certificate and for every known site whose
// certificate ends within certWarnWindow, once a day for each.
func (m *wgMesh) warnExpiry(now time.Time) {
	check := func(who string, c *wgCert) {
		left := c.NotAfter.Sub(now)
		if left > expiryWarning(c) {
			delete(m.warned, who)
			return
		}
		if last, ok := m.warned[who]; ok && now.Sub(last) < certWarnEvery {
			return
		}
		if m.warned == nil {
			m.warned = map[string]time.Time{}
		}
		m.warned[who] = now
		slog.Warn("wireguard mesh: certificate expires soon", "site", who, "serial", c.Serial, "expires", c.NotAfter.UTC().Format(time.RFC3339), "remaining", left.Round(time.Minute))
	}
	if own := m.own.Load(); own != nil {
		check(own.SiteID.String()+" (this site)", own)
	}
	for id, r := range m.view.Load().sites {
		check(id.String(), r.cert)
	}
}

func esc(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// metrics renders the Prometheus text exposition of the mesh at time now.
func (m *wgMesh) metrics(now time.Time) string {
	var b strings.Builder
	head := func(name, typ, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	v := m.view.Load()
	head("bgprouter_wg_up", "gauge", "1 when the mesh is running, 0 when it is idle.")
	up := 1
	if v.problem != "" {
		up = 0
	}
	fmt.Fprintf(&b, "bgprouter_wg_up %d\n", up)

	paths := slices.Clone(v.paths)
	slices.SortFunc(paths, func(x, y wgPathStatus) int {
		if c := strings.Compare(x.Device, y.Device); c != 0 {
			return c
		}
		return strings.Compare(x.Site, y.Site)
	})
	head("bgprouter_wg_handshake_age_seconds", "gauge", "Seconds since the last WireGuard handshake with a site on a device; absent if never.")
	for _, p := range paths {
		if !p.LastHandshake.IsZero() {
			fmt.Fprintf(&b, "bgprouter_wg_handshake_age_seconds{device=\"%s\",site=\"%s\"} %.0f\n", esc(p.Device), esc(p.Site), max(0, now.Sub(p.LastHandshake).Seconds()))
		}
	}
	head("bgprouter_wg_path_probe", "gauge", "The result of the last probe of the preferred path (1 for the current result).")
	for _, p := range paths {
		if p.Result != "" {
			fmt.Fprintf(&b, "bgprouter_wg_path_probe{device=\"%s\",site=\"%s\",result=\"%s\"} 1\n", esc(p.Device), esc(p.Site), esc(p.Result))
		}
	}
	head("bgprouter_wg_path_probe_backoff_seconds", "gauge", "The current interval between probes of the preferred path.")
	for _, p := range paths {
		if p.Backoff > 0 {
			fmt.Fprintf(&b, "bgprouter_wg_path_probe_backoff_seconds{device=\"%s\",site=\"%s\"} %d\n", esc(p.Device), esc(p.Site), p.Backoff)
		}
	}

	head("bgprouter_wg_rejected_adverts_total", "counter", "Site advertisements refused, by reason.")
	counts := m.rejectCounts()
	reasons := make([]string, 0, len(counts))
	for r := range counts {
		reasons = append(reasons, r)
	}
	slices.Sort(reasons)
	for _, r := range reasons {
		fmt.Fprintf(&b, "bgprouter_wg_rejected_adverts_total{reason=\"%s\"} %d\n", r, counts[r])
	}

	fresh, stale := 0, 0
	for _, s := range v.sites {
		if s.stale {
			stale++
		} else {
			fresh++
		}
	}
	head("bgprouter_wg_sites", "gauge", "Known sites, by whether a discovery session vouches for them.")
	fmt.Fprintf(&b, "bgprouter_wg_sites{state=\"fresh\"} %d\nbgprouter_wg_sites{state=\"stale\"} %d\n", fresh, stale)
	head("bgprouter_wg_stale_sites", "gauge", "Sites served from the cache because no anchor is reachable.")
	fmt.Fprintf(&b, "bgprouter_wg_stale_sites %d\n", stale)

	es := m.enroll.status(now)
	head("bgprouter_wg_enroll_requests_total", "counter", "Enrollment requests that reached this anchor, by result.")
	for _, k := range sortedKeys(es.Requests) {
		fmt.Fprintf(&b, "bgprouter_wg_enroll_requests_total{result=\"%s\"} %d\n", k, es.Requests[k])
	}
	head("bgprouter_wg_enrolled_sites", "gauge", "Sites enrolled with this anchor.")
	fmt.Fprintf(&b, "bgprouter_wg_enrolled_sites %d\n", len(es.Sites))
	head("bgprouter_wg_anchor_enrolled", "gauge", "1 when this router is enrolled with the anchor and has a tunnel to it.")
	for _, a := range es.Anchors {
		up := 0
		if a.State == "enrolled" {
			up = 1
		}
		fmt.Fprintf(&b, "bgprouter_wg_anchor_enrolled{anchor=\"%s\"} %d\n", esc(a.Address), up)
	}

	m.natMetrics(&b, head, now)

	m.b.mu.Lock()
	lists := m.trust.listStatus()
	m.b.mu.Unlock()
	head("bgprouter_wg_revocation_list", "gauge", "Number of the revocation list in force, by root.")
	for _, l := range lists {
		fmt.Fprintf(&b, "bgprouter_wg_revocation_list{root=\"%s\"} %d\n", l.Root, l.Number)
	}
	if i := m.issuerSt.Load(); i != nil && i.Serial != 0 {
		head("bgprouter_wg_issuer_expiry_seconds", "gauge", "Seconds until the certificate of this anchor's issuer expires.")
		fmt.Fprintf(&b, "bgprouter_wg_issuer_expiry_seconds %.0f\n", i.Expires.Sub(now).Seconds())
	}

	configured, established := m.b.directCount()
	head("bgprouter_wg_direct_sessions", "gauge", "Automatic direct eBGP sessions.")
	fmt.Fprintf(&b, "bgprouter_wg_direct_sessions{state=\"configured\"} %d\nbgprouter_wg_direct_sessions{state=\"established\"} %d\n", configured, established)

	head("bgprouter_wg_cert_expiry_seconds", "gauge", "Seconds until a certificate expires (negative: already expired).")
	if own := m.own.Load(); own != nil {
		fmt.Fprintf(&b, "bgprouter_wg_cert_expiry_seconds{site=\"%s\",self=\"true\"} %.0f\n", esc(own.SiteID.String()), own.NotAfter.Sub(now).Seconds())
	}
	ids := make([]netip.Addr, 0, len(v.sites))
	for id := range v.sites {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(x, y netip.Addr) int { return x.Compare(y) })
	for _, id := range ids {
		fmt.Fprintf(&b, "bgprouter_wg_cert_expiry_seconds{site=\"%s\",self=\"false\"} %.0f\n", esc(id.String()), v.sites[id].cert.NotAfter.Sub(now).Seconds())
	}
	return b.String()
}

// serveMetrics serves /metrics on addr until ctx ends.
func (m *wgMesh) serveMetrics(ctx context.Context, addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprint(w, m.metrics(time.Now()))
	})
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Warn("wireguard mesh: metrics endpoint not started", "addr", addr, "err", err)
		return
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	slog.Info("wireguard mesh: metrics endpoint", "addr", addr)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	_ = srv.Serve(ln)
}

// wgSiteStatus is one row of "show wireguard mesh sites".
type wgSiteStatus struct {
	Site, Role, Fingerprint, From, NextKey string
	ASN, Epoch                             uint32
	Serial                                 uint64
	Stale, Direct                          bool
	List                                   uint64 `json:",omitempty"` // number of the revocation list that it has in force
	Expires                                time.Time
	CertRemaining, AdvertAge               time.Duration
}

type wgSites struct {
	Sites []wgSiteStatus
	Own   *wgSiteStatus
}

func certRoleName(r uint8) string {
	if r == certRoleAnchor {
		return "anchor"
	}
	return "spoke"
}

// sites lists every site the mesh knows, with certificate expiry and the age of the
// advertisement it came from.
func (m *wgMesh) sites(now time.Time) wgSites {
	var out wgSites
	v := m.view.Load()
	direct := map[netip.Addr]bool{}
	for a, p := range m.b.peerMap() {
		if p.cfg.WGDirect {
			direct[a] = true
		}
	}
	for id, r := range v.sites {
		row := wgSiteStatus{Site: id.String(), Role: certRoleName(r.cert.Role), Fingerprint: keyFingerprint(r.site.PublicKey[:]), From: r.from.String(),
			ASN: r.cert.ASN, Epoch: r.site.Epoch, Serial: r.cert.Serial, Stale: r.stale, Direct: direct[id],
			Expires: r.cert.NotAfter, CertRemaining: r.cert.NotAfter.Sub(now).Round(time.Second)}
		if !r.at.IsZero() {
			row.AdvertAge = now.Sub(r.at).Round(time.Second)
		}
		row.List = r.site.listOf(r.cert.RootID)
		if r.site.NextKey != nil {
			row.NextKey = keyFingerprint(r.site.NextKey[:])
		}
		out.Sites = append(out.Sites, row)
	}
	slices.SortFunc(out.Sites, func(x, y wgSiteStatus) int { return strings.Compare(x.Site, y.Site) })
	if own := m.own.Load(); own != nil {
		out.Own = &wgSiteStatus{Site: own.SiteID.String(), Role: certRoleName(own.Role), ASN: own.ASN, Serial: own.Serial,
			Expires: own.NotAfter, CertRemaining: own.NotAfter.Sub(now).Round(time.Second)}
	}
	return out
}
