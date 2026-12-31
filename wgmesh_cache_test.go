package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cacheRig returns a mesh that has verified one site from a discovery session.
func cacheRig(t *testing.T) (*wgMesh, *session, netip.Addr, *pathAttrs, time.Time) {
	t.Helper()
	m, s, site, a, now := discoveryRig(t)
	n := prefixNLRI(netip.MustParsePrefix(wgHost(site.SiteID)))
	m.receive(s, n, a, now)
	if got := m.exchange(nil, now); got[site.SiteID] == nil || got[site.SiteID].stale {
		t.Fatal("live site missing or marked stale")
	}
	return m, s, site.SiteID, a, now
}

func TestWGSiteCacheStaleAfterLastAnchor(t *testing.T) {
	m, s, id, a, now := cacheRig(t)
	m.b.sessionDown(s)
	got := m.exchange(nil, now.Add(time.Minute))
	if got[id] == nil || !got[id].stale {
		t.Fatalf("site not kept as stale: %v", got[id])
	}
	// A fresh advertisement replaces the stale one.
	m.b.sessions[s] = struct{}{}
	m.receive(s, prefixNLRI(netip.MustParsePrefix(wgHost(id))), a, now.Add(2*time.Minute))
	if got := m.exchange(nil, now.Add(2*time.Minute)); got[id] == nil || got[id].stale {
		t.Fatal("fresh advertisement did not replace the stale site")
	}
}

// While no anchor is reachable, the sites come from the cache at every pass. That is no change:
// the overlay sessions must not send their VPN routes and ask for the neighbor's again.
func TestWGSiteCacheAtRest(t *testing.T) {
	m, s, id, a, now := cacheRig(t)
	peer := ip("10.255.0.77")
	direct := &session{peer: &Peer{addr: peer, cfg: NeighborConfig{RemoteAS: 4200000077, WGOverlay: true, WGVPN: []string{"ipv4-vpn"}}}, families: map[afiSafi]bool{famVPNv4: true}, refresh: true, adjOut: map[nlri]struct{}{}}
	m.b.sessions[direct] = struct{}{}
	passes := func(what string, want int) {
		t.Helper()
		was := len(direct.queue)
		for range 5 {
			now = now.Add(time.Second)
			m.publish(&wgView{sites: m.exchange(nil, now), members: map[netip.Addr]wgMember{peer: {4200000077, certRoleSpoke}}, control: map[netip.Addr]uint32{peer: 4200000077}})
		}
		if got := len(direct.queue) - was; got != want {
			t.Errorf("%s: %d messages, want %d", what, got, want)
		}
	}
	n := prefixNLRI(netip.MustParsePrefix(wgHost(id)))
	passes("first", 1)
	passes("at rest", 0)
	m.b.sessionDown(s)
	passes("the site goes stale", 1)
	passes("stale", 0)
	m.b.sessions[s] = struct{}{}
	m.receive(s, n, a, now)
	passes("it returns", 1)
	passes("at rest again", 0)
	m.b.sessionDown(s)
	passes("stale again", 1)
	m.cache[id].l.version.Seq++ // a newer version, vouched for by nobody any more
	m.cache[id] = &wgCached{l: m.cache[id].l, seen: now}
	m.highest[id] = m.cache[id].l.version
	passes("a new version", 1)
	passes("which stays", 0)
}

func TestWGSiteCacheLimits(t *testing.T) {
	t.Run("hold", func(t *testing.T) {
		m, s, id, _, now := cacheRig(t)
		m.b.sessionDown(s)
		m.cache[id].seen = now.Add(-2 * time.Hour) // the default hold is 24 h; shorten it
		m.cfg.WGMesh.SiteCacheHold = 1
		if got := m.exchange(nil, now); got[id] != nil || len(m.cache) != 0 {
			t.Fatal("site outlived the hold time")
		}
	})
	t.Run("expiry", func(t *testing.T) {
		m, s, id, _, now := cacheRig(t)
		m.b.sessionDown(s)
		if got := m.exchange(nil, now.Add(30*time.Minute)); got[id] == nil {
			t.Fatal("valid site dropped")
		}
		if got := m.exchange(nil, now.Add(2*time.Hour)); got[id] != nil {
			t.Fatal("expired certificate still served")
		}
	})
	t.Run("revoked", func(t *testing.T) {
		m, s, id, _, now := cacheRig(t)
		m.b.sessionDown(s)
		m.trust.Revoked[m.cache[id].l.cert.Serial] = true
		if got := m.exchange(nil, now); got[id] != nil {
			t.Fatal("revoked certificate still served")
		}
	})
	t.Run("newer version seen", func(t *testing.T) {
		m, s, id, _, now := cacheRig(t)
		m.b.sessionDown(s)
		v := m.highest[id]
		v.Seq++
		m.highest[id] = v
		if got := m.exchange(nil, now); got[id] != nil {
			t.Fatal("superseded version still served")
		}
	})
	t.Run("withdrawal by a settled session", func(t *testing.T) {
		m, s, id, _, now := cacheRig(t)
		m.withdraw(s, id)
		// The session has only just come up, so its silence is not a withdrawal yet.
		if got := m.exchange(nil, now.Add(time.Second)); got[id] == nil || !got[id].stale {
			t.Fatal("an unsettled session withdrew the cached site")
		}
		if got := m.exchange(nil, now.Add(wgCacheSettle+time.Second)); got[id] != nil {
			t.Fatal("a settled session's withdrawal did not remove the site")
		}
	})
	t.Run("disabled", func(t *testing.T) {
		m, s, id, _, now := cacheRig(t)
		m.cfg.WGMesh.SiteCacheOff = true
		m.b.sessionDown(s)
		if got := m.exchange(nil, now); got[id] != nil {
			t.Fatal("cache served while disabled")
		}
	})
}

func (m *wgMesh) withdraw(s *session, id netip.Addr) {
	m.b.mu.Lock()
	delete(s.wgIn, id)
	m.b.mu.Unlock()
}

func TestWGSiteCachePersistence(t *testing.T) {
	m, s, id, _, now := cacheRig(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "wg-site-cache.json")
	w := &wgWorker{wgMesh: m}
	w.saveCache(path, now)
	m.b.sessionDown(s)

	fresh := func() *wgMesh {
		m2, _, _, _, _ := discoveryRig(t)
		return m2
	}
	t.Run("rebuilds after a restart", func(t *testing.T) {
		m2 := fresh()
		m2.loadCache(path, now)
		got := m2.exchange(nil, now)
		if got[id] == nil || !got[id].stale || got[id].site.SiteID != id {
			t.Fatalf("cache not restored: %v", got[id])
		}
		if m2.highest[id] != m.highest[id] {
			t.Fatal("newest version not restored")
		}
	})
	t.Run("expired certificate", func(t *testing.T) {
		m2 := fresh()
		m2.loadCache(path, now.Add(2*time.Hour))
		if len(m2.cache) != 0 {
			t.Fatal("expired site loaded")
		}
	})
	t.Run("revoked certificate", func(t *testing.T) {
		m2 := fresh()
		m2.trust.Revoked[m.cache[id].l.cert.Serial] = true
		m2.loadCache(path, now)
		if len(m2.cache) != 0 {
			t.Fatal("revoked site loaded")
		}
	})
	t.Run("older than the hold", func(t *testing.T) {
		m2 := fresh()
		m2.cfg.WGMesh.SiteCacheHold = 1
		m2.loadCache(path, now.Add(1*time.Hour+time.Minute))
		if len(m2.cache) != 0 {
			t.Fatal("site older than the hold loaded")
		}
	})
	t.Run("tampered file", func(t *testing.T) {
		data, _ := os.ReadFile(path)
		bad := filepath.Join(dir, "bad.json")
		for i := range data {
			if data[i] == 'A' { // flip a base64 character inside the attribute
				data[i] = 'B'
				break
			}
		}
		os.WriteFile(bad, data, 0o600)
		m2 := fresh()
		m2.loadCache(bad, now)
		if len(m2.cache) != 0 {
			t.Fatal("a modified advertisement was accepted")
		}
	})
	t.Run("garbage", func(t *testing.T) {
		bad := filepath.Join(dir, "garbage.json")
		os.WriteFile(bad, []byte("{not json"), 0o600)
		m2 := fresh()
		m2.loadCache(bad, now)
		if len(m2.cache) != 0 {
			t.Fatal("garbage loaded")
		}
	})
	t.Run("no churn while unchanged", func(t *testing.T) {
		st1, _ := os.Stat(path)
		time.Sleep(20 * time.Millisecond)
		w.saveCache(path, now.Add(time.Second))
		st2, _ := os.Stat(path)
		if !st1.ModTime().Equal(st2.ModTime()) {
			t.Fatal("rewrote an unchanged cache")
		}
	})
}

// Routes do not outlive their BGP session: when an overlay session goes down its VPN routes
// are withdrawn at once, with or without the site cache.
func TestWGVPNRoutesDieWithSession(t *testing.T) {
	vc := VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, WG: &VRFWGConf{ListenPort: 51901}}
	r := newVRFRig(t, vc, &PolicyConfig{})
	r.v.idx = 8
	id := r.pe.peer.addr
	r.pe.peer.ibgp = false
	r.pe.peer.cfg = NeighborConfig{RemoteAS: 65002, WGOverlay: true, WGVPN: []string{"ipv4-vpn", "ipv6-vpn"}}
	m := newWGMesh(&Config{WGMesh: &WGMeshConfig{SiteID: "10.255.0.1"}}, r.global, r.m, nil)
	r.global.mesh = m
	remote := &wgSiteAdvert{PublicKey: [32]byte{1}, SiteID: id, Port: 51820, VRFs: []wgVRFEntry{{Port: 51901, RT: mustRT("65000:100")}}}
	v := &wgView{sites: map[netip.Addr]*wgLearned{id: {site: remote, asn: 65002}}, control: map[netip.Addr]uint32{id: 65002}, links: map[string]map[netip.Addr]int{"red": {id: 19}}}
	m.view.Store(v)
	a := peAttrs("65000:100")
	a.NextHop = id
	a.prepend(65002)
	p := pfx("10.44.0.0/24")
	n := r.v.vpnNLRI(prefixNLRI(p))
	n.RD = rdIP(id, 9)
	r.global.addPath(r.pe, n, a, mplsLabelField(4000, true))
	r.m.drain()
	if len(r.v.mrib.Selected()) != 1 {
		t.Fatal("route not installed")
	}

	r.global.sessionDown(r.pe)
	r.m.drain()
	if len(r.v.mrib.Selected()) != 0 {
		t.Fatal("route kept after its session went down")
	}
	for _, d := range r.global.dests {
		if d.best != nil {
			t.Fatalf("path left in the RIB: %+v", d.best)
		}
	}
}

func TestShowWGPathsMarksStale(t *testing.T) {
	st := wgPaths{Paths: []wgPathStatus{
		{Site: "10.255.0.2", Device: "wg-ctl", Endpoint: "192.0.2.2:51820", State: "up", Fingerprint: "ab12"},
		{Site: "10.255.0.3", Device: "wg-ctl", Endpoint: "192.0.2.3:51820", State: "up", Fingerprint: "cd34", Stale: true},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) }))
	defer srv.Close()
	var out strings.Builder
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out, host: "r1"}
	if err := c.showWGPaths(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	var fresh, stale string
	for _, l := range lines {
		switch {
		case strings.Contains(l, "site 10.255.0.2"):
			fresh = l
		case strings.Contains(l, "site 10.255.0.3"):
			stale = l
		}
	}
	if strings.Contains(fresh, "stale") || !strings.Contains(stale, "stale") {
		t.Fatalf("stale marker wrong:\n%s", out.String())
	}
}
