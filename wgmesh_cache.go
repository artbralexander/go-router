package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// The site cache keeps verified site advertisements (public data) so the mesh survives
// losing every anchor. While at least one discovery session has been up for a moment, the
// sessions are the truth and a withdrawal removes a site at once. When none is, a cached
// site stays, marked stale, until its certificate expires, it is revoked, or the hold
// time since a session last vouched for it runs out. A fresh advertisement replaces the
// stale one and the newest-version rule still applies.

// wgCacheSettle is how long a discovery session must have been up before its silence about
// a cached site counts as a withdrawal. It covers the time the anchor needs to send its table.
const wgCacheSettle = 20 * time.Second

// wgCacheSave is how often a still-live site's last-seen time is written to disk.
const wgCacheSave = 5 * time.Minute

type wgCached struct {
	l    *wgLearned
	seen time.Time // last time a discovery session vouched for the site
	// stale is l as the view shows it while nobody vouches for it. It is the same one until
	// something in it changes: publish takes another pointer for a change of the site.
	stale *wgLearned
}

// wgCacheFile is the on-disk form: the raw attribute and who sent it. Everything else is
// derived again by verifyAdvert on load, because the file is not trusted.
type wgCacheFile struct {
	Site string    `json:"site"`
	From string    `json:"from"`
	ASN  uint32    `json:"asn"`
	Seen time.Time `json:"seen"`
	Attr []byte    `json:"attr"`
}

// mergeCache runs under the BGP lock with the sites the live sessions vouch for.
func (m *wgMesh) mergeCache(live map[netip.Addr]*wgLearned, now time.Time) map[netip.Addr]*wgLearned {
	hold := m.cfg.WGMesh.siteCacheHold()
	if hold == 0 {
		m.cache = nil
		return live
	}
	if m.cache == nil {
		m.cache = map[netip.Addr]*wgCached{}
	}
	if m.settled == nil {
		m.settled = map[*session]time.Time{}
	}
	settled := false
	for s := range m.b.sessions {
		if !s.peer.cfg.discovery() {
			continue
		}
		first, ok := m.settled[s]
		if !ok {
			first = now
			m.settled[s] = now
		}
		if now.Sub(first) >= wgCacheSettle {
			settled = true
		}
	}
	for s := range m.settled {
		if _, ok := m.b.sessions[s]; !ok {
			delete(m.settled, s)
		}
	}
	for id, r := range live {
		if e := m.cache[id]; e == nil || e.l.version != r.version || e.l.from != r.from {
			m.cache[id] = &wgCached{l: r, seen: now}
		} else {
			e.seen = now
		}
	}
	out := live
	for id, e := range m.cache {
		if live[id] != nil {
			continue
		}
		c := e.l
		switch {
		case settled, now.Sub(e.seen) > hold, !m.trust.holds(c.cert, now), m.highest[id] != c.version:
			delete(m.cache, id)
			continue
		}
		if len(out) == len(live) {
			out = make(map[netip.Addr]*wgLearned, len(live)+1)
			for k, v := range live {
				out[k] = v
			}
		}
		if e.stale == nil || !e.stale.staleSince.Equal(e.seen) {
			st := *c
			st.stale, st.staleSince = true, e.seen
			e.stale = &st
		}
		out[id] = e.stale
	}
	return out
}

// loadCache reads the persisted cache and puts every site that still verifies back.
func (m *wgMesh) loadCache(path string, now time.Time) {
	m.cacheOK = true
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("wireguard mesh: site cache unreadable", "err", err)
		}
		return
	}
	var rows []wgCacheFile
	if err := json.Unmarshal(data, &rows); err != nil {
		slog.Warn("wireguard mesh: site cache ignored", "err", err)
		return
	}
	hold := m.cfg.WGMesh.siteCacheHold()
	m.b.mu.Lock()
	defer m.b.mu.Unlock()
	if hold == 0 {
		return
	}
	if m.cache == nil {
		m.cache = map[netip.Addr]*wgCached{}
	}
	for _, r := range rows {
		id, err1 := netip.ParseAddr(r.Site)
		from, err2 := netip.ParseAddr(r.From)
		if err1 != nil || err2 != nil || id == m.id || now.Sub(r.Seen) > hold || r.ASN == 0 || len(r.Attr) == 0 {
			continue
		}
		a := &pathAttrs{Origin: originIGP, TunnelEncap: r.Attr}
		a.prepend(r.ASN)
		site, cert, v, why := m.verifyAdvert(id, a, now)
		if why != "" || m.trust.Revoked[cert.Serial] {
			slog.Info("wireguard mesh: cached site dropped", "site", id, "reason", why)
			continue
		}
		m.highest[id] = v
		m.cache[id] = &wgCached{l: &wgLearned{site: site, cert: cert, attrs: a, version: v, from: from, asn: r.ASN, at: r.Seen}, seen: r.Seen}
	}
}

// saveCache writes the cache when its contents changed, or when a live site's last-seen
// time is older on disk than wgCacheSave.
func (w *wgWorker) saveCache(path string, now time.Time) error {
	w.b.mu.Lock()
	var rows []wgCacheFile
	for id, e := range w.cache {
		rows = append(rows, wgCacheFile{Site: id.String(), From: e.l.from.String(), ASN: e.l.asn, Seen: e.seen.UTC().Truncate(time.Second), Attr: e.l.attrs.TunnelEncap})
	}
	w.b.mu.Unlock()
	slices.SortFunc(rows, func(a, b wgCacheFile) int {
		if c := compareStr(a.Site, b.Site); c != 0 {
			return c
		}
		return compareStr(a.From, b.From)
	})
	key := make([]wgCacheFile, len(rows))
	copy(key, rows)
	for i := range key {
		key[i].Seen = time.Time{}
	}
	enc, _ := json.Marshal(key)
	if string(enc) == w.cacheKey && now.Sub(w.cacheSaved) < wgCacheSave {
		return nil
	}
	if len(rows) == 0 && w.cacheKey == "" && w.cacheSaved.IsZero() {
		w.cacheKey, w.cacheSaved = string(enc), now
		return nil
	}
	data, err := json.Marshal(rows)
	if err == nil {
		err = w.sys().save(path, data)
	}
	if err != nil {
		return err
	}
	w.cacheKey, w.cacheSaved = string(enc), now
	return nil
}

func compareStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// writeFileAtomic replaces path with data through a synced temporary file and a rename.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".wg-cache-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
