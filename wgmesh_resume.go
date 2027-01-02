package main

// What a restarted router still knows, and how its neighbors notice that it is back
// (docs/wg-mesh-internals.md, "Restart behaviour").
//
// A router that starts finds its sites in wg-enroll.json and wg-site-cache.json, but WireGuard
// has forgotten where they are. It learns that only from a site that calls, and a site calls
// only after 15 seconds of silence. wg-paths.json has the address at which each tunnel worked
// last, so that the router calls by itself. Nothing in it is believed for more than that: a
// wrong address costs a few packets, and WireGuard answers only to the key.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	wgPathKept    = time.Hour // an address that is older says little
	wgPathsMax    = 8192
	wgPathsSettle = 10 * time.Second // a change must last that long
	wgPathsEvery  = time.Minute      // and the file is not written more often than this
	wgPathsSeen   = 5 * time.Minute  // the times alone
	wgFileMax     = 64 << 20         // no file of the mesh is larger
	wgHighestMax  = 16384            // sites whose newest version is kept
)

// wgPathRow is where a tunnel of a site worked.
type wgPathRow struct {
	Device   string         `json:"device"`
	Site     netip.Addr     `json:"site"`
	Key      []byte         `json:"key"` // public
	Endpoint netip.AddrPort `json:"endpoint"`
	Seen     time.Time      `json:"seen"`
}

// wgPathStore belongs to the worker.
type wgPathStore struct {
	rows    map[string]wgPathRow // by "DEVICE/SITE"
	loaded  bool
	what    string // the rows without their times, as they are on the disk
	pending string // a change, and since when
	since   time.Time
	saved   time.Time
}

// readMeshFile reads a file of the mesh. None is no error, and gives nil.
func readMeshFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, wgFileMax+1))
	if err == nil && len(data) > wgFileMax {
		err = fmt.Errorf("it is larger than %d octets", wgFileMax)
	}
	if err == nil && data == nil {
		data = []byte{}
	}
	return data, err
}

func (s *wgPathStore) load(path string, now time.Time) {
	s.loaded, s.rows = true, map[string]wgPathRow{}
	data, err := readMeshFile(path)
	if data == nil && err == nil {
		return
	}
	var rows []wgPathRow
	if err == nil {
		err = json.Unmarshal(data, &rows)
	}
	if err != nil {
		slog.Warn("wireguard mesh: the addresses of the last run are not used", "file", path, "err", err)
		return
	}
	for _, r := range rows[:min(len(rows), wgPathsMax)] {
		if age := now.Sub(r.Seen); age < 0 || age > wgPathKept || len(r.Key) != 32 || !r.Site.IsValid() || !r.Endpoint.Addr().IsGlobalUnicast() || r.Endpoint.Port() == 0 {
			continue
		}
		s.rows[r.Device+"/"+r.Site.String()] = r
	}
	s.what, s.saved = s.text(), now
}

// text is the content without the times.
func (s *wgPathStore) text() string {
	data, _ := json.Marshal(s.list(true))
	return string(data)
}

func (s *wgPathStore) list(plain bool) []wgPathRow {
	out := make([]wgPathRow, 0, len(s.rows))
	for _, r := range s.rows {
		r.Seen = r.Seen.UTC().Truncate(time.Second)
		out = append(out, r)
	}
	if len(out) > wgPathsMax {
		slices.SortFunc(out, func(a, b wgPathRow) int { return b.Seen.Compare(a.Seen) })
		out = out[:wgPathsMax]
	}
	slices.SortFunc(out, func(a, b wgPathRow) int {
		return compareStr(a.Device+"/"+a.Site.String(), b.Device+"/"+b.Site.String())
	})
	if plain {
		for i := range out {
			out[i].Seen = time.Time{}
		}
	}
	return out
}

// works notes that a tunnel works, and over which address.
func (s *wgPathStore) works(name, device string, id netip.Addr, key [32]byte, at netip.AddrPort, now time.Time) {
	if s.rows == nil || !at.IsValid() {
		return
	}
	at = netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
	if r, ok := s.rows[name]; ok && r.Endpoint == at && [32]byte(r.Key) == key {
		r.Seen = now
		s.rows[name] = r
		return
	}
	s.rows[name] = wgPathRow{device, id, slices.Clone(key[:]), at, now}
}

// last is where the tunnel with this key worked last; not valid when nothing is known.
func (s *wgPathStore) last(name string, key [32]byte, now time.Time) netip.AddrPort {
	if r, ok := s.rows[name]; ok && [32]byte(r.Key) == key && now.Sub(r.Seen) <= wgPathKept {
		return r.Endpoint
	}
	return netip.AddrPort{}
}

// keep writes the file when something in it has changed and stayed so, and the times now and
// then. stop: the router ends, and what it knows is written at once.
func (s *wgPathStore) keep(path string, save func(string, []byte) error, now time.Time, stop bool) error {
	if !s.loaded {
		return nil
	}
	for name, r := range s.rows {
		if now.Sub(r.Seen) > wgPathKept {
			delete(s.rows, name)
		}
	}
	what := s.text()
	if what != s.pending {
		s.pending, s.since = what, now
	}
	age := now.Sub(s.saved)
	switch {
	case len(s.rows) == 0 && (s.what == "" || s.what == what):
		return nil
	case stop:
	case what == s.what && age < wgPathsSeen:
		return nil
	case what != s.what && (now.Sub(s.since) < wgPathsSettle || age < wgPathsEvery):
		return nil
	}
	data, err := json.Marshal(s.list(false))
	if err == nil {
		err = save(path, data)
	}
	if err != nil {
		return err
	}
	s.what, s.saved = what, now
	return nil
}

func (w *wgWorker) pathsFile() string {
	return filepath.Join(filepath.Dir(w.keys.dir), "wg-paths.json")
}

// stopping saves what the next process wants to know. The devices still exist.
func (w *wgWorker) stopping(now time.Time) {
	if err := w.paths.keep(w.pathsFile(), w.sys().save, now, true); err != nil {
		slog.Warn("wireguard mesh: cannot save the addresses of the sites", "err", err)
	}
}

// damaged puts a file aside that cannot be read, so that the operator can look at it, and the
// router starts fresh.
func meshFileDamaged(path string, err error) {
	slog.Warn("wireguard mesh: a damaged file is put aside, and the mesh starts without it", "file", path, "kept_as", path+".damaged", "err", err)
	if err := os.Rename(path, path+".damaged"); err != nil {
		slog.Warn("wireguard mesh: it cannot be put aside", "file", path, "err", err)
	}
}

// boundHighest forgets the versions of the sites that were silent for the longest time.
func boundHighest(m map[netip.Addr]wgVersion, in map[netip.Addr]*wgLearned) {
	if len(m) <= wgHighestMax {
		return
	}
	ids := make([]netip.Addr, 0, len(m))
	for id := range m {
		if in[id] == nil {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b netip.Addr) int {
		switch x, y := m[a].Seq, m[b].Seq; {
		case x < y:
			return -1
		case x > y:
			return 1
		}
		return a.Compare(b)
	})
	for _, id := range ids[:min(len(ids), len(m)-wgHighestMax)] {
		delete(m, id)
	}
}

// heardAgain runs when a control tunnel has made a new handshake. The other end may have been
// restarted: if our session is from before, it is dead, and a keepalive makes the other end say
// so now and not at the end of the hold time. Without a session, we try now. A connection from
// before that has not become a session goes: the other end's kernel took it when the router was
// stopping, so nothing of ours waits for an answer, and nobody will say that it is dead.
func (w *wgWorker) heardAgain(id netip.Addr, at, now time.Time) {
	was, known := w.shaken[id]
	if w.shaken == nil {
		w.shaken = map[netip.Addr]time.Time{}
	}
	if at.IsZero() || at.Equal(was) {
		return
	}
	w.shaken[id] = at
	if !known {
		return
	}
	w.nat.e.rebind(id, now)
	p := w.b.peerMap()[id]
	if p == nil || !p.cfg.overlay() {
		return
	}
	p.mu.Lock()
	s := p.est
	for c := range p.sessions {
		if s == nil && c.made.Before(at) {
			c.outlived.Store(true)
			c.close()
		}
	}
	p.mu.Unlock()
	if s != nil {
		s.enqueue(encodeKeepalive())
		return
	}
	w.callNow(id)
}

// rebind asks the relay of an anchor at once whether it still knows us.
func (e *mnPunch) rebind(anchor netip.Addr, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.pairs {
		for _, l := range p.legs {
			if l.anchor.ID == anchor && l.next.After(now) {
				l.next = now
			}
		}
	}
}
