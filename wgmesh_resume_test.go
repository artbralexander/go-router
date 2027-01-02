package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pathRows(t *testing.T, path string) (rows []wgPathRow) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &rows)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// Only an address that is recent, belongs to the same key and can be somebody's comes back.
func TestWGPathsLoad(t *testing.T) {
	path, now := filepath.Join(t.TempDir(), "wg-paths.json"), time.Now()
	key, other := [32]byte{1}, [32]byte{2}
	row := func(n int, k []byte, at string, age time.Duration) wgPathRow {
		return wgPathRow{"wg-ctl", ip(fmt.Sprintf("10.255.0.%d", n)), k, netip.MustParseAddrPort(at), now.Add(-age)}
	}
	data, _ := json.Marshal([]wgPathRow{
		row(1, key[:], "192.0.2.1:51820", time.Minute),
		row(2, key[:], "192.0.2.2:51820", wgPathKept+time.Second),
		row(3, key[:], "192.0.2.3:51820", -time.Hour), // the clock went back
		row(4, key[:31], "192.0.2.4:51820", 0),
		row(5, key[:], "127.0.0.1:51820", 0),
		row(6, key[:], "192.0.2.6:0", 0),
		{Device: "wg-ctl"},
	})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var s wgPathStore
	s.load(path, now)
	if len(s.rows) != 1 || s.last("wg-ctl/10.255.0.1", key, now) != netip.MustParseAddrPort("192.0.2.1:51820") {
		t.Errorf("rows: %+v", s.rows)
	}
	if s.last("wg-ctl/10.255.0.1", other, now).IsValid() {
		t.Error("the address of another key was used")
	}
	if s.last("wg-ctl/10.255.0.1", key, now.Add(wgPathKept)).IsValid() {
		t.Error("an old address was used")
	}
	for _, bad := range []string{"", "{", "[{\"key\":7}]", "null garbage"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		s = wgPathStore{}
		if s.load(path, now); len(s.rows) != 0 || !s.loaded {
			t.Errorf("%q: %+v", bad, s.rows)
		}
	}
	big := make([]wgPathRow, wgPathsMax+10)
	for i := range big {
		big[i] = wgPathRow{"wg-ctl", netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), key[:], netip.MustParseAddrPort("192.0.2.1:1"), now}
	}
	data, _ = json.Marshal(big)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s = wgPathStore{}
	if s.load(path, now); len(s.rows) != wgPathsMax {
		t.Errorf("%d rows", len(s.rows))
	}
}

// The file is written after a change that lasts, at a stop, and otherwise seldom.
func TestWGPathsWrites(t *testing.T) {
	path, now := filepath.Join(t.TempDir(), "wg-paths.json"), time.Now()
	writes := 0
	save := func(p string, data []byte) error { writes++; return writeFileAtomic(p, data) }
	var s wgPathStore
	s.load(path, now)
	key := [32]byte{1}
	run := func(d time.Duration, at func(i int) string) {
		for i := range int(d / time.Second) {
			now = now.Add(time.Second)
			s.works("wg-ctl/10.255.0.1", "wg-ctl", ip("10.255.0.1"), key, netip.MustParseAddrPort(at(i)), now)
			if err := s.keep(path, save, now, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	steady := func(int) string { return "192.0.2.1:51820" }
	run(20*time.Second, steady)
	if writes != 1 {
		t.Errorf("%d writes after the first path", writes)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the file is not private: %v %v", fi, err)
	}
	writes = 0
	run(time.Hour, steady)
	if writes < 10 || writes > 13 {
		t.Errorf("%d writes in an hour at rest", writes)
	}
	writes = 0
	run(time.Hour, func(i int) string { return fmt.Sprintf("192.0.2.1:%d", 1024+i%7) }) // a wild NAT
	if writes > 13 {
		t.Errorf("%d writes in an hour of changes", writes)
	}
	writes = 0
	run(10*time.Minute, func(i int) string { return fmt.Sprintf("192.0.2.1:%d", 1024+i/15) })
	if writes == 0 || writes > 10 {
		t.Errorf("%d writes in 10 minutes with a change every 15 seconds", writes)
	}
	s.works("wg-ctl/10.255.0.1", "wg-ctl", ip("10.255.0.1"), key, netip.MustParseAddrPort("192.0.2.9:9"), now)
	if err := s.keep(path, save, now, true); err != nil {
		t.Fatal(err)
	}
	if rows := pathRows(t, path); len(rows) != 1 || rows[0].Endpoint.String() != "192.0.2.9:9" {
		t.Errorf("after a stop: %+v", rows)
	}
}

// A choice that starts after a restart begins where the tunnel worked, and goes back to the
// preferred path when that works again.
func TestWGPathResumes(t *testing.T) {
	m, now := &WGMeshConfig{}, time.Now()
	opts := []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:51820"), netip.MustParseAddrPort("192.0.2.1:51820")}
	choices := map[string]*wgChoice{}
	ask := func(p wgPeerState, last netip.AddrPort) netip.AddrPort {
		_, ep, _ := wgChoose(choices, m, "wg-ctl", "10.255.0.1", opts, p, wgSense{last: last}, now)
		return ep
	}
	if ep := ask(wgPeerState{}, opts[1]); ep != opts[1] {
		t.Errorf("started at %v", ep)
	}
	// nothing there any more: the preferred path is tried after a moment
	for range 12 {
		now = now.Add(time.Second)
		ask(wgPeerState{Endpoint: opts[1]}, opts[1])
	}
	if ep := ask(wgPeerState{Endpoint: opts[0]}, opts[1]); ep != opts[0] {
		t.Errorf("stays at %v", ep)
	}
	clear(choices)
	if ep := ask(wgPeerState{}, netip.MustParseAddrPort("198.51.100.1:51820")); ep != opts[0] {
		t.Errorf("an address that the site does not advertise any more: %v", ep)
	}
}

// A control tunnel's new handshake may mean that the other end was restarted: the session says
// something at once. The first one that is seen says nothing.
func TestWGHeardAgain(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	w.wait("the session", func() bool { return len(a.sessions()) == 1 })
	p := a.b.peerMap()[b.id]
	w.mu.Lock()
	defer w.mu.Unlock()
	a.wk.shaken = nil
	now := time.Now()
	sent := func() uint64 { time.Sleep(200 * time.Millisecond); return uint64(p.msgOut.Load()) }
	was := sent()
	a.wk.heardAgain(b.id, now, now)
	a.wk.heardAgain(b.id, now, now.Add(time.Second))
	if n := sent(); n != was {
		t.Errorf("%d messages without a new handshake", n-was)
	}
	a.wk.heardAgain(b.id, now.Add(time.Second), now.Add(2*time.Second))
	if n := sent(); n != was+1 {
		t.Errorf("%d messages after a new handshake", n-was)
	}
}

// Files that cannot be read are put aside, and the mesh works again without them. What was
// revoked meanwhile does not come back from those that can.
func TestWGMeshDamagedFiles(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	b.net()
	c.net()
	w.wait("traffic", bothWays(b, c))
	for _, x := range []*meshNode{a, b} {
		x.halt(true)
		for _, f := range []string{"wg-mesh-state.json", "wg-site-cache.json", "wg-enroll.json", "wg-paths.json"} {
			p := filepath.Join(x.dir, f)
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("%s: %v", x.name, err)
			}
			if err := os.WriteFile(p, data[:len(data)/2], 0o600); err != nil {
				t.Fatal(err)
			}
		}
		x.boot()
		if x == b {
			b.net()
		}
		// first the files: right after the restart the routes of before may still be there
		for _, f := range []string{"wg-mesh-state.json", "wg-site-cache.json", "wg-enroll.json"} {
			w.wait(f+" of "+x.name+" put aside", func() bool {
				_, err := os.Stat(filepath.Join(x.dir, f+".damaged"))
				return err == nil
			})
		}
		w.wait("traffic without the files of "+x.name, bothWays(b, c))
	}

	a.halt(true)
	_, key := enKey(2)
	found := false
	for _, r := range pathRows(t, filepath.Join(a.dir, "wg-paths.json")) {
		found = found || r.Site == b.id && [32]byte(r.Key) == key
	}
	if !found {
		t.Error("the anchor has no address of the site in its file")
	}
	a.text = strings.Replace(a.text, " trust root-key", " trust revoke serial 2\n trust root-key", 1)
	a.boot()
	w.wait("the other site", func() bool { return len(a.sessions()) == 1 && a.sees(c) })
	w.mu.Lock()
	defer w.mu.Unlock()
	if a.peerOf("wg-ctl", key) != nil {
		t.Error("a revoked site has a peer again")
	}
}
