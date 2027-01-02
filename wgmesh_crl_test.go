package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testCRL(t testing.TB, root ed25519.PrivateKey, number uint64, issued time.Time, serials ...uint64) *wgCRL {
	t.Helper()
	raw, err := signMeshCRL(wgCRL{Number: number, Issued: issued, Serials: serials}, root)
	if err != nil {
		t.Fatal(err)
	}
	l, err := trustOf(root).verifyCRL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestMeshCRL(t *testing.T) {
	root := testKey(10)
	tr := trustOf(root)
	l := testCRL(t, root, 3, certNow, 9, 0, 1<<63, 2, 9)
	if !slices.Equal(l.Serials, []uint64{0, 2, 9, 1 << 63}) || l.Number != 3 || !l.Issued.Equal(certNow) {
		t.Fatalf("%+v", l)
	}
	for n := range l.raw {
		x := bytes.Clone(l.raw)
		x[n] ^= 1
		if _, err := tr.verifyCRL(x); err == nil {
			t.Fatalf("octet %d is not protected", n)
		}
	}
	if _, err := trustOf(testKey(66)).verifyCRL(l.raw); err == nil || !strings.Contains(err.Error(), "unknown root") {
		t.Error(err)
	}
	if _, err := signMeshCRL(wgCRL{Number: 0, Issued: certNow}, root); err == nil {
		raw, _ := signMeshCRL(wgCRL{Number: 0, Issued: certNow}, root)
		if _, err := tr.verifyCRL(raw); err == nil {
			t.Error("a list with the number 0")
		}
	}
	// at the limit of its size it still fits one UPDATE, and nothing larger is made
	serials := []uint64{}
	for n := uint64(1); ; n += 1 << 15 { // three octets each
		raw, err := signMeshCRL(wgCRL{Number: 1, Issued: certNow, Serials: append(serials, n)}, root)
		if err != nil {
			break
		}
		if serials = append(serials, n); len(raw) > crlMaxLen {
			t.Fatal(len(raw))
		}
	}
	if len(serials) < 1000 {
		t.Errorf("only %d serials fit", len(serials))
	}
	big := testCRL(t, root, 1, certNow, serials...)
	w := newMeshWorld(t)
	x := w.node(1, meshAnchorText).boot()
	x.b.mu.Lock()
	s := &session{peer: &Peer{cfg: NeighborConfig{RemoteAS: 65001}}, as4: true, families: map[afiSafi]bool{famIPv4: true}}
	s.peer.cfg.WGOverlay, s.peer.cfg.WGDiscovery = true, []string{"ipv4"}
	msg := x.m.crlUpdate(big, s)
	x.b.mu.Unlock()
	if msg == nil {
		t.Error("the largest list does not fit an UPDATE")
	}

	// which one of two replaces the other does not depend on who sees them in which order
	lists := []*wgCRL{l, big, testCRL(t, root, 3, certNow, 1), testCRL(t, root, 3, certNow.Add(time.Second), 7), testCRL(t, root, 2, certNow.Add(time.Hour))}
	var won *wgCRL
	for range 50 {
		rand.Shuffle(len(lists), func(i, j int) { lists[i], lists[j] = lists[j], lists[i] })
		var best *wgCRL
		for _, l := range lists {
			if l.newer(best) {
				best = l
			}
			if l.newer(l) {
				t.Fatal("newer than itself")
			}
		}
		if won != nil && won != best {
			t.Fatal("the order decides")
		}
		won = best
	}
	// a list governs the serials of its own root only
	tr = trustOf(root, testKey(12))
	tr.addList(l)
	id := func(k ed25519.PrivateKey) [8]byte { return rootKeyID(k.Public().(ed25519.PublicKey)) }
	if !tr.revokedSerial(id(root), 9) || tr.revokedSerial(id(testKey(12)), 9) || tr.revokedSerial(id(root), 3) {
		t.Error("who is revoked")
	}
}

// The commands: each list goes on from the last one.
func TestMeshCRLTool(t *testing.T) {
	rootDir, dir := t.TempDir(), filepath.Join(t.TempDir(), "keys")
	now := certNow
	call := func(stdin string, args ...string) (string, error) {
		var out bytes.Buffer
		err := runMeshTool(args, strings.NewReader(stdin), &out, now)
		return strings.TrimSpace(out.String()), err
	}
	pub, err := call("", "key", "generate", "-dir", rootDir, "ed25519", "ROOT")
	if err != nil {
		t.Fatal(err)
	}
	issue := func(args ...string) string {
		t.Helper()
		now = now.Add(time.Minute)
		out, err := call("", append([]string{"crl", "issue", "-dir", rootDir, "-root", "ROOT"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	one, two, three := issue("-revoke", "7,5"), issue("-revoke", "9"), issue("-remove", "7", "-number", "20")
	if out, err := call(three, "crl", "show"); err != nil || !strings.Contains(out, "List 20 ") || !strings.Contains(out, "Revoked: 5 9") {
		t.Error(out, err)
	}
	for _, bad := range [][]string{{"-revoke", "x"}, {"-remove", "7"}, {"-number", "20"}, {"-root", "NONE"}} {
		if out, err := call("", append([]string{"crl", "issue", "-dir", rootDir, "-root", "ROOT"}, bad...)...); err == nil || out != "" {
			t.Error(bad, out)
		}
	}
	for _, x := range []struct {
		list string
		ok   bool
	}{{two, true}, {one, false}, {two, false}, {three, true}, {one, false}, {"AAAA", false}, {"?", false}} {
		if _, err := call(x.list, "crl", "import", "-dir", dir); (err == nil) != x.ok {
			t.Errorf("import: %v, want success %v", err, x.ok)
		}
	}
	key, _ := base64.StdEncoding.DecodeString(pub)
	tr := &meshTrust{Roots: []ed25519.PublicKey{key}}
	tr.loadLists(&keyStore{dir: dir})
	if st := tr.listStatus(); len(st) != 1 || st[0].Number != 20 || !slices.Equal(st[0].Serials, []uint64{5, 9}) {
		t.Errorf("%+v", st)
	}
	// of a root that is not trusted, or damaged: it is not in force
	tr = trustOf(testKey(66))
	tr.loadLists(&keyStore{dir: dir})
	if len(tr.Lists) != 0 {
		t.Error("a list of a stranger")
	}
	p := filepath.Join(dir, crlName(rootKeyID(key)))
	if err := os.WriteFile(p, []byte("rubbish"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr = &meshTrust{Roots: []ed25519.PublicKey{key}}
	if tr.loadLists(&keyStore{dir: dir}); len(tr.Lists) != 0 {
		t.Error("a damaged list")
	}
}
