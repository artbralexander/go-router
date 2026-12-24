//go:build linux

package main

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every form of the table loads into the kernel, its maps are filled over netlink, a change
// of the settings keeps them, and nothing stays behind. Needs root and nft:
//
//	docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24-alpine \
//	  sh -c 'apk add -q nftables iproute2 && go test -count=1 -v -run CGNKernel .'
func TestCGNKernel(t *testing.T) {
	needNft(t)
	old := cgnStateFile
	cgnStateFile = filepath.Join(t.TempDir(), "cgnat.json")
	t.Cleanup(func() { cgnStateFile = old })
	g := newCGNEngine(cgnKernel{})
	t.Cleanup(func() { _ = g.configure(nil) })
	apply := func(text string) *cgnPlan {
		t.Helper()
		p := mustPlan(t, text)
		if err := g.configure(p); err != nil {
			t.Fatalf("%v\n%s", err, p.Rules)
		}
		return p
	}
	table := func(args ...string) string {
		out, _ := exec.Command("nft", append(args, "list", "table", "ip", cgnTable)...).CombinedOutput()
		return string(out)
	}
	p := apply(cgnOn)
	k := cgnKey{0, addrToU32(ip("10.0.0.7"))}
	pool := g.pools["SUBS"]
	if !pool.assign(k, time.Now()) {
		t.Fatal("no block")
	}
	g.flush(time.Now())
	if s := table(); g.refill || !strings.Contains(s, "10.0.0.7 : 198.51.100.1 . 1024-1087") {
		t.Fatalf("%s\n%s", g.kernelErr, s)
	}
	// the block changes in place
	s := pool.subs[k]
	b := pool.freeBlock(s.addr, time.Now())
	pool.take(s, b, time.Now())
	s.cur = b
	pool.mark(s)
	g.flush(time.Now())
	if s := table(); g.refill || !strings.Contains(s, "10.0.0.7 : 198.51.100.1 . 1088-1151") {
		t.Fatalf("%s\n%s", g.kernelErr, s)
	}
	// who asks
	set := "w_" + p.Views[0].ID
	if err := applyFirewall("add element ip " + cgnTable + " " + set + " { 10.0.0.8 timeout 20s, 10.0.0.9 timeout 20s }"); err != nil {
		t.Fatal(err)
	}
	if hosts, err := g.backend.asking(set); err != nil || len(hosts) != 2 || !slices.Contains(hosts, addrToU32(ip("10.0.0.9"))) {
		t.Errorf("asking: %v %v", hosts, err)
	}
	limits := "ip nat translation max-entries all-host 100\nip nat translation max-entries host 10.0.0.9 5\n"
	eim := "no ip nat settings support mapping outside\nip nat hairpin\n"
	det := "ip nat pool D 203.0.113.65 203.0.113.68 prefix-length 24\nip nat inside source deterministic 10.9.0.0/24 pool D\n"
	vrfs := strings.Replace(natVRFConfig, "access-list 1 ", "ip nat pool P 198.51.100.1 198.51.100.2 prefix-length 24\nip nat inside source list 3 pool P vrf red overload\naccess-list 3 permit any\naccess-list 1 ", 1) +
		"ip nat settings mode cgn\nip nat settings pap bpa\nip nat translation max-entries vrf red 3\nip nat translation max-entries all-host 9\n"
	for _, text := range []string{cgnOn + limits, cgnOn + eim, cgnOn + eim + limits + det, cgnOn + det, cgnBase + limits,
		cgnBase + "ip nat settings mode cgn\nip nat settings pap\n", strings.Replace(cgnOn, "prefix-length 24", "prefix-length 24 fully-random", 1),
		cgnOn + "nat source rule 5\n outbound-interface name eth0\n destination address 192.0.2.0/24\n exclude\n!\n", vrfs, vrfs + eim, cgnOn} {
		apply(text)
		if g.refill || g.kernelErr != "" {
			t.Fatal(g.kernelErr)
		}
	}
	if s := table(); !strings.Contains(s, "chain post") || strings.Contains(s, "eim_") || strings.Contains(s, "full_") {
		t.Errorf("left from an earlier configuration:\n%s", s)
	}
	// the set of a full VRF
	p = apply(vrfs)
	z := p.ZoneLimits[0].Zone
	for _, n := range []int{3, 0} {
		g.zoneConns[z] = n
		g.flush(time.Now())
		if full := strings.Contains(table(), "0.0.0.0/0") || strings.Contains(table(), "0.0.0.0-255.255.255.255"); full != (n == 3) || g.refill {
			t.Errorf("%d connections: %s\n%s", n, g.kernelErr, table())
		}
	}
	apply(cgnBase)
	if s := table(); !strings.Contains(s, "No such file") {
		t.Errorf("left behind:\n%s", s)
	}
	n := map[string]uint64{}
	if err := cgnCountersFn(n); err != nil || len(n) != 0 {
		t.Errorf("%v %v", err, n)
	}
}
