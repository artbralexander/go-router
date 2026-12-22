//go:build linux

package main

import (
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Needs root and nft (skipped otherwise):
//
//	docker run --rm --cap-add NET_ADMIN -e NFTSET_N=300000 -v "$(pwd -W):/src" -w /src golang:1.24-alpine \
//	  sh -c 'apk add -q nftables && go test -count=1 -v -run NFTSetKernel .'

func needNft(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	if err := applyFirewall("table inet bgpr_t { set a { type ipv4_addr; flags interval; }; set b { type ipv6_addr; flags interval; }; }"); err != nil {
		t.Skip("no nftables here: ", err)
	}
	t.Cleanup(func() { _ = applyFirewall("delete table inet bgpr_t") })
}

func nftSetText(t *testing.T, set string) string {
	t.Helper()
	out, err := exec.Command("nft", "list", "set", "inet", "bgpr_t", set).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(out)), " ")
}

func TestNFTSetKernel(t *testing.T) {
	needNft(t)
	op := func(set string, v6, flush bool, del, add []string) nftSetOp {
		return nftSetOp{Family: "inet", Table: "bgpr_t", Set: set, V6: v6, Flush: flush, Del: testSpans(t, v6, del...), Add: testSpans(t, v6, add...)}
	}
	must := func(ops ...nftSetOp) {
		t.Helper()
		if err := nftSetApply(ops); err != nil {
			t.Fatal(err)
		}
	}
	want := func(set, text string) {
		t.Helper()
		if got := nftSetText(t, set); !strings.Contains(got, text) {
			t.Errorf("set %s: %s\nwant %s", set, got, text)
		}
	}
	must(op("a", false, false, nil, []string{"0.0.0.0/8", "192.0.2.1", "198.51.100.3-198.51.100.9", "224.0.0.0/3"}),
		op("b", true, false, nil, []string{"::1", "2001:db8::/32", "ff00::/8"}))
	want("a", "elements = { 0.0.0.0/8, 192.0.2.1, 198.51.100.3-198.51.100.9, 224.0.0.0/3 }")
	want("b", "elements = { ::1, 2001:db8::/32, ff00::/8 }")
	must(op("a", false, false, []string{"192.0.2.1", "224.0.0.0/3"}, []string{"192.0.2.0/24"}))
	want("a", "elements = { 0.0.0.0/8, 192.0.2.0/24, 198.51.100.3-198.51.100.9 }")
	must(op("a", false, true, nil, []string{"192.0.2.128/25"}))
	want("a", "elements = { 192.0.2.128/25 }")
	// a failed batch changes nothing
	if err := nftSetApply([]nftSetOp{op("a", false, true, nil, nil), op("missing", false, true, nil, nil)}); err == nil {
		t.Error("a set that does not exist was accepted")
	}
	want("a", "elements = { 192.0.2.128/25 }")
}

func randomSpans(n int, r *rand.Rand) []ipSpan {
	out := make([]ipSpan, 0, n)
	for range n {
		lo := uint64(1<<24+r.Uint32N(222<<24)) &^ 127
		out = append(out, ipSpan{ip128{0, lo}, ip128{0, lo + 63}})
	}
	return mergeSpans(out, false)
}

func TestNFTSetKernelLarge(t *testing.T) {
	needNft(t)
	n, _ := strconv.Atoi(os.Getenv("NFTSET_N"))
	if n == 0 {
		n = 20000
	}
	r := rand.New(rand.NewPCG(1, 2))
	old := randomSpans(n, r)
	apply := func(what string, o nftSetOp) {
		t.Helper()
		o.Family, o.Table, o.Set = "inet", "bgpr_t", "a"
		start := time.Now()
		if err := nftSetApply([]nftSetOp{o}); err != nil {
			t.Fatal(what, err)
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		t.Logf("%-28s %8d ranges %8s   go heap in use %d MB", what, len(o.Del)+len(o.Add), time.Since(start).Round(time.Millisecond), m.HeapInuse>>20)
	}
	apply("fill", nftSetOp{Add: old})
	cur := mergeSpans(append(append([]ipSpan{}, old[len(old)/50:]...), randomSpans(n/50, r)...), false)
	gone, added := diffSpans(old, cur)
	apply("2% changed, as a difference", nftSetOp{Del: gone, Add: added})
	apply("replace everything", nftSetOp{Flush: true, Add: cur})
}
