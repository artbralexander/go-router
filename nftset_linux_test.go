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

// The whole path in a kernel: rulesets of the compiler, reloaded while they hold a list.
func TestListSetsKernel(t *testing.T) {
	needNft(t)
	c, err := parseIOS(`router-id 192.0.2.2
address-list T1
object-group network G
 host 203.0.113.1
 address-list T1
object-group dynamic SEEN
ip nat service ftp
ip access-list extended WAN-IN
 deny ip object-group G any
 permit tcp any any eq 22 add-to-group SEEN
 permit tcp any any eq 25 connection-limit 5 per-source
 permit ip any any
ip access-list extended NATLIST
 permit ip object-group G any
interface eth0
 ip address 10.1.0.1/24
 ip nat inside
interface eth1
 ip address 192.0.2.2/24
 ip nat outside
 ip access-group WAN-IN in
ip nat inside source list NATLIST interface eth1 overload
`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runNft(clearFirewallScript) })
	n, _ := strconv.Atoi(os.Getenv("NFTSET_N"))
	if n == 0 {
		n = 20000
	}
	r := rand.New(rand.NewPCG(1, 2))
	set := func(ss []ipSpan) {
		addrLists.change(func(m map[string]*ipSet) { m["T1"] = &ipSet{v4: ss, v6: testSpans(t, true, "2001:db8::/32")} })
	}
	t.Cleanup(func() { addrLists.change(func(m map[string]*ipSet) { delete(m, "T1") }) })
	set(randomSpans(n, r))
	load := func(what string) {
		t.Helper()
		start := time.Now()
		if err := loadFirewall(c); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		t.Logf("%-32s %s", what, time.Since(start).Round(time.Millisecond))
	}
	handle := func(table string) (h int) {
		t.Helper()
		data, err := listSets.b.json("list", "sets")
		if err != nil {
			t.Fatal(err)
		}
		objs, err := parseNftObjects(data)
		if err != nil {
			t.Fatal(err)
		}
		return setHandle(objs, &kernelListSet{family: strings.Fields(table)[0], table: strings.Fields(table)[1], name: "og4_G"})
	}
	has := func(table, addr string) bool {
		f := strings.Fields(table)
		return exec.Command("nft", "get", "element", f[0], f[1], "og4_G", "{ "+addr+" }").Run() == nil
	}
	tables := []string{"inet bgprouter", "ip bgprouter_nat"}
	load("first load")
	first := map[string]int{}
	for _, tb := range tables {
		first[tb] = handle(tb)
		if first[tb] == 0 || !has(tb, "203.0.113.1") {
			t.Fatalf("%s: set %d", tb, first[tb])
		}
	}
	if err := exec.Command("nft", "add", "element", "inet", "bgprouter", "og4_SEEN", "{ 192.0.2.77 }").Run(); err != nil {
		t.Error(err)
	}
	for range 3 {
		load("reload")
	}
	for _, tb := range tables {
		if h := handle(tb); h != first[tb] {
			t.Errorf("%s: the set was written again (%d, was %d)", tb, h, first[tb])
		}
	}
	if err := exec.Command("nft", "get", "element", "inet", "bgprouter", "og4_SEEN", "{ 192.0.2.77 }").Run(); err != nil {
		t.Error("the learned member of a dynamic group was lost: ", err)
	}
	if out, err := exec.Command("nft", "-t", "list", "table", "inet", "bgprouter").Output(); err != nil || strings.Count(string(out), "chain input {") != 1 ||
		!strings.Contains(string(out), "ip saddr @og4_G") {
		t.Errorf("%v\n%s", err, out)
	}
	// element commands for other sets do not make nft read the large ones
	start := time.Now()
	for _, s := range []string{"delete element inet bgprouter og4_SEEN { 192.0.2.77 }\n", "flush set inet bgprouter og4_SEEN\nadd element inet bgprouter og4_SEEN { 192.0.2.78 }\n",
		"table ip bgpr_t2 {\n  map m {\n    type ipv4_addr : ipv4_addr;\n  }\n  set s {\n    type ipv4_addr;\n    flags interval;\n    auto-merge;\n    elements = { 10.0.0.0/25, 10.0.0.128/25 }\n  }\n}\nadd element ip bgpr_t2 m { 10.0.0.1 : 192.0.2.1 }\n",
		"add element ip bgpr_t2 m { 10.0.0.2 : 192.0.2.2 }\nflush set ip bgpr_t2 s\nadd element ip bgpr_t2 s { 10.0.1.0/24, 10.0.0.0/24 }\n", "delete element ip bgpr_t2 m { 10.0.0.1 }\n"} {
		if err := runNft(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	took := time.Since(start)
	t.Logf("%-32s %s", "five element commands", took.Round(time.Millisecond))
	if took > 5*time.Second {
		t.Error("nft read the large sets")
	}
	out, _ := exec.Command("nft", "list", "table", "ip", "bgpr_t2").Output()
	if got := strings.Join(strings.Fields(string(out)), " "); !strings.Contains(got, "elements = { 10.0.0.2 : 192.0.2.2 }") || !strings.Contains(got, "elements = { 10.0.0.0/23 }") {
		t.Errorf("%s", got)
	}
	_ = runNft("delete table ip bgpr_t2\n")
	set(append(testSpans(t, false, "0.0.0.0/8"), addrLists.get("T1").v4[1:]...))
	start = time.Now()
	listSetsChanged("T1")
	t.Logf("%-32s %s", "one range changed", time.Since(start).Round(time.Millisecond))
	for _, tb := range tables {
		if !has(tb, "0.1.2.3") || !has(tb, "203.0.113.1") {
			t.Errorf("%s: the change is missing", tb)
		}
	}
	start = time.Now()
	fwCounters.read()
	t.Logf("%-32s %s", "read the counters", time.Since(start).Round(time.Millisecond))

	// a new process finds the sets of the old one
	listSets.sets = map[string]*kernelListSet{}
	load("reload by a new process")
	if h := handle("inet bgprouter"); h != first["inet bgprouter"] || !has("inet bgprouter", "0.1.2.3") {
		t.Errorf("set %d, was %d", h, first["inet bgprouter"])
	}
	// the group loses its list and gets it back
	entries := c.ObjectGroups[0].Entries
	c.ObjectGroups[0].Entries = entries[:1]
	if err := bindObjectGroups(c); err != nil {
		t.Fatal(err)
	}
	load("without the list")
	if has("inet bgprouter", "0.1.2.3") || !has("inet bgprouter", "203.0.113.1") || listSets.active() {
		t.Error("the list is still there")
	}
	c.ObjectGroups[0].Entries = entries
	if err := bindObjectGroups(c); err != nil {
		t.Fatal(err)
	}
	load("with the list again")
	if !has("inet bgprouter", "0.1.2.3") || !has("inet bgprouter", "203.0.113.1") {
		t.Error("the list is missing")
	}
	if err := runNft(clearFirewallScript); err != nil || listSets.active() {
		t.Errorf("removal: %v", err)
	}
}
