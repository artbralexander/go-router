package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const ldpLabelIOS = `hostname asbr1
router-id 192.0.2.1
!
ip prefix-list LOOPS seq 5 permit 192.0.2.0/24 ge 32
!
mpls ldp label
 allocate global host-routes
 allocate global prefix-list LOOPS
!
interface eth1
 mpls ip
!
end
`

func TestLDPLabelAllocIOS(t *testing.T) {
	c, err := parseIOS(ldpLabelIOS)
	if err != nil {
		t.Fatal(err)
	}
	if !c.MPLS.HostRoutesOnly || c.MPLS.LabelAlloc == nil || c.MPLS.LabelAlloc.PrefixList != "LOOPS" {
		t.Fatalf("parsed %+v", c.MPLS)
	}
	text := renderIOS(c)
	if !strings.Contains(text, "mpls ldp label\n allocate global host-routes\n allocate global prefix-list LOOPS\n") {
		t.Fatalf("rendered:\n%s", text)
	}
	again, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(again.MPLS, c.MPLS) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	// the one-line form of earlier releases still parses
	one, err := parseIOS("router-id 192.0.2.1\nip prefix-list LOOPS seq 5 permit 192.0.2.0/24 ge 32\n" +
		"mpls ldp label allocate global host-routes\nmpls ldp label allocate global prefix-list LOOPS\ninterface eth1\n mpls ip\nend\n")
	if err != nil || !reflect.DeepEqual(one.MPLS, c.MPLS) {
		t.Fatalf("one-line form: %v %+v", err, one.MPLS)
	}
	if _, err := parseIOS("router-id 192.0.2.1\nmpls ldp label\n allocate global prefix-list NOSUCH\ninterface eth1\n mpls ip\nend\n"); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("undefined prefix-list: %v", err)
	}
	// BGP admission is not a thing: the old extension's keywords do not parse
	if _, err := parseIOS("router-id 192.0.2.1\nmpls ldp label\n allocate global bgp-maximum 10\nend\n"); err == nil {
		t.Error("accepted bgp-maximum")
	}
	// the filter changes in place: it is not part of LDP's restart spec
	plain, _ := parseIOS("router-id 192.0.2.1\nmpls ldp label allocate global host-routes\ninterface eth1\n mpls ip\nend\n")
	if !reflect.DeepEqual(ldpRestartSpec(plain.MPLS), ldpRestartSpec(c.MPLS)) {
		t.Error("the prefix-list restarts LDP")
	}
	if reflect.DeepEqual(ldpAllocSpec(plain), ldpAllocSpec(c)) {
		t.Error("the allocation unit does not see the prefix-list")
	}
	a := compileLDPAlloc(c)
	for p, want := range map[string]bool{"192.0.2.9/32": true, "192.0.2.0/24": false, "198.51.100.1/32": false} {
		if got := a.permits(netip.MustParsePrefix(p)); got != want {
			t.Errorf("permits %s = %v", p, got)
		}
	}
	if !(*ldpAllocConf)(nil).permits(netip.MustParsePrefix("10.0.0.0/8")) {
		t.Error("no filter must permit everything eligible")
	}
}

func TestLDPEligibleProtocols(t *testing.T) {
	l := &LDP{cfg: &MPLSConfig{}}
	for proto, want := range map[string]bool{"connected": true, "static": true, "ospf": true, "isis": true,
		"bgp": false, "rip": false, "kernel": false, "leak": false} {
		r := &Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Proto: proto}
		if got := l.ldpFECRoute(r); got != want {
			t.Errorf("%s: %v", proto, got)
		}
	}
	for _, p := range []string{"0.0.0.0/0", "2001:db8::/32", "224.0.0.0/4"} {
		if l.ldpFECRoute(&Route{Prefix: netip.MustParsePrefix(p), Proto: "static"}) {
			t.Errorf("%s bound", p)
		}
	}
}

// Three routers in three autonomous systems, eBGP between them and LDP on the
// links, no IGP: the transport addresses are reachable through BGP routes only.
// LDP forms its sessions all the same (it knows nothing of ASes), binds the
// connected and static routes and never a BGP route, says why, follows next
// hop changes and withdrawals, and finds a neighbor by its hello source when
// the neighbor's address list leaves its interface address out.
func TestLDPAcrossEBGP(t *testing.T) {
	t.Parallel()
	if ln, err := net.Listen("tcp4", "127.0.21.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	a := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.21.1", map[string]string{"ab": "10.21.1.1/24"})
	b := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.21.2", map[string]string{"ab": "10.21.1.2/24", "bc": "10.21.2.1/24", "bd": "10.21.3.1/24"})
	c := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.21.3", map[string]string{"bc": "10.21.2.2/24"})
	d := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.21.4", map[string]string{"bd": "10.21.3.2/24"})
	b.net.mu.Lock()
	b.net.hideIfAddrs = true
	b.net.mu.Unlock()
	ebgp := func(r *ldpTestRouter, prefix, nh string) {
		r.rib.Set(&Route{Prefix: netip.MustParsePrefix(prefix), NextHop: netip.MustParseAddr(nh), Proto: "bgp", Distance: distEBGP})
	}
	static := func(r *ldpTestRouter, prefix, nh string) {
		g := netip.MustParseAddr(nh)
		r.rib.Set(&Route{Prefix: netip.MustParsePrefix(prefix), NextHop: g, Ifindex: int(g.As4()[2]), Proto: "static", Distance: 1})
	}
	ebgp(a, "127.0.21.2/32", "10.21.1.2")
	ebgp(a, "127.0.21.3/32", "10.21.1.2")
	ebgp(b, "127.0.21.1/32", "10.21.1.1")
	ebgp(b, "127.0.21.3/32", "10.21.2.2")
	ebgp(c, "127.0.21.2/32", "10.21.2.1")
	c.rib.Set(&Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Proto: "connected", Ifindex: 7})
	d.rib.Set(&Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Proto: "connected", Ifindex: 8})
	static(b, "198.51.100.0/24", "10.21.2.2")
	static(b, "203.0.113.0/24", "10.21.2.2") // C has no route to it: no binding from C
	static(a, "198.51.100.0/24", "10.21.1.2")

	operational := func(r *ldpTestRouter, n int) bool {
		up := 0
		for _, nb := range r.l.Status().Neighbors {
			if nb.State == "operational" {
				up++
			}
		}
		return up == n
	}
	ldpWait(t, "sessions over eBGP-only reachability", func() bool { return operational(b, 3) && operational(a, 1) })
	for _, nb := range a.l.Status().Neighbors {
		if nb.TransportRoute != "bgp 127.0.21.2/32 via 10.21.1.2" {
			t.Errorf("transport route = %q", nb.TransportRoute)
		}
	}

	// B binds its static route and pops toward C, which bound it implicit null
	var bLabel uint32
	ldpWait(t, "B binds the static route", func() bool {
		bLabel = b.binding("198.51.100.0/24")
		return bLabel >= 16 && b.lfib.get(bLabel) == "pop via 10.21.2.2"
	})
	// A finds B's binding although B's address list lacks 10.21.1.2: the hello source
	aLabel := uint32(0)
	ldpWait(t, "A swaps to B's label through the hello source", func() bool {
		aLabel = a.binding("198.51.100.0/24")
		return aLabel >= 16 && a.lfib.get(aLabel) == fmt.Sprintf("swap %d via 10.21.1.2", bLabel)
	})
	if got := a.labelsTo("198.51.100.0/24"); got != fmt.Sprintf("[%d]", bLabel) {
		t.Errorf("A pushes %s", got)
	}
	// no binding from C: pop and forward unlabelled, marked as such
	ldpWait(t, "untagged entry", func() bool {
		v := b.binding("203.0.113.0/24")
		return v >= 16 && b.lfib.get(v) == "pop via 10.21.2.2"
	})
	for _, e := range b.l.Status().Forwarding {
		if e.FEC.String() == "203.0.113.0/24" && !e.Paths[0].Untagged || e.FEC.String() == "198.51.100.0/24" && e.Paths[0].Untagged {
			t.Errorf("untagged flag wrong: %+v", e)
		}
	}

	// BGP routes are never FECs, and the reason is shown
	for _, r := range []*ldpTestRouter{a, b} {
		if v := r.binding("127.0.21.3/32"); v != 0 {
			t.Errorf("a BGP route got label %d", v)
		}
	}
	if x := b.l.explain(netip.MustParsePrefix("127.0.21.3/32")); x.Bound || x.Proto != "bgp" || !strings.HasPrefix(x.Reason, "BGP route: not eligible") {
		t.Errorf("explain = %+v", x)
	}
	if x := b.l.explain(netip.MustParsePrefix("198.51.100.0/24")); !x.Bound {
		t.Errorf("explain bound = %+v", x)
	}
	if x := b.l.explain(netip.MustParsePrefix("192.0.2.0/24")); x.Bound || !strings.Contains(x.Reason, "no route") {
		t.Errorf("explain no route = %+v", x)
	}

	// the next hop moves to D: the LFIB follows at once
	static(b, "198.51.100.0/24", "10.21.3.2")
	ldpWait(t, "next hop change", func() bool { return b.lfib.get(bLabel) == "pop via 10.21.3.2" })

	// the route goes: B withdraws its label, A stops using it, the label is freed
	b.rib.Delete("static", netip.MustParsePrefix("198.51.100.0/24"))
	ldpWait(t, "withdrawn", func() bool {
		return b.binding("198.51.100.0/24") == 0 && b.lfib.get(bLabel) == "" && a.lfib.get(aLabel) == "pop via 10.21.1.2"
	})
	if o, held := b.l.labelsp.Owner(bLabel); held {
		t.Errorf("label %d still held by %s", bLabel, o)
	}

	// the filter applies in place, without a session reset
	pol, err := compilePolicy(&PolicyConfig{PrefixLists: map[string][]PrefixListEntry{
		"LOOPS": {{Seq: 5, Action: "permit", Prefix: "127.0.21.0/24", GE: 32}}}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	a.l.setAllocation(&ldpAllocConf{list: "LOOPS", pol: pol})
	ldpWait(t, "filter drops the denied bindings", func() bool {
		return a.binding("198.51.100.0/24") == 0 && a.binding("10.21.1.0/24") == 0 && a.l.explain(netip.MustParsePrefix("127.0.21.1/32")).Bound
	})
	if x := a.l.explain(netip.MustParsePrefix("10.21.1.0/24")); !strings.Contains(x.Reason, "denied by prefix-list LOOPS") {
		t.Errorf("explain filtered = %+v", x)
	}
	if !operational(a, 1) {
		t.Error("the filter reset the session")
	}
	a.l.setAllocation(nil)
	ldpWait(t, "filter removed", func() bool { return a.binding("198.51.100.0/24") != 0 })

	// labels come from the shared space as owner ldp, and go back at the end
	if len(b.l.labelsp.Held(labelOwnerLDP)) == 0 {
		t.Error("no labels held by ldp")
	}
	b.stop()
	if h := b.l.labelsp.Held(labelOwnerLDP); len(h) != 0 {
		t.Errorf("labels left after stop: %v", h)
	}
	_, _ = c, d
}

// "configure terminal": the sub-mode, its "no" forms, and the one-line forms
// the VM lab types (lab/mpls/test.sh).
func TestCLIE2ELDPLabelAlloc(t *testing.T) {
	e := newE2ERig(t, "router-id 192.0.2.1\nip prefix-list LOOPS seq 5 permit 192.0.2.0/24 ge 32\ninterface eth1\n mpls ip\nend\n")
	alloc := func() (bool, string) {
		m := e.r.config().MPLS
		if m.LabelAlloc == nil {
			return m.HostRoutesOnly, ""
		}
		return m.HostRoutesOnly, m.LabelAlloc.PrefixList
	}
	e.mustApply(t, "mpls ldp label", "allocate global prefix-list LOOPS", "allocate global host-routes", "end")
	if h, l := alloc(); !h || l != "LOOPS" {
		t.Fatalf("sub-mode: %v %q", h, l)
	}
	e.mustApply(t, "mpls ldp label", "no allocate global host-routes", "end")
	if h, l := alloc(); h || l != "LOOPS" {
		t.Fatalf("no host-routes: %v %q", h, l)
	}
	e.mustApply(t, "no mpls ldp label", "end")
	if h, l := alloc(); h || l != "" {
		t.Fatalf("no mpls ldp label: %v %q", h, l)
	}
	e.mustApply(t, "mpls ldp label allocate global host-routes", "end")
	if h, _ := alloc(); !h {
		t.Fatal("one-line form")
	}
	e.mustApply(t, "no mpls ldp label allocate global host-routes", "end")
	if h, _ := alloc(); h {
		t.Fatal("one-line no form")
	}
	if got := e.session(t, "mpls ldp label", "allocate global prefix-list NOSUCH", "end"); !strings.Contains(got, "not defined") {
		t.Errorf("undefined list accepted:\n%s", got)
	}
}

func TestCLIShowLDPDiagnostics(t *testing.T) {
	local := uint32(20)
	status := MPLSStatus{LSRID: "192.0.2.2:0", Kernel: true,
		Neighbors: []LDPNbrStatus{{Peer: "192.0.2.3:0", State: "operational", Transport: "192.0.2.3",
			TransportRoute: "bgp 192.0.2.3/32 via 198.51.100.3", Sources: []string{"eth2"}}},
		Bindings:   []LDPBindStatus{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Local: &local}},
		Allocation: &LDPAllocStatus{PrefixList: "LOOPS", HostRoutes: true},
		Forwarding: []lfibEntry{{Label: 20, FEC: netip.MustParsePrefix("203.0.113.0/24"), Paths: []lfibPath{
			{NextHop: netip.MustParseAddr("198.51.100.3"), Iface: "eth2", Untagged: true}}}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/mpls", func(w http.ResponseWriter, req *http.Request) {
		st := status
		if p := req.URL.Query().Get("prefix"); p != "" {
			st.Explain = &LDPExplain{Prefix: p, Proto: "bgp", Reason: "BGP route: not eligible (...)"}
		}
		json.NewEncoder(w).Encode(st)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "asbr"}
	wantLines(t, cliRun(t, c, out, "show mpls forwarding-table"), "20           No Label        203.0.113.0/24  eth2")
	wantLines(t, cliRun(t, c, out, "show mpls ldp neighbor"), "Transport address route: bgp 192.0.2.3/32 via 198.51.100.3")
	wantLines(t, cliRun(t, c, out, "show mpls ldp bindings"), "Label allocation: prefix-list LOOPS", "Label allocation: host routes only", "lib entry: 203.0.113.0/24")
	wantLines(t, cliRun(t, c, out, "show mpls ldp bindings 192.0.2.3/32"), "% No matching bindings",
		"192.0.2.3/32 (bgp): no local binding: BGP route: not eligible (...)")
}
