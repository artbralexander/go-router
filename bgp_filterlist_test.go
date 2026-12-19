package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBGPFilterListIOSRoundTrip(t *testing.T) {
	text := "router-id 1.1.1.1\nbgp as-path access-list FROM2 seq 5 permit ^65002_\n" +
		"router bgp 65000\n neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 filter-list FROM2 in\n neighbor 10.0.0.2 filter-list FROM2 out\n" +
		" neighbor PG peer-group\n neighbor PG filter-list FROM2 in\n!\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	n := c.BGP.Neighbors[0]
	if n.FilterListIn != "FROM2" || n.FilterListOut != "FROM2" || c.BGP.PeerGroups["PG"].FilterListIn != "FROM2" {
		t.Fatalf("%+v %+v", n, c.BGP.PeerGroups)
	}
	out := renderIOS(c)
	wantLines(t, out, " neighbor 10.0.0.2 filter-list FROM2 in", " neighbor 10.0.0.2 filter-list FROM2 out", " neighbor PG filter-list FROM2 in")
	back, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(back) != out {
		t.Errorf("round trip differs:\n%s\n---\n%s", out, renderIOS(back))
	}
	if _, err := parseIOS(strings.Replace(text, "filter-list FROM2 out", "filter-list NOPE out", 1)); err == nil || !strings.Contains(err.Error(), "NOPE") {
		t.Errorf("undefined list accepted: %v", err)
	}
}

func TestBGPFilterListPolicy(t *testing.T) {
	pc := &PolicyConfig{ASPathLists: map[string][]ASPathEntry{
		"NOT9":  {{Seq: 5, Action: "deny", Regex: "_65009_"}, {Seq: 10, Action: "permit", Regex: ".*"}},
		"ONLY2": {{Seq: 5, Action: "permit", Regex: "^65002$"}},
	}}
	b, se, si := policyBGP(t, pc, NeighborConfig{FilterListIn: "NOT9"})
	path := func(as ...uint32) *pathAttrs {
		return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, as}}}
	}
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), path(65002), nil)
	b.addPath(se, prefixNLRI(pfx("10.9.0.0/16")), path(65002, 65009), nil)
	if _, ok := b.dests[prefixNLRI(pfx("10.9.0.0/16"))]; ok {
		t.Error("filter-list in did not deny AS 65009")
	}
	if d := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]; d == nil || d.best == nil {
		t.Fatal("permitted route missing")
	}
	// outbound: only paths from 65002 alone
	si.peer.cfg.FilterListOut = "ONLY2"
	best := b.dests[prefixNLRI(pfx("10.1.0.0/16"))].best
	if b.exportPolicy(si, best, best.Attrs.clone()) == nil {
		t.Error("filter-list out denied a permitted path")
	}
	si.peer.cfg.FilterListOut = "NOT9"
	other := &bgpPath{NLRI: prefixNLRI(pfx("10.8.0.0/16")), Attrs: path(65002, 65009)}
	if b.exportPolicy(si, other, other.Attrs.clone()) != nil {
		t.Error("filter-list out permitted AS 65009")
	}

	// the show filters
	b.addPath(se, prefixNLRI(pfx("10.2.0.0/16")), path(65002, 65003), nil)
	pc.PrefixLists = map[string][]PrefixListEntry{"TEN1": {{Seq: 5, Action: "permit", Prefix: "10.1.0.0/16"}}}
	pc.RouteMaps = map[string][]RouteMapEntry{"LP": {{Seq: 10, Action: "permit", Match: RouteMapMatch{ASPath: "ONLY2"}, Set: RouteMapSet{LocalPref: u32(77)}}}}
	b.pol = mustPolicy(t, pc)
	got := func(q url.Values) []BGPRouteStatus {
		t.Helper()
		r, err := b.ribFiltered(q)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := got(url.Values{"filter_list": {"ONLY2"}}); len(r) != 1 || r[0].Prefix != "10.1.0.0/16" {
		t.Errorf("filter-list: %+v", r)
	}
	if r := got(url.Values{"prefix_list": {"TEN1"}}); len(r) != 1 || r[0].Prefix != "10.1.0.0/16" {
		t.Errorf("prefix-list: %+v", r)
	}
	if r := got(url.Values{"route_map": {"LP"}}); len(r) != 1 || r[0].LocalPref != "77" {
		t.Errorf("route-map: %+v", r)
	}
	if d := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]; d.best.Attrs.HasLocalPref {
		t.Error("show route-map changed the stored path")
	}
	for _, q := range []url.Values{{"filter_list": {"X"}}, {"prefix_list": {"X"}}, {"route_map": {"X"}}, {}} {
		if _, err := b.ribFiltered(q); err == nil {
			t.Errorf("%v accepted", q)
		}
	}
}

func TestCLIShowBGPPolicyFilters(t *testing.T) {
	var asked url.Values
	mux := http.NewServeMux()
	mux.HandleFunc("/api/bgp/rib/filtered", func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Query()
		if asked.Get("route_map") == "NOPE" {
			http.Error(w, "route-map NOPE is not defined", 400)
			return
		}
		json.NewEncoder(w).Encode([]BGPRouteStatus{
			{Family: "ipv4-unicast", Prefix: "10.1.0.0/16", Best: true, NextHop: "10.0.0.2", From: "10.0.0.2", ASPath: "65002", Origin: "i"},
			{Family: "ipv6-unicast", Prefix: "2001:db8::/32", Best: true, NextHop: "2001::2", From: "2001::2", ASPath: "65002", Origin: "i"},
		})
	})
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"RouterID": "1.1.1.1", "ASN": 65001})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	for cmd, key := range map[string]string{"show ip bgp filter-list A": "filter_list", "show ip bgp prefix-list A": "prefix_list", "show ip bgp route-map A": "route_map"} {
		got := cliRun(t, c, out, cmd)
		if asked.Get(key) != "A" || !strings.Contains(got, "10.1.0.0/16") || strings.Contains(got, "2001:db8") {
			t.Errorf("%s: %v\n%s", cmd, asked, got)
		}
	}
	if got := cliRun(t, c, out, "show bgp ipv6 unicast filter-list A"); !strings.Contains(got, "2001:db8::/32") || strings.Contains(got, "10.1.0.0") {
		t.Errorf("ipv6:\n%s", got)
	}
	if got := cliRun(t, c, out, "show ip bgp route-map NOPE"); !strings.Contains(got, "not defined") {
		t.Errorf("undefined:\n%s", got)
	}
}
