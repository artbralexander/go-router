package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBGPBestReason(t *testing.T) {
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	se2 := &session{peer: &Peer{addr: ip("10.0.0.3"), cfg: NeighborConfig{RemoteAS: 65003}}, local4: ip("10.0.0.1"), families: se.families, adjOut: map[nlri]struct{}{}}
	b.sessions[se], b.sessions[si], b.sessions[se2] = struct{}{}, struct{}{}, struct{}{}
	as := func(n ...uint32) []asSegment { return []asSegment{{asSequence, n}} }
	reason := func(p string) string {
		for _, r := range b.RIBStatus() {
			if r.Prefix == p && r.Best {
				return r.BestReason
			}
		}
		return "?"
	}
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: as(65002)}, nil)
	if r := reason("10.1.0.0/16"); r != "First path received" {
		t.Errorf("one path: %q", r)
	}
	b.addPath(se2, prefixNLRI(pfx("10.1.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.3"), ASPath: as(65003, 65004)}, nil)
	if r := reason("10.1.0.0/16"); r != "AS Path" {
		t.Errorf("as path: %q", r)
	}
	b.addPath(si, prefixNLRI(pfx("10.1.0.0/16")), &pathAttrs{NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 200}, nil)
	if r := reason("10.1.0.0/16"); r != "Local Pref" {
		t.Errorf("local pref: %q", r)
	}
	b.addPath(se, prefixNLRI(pfx("10.2.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: as(65002)}, nil)
	b.addPath(si, prefixNLRI(pfx("10.2.0.0/16")), &pathAttrs{NextHop: ip("10.0.1.2"), ASPath: as(65002), HasLocalPref: true, LocalPref: 100}, nil)
	if r := reason("10.2.0.0/16"); r != "Peer Type" {
		t.Errorf("eBGP over iBGP: %q", r)
	}
	b.addPath(se, prefixNLRI(pfx("10.3.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: as(65002), Origin: originIGP}, nil)
	b.addPath(se2, prefixNLRI(pfx("10.3.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.3"), ASPath: as(65003), Origin: originIncomplete}, nil)
	if r := reason("10.3.0.0/16"); r != "Origin" {
		t.Errorf("origin: %q", r)
	}
	b.addPath(se, prefixNLRI(pfx("10.4.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: as(65002)}, nil)
	time.Sleep(2 * time.Millisecond)
	b.addPath(se2, prefixNLRI(pfx("10.4.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.3"), ASPath: as(65003)}, nil)
	if r := reason("10.4.0.0/16"); r != "Older Path" {
		t.Errorf("older: %q", r)
	}
	b.cfg.CompareRouterID = true
	b.mu.Lock()
	b.recompute(prefixNLRI(pfx("10.4.0.0/16")))
	b.mu.Unlock()
	if r := reason("10.4.0.0/16"); r != "Router ID" && r != "Neighbor IP" {
		t.Errorf("compare-routerid: %q", r)
	}
}

func TestCLIShowBGPBestReason(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/bgp/rib", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode([]BGPRouteStatus{
			{Family: "ipv4-unicast", Prefix: "10.1.0.0/16", Best: true, BestReason: "AS Path", NextHop: "10.0.0.2", From: "10.0.0.2", ASPath: "65002", Origin: "i"},
			{Family: "ipv4-unicast", Prefix: "10.1.0.0/16", NextHop: "10.0.0.3", From: "10.0.0.3", ASPath: "65003 65004", Origin: "i"},
		})
	})
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"RouterID": "1.1.1.1", "ASN": 65001})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	wantLines(t, cliRun(t, c, out, "show ip bgp 10.1.0.0/16"), "Origin IGP, valid, external, best (AS Path)")
}
