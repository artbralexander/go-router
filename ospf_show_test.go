package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// showRig serves the OSPF API of a running lab router to a CLI, as the default instance
// and as the one of VRF red.
func showRig(t *testing.T, o *OSPF) (*cliCtx, *strings.Builder, *httptest.Server) {
	r := &Router{ospf: o}
	r.vrfIGPOf("red").ospf = o
	mux := http.NewServeMux()
	r.registerOSPFShowAPI(mux)
	mux.HandleFunc("/api/ospf", func(w http.ResponseWriter, req *http.Request) { dnsJSON(w, o.Status()) })
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, _ *http.Request) { dnsJSON(w, map[string]any{"RouterID": "2.2.2.2"}) })
	mux.HandleFunc("/api/vrfs", func(w http.ResponseWriter, _ *http.Request) { dnsJSON(w, []VRFStatus{{Name: "red", Table: 1001}}) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r2", clock: time.Now}, out, srv
}

func TestCLIShowOSPFDetails(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := stubLab(t, "nssa", false)
	r1.reconf(func(c *OSPFConfig) { c.Redistribute = []string{"static"} })
	addStatic(r1, "198.51.100.0/25")
	r2.reconf(func(c *OSPFConfig) {
		c.Areas = []OSPFAreaConf{{ID: "0.0.0.1", Type: "nssa", VirtualLinks: nil}}
		c.Summaries = []OSPFSummaryAddr{{Prefix: "198.51.100.0/24"}, {Prefix: "203.0.113.0/24"}}
	})
	ospfWantRoute(t, r3, "198.51.100.0/24", 0)
	ospfWantRoute(t, r1, "10.3.3.3/32", 0)
	ospfWantRoute(t, r2, "172.16.0.0/16", 0)
	c, out, srv := showRig(t, r2)
	for _, vrf := range []string{"", "vrf red "} {
		got := func(cmd string) string { return cliRun(t, c, out, "show ip ospf "+vrf+cmd) }
		wantLines(t, got("neighbor"), "1.1.1.1", "3.3.3.3")
		if s := got("neighbor r2-a"); strings.Contains(s, "3.3.3.3") || !strings.Contains(s, "1.1.1.1") {
			t.Errorf("neighbor of one interface:\n%s", s)
		}
		wantLines(t, got("neighbor detail"), "Neighbor 1.1.1.1, interface address 10.0.12.1", "In the area 0.0.0.1 via interface r2-a",
			"State is FULL", "Neighbor 3.3.3.3, interface address 10.0.23.2", "Dead timer due in")
		if s := got("neighbor 3.3.3.3"); strings.Contains(s, "1.1.1.1") || !strings.Contains(s, "State is FULL") {
			t.Errorf("one neighbor:\n%s", s)
		}
		wantLines(t, got("interface brief"), "Interface", "Nbrs F/C", "r2-a", "1/1")
		if s := got("interface r2-b"); strings.Contains(s, "r2-a") || !strings.Contains(s, "Hello 1s, Dead 4s, Retransmit 500ms") {
			t.Errorf("one interface:\n%s", s)
		}
		wantLines(t, got("database router"), "Router Link States (Area 0.0.0.0)", "Router Link States (Area 0.0.0.1)", "Area Border Router",
			"AS Boundary Router", "Link connected to: another Router (point-to-point)", "(Link ID) Network/subnet number: 10.0.12.0", "TOS 0 Metric: 10")
		s := got("database router 1.1.1.1 adv-router 1.1.1.1")
		if n := strings.Count(s, "Advertising Router:"); n != 1 {
			t.Errorf("%d LSAs with a filter:\n%s", n, s)
		}
		if s := got("database router self-originate"); strings.Count(s, "Advertising Router: 2.2.2.2") != 2 || strings.Contains(s, "Advertising Router: 1.1.1.1") {
			t.Errorf("self-originate:\n%s", s)
		}
		wantLines(t, got("database nssa-external"), "Type-7 AS External Link States (Area 0.0.0.1)", "Forward Address: 10.0.12.1", "Metric Type: 2")
		wantLines(t, got("database external adv-router 2.2.2.2"), "Type-5 AS External Link States", "Link State ID: 198.51.100.0", "Network Mask: /24", "Metric: 21")
		wantLines(t, got("database summary"), "Summary Net Link States (Area 0.0.0.1)", "Link State ID: 10.3.3.3")
		wantLines(t, got("border-routers"), "i 1.1.1.1 [10] via 10.0.12.1, r2-a, ASBR, Area 0.0.0.1", "i 3.3.3.3 [20] via 10.0.23.2, r2-b, ASBR, Area 0.0.0.0")
		wantLines(t, got("summary-address"), "198.51.100.0/24", "advertised", "21 (type 2)", "203.0.113.0/24", "inactive")
	}
	// clear acts on a POST only
	before := r2.adjacencies()
	resp, err := http.Get(srv.URL + "/api/ospf/clear?what=process")
	if err != nil || resp.StatusCode != 400 || r2.adjacencies() != before {
		t.Errorf("GET: %v %v", err, resp.Status)
	}
	resp.Body.Close()
	cliRun(t, c, out, "clear ip ospf vrf red neighbor 1.1.1.1")
	eventually(t, 20*time.Second, "a new adjacency", func() bool {
		a := r2.adjacencies()
		return strings.Count(a, "\n") == 1 && a != before
	})
	before = r2.adjacencies()
	cliRun(t, c, out, "clear ip ospf process")
	eventually(t, 20*time.Second, "new adjacencies", func() bool {
		a := r2.adjacencies()
		return strings.Count(a, "\n") == 1 && a != before
	})
}

// Opaque LSAs have no decoder here: their type, ID and bytes are shown.
func TestOSPFLSADetailOpaque(t *testing.T) {
	o := &OSPF{rid: 1}
	l := buildLSA(lsaKey{lsaOpaqueArea, 1<<24 | 5, 9, 0}, optO, initialSeq, []byte{1, 2, 3, 4})
	d := ospfLSADetail(o.lsaStatus(l), l)
	if d.OpaqueID != "1/5" || d.Data != "01020304" || d.Area != "0.0.0.0" {
		t.Errorf("%+v", d)
	}
}
