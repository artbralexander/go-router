package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// lispCLI is the command line of a router with the engine e.
func lispCLI(t *testing.T, n *lispNet, e *lispEngine) func(cmd string) string {
	t.Helper()
	s := &lispRunner{eng: e}
	s.binder = newVRFBinder("lisp", svcVRFs{svcVRFDefault}, udpOpener(s.listen, s.serve))
	r := &Router{lisp: s}
	mux := newAPIMux()
	r.lispAPI(mux, func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return n.now }}
	return func(cmd string) string { return cliRun(t, c, out, cmd) }
}

func TestLISPShow(t *testing.T) {
	n, a, _, ms := lispThree(t)
	n.ask(a, 0, "10.2.0.1")
	n.ask(a, 0, "198.51.100.1")
	n.run(5 * time.Second)
	run := lispCLI(t, n, a)
	wantLines(t, run("show ip lisp map-cache"),
		"LISP IPv4 Mapping Cache for EID-table default (IID 0), 3 entries",
		"0.0.0.0/0, uptime: 00:00:08, expires: never, via static-send-map-request",
		"10.2.0.0/16, uptime: 00:00:05, expires: 23:59:55, via map-reply, complete",
		"  Locator          Uptime    State      Pri/Wgt",
		"  192.0.2.2        00:00:05  up           1/100",
		"  2001:db8::2      00:00:05  up           2/100",
		"  Negative cache entry, action: natively-forward")
	wantLines(t, run("show ip lisp database"),
		"LISP ETR IPv4 Mapping Database for EID-table default (IID 0), 1 entries",
		"10.1.0.0/16, locator-set L",
		"  192.0.2.1          1/100  site-self   up, reachable")
	wantLines(t, run("show lisp"),
		"Locator table: default;", "Instance ID 0, IPv4, EID-table default", "Instance ID 0, IPv6, EID-table default",
		"  Ingress Tunnel Router (ITR):   enabled", "  Map Server (MS):               disabled",
		"  ETR Map-Server(s):             192.0.2.100, registered, last acknowledged")
	if s := run("show ipv6 lisp"); strings.Contains(s, "IPv4,") || !strings.Contains(s, "IPv6,") {
		t.Errorf("show ipv6 lisp:\n%s", s)
	}
	if s := run("show lisp instance-id 7"); strings.Contains(s, "Instance ID 0") {
		t.Errorf("instance 7:\n%s", s)
	}
	wantLines(t, run("show lisp instance-id 0 ipv6 database"), "2001:db8:a::/48, locator-set L")
	wantLines(t, run("show lisp service ipv4 statistics"), "Map-Requests in/out:", "Map-Registers in/out:")
	wantLines(t, run("show lisp site"), "LISP Site Registration Information")

	m := lispCLI(t, n, ms)
	wantLines(t, m("show lisp site"), "A ", "yes", "192.0.2.1 ", "10.1.0.0/16", "never      no   --                     0         10.3.0.0/16")
	wantLines(t, m("show lisp site B"), "Site name: B", "EID-prefix: 10.2.0.0/16 instance-id 0 (configured)", "ETR 192.0.2.2, registered 00:00:", ", sha2", "Not registered")
	wantLines(t, m("show lisp site detail"), "Site name: A", "(configured, accepts more specifics)", "Site name: C")
	wantLines(t, m("show lisp site nobody"), "no site nobody is configured")

	wantLines(t, run("clear ipv6 lisp map-cache"), "0 map-cache entries cleared")
	wantLines(t, run("clear ip lisp map-cache instance-id 3"), "0 map-cache entries cleared")
	wantLines(t, run("clear ip lisp map-cache"), "2 map-cache entries cleared")
	n.ask(a, 0, "10.2.0.1")
	wantLines(t, run("clear lisp map-cache"), "1 map-cache entries cleared")
	wantLines(t, m("clear lisp site A"), "2 registrations cleared")
	wantLines(t, m("clear lisp site *"), "2 registrations cleared")
	wantLines(t, m("show lisp site A"), "Not registered")
	n.run(70 * time.Second) // the next Map-Registers bring them back
	wantLines(t, m("show lisp site A"), "ETR 192.0.2.1")
}

func TestLISPOff(t *testing.T) {
	mux := newAPIMux()
	(&Router{}).lispAPI(mux, func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out}
	for _, cmd := range []string{"show lisp", "show ip lisp map-cache", "show lisp site"} {
		wantLines(t, cliRun(t, c, out, cmd), "LISP is not running")
	}
	for path, want := range map[string]int{"/api/lisp/map-cache/clear": 409, "/api/lisp/lig?eid=10.0.0.1": 403} {
		res, err := http.Post(srv.URL+path, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
}

func TestLISPLigRequest(t *testing.T) {
	_, a, _, _ := lispThree(t)
	r := &Router{lisp: &lispRunner{eng: a}}
	for q, want := range map[string]string{
		"eid=x": "not an address", "self=1&instance=9": "no ipv4 database-mapping", "eid=10.0.0.1&resolver=127.0.0.1": "127.0.0.1",
		"eid=10.0.0.1&instance=99999999": "instance", "eid=10.0.0.1&family=x": "family",
	} {
		if _, err := r.lispLig(httptest.NewRequest("POST", "/api/lisp/lig?"+q, nil)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestLISPLigWords(t *testing.T) {
	for line, want := range map[string]string{
		"lig 10.1.1.1":                        "eid=10.1.1.1",
		"lig 10.1.1.1 inst 5 to 192.0.2.1":    "eid=10.1.1.1&instance=5&resolver=192.0.2.1",
		"lig self ipv6":                       "family=ipv6&self=1",
		"lig self ipv4 instance-id 5":         "family=ipv4&instance=5&self=1",
		"lig 2001:db8::1 to 2001:db8:ffff::1": "eid=2001%3Adb8%3A%3A1&resolver=2001%3Adb8%3Affff%3A%3A1",
	} {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.URL.RawQuery
			json.NewEncoder(w).Encode(LISPLigResult{EID: "x", From: "192.0.2.9", RTT: 2, Answer: LISPCacheEntry{Prefix: "10.1.0.0/16", Via: "map-reply",
				Created: testNow, Expires: testNow.Add(time.Hour), Locators: []LISPLocatorStatus{{Address: "192.0.2.2", Priority: 1, Weight: 100, State: "up", Since: testNow}}}})
		}))
		out := &strings.Builder{}
		c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, clock: func() time.Time { return testNow }}
		wantLines(t, cliRun(t, c, out, line), "Mapping information for EID x from 192.0.2.9 with RTT 2 msecs", "10.1.0.0/16, uptime: 00:00:00, expires: 01:00:00", "192.0.2.2")
		if got != want {
			t.Errorf("%s: %s, want %s", line, got, want)
		}
		srv.Close()
	}
}

func TestLISPFirewallAndCoPP(t *testing.T) {
	text := "firewall\n input-policy drop\n!\nvrf definition red\n!\n"
	rules := func(more string) string {
		c, err := parseIOS("router-id 10.255.0.1\n" + text + more)
		if err != nil {
			t.Fatal(err)
		}
		a := &allowList{c: c, seen: map[string]bool{}}
		a.lisp()
		return strings.Join(a.lines, "\n")
	}
	if s := rules(""); strings.Contains(s, "4342") {
		t.Errorf("open without LISP:\n%s", s)
	}
	if s := rules("router lisp\n shutdown\n"); strings.Contains(s, "4342") {
		t.Errorf("open while shut down:\n%s", s)
	}
	ms := "router lisp\n service ipv4\n  map-server\n"
	wantLines(t, rules(ms), `iifname != { "red" } udp dport 4342`)
	wantLines(t, rules(ms+" exit-service-ipv4\n locator-table vrf red\n"), `iifname { "red" } udp dport 4342`)

	_, a, _, m := lispThree(t)
	peers := func(e *lispEngine) string {
		s := ""
		for _, p := range lispCoPPPeers(&Router{lisp: &lispRunner{eng: e}}) {
			s += p.addr.String() + " "
		}
		return s
	}
	if s := peers(a); s != "192.0.2.100 " {
		t.Errorf("peers of an xTR: %s", s)
	}
	if s := peers(m); !strings.Contains(s, "192.0.2.1 ") || !strings.Contains(s, "192.0.2.2 ") {
		t.Errorf("peers of the map server: %s", s)
	}
	if lispCoPPPeers(&Router{}) != nil {
		t.Error("peers without LISP")
	}
}

func TestLISPNonceFile(t *testing.T) {
	old := lispNonceFile
	lispNonceFile = filepath.Join(t.TempDir(), "nonces.json")
	defer func() { lispNonceFile = old }()
	_, _, _, ms := lispThree(t)
	s := &lispRunner{eng: ms, write: writeFileAtomic}
	ms.ms.last["x"], ms.ms.unsaved = 42, true
	s.save(true)
	s.files.flush()
	ms.ms.last = map[string]uint64{}
	s.load()
	if ms.ms.last["x"] != 42 {
		t.Errorf("%v", ms.ms.last)
	}
	os.WriteFile(lispNonceFile, []byte("{"), 0o600)
	s.load() // a damaged file is no reason to stop
	if ms.ms.last["x"] != 42 {
		t.Errorf("%v", ms.ms.last)
	}
}

// The tables that the router numbers itself are the ones the data plane uses.
func TestLISPTables(t *testing.T) {
	c, err := parseIOS("router-id 10.255.0.1\nvrf definition other\n!\nvrf definition red\n!\nvrf definition blue\n table 77\n!\nvrf definition under\n!\n" +
		"router lisp\n locator-table vrf under\n instance-id 7\n  service ipv4\n   eid-table vrf red\n  exit-service-ipv4\n exit-instance-id\n" +
		" instance-id 8\n  service ipv6\n   eid-table vrf blue\n")
	if err != nil {
		t.Fatal(err)
	}
	want := "map[blue:77 red:1002 under:1004]"
	if got := fmt.Sprint(lispTables(c)); got != want {
		t.Errorf("tables %s, want %s", got, want)
	}
	kept := c.numberVRFs(nil)
	c.VRFs = c.VRFs[1:]
	c.numberVRFs(kept) // the others keep their tables
	if got := fmt.Sprint(lispTables(c)); got != want {
		t.Errorf("without the first VRF: tables %s, want %s", got, want)
	}
}

// The clock goes on while the kernel does not list its addresses and the disk does not take the
// nonces: registrations and requests are repeated.
func TestLISPClockWithStuckKernel(t *testing.T) {
	_, e, _, _ := lispThree(t)
	k := newStall(t)
	s := &lispRunner{eng: e, addrs: func(string) (map[string][]lispIfAddr, bool) { k.wait(); return nil, false },
		write: func(string, []byte) error { k.wait(); return nil }}
	var ticks atomic.Int32
	e.mu.Lock()
	e.now = func() time.Time { ticks.Add(1); return time.Now() }
	e.ms.last, e.ms.unsaved = map[string]uint64{"x": 1}, true
	locators := len(e.ifaddrs)
	e.mu.Unlock()
	k.stick()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Run(ctx) }()
	for start := time.Now(); ticks.Load() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 30*time.Second {
			t.Fatalf("%d ticks: the clock waits for the kernel", ticks.Load())
		}
	}
	k.release()
	cancel()
	<-done
	e.mu.Lock()
	defer e.mu.Unlock()
	if locators == 0 || len(e.ifaddrs) != locators {
		t.Errorf("%d interfaces with addresses, %d before: no list is not an empty one", len(e.ifaddrs), locators)
	}
}
