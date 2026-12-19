package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRPKIServersIOS(t *testing.T) {
	c, e := parseIOS(`router-id 1.1.1.1
router bgp 65001
 bgp rpki reject-invalid
 bgp rpki server tcp 192.0.2.1 port 3323 preference 2
 bgp rpki server tcp 2001:db8::1 port 8282
 bgp rpki server tcp 192.0.2.1 port 3323 preference 1
end
`)
	if e != nil {
		t.Fatal(e)
	}
	want := []RPKIServer{{"2001:db8::1", 8282, 0}, {"192.0.2.1", 3323, 1}}
	if !reflect.DeepEqual(c.BGP.RPKIServers, want) {
		t.Fatalf("%+v", c.BGP.RPKIServers)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " bgp rpki server tcp 192.0.2.1 port 3323 preference 1\n") || !strings.Contains(text, " bgp rpki server tcp 2001:db8::1 port 8282\n") {
		t.Fatal(text)
	}
	if d, e := parseIOS(text); e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(text, e)
	}
	got := rpkiCaches(c.BGP)
	if len(got) != 2 || got[0] != (rpkiCacheCfg{"[2001:db8::1]:8282", 1}) || got[1] != (rpkiCacheCfg{"192.0.2.1:3323", 1}) {
		t.Fatal(got)
	}
	for _, bad := range []string{
		" bgp rpki server tcp 224.0.0.1 port 1\n",
		" bgp rpki server tcp 192.0.2.1 port 0\n",
		" bgp rpki server tcp 192.0.2.1 port 1 preference 256\n",
		" bgp rpki cache 192.0.2.1:323\n bgp rpki server tcp 192.0.2.1 port 323\n",
	} {
		if _, e := parseIOS("router-id 1.1.1.1\nrouter bgp 65001\n" + bad + "end\n"); e == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestRPKISelectUnion(t *testing.T) {
	now := time.Now()
	a := roaTable{pfx("192.0.2.0/24"): {{65001, 24}}}
	b := roaTable{pfx("192.0.2.0/24"): {{65002, 24}, {65001, 24}}}
	c := roaTable{pfx("198.51.100.0/24"): {{65003, 24}}}
	caches := map[string]*rpkiCacheRun{
		"a": {addr: "a", pref: 1, up: true, table: a, expires: now.Add(time.Hour)},
		"b": {addr: "b", pref: 1, up: true, table: b, expires: now.Add(time.Hour)},
		"c": {addr: "c", pref: 2, up: true, table: c, expires: now.Add(time.Hour)},
	}
	u := rpkiUnion(tablesOf(rpkiSelect(caches, now)))
	if len(u) != 1 || len(u[pfx("192.0.2.0/24")]) != 2 {
		t.Fatal("union of preference 1", u)
	}
	caches["a"].up, caches["b"].up = false, false // down, data still valid: preference 2 is up
	if s := rpkiSelect(caches, now); len(s) != 1 || s[0].addr != "c" {
		t.Fatal("failover", s)
	}
	caches["c"].up = false // nothing connected: the best unexpired data
	if s := rpkiSelect(caches, now); len(s) != 2 || s[0].addr != "a" {
		t.Fatal("stale", s)
	}
	caches["a"].expires, caches["b"].expires = now, now
	if s := rpkiSelect(caches, now); len(s) != 1 || s[0].addr != "c" {
		t.Fatal("expired", s)
	}
}

func tablesOf(rs []*rpkiCacheRun) (out []roaTable) {
	for _, r := range rs {
		out = append(out, r.table)
	}
	return out
}

// fakeRTR serves one VRP (IPv4) to every RTR client until it is closed.
type fakeRTR struct {
	ln    net.Listener
	conns chan net.Conn
}

func newFakeRTR(t *testing.T, p netip.Prefix, asn uint32) *fakeRTR {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	f := &fakeRTR{ln, make(chan net.Conn, 8)}
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			f.conns <- c
			go func() {
				for {
					if _, e := readRTR(c); e != nil {
						c.Close()
						return
					}
					out := []byte{1, 3, 0, 7, 0, 0, 0, 8}
					a := p.Addr().As4()
					out = append(out, 1, 4, 0, 0, 0, 0, 0, 20, 1, byte(p.Bits()), byte(p.Bits()), 0)
					out = append(out, a[:]...)
					out = binary.BigEndian.AppendUint32(out, asn)
					out = append(out, 1, 7, 0, 7, 0, 0, 0, 24)
					for _, x := range []uint32{1, 3600, 600, 7200} {
						out = binary.BigEndian.AppendUint32(out, x)
					}
					c.Write(out)
				}
			}()
		}
	}()
	return f
}

func (f *fakeRTR) addr() netip.AddrPort { return netip.MustParseAddrPort(f.ln.Addr().String()) }

func (f *fakeRTR) close() {
	f.ln.Close()
	for {
		select {
		case c := <-f.conns:
			c.Close()
		default:
			return
		}
	}
}

func TestRPKIFailoverLive(t *testing.T) {
	t.Parallel()
	n := prefixNLRI(pfx("192.0.2.0/24"))
	pref := newFakeRTR(t, n.Prefix, 65009) // says the origin is wrong
	back := newFakeRTR(t, n.Prefix, 65002) // says it is right
	defer pref.close()
	defer back.close()

	b, s, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.sessions[s] = struct{}{}
	b.rpki = &rpkiMgr{caches: map[string]*rpkiCacheRun{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := func(f *fakeRTR, p int) RPKIServer {
		return RPKIServer{Address: f.addr().Addr().String(), Port: int(f.addr().Port()), Preference: p}
	}
	cfg := *b.cfg
	cfg.RPKIServers = []RPKIServer{srv(pref, 1), srv(back, 2)}
	b.mu.Lock()
	b.cfg.RPKIServers = cfg.RPKIServers
	b.mu.Unlock()
	b.syncRPKI(ctx, &cfg)
	b.mu.Lock()
	b.addPath(s, n, ceAttrs(), nil)
	b.mu.Unlock()

	validation := func() string {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.rov(n, ceAttrs())
	}
	wait := func(want string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if validation() == want {
				return
			}
		}
		t.Fatalf("validation %q, want %q; %+v", validation(), want, b.RPKIStatus())
	}
	wait("invalid") // preference 1 wins while both are up
	st := b.RPKIStatus()
	if len(st.Servers) != 2 || !st.Servers[0].InUse || st.Servers[1].InUse || st.Servers[0].State != "synchronized" || st.VRPs != 1 {
		t.Fatalf("%+v", st)
	}
	pref.close() // the preferred cache goes away: its data is kept, but the backup is up
	wait("valid")
	st = b.RPKIStatus()
	if st.Servers[0].State != "stale" || st.Servers[0].InUse || !st.Servers[1].InUse || st.Servers[0].Error == "" {
		t.Fatalf("%+v", st)
	}

	// both at the same preference: the union, so the route is valid either way
	cfg.RPKIServers = []RPKIServer{srv(back, 1)}
	b.syncRPKI(ctx, &cfg)
	if st = b.RPKIStatus(); len(st.Servers) != 1 || st.Servers[0].Preference != 1 {
		t.Fatalf("removed cache still listed %+v", st)
	}
	// no cache at all: validation is off
	cfg.RPKIServers = nil
	b.mu.Lock()
	b.cfg.RPKIServers = nil
	b.mu.Unlock()
	b.syncRPKI(ctx, &cfg)
	if v := validation(); v != "" {
		t.Fatal("validation without caches", v)
	}
}

func TestCLIShowRPKIServers(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/bgp/rpki", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(RPKIStatus{VRPs: 7, Servers: []RPKIServerStatus{
			{Address: "192.0.2.1:3323", Preference: 1, State: "stale", Serial: 4, Records: 5, LastSync: "2026-01-01T00:00:00Z", Error: "EOF"},
			{Address: "192.0.2.2:3323", Preference: 2, State: "synchronized", InUse: true, Serial: 9, Records: 7, LastSync: "2026-01-01T00:01:00Z"}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	got := cliRun(t, c, out, "show ip bgp rpki servers")
	if !strings.Contains(got, "192.0.2.2:3323                  2 synchronized yes            9        7  2026-01-01T00:01:00Z") ||
		!strings.Contains(got, "  last error: EOF") || !strings.Contains(got, "VRPs in use: 7") {
		t.Errorf("show:\n%s", got)
	}
}
