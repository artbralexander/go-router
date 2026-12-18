package main

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
)

func TestRouteGetMsg(t *testing.T) {
	b := routeGetMsg(routeGetReq{Dst: netip.MustParseAddr("10.1.2.3"), Src: netip.MustParseAddr("10.9.9.9"), IIF: 3, OIF: 7, FibMatch: true})
	if b[0] != 2 || b[1] != 32 || b[2] != 32 || binary.NativeEndian.Uint32(b[8:]) != rtmFFibMatch {
		t.Fatalf("header % x", b[:12])
	}
	at := parseAttrs(b[12:])
	if string(at[rtaDst]) != string([]byte{10, 1, 2, 3}) || string(at[rtaSrcAttr]) != string([]byte{10, 9, 9, 9}) ||
		binary.NativeEndian.Uint32(at[rtaIIFAttr]) != 3 || binary.NativeEndian.Uint32(at[rtaOIFAttr]) != 7 {
		t.Errorf("attrs %v", at)
	}
	b = routeGetMsg(routeGetReq{Dst: netip.MustParseAddr("2001:db8::1")})
	if b[0] != 10 || b[1] != 128 || len(parseAttrs(b[12:])[rtaDst]) != 16 {
		t.Errorf("v6 % x", b)
	}
}

func TestParseRouteGet(t *testing.T) {
	b := make([]byte, 12)
	b[0], b[1], b[4], b[5], b[7] = 2, 16, 254, 186, 1
	b = rtattr(b, rtaDst, []byte{10, 1, 0, 0})
	b = rtattr(b, rtaGateway, []byte{192, 0, 2, 1})
	b = rtattr(b, rtaOIFAttr, nlU32(4))
	b = rtattr(b, rtaPrefSrcAttr, []byte{192, 0, 2, 9})
	b = rtattr(b, rtaPrioAttr, nlU32(20))
	b = rtattr(b, rtaTable, nlU32(1001))
	var l FwdLookup
	if err := parseRouteGet(b, &l, func(i int) string { return map[int]string{4: "eth4"}[i] }); err != nil {
		t.Fatal(err)
	}
	if l.Prefix != "10.1.0.0/16" || l.Type != "unicast" || l.Proto != "bgp" || l.Gateway != "192.0.2.1" || l.Iface != "eth4" ||
		l.PrefSrc != "192.0.2.9" || l.Metric != 20 || l.Table != 1001 {
		t.Errorf("%+v", l)
	}
	var d FwdLookup
	parseRouteGet([]byte{10, 0, 0, 0, 254, 0, 0, 7, 0, 0, 0, 0}, &d, ifNameOf)
	if d.Prefix != "::/0" || d.Type != "unreachable" {
		t.Errorf("default %+v", d)
	}
	if err := parseRouteGet([]byte{1, 2}, &d, ifNameOf); err == nil {
		t.Error("short message accepted")
	}
	parseRouteGet(append(make([]byte, 12), 0xff, 0xff, 1), &d, ifNameOf) // junk attributes do not panic
}

func TestCLIShowCEF(t *testing.T) {
	old := routeGetFn
	defer func() { routeGetFn = old }()
	var asked routeGetReq
	routeGetFn = func(r routeGetReq, l *FwdLookup) error {
		asked = r
		if r.Dst.String() == "10.99.0.1" {
			return errorString("network is unreachable")
		}
		l.Prefix, l.Type, l.Table, l.Gateway, l.Iface, l.PrefSrc, l.Proto = "10.1.0.0/16", "unicast", 254, "192.0.2.1", "eth4", "192.0.2.9", "bgp"
		return nil
	}
	c, out, srv := diagRig(t)
	_ = srv
	got := cliRun(t, c, out, "show ip cef 10.1.2.3")
	wantLines(t, got, "10.1.0.0/16, table main", "  nexthop 192.0.2.1 eth4, source 192.0.2.9")
	got = cliRun(t, c, out, "show ip cef 10.99.0.1")
	wantLines(t, got, "10.99.0.1: no forwarding entry (network is unreachable)")
	got = cliRun(t, c, out, "show ip cef exact-route 10.9.9.9 10.1.2.3")
	if asked.Src.String() != "10.9.9.9" {
		t.Errorf("source not passed: %+v", asked)
	}
	wantLines(t, got, "nexthop 192.0.2.1")
	got = cliRun(t, c, out, "show ip cef 10.1.2.3 input-interface eth99")
	wantLines(t, got, "% no interface eth99")
	got = cliRun(t, c, out, "show ip cef vrf blue 10.1.2.3")
	wantLines(t, got, "% VRF blue does not exist")
	got = cliRun(t, c, out, "show ip cef 10.1.2.3 detail")
	wantLines(t, got, "RIB: 10.1.0.0/16, bgp, distance 20, metric 0, via 192.0.2.1", "show ip policy")
	got = cliRun(t, c, out, "show ipv6 cef 10.1.2.3")
	wantLines(t, got, "% Invalid input")
}

type errorString string

func (e errorString) Error() string { return string(e) }

func init() {
	diagTestRoutes = func(mux *http.ServeMux) {
		mux.HandleFunc("/api/rib", func(w http.ResponseWriter, _ *http.Request) {
			json.NewEncoder(w).Encode([]RIBEntry{{Route: Route{Prefix: netip.MustParsePrefix("10.1.0.0/16"), NextHop: netip.MustParseAddr("192.0.2.1"), Proto: "bgp", Distance: 20}, Selected: true, FIB: true}})
		})
	}
}
