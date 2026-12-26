package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

const mplsFwdIOS = `hostname p1
router-id 10.255.0.1
!
mpls forwarding backend hybrid
mpls forwarding xdp-mode native
mpls forwarding entries 65536
!
interface eth1
 mpls ip
!
interface eth2
 mpls ip
 mpls forwarding backend linux
!
interface eth3
 mpls ip
 mpls forwarding backend ebpf-tc
!
end
`

func TestIOSMPLSForwardingRoundTrip(t *testing.T) {
	c, err := parseIOS(mplsFwdIOS)
	if err != nil {
		t.Fatal(err)
	}
	m := c.MPLS
	if m.Backend != "hybrid" || m.XDPMode != "native" || m.AccelEntries != 65536 ||
		!reflect.DeepEqual(m.IfBackends, []MPLSIfBackend{{"eth2", "linux"}, {"eth3", "ebpf-tc"}}) {
		t.Fatalf("parsed %+v", m)
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(again.MPLS, c.MPLS) {
		t.Errorf("round trip changed the settings:\n%s", text)
	}
	for _, l := range []string{"mpls forwarding backend hybrid", " mpls forwarding backend ebpf-tc", "mpls forwarding xdp-mode native"} {
		if !strings.Contains(text, l) {
			t.Errorf("rendering lacks %q", l)
		}
	}
	// the default renders nothing
	plain, _ := parseIOS("router-id 10.0.0.1\ninterface eth1\n mpls ip\n")
	if strings.Contains(renderIOS(plain), "forwarding") {
		t.Error("default backend rendered")
	}
	for _, bad := range []string{
		"mpls forwarding backend dpdk",
		"mpls forwarding entries 10",
		"interface eth9\n mpls forwarding backend ebpf-xdp", // no mpls ip
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestMPLSForwardingPlan(t *testing.T) {
	cfg := func(text string) *Config {
		t.Helper()
		c, err := parseIOS("router-id 10.0.0.1\n" + text)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if p := planMPLSAccel(cfg("interface eth1\n mpls ip\n")); p != nil {
		t.Errorf("linux backend planned %+v", p)
	}
	p := planMPLSAccel(cfg(mplsFwdIOS))
	want := []mplsIfPlan{{Iface: "eth1", Backend: "hybrid", XDPMode: "native"}, {Iface: "eth3", Backend: "ebpf-tc", XDPMode: "native"}}
	if p == nil || !reflect.DeepEqual(p.Ifaces, want) || !p.VRFPop || !p.PropagateTTL || p.Entries != 65536 {
		t.Fatalf("plan %+v", p)
	}
	// an interface can opt in while the router default stays linux
	p = planMPLSAccel(cfg("interface eth1\n mpls ip\n mpls forwarding backend ebpf-xdp\ninterface eth2\n mpls ip\n"))
	if p == nil || len(p.Ifaces) != 1 || p.Ifaces[0].Iface != "eth1" || p.Ifaces[0].XDPMode != "auto" || p.Entries != mplsDefaultEntries {
		t.Errorf("per-interface plan %+v", p)
	}
	// the firewall keeps VPN labels in the kernel, and its XDP program has the
	// interface: hybrid falls back to tc, ebpf-xdp to the kernel
	fw := "interface eth1\n mpls ip\n firewall acceleration xdp\ninterface eth2\n mpls ip\n firewall acceleration xdp\n mpls forwarding backend ebpf-xdp\n!\nfirewall\n acceleration xdp\n"
	p = planMPLSAccel(cfg("mpls forwarding backend hybrid\nno mpls ip propagate-ttl\n" + fw))
	if p == nil || p.VRFPop || p.PropagateTTL || !reflect.DeepEqual(p.Ifaces, []mplsIfPlan{{Iface: "eth1", Backend: "ebpf-tc", XDPMode: "auto"}}) || len(p.Excluded) != 2 {
		t.Fatalf("firewall plan %+v", p)
	}
}

// Changing the backend must reach only the mpls-forwarding unit: LDP keeps its
// sessions and the VRFs their routes.
func TestMPLSBackendChangeSparesLDP(t *testing.T) {
	r := &Router{mfwd: newMPLSFwd(), st: newUnitState()}
	old, err := parseIOS("router-id 10.0.0.1\ninterface eth1\n mpls ip\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"mpls forwarding backend ebpf-xdp\n", "mpls forwarding backend hybrid\nmpls forwarding entries 2048\n",
		"interface eth1\n mpls forwarding backend ebpf-tc\n"} {
		next, err := parseIOS("router-id 10.0.0.1\ninterface eth1\n mpls ip\n" + change)
		if err != nil {
			t.Fatal(err)
		}
		var changed []string
		for _, u := range r.units(old, next) {
			if !reflect.DeepEqual(u.spec(old), u.spec(next)) {
				changed = append(changed, u.name)
			}
		}
		if !reflect.DeepEqual(changed, []string{"mpls-forwarding"}) {
			t.Errorf("%q changes units %v", change, changed)
		}
	}
}

// ---------------------------------------------------------------- the mirror

type fwdLog struct{ ops []string }

type fakeLinuxLFIB struct {
	log  *fwdLog
	fail map[uint32]bool
}

func (f *fakeLinuxLFIB) Replace(label uint32, paths []lfibPath) error {
	if f.fail[label] {
		return errors.New("no")
	}
	f.log.ops = append(f.log.ops, fmt.Sprintf("kernel set %d", label))
	return nil
}

func (f *fakeLinuxLFIB) Delete(label uint32) error {
	f.log.ops = append(f.log.ops, fmt.Sprintf("kernel del %d", label))
	return nil
}

type fakeAccel struct {
	log    *fwdLog
	m      map[uint32][]byte
	zeroed []uint32
	plans  int
	closed bool
}

func (a *fakeAccel) Apply(*mplsAccelPlan) { a.plans++ }
func (a *fakeAccel) Set(l uint32, v []byte) error {
	a.log.ops = append(a.log.ops, fmt.Sprintf("map set %d", l))
	a.m[l] = v
	return nil
}
func (a *fakeAccel) Delete(l uint32) error {
	a.log.ops = append(a.log.ops, fmt.Sprintf("map del %d", l))
	delete(a.m, l)
	return nil
}
func (a *fakeAccel) ZeroSlot(s uint32) { a.zeroed = append(a.zeroed, s) }
func (a *fakeAccel) Status(map[uint32]uint32, bool) MPLSAccelStatus {
	return MPLSAccelStatus{Counters: map[string]uint64{"forwarded_swap": 5, "punt_ttl_expiring": 2, "errors": 0}}
}
func (a *fakeAccel) Close() { a.closed = true }

func newFwdRig(t *testing.T) (*mplsFwd, *fwdLog, *[]*fakeAccel, mplsDataplane) {
	log := &fwdLog{}
	var made []*fakeAccel
	f := newMPLSFwd()
	f.newAccel = func(*mplsAccelPlan) (mplsAccel, error) {
		a := &fakeAccel{log: log, m: map[uint32][]byte{}}
		made = append(made, a)
		return a, nil
	}
	f.popVRF = func(label uint32, _ int, add bool) error {
		log.ops = append(log.ops, fmt.Sprintf("kernel vrf %d %v", label, add))
		return nil
	}
	dp := f.setLinux(&fakeLinuxLFIB{log: log, fail: map[uint32]bool{}})
	return f, log, &made, dp
}

func testPlan(entries int) *mplsAccelPlan {
	return &mplsAccelPlan{Ifaces: []mplsIfPlan{{Iface: "eth1", Backend: "ebpf-xdp", XDPMode: "auto"}}, Entries: entries, VRFPop: true, PropagateTTL: true}
}

// What a crashed process left goes, except the labels written again since.
func TestMPLSFwdSweep(t *testing.T) {
	f, log, _, dp := newFwdRig(t)
	f.adopt([]uint32{100, 101, 102, 103})
	if err := dp.Replace(101, []lfibPath{lpath("10.1.1.2", 2, 200)}); err != nil {
		t.Fatal(err)
	}
	_ = dp.Delete(102)
	log.ops = nil
	if n := f.sweep(); n != 2 || !reflect.DeepEqual(log.ops, []string{"kernel del 100", "kernel del 103"}) {
		t.Errorf("swept %d: %v", n, log.ops)
	}
	if n := f.sweep(); n != 0 {
		t.Errorf("a second sweep deleted %d", n)
	}
}

func TestMPLSFwdOrdering(t *testing.T) {
	f, log, made, dp := newFwdRig(t)
	f.configure(mplsBackendXDP, testPlan(1024))
	if err := dp.Replace(100, []lfibPath{lpath("10.1.1.2", 2, 200)}); err != nil {
		t.Fatal(err)
	}
	if err := dp.Delete(100); err != nil {
		t.Fatal(err)
	}
	_ = f.popToVRF(1000, 9, 1001, "red", true)
	_ = f.popToVRF(1000, 9, 1001, "red", false)
	// the kernel learns first and forgets last: a punted packet always finds an
	// entry at least as new as the one the fast path used
	want := []string{"kernel set 100", "map set 100", "map del 100", "kernel del 100", "kernel vrf 1000 true", "map set 1000", "map del 1000", "kernel vrf 1000 false"}
	if !reflect.DeepEqual(log.ops, want) {
		t.Errorf("operations\n got %v\nwant %v", log.ops, want)
	}
	if len((*made)[0].m) != 0 {
		t.Error("map not empty")
	}
}

func TestMPLSFwdBackendSwitch(t *testing.T) {
	f, log, made, dp := newFwdRig(t)
	// entries programmed while the backend is linux reach only the kernel
	_ = dp.Replace(100, []lfibPath{lpath("10.1.1.2", 2, 200)})
	_ = dp.Replace(101, []lfibPath{lpath("fe80::1", 2, 200)}) // the fast path cannot take it
	_ = f.popToVRF(1000, 9, 1001, "red", true)
	if len(*made) != 0 {
		t.Fatal("fast path started for linux")
	}
	f.configure(mplsBackendXDP, testPlan(1024))
	a := (*made)[0]
	if len(a.m) != 2 || a.m[100] == nil || a.m[1000] == nil {
		t.Fatalf("map after switching on: %v", mapsKeys(a.m))
	}
	st := f.Status(true)
	if !st.Active || st.Labels != 3 || st.Entries != 2 || st.Ineligible != 1 || st.Accelerated != 5 || st.Punted != 2 {
		t.Errorf("status %+v", st)
	}
	if l := st.LabelStats[1]; l.Label != 101 || l.Fast || l.Reason != "IPv6 next hop" {
		t.Errorf("label 101: %+v", l)
	}
	// a plan change in place keeps the maps
	log.ops = nil
	p := testPlan(1024)
	p.Ifaces[0].Backend = mplsBackendHybrid
	f.configure(mplsBackendHybrid, p)
	if len(*made) != 1 || a.plans != 2 || len(log.ops) != 0 {
		t.Errorf("in-place update: %d runtimes, %d plans, ops %v", len(*made), a.plans, log.ops)
	}
	// the firewall takes the VPN label out, in place
	p = testPlan(1024)
	p.VRFPop = false
	f.configure(mplsBackendXDP, p)
	if a.m[1000] != nil || a.m[100] == nil {
		t.Error("VPN label still in the map with the firewall on")
	}
	// switching off closes the runtime and leaves the kernel table alone
	log.ops = nil
	f.configure(mplsBackendLinux, nil)
	if !a.closed || len(log.ops) != 0 {
		t.Errorf("switch off: closed %v, ops %v", a.closed, log.ops)
	}
	if st := f.Status(false); st.Active || st.Labels != 3 {
		t.Errorf("status after switching off %+v", st)
	}
	// a new table size needs new maps
	f.configure(mplsBackendXDP, testPlan(1024))
	f.configure(mplsBackendXDP, testPlan(2048))
	if len(*made) != 3 || !(*made)[1].closed || len((*made)[2].m) != 2 {
		t.Errorf("resize: %d runtimes", len(*made))
	}
}

func TestMPLSFwdFailures(t *testing.T) {
	f, _, made, dp := newFwdRig(t)
	f.configure(mplsBackendXDP, testPlan(2))
	a := (*made)[0]
	for _, l := range []uint32{100, 101, 102} {
		_ = dp.Replace(l, []lfibPath{lpath("10.1.1.2", 2, 200)})
	}
	if len(a.m) != 2 || a.m[102] != nil {
		t.Fatalf("capacity 2: %d entries", len(a.m))
	}
	if r := f.entries[102].reason; !strings.Contains(r, "full") {
		t.Errorf("reason %q", r)
	}
	// freeing a slot lets the next update in, with its counters cleared
	_ = dp.Delete(100)
	_ = dp.Replace(102, []lfibPath{lpath("10.1.1.2", 2, 300)})
	if a.m[102] == nil || len(a.zeroed) != 3 || a.zeroed[2] != a.zeroed[0] {
		t.Errorf("slot reuse: entries %d zeroed %v", len(a.m), a.zeroed)
	}
	// when the kernel refuses an update, the fast path must not keep the old one
	f.linux.(*fakeLinuxLFIB).fail[101] = true
	if err := dp.Replace(101, []lfibPath{lpath("10.1.1.2", 2, 400)}); err == nil {
		t.Fatal("no error")
	}
	if a.m[101] != nil {
		t.Error("stale entry left in the map")
	}
	// a runtime that cannot start leaves the kernel forwarding, and says why
	g, _, _, _ := newFwdRig(t)
	g.newAccel = func(*mplsAccelPlan) (mplsAccel, error) { return nil, errors.New("no CONFIG_MPLS_ROUTING") }
	g.configure(mplsBackendXDP, testPlan(1024))
	if st := g.Status(false); st.Active || !strings.Contains(st.Reason, "CONFIG_MPLS_ROUTING") || st.Interfaces[0].Mode != "linux" || len(st.Log) != 1 {
		t.Errorf("status %+v", st)
	}
}

func mapsKeys[V any](m map[uint32]V) []uint32 {
	var out []uint32
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCLIShowMPLSForwarding(t *testing.T) {
	st := MPLSAccelStatus{Backend: "hybrid", Active: true, PropagateTTL: true, VPNPop: false, VPNPopReason: "the firewall is configured",
		Labels: 3, Entries: 2, Capacity: 16384, Ineligible: 1, MapMemory: 4 << 20, Accelerated: 90, Punted: 10,
		Interfaces: []MPLSAccelIf{{Name: "eth1", Backend: "hybrid", Mode: "xdp-native", ProgID: 42}, {Name: "eth2", Backend: "hybrid", Mode: "tc", Error: ""}},
		Counters:   map[string]uint64{"forwarded_swap": 90, "punt_ttl_expiring": 10},
		Programs:   []MPLSAccelProg{{Hook: "xdp-native", Instructions: 1322}},
		Egress:     []MPLSAccelEgress{{Interface: "eth1", Ifindex: 2, TC: true, Native: true, Redirected: 90}},
		Excluded:   []AccelExclusion{{Interface: "eth2", Backend: "hybrid", Reason: "firewall acceleration uses XDP on this interface: tc is used instead"}},
		LabelStats: []MPLSAccelLabel{{Label: 16, Fast: true, Packets: 90, Bytes: 9000, Punted: 10}, {Label: 1000, VRF: "red", Reason: "VPN label: the firewall is configured"}},
		Log:        []MPLSAccelError{{Time: "2026-12-14T10:00:00Z", Message: "eth3: not an Ethernet device"}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/mpls/forwarding", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "p1"}
	wantLines(t, cliRun(t, c, out, "show mpls forwarding backend"), "Forwarding backend: hybrid",
		"eth1       hybrid      xdp-native  42", "eth2       hybrid      tc          -")
	wantLines(t, cliRun(t, c, out, "show mpls forwarding statistics"),
		"16           -    yes        90       9000   10", "1000         red  no         0        0      0          VPN label: the firewall is configured")
	wantLines(t, cliRun(t, c, out, "show mpls acceleration"), "MPLS forwarding backend hybrid, fast path running",
		"VPN labels in the fast path: false (the firewall is configured)", "Labels: 3 in the table, 2 in the fast path (capacity 16384), 1 it cannot forward",
		"Map memory: 4096 KiB", "Packets: 90 accelerated, 10 handed to the kernel, 0 errors", "Program xdp-native: 1322 instructions",
		"forwarded_swap     90", "eth1       true      true                 90")
	wantLines(t, cliRun(t, c, out, "show mpls acceleration errors"), "eth2: firewall acceleration uses XDP",
		"Labels left to the kernel, VPN label: the firewall is configured: 1000", "eth3: not an Ethernet device")
}
