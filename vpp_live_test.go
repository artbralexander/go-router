package main

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestVPPAPILive runs the API client against a real VPP: VPP_API_SOCK is its
// api.sock, VPP_CLI_SOCK its cli.sock (lab/vpp runs it). It checks the codec
// both ways, measures route writes through the API against one vppctl per
// route, and leaves VPP as it found it. VPP_LIVE_ROUTES sets the route count.
func TestVPPAPILive(t *testing.T) {
	sock := os.Getenv("VPP_API_SOCK")
	if sock == "" {
		t.Skip("VPP_API_SOCK not set")
	}
	a, err := dialVPPAPI(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	pairs, err := a.LCPPairs()
	if err != nil || len(pairs) == 0 {
		t.Fatalf("lcp pairs %v %v", pairs, err)
	}
	t.Logf("lcp pairs: %+v", pairs)
	sw := pairs[0].Phy
	n := 100000
	if v, err := strconv.Atoi(os.Getenv("VPP_LIVE_ROUTES")); err == nil {
		n = v
	}
	const table = 4242
	mk := func(add bool) []vppOp {
		ops := make([]vppOp, n)
		for i := range ops {
			r := &vppRoute{Table: table, Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)}), 32),
				Paths: []vppPath{{SwIfIndex: vppNoIf, TableID: table, Proto: vppNHIP4, NextHop: netip.MustParseAddr("192.0.2.1"), Labels: []uint32{uint32(16 + i%1000)}}}}
			ops[i] = vppOp{Desc: "route", Msg: vppMsgIPRouteAddDel, Reply: vppMsgIPRouteAddDelReply,
				Build: func(id uint16, c, ctx uint32) []byte { return vppIPRouteMsg(id, c, ctx, add, r) }}
		}
		return ops
	}
	table4 := []vppOp{{Desc: "table", Msg: vppMsgIPTableAddDel, Reply: vppMsgIPTableAddDelReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppIPTableMsg(id, c, ctx, true, false, table) }}}
	if errs := a.Batch(table4); errs[0] != nil {
		t.Fatal(errs[0])
	}
	start := time.Now()
	for i, err := range a.Batch(mk(true)) {
		if err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
	}
	add := time.Since(start)
	start = time.Now()
	rs, err := a.DumpRoutes(table, false)
	dump := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	ours := 0
	for _, r := range rs {
		if vppRouteIsOurs(r) {
			ours++
			if r.Paths[0].NextHop != netip.MustParseAddr("192.0.2.1") || len(r.Paths[0].Labels) != 1 {
				t.Fatalf("read back %+v", r)
			}
		}
	}
	if ours != n {
		t.Errorf("dump has %d of %d routes", ours, n)
	}
	start = time.Now()
	for i, err := range a.Batch(mk(false)) {
		if err != nil {
			t.Fatalf("delete %d: %v", i, err)
		}
	}
	del := time.Since(start)
	rate := func(d time.Duration) string { return fmt.Sprintf("%.0f/s", float64(n)/d.Seconds()) }
	t.Logf("API: %d routes added in %v (%s), dumped in %v, deleted in %v (%s)", n, add.Round(time.Millisecond), rate(add), dump.Round(time.Millisecond), del.Round(time.Millisecond), rate(del))

	// the same through vppctl, one process per route, as the CLI-based design did
	if cli := os.Getenv("VPP_CLI_SOCK"); cli != "" {
		const m = 300
		start = time.Now()
		for i := 0; i < m; i++ {
			out, err := exec.Command("vppctl", "-s", cli, "ip", "route", "add", fmt.Sprintf("100.200.%d.%d/32", i>>8, i&255), "table", "4242", "via", "192.0.2.1").CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "" {
				t.Fatalf("vppctl: %v %s", err, out)
			}
		}
		per := time.Since(start) / m
		for i := 0; i < m; i++ {
			_ = exec.Command("vppctl", "-s", cli, "ip", "route", "del", fmt.Sprintf("100.200.%d.%d/32", i>>8, i&255), "table", "4242").Run()
		}
		t.Logf("vppctl: %v per route, %.0f/s: %d routes would take %v (the API: %v)", per.Round(time.Microsecond), 1/per.Seconds(), n, (per * time.Duration(n)).Round(time.Second), add.Round(time.Millisecond))
		fmt.Printf("VPPRATE api_add=%s vppctl_per_route=%v\n", rate(add), per.Round(time.Microsecond))
	}

	// MPLS: an entry written and read back
	mpls := []vppOp{
		{Desc: "mpls table", Msg: vppMsgMPLSTableAddDel, Reply: vppMsgMPLSTableReply, Build: func(id uint16, c, ctx uint32) []byte { return vppMPLSTableMsg(id, c, ctx, true, 0) }},
		{Desc: "mpls enable", Msg: vppMsgMPLSEnable, Reply: vppMsgMPLSEnableReply, Build: func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, sw, true) }},
	}
	r := &vppMPLSRoute{Label: 777, EOS: true, EOSProto: vppNHIP4, Paths: []vppPath{{SwIfIndex: sw, Proto: vppNHIP4, NextHop: netip.MustParseAddr("10.91.2.10"), Labels: []uint32{888}}}}
	mpls = append(mpls, mplsRouteOp(true, r))
	for i, err := range a.Batch(mpls) {
		if err != nil {
			t.Fatalf("mpls op %d: %v", i, err)
		}
	}
	ms, err := a.DumpMPLS()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range ms {
		if x.Label == 777 && x.EOS && len(x.Paths) == 1 && x.Paths[0].SwIfIndex == sw && len(x.Paths[0].Labels) == 1 && x.Paths[0].Labels[0] == 888 {
			found = true
		}
	}
	if !found {
		t.Errorf("label 777 not read back: %+v", ms)
	}
	a.Batch([]vppOp{mplsRouteOp(false, r), mplsEnableOp("", sw, false)})
}

// TestVPPLinkEventsLive reads the link events of a real VPP: a loopback made for it has its
// link go up and down with the administrative state.
func TestVPPLinkEventsLive(t *testing.T) {
	sock, cli := os.Getenv("VPP_API_SOCK"), os.Getenv("VPP_CLI_SOCK")
	if sock == "" || cli == "" {
		t.Skip("VPP_API_SOCK or VPP_CLI_SOCK not set")
	}
	ctl := func(args ...string) string {
		out, err := exec.Command("vppctl", append([]string{"-s", cli}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("vppctl %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	name := ctl("create", "loopback", "interface")
	defer func() { ctl("delete", "loopback", "interface", "intfc", name) }()
	type event struct {
		sw uint32
		up bool
	}
	stop, events, ended := make(chan struct{}), make(chan event, 100), make(chan error, 1)
	defer close(stop)
	go func() { ended <- vppLinkEvents(sock, stop, func(sw uint32, up bool) { events <- event{sw, up} }) }()
	time.Sleep(time.Second) // the subscription is not acknowledged to the caller
	var sw uint32
	for i, up := range []bool{true, false} {
		ctl("set", "interface", "state", name, map[bool]string{true: "up", false: "down"}[up])
		for deadline := time.After(5 * time.Second); ; {
			select {
			case e := <-events:
				if e.up != up {
					continue // the administrative state is told on its own
				}
				if i > 0 && e.sw != sw {
					t.Fatalf("event for interface %d, then %d", sw, e.sw)
				}
				sw = e.sw
			case err := <-ended:
				t.Fatalf("connection ended: %v", err)
			case <-deadline:
				t.Fatalf("no event with link up=%v for %s", up, name)
			}
			break
		}
	}
	t.Logf("%s is interface %d", name, sw)
}
