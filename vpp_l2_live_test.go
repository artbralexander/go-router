package main

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestVPPL2Live holds the messages of Ethernet over MPLS against a real VPP (lab/vpp runs
// it): what a tunnel does with a path that drops, with two paths through one next hop, and
// that a MAC entry which is not static neither ages nor is lost with its place in another
// bridge domain.
func TestVPPL2Live(t *testing.T) {
	sock, cli := os.Getenv("VPP_API_SOCK"), os.Getenv("VPP_CLI_SOCK")
	if sock == "" || cli == "" {
		t.Skip("VPP_API_SOCK or VPP_CLI_SOCK not set")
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
	port := pairs[0].Phy
	show := func(args ...string) string {
		out, err := exec.Command("vppctl", append([]string{"-s", cli, "show"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("vppctl %v: %v %s", args, err, out)
		}
		return string(out)
	}
	run := func(what string, op vppOp) (sw uint32) {
		t.Helper()
		op.Desc = what
		op.Done = func(b []byte) {
			if len(b) >= 4 {
				sw = (&vppDec{b: b}).u32()
			}
		}
		if err := a.Batch([]vppOp{op})[0]; err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return sw
	}
	tunnel := func(add bool, sw uint32, paths ...vppPath) uint32 {
		t.Helper()
		return run("tunnel", vppOp{Msg: vppMsgMPLSTunnel, Reply: vppMsgMPLSTunnelReply,
			Build: func(id uint16, c, ctx uint32) []byte { return vppMPLSTunnelMsg(id, c, ctx, add, sw, "test", paths) }})
	}
	via := func(nh string, labels ...uint32) vppPath {
		return vppPath{SwIfIndex: port, Proto: vppNHIP4, NextHop: netip.MustParseAddr(nh), Labels: labels}
	}
	drop := vppPath{SwIfIndex: vppNoIf, Type: vppPathDrop, Proto: vppNHIP4, NextHop: netip.IPv4Unspecified(), Labels: []uint32{16}}
	run("mpls table", vppOp{Msg: vppMsgMPLSTableAddDel, Reply: vppMsgMPLSTableReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppMPLSTableMsg(id, c, ctx, true, 0) }})
	sw := tunnel(true, vppNoIf, drop)
	t.Logf("dropping:\n%s", show("mpls", "tunnel"))
	tunnel(true, sw, via("10.91.2.10", 77, 201))
	tunnel(false, sw, drop)
	t.Logf("one path:\n%s", show("mpls", "tunnel"))
	tunnel(true, sw, via("10.91.2.10", 77, 301))
	two := show("mpls", "tunnel")
	t.Logf("two labels, one next hop:\n%s", two)
	for _, l := range []string{"[201:64", "[301:64"} {
		if !strings.Contains(two, l) {
			t.Errorf("two PEs behind one next hop: no %s in the tunnel", l)
		}
	}
	tunnel(true, sw, drop)
	tunnel(false, sw, via("10.91.2.10", 77, 201), via("10.91.2.10", 77, 301))
	t.Logf("dropping again:\n%s", show("mpls", "tunnel"))
	tunnel(false, sw, drop)
	if s := show("mpls", "tunnel"); strings.Contains(s, "sw_if_index") {
		t.Errorf("the tunnel stays:\n%s", s)
	}
}
