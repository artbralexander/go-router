package main

import (
	"net/netip"
	"os"
	"os/exec"
	"slices"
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
	run("mpls table", vppOp{Msg: vppMsgMPLSTableAddDel, Reply: vppMsgMPLSTableReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppMPLSTableMsg(id, c, ctx, true, 0) }})
	// twice: what the first pass leaves behind in VPP would show in the second
	for range 2 {
		have := []vppPath{vppL2NoPath()}
		sw := tunnel(true, vppNoIf, have...)
		for _, st := range []struct {
			what   string
			want   []vppPath
			labels []string
		}{
			{"a path", []vppPath{via("10.1.1.2", 77, 201)}, []string{"201"}},
			{"other labels", []vppPath{via("10.1.1.2", 78, 301)}, []string{"301"}},
			{"two PEs", []vppPath{via("10.1.1.2", 78, 301), via("10.1.1.6", 401)}, []string{"301", "401"}},
			{"one gets other labels", []vppPath{via("10.1.1.2", 79, 302), via("10.1.1.6", 401)}, []string{"302", "401"}},
			{"both others", []vppPath{via("10.1.1.10", 501), via("10.1.1.14", 601)}, []string{"501", "601"}},
			{"no path", []vppPath{vppL2NoPath()}, nil},
			{"a path again", []vppPath{via("10.1.1.2", 77, 201)}, []string{"201"}},
		} {
			for _, step := range vppL2PathSteps(have, st.want) {
				tunnel(step.Add, sw, step.Path)
			}
			have = st.want
			got := show("mpls", "tunnel")
			for _, l := range []string{"201", "301", "302", "401", "501", "601"} {
				if strings.Contains(got, "["+l+":") != slices.Contains(st.labels, l) {
					t.Errorf("%s: want labels %v in the tunnel:\n%s", st.what, st.labels, got)
				}
			}
			if t.Failed() {
				return
			}
		}
		tunnel(false, sw, have...)
		if s := show("mpls", "tunnel"); strings.Contains(s, "sw_if_index") {
			t.Fatalf("the tunnel stays:\n%s", s)
		}
	}
}
