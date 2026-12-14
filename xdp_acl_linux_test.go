package main

// The XDP classifier against a real kernel: the verifier must accept the program
// for every list size up to the limit, and BPF_PROG_TEST_RUN must give the
// verdicts the reference semantics do. Needs root:
//   docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run XDPKernel .

import (
	"math/rand"
	"os"
	"testing"
	"time"
)

func xdpKernelRig(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	if c := kernelAccelCaps(); c["xdp_program"] != "yes" || c["bpf_lpm_trie"] != "yes" {
		t.Skipf("kernel lacks XDP or LPM tries: %v", c)
	}
}

func TestXDPKernelVerdicts(t *testing.T) {
	xdpKernelRig(t)
	r := rand.New(rand.NewSource(3))
	for round := range 20 {
		n := []int{1, 5, 30, 100, 300}[round%5]
		in4, in6 := randProg(r, false, n), randProg(r, true, n)
		tb, err := buildXDPTables(in4, in6)
		if err != nil {
			t.Fatal(err)
		}
		x, err := newXDPACL(tb)
		if err != nil {
			t.Fatal(err)
		}
		for range 200 {
			v6 := r.Intn(2) == 0
			k := randPkt(r, v6)
			prog := in4
			if v6 {
				prog = in6
			}
			got, _, err := bpfTestRun(x.prog, buildFrame(k, pktOpt{}))
			if err != nil {
				t.Fatal(err)
			}
			want := uint32(xdpPass)
			if !(v6 && k.Proto == 50) {
				_, w, _ := xdpExpect(prog, k)
				want = uint32(w)
			}
			if got != want {
				t.Fatalf("round %d %+v: kernel %d, want %d", round, k, got, want)
			}
		}
		x.closeFDs()
	}
}

func TestXDPKernelDefers(t *testing.T) {
	xdpKernelRig(t)
	deny, _ := aceRule(ACE{Action: "deny", Source: "any", Destination: "any"}, false)
	deny6, _ := aceRule(ACE{Action: "deny", Source: "any", Destination: "any"}, true)
	tb, _ := buildXDPTables(&aclProg{Name: "D", Rules: []aclRule{deny}}, &aclProg{Name: "D6", V6: true, Rules: []aclRule{deny6}})
	x, err := newXDPACL(tb)
	if err != nil {
		t.Fatal(err)
	}
	defer x.closeFDs()
	k := randPkt(rand.New(rand.NewSource(1)), false)
	k.Proto, k.SPort, k.DPort, k.ICMPType = 6, 1000, 80, -1
	k6 := randPkt(rand.New(rand.NewSource(1)), true)
	k6.Proto, k6.SPort, k6.DPort, k6.ICMPType = 6, 1000, 80, -1
	for name, f := range map[string][]byte{
		"fragment":  buildFrame(k, pktOpt{frag: true}),
		"vlan":      buildFrame(k, pktOpt{vlan: true}),
		"ext":       buildFrame(k6, pktOpt{ext: true}),
		"truncated": buildFrame(k, pktOpt{trunc: 18}),
		"short ip":  buildFrame(k, pktOpt{short: 18}),
	} {
		if got, _, err := bpfTestRun(x.prog, f); err != nil || got != xdpPass {
			t.Errorf("%s: %d %v", name, got, err)
		}
	}
	if got, _, _ := bpfTestRun(x.prog, buildFrame(k, pktOpt{})); got != xdpDrop {
		t.Errorf("deny: %d", got)
	}
	stats, rules := x.Counters()
	if stats["deferred_fragment"] != 1 || stats["deferred_vlan"] != 1 || stats["denied"] != 1 || rules[0].Packets != 1 {
		t.Errorf("counters %v %v", stats, rules)
	}
}

// TestXDPKernelScale loads the largest lists the classifier takes.
func TestXDPKernelScale(t *testing.T) {
	xdpKernelRig(t)
	r := rand.New(rand.NewSource(4))
	for _, n := range []int{10, 100, 1000, 10000, xdpMaxWords*64 - 2} {
		in4, in6 := randProg(r, false, n), randProg(r, true, n)
		tb, err := buildXDPTables(in4, in6)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		x, err := newXDPACL(tb)
		if err != nil {
			t.Fatalf("%d rules: %v", n, err)
		}
		t.Logf("%5d rules per family: %d instructions, loaded in %v", n, x.insns, time.Since(start).Round(time.Millisecond))
		for range 50 {
			v6 := r.Intn(2) == 0
			k := randPkt(r, v6)
			prog := in4
			if v6 {
				prog = in6
			}
			got, _, _ := bpfTestRun(x.prog, buildFrame(k, pktOpt{}))
			want := uint32(xdpPass)
			if !(v6 && k.Proto == 50) {
				_, w, _ := xdpExpect(prog, k)
				want = uint32(w)
			}
			if got != want {
				t.Fatalf("%d rules %+v: kernel %d, want %d", n, k, got, want)
			}
		}
		x.closeFDs()
	}
}
