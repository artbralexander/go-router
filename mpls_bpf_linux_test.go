package main

// The eBPF MPLS fast path in a real kernel: the verifier must accept every
// variant, and BPF_PROG_TEST_RUN, with the kernel's own FIB and neighbour tables
// behind bpf_fib_lookup, must forward and punt as the interpreter tests expect.
// Needs root and iproute2 (it builds veth pairs and a VRF in its namespace):
//   docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24-alpine \
//     sh -c 'apk add -q iproute2 && go test -count=1 -run MPLSKernel .'

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

type mplsKernelRig struct {
	t   *testing.T
	b   *bpfMPLS
	idx map[string]int
	mac map[string][]byte
	nbr map[string][]byte
}

func newMPLSKernelRig(t *testing.T) *mplsKernelRig {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	// root without privileges (the image build): no eBPF, no devices, no sysctls
	fd, err := bpfMapNew(bpfMapArray, 4, 4, 1)
	if err != nil {
		t.Skipf("no eBPF maps here: %v", err)
	}
	syscall.Close(fd)
	if err := exec.Command("ip", "link", "add", "mkprobe", "type", "dummy").Run(); err != nil {
		t.Skip("cannot create network devices here (run in a privileged container)")
	}
	_ = exec.Command("ip", "link", "del", "mkprobe").Run()
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		t.Skipf("cannot set sysctls here: %v", err)
	}
	r := &mplsKernelRig{t: t, idx: map[string]int{}, mac: map[string][]byte{}, nbr: map[string][]byte{}}
	sh := func(cmd string) {
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}
	for _, d := range []string{"mk0", "mk1", "mk2", "mkvrf"} {
		_ = exec.Command("ip", "link", "del", d).Run()
	}
	sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.forwarding=1 net.ipv4.conf.default.forwarding=1 net.ipv6.conf.all.forwarding=1")
	sh("ip link add mkvrf type vrf table 77 && ip link set mkvrf up")
	for i, d := range []string{"mk0", "mk1", "mk2"} {
		sh("ip link add " + d + " type veth peer name " + d + "p && ip link set " + d + " up && ip link set " + d + "p up")
		if i == 2 {
			sh("ip link set mk2 master mkvrf")
		}
	}
	sh("ip addr add 10.77.1.1/24 dev mk0 && ip addr add 10.77.2.1/24 dev mk1 && ip addr add 192.168.77.1/24 dev mk2 && ip -6 addr add fd77::1/64 dev mk2 nodad")
	sh("ip route add 10.78.0.0/16 via 10.77.1.2")
	sh("ip neigh add 10.77.1.2 lladdr 02:00:00:00:77:02 dev mk0 nud permanent")
	sh("ip neigh add 192.168.77.10 lladdr 02:00:00:00:77:10 dev mk2 nud permanent")
	sh("ip -6 neigh add fd77::10 lladdr 02:00:00:00:77:10 dev mk2 nud permanent")
	t.Cleanup(func() {
		for _, d := range []string{"mk0", "mk1", "mk2", "mkvrf"} {
			_ = exec.Command("ip", "link", "del", d).Run()
		}
	})
	for _, d := range []string{"mk0", "mk1", "mk2", "mkvrf"} {
		ifc, err := net.InterfaceByName(d)
		if err != nil {
			t.Fatal(err)
		}
		r.idx[d], r.mac[d] = ifc.Index, ifc.HardwareAddr
	}
	r.nbr["mk0"] = []byte{2, 0, 0, 0, 0x77, 2}
	r.nbr["mk2"] = []byte{2, 0, 0, 0, 0x77, 0x10}
	b, err := newBPFMPLSMaps(1024)
	if err != nil {
		t.Skipf("no eBPF maps here: %v", err)
	}
	b.plan = &mplsAccelPlan{Entries: 1024, PropagateTTL: true}
	t.Cleanup(b.closeFDs)
	r.b = b
	for _, d := range []string{"mk0", "mk1", "mk2"} {
		k, v := make([]byte, 4), make([]byte, 8)
		binary.NativeEndian.PutUint32(k, uint32(r.idx[d]))
		binary.NativeEndian.PutUint32(v, mplsEgressAny|mplsEgressNative)
		binary.NativeEndian.PutUint32(v[4:], uint32(r.idx[d]))
		if err := bpfMapOp(bpfMapUpdate, b.egress, k, v); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *mplsKernelRig) set(e *mplsFwdEntry, slot uint32) {
	r.t.Helper()
	v, why := mplsEncodeEntry(e, slot, true)
	if why != "" {
		r.t.Fatal(why)
	}
	if err := r.b.Set(e.Label, v); err != nil {
		r.t.Fatal(err)
	}
}

func (r *mplsKernelRig) run(hook string, ttl bool, frame []byte) (uint32, []byte) {
	r.t.Helper()
	fd, err := r.b.program(hook, ttl)
	if err != nil {
		r.t.Fatal(err) // the verifier's log names the instruction it refused
	}
	ret, out, err := bpfTestRun(fd, frame)
	if err != nil {
		r.t.Fatalf("%s: test run: %v", hook, err)
	}
	return ret, out
}

func TestMPLSKernelVerifier(t *testing.T) {
	r := newMPLSKernelRig(t)
	for _, hook := range allHooks {
		for _, ttl := range []bool{true, false} {
			if _, err := r.b.program(hook, ttl); err != nil {
				t.Fatalf("%s ttl %v: %v", hook, ttl, err)
			}
		}
		t.Logf("%s: %d instructions accepted", hook, r.b.insns[hook])
	}
}

func TestMPLSKernelForwarding(t *testing.T) {
	r := newMPLSKernelRig(t)
	r.set(swapEntry(100, lpath("10.77.1.2", r.idx["mk0"], 200)), 0)
	r.set(swapEntry(101, lpath("10.77.1.2", r.idx["mk0"], 200, 300)), 1)
	r.set(swapEntry(102, lpath("10.77.1.2", r.idx["mk0"])), 2)
	r.set(swapEntry(103, lpath("10.77.2.2", r.idx["mk1"], 200)), 3) // no neighbour
	r.set(swapEntry(104, lpath("10.78.0.1", r.idx["mk0"], 200)), 4) // behind a gateway
	r.set(&mplsFwdEntry{Label: 1000, VRF: "red", VRFIndex: r.idx["mkvrf"]}, 5)
	pl := ipv4Packet("10.0.0.1", "192.168.77.10", 64, 40)
	redirect := map[string]uint32{"xdp-native": xdpRedirect, "xdp-generic": xdpRedirect, "tc": tcActRedirect}
	pass := map[string]uint32{"xdp-native": xdpPass, "xdp-generic": xdpPass, "tc": uint32(1<<32 - 1)}
	for _, hook := range allHooks {
		t.Run(hook, func(t *testing.T) {
			// swap
			ret, out := r.run(hook, true, mplsFrame([]lse{{100, 4, 50}}, pl))
			st, bos, payload := readStack(out)
			if ret != redirect[hook] || len(st) != 1 || st[0] != (lse{200, 4, 49}) || !bos[0] || !bytes.Equal(payload, pl) {
				t.Fatalf("swap: ret %d stack %+v", ret, st)
			}
			if !bytes.Equal(out[0:6], r.nbr["mk0"]) || !bytes.Equal(out[6:12], r.mac["mk0"]) {
				t.Errorf("swap MACs % x, want %x %x", out[:12], r.nbr["mk0"], r.mac["mk0"])
			}
			// swap to two labels
			ret, out = r.run(hook, true, mplsFrame([]lse{{101, 0, 50}}, pl))
			if st, _, _ := readStack(out); ret != redirect[hook] || len(st) != 2 || st[0].label != 200 || st[1].label != 300 {
				t.Fatalf("push: ret %d stack %+v", ret, st)
			}
			// pops: the kernel's under tc
			for _, l := range []uint32{102, 1000} {
				in := mplsFrame([]lse{{l, 0, 50}}, pl)
				ret, out = r.run(hook, false, in)
				if hook == "tc" {
					if ret != pass["tc"] || !bytes.Equal(out, in) {
						t.Errorf("tc pop %d: ret %d", l, ret)
					}
					continue
				}
				dev := map[uint32]string{102: "mk0", 1000: "mk2"}[l]
				if ret != redirect[hook] || binary.BigEndian.Uint16(out[12:]) != 0x0800 || out[14+8] != 63 ||
					!bytes.Equal(out[0:6], r.nbr[dev]) || binary.BigEndian.Uint16(out[14+10:]) != hdrSum4(out[14:34]) {
					t.Errorf("pop %d: ret %d frame % x", l, ret, out[:40])
				}
			}
			if hook != "tc" {
				in := mplsFrame([]lse{{1000, 0, 50}}, ipv6Packet("fd00::9", "fd77::10", 30, 8))
				if ret, out = r.run(hook, true, in); ret != redirect[hook] || out[14+7] != 49 || binary.BigEndian.Uint16(out[12:]) != 0x86dd {
					t.Errorf("VPNv6 pop: ret %d", ret)
				}
			}
			// punts keep the packet as it was
			for name, in := range map[string][]byte{
				"no neighbour":     mplsFrame([]lse{{103, 0, 50}}, pl),
				"behind a gateway": mplsFrame([]lse{{104, 0, 50}}, pl),
				"unknown label":    mplsFrame([]lse{{105, 0, 50}}, pl),
				"TTL 1":            mplsFrame([]lse{{100, 0, 1}}, pl),
				"explicit null":    mplsFrame([]lse{{0, 0, 50}}, pl),
				"too big":          mplsFrame([]lse{{100, 0, 50}}, ipv4Packet("10.0.0.1", "10.0.0.2", 64, 1500-20-3)),
				"VRF local":        mplsFrame([]lse{{1000, 0, 50}}, ipv4Packet("10.0.0.1", "192.168.77.1", 64, 0)),
				"VRF no route":     mplsFrame([]lse{{1000, 0, 50}}, ipv4Packet("10.0.0.1", "172.16.0.1", 64, 0)),
			} {
				if ret, out = r.run(hook, true, bytes.Clone(in)); ret != pass[hook] || !bytes.Equal(out, in) {
					t.Errorf("%s: ret %d, changed %v", name, ret, !bytes.Equal(out, in))
				}
			}
		})
	}
	var counted uint64
	for _, i := range []int{mplsStatSwap, mplsStatPop, mplsStatVRF} {
		counted += percpuSum(r.b.stats, uint32(i), 1)[0]
	}
	if counted == 0 || percpuSum(r.b.stats, mplsStatPuntNoNeigh, 1)[0] == 0 || percpuSum(r.b.stats, mplsStatError, 1)[0] != 0 {
		t.Errorf("counters: forwarded %d, no neighbour %d, errors %d", counted,
			percpuSum(r.b.stats, mplsStatPuntNoNeigh, 1)[0], percpuSum(r.b.stats, mplsStatError, 1)[0])
	}
	if c := percpuSum(r.b.lcnt, 0, 3); c[0] == 0 || c[1] == 0 || c[2] == 0 {
		t.Errorf("label 100 counters %v", c)
	}
}

// Random frames in the kernel: never an error, never a changed punt.
func TestMPLSKernelRandom(t *testing.T) {
	r := newMPLSKernelRig(t)
	r.set(swapEntry(100, lpath("10.77.1.2", r.idx["mk0"], 200), lpath("10.77.1.2", r.idx["mk0"])), 0)
	r.set(&mplsFwdEntry{Label: 1000, VRF: "red", VRFIndex: r.idx["mkvrf"]}, 1)
	rng := rand.New(rand.NewPCG(5, 6))
	for i := range 3000 {
		f := make([]byte, 14+rng.IntN(100))
		for k := range f {
			f[k] = byte(rng.IntN(256))
		}
		f[12], f[13] = 0x88, 0x47
		if len(f) >= 17 && rng.IntN(2) == 0 {
			l := []uint32{100, 1000}[rng.IntN(2)]
			f[14], f[15], f[16] = byte(l>>12), byte(l>>4), byte(l<<4)|f[16]&0x0f
		}
		for _, hook := range allHooks {
			ret, out := r.run(hook, i%2 == 0, bytes.Clone(f))
			switch ret {
			case xdpRedirect, tcActRedirect:
			case xdpPass, 1<<32 - 1:
				if !bytes.Equal(out, f) {
					t.Fatalf("%s: punted frame changed", hook)
				}
			default:
				t.Fatalf("%s: verdict %d for % x", hook, ret, f)
			}
		}
	}
	if e := percpuSum(r.b.stats, mplsStatError, 1)[0]; e != 0 {
		t.Errorf("%d errors", e)
	}
}
