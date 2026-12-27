package main

// Benchmark of the hooks that the decapsulation of pseudowires and EVPN over MPLS
// can run on (docs/l2vpn.md has the results):
//
//	generator --g0==d0 [decapsulation]--> l2pw901o==l2pw901i --bridge or xconnect--> a dummy device
//
// The generator is the one of mpls_bench_linux_test.go: an XDP program whose frames
// the kernel hands to g0. The veth pair stands for a network card whose driver runs
// XDP: with the program in the driver no skb exists before the decapsulation, with
// the others there is one, with as little headroom as a driver leaves.
//
// L2VPN_BENCH=1 runs it; it needs root, iproute2 and ethtool.

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type l2BenchCase struct {
	mode   string // drop, tc, generic, generic-gro, native
	bridge bool
	size   int // of the customer's frame
	cores  int
}

func TestL2VPNBench(t *testing.T) {
	if os.Getenv("L2VPN_BENCH") == "" {
		t.Skip("set L2VPN_BENCH=1 (needs root, iproute2 and ethtool)")
	}
	pwKernelRoot(t)
	const queues = 4
	l2vpnCleanupStale()
	dpSh(t, "ip link add g0 numtxqueues 4 numrxqueues 4 type veth peer name d0 numtxqueues 4 numrxqueues 4",
		"ethtool -L g0 rx 4 tx 4", "ethtool -L d0 rx 4 tx 4", "ethtool -K d0 gro on",
		"ip link set g0 mtu 1600 up", "ip link set d0 mtu 1600 up",
		"ip link add acb type dummy", "ip link add acx type dummy", "ip link set acb up", "ip link set acx up")
	_ = os.WriteFile("/proc/sys/net/bridge/bridge-nf-call-iptables", []byte("0"), 0o644) // of this namespace
	t.Cleanup(func() { dpSh(t, "ip link del g0", "ip link del acb", "ip link del acx") })
	idx := func(n string) int {
		i, err := ifIndex(n)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	raw, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(raw.Close)
	dp := raw.(*linuxL2DP)
	if err := dp.SetBridge(l2BridgePlan{ID: 901, Interfaces: []string{"acb"}, Aging: 300}); err != nil {
		t.Fatal(err)
	}
	for i, br := range []int{901, 0} {
		p := l2PWPlan{Name: fmt.Sprintf("l2pw90%d", i+1), Bridge: br, MTU: 1500, RxLabel: uint32(2001 + i), Rx: pwRxValue{CW: true}, Up: true}
		if err := dp.SetPW(p); err != nil {
			t.Fatal(err)
		}
		for _, end := range []string{"o", "i"} {
			dpSh(t, fmt.Sprintf("ethtool -L %s%s rx %d tx %d", p.Name, end, queues, queues))
		}
	}
	if err := dp.SetXconnect("acx", "l2pw902"); err != nil {
		t.Fatal(err)
	}
	dpSh(t, "bridge fdb replace 02:00:00:00:00:02 dev acb master static")

	ctr := benchMap(t, bpfMapPerCPUArray, 8, 1)
	tmpl := benchMap(t, bpfMapArray, 64, 1)
	lbl := benchMap(t, bpfMapArray, 4, 4)
	drop := newBPFAsm()
	drop.movK(r0, xdpDrop)
	drop.exit()
	dropFD := benchLoad(t, drop, "bench_drop")
	d0, g0 := idx("d0"), idx("g0")
	d0If, err := net.InterfaceByName("d0")
	if err != nil {
		t.Fatal(err)
	}
	d0MAC := d0If.HardwareAddr

	setMode := func(mode string) {
		_ = xdpSet(d0, -1, xdpFlagsDrv)
		_ = xdpSet(d0, -1, xdpFlagsSKB)
		_ = l2tcDetach(dp.nl, d0, pwDecTCName)
		gro := "off"
		if mode == "native" || mode == "generic-gro" {
			gro = "on"
		}
		dpSh(t, "ethtool -K l2pw901i gro "+gro, "ethtool -K l2pw902i gro "+gro)
		var err error
		switch mode {
		case "drop":
			err = xdpSet(d0, dropFD, xdpFlagsDrv)
		case "tc":
			err = l2tcAttach(dp.nl, d0, dp.dtc, pwDecTCName, l2vpnDecTCPrio, 0x8847)
		case "native":
			err = xdpSet(d0, dp.dec, xdpFlagsDrv)
		default:
			err = xdpSet(d0, dp.dec, xdpFlagsSKB)
		}
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	sent := func(dev string) uint64 {
		b, _ := os.ReadFile("/sys/class/net/" + dev + "/statistics/tx_packets")
		n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	// rate returns generated and delivered frames per second.
	rate := func(c l2BenchCase, d time.Duration) (gen, got float64) {
		setMode(c.mode)
		label, dev := uint32(2001), "acb"
		if !c.bridge {
			label, dev = 2002, "acx"
		}
		f := append(append([]byte{}, d0MAC...), 2, 0, 0, 0, 0, 9, 0x88, 0x47)
		f = binary.BigEndian.AppendUint32(f, label<<12|0x1ff)
		f = append(f, 0, 0, 0, 0)
		f = append(f, 2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0)
		f = append(f, ipv4Packet("192.0.2.1", "192.0.2.2", 64, c.size-34)...)
		// The kernel uses the frames' memory again, and tc has moved the inner frame in it:
		// everything up to the end of the IP header is written anew.
		tm := make([]byte, 64)
		copy(tm, f[:64])
		benchMapSet(t, tmpl, 0, tm)
		// the time stamp goes behind the IP header; nobody reads it
		prog := benchLoad(t, benchGen(tmpl, lbl, ctr, 0, 64, 64, false, int32(g0)), "bench_gen")
		var stop atomic.Bool
		var wg sync.WaitGroup
		tids := make([]atomic.Int32, c.cores)
		for k := range c.cores {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtime.LockOSThread() // never unlocked: the thread is pinned and ends here
				_ = pinThread(runtime.NumCPU() - 4 + k)
				tids[k].Store(int32(syscall.Gettid()))
				for !stop.Load() {
					if err := liveRun(prog, f, 1<<30, 64); err != nil && err != syscall.EINTR && err != syscall.EAGAIN {
						t.Errorf("generator: %v", err)
						return
					}
				}
			}()
		}
		time.Sleep(300 * time.Millisecond)
		t0, g1, s1 := time.Now(), percpuSum(ctr, 0, 1)[0], sent(dev)
		time.Sleep(d)
		sec := time.Since(t0).Seconds()
		g2, s2 := percpuSum(ctr, 0, 1)[0], sent(dev)
		stop.Store(true)
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		for {
			for k := range tids {
				if id := tids[k].Load(); id != 0 {
					_ = syscall.Tgkill(syscall.Getpid(), int(id), syscall.SIGURG)
				}
			}
			select {
			case <-done:
				return float64(g2-g1) / sec, float64(s2-s1) / sec
			case <-time.After(10 * time.Millisecond):
			}
		}
	}

	reps := 5
	if v, err := strconv.Atoi(os.Getenv("L2VPN_BENCH_REPS")); err == nil {
		reps = v
	}
	modes := []string{"drop", "tc", "generic", "generic-gro", "native"}
	for _, cores := range []int{1, 4} {
		for _, br := range []bool{true, false} {
			for _, size := range []int{64, 512, 1500} {
				got, gen := map[string][]float64{}, map[string][]float64{}
				for range reps { // the modes in turn: other work on the machine meets all of them
					for _, m := range modes {
						g, r := rate(l2BenchCase{m, br, size, cores}, time.Second)
						got[m], gen[m] = append(got[m], r), append(gen[m], g)
					}
				}
				for _, m := range modes {
					slices.Sort(got[m])
					slices.Sort(gen[m])
					t.Logf("%d core(s) bridge=%-5v %4d bytes %-12s delivered Mpps median %.3f best %.3f; generated median %.3f; ns per frame and core %.0f",
						cores, br, size, m, got[m][reps/2]/1e6, got[m][reps-1]/1e6, gen[m][reps/2]/1e6, float64(cores)*1e9/gen[m][reps/2])
				}
			}
		}
	}
}
