package main

// The eBPF program of a CLAT device against clatXlat, in the kernel (see
// nat64_bpf_linux_test.go for how to run it: it needs root).

import (
	"bytes"
	"math/rand"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

func TestBPFCLATDifferential(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	me := netip.MustParseAddr("192.0.0.1")
	for _, own := range []netip.Prefix{clatOwn, netip.MustParsePrefix("2001:db8:1::4646/128")} {
		x := testCLAT(own, "192.0.0.1", 1500)
		s := x.snap.Load()
		stats, err := bpfMapNew(bpfMapArray, 4, 8, 2)
		if err != nil {
			t.Skipf("no eBPF maps here: %v", err)
		}
		defer syscall.Close(stats)
		code, err := nat64Program(nat64ProgSpec{l3: 14, prefix: s.plat, clat: s.own, clat4: s.own4, mtu4: int32(s.mtu4()), ifindex: 1, stats: stats}).assemble()
		if err != nil {
			t.Fatal(err)
		}
		fd, err := bpfProgNew(bpfProgSchedCl, code, "clat")
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		run := func(p []byte) bool {
			t.Helper()
			ret, out, err := bpfTestRun(fd, ether(p))
			if err != nil {
				t.Fatal(err)
			}
			if ret == tcActOK {
				if !bytes.Equal(out[14:], p) {
					t.Fatalf("passed on, but changed\n in % x\nout % x", p, out[14:])
				}
				return false
			}
			want := x.run(p)
			if ret != tcActRedirect || len(want) != 1 {
				t.Fatalf("program returned %d, user space %d packets, for\n% x", ret, len(want), p)
			}
			if !bytes.Equal(normal(out[14:]), normal(want[0])) {
				t.Fatalf("kernel and user space differ\n  in % x\nkern % x\nuser % x", p, out[14:], want[0])
			}
			return true
		}
		h4 := clatHost
		h6 := nat64Embed(own, h4)
		if own.Bits() == 128 {
			h4, h6 = me, own.Addr()
		}
		for name, p := range map[string][]byte{"tcp out": tcp4(h4, clatLong, 0x10, 100), "udp out": udp4(h4, clatLong, 1000), "ping out": ping4(h4, clatLong, 8, 56),
			"tcp in": tcp6(clatSrv6, h6, 0x18, nil, 100), "udp in": udp6(clatSrv6, h6, 1), "ping in": ping6(clatSrv6, h6, 129, 56)} {
			if !run(p) {
				t.Errorf("%s %s: left to user space", own, name)
			}
		}
		for name, p := range map[string][]byte{"syn": tcp4(h4, clatLong, 0x02, 0), "syn-ack": tcp6(clatSrv6, h6, 0x12, []byte{2, 4, 5, 0xb4}, 0),
			"stranger": udp6(netip.MustParseAddr("2001:db8:bad::1"), h6, 5), "too big": udp4(h4, clatLong, 1460)} {
			if run(p) {
				t.Errorf("%s %s: translated in the kernel", own, name)
			}
		}
		rng, fast := rand.New(rand.NewSource(7)), 0
		for i := range 6000 {
			var d [4]byte
			rng.Read(d[:])
			v4, n := netip.AddrFrom4(d), rng.Intn(1500)
			a4, a6 := h4, h6
			if rng.Intn(8) == 0 {
				a4 = netip.MustParseAddr("192.168.1.77")
				a6 = nat64Embed(clatOwn, a4)
			}
			r6 := nat64Embed(clatPLAT, v4)
			var p []byte
			switch rng.Intn(6) {
			case 0:
				p = tcp4(a4, v4, byte(rng.Intn(64)), n)
			case 1:
				p = udp4(a4, v4, n)
			case 2:
				p = ping4(a4, v4, byte(rng.Intn(9)), n)
			case 3:
				p = tcp6(r6, a6, byte(rng.Intn(64)), nil, min(n, 1440))
			case 4:
				p = udp6(r6, a6, min(n, 1440))
			default:
				p = ping6(r6, a6, byte(127+rng.Intn(4)), min(n, 1440))
			}
			if i%4 == 0 {
				p[rng.Intn(min(len(p), 60))] = byte(rng.Intn(256))
				if _, err := checkPkt(p); err != nil {
					continue
				}
			}
			if run(p) {
				fast++
			}
		}
		t.Logf("%s: %d of 6000 packets took the fast path", own, fast)
		if fast < 2000 {
			t.Errorf("only %d packets took the fast path", fast)
		}
	}
}
