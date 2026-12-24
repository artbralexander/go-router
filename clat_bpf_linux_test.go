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
		h4, h6 := clatHost, clatHost6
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

// The program of a MAP-T customer: a /64 for the Internet, one address and its ports.
func TestBPFMAPTDifferential(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	n := newMapNet(t, false, true)
	d := *n.ce1.snap.Load().mapd
	other := mustMapRule(t, mapRule{V6: pfxOf("2001:db8:5::/48"), V4: pfxOf("198.51.100.0/25")})
	d.fwd = []mapRule{other}
	self := d.rule.addr(d.v4.Addr(), d.psid)
	s := clatSnap{plat: d.dmr, own: netip.PrefixFrom(self, 128), own4: n.a1, mtu6: 1500, mapd: &d}
	x := newCLATXlat()
	x.snap.Store(&s)
	stats, err := bpfMapNew(bpfMapArray, 4, 8, 2)
	if err != nil {
		t.Skipf("no eBPF maps here: %v", err)
	}
	defer syscall.Close(stats)
	code, err := nat64Program(nat64ProgSpec{l3: 14, prefix: s.plat, clat: s.own, clat4: s.own4, mapd: s.mapd, mtu4: int32(s.mtu4()), ifindex: 1, stats: stats}).assemble()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := bpfProgNew(bpfProgSchedCl, code, "clat")
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	rng, fast := rand.New(rand.NewSource(9)), 0
	for i := range 12000 {
		var b [4]byte
		rng.Read(b[:])
		far := netip.AddrFrom4(b)
		if rng.Intn(10) == 0 {
			far = netip.AddrFrom4([4]byte{198, 51, 100, b[3]}) // half of them have a rule
		}
		port, rport, size := n.p1+uint16(rng.Intn(4)), uint16(1+rng.Intn(65535)), rng.Intn(1400)
		if rng.Intn(5) == 0 {
			port = uint16(rng.Intn(65536))
		}
		f6 := nat64Embed(s.plat, far)
		var p []byte
		switch rng.Intn(6) {
		case 0:
			p = withPorts(tcp4(n.a1, far, 0x10, size), port, rport)
		case 1:
			p = withPorts(udp4(n.a1, far, size), port, rport)
		case 2:
			p = setPort(ping4(n.a1, far, 8, size), 4, port)
		case 3:
			p = withPorts(tcp6(f6, self, 0x18, nil, size), rport, port)
		case 4:
			p = withPorts(udp6(f6, self, size), rport, port)
		default:
			p = setPort(ping6(f6, self, 129, size), 4, port)
		}
		if i%4 == 0 {
			p[rng.Intn(min(len(p), 60))] = byte(rng.Intn(256))
			if _, err := checkPkt(p); err != nil {
				continue
			}
		}
		ret, out, err := bpfTestRun(fd, ether(p))
		if err != nil {
			t.Fatal(err)
		}
		if ret == tcActOK {
			if !bytes.Equal(out[14:], p) {
				t.Fatalf("passed on, but changed\n in % x\nout % x", p, out[14:])
			}
			continue
		}
		want := x.run(p)
		if ret != tcActRedirect || len(want) != 1 {
			t.Fatalf("program returned %d, user space %d packets, for\n% x", ret, len(want), p)
		}
		if !bytes.Equal(normal(out[14:]), normal(want[0])) {
			t.Fatalf("kernel and user space differ\n  in % x\nkern % x\nuser % x", p, out[14:], want[0])
		}
		fast++
	}
	t.Logf("%d of 12000 packets took the fast path", fast)
	if fast < 5000 { // a quarter is mutated, a fifth has a wrong port, an eighth goes to no unicast address
		t.Errorf("only %d packets took the fast path", fast)
	}
}
