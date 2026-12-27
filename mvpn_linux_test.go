//go:build linux

package main

// Multicast VPNs in a real kernel: the verifier takes the programs, and packets go from a
// source in one VRF to receivers in another through labels. Needs root and iproute2, no
// kernel MPLS:
//   docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 \
//     sh -c 'apt-get -qq update; apt-get -qqy install iproute2; go test -count=1 -run MVPNKernel -v .'

import (
	"bytes"
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"
)

// TestMVPNKernel: the VRFs mva and mvb stand for two PEs. Both send out of mvc0, and a
// relay brings the labelled packets back to the core interface mvr1.
//
//	source =ha1 [mva, table 9701] ... MPLS ... [mvb, table 9702] hb1= receiver
func TestMVPNKernel(t *testing.T) {
	pwKernelRoot(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	l2vpnCleanupStale()
	nl := pwTestNL(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	core := pwTestVethPair(t, nl, "mvc0", "mvc1")
	relay := pwTestVethPair(t, nl, "mvr0", "mvr1")
	ha := pwTestVethPair(t, nl, "mvha0", "mvha1")
	hb := pwTestVethPair(t, nl, "mvhb0", "mvhb1")
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	tables := []uint32{9701, 9702}
	must(writeSysctl("net/ipv4/ip_forward", "1"))
	must(writeSysctl("net/ipv6/conf/all/forwarding", "1"))
	must(writeSysctl("net/ipv4/conf/all/rp_filter", "0"))
	for i, vrf := range []string{"mva", "mvb"} {
		port := []string{"mvha1", "mvhb1"}[i]
		ip("link", "add", vrf, "type", "vrf", "table", []string{"9701", "9702"}[i])
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", vrf).Run() })
		ip("link", "set", vrf, "up")
		ip("link", "set", port, "master", vrf)
		must(writeSysctl("net/ipv6/conf/"+port+"/disable_ipv6", "0")) // off in some environments
		ip("addr", "add", []string{"10.97.1.1/24", "10.97.2.1/24"}[i], "dev", port)
		ip("addr", "add", []string{"2001:db8:97:1::1/64", "2001:db8:97:2::1/64"}[i], "dev", port, "nodad")
		_ = writeSysctl("net/ipv4/conf/"+port+"/rp_filter", "0")
	}
	must(addrReplace("mvc0", netip.MustParsePrefix("10.79.0.1/30"), 0, 0))
	nh := netip.MustParseAddr("10.79.0.2")
	pwTestNeigh(t, nl, core[0], nh, net.HardwareAddr{2, 0, 0, 0x79, 0, 2})
	pwTestRelay(t, core[1], relay[0])
	wire := pwTestPacketSock(t, core[1])

	l2, err := newL2Dataplane()
	must(err)
	t.Cleanup(l2.Close)
	dp := l2.(*linuxL2DP)
	must(dp.SetCore([]string{"mvc0", "mvr1"}))
	inner := [2]int{}
	for i, vrf := range []string{"mva", "mvb"} {
		for range 2 { // again: nothing changes
			inner[i], err = dp.SetVRF(mvDevPlan{Table: tables[i], VRF: vrf, MTU: 1500})
			must(err)
		}
	}
	flows := []sgKey{
		{netip.MustParseAddr("10.97.1.10"), netip.MustParseAddr("232.1.1.1")},
		{netip.MustParseAddr("2001:db8:97:1::10"), netip.MustParseAddr("ff3e::8000:1")},
	}
	// the multicast tables, as PIM would fill them: a flow from a's port to the core, and
	// from the core to b's port
	ports := []int{ha[1], hb[1]}
	for i := range tables {
		vrf := []string{"mva", "mvb"}[i]
		for j, open := range []func(uint32, string) (mrouteDP, error){newMrouteDP, newMroute6DP} {
			mr, err := open(tables[i], vrf)
			must(err)
			t.Cleanup(func() { mr.Close() })
			must(mr.AddVIF(0, &ifaceInfo{Index: ports[i]}, false))
			must(mr.AddVIF(1, &ifaceInfo{Index: inner[i]}, false))
			must(mr.SetMFC(flows[j].S, flows[j].G, i, []int{1 - i}))
		}
	}
	const label, sender = 5002, 7
	must(dp.SetLabel(label, tables[1], sender))
	must(dp.SetCopy(1, &pwTxValue{OutIf: uint32(core[0]), NextHop: nh, Labels: []uint32{0, label}})) // explicit null: a transport label the receiver sees
	must(dp.SetCopy(2, &pwTxValue{OutIf: uint32(core[0]), NextHop: nh, Labels: []uint32{777, 888, 5003}}))
	for _, f := range flows {
		must(dp.SetSend(tables[0], f, []uint32{1, 2, 99})) // 99: a PE without a path
		must(dp.SetTake(tables[1], f, &mvTake{From: sender}))
	}
	time.Sleep(300 * time.Millisecond) // carriers

	src, dst := pwTestPacketSock(t, ha[0]), pwTestPacketSock(t, hb[0])
	marker := byte(0x30)
	packet := func(f sgKey, n int) []byte {
		marker++
		b := []byte{1, 0, 0x5e, 1, 1, 1, 2, 0, 0, 0, 0xa, 1}
		if f.G.Is6() {
			copy(b, []byte{0x33, 0x33, 0, 0, 0, 1})
			b = append(b, 0x86, 0xdd, 0x60, 0, 0, 0, byte(n>>8), byte(n), 59, 16) // no next header
		} else {
			h := []byte{0x45, 0, byte((20 + n) >> 8), byte(20 + n), 0, 1, 0, 0, 16, 253, 0, 0}
			h = append(append(h, f.S.AsSlice()...), f.G.AsSlice()...)
			sum := uint32(0)
			for i := 0; i < 20; i += 2 {
				sum += uint32(binary.BigEndian.Uint16(h[i:]))
			}
			for sum>>16 != 0 {
				sum = sum&0xffff + sum>>16
			}
			binary.BigEndian.PutUint16(h[10:], ^uint16(sum))
			return append(append(append(b, 8, 0), h...), bytes.Repeat([]byte{marker}, n)...)
		}
		b = append(append(b, f.S.AsSlice()...), f.G.AsSlice()...)
		return append(b, bytes.Repeat([]byte{marker}, n)...)
	}
	try := func(name string, f sgKey, want bool) {
		t.Helper()
		p := packet(f, 1300)
		must(syscall.Sendto(src, p, 0, &syscall.SockaddrLinklayer{Ifindex: ha[0]}))
		got := pwTestExpect(dst, marker, map[bool]time.Duration{true: 3 * time.Second, false: 400 * time.Millisecond}[want])
		if want != (got != nil) {
			t.Errorf("%s %v: arrived %v, want %v", name, f, got != nil, want)
			return
		}
		if !want {
			return
		}
		if len(got) != len(p) || !bytes.Equal(got[len(got)-1300:], p[len(p)-1300:]) {
			t.Errorf("%s: got\n%x\nsent\n%x", name, got, p)
		}
		if ttl := map[bool]int{false: 14 + 8, true: 14 + 7}[f.G.Is6()]; got[ttl] != 14 {
			t.Errorf("%s: ttl %d after two routers, sent with 16", name, got[ttl])
		}
		if pwTestExpect(dst, marker, 100*time.Millisecond) != nil {
			t.Errorf("%s: twice", name)
		}
	}
	for _, f := range flows {
		try("first", f, true)
		try("second", f, true)
	}
	// both copies are on the wire, each with its own stack
	p := packet(flows[0], 200)
	must(syscall.Sendto(src, p, 0, &syscall.SockaddrLinklayer{Ifindex: ha[0]}))
	seen := map[string]bool{}
	for range 2 {
		f := pwTestExpect(wire, marker, 2*time.Second)
		if len(f) < 40 {
			t.Fatalf("copies seen: %q", slices.Collect(maps.Keys(seen)))
		}
		seen[string(f[14:len(f)-220])] = true
	}
	for _, l := range [][]uint32{{0, label}, {777, 888, 5003}} {
		v := (&pwTxValue{Labels: l}).bytes()
		if !seen[string(v[pwTxLSE:pwTxLSE+4*len(l)])] {
			t.Errorf("no copy with labels %v: %q", l, slices.Collect(maps.Keys(seen)))
		}
	}
	if pwTestExpect(dst, marker, 2*time.Second) == nil { // it has passed the filter that changes now
		t.Error("the packet of the wire check did not arrive")
	}
	if c := dp.CopyCounters(1); c.TxPackets != 5 {
		t.Errorf("copy counters %+v", c)
	}
	// the wrong PE, a flow that is not joined, no label
	must(dp.SetTake(tables[1], flows[0], &mvTake{From: sender + 1}))
	try("from another PE", flows[0], false)
	if c := dp.FlowCounters(tables[1], flows[0]); c.WrongPE != 1 || c.RxPackets == 0 {
		t.Errorf("flow counters %+v", c)
	}
	must(dp.SetTake(tables[1], flows[0], nil))
	try("not joined", flows[0], false)
	if n := dp.Unjoined(tables[1]); n != 1 {
		t.Errorf("%d packets of flows not joined, want 1", n)
	}
	must(dp.SetTake(tables[1], flows[0], &mvTake{From: sender + 1, From2: sender}))
	try("while the flow moves", flows[0], true)
	dp.DelLabel(label)
	try("the label is gone", flows[0], false)
	must(dp.SetLabel(label, tables[1], sender))
	try("back", flows[0], true)
	// taken off the wire in the driver: the pair must take the redirected packets
	for _, mode := range []string{"native", "generic", "native"} {
		must(dp.SetXDPMode(mode))
		if h := dp.CoreHooks(); len(h) != 2 || h[1].Hook != "xdp-"+mode {
			t.Errorf("%s: %+v", mode, h)
		}
		time.Sleep(150 * time.Millisecond) // the carrier
		for _, f := range flows {
			try(mode, f, true)
		}
	}
	must(dp.SetSend(tables[0], flows[1], nil))
	try("no copies", flows[1], false)
	must(dp.DelVRF(tables[1]))
	_, err = dp.SetVRF(mvDevPlan{Table: tables[1], VRF: "mvb", MTU: 1500})
	must(err)
	if gro, _ := l2EthtoolCall(mvInnerName(tables[1]), 0x2b, 0); gro == 0 {
		t.Error("a pair that is made while the driver decapsulates cannot take its packets")
	}
	must(dp.DelVRF(tables[1]))
	dp.CloseMVPN()
	for _, n := range []string{mvInnerName(9701), mvOuterName(9701), mvInnerName(9702)} {
		if _, err := ifIndex(n); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
}
