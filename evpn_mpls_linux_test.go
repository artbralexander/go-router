//go:build linux

package main

// EVPN over MPLS in a real kernel: the verifier takes the programs, and frames cross two
// instances with floods, a segment and MACs. Needs root, no kernel MPLS:
//   docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run EVPNMPLSKernel -v .

import (
	"bytes"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// TestEVPNMPLSKernel: instance 901 stands for PE A and 902 for PE B; both send out of
// evc0, and a relay brings the labelled frames back to the core interface evr1, as in
// TestL2VPNLinuxEndToEnd.
//
//	host a =eva1 [l2bd901] ... MPLS ... [l2bd902] evb1= host b
//	  seg  =evs1 [l2bd901]              [l2bd902] evt1= the same segment
func TestEVPNMPLSKernel(t *testing.T) {
	pwKernelRoot(t)
	l2vpnCleanupStale()
	nl := pwTestNL(t)
	core := pwTestVethPair(t, nl, "evc0", "evc1")
	relay := pwTestVethPair(t, nl, "evr0", "evr1")
	ha := pwTestVethPair(t, nl, "eva0", "eva1")
	hb := pwTestVethPair(t, nl, "evb0", "evb1")
	hs := pwTestVethPair(t, nl, "evs0", "evs1")
	ht := pwTestVethPair(t, nl, "evt0", "evt1")
	if err := addrReplace("evc0", netip.MustParsePrefix("10.79.0.1/30"), 0, 0); err != nil {
		t.Fatal(err)
	}
	nh := netip.MustParseAddr("10.79.0.2")
	pwTestNeigh(t, nl, core[0], nh, net.HardwareAddr{2, 0, 0, 0x79, 0, 2})
	pwTestRelay(t, core[1], relay[0])

	l2, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l2.Close)
	dp := l2.(*linuxL2DP)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tx := func(labels ...uint32) pwTxValue {
		return pwTxValue{OutIf: uint32(core[0]), NextHop: nh, Labels: labels}
	}
	must(dp.SetCore([]string{"evc0", "evr1"}))
	for _, x := range []struct {
		evi                 int
		acs                 []string
		uni, bum, esi, peer uint32
		peerESI             uint32
	}{
		{901, []string{"eva1", "evs1"}, 3001, 3002, 3998, 3012, 3999},
		{902, []string{"evb1", "evt1"}, 3011, 3012, 3999, 3002, 3998},
	} {
		must(dp.SetBridge(l2BridgePlan{ID: x.evi, Interfaces: x.acs, Aging: 300}))
		evi := uint32(x.evi)
		for _, p := range []l2PWPlan{
			{Name: evMainName(evi), EV: evMain, RxLabel: x.uni},
			{Name: evFloodName(evi), EV: evFlood, RxLabel: x.bum},
			{Name: "l2es" + evMainName(evi)[4:], EV: evFlood, RxLabel: x.bum, RxESI: x.esi},
			{Name: "l2et" + evMainName(evi)[4:], EV: evFloodTx, Tx: tx(x.peer), ESITx: map[uint32]pwTxValue{1: tx(x.peer, x.peerESI)}},
		} {
			p.Bridge, p.EVI, p.MTU, p.Up = x.evi, evi, 1500, true
			must(dp.SetPW(p))
			must(dp.SetPW(p)) // again: nothing changes
		}
	}
	ports := func(df bool) {
		t.Helper()
		must(dp.SetSegments([]evESPort{{"evs1", true, 1, "l2es901i", "l2eb901i"}, {"evt1", df, 1, "l2es902i", "l2eb902i"}}))
	}
	ports(true)
	time.Sleep(300 * time.Millisecond) // carriers

	socks := map[string]int{"a": pwTestPacketSock(t, ha[0]), "b": pwTestPacketSock(t, hb[0]), "s": pwTestPacketSock(t, hs[0]), "t": pwTestPacketSock(t, ht[0])}
	from := map[string]int{"a": ha[0], "b": hb[0], "s": hs[0], "t": ht[0]}
	bc := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	hostA, hostB := net.HardwareAddr{2, 0, 0, 0, 0xa, 1}, net.HardwareAddr{2, 0, 0, 0, 0xb, 1}
	marker := byte(0x10)
	// every place in want gets the frame unchanged, no other does
	try := func(name, src string, smac, dmac net.HardwareAddr, want string) {
		t.Helper()
		marker++
		f := pwTestFrame(smac, dmac, marker, 0)
		must(syscall.Sendto(socks[src], f, 0, &syscall.SockaddrLinklayer{Ifindex: from[src]}))
		for _, at := range []string{"a", "b", "s", "t"} {
			wanted := bytes.Contains([]byte(want), []byte(at))
			wait := 200 * time.Millisecond
			if wanted {
				wait = 2 * time.Second
			}
			got := pwTestExpect(socks[at], marker, wait)
			if wanted && !bytes.Equal(got, f) {
				t.Errorf("%s: at %s got\n%x\nwant\n%x", name, at, got, f)
			} else if !wanted && got != nil {
				t.Errorf("%s: a frame at %s", name, at)
			} else if wanted && pwTestExpect(socks[at], marker, 100*time.Millisecond) != nil {
				t.Errorf("%s: twice at %s", name, at)
			}
		}
	}
	try("broadcast", "a", hostA, bc, "sbt")
	try("broadcast back", "b", hostB, bc, "tas")
	try("from the segment: not back to it", "s", net.HardwareAddr{2, 0, 0, 0, 0xe, 1}, bc, "ab")
	if n := dp.SplitDrops("evt1"); n == 0 {
		t.Error("no split horizon drop counted")
	}
	ports(false)
	try("not the forwarder at B", "a", hostA, bc, "sb")

	// a MAC of the other PE, through a next hop and through a group
	v := tx(3011)
	must(dp.SetNexthop(5, &v))
	must(dp.SetMAC(901, hostB, 5))
	try("known unicast", "a", hostA, hostB, "b")
	if c := dp.NexthopCounters(5); c.TxPackets != 1 {
		t.Errorf("next hop counters %+v", c)
	}
	if c, ok := dp.Counters("l2ev902"); !ok || c.RxPackets != 1 {
		t.Errorf("counters of the receiver %+v", c)
	}
	must(dp.SetNexthop(6, &v))
	must(dp.SetNHGroup(1<<31|7, []uint32{5, 6}))
	must(dp.SetMAC(901, hostB, 1<<31|7))
	try("through a group", "a", hostA, hostB, "b")
	must(dp.SetNHGroup(1<<31|7, []uint32{}))
	must(dp.SetNexthop(5, nil))
	try("nobody left: dropped, not flooded", "a", hostA, hostB, "")
	must(dp.DelMAC(901, hostB))
	try("unknown again", "a", hostA, hostB, "sb")

	// the gateway of an instance stays at its PE
	gw, _ := net.ParseMAC("02:00:5e:00:00:01")
	must(dp.SetGateway(901, gw, []netip.Addr{netip.MustParseAddr("192.168.10.254")}))
	try("frames to other addresses pass", "a", hostA, bc, "sb")
	ports(true)
	try("from the segment, with a gateway", "s", net.HardwareAddr{2, 0, 0, 0, 0xe, 1}, bc, "ab")
	ports(false)
	arp := append(append(append([]byte{}, bc...), hostA...), 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	arp = append(append(arp, hostA...), 192, 168, 10, 1, 0, 0, 0, 0, 0, 0, 192, 168, 10, 254)
	arp = append(arp, bytes.Repeat([]byte{0x77}, 20)...)
	must(syscall.Sendto(socks["a"], arp, 0, &syscall.SockaddrLinklayer{Ifindex: ha[0]}))
	if pwTestExpect(socks["b"], 0x77, 500*time.Millisecond) != nil {
		t.Error("an ARP request for the anycast gateway left the PE")
	}
	must(dp.SetGateway(901, nil, nil))
	must(syscall.Sendto(socks["a"], arp, 0, &syscall.SockaddrLinklayer{Ifindex: ha[0]}))
	if pwTestExpect(socks["b"], 0x77, 2*time.Second) == nil {
		t.Error("the filter is still there")
	}

	must(dp.SetSegments(nil))
	try("no segment any more", "s", hostA, bc, "abt")
	dp.Close()
	for _, n := range []string{"l2ev901o", "l2eb902i", "l2et901o", "l2es902i", "l2bd901"} {
		if _, err := ifIndex(n); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
}

// TestEVPNVPWSKernel: a point-to-point service between eww1 and ewx1, both ends in one
// kernel, over the relay of TestEVPNMPLSKernel.
func TestEVPNVPWSKernel(t *testing.T) {
	pwKernelRoot(t)
	l2vpnCleanupStale()
	nl := pwTestNL(t)
	core := pwTestVethPair(t, nl, "evc0", "evc1")
	relay := pwTestVethPair(t, nl, "evr0", "evr1")
	ha := pwTestVethPair(t, nl, "eww0", "eww1")
	hb := pwTestVethPair(t, nl, "ewx0", "ewx1")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(addrReplace("evc0", netip.MustParsePrefix("10.79.0.1/30"), 0, 0))
	nh := netip.MustParseAddr("10.79.0.2")
	pwTestNeigh(t, nl, core[0], nh, net.HardwareAddr{2, 0, 0, 0x79, 0, 2})
	pwTestRelay(t, core[1], relay[0])
	l2, err := newL2Dataplane()
	must(err)
	t.Cleanup(l2.Close)
	dp := l2.(*linuxL2DP)
	must(dp.SetCore([]string{"evc0", "evr1"}))
	for i, x := range []struct {
		label, peer uint32
		cw          bool
	}{{4001, 4002, false}, {4002, 4001, true}} {
		for j := range uint32(2) { // two PEs of a segment: here one address twice
			must(dp.SetNexthop(uint32(10*(i+1))+j, &pwTxValue{OutIf: uint32(core[0]), NextHop: nh, Labels: []uint32{x.peer}, CW: !x.cw}))
		}
		base := uint32(10 * (i + 1))
		name := []string{"l2ew1", "l2ew2"}[i]
		p := l2PWPlan{Name: name, EV: evWirePort, EVI: 11, MTU: 1500, Up: true, NHs: []uint32{base, base + 1}, RxLabel: x.label, Rx: pwRxValue{CW: x.cw}}
		must(dp.SetPW(p))
		must(dp.SetPW(p))
		must(dp.SetXconnect([]string{"eww1", "ewx1"}[i], name))
	}
	time.Sleep(300 * time.Millisecond) // carriers
	a, b := pwTestPacketSock(t, ha[0]), pwTestPacketSock(t, hb[0])
	marker := byte(0x20)
	try := func(name string, src, dst, ifi int, dmac net.HardwareAddr, vlan uint16, want bool) {
		t.Helper()
		marker++
		f := pwTestFrame(net.HardwareAddr{2, 0, 0, 0, 0xa, marker}, dmac, marker, vlan)
		must(syscall.Sendto(src, f, 0, &syscall.SockaddrLinklayer{Ifindex: ifi}))
		got := pwTestExpect(dst, marker, map[bool]time.Duration{true: 2 * time.Second, false: 300 * time.Millisecond}[want])
		if want && got == nil || !want && got != nil || got != nil && vlan == 0 && !bytes.Equal(got, f) {
			t.Errorf("%s: got\n%x\nsent\n%x", name, got, f)
		}
		if want && pwTestExpect(dst, marker, 100*time.Millisecond) != nil {
			t.Errorf("%s: twice", name)
		}
	}
	bc := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	for range 20 { // over both next hops
		try("a to b", a, b, ha[0], bc, 0, true)
		try("b to a", b, a, hb[0], net.HardwareAddr{2, 0, 0, 0, 9, 9}, 0, true)
	}
	// a point-to-point service is transparent
	try("spanning tree", a, b, ha[0], net.HardwareAddr{1, 0x80, 0xc2, 0, 0, 0}, 0, true)
	try("a tag", a, b, ha[0], bc, 7, true)
	if c, ok := dp.Counters("l2ew2"); !ok || c.RxPackets < 22 {
		t.Errorf("counters %+v", c)
	}
	p := l2PWPlan{Name: "l2ew1", EV: evWirePort, EVI: 11, MTU: 1500, RxLabel: 4001}
	must(dp.SetPW(p)) // standby: neither sends nor takes
	try("standby, out", a, b, ha[0], bc, 0, false)
	try("standby, in", b, a, hb[0], bc, 0, false)
	p.Up, p.NHs = true, []uint32{11}
	must(dp.SetPW(p))
	try("one next hop", a, b, ha[0], bc, 0, true)
	must(dp.DelXconnect("eww1"))
	must(dp.DelPW("l2ew1"))
	try("removed", b, a, hb[0], bc, 0, false)
	dp.Close()
	for _, n := range []string{"l2ew1o", "l2ew2i"} {
		if _, err := ifIndex(n); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
}
