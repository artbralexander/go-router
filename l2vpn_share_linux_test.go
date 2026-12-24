//go:build linux

package main

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// The pseudowire manager and EVPN over MPLS on the one dataplane in a real kernel: an
// L2TPv3 pseudowire and an instance carry frames next to each other, and each goes on
// when the other changes or stops. Needs root and nftables, as the "root" suite has them.
//
//	host a =sha1 [l2bd921 l2pw921] ... L2TPv3 over lo ... [l2pw922 l2bd922] shb1= host b
//	host c =shc1 [l2bd923 EVI 923] ...      MPLS      ... [EVI 924 l2bd924] shd1= host d
func TestL2VPNShareKernel(t *testing.T) {
	pwKernelRoot(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	l2vpnCleanupStale()
	nl := pwTestNL(t)
	core := pwTestVethPair(t, nl, "shr0", "shr1")
	relay := pwTestVethPair(t, nl, "shq0", "shq1")
	ends := map[string]int{}
	socks := map[string]int{}
	for _, n := range []string{"a", "b", "c", "d"} {
		ends[n] = pwTestVethPair(t, nl, "sh"+n+"0", "sh"+n+"1")[0]
	}
	nh := netip.MustParseAddr("10.79.1.2")
	for _, a := range []string{"10.79.1.1/30", "10.79.2.1/32", "10.79.2.2/32"} {
		if err := addrReplace("shr0", netip.MustParsePrefix(a), 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	pwTestNeigh(t, nl, core[0], nh, net.HardwareAddr{2, 0, 0, 0x79, 1, 2})
	pwTestRelay(t, core[1], relay[0])
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	var share l2Share
	ev, err := share.openEVPN()
	must(err)
	t.Cleanup(ev.Close)
	pw, err := share.open()
	must(err)
	t.Cleanup(pw.Close)

	if err := pw.l2Dataplane.(*linuxL2DP).l2tpGenl(); err != nil {
		t.Skip(err)
	}
	must(ev.SetCore([]string{"shr0", "shq1"}))
	evpn := func(evi uint32, ac string, rx, peer uint32) {
		t.Helper()
		must(ev.SetBridge(l2BridgePlan{ID: int(evi), Interfaces: []string{ac}, Aging: 300}))
		for _, p := range []l2PWPlan{
			{Name: evMainName(evi), EV: evMain, RxLabel: rx + 1},
			{Name: evFloodName(evi), EV: evFlood, RxLabel: rx},
			{Name: "l2et" + evMainName(evi)[4:], EV: evFloodTx, Tx: pwTxValue{OutIf: uint32(core[0]), NextHop: nh, Labels: []uint32{peer}}},
		} {
			p.Bridge, p.EVI, p.MTU, p.Up = int(evi), evi, 1500, true
			must(ev.SetPW(p))
		}
	}
	evpn(923, "shc1", 3100, 3200)
	evpn(924, "shd1", 3200, 3100)
	l2tp := func(id int, ac, from, to string, sid, peer uint32) {
		t.Helper()
		must(pw.SetBridge(l2BridgePlan{ID: id, Interfaces: []string{ac}, Aging: 300}))
		must(pw.SetPW(l2PWPlan{Name: fmt.Sprintf("l2pw%d", id), Bridge: id, MTU: 1500, Up: true,
			L2TP: &l2tpDPPlan{Path: l2tpPath{Local: netip.MustParseAddr(from), Remote: netip.MustParseAddr(to)}, LocalSID: sid, RemoteSID: peer}}))
	}
	both := func() {
		t.Helper()
		l2tp(921, "sha1", "10.79.2.1", "10.79.2.2", 9211, 9221)
		l2tp(922, "shb1", "10.79.2.2", "10.79.2.1", 9221, 9211)
	}
	both()
	time.Sleep(300 * time.Millisecond) // carriers
	for n, i := range ends {
		socks[n] = pwTestPacketSock(t, i)
	}
	marker := byte(0x20)
	try := func(what, from, to string, want bool) {
		t.Helper()
		marker++
		f := pwTestFrame(net.HardwareAddr{2, 0, 0, 1, 0, from[0]}, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, marker, 0)
		must(syscall.Sendto(socks[from], f, 0, &syscall.SockaddrLinklayer{Ifindex: ends[from]}))
		for n := range ends {
			if n == from {
				continue
			}
			wait := 200 * time.Millisecond
			if n == to && want {
				wait = 2 * time.Second
			}
			if got := pwTestExpect(socks[n], marker, wait); (n == to && want) != bytes.Equal(got, f) {
				t.Errorf("%s: %s to %s: at %s %x", what, from, to, n, got)
			}
		}
	}
	all := func(what string) {
		t.Helper()
		try(what, "a", "b", true)
		try(what, "b", "a", true)
		try(what, "c", "d", true)
		try(what, "d", "c", true)
	}
	all("both")

	// a pseudowire becomes an MPLS one and comes back
	must(pw.SetPW(l2PWPlan{Name: "l2pw921", Bridge: 921, MTU: 1500, Up: true, RxLabel: 3300,
		Tx: pwTxValue{OutIf: uint32(core[0]), NextHop: nh, Labels: []uint32{3400}}}))
	try("the other end is MPLS", "a", "b", false)
	try("the other end is MPLS", "c", "d", true)
	both()
	all("L2TPv3 again")

	// the pseudowires stop; the instances do not notice
	pw.Close()
	try("no pseudowires", "c", "d", true)
	try("no pseudowires", "d", "c", true)
	for _, n := range []string{"l2pw921o", "l2pw921t", l2BridgeName(921)} {
		if _, err := ifIndex(n); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
	if pw, err = share.open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pw.Close)
	both()
	time.Sleep(300 * time.Millisecond)
	all("pseudowires started again")

	// and the other way round
	ev.Close()
	try("no instances", "a", "b", true)
	try("no instances", "b", "a", true)
}
