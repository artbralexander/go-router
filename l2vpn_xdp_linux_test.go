package main

import (
	"bytes"
	"net"
	"syscall"
	"testing"
	"time"
)

// TestL2VPNLinuxHooks changes the hook of a core interface while frames arrive, and lets the
// driver's hook meet a device that cannot run it. Root, like the other kernel tests.
func TestL2VPNLinuxHooks(t *testing.T) {
	pwKernelRoot(t)
	l2vpnCleanupStale()
	nl := pwTestNL(t)
	wire := pwTestVethPair(t, nl, "pwr0", "pwr1")
	hb := pwTestVethPair(t, nl, "pwh1", "pwb0")
	hc := pwTestVethPair(t, nl, "pwh2", "pwb1")
	raw, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(raw.Close)
	dp := raw.(*linuxL2DP)
	core := []string{"pwr1"}
	step := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	step(dp.SetCore(core))
	step(dp.SetBridge(l2BridgePlan{ID: 901, Interfaces: []string{"pwb0"}, Aging: 300}))
	pw := l2PWPlan{Name: "l2pw901", Bridge: 901, MTU: 1500, RxLabel: 2001, Rx: pwRxValue{CW: true}, Up: true}
	step(dp.SetPW(pw))
	step(dp.SetPW(l2PWPlan{Name: "l2pw902", MTU: 1500, RxLabel: 2002, Rx: pwRxValue{}, Up: true}))
	step(dp.SetXconnect("pwb1", "l2pw902"))
	peer, _ := net.InterfaceByName("pwr1")
	send := pwTestPacketSock(t, wire[0])
	bridged, wired := pwTestPacketSock(t, hb[0]), pwTestPacketSock(t, hc[0])
	marker := byte(0x40)
	check := func(when, hook string, flags uint32) {
		t.Helper()
		h := dp.CoreHooks()
		if len(h) != 1 || h[0].Hook != hook {
			t.Fatalf("%s: %+v, want %s", when, h, hook)
		}
		if id, f, _ := xdpAttached(wire[1]); id != dp.decID || f != flags {
			t.Errorf("%s: program %d with flags %d, want %d %d", when, id, f, dp.decID, flags)
		}
		gro, _ := l2EthtoolCall("l2pw901i", 0x2b /* get GRO */, 0)
		if (gro != 0) != (hook == l2HookNative) {
			t.Errorf("%s: GRO of the inner end is %d", when, gro)
		}
		time.Sleep(150 * time.Millisecond) // the carrier
		for _, x := range []struct {
			label byte // 2001 or 2002
			cw    []byte
			sock  int
		}{{0x11, make([]byte, 4), bridged}, {0x21, nil, wired}} {
			marker++
			inner := pwTestFrame(net.HardwareAddr{2, 0, 0, 0, 0xa, 1}, net.HardwareAddr{2, 0, 0, 0, 0xb, 1}, marker, 0)
			f := append(append([]byte{}, peer.HardwareAddr...), 2, 0, 0, 0, 0, 9, 0x88, 0x47, 0, 0x7d, x.label, 0xff)
			if err := syscall.Sendto(send, append(append(f, x.cw...), inner...), 0, &syscall.SockaddrLinklayer{Ifindex: wire[0]}); err != nil {
				t.Fatal(err)
			}
			if got := pwTestExpect(x.sock, marker, 2*time.Second); !bytes.Equal(got, inner) {
				t.Errorf("%s: label byte %#x: got %x", when, x.label, got)
			}
		}
	}
	check("auto", l2HookGeneric, xdpFlagsSKB) // a veth is no network card
	step(dp.SetXDPMode("native"))
	check("native", l2HookNative, xdpFlagsDrv)
	if n := dp.pws["l2pw901"].outer; true {
		if f, known := dp.xdpFeatures(n); known && f&netdevXDPActNdoXmit == 0 {
			t.Errorf("l2pw901o has the features %#x", f)
		}
	}
	// the pseudowire goes down and comes back: the pair takes frames again
	pw.Up = false
	step(dp.SetPW(pw))
	pw.Up = true
	step(dp.SetPW(pw))
	check("native, after down and up", l2HookNative, xdpFlagsDrv)
	step(dp.SetXDPMode("generic"))
	check("generic", l2HookGeneric, xdpFlagsSKB)
	step(dp.SetXDPMode("native"))
	check("native again", l2HookNative, xdpFlagsDrv)
	// a VLAN subinterface: tc, whatever is configured
	sub := pwTestVLAN(t, nl, wire[1], "pwr1.13", 13)
	step(dp.SetCore(core))
	if h := dp.CoreHooks(); len(h) != 1 || h[0].Hook != l2HookTC {
		t.Errorf("with a VLAN subinterface: %+v", h)
	}
	_ = nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(sub, 0, 0))
	step(dp.SetCore(core))
	check("without it", l2HookNative, xdpFlagsDrv)
	// a frame size the driver cannot do: the generic hook takes over
	step(dp.SetCore(nil))
	if id, _, _ := xdpAttached(wire[1]); id != 0 || len(dp.CoreHooks()) != 0 {
		t.Error("the program stayed")
	}
	step(l2nlSetMTU(nl, wire[0], 9000))
	step(l2nlSetMTU(nl, wire[1], 9000))
	step(dp.SetCore(core))
	h := dp.CoreHooks()
	if len(h) != 1 {
		t.Fatalf("%+v", h)
	}
	if h[0].Hook == l2HookNative {
		t.Log("this kernel's veth runs XDP with jumbo frames")
	} else {
		check("a driver that refuses", l2HookGeneric, xdpFlagsSKB)
	}
}
