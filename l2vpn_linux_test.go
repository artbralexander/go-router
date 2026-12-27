//go:build linux

package main

// The pseudowire dataplane against a real kernel: the verifier accepts the three
// programs, BPF_PROG_TEST_RUN agrees with the interpreter's model, and frames
// cross two pseudowires end to end. Needs root:
//   docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run 'L2VPNLinux|PWKernel' -v .

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func pwKernelRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	// root without privileges (the image build, a plain container): no eBPF
	fd, err := bpfMapNew(bpfMapArray, 4, 4, 1)
	if err != nil {
		t.Skipf("no eBPF maps here: %v", err)
	}
	syscall.Close(fd)
}

// pwKernelMaps creates the three maps, closed when the test ends.
func pwKernelMaps(t *testing.T) (tx, rx, xc int) {
	t.Helper()
	var err error
	if tx, err = bpfMapNewNamed(bpfMapHash, 4, pwTxValueLen, 16, 0, "bgpr_pw_tx"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(tx) })
	if rx, err = bpfMapNewNamed(bpfMapHash, 4, pwRxValueLen, 16, 0, "bgpr_pw_rx"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(rx) })
	if xc, err = bpfMapNewNamed(bpfMapHash, 4, 4, 16, 0, "bgpr_pw_xc"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(xc) })
	return
}

func pwKernelLoad(t *testing.T, typ uint32, a *bpfAsm, name string) int {
	t.Helper()
	code, err := a.assemble()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := bpfProgNew(typ, code, name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

func pwKernelPairs(t *testing.T) int {
	t.Helper()
	fd, err := bpfMapNew(bpfMapHash, 8, pwRxValueLen, 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

// TestPWKernelVerifier loads the three programs: the interpreter does not run the
// kernel's verifier.
func TestPWKernelVerifier(t *testing.T) {
	pwKernelRoot(t)
	tx, rx, xc := pwKernelMaps(t)
	pwKernelLoad(t, bpfProgSchedCl, pwEncProgram(tx), pwEncName)
	pwKernelLoad(t, bpfProgXDP, pwDecProgram(rx, pwKernelPairs(t)), pwDecName)
	pwKernelLoad(t, bpfProgSchedCl, pwXCProgram(xc), pwXCName)
	m, err := bpfMapNewNamed(bpfMapHash, l2tpDFKeyLen, 4, 16, 0, l2tpDFName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(m) })
	for _, l3 := range []int16{0, 14} {
		pwKernelLoad(t, bpfProgSchedCl, l2tpDFProgram(m, l3), l2tpDFName)
	}
}

// TestPWKernelDecapTestRun runs the decapsulation program on frames with
// BPF_PROG_TEST_RUN: what it strips and what it leaves to the kernel.
func TestPWKernelDecapTestRun(t *testing.T) {
	pwKernelRoot(t)
	_, rx, _ := pwKernelMaps(t)
	fd := pwKernelLoad(t, bpfProgXDP, pwDecProgram(rx, pwKernelPairs(t)), pwDecName)
	set := func(label uint32, v pwRxValue) {
		k := make([]byte, 4)
		binary.NativeEndian.PutUint32(k, label)
		if err := bpfMapOp(bpfMapUpdate, rx, k, v.bytes()); err != nil {
			t.Fatal(err)
		}
	}
	set(100, pwRxValue{Ifindex: 7, CW: true})
	set(101, pwRxValue{Ifindex: 8})
	set(102, pwRxValue{Ifindex: 9, PopVLAN: true})

	inner := make([]byte, 64)
	copy(inner, []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x88, 0xb5})
	for i := 14; i < len(inner); i++ {
		inner[i] = byte(i)
	}
	tagged := append(append(append([]byte(nil), inner[:12]...), 0x81, 0, 0, 10), inner[12:]...)
	lse := func(label uint32, bos bool) []byte {
		v := label<<12 | 64
		if bos {
			v |= 0x100
		}
		return binary.BigEndian.AppendUint32(nil, v)
	}
	frame := func(parts ...[]byte) []byte {
		f := []byte{0xe8, 0xeb, 0x34, 0x71, 0x93, 0x80, 0, 0x15, 0x5d, 1, 2, 3, 0x88, 0x47}
		for _, p := range parts {
			f = append(f, p...)
		}
		return f
	}
	cw := []byte{0, 0, 0, 0}
	cases := []struct {
		name    string
		in      []byte
		verdict uint32
		out     []byte
	}{
		{"cw", frame(lse(100, true), cw, inner), xdpRedirect, inner},
		{"explicit null", frame(lse(0, false), lse(100, true), cw, inner), xdpRedirect, inner},
		{"no cw", frame(lse(101, true), inner), xdpRedirect, inner},
		{"pop vlan", frame(lse(102, true), tagged), xdpRedirect, inner},
		{"pop vlan untagged", frame(lse(102, true), inner), xdpRedirect, inner},
		{"unknown label", frame(lse(200, true), inner), xdpPass, nil},
		{"not bottom", frame(lse(100, false), lse(5, true), inner), xdpPass, nil},
		{"bad cw", frame(lse(100, true), []byte{0x45, 0, 0, 0}, inner), xdpDrop, nil},
		{"ipv4", append([]byte{0xe8, 0xeb, 0x34, 0x71, 0x93, 0x80, 0, 0x15, 0x5d, 1, 2, 3, 8, 0}, inner[14:]...), xdpPass, nil},
	}
	for _, c := range cases {
		verdict, out, err := bpfTestRun(fd, c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if verdict != c.verdict {
			t.Errorf("%s: verdict %d, want %d", c.name, verdict, c.verdict)
			continue
		}
		if c.out != nil && !bytes.Equal(out, c.out) {
			t.Errorf("%s: out\n%x\nwant\n%x", c.name, out, c.out)
		}
	}
	// the counters of label 100: two packets of 64 bytes, one drop
	v := make([]byte, pwRxValueLen)
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, 100)
	if err := bpfMapOp(bpfMapLookup, rx, k, v); err != nil {
		t.Fatal(err)
	}
	if p, b, d := pwRxCounters(v); p != 2 || b != 128 || d != 1 {
		t.Errorf("rx counters of label 100: %d packets %d bytes %d dropped, want 2 128 1", p, b, d)
	}
}

// TestPWKernelEncapTestRun runs the encapsulation program with
// BPF_PROG_TEST_RUN: the kernel's FIB resolves the next hop on a veth.
func TestPWKernelEncapTestRun(t *testing.T) {
	pwKernelRoot(t)
	tx, _, _ := pwKernelMaps(t)
	fd := pwKernelLoad(t, bpfProgSchedCl, pwEncProgram(tx), pwEncName)
	nl := pwTestNL(t)
	core := pwTestVethPair(t, nl, "pwtc0", "pwtc1")
	if err := addrReplace("pwtc0", netip.MustParsePrefix("10.77.0.1/30"), 0, 0); err != nil {
		t.Fatal(err)
	}
	peerMAC := net.HardwareAddr{2, 0, 0, 0x77, 0, 2}
	pwTestNeigh(t, nl, core[0], netip.MustParseAddr("10.77.0.2"), peerMAC)
	ifc, _ := net.InterfaceByName("pwtc0")

	// BPF_PROG_TEST_RUN runs a tc program on the loopback device
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, 1)
	v := pwTxValue{OutIf: uint32(core[0]), NextHop: netip.MustParseAddr("10.77.0.2"), Labels: []uint32{16, 1000}, CW: true}
	if err := bpfMapOp(bpfMapUpdate, tx, k, v.bytes()); err != nil {
		t.Fatal(err)
	}
	inner := make([]byte, 60)
	copy(inner, []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x88, 0xb5})
	verdict, out, err := bpfTestRun(fd, inner)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte(nil), peerMAC...), ifc.HardwareAddr...)
	want = append(want, 0x88, 0x47, 0, 1, 0, 0xff, 0, 0x3e, 0x81, 0xff, 0, 0, 0, 0)
	want = append(want, inner...)
	if verdict != tcActRedirect || !bytes.Equal(out, want) {
		t.Fatalf("verdict %d out\n%x\nwant %d\n%x", verdict, out, tcActRedirect, want)
	}
	val := make([]byte, pwTxValueLen)
	if err := bpfMapOp(bpfMapLookup, tx, k, val); err != nil {
		t.Fatal(err)
	}
	if p, _, _, d := pwTxCounters(val); p != 1 || d != 0 {
		t.Errorf("tx counters: %d packets %d dropped", p, d)
	}
}

// ---------------------------------------------------------------- end to end

func pwTestNL(t *testing.T) *nlSock {
	t.Helper()
	nl, err := newNLSock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nl.Close() })
	return nl
}

// pwTestVethPair creates a veth pair, up and without IPv6 addresses, removed when
// the test ends.
func pwTestVethPair(t *testing.T, nl *nlSock, a, b string) [2]int {
	t.Helper()
	return pwTestVethPairMTU(t, nl, a, b, 1600)
}

func pwTestVethPairMTU(t *testing.T, nl *nlSock, a, b string, mtu int) [2]int {
	t.Helper()
	if i, err := ifIndex(a); err == nil {
		_ = nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i, 0, 0))
	}
	if err := l2nlVethAdd(nl, a, b, mtu); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if i, err := ifIndex(a); err == nil {
			_ = nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i, 0, 0))
		}
	})
	var idx [2]int
	for i, n := range []string{a, b} {
		x, err := ifIndex(n)
		if err != nil {
			t.Fatal(err)
		}
		idx[i] = x
		if err := l2nlNoIPv6(nl, x); err != nil {
			t.Fatal(err)
		}
		// Without an address too, the kernel sends multicast listener reports, which the tests count.
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/disable_ipv6", []byte("1"), 0o644)
		if err := l2nlSetUp(nl, x, true); err != nil {
			t.Fatal(err)
		}
	}
	return idx
}

func pwTestNeigh(t *testing.T, nl *nlSock, ifindex int, ip netip.Addr, mac net.HardwareAddr) {
	t.Helper()
	b := ndmsgFamily(syscall.AF_INET, ifindex, nudPermanent, 0)
	b = rtattr(b, ndaDst, ip.AsSlice())
	b = rtattr(b, ndaLLAddr, mac)
	if err := nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, b); err != nil {
		t.Fatal(err)
	}
}

// pwTestFrame is a frame ending in a marker that the test looks for.
func pwTestFrame(src, dst net.HardwareAddr, marker byte, vlan uint16) []byte {
	f := append(append([]byte(nil), dst...), src...)
	if vlan != 0 {
		f = append(f, 0x81, 0, byte(vlan>>8), byte(vlan))
	}
	f = append(f, 0x88, 0xb5)
	for i := 0; i < 100; i++ {
		f = append(f, marker)
	}
	return f
}

func pwTestPacketSock(t *testing.T, idx int) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, 8 /* PACKET_AUXDATA */, 1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

// pwTestExpect waits for a received frame with the marker and returns it, or nil.
// A VLAN tag the receiving device took out of the frame goes back in.
func pwTestExpect(fd int, marker byte, wait time.Duration) []byte {
	const tpStatusVLANValid = 1 << 4
	buf := make([]byte, 16384)
	oob := make([]byte, 256)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		n, oobn, _, from, err := syscall.Recvmsg(fd, buf, oob, syscall.MSG_DONTWAIT)
		if err != nil || n <= 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		if n <= 20 || buf[n-1] != marker || buf[n-2] != marker {
			continue
		}
		f := append([]byte(nil), buf[:n]...)
		cms, _ := syscall.ParseSocketControlMessage(oob[:oobn])
		for _, cm := range cms {
			// struct tpacket_auxdata: status, len, snaplen, mac, net, vlan_tci, vlan_tpid
			if cm.Header.Level != syscall.SOL_PACKET || cm.Header.Type != 8 || len(cm.Data) < 20 {
				continue
			}
			if binary.NativeEndian.Uint32(cm.Data)&tpStatusVLANValid != 0 {
				tci, tpid := binary.NativeEndian.Uint16(cm.Data[16:]), binary.NativeEndian.Uint16(cm.Data[18:])
				if tpid == 0 {
					tpid = 0x8100
				}
				tag := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, tpid), tci)
				f = append(f[:12], append(tag, f[12:]...)...)
			}
		}
		return f
	}
	return nil
}

// pwTestRelay copies the labelled frames that arrive on one device out of another
// until the test ends.
func pwTestRelay(t *testing.T, from, to int) { pwTestRelayTag(t, from, to, nil) }

// pwTestRelayTag is pwTestRelay that puts a VLAN tag on the frames when vlan
// holds one.
func pwTestRelayTag(t *testing.T, from, to int, vlan *atomic.Uint32) {
	t.Helper()
	in := pwTestPacketSock(t, from)
	out := pwTestPacketSock(t, to)
	stop := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(stop); <-done })
	go func() {
		defer close(done)
		buf := make([]byte, 16384)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, sa, err := syscall.Recvfrom(in, buf, syscall.MSG_DONTWAIT)
			if err != nil || n < 14 {
				time.Sleep(time.Millisecond)
				continue
			}
			if ll, ok := sa.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
				continue
			}
			if binary.BigEndian.Uint16(buf[12:]) == 0x8847 {
				f := buf[:n]
				if vlan != nil && vlan.Load() != 0 {
					tag := []byte{0x81, 0, byte(vlan.Load() >> 8), byte(vlan.Load())}
					f = append(append(append([]byte(nil), f[:12]...), tag...), f[12:]...)
				}
				_ = syscall.Sendto(out, f, 0, &syscall.SockaddrLinklayer{Ifindex: to})
			}
		}
	}()
}

// TestL2VPNLinuxEndToEnd runs the real dataplane with pseudowires that reach each
// other through the core: every pseudowire sends out of pwc0, and a relay copies
// the labelled frames that arrive on pwc1 into pwr0, so that they reach pwr1 (the
// core interface with the decapsulation program) as frames from a wire. A frame
// redirected by tc straight into a veth would not do: generic XDP skips frames
// that another program redirected.
//
//	pwh0 =veth= pwa0 [xconnect l2pw901]          [xconnect l2pw902] pwb0 =veth= pwh1
//	pwh2 =veth= pwa1 [l2bd901, l2pw903]          [l2bd902, l2pw904] pwb1 =veth= pwh3
//	           pwc0 =veth= pwc1 -relay-> pwr0 =veth= pwr1
func TestL2VPNLinuxEndToEnd(t *testing.T) {
	for _, mode := range []string{"", "native"} {
		t.Run(orStr(mode, "auto"), func(t *testing.T) { l2vpnEndToEnd(t, mode) })
	}
}

func l2vpnEndToEnd(t *testing.T, mode string) {
	pwKernelRoot(t)
	l2vpnCleanupStale()
	nl := pwTestNL(t)
	core := pwTestVethPair(t, nl, "pwc0", "pwc1")
	relay := pwTestVethPair(t, nl, "pwr0", "pwr1")
	ha := pwTestVethPair(t, nl, "pwh0", "pwa0")
	hb := pwTestVethPair(t, nl, "pwh1", "pwb0")
	hc := pwTestVethPair(t, nl, "pwh2", "pwa1")
	hd := pwTestVethPair(t, nl, "pwh3", "pwb1")
	if err := addrReplace("pwc0", netip.MustParsePrefix("10.78.0.1/30"), 0, 0); err != nil {
		t.Fatal(err)
	}
	pwTestNeigh(t, nl, core[0], netip.MustParseAddr("10.78.0.2"), net.HardwareAddr{2, 0, 0, 0x78, 0, 2})
	pwTestRelay(t, core[1], relay[0])

	dp, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dp.Close)
	if err := dp.(l2XDP).SetXDPMode(mode); err != nil {
		t.Fatal(err)
	}
	if err := dp.SetCore([]string{"pwc0", "pwr1"}); err != nil {
		t.Fatal(err)
	}
	defer func() { // the pairs were made after the choice, which must have held
		want := map[string]string{"": l2HookGeneric, "native": l2HookNative}[mode]
		for _, h := range dp.(l2XDP).CoreHooks() {
			if h.Hook != want {
				t.Errorf("%s: %s (%s), want %s", h.Interface, h.Hook, h.Reason, want)
			}
		}
	}()
	pw := func(name string, bridge int, rx, tx uint32, out int, nh string, cw bool) l2PWPlan {
		return l2PWPlan{Name: name, Bridge: bridge, MTU: 1500, RxLabel: rx, Rx: pwRxValue{CW: cw}, Up: true,
			Tx: pwTxValue{OutIf: uint32(out), NextHop: netip.MustParseAddr(nh), Labels: []uint32{tx}, CW: cw}}
	}
	plans := []l2PWPlan{
		pw("l2pw901", 0, 2002, 2001, core[0], "10.78.0.2", true),
		pw("l2pw902", 0, 2001, 2002, core[0], "10.78.0.2", true),
		pw("l2pw903", 901, 2004, 2003, core[0], "10.78.0.2", false),
		pw("l2pw904", 902, 2003, 2004, core[0], "10.78.0.2", false),
	}
	if err := dp.SetBridge(l2BridgePlan{ID: 901, Interfaces: []string{"pwa1"}, Aging: 300}); err != nil {
		t.Fatal(err)
	}
	if err := dp.SetBridge(l2BridgePlan{ID: 902, Interfaces: []string{"pwb1"}, Aging: 300}); err != nil {
		t.Fatal(err)
	}
	for _, p := range plans {
		if err := dp.SetPW(p); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
	}
	if err := dp.SetXconnect("pwa0", "l2pw901"); err != nil {
		t.Fatal(err)
	}
	if err := dp.SetXconnect("pwb0", "l2pw902"); err != nil {
		t.Fatal(err)
	}
	// the same plans again change nothing
	for _, p := range plans {
		if err := dp.SetPW(p); err != nil {
			t.Fatalf("%s again: %v", p.Name, err)
		}
	}
	if err := dp.SetBridge(l2BridgePlan{ID: 902, Interfaces: []string{"pwb1"}, Aging: 300}); err != nil {
		t.Fatal(err)
	}
	if err := dp.SetBridge(l2BridgePlan{ID: 902, Interfaces: []string{"nosuchif9"}}); err == nil || !strings.Contains(err.Error(), "nosuchif9") {
		t.Errorf("a missing attachment circuit: %v", err)
	}
	if err := dp.SetBridge(l2BridgePlan{ID: 902, Interfaces: []string{"pwb1"}, Aging: 300}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile("/sys/class/net/l2pw903i/brport/isolated"); err != nil || strings.TrimSpace(string(b)) != "1" {
		t.Errorf("l2pw903i is not an isolated bridge port: %q %v", b, err)
	}
	if b, err := os.ReadFile("/sys/class/net/l2bd901/bridge/ageing_time"); err != nil || strings.TrimSpace(string(b)) != "30000" {
		t.Errorf("l2bd901 ageing time: %q %v", b, err)
	}
	if !dp.ACUp("pwa0") {
		t.Error("pwa0 is not up")
	}
	if dp.ACUp("nosuchif9") {
		t.Error("a missing interface is up")
	}
	time.Sleep(200 * time.Millisecond) // the veths' carrier

	send := func(from int, f []byte) {
		t.Helper()
		fd := pwTestPacketSock(t, from)
		if err := syscall.Sendto(fd, f, 0, &syscall.SockaddrLinklayer{Ifindex: from}); err != nil {
			t.Fatal(err)
		}
	}
	hostA, hostB := net.HardwareAddr{2, 0, 0, 0, 0xa, 1}, net.HardwareAddr{2, 0, 0, 0, 0xb, 1}

	// cross-connect, both ways, tagged and untagged, and a link-local frame (STP)
	rxB := pwTestPacketSock(t, hb[0])
	rxA := pwTestPacketSock(t, ha[0])
	for i, c := range []struct {
		from, to int
		f        []byte
	}{
		{ha[0], rxB, pwTestFrame(hostA, hostB, 0x51, 0)},
		{hb[0], rxA, pwTestFrame(hostB, hostA, 0x52, 0)},
		{ha[0], rxB, pwTestFrame(hostA, hostB, 0x53, 100)},
		{ha[0], rxB, pwTestFrame(hostA, net.HardwareAddr{0x01, 0x80, 0xc2, 0, 0, 0}, 0x54, 0)},
	} {
		send(c.from, c.f)
		got := pwTestExpect(c.to, c.f[len(c.f)-1], 2*time.Second)
		if !bytes.Equal(got, c.f) {
			t.Errorf("xconnect frame %d: got\n%x\nwant\n%x", i, got, c.f)
		}
	}
	if c, ok := dp.Counters("l2pw901"); !ok || c.TxPackets < 3 || c.RxPackets < 1 {
		t.Errorf("l2pw901 counters %+v %v", c, ok)
	}
	if c, ok := dp.Counters("l2pw902"); !ok || c.RxPackets < 3 || c.TxPackets < 1 {
		t.Errorf("l2pw902 counters %+v %v", c, ok)
	}
	if _, ok := dp.Counters("l2pw999"); ok {
		t.Error("counters of an unknown pseudowire")
	}

	// bridge domains: flood, then learning
	rxD := pwTestPacketSock(t, hd[0])
	rxC := pwTestPacketSock(t, hc[0])
	hostC, hostD := net.HardwareAddr{2, 0, 0, 0, 0xc, 1}, net.HardwareAddr{2, 0, 0, 0, 0xd, 1}
	f := pwTestFrame(hostC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0x61, 0)
	send(hc[0], f)
	if got := pwTestExpect(rxD, 0x61, 2*time.Second); !bytes.Equal(got, f) {
		t.Errorf("bridge broadcast: got\n%x\nwant\n%x", got, f)
	}
	f = pwTestFrame(hostD, hostC, 0x62, 0)
	send(hd[0], f)
	if got := pwTestExpect(rxC, 0x62, 2*time.Second); !bytes.Equal(got, f) {
		t.Errorf("bridge unicast back: got\n%x\nwant\n%x", got, f)
	}
	macs, err := dp.MACs(901)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, m := range macs {
		found[m.MAC] = m.Port
	}
	if found[hostC.String()] != "pwa1" || found[hostD.String()] != "l2pw903i" {
		t.Errorf("MACs of bridge 901: %+v", macs)
	}
	if err := dp.FlushMACs(901, "pwa1", nil); err != nil {
		t.Fatal(err)
	}
	macs, _ = dp.MACs(901)
	for _, m := range macs {
		if m.Port != "pwa1" {
			t.Errorf("after the flush: %+v", m)
		}
	}
	if err := dp.FlushMACs(901, "", []net.HardwareAddr{hostC}); err != nil {
		t.Fatal(err)
	}
	if macs, _ = dp.MACs(901); len(macs) != 0 {
		t.Errorf("after flushing %s: %+v", hostC, macs)
	}

	// a pseudowire that goes down stops sending; its counters survive
	before, _ := dp.Counters("l2pw901")
	p := plans[0]
	p.Up = false
	if err := dp.SetPW(p); err != nil {
		t.Fatal(err)
	}
	send(ha[0], pwTestFrame(hostA, hostB, 0x55, 0))
	if got := pwTestExpect(rxB, 0x55, 500*time.Millisecond); got != nil {
		t.Errorf("a pseudowire that is down delivered %x", got)
	}
	if after, _ := dp.Counters("l2pw901"); after.TxPackets < before.TxPackets {
		t.Errorf("counters went back: %+v -> %+v", before, after)
	}
	p.Up = true
	if err := dp.SetPW(p); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	send(ha[0], pwTestFrame(hostA, hostB, 0x56, 0))
	if got := pwTestExpect(rxB, 0x56, 2*time.Second); got == nil {
		t.Error("nothing delivered after the pseudowire came back up")
	}
	if after, _ := dp.Counters("l2pw901"); after.TxPackets <= before.TxPackets {
		t.Errorf("counters after up: %+v -> %+v", before, after)
	}

	// teardown
	if err := dp.DelXconnect("pwa0"); err != nil {
		t.Fatal(err)
	}
	if fs, _ := l2tcIngressFilters(ha[1]); len(fs) != 0 {
		t.Errorf("filters left on pwa0: %+v", fs)
	}
	if err := dp.DelPW("l2pw903"); err != nil {
		t.Fatal(err)
	}
	if _, err := ifIndex("l2pw903o"); err == nil {
		t.Error("l2pw903o is still there")
	}
	if err := dp.DelBridge(901); err != nil {
		t.Fatal(err)
	}
	if _, err := ifIndex("l2bd901"); err == nil {
		t.Error("l2bd901 is still there")
	}
	if err := dp.SetCore([]string{"pwr1"}); err != nil {
		t.Fatal(err)
	}
	if id, _, _ := xdpAttached(core[0]); id != 0 {
		t.Error("the decapsulation program is still on pwc0")
	}
	dp.Close()
	for _, n := range []string{"l2pw901o", "l2pw902i", "l2bd902"} {
		if _, err := ifIndex(n); err == nil {
			t.Errorf("%s is still there after Close", n)
		}
	}
	if id, _, _ := xdpAttached(relay[1]); id != 0 {
		t.Error("the decapsulation program is still on pwr1 after Close")
	}
	if fs, _ := l2tcIngressFilters(hb[1]); len(fs) != 0 {
		t.Errorf("filters left on pwb0: %+v", fs)
	}
}

// TestL2VPNLinuxCoreConflict: another XDP program on a core interface is an
// error that names it, and the other interfaces still get ours. A stale device
// is removed by the cleanup.
func TestL2VPNLinuxCoreConflict(t *testing.T) {
	pwKernelRoot(t)
	nl := pwTestNL(t)
	idx := pwTestVethPair(t, nl, "pwx0", "pwx1")
	a := newBPFAsm()
	a.movK(r0, xdpPass)
	a.exit()
	other := pwKernelLoad(t, bpfProgXDP, a, "other_xdp")
	if err := xdpSet(idx[0], other, xdpFlagsSKB); err != nil {
		t.Fatal(err)
	}
	dp, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	defer dp.Close()
	err = dp.SetCore([]string{"pwx0", "pwx1"})
	if err == nil || !strings.Contains(err.Error(), "other_xdp") {
		t.Errorf("SetCore: %v", err)
	}
	if id, _, _ := xdpAttached(idx[1]); id == 0 {
		t.Error("pwx1 has no program")
	} else if n, _ := bpfProgNameByID(id); n != pwDecName {
		t.Errorf("pwx1 has %s", n)
	}
	if id, _, _ := xdpAttached(idx[0]); id == 0 {
		t.Error("the other program was removed from pwx0")
	}

	// a stale bridge of an earlier run, and an unowned one of the same kind of name
	if err := l2nlBridgeAdd(nl, "l2bd977", 300); err != nil {
		t.Fatal(err)
	}
	bi, _ := ifIndex("l2bd977")
	if err := nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(bi, l2vpnAlias)); err != nil {
		t.Fatal(err)
	}
	if err := l2nlBridgeAdd(nl, "l2bd978", 300); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if i, err := ifIndex("l2bd978"); err == nil {
			_ = nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i, 0, 0))
		}
	}()
	l2vpnCleanupStale()
	if _, err := ifIndex("l2bd977"); err == nil {
		t.Error("the stale bridge is still there")
	}
	if _, err := ifIndex("l2bd978"); err != nil {
		t.Error("the cleanup removed a bridge that is not ours")
	}
	if err := dp.SetBridge(l2BridgePlan{ID: 978}); err == nil {
		t.Error("SetBridge adopted a bridge that is not ours")
	}
}

// TestPWKernelDecapTC runs the tc decapsulation program with BPF_PROG_TEST_RUN:
// the verifier accepts it and the kernel gives what the interpreter's model of
// the XDP program gives (BPF_PROG_TEST_RUN takes frames up to a page; the end-to-
// end test sends jumbo frames).
func TestPWKernelDecapTC(t *testing.T) {
	pwKernelRoot(t)
	_, rx, _ := pwKernelMaps(t)
	fd := pwKernelLoad(t, bpfProgSchedCl, pwDecTCProgram(rx, pwKernelPairs(t)), pwDecTCName)
	xdp := pwDecProgram(2, 4)
	xcode, err := xdp.assemble()
	if err != nil {
		t.Fatal(err)
	}
	const unspec = uint32(1<<32 - 1)
	tcVerdict := map[uint64]uint32{xdpRedirect: tcActRedirect, xdpPass: unspec, xdpDrop: tcActShot}
	eth := []byte{0xe8, 0xeb, 0x34, 0x71, 0x93, 0x80, 0, 0x15, 0x5d, 1, 2, 3}
	lse := func(label uint32, bos bool) []byte {
		v := label<<12 | 64
		if bos {
			v |= 0x100
		}
		return binary.BigEndian.AppendUint32(nil, v)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	n := 0
	for _, cw := range []bool{false, true} {
		for _, pop := range []bool{false, true} {
			for _, null := range []bool{false, true} {
				for _, tagged := range []bool{false, true} {
					for _, size := range []int{14, 17, 60, 255, 256, 257, 1514, 3000} {
						rxv := pwRxValue{Ifindex: 9, CW: cw, PopVLAN: pop}
						if err := bpfMapOp(bpfMapUpdate, rx, l2key(500), rxv.bytes()); err != nil {
							t.Fatal(err)
						}
						inner := make([]byte, size)
						for i := range inner {
							inner[i] = byte(i * 7)
						}
						if tagged {
							inner = cat(inner[:12], []byte{0x81, 0, 0, 13}, inner[12:])
						}
						f := cat(eth, []byte{0x88, 0x47})
						if null {
							f = cat(f, lse(0, false))
						}
						f = cat(f, lse(500, true))
						if cw {
							f = cat(f, []byte{0, 0, 0, 0})
						}
						f = cat(f, inner)
						vm := pwTestVM(true)
						vm.maps[2].hash[pwKeyBytes(500)] = rxv.bytes()
						want, err := vm.runProg(xcode, vmRun{frame: f, ifindex: 2})
						if err != nil {
							t.Fatal(err)
						}
						verdict, out, err := bpfTestRun(fd, f)
						if err != nil {
							t.Fatalf("cw=%v pop=%v null=%v tagged=%v size=%d: %v", cw, pop, null, tagged, size, err)
						}
						if verdict != tcVerdict[want.verdict] || want.verdict == xdpRedirect && !bytes.Equal(out, want.frame) {
							t.Errorf("cw=%v pop=%v null=%v tagged=%v size=%d: verdict %d (want %d), %d bytes (want %d)",
								cw, pop, null, tagged, size, int32(verdict), int32(tcVerdict[want.verdict]), len(out), len(want.frame))
						}
						n++
					}
				}
			}
		}
	}
	// not ours: unchanged, and the next classifier decides
	for name, f := range map[string][]byte{
		"ipv4":          cat(eth, []byte{8, 0}, make([]byte, 46)),
		"unknown label": cat(eth, []byte{0x88, 0x47}, lse(501, true), make([]byte, 60)),
		"bad cw":        cat(eth, []byte{0x88, 0x47}, lse(500, true), []byte{0x45, 0, 0, 0}, make([]byte, 60)),
	} {
		_ = bpfMapOp(bpfMapUpdate, rx, l2key(500), (&pwRxValue{Ifindex: 9, CW: true}).bytes())
		verdict, out, err := bpfTestRun(fd, f)
		if err != nil {
			t.Fatal(err)
		}
		want := unspec
		if name == "bad cw" {
			want = tcActShot
		}
		if verdict != want || verdict == unspec && !bytes.Equal(out, f) {
			t.Errorf("%s: verdict %d", name, int32(verdict))
		}
	}
	t.Logf("%d frames agree", n)
}

func pwTestVLAN(t *testing.T, nl *nlSock, parent int, name string, id uint16) int {
	t.Helper()
	info := rtattr(nil, iflaInfoKind, []byte("vlan"))
	info = rtattr(info, iflaInfoData|nlaFNested, rtattr(nil, 1, binary.NativeEndian.AppendUint16(nil, id)))
	b := ifInfoMsg(0, 0, 0)
	b = rtattr(b, iflaIfname, append([]byte(name), 0))
	b = rtattr(b, syscall.IFLA_LINK, nlU32(uint32(parent)))
	b = rtattr(b, iflaLinkinfo|nlaFNested, info)
	if err := nl.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, b); err != nil {
		t.Fatal(err)
	}
	idx, err := ifIndex(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := l2nlNoIPv6(nl, idx); err != nil {
		t.Fatal(err)
	}
	if err := l2nlSetUp(nl, idx, true); err != nil {
		t.Fatal(err)
	}
	return idx
}

// TestL2VPNLinuxVLANCore: a core interface with a VLAN subinterface, both with
// "mpls ip", as in the lab (eth0 and eth0.13). Labelled frames arrive on the
// parent untagged and tagged with VLAN 13; both must reach the CE untagged. The
// parent decapsulates on tc ingress and leaves the tagged frames to the
// subinterface. With the subinterface not in the core, its frames must not be
// taken by the parent. Jumbo frames cross too.
//
//	pwh0 =veth= pwa0 [xconnect l2pw911] -> pwc0 =veth= pwc1 -relay(tag?)-> pwr0 =veth= pwr1 (+ pwr1.13) [l2pw912] pwb0 =veth= pwh1
func TestL2VPNLinuxVLANCore(t *testing.T) {
	pwKernelRoot(t)
	nl := pwTestNL(t)
	core := pwTestVethPairMTU(t, nl, "pwc0", "pwc1", 9300)
	relay := pwTestVethPairMTU(t, nl, "pwr0", "pwr1", 9300)
	ha := pwTestVethPairMTU(t, nl, "pwh0", "pwa0", 9100)
	hb := pwTestVethPairMTU(t, nl, "pwh1", "pwb0", 9100)
	sub := pwTestVLAN(t, nl, relay[1], "pwr1.13", 13)
	if err := addrReplace("pwc0", netip.MustParsePrefix("10.79.0.1/30"), 0, 0); err != nil {
		t.Fatal(err)
	}
	pwTestNeigh(t, nl, core[0], netip.MustParseAddr("10.79.0.2"), net.HardwareAddr{2, 0, 0, 0x79, 0, 2})
	var vlan atomic.Uint32
	pwTestRelayTag(t, core[1], relay[0], &vlan)

	dp, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dp.Close)
	for _, p := range []l2PWPlan{
		{Name: "l2pw911", MTU: 9000, Up: true, Tx: pwTxValue{OutIf: uint32(core[0]), NextHop: netip.MustParseAddr("10.79.0.2"), Labels: []uint32{3001}, CW: true}},
		{Name: "l2pw912", MTU: 9000, Up: true, RxLabel: 3001, Rx: pwRxValue{CW: true}},
	} {
		if err := dp.SetPW(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := dp.SetXconnect("pwa0", "l2pw911"); err != nil {
		t.Fatal(err)
	}
	if err := dp.SetXconnect("pwb0", "l2pw912"); err != nil {
		t.Fatal(err)
	}
	if err := dp.SetCore([]string{"pwc0", "pwr1", "pwr1.13"}); err != nil {
		t.Fatal(err)
	}
	// twice: nothing changes
	if err := dp.SetCore([]string{"pwc0", "pwr1", "pwr1.13"}); err != nil {
		t.Fatal(err)
	}
	if id, _, _ := xdpAttached(relay[1]); id != 0 {
		t.Error("pwr1 has a VLAN subinterface but got the XDP program")
	}
	if !l2tcHas(nl, relay[1], pwDecTCName) {
		t.Error("pwr1 has no tc decapsulation")
	}
	if id, _, _ := xdpAttached(sub); id == 0 {
		t.Error("pwr1.13 has no XDP program")
	}
	time.Sleep(200 * time.Millisecond)

	rxB := pwTestPacketSock(t, hb[0])
	hostA, hostB := net.HardwareAddr{2, 0, 0, 0, 0xa, 1}, net.HardwareAddr{2, 0, 0, 0, 0xb, 1}
	jumbo := func(marker byte) []byte {
		f := pwTestFrame(hostA, hostB, marker, 0)
		return append(f, bytes.Repeat([]byte{marker}, 8900)...)
	}
	m := byte(0x70)
	for _, tag := range []uint32{0, 13} {
		vlan.Store(tag)
		for _, f := range [][]byte{pwTestFrame(hostA, hostB, m, 0), pwTestFrame(hostA, hostB, m+1, 100), jumbo(m + 2)} {
			send := pwTestPacketSock(t, ha[0])
			if err := syscall.Sendto(send, f, 0, &syscall.SockaddrLinklayer{Ifindex: ha[0]}); err != nil {
				t.Fatal(err)
			}
			if got := pwTestExpect(rxB, f[len(f)-1], 2*time.Second); !bytes.Equal(got, f) {
				t.Errorf("core vlan %d, %d-byte frame: got %d bytes %x...\nwant %x...", tag, len(f), len(got), got[:min(len(got), 20)], f[:20])
			}
		}
		m += 0x10
	}
	if c, _ := dp.Counters("l2pw912"); c.RxPackets != 6 || c.RxDropped != 0 {
		t.Errorf("l2pw912 counters %+v", c)
	}

	// the subinterface not in the core: the parent must not take its frames
	if err := dp.SetCore([]string{"pwc0", "pwr1"}); err != nil {
		t.Fatal(err)
	}
	vlan.Store(13)
	send := pwTestPacketSock(t, ha[0])
	f := pwTestFrame(hostA, hostB, 0x90, 0)
	_ = syscall.Sendto(send, f, 0, &syscall.SockaddrLinklayer{Ifindex: ha[0]})
	if got := pwTestExpect(rxB, 0x90, 500*time.Millisecond); got != nil {
		t.Errorf("a frame of VLAN 13 was taken by the parent: %x", got)
	}

	// the subinterface goes away: the parent goes back to XDP
	_ = nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(sub, 0, 0))
	if err := dp.SetCore([]string{"pwc0", "pwr1"}); err != nil {
		t.Fatal(err)
	}
	if l2tcHas(nl, relay[1], pwDecTCName) {
		t.Error("the tc decapsulation is still on pwr1")
	}
	if id, _, _ := xdpAttached(relay[1]); id == 0 {
		t.Error("pwr1 has no XDP program")
	}
	vlan.Store(0)
	f = pwTestFrame(hostA, hostB, 0x91, 0)
	_ = syscall.Sendto(send, f, 0, &syscall.SockaddrLinklayer{Ifindex: ha[0]})
	if got := pwTestExpect(rxB, 0x91, 2*time.Second); !bytes.Equal(got, f) {
		t.Errorf("after the switch to XDP: got %x", got)
	}
	// back to tc, then Close removes it
	pwTestVLAN(t, nl, relay[1], "pwr1.14", 14)
	if err := dp.SetCore([]string{"pwc0", "pwr1"}); err != nil {
		t.Fatal(err)
	}
	if !l2tcHas(nl, relay[1], pwDecTCName) {
		t.Error("no tc decapsulation after a VLAN subinterface appeared")
	}
	if id, _, _ := xdpAttached(relay[1]); id != 0 {
		t.Error("the XDP program stayed with tc")
	}
	dp.Close()
	if l2tcHas(nl, relay[1], pwDecTCName) {
		t.Error("the tc decapsulation is still on pwr1 after Close")
	}
}

// TestL2VPNLinuxPWEther: two pw-ether interfaces joined by a pseudowire each way
// over a core link. Frames sent on one come out of the other, the router's own
// stack answers a ping through them, and neither Close nor DelPW removes the
// interfaces: they belong to the configuration.
func TestL2VPNLinuxPWEther(t *testing.T) {
	pwKernelRoot(t)
	l2vpnCleanupStale()
	nl := pwTestNL(t)
	ifs := []InterfaceConf{{Name: "pw-ether901"}, {Name: "pw-ether902"}}
	if err := syncPWEthers(ifs, execRunner); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syncPWEthers(nil, execRunner) })
	core := pwTestVethPair(t, nl, "pwc0", "pwc1")
	relay := pwTestVethPair(t, nl, "pwr0", "pwr1")
	if err := addrReplace("pwc0", netip.MustParsePrefix("10.78.0.1/30"), 0, 0); err != nil {
		t.Fatal(err)
	}
	pwTestNeigh(t, nl, core[0], netip.MustParseAddr("10.78.0.2"), net.HardwareAddr{2, 0, 0, 0x78, 0, 2})
	pwTestRelay(t, core[1], relay[0])

	dp, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dp.Close)
	if err := dp.SetCore([]string{"pwc0", "pwr1"}); err != nil {
		t.Fatal(err)
	}
	plan := func(name string, rx, tx uint32) l2PWPlan {
		return l2PWPlan{Name: name, Local: true, MTU: 1500, RxLabel: rx, Rx: pwRxValue{CW: true}, Up: true,
			Tx: pwTxValue{OutIf: uint32(core[0]), NextHop: netip.MustParseAddr("10.78.0.2"), Labels: []uint32{tx}, CW: true}}
	}
	for _, p := range []l2PWPlan{plan("pw-ether901", 2102, 2101), plan("pw-ether902", 2101, 2102)} {
		if err := dp.SetPW(p); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		if err := dp.SetPW(p); err != nil {
			t.Fatalf("%s again: %v", p.Name, err)
		}
	}
	// someone else's device of that name is refused
	pwTestVethPair(t, nl, "pw-ether903", "pw-ether903o")
	if err := dp.SetPW(plan("pw-ether903", 2103, 2103)); err == nil {
		t.Error("programmed a pw-ether the router did not make")
	}
	if !dp.ACUp("pw-ether901") {
		t.Error("pw-ether901 is not up")
	}
	a, err := ifIndex("pw-ether901")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ifIndex("pw-ether902")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the veths' carrier

	rxA, rxB := pwTestPacketSock(t, a), pwTestPacketSock(t, b)
	hostB := net.HardwareAddr{2, 0, 0, 0, 0xb, 2}
	f := pwTestFrame(hostB, net.HardwareAddr{2, 0, 0, 0, 0xa, 2}, 0x71, 0)
	if err := syscall.Sendto(rxB, f, 0, &syscall.SockaddrLinklayer{Ifindex: b}); err != nil {
		t.Fatal(err)
	}
	if got := pwTestExpect(rxA, 0x71, 2*time.Second); !bytes.Equal(got, f) {
		t.Fatalf("pw-ether902 to pw-ether901: got\n%x\nwant\n%x", got, f)
	}

	// a ping from "10.79.0.2" behind pw-ether902 to the address of pw-ether901
	if err := addrReplace("pw-ether901", netip.MustParsePrefix("10.79.0.1/24"), 0, 0); err != nil {
		t.Fatal(err)
	}
	pwTestNeigh(t, nl, a, netip.MustParseAddr("10.79.0.2"), hostB)
	ia, _ := net.InterfaceByIndex(a)
	echo := pwTestEcho(hostB, ia.HardwareAddr, netip.MustParseAddr("10.79.0.2"), netip.MustParseAddr("10.79.0.1"), 0x72)
	if err := syscall.Sendto(rxB, echo, 0, &syscall.SockaddrLinklayer{Ifindex: b}); err != nil {
		t.Fatal(err)
	}
	reply := pwTestExpect(rxB, 0x72, 2*time.Second)
	if len(reply) < 35 || reply[12] != 8 || reply[13] != 0 || reply[23] != 1 || reply[34] != 0 {
		t.Fatalf("no echo reply through the pseudowires: %x", reply)
	}
	if c, ok := dp.Counters("pw-ether901"); !ok || c.TxPackets < 1 || c.RxPackets < 2 {
		t.Errorf("pw-ether901 counters %+v %v", c, ok)
	}

	// down: no traffic, the interface stays
	p := plan("pw-ether901", 2102, 2101)
	p.Up = false
	if err := dp.SetPW(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Sendto(rxB, echo, 0, &syscall.SockaddrLinklayer{Ifindex: b}); err != nil {
		t.Fatal(err)
	}
	if got := pwTestExpect(rxB, 0x72, 500*time.Millisecond); got != nil {
		t.Errorf("an echo reply while pw-ether901 is down: %x", got)
	}
	if err := dp.DelPW("pw-ether901"); err != nil {
		t.Fatal(err)
	}
	if _, err := ifIndex("pw-ether901o"); err != nil {
		t.Error("DelPW removed pw-ether901o")
	}
	if fs, _ := l2tcIngressFilters(ifIndexOr(t, "pw-ether901o")); len(fs) != 0 {
		t.Errorf("filters left on pw-ether901o: %+v", fs)
	}
	dp.Close()
	for _, n := range []string{"pw-ether901", "pw-ether902o"} {
		if _, err := ifIndex(n); err != nil {
			t.Errorf("Close removed %s", n)
		}
	}
	if fs, _ := l2tcIngressFilters(ifIndexOr(t, "pw-ether902o")); len(fs) != 0 {
		t.Errorf("filters left on pw-ether902o after Close: %+v", fs)
	}
	if err := syncPWEthers(nil, execRunner); err != nil {
		t.Fatal(err)
	}
	if _, err := ifIndex("pw-ether902"); err == nil {
		t.Error("pw-ether902 is still there when no longer configured")
	}
	if _, err := ifIndex("pw-ether903"); err != nil {
		t.Error("removed someone else's pw-ether903")
	}
}

func ifIndexOr(t *testing.T, name string) int {
	t.Helper()
	i, err := ifIndex(name)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// pwTestEcho is an ICMP echo request whose payload ends in the marker.
func pwTestEcho(src, dst net.HardwareAddr, from, to netip.Addr, marker byte) []byte {
	icmp := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1}
	for i := 0; i < 64; i++ {
		icmp = append(icmp, marker)
	}
	binary.BigEndian.PutUint16(icmp[2:], ipChecksum(icmp))
	ip := []byte{0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 1, 0, 0}
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(icmp)))
	ip = append(append(ip, from.AsSlice()...), to.AsSlice()...)
	binary.BigEndian.PutUint16(ip[10:], ipChecksum(ip))
	f := append(append(append([]byte(nil), dst...), src...), 8, 0)
	return append(append(f, ip...), icmp...)
}
