package main

// One of the two routers of lab/l2vpn-xdp: a pseudowire over a real driver's XDP, between
// two virtual machines. The test program is the router's dataplane without a control plane.
//
//	netns ce: ce0 ==veth== ac0 [xconnect l2pw901] core interface --- the other machine
//
// L2VPN_PEER=1 or 2 says which machine this is, L2VPN_CORE names the interface, L2VPN_MODE
// the hook, L2VPN_GRO whether the inner end collects frames. Machine 2 gives the orders:
// "flood" on its standard input makes machine 1 send 64-byte frames from every CPU for five
// seconds, "count" prints the frames that came out here, "end" ends both programs.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestL2VPNVirtioPeer(t *testing.T) {
	me, _ := strconv.Atoi(os.Getenv("L2VPN_PEER"))
	if me == 0 {
		t.Skip("part of lab/l2vpn-xdp")
	}
	pwKernelRoot(t)
	core, mode := os.Getenv("L2VPN_CORE"), os.Getenv("L2VPN_MODE")
	other := 3 - me
	l2vpnCleanupStale()
	peerMAC := net.HardwareAddr{0x52, 0x54, 0, 0, 0, byte(other)}
	dpSh(t, "ip link set "+core+" up", fmt.Sprintf("ip addr replace 10.77.0.%d/24 dev %s", me, core),
		fmt.Sprintf("ip neigh replace 10.77.0.%d lladdr %s dev %s nud permanent", other, peerMAC, core),
		"ip netns add ce", "ip link add ac0 numtxqueues 4 numrxqueues 4 type veth peer name ce0 numtxqueues 4 numrxqueues 4",
		"ip link set ce0 netns ce", "ip link set ac0 up", "ip -n ce link set ce0 up",
		fmt.Sprintf("ip -n ce addr add 192.0.2.%d/24 dev ce0", me), "ip -n ce link set lo up",
		"ip link add sink type dummy", "ip link set sink up")
	t.Cleanup(func() { dpSh(t, "ip link del ac0", "ip netns del ce", "ip link del sink") })
	raw, err := newL2Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(raw.Close)
	dp := raw.(*linuxL2DP)
	coreIdx, err := ifIndex(core)
	if err != nil {
		t.Fatal(err)
	}
	for i, ac := range []string{"ac0", "sink"} {
		p := l2PWPlan{Name: fmt.Sprintf("l2pw90%d", i+1), MTU: 1500, RxLabel: uint32(100*(i+1) + me), Rx: pwRxValue{CW: true}, Up: true,
			Tx: pwTxValue{OutIf: uint32(coreIdx), NextHop: netip.MustParseAddr(fmt.Sprintf("10.77.0.%d", other)), Labels: []uint32{uint32(100*(i+1) + other)}, CW: true}}
		if err := dp.SetPW(p); err != nil {
			t.Fatal(err)
		}
		if err := dp.SetXconnect(ac, p.Name); err != nil {
			t.Fatal(err)
		}
		if os.Getenv("L2VPN_GRO") == "on" { // the redirect needs a NAPI at the inner end, and one queue per CPU
			dpSh(t, fmt.Sprintf("ethtool -L %so rx %d tx %[2]d", p.Name, runtime.NumCPU()), fmt.Sprintf("ethtool -L %si rx %d tx %[2]d", p.Name, runtime.NumCPU()),
				fmt.Sprintf("ethtool -K %si gro on", p.Name))
		}
	}
	switch mode {
	case "auto": // the router's own choice, with what it sets up for it
		if err = dp.SetCore([]string{core}); err == nil {
			hooks := dp.CoreHooks()
			fmt.Printf("HOOKS %+v\n", hooks)
			if len(hooks) != 1 || hooks[0].Hook != l2HookNative {
				err = fmt.Errorf("the driver does not decapsulate: %+v", hooks)
			}
		}
	case "native":
		err = xdpSet(coreIdx, dp.dec, xdpFlagsDrv)
	case "generic":
		err = xdpSet(coreIdx, dp.dec, xdpFlagsSKB)
	case "tc":
		err = l2tcAttach(dp.nl, coreIdx, dp.dtc, pwDecTCName, l2vpnDecTCPrio, 0x8847)
	case "none": // for the traffic beside the pseudowires
	default:
		t.Fatal("L2VPN_MODE")
	}
	if err != nil {
		t.Fatalf("%s: %v", mode, err)
	}
	ifc, _ := net.InterfaceByName(core)
	orders, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 77, 0, byte(me)), Port: 7777})
	if err != nil {
		t.Fatal(err)
	}
	defer orders.Close()
	fmt.Println("READY", mode)
	in := bufio.NewScanner(os.Stdin)
	order := func() string {
		if me == 1 {
			b := make([]byte, 100)
			n, _, _ := orders.ReadFrom(b)
			return string(b[:n])
		}
		if !in.Scan() {
			return "end"
		}
		if in.Text() != "count" {
			_, _ = orders.WriteTo(in.Bytes(), &net.UDPAddr{IP: net.IPv4(10, 77, 0, 1), Port: 7777})
		}
		return in.Text()
	}
	for {
		switch order() {
		case "end":
			return
		case "flood":
			if me == 2 {
				continue
			}
			f := append(append([]byte{}, peerMAC...), ifc.HardwareAddr...)
			f = append(f, 0x88, 0x47)
			f = binary.BigEndian.AppendUint32(f, uint32(200+other)<<12|0x1ff)
			f = append(f, 0, 0, 0, 0, 2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0)
			f = append(f, ipv4Packet("192.0.2.1", "192.0.2.2", 64, 30)...)
			fmt.Println("SENT", virtioFlood(t, coreIdx, f, 5*time.Second))
		case "partial":
			if me == 1 {
				fmt.Println("SENT partial", virtioPartial(t, coreIdx, peerMAC, ifc.HardwareAddr, uint32(100+other)))
			}
		case "count":
			b, _ := os.ReadFile("/sys/class/net/sink/statistics/tx_packets")
			c, _ := dp.Counters("l2pw901")
			fmt.Printf("COUNT %s dropped %d\n", strings.TrimSpace(string(b)), c.RxDropped+c.TxDropped)
		}
	}
}

// virtioPartial sends 100 pseudowire frames whose inner UDP checksum the network card is to
// finish, as another router on the same host could: they cross between virtual machines
// unfinished. Nobody listens on the port, so the receiver counts the good ones as NoPorts.
func virtioPartial(t *testing.T, ifindex int, dst, src net.HardwareAddr, label uint32) (n int) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		t.Error(err)
		return 0
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, 15 /* PACKET_VNET_HDR */, 1); err != nil {
		t.Error(err)
		return 0
	}
	ip4 := ipv4Packet("192.0.2.1", "192.0.2.2", 64, 40)
	udp := ip4[20:]
	copy(udp, []byte{0x30, 0x39, 0x0f, 0xa1, 0, 40, 0, 0}) // port 4001
	sum := uint32(0)
	for _, b := range [][]byte{ip4[12:20], {0, 17, 0, 40}} { // the pseudo header, not inverted
		for i := 0; i < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	sum = sum>>16 + sum&0xffff
	binary.BigEndian.PutUint16(udp[6:], uint16(sum>>16+sum))
	f := append(append([]byte{}, dst...), src...)
	f = append(f, 0x88, 0x47)
	f = binary.BigEndian.AppendUint32(f, label<<12|0x1ff)
	f = append(f, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 8, 0)
	hdr := make([]byte, 10) // struct virtio_net_hdr
	hdr[0] = 1              // NEEDS_CSUM
	binary.NativeEndian.PutUint16(hdr[6:], uint16(len(f)+20))
	binary.NativeEndian.PutUint16(hdr[8:], 6)
	msg := append(append(hdr, f...), ip4...)
	for range 100 {
		if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrLinklayer{Protocol: htons(0x8847), Ifindex: ifindex}); err != nil {
			t.Error(err)
			return n
		}
		n++
	}
	return n
}

// virtioFlood sends a frame from every CPU, past the queueing discipline.
func virtioFlood(t *testing.T, ifindex int, f []byte, d time.Duration) (sent int64) {
	type mmsghdr struct {
		h syscall.Msghdr
		n uint32
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for cpu := range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			_ = pinThread(cpu)
			fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
			if err != nil {
				t.Error(err)
				return
			}
			defer syscall.Close(fd)
			_ = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, 20 /* PACKET_QDISC_BYPASS */, 1)
			if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(0x8847), Ifindex: ifindex}); err != nil {
				t.Error(err)
				return
			}
			iov := syscall.Iovec{Base: &f[0], Len: uint64(len(f))}
			msgs := make([]mmsghdr, 64)
			for i := range msgs {
				msgs[i].h.Iov, msgs[i].h.Iovlen = &iov, 1
			}
			var n int64
			for end := time.Now().Add(d); time.Now().Before(end); {
				r, _, _ := syscall.Syscall6(307 /* sendmmsg, amd64 */, uintptr(fd), uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)), 0, 0, 0)
				if int(r) > 0 {
					n += int64(r)
				}
			}
			mu.Lock()
			sent += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	return sent
}
