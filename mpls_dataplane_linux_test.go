package main

// The MPLS backends against each other on a real kernel with MPLS (the VM image:
// lab/mpls/dataplane.sh). Frames are sent into a veth, forwarded by the device
// under test with one backend at a time through the real code (mplsFwd, the
// kernel's label table and the fast path's runtime), and captured behind the
// egress veth. Every backend must deliver byte for byte what the kernel's own MPLS
// forwarding delivers. Needs root, CONFIG_MPLS_ROUTING and MPLS_DATAPLANE=1.
//
//   g0 ==veth== d0 [device under test] d1 ==veth== s1   (10.88.1.0/24)
//                                      d3 ==veth== s3   (VRF dpv, 192.168.88.0/24)

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

type dpRig struct {
	t   testing.TB
	f   *mplsFwd
	ldp mplsDataplane
	idx map[string]int
	mac map[string]net.HardwareAddr
}

func dpSh(t testing.TB, cmds ...string) {
	t.Helper()
	for _, c := range cmds {
		if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
	}
}

func dpWrite(path, v string) { _ = os.WriteFile(path, []byte(v), 0o644) }

// newDPRig builds the topology. queues > 1 gives the veths several queues.
func newDPRig(t testing.TB, queues int, needMPLS bool) *dpRig {
	t.Helper()
	if os.Getenv("MPLS_DATAPLANE") == "" {
		t.Skip("set MPLS_DATAPLANE=1 (needs root and a kernel with MPLS; see lab/mpls/dataplane.sh)")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, m := range []string{"mpls_router", "mpls_iptunnel", "vrf", "veth"} {
		_ = exec.Command("modprobe", m).Run()
	}
	if needMPLS && !mplsAvailable() {
		t.Skip("the kernel has no MPLS forwarding")
	}
	for _, d := range []string{"g0", "d1", "d3", "dpv"} {
		_ = exec.Command("ip", "link", "del", d).Run()
	}
	q := fmt.Sprintf("numtxqueues %d numrxqueues %d", queues, queues)
	dpSh(t,
		"sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0",
		"ip link add g0 "+q+" type veth peer name d0 "+q,
		"ip link add d1 "+q+" type veth peer name s1 "+q,
		"ip link add d3 type veth peer name s3",
		"ip link add dpv type vrf table 88 && ip link set dpv up && ip link set d3 master dpv",
		"ip link set s1 address 02:00:00:00:88:02 && ip link set s3 address 02:00:00:00:88:10",
		// frames above the egress MTU must reach d0 to test the MTU checks
		"ip link set g0 mtu 1600 && ip link set d0 mtu 1600",
		"for d in g0 d0 d1 s1 d3 s3; do ip link set $d up; done",
		"ip addr add 10.88.1.1/24 dev d1 && ip addr add 192.168.88.1/24 dev d3 && ip -6 addr add fd88::1/64 dev d3 nodad",
		// the sinks only receive: what reaches them is not forwarded back
		"sysctl -qw net.ipv4.conf.s1.forwarding=0 net.ipv4.conf.s3.forwarding=0 net.ipv6.conf.s1.forwarding=0 net.ipv6.conf.s3.forwarding=0",
		"ip neigh replace 10.88.1.2 lladdr 02:00:00:00:88:02 dev d1 nud permanent",
		"ip neigh replace 192.168.88.10 lladdr 02:00:00:00:88:10 dev d3 nud permanent",
		"ip -6 neigh replace fd88::10 lladdr 02:00:00:00:88:10 dev d3 nud permanent",
	)
	if mplsAvailable() {
		dpSh(t, "sysctl -qw net.mpls.platform_labels=1048575 net.mpls.conf.d0.input=1 net.mpls.ip_ttl_propagate=1")
	}
	// the generator's frames and the fast path's redirects need NAPI on the
	// receiving veths: without it, a veth with no XDP program drops what
	// another device redirects to it
	for _, d := range []string{"d0", "s1", "s3"} {
		if err := setGRO(d, true); err != nil {
			t.Fatalf("enable GRO on %s: %v", d, err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{"g0", "d1", "d3", "dpv"} {
			_ = exec.Command("ip", "link", "del", d).Run()
		}
	})
	r := &dpRig{t: t, idx: map[string]int{}, mac: map[string]net.HardwareAddr{}}
	for _, d := range []string{"g0", "d0", "d1", "s1", "d3", "s3", "dpv"} {
		ifc, err := net.InterfaceByName(d)
		if err != nil {
			t.Fatal(err)
		}
		r.idx[d], r.mac[d] = ifc.Index, ifc.HardwareAddr
	}
	r.f = newMPLSFwd()
	if mplsAvailable() {
		dp, err := newMPLSDataplane()
		if err != nil {
			t.Fatal(err)
		}
		r.ldp = r.f.setLinux(dp)
	} else {
		r.ldp = r.f.setLinux(&fakeLinuxLFIB{log: &fwdLog{}, fail: map[uint32]bool{}})
		r.f.popVRF = func(uint32, int, bool) error { return nil } // the fast path only
		mplsAccelNeedsKernel = false
		t.Cleanup(func() { mplsAccelNeedsKernel = true })
	}
	t.Cleanup(func() { r.f.configure(mplsBackendLinux, nil) })
	return r
}

// backend switches the device under test, and waits until d0 has it.
func (r *dpRig) backend(b string, ttl bool) {
	r.t.Helper()
	if mplsAvailable() {
		v := "0"
		if ttl {
			v = "1"
		}
		dpWrite("/proc/sys/net/mpls/ip_ttl_propagate", v)
	}
	if b == mplsBackendLinux {
		r.f.configure(b, nil)
		return
	}
	mode, xmode := map[string]string{mplsBackendTC: "tc", "xdp-native": "xdp-native", "xdp-generic": "xdp-generic", mplsBackendHybrid: "tc"}[b], "auto" // hybrid: tc on veth
	cfgB := b
	switch b {
	case "xdp-native":
		cfgB, xmode = mplsBackendXDP, "native"
	case "xdp-generic":
		cfgB, xmode = mplsBackendXDP, "generic"
	}
	r.f.configure(cfgB, &mplsAccelPlan{Ifaces: []mplsIfPlan{{Iface: "d0", Backend: cfgB, XDPMode: xmode}}, PropagateTTL: ttl, VRFPop: true, Entries: 131072})
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := r.f.Status(false)
		if len(st.Interfaces) == 1 && st.Interfaces[0].Mode == mode && len(st.Egress) > 0 {
			ok := false
			for _, e := range st.Egress {
				if e.Interface == "d1" {
					ok = true
				}
			}
			if ok {
				return
			}
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("backend %s not attached: %+v", b, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (r *dpRig) route(label uint32, nh string, dev string, out ...uint32) {
	r.t.Helper()
	if err := r.ldp.Replace(label, []lfibPath{{NextHop: netip.MustParseAddr(nh), Ifindex: r.idx[dev], Out: out}}); err != nil {
		r.t.Fatalf("label %d: %v", label, err)
	}
}

// ---------------------------------------------------------------- raw sockets

func htonsU(v uint16) uint16 { return v<<8 | v>>8 }

func openPacketSock(t testing.TB, idx int) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htonsU(syscall.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htonsU(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		syscall.Close(fd)
		t.Fatalf("bind %d: %v", idx, err)
	}
	tv := syscall.Timeval{Usec: 20000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return fd
}

// packetSock is a packet socket closed when the test ends.
func packetSock(t testing.TB, dev string, idx int) int {
	t.Helper()
	fd := openPacketSock(t, idx)
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

// capture collects what arrives on the sinks while send runs, ignoring ARP and
// IPv6 neighbour discovery.
func (r *dpRig) capture(send func()) []string {
	r.t.Helper()
	devs := []string{"s1", "s3"}
	fds := make([]int, len(devs))
	buf := make([]byte, 9000)
	for i, d := range devs {
		fds[i] = openPacketSock(r.t, r.idx[d])
		defer syscall.Close(fds[i])
		for { // drain
			if n, _, _ := syscall.Recvfrom(fds[i], buf, syscall.MSG_DONTWAIT); n <= 0 {
				break
			}
		}
	}
	send()
	time.Sleep(100 * time.Millisecond)
	var out []string
	for i, d := range devs {
		for {
			n, _, err := syscall.Recvfrom(fds[i], buf, syscall.MSG_DONTWAIT)
			if err != nil || n <= 0 {
				break
			}
			if n < 14 {
				continue
			}
			f := buf[:n]
			et := binary.BigEndian.Uint16(f[12:])
			// ARP, and IPv6 to multicast (neighbour discovery, MLD) the kernel sends itself
			if et == 0x0806 || et == 0x86dd && len(f) > 38 && f[38] == 0xff {
				continue
			}
			out = append(out, d+" "+hex.EncodeToString(f))
		}
	}
	sort.Strings(out)
	return out
}

func (r *dpRig) send(fd int, frame []byte) {
	if err := syscall.Sendto(fd, frame, 0, &syscall.SockaddrLinklayer{Ifindex: r.idx["g0"]}); err != nil {
		r.t.Fatalf("send: %v", err)
	}
}

// frame builds an MPLS frame addressed to d0.
func (r *dpRig) frame(stack []lse, payload []byte) []byte {
	f := mplsFrame(stack, payload)
	copy(f[0:6], r.mac["d0"])
	copy(f[6:12], r.mac["g0"])
	return f
}

// ---------------------------------------------------------------- equivalence

type dpCase struct {
	name  string
	frame []byte
}

func (r *dpRig) cases() []dpCase {
	pl := ipv4Packet("10.0.0.1", "10.88.1.2", 64, 64)
	pl6 := ipv6Packet("fd00::1", "fd88::10", 50, 64)
	vpn := ipv4Packet("10.0.0.1", "192.168.88.10", 33, 64)
	c := []dpCase{
		{"swap", r.frame([]lse{{100, 0, 64}}, pl)},
		{"swap tc 5", r.frame([]lse{{100, 5, 64}}, pl)},
		{"swap ttl 2", r.frame([]lse{{100, 0, 2}}, pl)},
		{"swap ttl 1", r.frame([]lse{{100, 0, 1}}, pl)},
		{"swap ttl 0", r.frame([]lse{{100, 0, 0}}, pl)},
		{"swap above a label", r.frame([]lse{{100, 3, 64}, {5000, 6, 99}}, pl)},
		{"swap above two labels", r.frame([]lse{{100, 0, 64}, {5000, 0, 64}, {6000, 0, 64}}, pl)},
		{"swap to two labels", r.frame([]lse{{101, 2, 64}}, pl)},
		{"swap to three labels above a label", r.frame([]lse{{104, 0, 64}, {5000, 0, 9}}, pl)},
		{"pop to IPv4", r.frame([]lse{{102, 0, 20}}, pl)},
		{"pop to IPv4 ttl 2", r.frame([]lse{{102, 0, 2}}, pl)},
		{"pop to IPv6", r.frame([]lse{{102, 0, 20}}, pl6)},
		{"pop above a label", r.frame([]lse{{102, 1, 20}, {5000, 0, 7}}, pl)},
		{"pop to a non-IP payload", r.frame([]lse{{102, 0, 20}}, []byte{0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21})},
		{"pop to a truncated IPv4 header", r.frame([]lse{{102, 0, 20}}, pl[:16])},
		{"VPN IPv4", r.frame([]lse{{1000, 0, 40}}, vpn)},
		{"VPN IPv6", r.frame([]lse{{1000, 0, 40}}, ipv6Packet("fd00::1", "fd88::10", 50, 64))},
		{"VPN to the router's VRF address", r.frame([]lse{{1000, 0, 40}}, ipv4Packet("10.0.0.1", "192.168.88.1", 64, 8))},
		{"VPN without a route", r.frame([]lse{{1000, 0, 40}}, ipv4Packet("10.0.0.1", "172.16.0.1", 64, 8))},
		{"no neighbour", r.frame([]lse{{103, 0, 64}}, pl)},
		{"unknown label", r.frame([]lse{{999, 0, 64}}, pl)},
		{"explicit null", r.frame([]lse{{0, 0, 64}}, pl)},
		{"router alert", r.frame([]lse{{1, 0, 64}, {100, 0, 64}}, pl)},
		{"truncated label", r.frame(nil, []byte{0, 0x06})},
		{"MTU: 1500 bytes out", r.frame([]lse{{100, 0, 64}}, ipv4Packet("10.0.0.1", "10.88.1.2", 64, 1500-4-20))},
		{"MTU: 1501 bytes out", r.frame([]lse{{100, 0, 64}}, ipv4Packet("10.0.0.1", "10.88.1.2", 64, 1500-4-20+1))},
		{"MTU: push to 1500", r.frame([]lse{{101, 0, 64}}, ipv4Packet("10.0.0.1", "10.88.1.2", 64, 1500-8-20))},
		{"MTU: push to 1501", r.frame([]lse{{101, 0, 64}}, ipv4Packet("10.0.0.1", "10.88.1.2", 64, 1500-8-20+1))},
	}
	c[len(c)-5].frame = c[len(c)-5].frame[:16] // only part of a label
	return c
}

// tcMasked clears the traffic class of every label: the kernel's MPLS code sets
// it to 0 when it swaps, the fast path keeps it.
func tcMasked(capture []string) []string {
	out := make([]string, len(capture))
	for i, c := range capture {
		dev, h, _ := strings.Cut(c, " ")
		f, _ := hex.DecodeString(h)
		if len(f) >= 14 && binary.BigEndian.Uint16(f[12:]) == 0x8847 {
			for off := 14; off+4 <= len(f); off += 4 {
				f[off+2] &^= 0x0e
				if f[off+2]&1 != 0 {
					break
				}
			}
		}
		out[i] = dev + " " + hex.EncodeToString(f)
	}
	return out
}

func TestMPLSDataplaneEquivalence(t *testing.T) {
	r := newDPRig(t, 1, true)
	r.route(100, "10.88.1.2", "d1", 200)
	r.route(101, "10.88.1.2", "d1", 201, 202)
	r.route(102, "10.88.1.2", "d1")
	r.route(103, "10.88.1.3", "d1", 203) // nobody answers ARP for it
	r.route(104, "10.88.1.2", "d1", 204, 205, 206)
	if err := r.f.popToVRF(1000, r.idx["dpv"], 0, "dpv", true); err != nil {
		t.Fatal(err)
	}
	fd := packetSock(t, "g0", r.idx["g0"])
	cases := r.cases()
	results := map[string]map[string][]string{}
	for _, ttl := range []bool{true, false} {
		for _, b := range []string{mplsBackendLinux, mplsBackendTC, "xdp-generic", "xdp-native", mplsBackendHybrid} {
			r.backend(b, ttl)
			key := fmt.Sprintf("%s ttl=%v", b, ttl)
			results[key] = map[string][]string{}
			for _, c := range cases {
				results[key][c.name] = r.capture(func() { r.send(fd, c.frame) })
			}
		}
	}
	tcDiffs := 0
	for _, ttl := range []bool{true, false} {
		ref := results[fmt.Sprintf("linux ttl=%v", ttl)]
		for _, b := range []string{mplsBackendTC, "xdp-generic", "xdp-native", mplsBackendHybrid} {
			got := results[fmt.Sprintf("%s ttl=%v", b, ttl)]
			for _, c := range cases {
				want, have := ref[c.name], got[c.name]
				if strings.Join(want, "\n") == strings.Join(have, "\n") {
					continue
				}
				if strings.Join(tcMasked(want), "\n") == strings.Join(tcMasked(have), "\n") {
					tcDiffs++
					t.Logf("%s ttl=%v %s: same except the traffic class (kernel %v, fast path %v)", b, ttl, c.name, want, have)
					continue
				}
				t.Errorf("%s ttl=%v %s:\n kernel    %v\n fast path %v", b, ttl, c.name, want, have)
			}
		}
		// the kernel forwards what it should, so the comparison means something
		for _, name := range []string{"swap", "pop to IPv4", "pop to IPv6", "VPN IPv4", "VPN IPv6", "MTU: 1500 bytes out"} {
			if len(ref[name]) != 1 {
				t.Errorf("ttl=%v %s: the kernel delivered %d frames", ttl, name, len(ref[name]))
			}
		}
		for _, name := range []string{"swap ttl 1", "unknown label", "MTU: 1501 bytes out", "no neighbour"} {
			if len(ref[name]) != 0 {
				t.Errorf("ttl=%v %s: the kernel delivered %v", ttl, name, ref[name])
			}
		}
	}
	t.Logf("%d cases differ only in the traffic class", tcDiffs)
	for _, b := range []string{mplsBackendTC, "xdp-native"} {
		r.backend(b, true)
		st := r.f.Status(false)
		t.Logf("%s: accelerated %d, handed to the kernel %d, errors %d", b, st.Accelerated, st.Punted, st.Errors)
	}
}

// A withdrawn label is never forwarded by the fast path, and a label changed
// under traffic is forwarded with the old or the new entry, never anything else.
func TestMPLSDataplaneUpdates(t *testing.T) {
	r := newDPRig(t, 1, true)
	fd := packetSock(t, "g0", r.idx["g0"])
	for _, b := range []string{mplsBackendTC, "xdp-native", "xdp-generic"} {
		t.Run(b, func(t *testing.T) {
			r.t = t
			r.backend(b, true)
			r.route(100, "10.88.1.2", "d1", 200)
			sink := packetSock(t, "s1", r.idx["s1"])
			var seq atomic.Uint32
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { // the sender: a sequence number in every frame
				defer wg.Done()
				pl := ipv4Packet("10.0.0.1", "10.88.1.2", 64, 16)
				for {
					select {
					case <-stop:
						return
					default:
					}
					n := seq.Add(1)
					binary.BigEndian.PutUint32(pl[20:], n)
					r.send(fd, r.frame([]lse{{100, 0, 64}}, pl))
				}
			}()
			type got struct {
				label uint32
				seq   uint32
			}
			var mu sync.Mutex
			var frames []got
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, 2048)
				for {
					select {
					case <-stop:
						return
					default:
					}
					n, _, err := syscall.Recvfrom(sink, buf, 0)
					if err != nil || n < 14+4+20+4 || binary.BigEndian.Uint16(buf[12:]) != 0x8847 {
						continue
					}
					mu.Lock()
					frames = append(frames, got{binary.BigEndian.Uint32(buf[14:]) >> 12, binary.BigEndian.Uint32(buf[14+4+20:])})
					mu.Unlock()
				}
			}()
			// rapid updates: the label alternates between two outgoing labels
			start := time.Now()
			for i := range 2000 {
				r.route(100, "10.88.1.2", "d1", []uint32{200, 300}[i%2])
			}
			upd := time.Since(start)
			r.route(100, "10.88.1.2", "d1", 400)
			time.Sleep(50 * time.Millisecond)
			if err := r.ldp.Delete(100); err != nil {
				t.Fatal(err)
			}
			gone := seq.Load()
			time.Sleep(200 * time.Millisecond)
			close(stop)
			wg.Wait()
			late, bad := 0, 0
			for _, f := range frames {
				if f.label != 200 && f.label != 300 && f.label != 400 {
					bad++
				}
				if f.seq > gone+256 { // a veth ring may still hold some sent before the delete
					late++
				}
			}
			st := r.f.Status(false)
			t.Logf("%s: %d frames forwarded during 2000 updates in %v (%.1f µs each); %d accelerated", b, len(frames), upd,
				float64(upd.Microseconds())/2000, st.Accelerated)
			if bad > 0 || late > 0 || len(frames) == 0 || st.Accelerated == 0 {
				t.Errorf("%d frames with a label never configured, %d forwarded after the withdrawal, %d in all", bad, late, len(frames))
			}
		})
	}
}

// A device that goes down or is replaced must not be used through a stale entry,
// and a fast path left behind by a crash is removed at the next start.
func TestMPLSDataplaneFailures(t *testing.T) {
	r := newDPRig(t, 1, true)
	fd := packetSock(t, "g0", r.idx["g0"])
	pl := ipv4Packet("10.0.0.1", "10.88.1.2", 64, 16)
	for _, b := range []string{mplsBackendTC, "xdp-native"} {
		r.backend(b, true)
		r.route(100, "10.88.1.2", "d1", 200)
		if got := r.capture(func() { r.send(fd, r.frame([]lse{{100, 0, 64}}, pl)) }); len(got) != 1 {
			t.Fatalf("%s: %d frames before the failure: %v", b, len(got), got)
		}
		before := r.f.Status(false).Accelerated
		dpSh(t, "ip link set d1 down")
		time.Sleep(400 * time.Millisecond)
		dpSh(t, "ip link set s1 down; ip link set s1 up")
		r.send(fd, r.frame([]lse{{100, 0, 64}}, pl))
		time.Sleep(50 * time.Millisecond)
		if a := r.f.Status(false).Accelerated; a != before {
			t.Errorf("%s: %d packets accelerated to a device that is down", b, a-before)
		}
		dpSh(t, "ip link set d1 up", "ip addr replace 10.88.1.1/24 dev d1", "ip neigh replace 10.88.1.2 lladdr 02:00:00:00:88:02 dev d1 nud permanent")
		time.Sleep(400 * time.Millisecond)
		// the kernel removed its route with the device's address: LDP would
		// install it again, as here
		r.route(100, "10.88.1.2", "d1", 200)
		if got := r.capture(func() { r.send(fd, r.frame([]lse{{100, 0, 64}}, pl)) }); len(got) != 1 {
			t.Errorf("%s: %d frames after the link returned: %v", b, len(got), got)
		}
	}
	// a crash: the runtime is dropped without detaching
	r.backend("xdp-native", true)
	r.f.mu.Lock()
	r.f.accel = nil // its programs stay attached, as after a crash
	r.f.mu.Unlock()
	if id, _, _ := xdpAttached(r.idx["d0"]); id == 0 {
		t.Fatal("nothing attached")
	}
	mplsAccelCleanup(nil)
	if id, _, _ := xdpAttached(r.idx["d0"]); id != 0 {
		t.Error("the program a crashed run left is still attached")
	}
	r.backend(mplsBackendTC, true)
	r.f.mu.Lock()
	r.f.accel = nil
	r.f.mu.Unlock()
	mplsAccelCleanup(nil)
	if out, _ := exec.Command("tc", "filter", "show", "dev", "d0", "ingress").CombinedOutput(); bytes.Contains(out, []byte("bgpr_mpls")) {
		t.Errorf("tc filter left: %s", out)
	}
}

// setGRO switches generic receive offload with the ethtool ioctl, so that the
// rig needs no ethtool binary (the router image has none), and reads it back.
func setGRO(dev string, on bool) error {
	const siocEthtool, ethtoolGGRO, ethtoolSGRO = 0x8946, 0x2b, 0x2c
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	call := func(cmd, data uint32) (uint32, error) {
		val := [2]uint32{cmd, data}
		var ifr [40]byte
		copy(ifr[:15], dev)
		*(*unsafe.Pointer)(unsafe.Pointer(&ifr[16])) = unsafe.Pointer(&val)
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocEthtool, uintptr(unsafe.Pointer(&ifr)))
		if e != 0 {
			return 0, e
		}
		return val[1], nil
	}
	want := uint32(0)
	if on {
		want = 1
	}
	if _, err := call(ethtoolSGRO, want); err != nil {
		return err
	}
	got, err := call(ethtoolGGRO, 0)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("GRO is %d after setting %d", got, want)
	}
	return nil
}
