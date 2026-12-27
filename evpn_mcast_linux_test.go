//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Selective multicast in the kernel, with frames: which VTEPs get a group, on the wire of the
// underlay, in every state of the dataplane. Needs root and iproute2:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src golang:1.24 sh -c \
//	  'apt-get -qq update && apt-get -qq install iproute2 && go test -count=1 -run TestEVPNMcastKernel -v .'
func TestEVPNMcastKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	for _, p := range []string{"ip", "tc", "bridge"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs " + p)
		}
	}
	run := func(cmd string) string {
		f := strings.Fields(cmd)
		out, _ := exec.Command(f[0], f[1:]...).CombinedOutput()
		return string(out)
	}
	if out := run("ip link add mcu0 type veth peer name mcu1"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del mcu0")
	for _, d := range []string{"mch", "mcs"} { // a host's port and a segment's
		run("ip link add " + d + "0 type veth peer name " + d + "1")
		defer run("ip link del " + d + "0")
	}
	defer run("ip link del mcbr")
	defer run("ip link del mcvx")
	for _, c := range []string{"ip addr add 192.0.2.1/24 dev mcu0", "ip link set mcu0 up", "ip link set mcu1 up",
		"ip link add mcbr type bridge", "ip link set mcbr up", "ip link add mcvx type vxlan id 78 local 192.0.2.1 dstport 4789 nolearning",
		"ip link set mcvx master mcbr", "ip link set mcvx up", "ip link set mch0 master mcbr", "ip link set mcs0 master mcbr", "ip link set mch0 up", "ip link set mch1 up",
		"ip link set mcs0 up", "ip link set mcs1 up"} {
		if out := run(c); out != "" {
			t.Fatalf("%s: %s", c, out)
		}
	}
	for i := 2; i <= 4; i++ {
		run(fmt.Sprintf("ip neigh replace 192.0.2.%d lladdr 02:00:00:00:02:%02d dev mcu0 nud permanent", i, i))
		run(fmt.Sprintf("bridge fdb append 00:00:00:00:00:00 dev mcvx dst 192.0.2.%d", i))
	}
	open := func(dev string) (int, int) {
		idx, err := ifIndex(dev)
		if err != nil {
			t.Fatal(err)
		}
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
			t.Fatal(err)
		}
		tv := syscall.NsecToTimeval(int64(100 * time.Millisecond))
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		return fd, idx
	}
	host, hidx := open("mch1")
	wire, _ := open("mcu1")
	seg, _ := open("mcs1")
	defer syscall.Close(host)
	defer syscall.Close(wire)
	defer syscall.Close(seg)
	token := uint32(0)
	// send returns the VTEPs that got the frame ("2 3 4"), and "s" for the segment's port
	send := func(f []byte) string {
		t.Helper()
		token++
		f = binary.BigEndian.AppendUint32(slices.Clone(f), 0xfeed0000+token)
		mark := string(f[len(f)-4:])
		if err := syscall.Sendto(host, f, 0, &syscall.SockaddrLinklayer{Ifindex: hidx, Halen: 6}); err != nil {
			t.Fatal(err)
		}
		var got []string
		buf := make([]byte, 4096)
		for {
			n, _, err := syscall.Recvfrom(wire, buf, 0)
			if err != nil {
				break
			}
			if n > 50 && strings.HasSuffix(string(buf[:n]), mark) {
				got = append(got, fmt.Sprint(buf[33]))
			}
		}
		for {
			n, _, err := syscall.Recvfrom(seg, buf, 0)
			if err != nil {
				break
			}
			if strings.HasSuffix(string(buf[:n]), mark) {
				got = append(got, "s")
			}
		}
		slices.Sort(got)
		return strings.Join(got, " ")
	}
	data := func(src, dst string) []byte {
		s, d := ip(src), ip(dst)
		if d.Is4() {
			g := d.As4()
			b := []byte{1, 0, 0x5e, g[1] & 127, g[2], g[3], 2, 0, 0, 0, 0, 9, 8, 0}
			h := make([]byte, 20)
			h[0], h[3], h[8], h[9] = 0x45, 24+4, 8, 17
			copy(h[12:], s.AsSlice())
			copy(h[16:], d.AsSlice())
			binary.BigEndian.PutUint16(h[10:], ipChecksum(h))
			return append(append(b, h...), 0, 0, 0, 0)
		}
		g := d.As16()
		b := []byte{0x33, 0x33, g[12], g[13], g[14], g[15], 2, 0, 0, 0, 0, 9, 0x86, 0xdd}
		h := make([]byte, 40)
		h[0], h[5], h[6], h[7] = 0x60, 8, 59, 8
		copy(h[8:], s.AsSlice())
		copy(h[24:], d.AsSlice())
		return append(append(b, h...), 0, 0, 0, 0)
	}
	dp, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	d := dp.(*linuxEVPNDataplane)
	v2, v3, v4 := ip("192.0.2.2"), ip("192.0.2.3"), ip("192.0.2.4")
	base := mcState{mcDev: mcDev{VNI: 78, Bridge: "mcbr", VXLAN: "mcvx", Ports: []string{"mch0", "mcs0"}}, On: true}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const a, b, c, x6, ll = "239.1.1.1", "239.1.1.2", "239.1.1.3", "ff0e::1", "224.0.0.5"
	s1, s2 := "198.51.100.1", "198.51.100.2"
	expect := func(when, src, dst, want string) {
		t.Helper()
		if got := send(data(src, dst)); got != want {
			t.Errorf("%s: (%s,%s) goes to %q, want %q\n%s", when, src, dst, got, want, run("bridge -d mdb show dev mcvx"))
		}
	}
	// nothing of ours is touched where the feature never was
	must(d.McApply(mcState{mcDev: base.mcDev}))
	expect("before", s1, a, "2 3 4 s")
	st := base
	st.Joined = map[string][]mcKey{"mcs0": nil}
	must(d.McApply(st))
	expect("learning", s1, a, "2 3 4 s")

	st.Snoop, st.Selective, st.Quiet = true, true, [2]bool{true, true}
	st.Joined = map[string][]mcKey{"mcs0": {{Grp: ip(a)}, {Grp: ip(b), Src: ip(s1)}}}
	st.Entries = map[mcKey][]netip.Addr{{Grp: ip(a)}: {v2, v3}, {Grp: ip(a), Src: ip(s2)}: {v3}, {Grp: ip(b), Src: ip(s1)}: {v4}, {Grp: ip(x6)}: {v2}, {Grp: ip(a), Src: ip("198.51.100.3")}: nil}
	must(d.McLease(time.Now().Add(time.Minute)))
	err = d.McApply(st)
	if err != nil && strings.Contains(err.Error(), "Linux 6.4") {
		expect("old kernel", s1, a, "2 3 4 s")
		t.Skip(err)
	}
	must(err)
	must(d.McLease(time.Now().Add(time.Minute)))
	wait := time.Now()
	for send(data(s1, c)) != "" { // the bridge snoops some seconds after it became the querier
		if time.Since(wait) > 30*time.Second {
			t.Fatal("a group nobody wants is still flooded\n" + run("ip -d link show mcbr") + run("tc -s filter show dev mcvx egress"))
		}
	}
	t.Logf("snooping after %v", time.Since(wait))
	expect("selective", s1, a, "2 3 s")
	expect("selective", s2, a, "3 s")
	expect("excluded everywhere", "198.51.100.3", a, "s")
	expect("one source", s1, b, "4 s")
	expect("another source", s2, b, "")
	expect("ipv6", "2001:db8::1", x6, "2")
	expect("ipv6, nobody", "2001:db8::1", "ff0e::2", "")
	expect("link-local", s1, ll, "2 3 4 s")
	expect("link-local", "fe80::1", "ff02::5", "2 3 4 s")

	// lists of several receivers come and go: that group may be flooded, the others not
	_, _, before := d.McCounters(78)
	full, less := st.Entries, map[mcKey][]netip.Addr{{Grp: ip(a)}: {v2, v3}}
	stop, stopped := make(chan struct{}), make(chan int)
	go func() {
		f, n := data(s1, a), 0
		for {
			select {
			case <-stop:
				stopped <- n
				return
			default:
				if syscall.Sendto(host, f, 0, &syscall.SockaddrLinklayer{Ifindex: hidx, Halen: 6}) == nil {
					n++
				}
			}
		}
	}()
	many := maps.Clone(full)
	many[mcKey{Grp: ip(c)}] = []netip.Addr{v2, v3, v4}
	for range 100 {
		st.Entries = many
		must(d.McApply(st))
		st.Entries = less
		must(d.McApply(st))
	}
	close(stop)
	sentA := <-stopped
	if _, _, after := d.McCounters(78); after != before || sentA < 100 {
		t.Errorf("%d of %d frames of a group were flooded while the lists of another changed", after-before, sentA)
	}
	st.Entries = many
	must(d.McApply(st))
	for _, fd := range []int{wire, seg} { // what is left of it
		for buf := make([]byte, 4096); ; {
			if _, _, err := syscall.Recvfrom(fd, buf, 0); err != nil {
				break
			}
		}
	}
	expect("after many changes", s1, a, "2 3 s")
	expect("after many changes", s1, c, "2 3 4")

	// a VTEP that takes everything
	st.Rest, st.Quiet = [2][]netip.Addr{{v4}, nil}, [2]bool{false, true}
	st.Entries = map[mcKey][]netip.Addr{{Grp: ip(a)}: {v2, v4}}
	must(d.McApply(st))
	expect("one takes all", s1, c, "4")
	expect("one takes all", s1, a, "2 4 s")
	expect("one takes all", "2001:db8::1", x6, "")
	st.All = []string{"mcs0"}
	must(d.McApply(st))
	expect("a router on the segment", s1, c, "4 s")
	st.All = nil
	must(d.McApply(st))

	// the lists are right after an error too, and after another process
	d.mc.vnis[78].mdb = nil
	must(d.McApply(st))
	expect("read again", s1, a, "2 4 s")

	must(d.McLease(time.Now().Add(-time.Second)))
	expect("lease over", s1, a, "2 3 4 s")
	expect("lease over", s1, c, "2 3 4 s")
	must(d.McLease(time.Now().Add(time.Minute)))
	expect("lease back", s1, c, "4")
	sent, dropped, flooded := d.McCounters(78)
	if sent == 0 || dropped == 0 || flooded < 2 {
		t.Errorf("counters %d %d %d", sent, dropped, flooded)
	}
	d.McStop() // as when the process ends
	time.Sleep(200 * time.Millisecond)
	expect("process gone", s1, a, "2 3 4 s")
	expect("process gone", s1, c, "2 3 4 s")

	dp, _ = newEVPNDataplane()
	d = dp.(*linuxEVPNDataplane)
	defer d.McStop()
	st.Snoop, st.Selective, st.Entries, st.Rest = false, false, nil, [2][]netip.Addr{}
	must(d.McApply(st))
	expect("learning again", s1, a, "2 3 4 s")
	d2, _ := newEVPNDataplane()
	must(d2.(*linuxEVPNDataplane).McApply(mcState{mcDev: base.mcDev}))
	if out := run("tc filter show dev mcvx egress") + run("tc filter show dev mcs0 egress"); strings.Contains(out, mcProgName) {
		t.Errorf("the classifier is left: %s", out)
	}
	if out := run("bridge mdb show dev mcvx"); strings.Contains(out, "dst") {
		t.Errorf("entries are left: %s", out)
	}
	if out := run("ip -d link show mcbr"); !strings.Contains(out, "mcast_querier 0") || !strings.Contains(out, "mcast_igmp_version 2") {
		t.Errorf("settings are left: %s", out)
	}
	expect("off", s1, a, "2 3 4 s")
	// without the feature, but with a segment: its port gets every group
	router := func() string { return run("bridge -d link show dev mcs0") }
	for _, segs := range [][]string{{"mcs0"}, nil} {
		must(d2.(*linuxEVPNDataplane).McApply(mcState{mcDev: base.mcDev, Segs: segs}))
		want := map[bool]string{true: "mcast_router 2", false: "mcast_router 1"}[segs != nil]
		if out := router(); !strings.Contains(out, want) {
			t.Errorf("segments %v: no %q in %s", segs, want, out)
		}
	}
}
