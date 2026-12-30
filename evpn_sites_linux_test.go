//go:build linux

package main

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestEVPNSitesKernel: two fabrics with the same VNI number in a real kernel. What a VTEP
// sends arrives on the device of its fabric, one that is in neither is not heard, and what
// goes to the other fabric has the real number. Needs root, iproute2 and nftables.
func TestEVPNSitesKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nftables")
	}
	run := func(cmd string) string {
		f := strings.Fields(cmd)
		out, err := exec.Command(f[0], f[1:]...).CombinedOutput()
		if err != nil && len(out) == 0 {
			return err.Error()
		}
		return string(out)
	}
	if out := run("ip link add gwsbr type bridge"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del gwsbr")
	defer run("ip link del gwshome")
	defer run("ip link del vxlan79s")
	defer run("ip link del gws0")
	defer run("ip link del gwu0")
	for _, c := range []string{"ip link add gwu0 type veth peer name gwu1", "ip addr add 192.0.2.1/24 dev gwu0", "ip link set gwu0 up", "ip link set gwu1 up",
		"ip neigh add 192.0.2.2 lladdr 02:00:00:00:09:02 dev gwu0", "ip neigh add 192.0.2.3 lladdr 02:00:00:00:09:03 dev gwu0",
		"ip link set gwsbr up alias " + l2vpnAlias, "ip link add gws0 type veth peer name gws1",
		"ip link set gws0 master gwsbr", "ip link set gws0 up", "ip link set gws1 up"} {
		if out := run(c); out != "" {
			t.Fatalf("%s: %s", c, out)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dp, err := newEVPNDataplane()
	must(err)
	d := dp.(*linuxEVPNDataplane)
	fdp, err := d.FarDataplane()
	must(err)
	f := fdp.(*linuxFarDataplane)
	us, near, other, nobody := ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"), ip("192.0.2.4")
	home := &evpnVNI{vni: 79, bridge: "gwsbr", vxlan: "gwshome"}
	far := &evpnVNI{vni: 79, dev: 0xffffff, bridge: "gwsbr", vxlan: farDevice(79)}
	_, err = d.JoinBridge(home, us)
	must(err)
	_, err = f.JoinBridge(far, us)
	must(err)
	must(d.AddFlood(home, near))
	must(f.AddFlood(far, other))
	must(d.OpenVNI(home, true))
	must(f.OpenVNI(far, true))
	must(f.SetSources([]farSources{{VNI: 79, Dev: 0xffffff, Home: []netip.Addr{near}, Far: []netip.Addr{other}}}, false))
	defer func() { must(f.SetSources(nil, false)) }()

	sock := func(name string) int {
		idx, err := ifIndex(name)
		must(err)
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
		must(err)
		must(syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}))
		must(syscall.SetNonblock(fd, true))
		return fd
	}
	host, hs, fs, wire := sock("gws1"), sock("gwshome"), sock(far.vxlan), sock("gwu1") // not on loopback: VXLAN does not encapsulate for local addresses
	for _, fd := range []int{host, hs, fs, wire} {
		defer syscall.Close(fd)
	}
	n := byte(0)
	frame := func(src byte) []byte {
		n++
		return append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 7, src, 0x88, 0xb5, n}, make([]byte, 60)...)
	}
	// hears: the socket gets the frame, at the offset where it begins; b is what came
	hears := func(fd, at int, want func(b []byte) bool) bool {
		b := make([]byte, 2048)
		for range 60 {
			c, _, err := syscall.Recvfrom(fd, b, 0)
			if err != nil {
				time.Sleep(time.Millisecond)
				continue
			}
			if c > at+14 && b[at+10] == 7 && b[at+14] == n && want(b) {
				return true
			}
		}
		return false
	}
	any := func([]byte) bool { return true }
	uplink, err := net.InterfaceByName("gwu0")
	must(err)
	// from sends a frame of a VTEP, with a valid UDP checksum: rewriting the number breaks it
	from := func(vtep netip.Addr) {
		pay := append([]byte{8, 0, 0, 0, 0, 0, 79, 0}, frame(vtep.As4()[3])...)
		sum := func(b []byte, c uint32) uint16 {
			for i := 0; i < len(b); i += 2 {
				c += uint32(b[i]) << 8
				if i+1 < len(b) {
					c += uint32(b[i+1])
				}
			}
			for c > 0xffff {
				c = c>>16 + c&0xffff
			}
			return ^uint16(c)
		}
		l := 8 + len(pay)
		udp := append([]byte{0x30, 0x39, vxlanPort >> 8, vxlanPort & 0xff, byte(l >> 8), byte(l), 0, 0}, pay...)
		addrs := append(vtep.AsSlice(), us.AsSlice()...)
		ck := sum(append(slices.Clone(addrs), udp...), uint32(17+l))
		udp[6], udp[7] = byte(ck>>8), byte(ck)
		head := append([]byte{0x45, 0, byte((20 + l) >> 8), byte(20 + l), 0, 0, 0, 0, 64, 17, 0, 0}, addrs...)
		ck = sum(head, 0)
		head[10], head[11] = byte(ck>>8), byte(ck)
		_, err := syscall.Write(wire, slices.Concat(uplink.HardwareAddr, []byte{2, 0, 0, 0, 9, vtep.As4()[3], 8, 0}, head, udp))
		must(err)
	}
	for _, x := range []struct {
		vtep netip.Addr
		a, b bool
	}{{near, true, false}, {other, false, true}, {nobody, false, false}} {
		from(x.vtep)
		// the bridge sends what came from one fabric to the other: only look at what came in
		if got := hears(host, 0, any); got != (x.a || x.b) {
			t.Errorf("from %s: the host hears it: %v\n%s", x.vtep, got, run("nft list ruleset"))
		}
		fdb := run("bridge fdb show br gwsbr")
		mac := "02:00:00:00:07:0" + string('0'+x.vtep.As4()[3])
		if a, b := strings.Contains(fdb, mac+" dev gwshome"), strings.Contains(fdb, mac+" dev "+far.vxlan); a && !x.a || b && !x.b {
			t.Errorf("from %s: learned on the wrong side:\n%s", x.vtep, fdb)
		}
	}
	// which device: seen by its socket before anything is bridged back
	from(other)
	if !hears(fs, 0, any) {
		t.Error("what the other fabric sends is not on its device")
	}
	from(near)
	if !hears(hs, 0, any) {
		t.Error("what our fabric sends is not on its device")
	}

	// a host's broadcast goes to both, with the real number: Ethernet, IPv4, UDP, VXLAN
	to := func(vtep netip.Addr) func([]byte) bool {
		return func(b []byte) bool {
			v := b[42:50]
			return netip.AddrFrom4([4]byte(b[30:34])) == vtep && uint32(v[4])<<16|uint32(v[5])<<8|uint32(v[6]) == 79
		}
	}
	for _, vtep := range []netip.Addr{near, other} {
		_, err := syscall.Write(host, frame(9))
		must(err)
		if !hears(wire, 50, to(vtep)) {
			t.Errorf("no broadcast with VNI 79 to %s\n%s", vtep, run("bridge -d fdb show dev "+far.vxlan))
		}
	}
	// and a known address too
	mac := net.HardwareAddr{2, 0, 0, 0, 7, 0x77}
	must(f.AddRemoteMAC(far, mac, other))
	b := frame(9)
	copy(b, mac)
	_, err = syscall.Write(host, b)
	must(err)
	if !hears(wire, 50, to(other)) {
		t.Error("no unicast with VNI 79 to the other fabric")
	}
	must(f.DelRemoteMAC(far, mac, other))
	must(f.DelFlood(far, other))
	if out := run("bridge fdb show dev " + far.vxlan + " self"); strings.Contains(out, "dst "+other.String()) {
		t.Errorf("left behind: %s", out)
	}

	// the next daemon
	dp, err = newEVPNDataplane()
	must(err)
	sweepFar(dp.(*linuxEVPNDataplane))
	if _, err := ifIndex(far.vxlan); err == nil {
		t.Error("the device of an earlier run is still there")
	}
	if out := run("nft list tables"); strings.Contains(out, farNFTTable) {
		t.Errorf("its rules too: %s", out)
	}
}
