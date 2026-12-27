//go:build linux

package main

import (
	"encoding/binary"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestEVPNMHKernel runs the Ethernet segment dataplane against a real kernel: the
// verifier takes the filter, next hop groups and their FDB entries exist, and nothing
// is left behind. Needs root, iproute2 and nftables:
//
//	docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 sh -c \
//	  'apt-get -qq update; apt-get -qq install -y iproute2 nftables; go test -count=1 -run EVPNMHKernel -v .'
func TestEVPNMHKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	for _, p := range []string{"ip", "tc", "bridge", "nft"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs " + p)
		}
	}
	run := func(cmd string) string {
		f := strings.Fields(cmd)
		out, _ := exec.Command(f[0], f[1:]...).CombinedOutput()
		return string(out)
	}
	if out := run("ip link add mhk0 type veth peer name mhk1"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del mhk0")
	for _, c := range []string{"ip link add mhbr type bridge", "ip link add mhvx type vxlan id 77 local 127.0.0.1 dstport 4790 nolearning",
		"ip link set mhvx master mhbr", "ip link set mhk0 master mhbr", "ip link set mhk0 up", "ip link set mhk1 up", "ip link set mhvx up", "ip link set mhbr up"} {
		if out := run(c); out != "" {
			t.Fatalf("%s: %s", c, out)
		}
	}
	defer run("ip link del mhbr")
	defer run("ip link del mhvx")
	dp, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	d := dp.(*linuxEVPNDataplane)
	v := &evpnVNI{vni: 77, bridge: "mhbr", vxlan: "mhvx", ports: []string{"mhk0"}}
	v.vxIdx, _ = ifIndex("mhvx")
	v.brIdx, _ = ifIndex("mhbr")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	wantCmd := func(cmd string, has bool, parts ...string) {
		t.Helper()
		out := run(cmd)
		for _, p := range parts {
			if strings.Contains(out, p) != has {
				t.Errorf("%s: %q present %v, want %v\n%s", cmd, p, !has, has, out)
			}
		}
	}
	must(d.StartMH(v.ports))
	must(d.SetLearning(v, false))
	wantCmd("bridge -d link show dev mhvx", true, "learning off")
	must(d.SetLearning(v, true))
	wantCmd("bridge -d link show dev mhvx", true, "learning on")

	a, b := ip("10.0.0.1"), ip("10.0.0.2")
	peers := map[netip.Addr]uint32{a: 0x5e01, b: 0x5e02}
	must(d.SetFilter([]mhFilterPort{{"mhk0", "mhvx", false, []uint32{0x5e01, 0x5e02}, time.Time{}}}, peers))
	must(d.SetFilter([]mhFilterPort{{"mhk0", "mhvx", true, []uint32{0x5e02}, time.Time{}}}, peers))
	wantCmd("tc filter show dev mhk0 egress", true, "bgpr_evpn_mh", "pref 7", "direct-action")
	wantCmd("nft list table ip bgprouter_evpnmh", true, "10.0.0.2 : 0x00005e02", "udp dport 4789")
	idx, _ := ifIndex("mhk0")
	val := d.portValue(idx)
	if val == nil || val[mhPortDF] != 1 || binary.NativeEndian.Uint32(val) != uint32(v.vxIdx) {
		t.Errorf("port value %x", val)
	}

	must(d.SetFilter([]mhFilterPort{{"mhk0", "mhvx", true, []uint32{0x5e02}, time.Now().Add(time.Hour)}}, peers))
	if left := int64(binary.NativeEndian.Uint64(d.portValue(idx)[mhPortMute:])) - monotonicNS(); left < int64(59*time.Minute) || left > int64(time.Hour) {
		t.Errorf("muted for %v, want an hour", time.Duration(left))
	}
	must(d.SetFilter([]mhFilterPort{{"mhk0", "mhvx", true, []uint32{0x5e02}, time.Time{}}}, peers))

	m1, m2 := hwaddr("02:00:00:00:00:01"), hwaddr("02:00:00:00:00:02")
	must(d.SetGroup(mhGroupBase+1, []netip.Addr{a, b}))
	must(d.AddRemoteMAC(v, m1, a))
	must(d.DelRemoteMAC(v, m1, a)) // the kernel does not replace one kind with the other
	must(d.AddGroupMAC(v, m1, mhGroupBase+1))
	wantCmd("bridge fdb show dev mhvx", true, "02:00:00:00:00:01 nhid 1577058305 self", "02:00:00:00:00:01 extern_learn master mhbr")
	must(d.SetGroup(mhGroupBase+1, []netip.Addr{b}))
	if out := run("ip nexthop show"); strings.Count(out, "fdb") != 2 || strings.Contains(out, "10.0.0.1") {
		t.Errorf("next hops after a VTEP left:\n%s", out)
	}
	must(d.AddSegmentMAC(v, "mhk0", m2))
	macs, err := d.LocalFDB(v)
	must(err)
	// more than once: the kernel adds it for each VLAN of the port too. And the peer's own
	found := false
	for _, l := range macs {
		if l.MAC.String() == m2.String() {
			found = l.Ext && l.Port == "mhk0"
		} else if l.Ext {
			t.Errorf("not written: %+v", l)
		}
	}
	if !found {
		t.Errorf("local table %+v", macs)
	}
	must(d.SetKnown("mhk0", m2, true))
	must(d.SetKnown("mhk0", m2, false))
	must(d.DelSegmentMAC(v, "mhk0", m2))
	// entries of other VTEPs that are not in the bridge any more are reported, others not
	lost := func() (out []string) {
		macs, err := d.LocalFDB(v)
		must(err)
		for _, l := range macs {
			if l.Gone {
				out = append(out, l.MAC.String())
			}
		}
		return out
	}
	m3 := hwaddr("02:00:00:00:00:03")
	must(d.AddRemoteMAC(v, m3, a))
	v.fdb = map[string]evpnFDB{m1.String(): {kind: fdbGroup}, m3.String(): {kind: fdbVTEP, vtep: a}}
	if l := lost(); len(l) != 0 {
		t.Errorf("lost %v", l)
	}
	must(d.DelRemoteMAC(v, m3, a))
	if l := lost(); len(l) != 1 || l[0] != m3.String() {
		t.Errorf("lost %v, not %s", l, m3)
	}
	v.fdb = nil
	must(d.DelGroupMAC(v, m1))
	wantCmd("bridge fdb show", false, m1.String(), m2.String())

	// a run that ended without cleaning up
	must(d.AddGroupMAC(v, m1, mhGroupBase+1))
	d2, err := newEVPNDataplane()
	must(err)
	must(d2.(*linuxEVPNDataplane).StartMH(v.ports))
	wantCmd("ip nexthop show", false, "fdb")
	wantCmd("tc filter show dev mhk0 egress", false, "bgpr_evpn_mh")
	wantCmd("nft list tables", false, "bgprouter_evpnmh")
	must(d2.(*linuxEVPNDataplane).SetFilter([]mhFilterPort{{"mhk0", "mhvx", true, []uint32{0x5e02}, time.Time{}}}, peers))
	d2.(*linuxEVPNDataplane).StopMH()
	wantCmd("tc filter show dev mhk0 egress", false, "bgpr_evpn_mh")
	wantCmd("nft list tables", false, "bgprouter_evpnmh")
}

// The bridge goes when EVPN moves to VPP, but only one that EVPN created and that holds
// no other port. Needs root, as above.
func TestEVPNMHKernelReleaseBridge(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Skipf("ip %v: %s", args, out)
		}
	}
	dp, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	d := dp.(*linuxEVPNDataplane)
	run("link", "add", "rbp0", "type", "dummy")
	defer d.deleteLink("rbp0")
	run("link", "add", "rbp1", "type", "dummy")
	defer d.deleteLink("rbp1")
	v := &evpnVNI{vni: 78, bridge: "br78", vxlan: "vxlan78", ports: []string{"rbp0"}}
	defer d.deleteLink("br78")
	defer d.deleteLink("vxlan78")
	there := func() bool { _, err := ifIndex("br78"); return err == nil }
	if err := d.EnsureVNI(v, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	run("link", "set", "rbp1", "master", "br78")
	if err := d.ReleaseBridge(v); err == nil || !there() {
		t.Errorf("a bridge with another port was removed (err %v)", err)
	}
	run("link", "set", "rbp1", "nomaster")
	if err := d.ReleaseBridge(v); err != nil || there() {
		t.Errorf("EVPN's own bridge stays: %v", err)
	}
	run("link", "add", "br78", "type", "bridge")
	if err := d.ReleaseBridge(v); err == nil || !there() {
		t.Errorf("somebody else's bridge was removed (err %v)", err)
	}
}

// The devices of an IPv6 underlay: local address, next hop groups, marks, router MACs, and
// a device that is made again when the VTEP address changes. Needs root, as above.
func TestEVPNMHKernelIPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	for _, p := range []string{"ip", "tc", "bridge", "nft"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs " + p)
		}
	}
	out := func(cmd string) string {
		f := strings.Fields(cmd)
		b, _ := exec.Command(f[0], f[1:]...).CombinedOutput()
		return string(b)
	}
	if o := out("ip link add u6p type dummy"); o != "" {
		t.Skip("cannot create devices: " + o)
	}
	dp, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	d := dp.(*linuxEVPNDataplane)
	defer d.deleteLink("u6p")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	want := func(cmd string, parts ...string) {
		t.Helper()
		o := out(cmd)
		for _, p := range parts {
			if !strings.Contains(o, p) {
				t.Errorf("%s: no %q in\n%s", cmd, p, o)
			}
		}
	}
	v := &evpnVNI{vni: 79, bridge: "br79", vxlan: "vxlan79", ports: []string{"u6p"}}
	defer d.deleteLink("br79")
	defer d.deleteLink("vxlan79")
	must(d.EnsureVNI(v, ip("10.0.0.1")))
	want("ip -d link show vxlan79", "local 10.0.0.1")
	first := v.vxIdx
	must(d.EnsureVNI(v, ip(v6A))) // "vtep source" was changed
	want("ip -d link show vxlan79", "id 79 local 2001:db8::1", "master br79")
	// the name depends on the version of iproute2
	if o := out("ip -d link show vxlan79"); !strings.Contains(o, "udp6zerocsumrx") && !strings.Contains(o, "udp_zero_csum6_rx") {
		t.Errorf("a zero UDP checksum is not accepted:\n%s", o)
	}
	if v.vxIdx == first {
		t.Error("the device was not made again")
	}
	first = v.vxIdx
	must(d.EnsureVNI(v, ip(v6A)))
	if v.vxIdx != first {
		t.Error("the device was made again without a reason")
	}
	must(d.StartMH(v.ports))
	defer d.StopMH()
	m1, m2 := hwaddr("02:00:00:00:00:01"), hwaddr("02:00:00:00:00:02")
	must(d.AddFlood(v, ip(v6B)))
	must(d.AddRemoteMAC(v, m1, ip(v6B)))
	must(d.SetGroup(mhGroupBase+1, []netip.Addr{ip(v6B), ip(v6C)}))
	must(d.AddGroupMAC(v, m2, mhGroupBase+1))
	want("bridge fdb show dev vxlan79", "00:00:00:00:00:00 dst 2001:db8::2 self permanent", "02:00:00:00:00:01 dst 2001:db8::2 self", "02:00:00:00:00:02 nhid")
	want("ip nexthop show", "via 2001:db8::2", "fdb")
	must(d.SetFilter([]mhFilterPort{{"u6p", "vxlan79", true, []uint32{0x5e01}, time.Time{}}}, map[netip.Addr]uint32{ip(v6B): 0x5e01}))
	want("nft list table ip6 bgprouter_evpnmh", "2001:db8::2 : 0x00005e01", "ip6 saddr map @vteps")
	must(d.AddRMAC(v.brIdx, v.vxIdx, ip(v6C), hwaddr("02:00:0a:00:06:03")))
	want("ip -6 neigh show dev br79", "2001:db8::3 lladdr 02:00:0a:00:06:03 ", "PERMANENT")
	must(d.DelRMAC(v.brIdx, v.vxIdx, ip(v6C), hwaddr("02:00:0a:00:06:03")))
	must(d.DelGroupMAC(v, m2))
}
