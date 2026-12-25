//go:build linux

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// The bridge keeps a static MAC on its port, and gives it back.
// Needs root: GOTEST with --privileged and iproute2.
func TestEVPNStaticMACKernel(t *testing.T) {
	run := func(c string) string {
		out, err := exec.Command("sh", "-c", c+" 2>&1").CombinedOutput()
		if err != nil {
			return string(out) + err.Error()
		}
		return string(out)
	}
	if out := run("ip link add smbr type bridge"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del smbr")
	for _, c := range []string{"ip link add smp1 type veth peer name smh1", "ip link add smp2 type veth peer name smh2",
		"ip link set smp1 master smbr", "ip link set smp2 master smbr", "ip link set smbr up",
		"ip link set smp1 up", "ip link set smh1 up", "ip link set smp2 up", "ip link set smh2 up"} {
		if out := run(c); out != "" {
			t.Fatalf("%s: %s", c, out)
		}
	}
	defer run("ip link del smp1")
	defer run("ip link del smp2")
	x, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	dp := x.(*linuxEVPNDataplane)
	br, _ := ifIndex("smbr")
	v := &evpnVNI{vni: 100, brIdx: br, ports: []string{"smp1", "smp2"}}
	if id, up := dp.AccessPort(v, "smp1"); !up || id == 0 {
		t.Errorf("smp1: %d %v", id, up)
	}
	if _, up := dp.AccessPort(v, "smh1"); up {
		t.Error("smh1 is no port of the VNI")
	}
	const mac = "02:00:00:00:00:aa"
	where := func() string { return strings.TrimSpace(run("bridge fdb show br smbr | grep " + mac + " || true")) }
	if err := dp.AddStaticMAC(v, "smp1", hwaddr(mac)); err != nil {
		t.Fatal(err)
	}
	if w := where(); !strings.Contains(w, "dev smp1") || !strings.Contains(w, "static") || !strings.Contains(w, "sticky") {
		t.Errorf("entry %q", w)
	}
	// a frame with its address on the other port
	speak := func() {
		t.Helper()
		idx, err := ifIndex("smh2")
		if err != nil {
			t.Fatal(err)
		}
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		frame := append(append(hwaddr("ff:ff:ff:ff:ff:ff"), hwaddr(mac)...), 0x88, 0xb5)
		if err := syscall.Sendto(fd, append(frame, make([]byte, 46)...), 0, &syscall.SockaddrLinklayer{Ifindex: idx}); err != nil {
			t.Fatal(err)
		}
	}
	speak()
	if w := where(); !strings.Contains(w, "dev smp1") {
		t.Errorf("moved: %q", w)
	}
	if ms, err := dp.LocalFDB(v); err != nil || len(ms) != 0 {
		for _, m := range ms {
			if m.MAC.String() == mac {
				t.Errorf("read as learned: %+v %v", m, err)
			}
		}
	}
	if err := dp.DelStaticMAC(v, "smp1", hwaddr(mac)); err != nil {
		t.Fatal(err)
	}
	speak()
	if w := where(); !strings.Contains(w, "dev smp2") || strings.Contains(w, "static") {
		t.Errorf("after the removal %q", w)
	}
}

// The L3VNI's bridge has no address, so even the loose reverse path filter would drop
// packets there. Needs root, like the test above.
func TestEVPNL3VNIReversePathKernel(t *testing.T) {
	const def = "/proc/sys/net/ipv4/conf/default/rp_filter"
	was, err := os.ReadFile(def)
	if err != nil || os.WriteFile(def, []byte("2"), 0o644) != nil {
		t.Skip("cannot write sysctls")
	}
	defer os.WriteFile(def, was, 0o644)
	x, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	dp := x.(*linuxEVPNDataplane)
	if out, err := exec.Command("ip", "link", "add", "rpvrf", "type", "vrf", "table", "4242").CombinedOutput(); err != nil {
		t.Skipf("cannot create a VRF: %s", out)
	}
	defer exec.Command("ip", "link", "del", "rpvrf").Run()
	vrf, err := ifIndex("rpvrf")
	if err != nil {
		t.Fatal(err)
	}
	defer dp.DeleteL3VNI(4242)
	if _, _, err := dp.EnsureL3VNI(vrf, 4242, 4242, ip("127.0.0.1"), hwaddr("02:00:00:00:00:01")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile("/proc/sys/net/ipv4/conf/l3br4242/rp_filter"); err != nil || strings.TrimSpace(string(b)) != "0" {
		t.Errorf("rp_filter of the bridge: %q %v", b, err)
	}
}
