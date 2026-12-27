//go:build linux

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestEVPNGatewayFenceKernel: a gateway's VXLAN device passes nothing any more once the
// daemon is gone or its lease is over, and one that becomes a plain VNI's is open again. That
// the gate shuts when the process is killed is TestEVPNLeaseKernel. Needs root and iproute2.
func TestEVPNGatewayFenceKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	run := func(cmd string) string {
		f := strings.Fields(cmd)
		out, err := exec.Command(f[0], f[1:]...).CombinedOutput()
		if err != nil && len(out) == 0 {
			return err.Error()
		}
		return string(out)
	}
	if out := run("ip link add gwfbr type bridge"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del gwfbr")
	defer run("ip link del gwfvx")
	defer run("ip link del gwf0")
	for _, c := range []string{"ip link set gwfbr up alias " + l2vpnAlias, "ip link add gwf0 type veth peer name gwf1",
		"ip link set gwf0 master gwfbr", "ip link set gwf0 up", "ip link set gwf1 up"} {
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
	v := &evpnVNI{vni: 78, bridge: "gwfbr", vxlan: "gwfvx"}
	fresh, err := d.JoinBridge(v, ip("127.0.0.1"))
	must(err)
	if !fresh {
		t.Error("a new device is not said to be one")
	}
	must(d.Fence(v, true))
	must(d.SetLease(time.Now().Add(time.Hour)))
	must(d.AddFlood(v, ip("127.0.0.2")))
	must(d.OpenVNI(v, true))

	in, err := ifIndex("gwf1")
	must(err)
	sock := func(idx int) int {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
		must(err)
		must(syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(saTCProto), Ifindex: idx}))
		must(syscall.SetNonblock(fd, true))
		return fd
	}
	from, vx := sock(in), sock(v.vxIdx)
	defer syscall.Close(from)
	defer syscall.Close(vx)
	n := byte(0)
	// what a packet socket sees of a device's output has passed its egress classifiers
	passes := func() bool {
		n++
		f := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 9, 8, 0x88, 0xb5, n}, make([]byte, 60)...)
		_, _ = syscall.Write(from, f)
		b := make([]byte, 2048)
		for range 40 {
			c, _, err := syscall.Recvfrom(vx, b, 0)
			if err == nil && c > 14 && b[10] == 9 && b[14] == n {
				return true
			}
			if err != nil {
				time.Sleep(time.Millisecond)
			}
		}
		return false
	}
	want := func(what string, open bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); passes() != open; {
			if time.Now().After(end) {
				t.Fatalf("%s: frames pass: %v, want %v\n%s", what, !open, open, run("tc filter show dev gwfvx egress"))
			}
		}
	}
	for _, parent := range []uint32{tcIngressParent, tcEgressParent} {
		if !l2tcHasAt(d.nl, v.vxIdx, parent, gwFenceName) {
			t.Errorf("no program on %x", parent)
		}
	}
	want("the daemon runs", true)
	must(d.SetLease(time.Now().Add(-time.Second)))
	want("the lease is over", false)
	must(d.SetLease(time.Now().Add(time.Hour)))
	want("renewed", true)
	d.gate.close()
	want("the maps are gone", false)

	// the next daemon, with another configuration
	dp, err = newEVPNDataplane()
	must(err)
	d = dp.(*linuxEVPNDataplane)
	defer d.StopMH()
	must(d.Fence(v, true))
	must(d.SetLease(time.Now().Add(time.Hour)))
	want("the next daemon", true)
	must(d.Fence(v, false))
	must(d.SetLease(time.Now().Add(-time.Second)))
	want("no border gateway any more", true)
	must(d.Fence(v, true))
	want("one again, with a lease that is over", false)
	must(d.EnsureVNI(v, ip("127.0.0.1")))
	want("a plain VNI", true)
	if l2tcHasAt(d.nl, v.vxIdx, tcIngressParent, gwFenceName) {
		t.Error("the program is still on the ingress side")
	}
}
